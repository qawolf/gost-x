package sniffing

import (
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"reflect"
	"sync"

	"golang.org/x/net/http2"
)

// resetCodeConn lets a handler choose the code of its RST_STREAM. The HTTP/2 server always sends INTERNAL_ERROR for a
// handler that aborts, but the code matters: after REFUSED_STREAM a client can safely send the request again.
// It wraps the client's connection and changes the code in the frame on its way out.
type resetCodeConn struct {
	net.Conn

	mu    sync.Mutex
	codes map[uint32]http2.ErrCode // by stream

	// The position in the frames that go out. Only Write uses these, and the server writes one piece at a time.
	header      [frameHeaderLength]byte
	headerBytes int // how many bytes of the header are known
	payloadLeft int
	resetCode   []byte // what is left of a new code for the current frame
}

const frameHeaderLength = 9

func newResetCodeConn(conn net.Conn) *resetCodeConn {
	return &resetCodeConn{Conn: conn, codes: make(map[uint32]http2.ErrCode)}
}

func (c *resetCodeConn) setCode(stream uint32, code http2.ErrCode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.codes[stream] = code
}

func (c *resetCodeConn) takeCode(stream uint32) (code http2.ErrCode, found bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	code, found = c.codes[stream]
	delete(c.codes, stream)
	return code, found
}

func (c *resetCodeConn) Write(data []byte) (int, error) {
	out := data
	isCopy := false
	for i := 0; i < len(data); {
		if c.headerBytes < frameHeaderLength {
			n := copy(c.header[c.headerBytes:], data[i:])
			c.headerBytes += n
			i += n
			if c.headerBytes < frameHeaderLength {
				break
			}
			c.startPayload()
		}
		n := min(c.payloadLeft, len(data)-i)
		if len(c.resetCode) > 0 && n > 0 {
			if !isCopy { // a Writer must not change its argument
				out, isCopy = append([]byte(nil), data...), true
			}
			c.resetCode = c.resetCode[copy(out[i:i+n], c.resetCode):]
		}
		i += n
		c.payloadLeft -= n
		if c.payloadLeft == 0 {
			c.headerBytes = 0
		}
	}
	return c.Conn.Write(out)
}

func (c *resetCodeConn) startPayload() {
	c.payloadLeft = int(c.header[0])<<16 | int(c.header[1])<<8 | int(c.header[2])
	c.resetCode = nil
	if http2.FrameType(c.header[3]) != http2.FrameRSTStream {
		return
	}
	if code, found := c.takeCode(binary.BigEndian.Uint32(c.header[5:])); found {
		c.resetCode = binary.BigEndian.AppendUint32(nil, uint32(code))
	}
}

// resetCodeFor returns the code that tells the client what happened to its request at the server.
func resetCodeFor(err error) http2.ErrCode {
	var streamError http2.StreamError
	if errors.As(err, &streamError) {
		return streamError.Code
	}
	// http2 does not export these two. Both say that the server did not process the request: it never went out, or
	// the server's GOAWAY excluded it.
	switch err.Error() {
	case "http2: client conn not usable", "http2: Transport received Server's graceful shutdown GOAWAY":
		return http2.ErrCodeRefusedStream
	}
	return http2.ErrCodeInternal
}

// streamID returns the stream of a request, or 0 if it is not known. http2 has no function for it, so this reads its
// unexported fields. If a new version renames them, the client gets INTERNAL_ERROR, and the comparison tests fail.
func streamID(w http.ResponseWriter) uint32 {
	value := reflect.ValueOf(w)
	for _, name := range []string{"rws", "stream", "id"} {
		if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
			return 0
		}
		if value = value.Elem().FieldByName(name); !value.IsValid() {
			return 0
		}
	}
	if value.Kind() != reflect.Uint32 {
		return 0
	}
	return uint32(value.Uint())
}
