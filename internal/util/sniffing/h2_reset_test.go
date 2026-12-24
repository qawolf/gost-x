package sniffing

import (
	"bytes"
	"fmt"
	"net"
	"testing"

	"golang.org/x/net/http2"
)

type bufferConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *bufferConn) Write(data []byte) (int, error) { return c.written.Write(data) }

// Only the reset of the chosen stream gets the new code, wherever the writes cut the frames.
func TestResetCodeConnChangesOnlyTheChosenStream(t *testing.T) {
	var frames bytes.Buffer
	framer := http2.NewFramer(&frames, nil)
	framer.WriteSettings()
	framer.WriteData(3, false, bytes.Repeat([]byte{3}, 50))
	framer.WriteRSTStream(1, http2.ErrCodeInternal)
	framer.WriteRSTStream(3, http2.ErrCodeInternal)
	framer.WriteData(5, true, nil)
	framer.WriteRSTStream(3, http2.ErrCodeInternal) // the code counts for one reset
	original := bytes.Clone(frames.Bytes())

	for size := 1; size <= len(original); size++ {
		t.Run(fmt.Sprintf("%d bytes per write", size), func(t *testing.T) {
			out := &bufferConn{}
			conn := newResetCodeConn(out)
			conn.setCode(3, http2.ErrCodeRefusedStream)
			data := bytes.Clone(original)
			for start := 0; start < len(data); start += size {
				conn.Write(data[start:min(start+size, len(data))])
			}
			if !bytes.Equal(data, original) {
				t.Error("Write changed its argument")
			}
			var resets []string
			reader := http2.NewFramer(nil, &out.written)
			for {
				frame, err := reader.ReadFrame()
				if err != nil {
					break
				}
				if reset, ok := frame.(*http2.RSTStreamFrame); ok {
					resets = append(resets, fmt.Sprint(reset.StreamID, reset.ErrCode))
				}
			}
			if got, want := fmt.Sprint(resets), "[1 INTERNAL_ERROR 3 REFUSED_STREAM 3 INTERNAL_ERROR]"; got != want {
				t.Errorf("resets = %s, want %s", got, want)
			}
		})
	}
}
