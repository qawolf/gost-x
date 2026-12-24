package sniffing

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"

	xio "github.com/go-gost/x/internal/io"
)

// halfCloseTimeout is how long the server can still answer after the client has stopped sending. It is the same as
// for a connection that is not decrypted (xnet.Pipe).
const halfCloseTimeout = 10 * time.Second

// waitingReader is a bufio.Reader that can also wait for data in the background, without taking it.
// While it waits, only Read and waitUntilReady are safe. The buffer is a field, not embedded: io.Copy would find its
// WriteTo, which does not wait.
type waitingReader struct {
	buffered *bufio.Reader
	ready    chan struct{} // closed when data, the end or an error is there; nil if nothing runs in the background
}

func newWaitingReader(r io.Reader) *waitingReader {
	return &waitingReader{buffered: bufio.NewReader(r)}
}

// watch returns a channel that closes when there is something to read: data, the end or an error.
func (r *waitingReader) watch() <-chan struct{} {
	return r.watchAfter(func() error { return nil }, func() {})
}

// watchAfter first runs a function that uses the reader, then waits as watch does. It calls onEnd when the function
// fails or when the reader has ended. If something runs in the background already, it only returns its channel.
func (r *waitingReader) watchAfter(run func() error, onEnd func()) <-chan struct{} {
	if r.ready == nil {
		ready := make(chan struct{})
		r.ready = ready
		go func() {
			defer close(ready)
			err := run()
			if err == nil {
				_, err = r.buffered.Peek(1)
			}
			if err != nil {
				onEnd()
			}
		}()
	}
	return r.ready
}

func (r *waitingReader) waitUntilReady() {
	if r.ready != nil {
		<-r.ready
		r.ready = nil
	}
}

func (r *waitingReader) Read(p []byte) (int, error) {
	r.waitUntilReady()
	return r.buffered.Read(p)
}

// waitForNextRequest waits between two requests. It returns false when the server ended the connection: the client
// must see that before it sends its next request.
func waitForNextRequest(conn io.Writer, client, upstream *waitingReader) bool {
	select {
	case <-client.watch():
		client.waitUntilReady()
		return true
	case <-upstream.watch():
		upstream.waitUntilReady()
		// Some servers say why they close, for example with a 408.
		if unasked, _ := upstream.buffered.Peek(upstream.buffered.Buffered()); len(unasked) > 0 {
			conn.Write(unasked)
		}
		return false
	}
}

// closeWithoutReset ends the client's connection while the client still sends. A plain close would answer that data
// with a TCP reset, and the client could lose the server's answer (net/http's server does the same).
func (c *http1Connections) closeWithoutReset() {
	const delay = 500 * time.Millisecond
	if half, ok := c.conn.(xio.CloseWrite); !ok || half.CloseWrite() != nil {
		return
	}
	c.cc.Close()
	c.conn.SetReadDeadline(time.Now().Add(delay))
	io.Copy(io.Discard, c.client)
}

// writeRequest sends each part of the request as soon as the client has sent it.
func writeRequest(conn net.Conn, req *http.Request, client *waitingReader) error {
	w := bufio.NewWriter(conn)
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = &flushingBody{ReadCloser: req.Body, client: client.buffered, w: w}
	}
	if err := req.Write(w); err != nil {
		return err
	}
	return w.Flush()
}

// flushingBody sends what is already written before it waits for the client. A client with "Expect: 100-continue"
// sends its body only after the server has seen the header.
type flushingBody struct {
	io.ReadCloser
	client *bufio.Reader
	w      *bufio.Writer
}

func (b *flushingBody) Read(p []byte) (int, error) {
	if b.client.Buffered() == 0 {
		if err := b.w.Flush(); err != nil {
			return 0, err
		}
	}
	return b.ReadCloser.Read(p)
}
