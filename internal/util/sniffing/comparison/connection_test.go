//go:build go1.25

package comparison

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// connection is one end of a TCP connection in memory. net.Pipe has no buffer, no half-close and no reset.
type connection struct {
	incoming, outgoing *stream
}

func newConnectionPair() (*connection, *connection) {
	first, second := newStream(), newStream()
	return &connection{first, second}, &connection{second, first}
}

// stream is one direction of a connection.
type stream struct {
	mu            sync.Mutex
	changed       *sync.Cond
	data          []byte
	ended         error // what the reader gets after the data: io.EOF or ECONNRESET
	readerClosed  bool
	reset         bool // the writer's next write fails
	readDeadline  deadline
	writeDeadline deadline
}

// The size of the socket buffers between two real ends. A writer waits when it is full.
const streamCapacity = 256 << 10

func newStream() *stream {
	s := &stream{}
	s.changed = sync.NewCond(&s.mu)
	return s
}

type deadline struct {
	timer  *time.Timer
	passed bool
}

func (s *stream) setDeadline(d *deadline, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
	d.timer, d.passed = nil, false
	if at.IsZero() {
		return
	}
	wait := time.Until(at)
	if wait <= 0 {
		d.passed = true
		s.changed.Broadcast()
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(wait, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if d.timer == timer {
			d.passed = true
			s.changed.Broadcast()
		}
	})
	d.timer = timer
}

func (s *stream) end(reason error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended == nil || reason != io.EOF {
		s.ended = reason
	}
	if reason != io.EOF {
		s.reset = true
	}
	s.changed.Broadcast()
}

func (c *connection) Read(buffer []byte) (int, error) {
	s := c.incoming
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		switch {
		case s.readerClosed:
			return 0, net.ErrClosed
		case s.readDeadline.passed:
			return 0, os.ErrDeadlineExceeded
		case len(s.data) > 0:
			n := copy(buffer, s.data)
			s.data = s.data[n:]
			s.changed.Broadcast()
			return n, nil
		case s.ended != nil:
			return 0, s.ended
		}
		s.changed.Wait()
	}
}

func (c *connection) Write(buffer []byte) (int, error) {
	s := c.outgoing
	s.mu.Lock()
	written := 0
	for written < len(buffer) {
		switch {
		case s.reset:
			s.mu.Unlock()
			return written, syscall.EPIPE
		case s.ended != nil:
			s.mu.Unlock()
			return written, net.ErrClosed
		case s.writeDeadline.passed:
			s.mu.Unlock()
			return written, os.ErrDeadlineExceeded
		case s.readerClosed:
			// As in TCP: the first write to a closed end succeeds, and that end answers with a reset.
			s.mu.Unlock()
			c.incoming.end(syscall.ECONNRESET)
			c.outgoing.end(syscall.ECONNRESET)
			return len(buffer), nil
		case len(s.data) >= streamCapacity:
			s.changed.Wait()
		default:
			n := min(len(buffer)-written, streamCapacity-len(s.data))
			s.data = append(s.data, buffer[written:written+n]...)
			written += n
			s.changed.Broadcast()
		}
	}
	s.mu.Unlock()
	return written, nil
}

func (c *connection) CloseWrite() error {
	c.outgoing.end(io.EOF)
	return nil
}

func (c *connection) CloseRead() error {
	c.incoming.mu.Lock()
	defer c.incoming.mu.Unlock()
	c.incoming.readerClosed = true
	c.incoming.changed.Broadcast()
	return nil
}

func (c *connection) Close() error {
	c.incoming.mu.Lock()
	hasUnreadData := len(c.incoming.data) > 0
	c.incoming.mu.Unlock()
	c.CloseRead()
	if hasUnreadData { // as in TCP
		c.outgoing.end(syscall.ECONNRESET)
		c.incoming.end(syscall.ECONNRESET)
		return nil
	}
	return c.CloseWrite()
}

// Reset ends the connection with a TCP reset.
func (c *connection) Reset() {
	c.CloseRead()
	c.outgoing.end(syscall.ECONNRESET)
	c.incoming.end(syscall.ECONNRESET)
}

func (c *connection) SetReadDeadline(at time.Time) error {
	c.incoming.setDeadline(&c.incoming.readDeadline, at)
	return nil
}

func (c *connection) SetWriteDeadline(at time.Time) error {
	c.outgoing.setDeadline(&c.outgoing.writeDeadline, at)
	return nil
}

func (c *connection) SetDeadline(at time.Time) error {
	c.SetReadDeadline(at)
	return c.SetWriteDeadline(at)
}

func (c *connection) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *connection) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
