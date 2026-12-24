package sniffing

import (
	"crypto/tls"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/net/http2"
)

// h2Upstream is the one HTTP/2 client connection of a terminated TLS connection. It reports when the server ends
// the connection (GOAWAY or close), so that the sniffer can end the client's connection too.
type h2Upstream struct {
	*http2.ClientConn

	mu       sync.Mutex
	hasEnded bool
	onEnd    func()
}

// newH2UpstreamConn starts HTTP/2 on conn. The reader reads conn, and can have read ahead.
func newH2UpstreamConn(conn *tls.Conn, reader io.Reader) (*h2Upstream, error) {
	upstream := &h2Upstream{}
	watched := &watchedConn{Conn: conn, reader: reader, upstream: upstream}
	// Strict: above the server's stream limit a request waits for a free stream, as in a browser, and a full
	// connection still counts as usable.
	clientConn, err := (&http2.Transport{StrictMaxConcurrentStreams: true}).NewClientConn(watched)
	if err != nil {
		return nil, err
	}
	upstream.ClientConn = clientConn
	watched.clientConn.Store(clientConn)
	return upstream, nil
}

// setOnEnd sets the function to call when the server ends the connection, in place of the earlier one.
// It returns false, and does not keep the function, when the connection has ended already.
func (u *h2Upstream) setOnEnd(onEnd func()) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.hasEnded {
		return false
	}
	u.onEnd = onEnd
	return true
}

func (u *h2Upstream) end() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.hasEnded {
		return
	}
	u.hasEnded = true
	if u.onEnd != nil {
		go u.onEnd() // not here: the caller is the connection's read loop
	}
}

// canTakeNewRequest is ClientConn.CanTakeNewRequest without its exception: that one returns true for a connection
// that closed before its first request.
func (u *h2Upstream) canTakeNewRequest() bool {
	return !isEnding(u.ClientConn) && u.CanTakeNewRequest()
}

func isEnding(clientConn *http2.ClientConn) bool {
	state := clientConn.State()
	return state.Closed || state.Closing
}

// watchedConn tells the h2Upstream when the server ends the connection. http2.ClientConn has no callback for it.
type watchedConn struct {
	*tls.Conn
	reader     io.Reader
	upstream   *h2Upstream
	clientConn atomic.Pointer[http2.ClientConn]
}

func (c *watchedConn) Read(p []byte) (int, error) {
	// The read loop reads again only after it has handled all earlier frames, so a GOAWAY shows in the state here.
	if clientConn := c.clientConn.Load(); clientConn != nil && isEnding(clientConn) {
		c.upstream.end()
	}
	n, err := c.reader.Read(p)
	if err != nil {
		c.upstream.end()
	}
	return n, err
}
