package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	xnet "github.com/go-gost/x/internal/net"
	"github.com/miekg/dns"
)

type Server interface {
	Serve() error
	Shutdown() error
}

type dnsServer struct {
	server  *dns.Server
	started chan struct{}
	ended   chan struct{}
}

func newDNSServer(server *dns.Server) *dnsServer {
	s := &dnsServer{
		server:  server,
		started: make(chan struct{}),
		ended:   make(chan struct{}),
	}
	server.NotifyStartedFunc = func() { close(s.started) }
	return s
}

func (s *dnsServer) Serve() error {
	defer close(s.ended)
	return s.server.ActivateAndServe()
}

// Shutdown returns when the socket is closed, so a reload can bind the address
// again. dns.Server alone does not ensure that: it leaves the socket open when
// Serve has not started yet, and Serve closes the UDP socket on its own.
func (s *dnsServer) Shutdown() error {
	select {
	case <-s.started:
	case <-s.ended:
	}
	err := s.server.Shutdown()
	<-s.ended
	return err
}

type dohServer struct {
	addr      string
	tlsConfig *tls.Config
	listener  net.Listener
	server    *http.Server
}

func (s *dohServer) Serve() error {
	var err error
	ln := s.listener
	if ln == nil {
		network := "tcp"
		if xnet.IsIPv4(s.addr) {
			network = "tcp4"
		}
		ln, err = net.Listen(network, s.addr)
		if err != nil {
			return err
		}
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	return s.server.Serve(ln)
}

func (s *dohServer) Shutdown() error {
	return s.server.Shutdown(context.Background())
}

type ResponseWriter interface {
	io.Writer
	RemoteAddr() net.Addr
}

type dohResponseWriter struct {
	raddr net.Addr
	http.ResponseWriter
}

func (w *dohResponseWriter) RemoteAddr() net.Addr {
	return w.raddr
}

type serverConn struct {
	r      io.Reader
	w      ResponseWriter
	laddr  net.Addr
	closed chan struct{}
	mu     sync.Mutex
}

func (c *serverConn) Read(b []byte) (n int, err error) {
	select {
	case <-c.closed:
		err = io.ErrClosedPipe
		return
	default:
		return c.r.Read(b)
	}
}

func (c *serverConn) Write(b []byte) (n int, err error) {
	select {
	case <-c.closed:
		err = io.ErrClosedPipe
		return
	default:
		return c.w.Write(b)
	}
}

func (c *serverConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *serverConn) Wait() error {
	<-c.closed
	return nil
}

func (c *serverConn) LocalAddr() net.Addr {
	return c.laddr
}

func (c *serverConn) RemoteAddr() net.Addr {
	return c.w.RemoteAddr()
}

func (c *serverConn) SetDeadline(t time.Time) error {
	return &net.OpError{Op: "set", Net: "dns", Source: nil, Addr: nil, Err: errors.New("deadline not supported")}
}

func (c *serverConn) SetReadDeadline(t time.Time) error {
	return &net.OpError{Op: "set", Net: "dns", Source: nil, Addr: nil, Err: errors.New("deadline not supported")}
}

func (c *serverConn) SetWriteDeadline(t time.Time) error {
	return &net.OpError{Op: "set", Net: "dns", Source: nil, Addr: nil, Err: errors.New("deadline not supported")}
}
