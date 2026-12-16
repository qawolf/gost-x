package dns

import (
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	mdx "github.com/go-gost/x/metadata"
	"github.com/miekg/dns"
)

// A config reload closes the listener and binds the same address right after.
func TestListenerCloseFreesUDPAddr(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()

	for i := range 500 {
		ln := NewListener(listener.AddrOption(addr), listener.LoggerOption(xlogger.Nop()))
		if err := ln.Init(mdx.NewMetadata(map[string]any{"mode": "udp"})); err != nil {
			t.Fatalf("round %d: init: %v", i, err)
		}
		// Odd rounds close a running server, even rounds one that may not have started.
		if i%2 == 1 {
			time.Sleep(time.Millisecond)
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("round %d: close: %v", i, err)
		}
	}
}

// slowCloseConn makes the gap inside net.UDPConn.Close visible: the first Close
// takes a while to free the socket, and a second one returns at once.
type slowCloseConn struct {
	net.PacketConn
	closing chan struct{}
	freed   chan struct{}
}

func (c *slowCloseConn) Close() error {
	select {
	case c.closing <- struct{}{}:
	default:
		return net.ErrClosed
	}
	time.Sleep(10 * time.Millisecond)
	defer close(c.freed)
	return c.PacketConn.Close()
}

func TestServerShutdownWaitsForSocketClose(t *testing.T) {
	for i := range 50 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		conn := &slowCloseConn{PacketConn: pc, closing: make(chan struct{}, 1), freed: make(chan struct{})}
		s := newDNSServer(&dns.Server{PacketConn: conn})
		go s.Serve()
		time.Sleep(time.Millisecond)

		if err := s.Shutdown(); err != nil {
			t.Fatalf("round %d: shutdown: %v", i, err)
		}
		select {
		case <-conn.freed:
		default:
			t.Fatalf("round %d: Shutdown returned before the socket was closed", i)
		}
	}
}
