package sniffing

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	xlogger "github.com/go-gost/x/logger"
	xrecorder "github.com/go-gost/x/recorder"
	"golang.org/x/net/http2"
)

func okHandler(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }

// newClosableUpstream starts an HTTP/2 server. closeAll closes its connections, as a server does with idle ones.
func newClosableUpstream(t *testing.T, handler http.HandlerFunc) (addr string, closeAll func()) {
	t.Helper()
	upstream, _ := newH2Upstream(t, 100, handler)
	return upstream.Listener.Addr().String(), upstream.CloseClientConnections
}

// openSilentClient finishes TLS with the sniffer and sends nothing, as a browser does with an early connection.
func openSilentClient(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, upstreamAddr string) *tls.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	sniffer := &Sniffer{Certificate: ca, PrivateKey: caKey, ReadTimeout: 10 * time.Second}
	go func() {
		sniffer.HandleTLS(context.Background(), "tcp", server,
			WithDial(func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", upstreamAddr) }),
			WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: "example.com"}),
			WithLog(xlogger.Nop()),
		)
		server.Close()
	}()
	conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return conn
}

// www.google.com closes a connection that sends nothing for 10 seconds after TLS. A browser opens connections
// early, so the sniffer must start HTTP/2 with the server before the client's first byte.
func TestTerminateTLSStartsHTTP2BeforeTheClient(t *testing.T) {
	ca, caKey := newTestCA(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	upstream, _ := newH2Upstream(t, 100, okHandler) // only its certificate is used
	firstBytes := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tlsConn := tls.Server(conn, &tls.Config{Certificates: upstream.TLS.Certificates, NextProtos: []string{"h2"}})
		tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(http2.ClientPreface))
		n, _ := io.ReadFull(tlsConn, buf)
		firstBytes <- string(buf[:n])
	}()

	openSilentClient(t, ca, caKey, listener.Addr().String())
	if got := <-firstBytes; got != http2.ClientPreface {
		t.Errorf("the server got %q from a silent client's connection, want the HTTP/2 preface", got)
	}
}

// The server closes the connection before the client's first byte: the client must see the close, as it does
// without the sniffer. Before the fix, the client's connection stayed open and all its requests failed.
func TestTerminateTLSClosesSilentClientWhenUpstreamCloses(t *testing.T) {
	ca, caKey := newTestCA(t)
	addr, closeUpstream := newClosableUpstream(t, okHandler)
	client := openSilentClient(t, ca, caKey, addr)

	time.Sleep(100 * time.Millisecond)
	closeUpstream()

	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := client.Read(make([]byte, 1))
	if netErr, ok := err.(net.Error); err == nil || (ok && netErr.Timeout()) {
		t.Errorf("read on the client's connection: %v, want a closed connection", err)
	}
}

// The server closes an idle connection: the client must hear about it before its next request.
// Before the fix, the next request got a 503.
func TestTerminateTLSTellsClientWhenUpstreamClosesIdleConnection(t *testing.T) {
	for _, requestsBefore := range []int{0, 1} {
		t.Run(fmt.Sprintf("after %d requests", requestsBefore), func(t *testing.T) {
			ca, caKey := newTestCA(t)
			addr, closeUpstream := newClosableUpstream(t, okHandler)
			clientConnection := openClientConnection(t, ca, caKey, addr)
			for range requestsBefore {
				if status, err := get(clientConnection, "/"); err != nil || status != http.StatusOK {
					t.Fatalf("request before the close: status %d, error %v", status, err)
				}
			}
			time.Sleep(100 * time.Millisecond)
			closeUpstream()

			deadline := time.Now().Add(2 * time.Second)
			for !isClosing(clientConnection) {
				if time.Now().After(deadline) {
					status, err := get(clientConnection, "/")
					t.Fatalf("the client was not told to reconnect; its next request got status %d, error %v", status, err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// The server announces the end of the connection (GOAWAY) while a request runs. The request must finish, and the
// client must hear about it without a failed request.
func TestTerminateTLSPassesOnGoawayWhileARequestRuns(t *testing.T) {
	ca, caKey := newTestCA(t)
	var requests atomic.Int32
	release := make(chan struct{})
	addr, _ := newClosableUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/slow" {
			<-release
		} else {
			w.Header().Set("Connection", "close") // the server sends GOAWAY
		}
		fmt.Fprint(w, "ok")
	})
	clientConnection := openClientConnection(t, ca, caKey, addr)

	slowStatus := make(chan int, 1)
	go func() {
		status, _ := get(clientConnection, "/slow")
		slowStatus <- status
	}()
	for requests.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if status, err := get(clientConnection, "/last"); err != nil || status != http.StatusOK {
		t.Fatalf("the request that ends the connection: status %d, error %v", status, err)
	}
	wasTold := waitForGoaway(clientConnection, 2*time.Second)
	close(release)
	if !wasTold {
		t.Error("the client got no GOAWAY while the slow request ran")
	}
	if status := <-slowStatus; status != http.StatusOK {
		t.Errorf("the slow request: status %d, want 200", status)
	}
}

// isClosing reports whether the client knows that it must reconnect. CanTakeNewRequest is not enough: it is true
// for a connection that closed before its first request.
func isClosing(clientConnection *http2.ClientConn) bool {
	state := clientConnection.State()
	return state.Closed || state.Closing
}
