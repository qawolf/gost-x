package sniffing

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xlogger "github.com/go-gost/x/logger"
	xrecorder "github.com/go-gost/x/recorder"
	"golang.org/x/net/http2"
)

func newTestCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

// newH2Upstream starts an HTTP/2 server with a stream limit and counts the connections it gets.
func newH2Upstream(t *testing.T, maxStreams uint32, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var connections atomic.Int32
	upstream := httptest.NewUnstartedServer(handler)
	upstream.EnableHTTP2 = true
	upstream.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: int(maxStreams)}
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	return upstream, &connections
}

// openClientConnection connects a client to the sniffer the way a phone does (TLS terminated by the sniffer, HTTP/2).
func openClientConnection(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, upstreamAddr string) *http2.ClientConn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	sniffer := &Sniffer{Certificate: ca, PrivateKey: caKey, ReadTimeout: 10 * time.Second}
	go func() {
		err := sniffer.HandleTLS(context.Background(), "tcp", server,
			WithDial(func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", upstreamAddr) }),
			WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: "example.com"}),
			WithLog(xlogger.Nop()),
		)
		if err != nil {
			t.Logf("sniffer: %v", err)
		}
		server.Close() // the relay handler closes the client connection when the sniffer returns
	}()
	// No server name: the sniffer then skips the check of the upstream's test certificate.
	conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	// Strict, like a browser: above the server's stream limit a request waits for a free stream.
	clientConnection, err := (&http2.Transport{StrictMaxConcurrentStreams: true}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	return clientConnection
}

func get(clientConnection *http2.ClientConn, path string) (int, error) {
	req, _ := http.NewRequest("GET", "https://example.com"+path, nil)
	resp, err := clientConnection.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, nil
}

// More parallel requests than the server's stream limit must wait for a free stream on the one upstream
// connection. Before the fix, the transport dialed a second connection, got the same one back, and broke it.
// The limit is 100, as at Fastly and Akamai: until the server's SETTINGS arrive, the client assumes 100 too.
func TestTerminateTLSMoreStreamsThanServerLimit(t *testing.T) {
	const serverStreamLimit = 100
	const parallelRequests = 300
	ca, caKey := newTestCA(t)
	upstream, upstreamConnections := newH2Upstream(t, serverStreamLimit, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond) // keep the streams open together
		fmt.Fprint(w, "ok")
	})
	clientConnection := openClientConnection(t, ca, caKey, upstream.Listener.Addr().String())

	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := range parallelRequests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if status, err := get(clientConnection, fmt.Sprintf("/%d", i)); err != nil || status != http.StatusOK {
				failed.Add(1)
				t.Logf("request %d: status %d, error %v", i, status, err)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Errorf("%d of %d parallel requests failed, want 0", failed.Load(), parallelRequests)
	}
	if upstreamConnections.Load() != 1 {
		t.Errorf("upstream connections = %d, want 1", upstreamConnections.Load())
	}
}

// When the server ends the upstream connection (GOAWAY), the sniffer must tell the client to reconnect.
// Before the fix, every later request on the client's connection failed, without end.
func TestTerminateTLSAsksClientToReconnectAfterUpstreamGoaway(t *testing.T) {
	const lastRequestOnConnection = 3
	ca, caKey := newTestCA(t)
	var requests atomic.Int32
	upstream, _ := newH2Upstream(t, 100, func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == lastRequestOnConnection {
			w.Header().Set("Connection", "close") // the server sends GOAWAY
		}
		fmt.Fprint(w, "ok")
	})
	clientConnection := openClientConnection(t, ca, caKey, upstream.Listener.Addr().String())

	for i := 1; i <= lastRequestOnConnection; i++ {
		if status, err := get(clientConnection, "/"); err != nil || status != http.StatusOK {
			t.Fatalf("request %d: status %d, error %v, want 200", i, status, err)
		}
	}
	failedAfterGoaway := 0
	for failedAfterGoaway < 10 && !waitForGoaway(clientConnection, 0) {
		if status, err := get(clientConnection, "/"); err == nil && status == http.StatusOK {
			t.Fatal("a request after the server's GOAWAY passed on the old upstream connection")
		}
		failedAfterGoaway++
		waitForGoaway(clientConnection, time.Second)
	}
	if !waitForGoaway(clientConnection, 0) {
		t.Fatalf("the client's connection got no GOAWAY after %d failed requests", failedAfterGoaway)
	}
	if failedAfterGoaway > 2 {
		t.Errorf("%d requests failed before the client got GOAWAY, want at most 2", failedAfterGoaway)
	}
	if status, err := get(openClientConnection(t, ca, caKey, upstream.Listener.Addr().String()), "/"); err != nil || status != http.StatusOK {
		t.Errorf("new client connection: status %d, error %v, want 200", status, err)
	}
}

// waitForGoaway reports whether the client's connection was told to go away, waiting up to timeout.
func waitForGoaway(clientConnection *http2.ClientConn, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !clientConnection.CanTakeNewRequest() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}
