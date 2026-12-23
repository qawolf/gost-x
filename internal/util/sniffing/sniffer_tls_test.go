package sniffing

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	xlogger "github.com/go-gost/x/logger"
	xrecorder "github.com/go-gost/x/recorder"
)

// A terminated connection must not hold the bytes it already sent to the client.
func TestTerminateTLSReleasesSentBytes(t *testing.T) {
	const bodySize = 32 << 20
	const maxGrowth = 8 << 20

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if ca, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}

	// The upstream sends the body, then keeps the response open until the test ends.
	finish := make(chan struct{})
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 64<<10)
		for range bodySize / len(chunk) {
			w.Write(chunk)
		}
		w.(http.Flusher).Flush()
		<-finish
	}))
	upstream.StartTLS()
	defer upstream.Close()
	defer close(finish)

	client, server := net.Pipe()
	defer client.Close()
	ro := &xrecorder.HandlerRecorderObject{Host: "example.com"}
	go (&Sniffer{Certificate: ca, PrivateKey: caKey, ReadTimeout: 10 * time.Second}).HandleTLS(context.Background(), "tcp", server,
		WithDial(func(context.Context, string, string) (net.Conn, error) {
			return net.Dial("tcp", upstream.Listener.Addr().String())
		}),
		WithRecorderObject(ro),
		WithLog(xlogger.Nop()),
	)

	before := liveHeap()
	// No server name: the sniffer then skips the check of the upstream's test certificate.
	conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if n, err := io.CopyN(io.Discard, conn, bodySize); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	if growth := liveHeap() - before; growth > maxGrowth {
		t.Errorf("the open connection holds %d MB after it sent %d MB, want at most %d MB", growth>>20, bodySize>>20, maxGrowth>>20)
	}
	if ro.TLS == nil || ro.TLS.ServerHello == "" {
		t.Error("the server handshake record is missing")
	}
}

// A request read from a terminated TLS connection without a port in its Host
// goes to port 443: the record must not name port 80.
func TestTerminateTLSHTTP1RecordsPort443(t *testing.T) {
	ca, caKey := newTestCA(t)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "from upstream")
	}))
	defer upstream.Close()

	client, server := net.Pipe()
	defer client.Close()
	recorder := &captureRecorder{}
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		defer server.Close()
		(&Sniffer{Certificate: ca, PrivateKey: caKey, ReadTimeout: 10 * time.Second, Recorder: recorder}).HandleTLS(context.Background(), "tcp", server,
			WithDial(func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", upstream.Listener.Addr().String())
			}),
			WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: "example.com"}),
			WithLog(xlogger.Nop()),
		)
	}()

	// No server name: the sniffer then skips the check of the upstream's test certificate.
	conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "from upstream" {
		t.Errorf("body = %q, want %q", body, "from upstream")
	}
	client.Close()
	<-handlerDone

	if len(recorder.rows) == 0 {
		t.Fatal("no record")
	}
	for _, data := range recorder.rows {
		var row struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal(data, &row); err != nil {
			t.Fatal(err)
		}
		if row.Host != "example.com:443" {
			t.Errorf("recorded host = %q, want %q", row.Host, "example.com:443")
		}
	}
}

// liveHeap returns the bytes in use after a full collection. Pools and finalizers need a second cycle.
func liveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}
