//go:build go1.25

// Package comparison checks one rule: an app sees the same thing with TLS decryption as without it.
//
// Each case runs twice against a server that misbehaves on purpose: through a Sniffer that only passes the bytes on,
// and through a Sniffer that decrypts. App and server write raw HTTP/1.1 bytes and raw HTTP/2 frames, so no HTTP
// library hides a difference. The connections are in memory and the clock is virtual (testing/synctest), so a case
// that waits two minutes takes milliseconds.
//
// known_test.go lists the differences that exist today. A new difference fails the test, and so does a listed one
// that changes or disappears.
package comparison

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-gost/core/recorder"

	xnet "github.com/go-gost/x/internal/net"
	"github.com/go-gost/x/internal/util/sniffing"
	xlogger "github.com/go-gost/x/logger"
	xrecorder "github.com/go-gost/x/recorder"
)

type testCase struct {
	name string
	run  func(network *network) string // returns what the app saw
}

func TestAppSeesTheSameWithDecryption(t *testing.T) {
	cases := append(http1Cases(), http2Cases()...)
	names := map[string]bool{}
	for _, testCase := range cases {
		if names[testCase.name] {
			t.Fatalf("two cases have the name %s", testCase.name)
		}
		names[testCase.name] = true
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			without, with := observe(t, testCase, false), observe(t, testCase, true)
			if file := os.Getenv("COMPARISON_OUTPUT"); file != "" {
				appendLine(t, file, fmt.Sprintf("%s\t%s\t%s", testCase.name, without, with))
			}
			known, isKnown := knownDifferences[testCase.name]
			switch {
			case with == without && isKnown:
				t.Errorf("fixed: remove this case from knownDifferences (%s)", known.why)
			case with != without && !isKnown:
				t.Errorf("the app sees a new difference\nwithout decryption: %s\nwith decryption:    %s", without, with)
			case with != without && with != known.withDecryption:
				t.Errorf("a known difference changed (%s)\nwithout decryption: %s\nlisted:             %s\nnow:                %s",
					known.why, without, known.withDecryption, with)
			}
		})
	}
	for name := range knownDifferences {
		if !names[name] {
			t.Errorf("knownDifferences has %s, but there is no such case", name)
		}
	}
}

// observe runs a case in its own bubble with a virtual clock.
func observe(t *testing.T, testCase testCase, decrypt bool) (seen string) {
	synctest.Test(t, func(t *testing.T) {
		network := &network{testCase: testCase.name, decrypt: decrypt}
		seen = testCase.run(network)
		network.running.Wait() // the sniffer and the server must end after the app
	})
	return addedDate.ReplaceAllString(seen, "")
}

// Go's HTTP/2 server adds a date to each answer. That is harmless, and it would put every HTTP/2 case on the list.
var addedDate = regexp.MustCompile(` date=\w{3}, [^}]*?GMT`)

// network connects an app to the server of its case, through a sniffer.
type network struct {
	testCase string
	decrypt  bool
	running  sync.WaitGroup
}

func (n *network) dial() net.Conn {
	appSide, snifferSide := newConnectionPair()
	upstreamSide, serverSide := newConnectionPair()
	n.running.Add(2)
	go func() {
		defer n.running.Done()
		serve(serverSide, n.testCase)
	}()
	go func() {
		defer n.running.Done()
		n.sniff(snifferSide, upstreamSide)
	}()
	return appSide
}

// sniff does what handler/relay does, with the settings of our gateway.
func (n *network) sniff(client, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	sniffer := &sniffing.Sniffer{
		Websocket:           true,
		WebsocketSampleRate: -1,
		Recorder:            discardRecorder{},
		RecorderOptions:     &recorder.Options{HTTPBody: true, MaxBodySize: 64 << 10},
		ReadTimeout:         2 * time.Minute,
	}
	if n.decrypt {
		authority := authority()
		sniffer.Certificate, sniffer.PrivateKey = authority.certificate, authority.key
	}
	sniffer.HandleTLS(context.Background(), "tcp", xnet.NewReadWriteConn(bufio.NewReader(client), client, client),
		sniffing.WithDial(func(context.Context, string, string) (net.Conn, error) { return upstream, nil }),
		sniffing.WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: serverName}),
		sniffing.WithLog(xlogger.Nop()),
	)
}

type discardRecorder struct{}

func (discardRecorder) Record(context.Context, []byte, ...recorder.RecordOption) error { return nil }

const serverName = "server.test"

// openTLS sends no server name: the sniffer then accepts the server's test certificate.
func (n *network) openTLS(protocols ...string) (*tls.Conn, error) {
	conn := tls.Client(n.dial(), &tls.Config{InsecureSkipVerify: true, NextProtos: protocols})
	if err := conn.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func serve(raw *connection, testCase string) {
	defer raw.Close()
	authority := authority()
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{authority.certificate.Raw}, PrivateKey: authority.key}},
		NextProtos:   []string{"http/1.1"},
	}
	isHTTP2 := strings.HasPrefix(testCase, "h2-")
	if isHTTP2 {
		config.NextProtos = []string{"h2"}
	}
	switch testCase {
	case "tls-client-cert-asked":
		config.ClientAuth = tls.RequestClientCert
	case "tls-12":
		config.MaxVersion = tls.VersionTLS12
	case "tls-no-alpn":
		config.NextProtos = nil
	}
	conn := tls.Server(raw, config)
	if conn.Handshake() != nil {
		return
	}
	if isHTTP2 {
		serveHTTP2(conn, raw, testCase)
	} else {
		serveHTTP1(conn, raw, testCase)
	}
}

type certificateAuthority struct {
	certificate *x509.Certificate
	key         *rsa.PrivateKey
}

// authority is the sniffer's CA and also the server's certificate. The virtual clock starts in the year 2000.
var authority = sync.OnceValue(func() certificateAuthority {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: serverName},
		DNSNames:              []string{serverName},
		NotBefore:             time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return certificateAuthority{certificate, key}
})

// describeEnd tells how the app sees the end of a connection.
func describeEnd(err error) string {
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "closed-without-TLS-end"
	case errors.Is(err, io.EOF):
		return "closed"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "reset"
	}
	return "error(" + err.Error() + ")"
}

func secondsSince(start time.Time) string { return fmt.Sprintf("%.0fs", time.Since(start).Seconds()) }

// wait waits for the end of a connection or for the duration. The extra time keeps the app's clock away from the
// server's, which counts in whole and half seconds: two events at the same moment have no fixed order.
func wait(done <-chan struct{}, duration time.Duration) {
	select {
	case <-done:
	case <-time.After(duration + 10*time.Millisecond):
	}
}

func shorten(text string) string {
	if len(text) > 1500 {
		return fmt.Sprintf("%s...(%d bytes)", text[:200], len(text))
	}
	return text
}

func sorted(lines []string) []string { sort.Strings(lines); return lines }

var outputLock sync.Mutex

func appendLine(t *testing.T, path, line string) {
	outputLock.Lock()
	defer outputLock.Unlock()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fmt.Fprintln(file, line)
}
