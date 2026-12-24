package sniffing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/observer/stats"
	"github.com/go-gost/core/recorder"
	dissector "github.com/go-gost/tls-dissector"
	xbypass "github.com/go-gost/x/bypass"
	xctx "github.com/go-gost/x/ctx"
	xio "github.com/go-gost/x/internal/io"
	xnet "github.com/go-gost/x/internal/net"
	xhttp "github.com/go-gost/x/internal/net/http"
	tls_util "github.com/go-gost/x/internal/util/tls"
	ws_util "github.com/go-gost/x/internal/util/ws"
	xstats "github.com/go-gost/x/observer/stats"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	xrecorder "github.com/go-gost/x/recorder"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/time/rate"
)

const (
	DefaultReadTimeout = 30 * time.Second

	// DefaultBodySize is the default HTTP body or websocket frame size to record.
	DefaultBodySize = 64 * 1024 // 64KB
	// MaxBodySize is the maximum HTTP body or websocket frame size to record.
	MaxBodySize = 1024 * 1024 // 1MB
	// DeafultSampleRate is the default websocket sample rate (samples per second).
	DefaultSampleRate = 10.0
)

var (
	DefaultCertPool = tls_util.NewMemoryCertPool()
)

type HandleOptions struct {
	service string
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	dialTLS func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error)
	// upstreamTLSConn is the one upstream connection of a terminated TLS connection.
	upstreamTLSConn *tls.Conn
	// upstreamH2 is the HTTP/2 client connection on upstreamTLSConn, when the client negotiated HTTP/2.
	upstreamH2 *h2Upstream
	// upstreamReader reads upstreamTLSConn, when the sniffer has read ahead there.
	upstreamReader io.Reader

	bypass         bypass.Bypass
	recorderObject *xrecorder.HandlerRecorderObject
	log            logger.Logger
}

type HandleOption func(opts *HandleOptions)

func WithService(service string) HandleOption {
	return func(opts *HandleOptions) {
		opts.service = service
	}
}

func WithDial(dial func(ctx context.Context, network, address string) (net.Conn, error)) HandleOption {
	return func(opts *HandleOptions) {
		opts.dial = dial
	}
}

func WithDialTLS(dialTLS func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error)) HandleOption {
	return func(opts *HandleOptions) {
		opts.dialTLS = dialTLS
	}
}

func withUpstreamTLSConn(conn *tls.Conn) HandleOption {
	return func(opts *HandleOptions) {
		opts.upstreamTLSConn = conn
	}
}

func withUpstreamH2(upstream *h2Upstream) HandleOption {
	return func(opts *HandleOptions) {
		opts.upstreamH2 = upstream
	}
}

func WithBypass(bypass bypass.Bypass) HandleOption {
	return func(opts *HandleOptions) {
		opts.bypass = bypass
	}
}

func WithRecorderObject(ro *xrecorder.HandlerRecorderObject) HandleOption {
	return func(opts *HandleOptions) {
		opts.recorderObject = ro
	}
}

func WithLog(log logger.Logger) HandleOption {
	return func(opts *HandleOptions) {
		opts.log = log
	}
}

type Sniffer struct {
	Websocket           bool
	WebsocketSampleRate float64

	Recorder        recorder.Recorder
	RecorderOptions *recorder.Options

	// MITM TLS termination
	Certificate        *x509.Certificate
	PrivateKey         crypto.PrivateKey
	NegotiatedProtocol string
	CertPool           tls_util.CertPool
	MitmBypass         bypass.Bypass

	ReadTimeout time.Duration
}

func (h *Sniffer) HandleHTTP(ctx context.Context, network string, conn net.Conn, opts ...HandleOption) error {
	var ho HandleOptions
	for _, opt := range opts {
		opt(&ho)
	}

	if h.ReadTimeout <= 0 {
		h.ReadTimeout = DefaultReadTimeout
	}

	pStats := xstats.Stats{}
	conn = stats_wrapper.WrapConn(conn, &pStats)

	client := newWaitingReader(conn)
	var upstream *waitingReader
	if ho.upstreamTLSConn != nil && ho.upstreamH2 == nil {
		upstream = newWaitingReader(ho.upstreamTLSConn)
		if !waitForNextRequest(conn, client, upstream) {
			return io.EOF // the same as for a client that closes without a request
		}
	}
	req, err := readRequest(client.buffered)
	if err != nil {
		return err
	}

	log := ho.log

	ro := ho.recorderObject
	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   req.Host,
		Proto:  req.Proto,
		Scheme: req.URL.Scheme,
		Method: req.Method,
		URI:    req.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: req.ContentLength,
			Header:        req.Header.Clone(),
		},
	}

	if clientIP := xhttp.GetClientIP(req); clientIP != nil {
		ro.ClientIP = clientIP.String()
		ctx = xctx.ContextWithSrcAddr(ctx, &net.TCPAddr{IP: clientIP})
	}

	// http/2
	if req.Method == "PRI" && len(req.Header) == 0 && req.URL.Path == "*" && req.Proto == "HTTP/2.0" {
		ho.upstreamReader = upstream
		return h.serveH2(ctx, network, xnet.NewReadWriteConn(client, conn, conn), &ho)
	}

	// A request read from a terminated TLS connection goes to port 443.
	defaultPort := "80"
	isDecryptedTLS := ho.upstreamTLSConn != nil
	if isDecryptedTLS {
		defaultPort = "443"
	}
	host := req.Host
	if host != "" {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), defaultPort)
		}
		ro.Host = host

		log = log.WithFields(map[string]any{
			"host": host,
		})

		if ho.bypass != nil && ho.bypass.Contains(ctx, network, host, bypass.WithService(ho.service)) {
			return xbypass.ErrBypass
		}
	}

	dial := ho.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	cc, err := dial(ctx, network, host)
	if err != nil {
		return err
	}
	defer cc.Close()

	log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})

	ro.SrcAddr = cc.LocalAddr().String()
	ro.DstAddr = cc.RemoteAddr().String()
	ro.Time = time.Time{}

	// One reader for the whole connection: what it has read ahead belongs to the next answer.
	if upstream == nil {
		upstream = newWaitingReader(cc)
	}
	connections := &http1Connections{conn: conn, client: client, cc: cc, upstream: upstream, stats: &pStats}
	for {
		if log.IsLevelEnabled(logger.TraceLevel) {
			dump, _ := httputil.DumpRequest(req, false)
			log.Trace(string(dump))
		}

		if shouldClose, err := h.httpRoundTrip(ctx, connections, req, ro, log); err != nil || shouldClose {
			if err == nil && connections.isStillSending {
				connections.closeWithoutReset()
			}
			return err
		}
		if !waitForNextRequest(conn, client, upstream) {
			return nil
		}
		if req, err = readRequest(client.buffered); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

func (h *Sniffer) serveH2(ctx context.Context, network string, conn net.Conn, ho *HandleOptions) error {
	const expectedBody = "SM\r\n\r\n"

	buf := make([]byte, len(expectedBody))
	n, err := io.ReadFull(conn, buf)
	if err != nil {
		return fmt.Errorf("h2: error reading client preface: %s", err)
	}
	if string(buf[:n]) != expectedBody {
		return errors.New("h2: invalid client preface")
	}

	ro := ho.recorderObject
	log := ho.log

	ro.Time = time.Time{}

	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, nw, addr string, cfg *tls.Config) (net.Conn, error) {
			if dial := ho.dialTLS; dial != nil {
				return dial(ctx, network, addr, cfg)
			}

			cc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}

			log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
			ro.SrcAddr = cc.LocalAddr().String()
			ro.DstAddr = cc.RemoteAddr().String()

			cc = tls.Client(cc, cfg)
			return cc, nil
		},
	}
	defer tr.CloseIdleConnections()

	var transport http.RoundTripper = tr
	server := &http2.Server{}
	httpServer := &http.Server{}
	if ho.upstreamTLSConn != nil {
		// A terminated TLS connection has exactly one upstream connection: run one HTTP/2 client connection on it,
		// without the transport's pool, which would dial a second one.
		upstream := ho.upstreamH2
		if upstream == nil {
			// The client speaks HTTP/2 without having negotiated it.
			if upstream, err = newH2UpstreamConn(ho.upstreamTLSConn, ho.upstreamReader); err != nil {
				return fmt.Errorf("h2: upstream connection: %w", err)
			}
			defer upstream.Close()
		}
		transport = upstream

		// Accept no more parallel streams than the upstream allows (100 at Fastly and Akamai): the client keeps
		// the others, and can send them on a new connection after a GOAWAY. Requests that wait here cannot move.
		server.MaxConcurrentStreams = 100

		// When the server ends the upstream connection, send GOAWAY to the client: running requests finish, and the
		// client opens a new connection, with a new upstream connection, for the next one.
		if err := http2.ConfigureServer(httpServer, server); err != nil {
			return fmt.Errorf("h2: server: %w", err)
		}
		if !upstream.setOnEnd(func() { httpServer.Shutdown(context.Background()) }) {
			return nil // ended already: the caller closes the client's connection
		}
	}
	clientConn := newResetCodeConn(conn)
	server.ServeConn(clientConn, &http2.ServeConnOpts{
		Context:          ctx,
		BaseConfig:       httpServer,
		SawClientPreface: true,
		Handler: &h2Handler{
			transport:       transport,
			clientConn:      clientConn,
			recorder:        h.Recorder,
			recorderOptions: h.RecorderOptions,
			recorderObject:  ro,
			log:             log,
		},
	})
	return nil
}

// http1Connections is a client's connection and its server's connection.
type http1Connections struct {
	conn     net.Conn
	client   *waitingReader // reads conn
	cc       net.Conn
	upstream *waitingReader // reads cc
	stats    stats.Stats    // of conn

	// The answer ended the connection before the client had sent its whole request.
	isStillSending bool

	// The bytes that earlier rows have counted.
	recordedInput, recordedOutput uint64
}

// httpRoundTrip sends the request in the background and passes on the answer as it comes: a server can answer before
// the request body ends.
func (h *Sniffer) httpRoundTrip(ctx context.Context, c *http1Connections, req *http.Request, ro *xrecorder.HandlerRecorderObject, log logger.Logger) (shouldClose bool, err error) {
	shouldClose = true
	sent := make(chan struct{}) // closed when the whole request is sent, or when that failed
	var sendErr error
	var inputWhenSent uint64
	countAllInput := false

	ro2 := &xrecorder.HandlerRecorderObject{}
	*ro2 = *ro
	ro = ro2

	ro.Time = time.Now()
	log.Infof("%s <-> %s", ro.RemoteAddr, req.Host)
	defer func() {
		if err != nil {
			ro.Err = err.Error()
		}
		totalInput, totalOutput := c.stats.Get(stats.KindInputBytes), c.stats.Get(stats.KindOutputBytes)
		if !countAllInput && isClosed(sent) {
			totalInput = inputWhenSent
		}
		ro.InputBytes, ro.OutputBytes = totalInput-c.recordedInput, totalOutput-c.recordedOutput
		c.recordedInput, c.recordedOutput = totalInput, totalOutput
		ro.Duration = time.Since(ro.Time)
		if err := ro.Record(ctx, h.Recorder); err != nil {
			log.Errorf("record: %v", err)
		}

		log.WithFields(map[string]any{
			"duration":    time.Since(ro.Time),
			"inputBytes":  ro.InputBytes,
			"outputBytes": ro.OutputBytes,
		}).Infof("%s >-< %s", ro.RemoteAddr, req.Host)
	}()

	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   req.Host,
		Proto:  req.Proto,
		Scheme: req.URL.Scheme,
		Method: req.Method,
		URI:    req.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: req.ContentLength,
			Header:        req.Header.Clone(),
		},
	}

	// HTTP/1.0
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		if strings.ToLower(req.Header.Get("Connection")) == "keep-alive" {
			req.Header.Del("Connection")
		} else {
			req.Header.Set("Connection", "close")
		}
	}

	if opts := h.RecorderOptions; opts != nil && opts.HTTPBody && req.Body != nil && req.Body != http.NoBody {
		bodySize := opts.MaxBodySize
		if bodySize <= 0 {
			bodySize = DefaultBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}
		reqBody := xhttp.NewBody(req.Body, bodySize)
		req.Body = reqBody
		defer func() {
			ro.HTTP.Request.Body = reqBody.Content()
			ro.HTTP.Request.ContentLength = reqBody.Length()
		}()
	}

	c.client.watchAfter(func() error {
		sendErr = writeRequest(c.cc, req, c.client)
		inputWhenSent = c.stats.Get(stats.KindInputBytes)
		close(sent)
		return sendErr
	}, func() {
		// The client has gone or has only stopped sending, or the server takes no more. An answer can still come.
		c.cc.SetReadDeadline(time.Now().Add(halfCloseTimeout))
	})

	c.upstream.waitUntilReady()
	var resp *http.Response
	for {
		resp, err = http.ReadResponse(c.upstream.buffered, req)
		if err != nil {
			err = fmt.Errorf("read response: %v", err)
			if isClosed(sent) && sendErr != nil {
				err = sendErr
			}
			return
		}
		isInterim := resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols
		if !isInterim {
			break
		}
		if err = writeInterimResponse(c.conn, resp); err != nil {
			err = fmt.Errorf("write response: %w", err)
			return
		}
	}
	defer resp.Body.Close()

	ro.HTTP.StatusCode = resp.StatusCode
	ro.HTTP.Response.Header = resp.Header
	ro.HTTP.Response.ContentLength = resp.ContentLength

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpResponse(resp, false)
		log.Trace(string(dump))
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The server's first message can be in the reader already.
		countAllInput = true
		h.handleUpgradeResponse(ctx, xio.NewReadWriteCloser(c.client, c.conn, c.conn), xnet.NewReadWriteConn(c.upstream, c.cc, c.cc), req, resp, ro, log)
		return
	}

	// HTTP/1.0
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		if !resp.Close {
			resp.Header.Set("Connection", "keep-alive")
		}
		resp.ProtoMajor = req.ProtoMajor
		resp.ProtoMinor = req.ProtoMinor
	}

	var respBody *xhttp.Body
	if opts := h.RecorderOptions; opts != nil && opts.HTTPBody {
		bodySize := opts.MaxBodySize
		if bodySize <= 0 {
			bodySize = DefaultBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}
		respBody = xhttp.NewBody(resp.Body, bodySize)
		resp.Body = respBody
	}

	err = resp.Write(c.conn)

	if respBody != nil {
		ro.HTTP.Response.Body = respBody.Content()
		ro.HTTP.Response.ContentLength = respBody.Length()
	}

	if err != nil {
		err = fmt.Errorf("write response: %w", err)
		return
	}

	if resp.Close { // true too for an answer that ends with the connection
		c.isStillSending = !isClosed(sent) || sendErr != nil
		return
	}
	if !isClosed(sent) {
		select {
		case <-sent: // the client has sent the rest
		case <-c.upstream.watch(): // the server has ended the connection
			return
		}
	}
	return sendErr != nil, nil
}

// writeInterimResponse writes a 1xx answer, such as 100 Continue or 103 Early Hints. The final answer comes after it.
// Response.Write is not for these: it adds a Content-Length.
func writeInterimResponse(w io.Writer, resp *http.Response) error {
	var head bytes.Buffer
	fmt.Fprintf(&head, "%s %s\r\n", resp.Proto, resp.Status)
	resp.Header.Write(&head)
	head.WriteString("\r\n")
	_, err := w.Write(head.Bytes())
	return err
}

func isClosed(channel <-chan struct{}) bool {
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

func upgradeType(h http.Header) string {
	if !httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		return ""
	}
	return h.Get("Upgrade")
}

func (h *Sniffer) handleUpgradeResponse(ctx context.Context, rw, cc io.ReadWriteCloser, req *http.Request, res *http.Response, ro *xrecorder.HandlerRecorderObject, log logger.Logger) error {
	reqUpType := upgradeType(req.Header)
	resUpType := upgradeType(res.Header)
	if !strings.EqualFold(reqUpType, resUpType) {
		return fmt.Errorf("backend tried to switch protocol %q when %q was requested", resUpType, reqUpType)
	}

	res.Body = nil
	if err := res.Write(rw); err != nil {
		return fmt.Errorf("response write: %v", err)
	}

	if reqUpType == "websocket" && h.Websocket {
		return h.sniffingWebsocketFrame(ctx, rw, cc, ro, log)
	}

	// return xnet.Transport(rw, cc)
	return xnet.Pipe(ctx, rw, cc)
}

func (h *Sniffer) sniffingWebsocketFrame(ctx context.Context, rw, cc io.ReadWriter, ro *xrecorder.HandlerRecorderObject, log logger.Logger) error {
	errc := make(chan error, 1)

	sampleRate := h.WebsocketSampleRate
	if sampleRate == 0 {
		sampleRate = DefaultSampleRate
	}
	if sampleRate < 0 {
		sampleRate = math.MaxFloat64
	}

	go func(ro xrecorder.HandlerRecorderObject) {
		limiter := rate.NewLimiter(rate.Limit(sampleRate), int(sampleRate))

		buf := &bytes.Buffer{}
		for {
			start := time.Now()

			if err := h.copyWebsocketFrame(cc, rw, buf, "client", &ro); err != nil {
				errc <- err
				return
			}

			if limiter.Allow() {
				ro.Duration = time.Since(start)
				ro.Time = time.Now()
				if err := ro.Record(ctx, h.Recorder); err != nil {
					log.Errorf("record: %v", err)
				}
			}
		}
	}(*ro)

	go func(ro xrecorder.HandlerRecorderObject) {
		limiter := rate.NewLimiter(rate.Limit(sampleRate), int(sampleRate))

		buf := &bytes.Buffer{}
		for {
			start := time.Now()

			if err := h.copyWebsocketFrame(rw, cc, buf, "server", &ro); err != nil {
				errc <- err
				return
			}

			if limiter.Allow() {
				ro.Duration = time.Since(start)
				ro.Time = time.Now()
				if err := ro.Record(ctx, h.Recorder); err != nil {
					log.Errorf("record: %v", err)
				}
			}
		}
	}(*ro)

	<-errc
	return nil
}

func (h *Sniffer) copyWebsocketFrame(w io.Writer, r io.Reader, buf *bytes.Buffer, from string, ro *xrecorder.HandlerRecorderObject) (err error) {
	fr := ws_util.Frame{}
	if _, err = fr.ReadFrom(r); err != nil {
		return err
	}

	ws := &xrecorder.WebsocketRecorderObject{
		From:    from,
		Fin:     fr.Header.Fin,
		Rsv1:    fr.Header.Rsv1,
		Rsv2:    fr.Header.Rsv2,
		Rsv3:    fr.Header.Rsv3,
		OpCode:  int(fr.Header.OpCode),
		Masked:  fr.Header.Masked,
		MaskKey: fr.Header.MaskKey,
		Length:  fr.Header.PayloadLength,
	}
	if opts := h.RecorderOptions; opts != nil && opts.HTTPBody {
		bodySize := opts.MaxBodySize
		if bodySize <= 0 {
			bodySize = DefaultBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}

		buf.Reset()
		// Record what passes, and do not wait for the whole frame: a large or slow message must reach the other side
		// as it comes.
		fr.Data = io.TeeReader(fr.Data, &limitedWriter{buf, bodySize})
	}

	if _, err := fr.WriteTo(w); err != nil {
		return err
	}

	ws.Payload = buf.Bytes()
	ro.Websocket = ws
	length := uint64(fr.Header.Length()) + uint64(fr.Header.PayloadLength)
	if from == "client" {
		ro.InputBytes = length
		ro.OutputBytes = 0
	} else {
		ro.InputBytes = 0
		ro.OutputBytes = length
	}

	return nil
}

// limitedWriter keeps the first bytes in buf, and accepts the rest.
type limitedWriter struct {
	buf  *bytes.Buffer
	left int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	n, _ := w.buf.Write(p[:min(len(p), w.left)])
	w.left -= n
	return len(p), nil
}

func (h *Sniffer) HandleTLS(ctx context.Context, network string, conn net.Conn, opts ...HandleOption) error {
	var ho HandleOptions
	for _, opt := range opts {
		opt(&ho)
	}

	if h.ReadTimeout <= 0 {
		h.ReadTimeout = DefaultReadTimeout
	}

	buf := new(bytes.Buffer)
	clientHello, err := dissector.ParseClientHello(io.TeeReader(conn, buf))
	if err != nil {
		return err
	}

	log := ho.log

	ro := ho.recorderObject
	ro.TLS = &xrecorder.TLSRecorderObject{
		ServerName:  clientHello.ServerName,
		ClientHello: hex.EncodeToString(buf.Bytes()),
	}
	if len(clientHello.SupportedProtos) > 0 {
		ro.TLS.Proto = clientHello.SupportedProtos[0]
	}

	// ctx = xctx.ContextWithClientAddr(ctx, xctx.ClientAddr(ro.RemoteAddr))

	host := clientHello.ServerName
	if host != "" {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), "443")
		}
		ro.Host = host

		if ho.bypass != nil && ho.bypass.Contains(ctx, network, host, bypass.WithService(ho.service)) {
			return xbypass.ErrBypass
		}
	}

	dial := ho.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	cc, err := dial(ctx, network, host)
	if err != nil {
		return err
	}
	defer cc.Close()

	log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
	ro.SrcAddr = cc.LocalAddr().String()
	ro.DstAddr = cc.RemoteAddr().String()

	if h.Certificate != nil && h.PrivateKey != nil &&
		len(clientHello.SupportedProtos) > 0 && (clientHello.SupportedProtos[0] == "h2" || clientHello.SupportedProtos[0] == "http/1.1") {
		if host == "" {
			host = ro.Host
		}
		if h.MitmBypass == nil || !h.MitmBypass.Contains(ctx, network, host, bypass.WithService(ho.service)) {
			return h.terminateTLS(ctx, network, xnet.NewReadWriteConn(io.MultiReader(buf, conn), conn, conn), cc, clientHello, &ho)
		}
	}

	if _, err := buf.WriteTo(cc); err != nil {
		return err
	}

	xio.SetReadDeadline(cc, time.Now().Add(h.ReadTimeout))
	serverHello, err := dissector.ParseServerHello(io.TeeReader(cc, buf))
	xio.SetReadDeadline(cc, time.Time{})

	if serverHello != nil {
		ro.TLS.CipherSuite = tls_util.CipherSuite(serverHello.CipherSuite).String()
		ro.TLS.CompressionMethod = serverHello.CompressionMethod
		if serverHello.Proto != "" {
			ro.TLS.Proto = serverHello.Proto
		}
		if serverHello.Version > 0 {
			ro.TLS.Version = tls_util.Version(serverHello.Version).String()
		}
	}

	if buf.Len() > 0 {
		ro.TLS.ServerHello = hex.EncodeToString(buf.Bytes())
	}

	if _, err := buf.WriteTo(conn); err != nil {
		return err
	}

	log.Infof("%s <-> %s", ro.RemoteAddr, ro.Host)
	// xnet.Transport(conn, cc)
	xnet.Pipe(ctx, conn, cc)
	log.WithFields(map[string]any{
		"duration": time.Since(ro.Time),
	}).Infof("%s >-< %s", ro.RemoteAddr, ro.Host)

	return err
}

func (h *Sniffer) terminateTLS(ctx context.Context, network string, conn, cc net.Conn, clientHello *dissector.ClientHelloInfo, ho *HandleOptions) error {
	ro := ho.recorderObject
	log := ho.log

	nextProtos := clientHello.SupportedProtos
	if h.NegotiatedProtocol != "" {
		nextProtos = []string{h.NegotiatedProtocol}
	}

	cfg := &tls.Config{
		ServerName:   clientHello.ServerName,
		NextProtos:   nextProtos,
		CipherSuites: clientHello.CipherSuites,
	}
	if cfg.ServerName == "" {
		cfg.InsecureSkipVerify = true
	}
	clientConn := tls.Client(cc, cfg)
	if err := clientConn.HandshakeContext(ctx); err != nil {
		return err
	}

	cs := clientConn.ConnectionState()
	ro.TLS.CipherSuite = tls_util.CipherSuite(cs.CipherSuite).String()
	ro.TLS.Proto = cs.NegotiatedProtocol
	ro.TLS.Version = tls_util.Version(cs.Version).String()

	host := cfg.ServerName
	if host == "" {
		if host = cs.PeerCertificates[0].Subject.CommonName; host == "" {
			host = ro.Host
		}
	}
	if h, _, _ := net.SplitHostPort(host); h != "" {
		host = h
	}

	negotiatedProtocol := cs.NegotiatedProtocol
	if h.NegotiatedProtocol != "" {
		negotiatedProtocol = h.NegotiatedProtocol
	}
	nextProtos = nil
	if negotiatedProtocol != "" {
		nextProtos = []string{negotiatedProtocol}
	}

	// cache the tls server handshake record.
	wb := &bytes.Buffer{}
	capture := &captureWriter{w: conn, buf: wb}
	conn = xnet.NewReadWriteConn(conn, capture, conn)

	serverConn := tls.Server(conn, &tls.Config{
		NextProtos: nextProtos,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certPool := h.CertPool
			if certPool == nil {
				certPool = DefaultCertPool
			}
			serverName := chi.ServerName
			if serverName == "" {
				serverName = host
			}
			cert, err := certPool.Get(serverName)
			if cert != nil {
				pool := x509.NewCertPool()
				pool.AddCert(h.Certificate)
				if _, err = cert.Verify(x509.VerifyOptions{
					DNSName: serverName,
					Roots:   pool,
				}); err != nil {
					log.Warnf("verify cached certificate for %s: %v", serverName, err)
					cert = nil
				}
			}
			if cert == nil {
				cert, err = tls_util.GenerateCertificate(serverName, 7*24*time.Hour, h.Certificate, h.PrivateKey)
				certPool.Put(serverName, cert)
			}
			if err != nil {
				return nil, err
			}

			return &tls.Certificate{
				Certificate: [][]byte{cert.Raw},
				PrivateKey:  h.PrivateKey,
			}, nil
		},
	})
	err := serverConn.HandshakeContext(ctx)
	// conn stays in use: without the stop, wb keeps every byte sent to the client until the connection closes.
	capture.Stop()
	if record, _ := dissector.ReadRecord(wb); record != nil {
		wb.Reset()
		record.WriteTo(wb)
		ro.TLS.ServerHello = hex.EncodeToString(wb.Bytes())
	}
	if err != nil {
		return err
	}

	opts := []HandleOption{
		WithDial(func(ctx context.Context, network, address string) (net.Conn, error) {
			return clientConn, nil
		}),
		withUpstreamTLSConn(clientConn),
		WithRecorderObject(ro),
		WithLog(log),
	}
	if negotiatedProtocol != "h2" {
		return h.HandleHTTP(ctx, network, serverConn, opts...)
	}

	// Start HTTP/2 with the server now, not at the client's first byte. A browser opens connections early, and
	// some servers close a connection that stays silent (www.google.com after 10 seconds).
	upstream, err := newH2UpstreamConn(clientConn, clientConn)
	if err != nil {
		return fmt.Errorf("h2: upstream connection: %w", err)
	}
	defer upstream.Close()

	// Until the client's first byte there is no HTTP/2 connection to end with GOAWAY: close the client's connection.
	var closedByServer atomic.Bool
	closeClient := func() {
		closedByServer.Store(true)
		serverConn.Close()
	}
	if !upstream.setOnEnd(closeClient) {
		return io.EOF
	}
	err = h.HandleHTTP(ctx, network, serverConn, append(opts, withUpstreamH2(upstream))...)
	if err != nil && closedByServer.Load() {
		return io.EOF // the row says the same as for a connection that the client closed without a request
	}
	return err
}

// captureWriter copies what it writes to w into buf until Stop is called.
type captureWriter struct {
	w   io.Writer
	buf *bytes.Buffer
}

func (c *captureWriter) Write(p []byte) (int, error) {
	if c.buf != nil {
		c.buf.Write(p)
	}
	return c.w.Write(p)
}

// Stop ends the copy and releases the buffer. It must not run at the same time as a Write.
func (c *captureWriter) Stop() {
	c.buf = nil
}

type h2Handler struct {
	transport       http.RoundTripper
	recorder        recorder.Recorder
	recorderOptions *recorder.Options
	recorderObject  *xrecorder.HandlerRecorderObject
	log             logger.Logger
	clientConn      *resetCodeConn
}

// resetStream ends the client's stream the way the server ended its own. It does not return.
func (h *h2Handler) resetStream(w http.ResponseWriter, err error) {
	if h.clientConn != nil {
		if stream := streamID(w); stream != 0 {
			h.clientConn.setCode(stream, resetCodeFor(err))
		}
	}
	panic(http.ErrAbortHandler)
}

func (h *h2Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := h.log

	ro := &xrecorder.HandlerRecorderObject{}
	*ro = *h.recorderObject
	ro.Time = time.Now()

	var err error
	log.Infof("%s <-> %s", ro.RemoteAddr, r.Host)
	defer func() {
		ro.Duration = time.Since(ro.Time)
		if err != nil {
			ro.Err = err.Error()
		}
		if err := ro.Record(r.Context(), h.recorder); err != nil {
			log.Errorf("record: %v", err)
		}

		log.WithFields(map[string]any{
			"duration": time.Since(ro.Time),
		}).Infof("%s >-< %s", ro.RemoteAddr, r.Host)
	}()

	if clientIP := xhttp.GetClientIP(r); clientIP != nil {
		ro.ClientIP = clientIP.String()
	}
	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   r.Host,
		Proto:  r.Proto,
		Scheme: "https",
		Method: r.Method,
		URI:    r.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: r.ContentLength,
			Header:        r.Header.Clone(),
		},
	}

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpRequest(r, false)
		log.Trace(string(dump))
	}

	url := r.URL
	url.Scheme = "https"
	url.Host = r.Host
	req := &http.Request{
		Method:        r.Method,
		URL:           url,
		Host:          r.Host,
		Header:        r.Header,
		Body:          r.Body,
		ContentLength: r.ContentLength,
		Trailer:       r.Trailer,
	}

	var reqBody *xhttp.Body
	if opts := h.recorderOptions; opts != nil && opts.HTTPBody {
		if req.Body != nil {
			bodySize := opts.MaxBodySize
			if bodySize <= 0 {
				bodySize = DefaultBodySize
			}
			if bodySize > MaxBodySize {
				bodySize = MaxBodySize
			}

			reqBody = xhttp.NewBody(req.Body, bodySize)
			req.Body = reqBody
		}
	}

	if reqBody != nil {
		defer func() { // at the end, not after RoundTrip: the client can still send while the answer comes
			ro.HTTP.Request.Body = reqBody.Content()
			ro.HTTP.Request.ContentLength = reqBody.Length()
		}()
	}

	resp, err := h.transport.RoundTrip(req.WithContext(r.Context()))
	if err != nil {
		log.Error(err)
		if upstream, ok := h.transport.(*h2Upstream); ok && !upstream.canTakeNewRequest() {
			// The server ended the upstream connection (GOAWAY), or it broke: send the client a GOAWAY now, so that
			// it opens a new connection, with a new upstream connection, for its next request.
			upstream.end()
		}
		h.resetStream(w, err)
		return
	}
	defer resp.Body.Close()

	ro.HTTP.StatusCode = resp.StatusCode
	ro.HTTP.Response.Header = resp.Header
	ro.HTTP.Response.ContentLength = resp.ContentLength

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpResponse(resp, false)
		log.Trace(string(dump))
	}

	h.setHeader(w, resp.Header)
	announcedTrailers := make(map[string]bool)
	for name := range resp.Trailer {
		announcedTrailers[name] = true
		w.Header().Add("Trailer", strings.ToLower(name))
	}
	hasNoBody := resp.ContentLength == 0
	if _, hasLength := resp.Header["Content-Length"]; hasNoBody && !hasLength {
		w.Header()["Content-Length"] = nil // or the HTTP/2 server adds "content-length: 0"
	}
	w.WriteHeader(resp.StatusCode)
	// The HTTP/2 server holds writes in a 4 KB buffer until it fills or the handler returns.
	// Flush the header and each body piece, so streamed responses (SSE) reach the client as they come.
	// Without a body, do not flush: the header must end the stream itself. A failed gRPC call needs that.
	fw := flushWriter{w}
	if !hasNoBody {
		fw.Flush()
	}

	var respBody *xhttp.Body
	if opts := h.recorderOptions; opts != nil && opts.HTTPBody {
		bodySize := opts.MaxBodySize
		if bodySize <= 0 {
			bodySize = DefaultBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}
		respBody = xhttp.NewBody(resp.Body, bodySize)
		resp.Body = respBody
	}

	// A stream reset or a dropped connection cuts the body short.
	if _, err = io.Copy(fw, resp.Body); err != nil {
		err = fmt.Errorf("write response: %w", err)
	} else {
		// The trailers are known only after the body. gRPC sends its status there, without announcing it.
		for name, values := range resp.Trailer {
			if !announcedTrailers[name] {
				name = http.TrailerPrefix + name
			}
			w.Header()[name] = values
		}
	}

	if respBody != nil {
		ro.HTTP.Response.Body = respBody.Content()
		ro.HTTP.Response.ContentLength = respBody.Length()
	}

	if err != nil {
		// A normal return would end the stream as a complete answer.
		h.resetStream(w, err)
	}
}

// flushWriter flushes the response after each write.
type flushWriter struct {
	w http.ResponseWriter
}

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	f.Flush()
	return n, err
}

func (f flushWriter) Flush() {
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
}

func (h *h2Handler) setHeader(w http.ResponseWriter, header http.Header) {
	for k, v := range header {
		for i := range v {
			w.Header().Add(k, v[i])
		}
	}
}
