//go:build go1.25

package comparison

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// http2Connection is one raw HTTP/2 connection, for both sides.
type http2Connection struct {
	c       *tls.Conn
	framer  *http2.Framer
	mu      sync.Mutex
	encoded bytes.Buffer
	encoder *hpack.Encoder
}

func newHTTP2(c *tls.Conn) *http2Connection {
	h := &http2Connection{c: c, framer: http2.NewFramer(c, c)}
	h.encoder = hpack.NewEncoder(&h.encoded)
	h.framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	h.framer.MaxHeaderListSize = 1 << 20
	return h
}

// headers writes name, value pairs. A large block goes out as HEADERS + CONTINUATION.
func (h *http2Connection) headers(stream uint32, end bool, pairs ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.encoded.Reset()
	for i := 0; i < len(pairs); i += 2 {
		h.encoder.WriteField(hpack.HeaderField{Name: pairs[i], Value: pairs[i+1]})
	}
	block := h.encoded.Bytes()
	first := block[:min(len(block), 16000)]
	rest := block[len(first):]
	h.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: first, EndStream: end, EndHeaders: len(rest) == 0})
	for len(rest) > 0 {
		piece := rest[:min(len(rest), 16000)]
		rest = rest[len(piece):]
		h.framer.WriteContinuation(stream, len(rest) == 0, piece)
	}
}

func (h *http2Connection) data(stream uint32, end bool, body string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.framer.WriteData(stream, end, []byte(body))
}

func (h *http2Connection) do(write func(f *http2.Framer)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	write(h.framer)
}

// housekeeping answers SETTINGS and PING, and gives back the flow-control window for DATA.
func (h *http2Connection) housekeeping(frame http2.Frame) {
	switch f := frame.(type) {
	case *http2.SettingsFrame:
		if !f.IsAck() {
			h.do(func(w *http2.Framer) { w.WriteSettingsAck() })
		}
	case *http2.PingFrame:
		if !f.IsAck() {
			h.do(func(w *http2.Framer) { w.WritePing(true, f.Data) })
		}
	case *http2.DataFrame:
		if n := uint32(len(f.Data())); n > 0 {
			h.do(func(w *http2.Framer) { w.WriteWindowUpdate(0, n); w.WriteWindowUpdate(f.StreamID, n) })
		}
	}
}

// ---- server

type http2Request struct {
	id       uint32
	fields   string // sorted, one line
	body     chan string
	finished chan struct{} // the request has ended
	all      strings.Builder
	trailers string
}

func fieldList(f *http2.MetaHeadersFrame) string {
	var out []string
	for _, field := range f.Fields {
		out = append(out, field.Name+"="+shorten(field.Value))
	}
	return strings.Join(sorted(out), " ")
}

func serveHTTP2(conn *tls.Conn, raw *connection, testCase string) {
	h := newHTTP2(conn)
	preface := make([]byte, len(http2.ClientPreface))
	if testCase == "h2-silent-close" {
		go func() { time.Sleep(2 * time.Second); conn.Close() }()
	}
	for n := 0; n < len(preface); {
		k, err := conn.Read(preface[n:])
		if err != nil {
			return
		}
		n += k
	}
	h.do(func(w *http2.Framer) {
		if testCase == "h2-one-stream" {
			w.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
		} else {
			w.WriteSettings()
		}
	})
	if testCase == "h2-ping" {
		h.do(func(w *http2.Framer) { w.WritePing(false, [8]byte{1}) })
	}
	requests := map[uint32]*http2Request{}
	count := 0
	for {
		frame, err := h.framer.ReadFrame()
		if err != nil {
			return
		}
		h.housekeeping(frame)
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			request := requests[f.StreamID]
			if request == nil {
				request = &http2Request{id: f.StreamID, fields: fieldList(f), body: make(chan string, 100), finished: make(chan struct{})}
				requests[f.StreamID] = request
				count++
				go answerHTTP2(h, raw, testCase, request, count)
			} else {
				request.trailers = fieldList(f)
			}
			if f.StreamEnded() {
				close(request.finished)
			}
		case *http2.DataFrame:
			request := requests[f.StreamID]
			request.all.Write(f.Data())
			if testCase == "h2-both-ways" {
				request.body <- string(f.Data())
			}
			if f.StreamEnded() {
				close(request.finished)
			}
		}
	}
}

func answerHTTP2(h *http2Connection, raw *connection, testCase string, r *http2Request, count int) {
	ok := func() {
		h.headers(r.id, false, ":status", "200", "content-length", "2")
		h.data(r.id, true, "ok")
	}
	rst := func(code http2.ErrCode) { h.do(func(w *http2.Framer) { w.WriteRSTStream(r.id, code) }) }
	goaway := func(last uint32, code http2.ErrCode) {
		h.do(func(w *http2.Framer) { w.WriteGoAway(last, code, nil) })
	}
	reset := raw.Reset
	switch testCase { // answers that do not wait for the request's end
	case "h2-both-ways":
		h.headers(r.id, false, ":status", "200")
		for range 2 {
			h.data(r.id, false, "echo "+<-r.body)
		}
		<-r.finished
		h.data(r.id, true, "")
		return
	case "h2-early-413":
		time.Sleep(time.Second) // after the first part of the body, so the order of the frames is fixed
		h.headers(r.id, true, ":status", "413")
		rst(http2.ErrCodeNo)
		return
	}
	<-r.finished
	if count > 1 && testCase != "h2-refused" {
		ok()
		return
	}
	switch testCase {
	case "h2-echo", "h2-no-user-agent", "h2-request-trailers":
		h.headers(r.id, false, ":status", "200")
		h.data(r.id, true, r.fields+" body="+r.all.String()+" trailers="+r.trailers)
	case "h2-trailers":
		h.headers(r.id, false, ":status", "200", "content-type", "application/grpc")
		h.data(r.id, false, "message")
		h.headers(r.id, true, "grpc-status", "0", "grpc-message", "fine")
	case "h2-trailers-announced":
		h.headers(r.id, false, ":status", "200", "content-type", "application/grpc", "trailer", "grpc-status")
		h.data(r.id, false, "message")
		h.headers(r.id, true, "grpc-status", "0")
	case "h2-trailers-only":
		h.headers(r.id, true, ":status", "200", "content-type", "application/grpc", "grpc-status", "5")
	case "h2-cut-body":
		h.headers(r.id, false, ":status", "200")
		h.data(r.id, false, "half")
		time.Sleep(time.Second)
		reset()
	case "h2-cut-body-length":
		h.headers(r.id, false, ":status", "200", "content-length", "1000")
		h.data(r.id, false, "half")
		time.Sleep(time.Second)
		reset()
	case "h2-reset-body":
		h.headers(r.id, false, ":status", "200")
		h.data(r.id, false, "half")
		time.Sleep(time.Second)
		rst(http2.ErrCodeInternal)
	case "h2-reset":
		rst(http2.ErrCodeInternal)
	case "h2-refused":
		rst(http2.ErrCodeRefusedStream)
	case "h2-needs-h1":
		rst(http2.ErrCodeHTTP11Required)
	case "h2-no-answer-close":
		h.c.Close()
	case "h2-goaway-refuses":
		goaway(0, http2.ErrCodeNo)
		time.Sleep(time.Second)
		h.c.Close()
	case "h2-goaway-after":
		ok()
		goaway(r.id, http2.ErrCodeNo)
		time.Sleep(time.Second)
		h.c.Close()
	case "h2-goaway-running":
		h.headers(r.id, false, ":status", "200")
		goaway(r.id, http2.ErrCodeNo)
		time.Sleep(2 * time.Second)
		h.data(r.id, true, "late")
	case "h2-idle-close":
		ok()
		time.Sleep(2 * time.Second)
		h.c.Close()
	case "h2-early-hints":
		h.headers(r.id, false, ":status", "103", "link", "</a.css>; rel=preload")
		time.Sleep(time.Second)
		ok()
	case "h2-gzip":
		h.headers(r.id, false, ":status", "200", "content-encoding", "gzip")
		h.data(r.id, true, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\xcb\xcf\x06\x00\x47\xdd\xdc\x79\x02\x00\x00\x00")
	case "h2-bare-answer":
		h.headers(r.id, false, ":status", "200")
		h.data(r.id, true, "<html>hi")
	case "h2-head":
		h.headers(r.id, true, ":status", "200", "content-length", "1234")
	case "h2-204":
		h.headers(r.id, true, ":status", "204")
	case "h2-304":
		h.headers(r.id, true, ":status", "304", "etag", "\"a\"")
	case "h2-large-headers":
		h.headers(r.id, false, ":status", "200", "x-big", strings.Repeat("x", 100_000))
		h.data(r.id, true, "ok")
	case "h2-stream":
		h.headers(r.id, false, ":status", "200", "content-type", "text/event-stream")
		for range 3 {
			time.Sleep(time.Second)
			h.data(r.id, false, "tick")
		}
		h.data(r.id, true, "")
	case "h2-slow-answer":
		time.Sleep(130 * time.Second)
		ok()
	case "h2-stalled-body":
		h.headers(r.id, false, ":status", "200", "content-length", "10")
		h.data(r.id, false, "hello")
		time.Sleep(130 * time.Second)
		h.data(r.id, true, "world")
	default: // h2-two-requests, h2-idle-130s, h2-one-stream, h2-ping, h2-post
		ok()
	}
}

// ---- app

type http2App struct {
	*http2Connection
	name    string
	start   time.Time
	events  []string // "stream event"
	open    map[uint32]*strings.Builder
	eventMu sync.Mutex
	nextID  uint32
	done    chan struct{}
	state   string
}

func openHTTP2(network *network, name string) (*http2App, error) {
	c, err := network.openTLS("h2", "http/1.1")
	if err != nil {
		return nil, err
	}
	app := &http2App{http2Connection: newHTTP2(c), name: name, start: time.Now(), open: map[uint32]*strings.Builder{}, nextID: 1, done: make(chan struct{}), state: "open"}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		return nil, fmt.Errorf("negotiated %q", p)
	}
	return app, nil
}

func (app *http2App) begin() {
	c := app.c
	c.Write([]byte(http2.ClientPreface))
	app.do(func(w *http2.Framer) { w.WriteSettings(http2.Setting{ID: http2.SettingEnablePush, Val: 0}) })
	go func() {
		for {
			frame, err := app.framer.ReadFrame()
			if err != nil {
				app.eventMu.Lock()
				app.state = describeEnd(err) + "@" + secondsSince(app.start)
				app.eventMu.Unlock()
				close(app.done)
				return
			}
			app.housekeeping(frame)
			app.eventMu.Lock()
			id := frame.Header().StreamID
			line := app.open[id]
			if line == nil {
				line = &strings.Builder{}
				app.open[id] = line
			}
			switch f := frame.(type) {
			case *http2.MetaHeadersFrame:
				fmt.Fprintf(line, "{%s}", fieldList(f))
				if f.StreamEnded() {
					line.WriteString(" END-IN-HEADERS") // gRPC tells this from an end in a DATA frame
				}
			case *http2.DataFrame:
				line.WriteString(string(f.Data()))
				if f.StreamEnded() {
					line.WriteString(" END")
				}
			case *http2.RSTStreamFrame:
				fmt.Fprintf(line, " RST(%v)", f.ErrCode)
			case *http2.GoAwayFrame:
				fmt.Fprintf(line, " GOAWAY(%v)", f.ErrCode)
			}
			app.eventMu.Unlock()
		}
	}()
}

func (app *http2App) read(d time.Duration) string {
	wait(app.done, d)
	app.eventMu.Lock()
	defer app.eventMu.Unlock()
	var out []string
	for id := uint32(0); id < app.nextID; id++ {
		if line := app.open[id]; line != nil && line.Len() > 0 {
			out = append(out, fmt.Sprintf("s%d:%q", id, shorten(line.String())))
			line.Reset()
		}
	}
	if out == nil {
		out = []string{"nothing"}
	}
	return strings.Join(out, " ") + " [" + app.state + "]"
}

func (app *http2App) request(method string, end bool, extra ...string) uint32 {
	id := app.nextID
	app.nextID += 2
	app.headers(id, end, append([]string{":method", method, ":scheme", "https", ":authority", app.name + ".test", ":path", "/"}, extra...)...)
	return id
}

func (app *http2App) get() { app.request("GET", true, "user-agent", "app/1") }

func http2Cases() []testCase {
	var cases []testCase
	add := func(name string, run func(app *http2App) string) {
		cases = append(cases, testCase{name, func(network *network) string {
			app, err := openHTTP2(network, name)
			if err != nil {
				return "no connection: " + describeEnd(err)
			}
			defer app.c.Close()
			if name != "h2-silent-close" {
				app.begin()
			}
			return run(app)
		}})
	}
	twice := func(d time.Duration) func(app *http2App) string {
		return func(app *http2App) string {
			app.get()
			first := app.read(d)
			app.get()
			return first + " THEN " + app.read(2*time.Second)
		}
	}
	for _, name := range []string{"h2-two-requests", "h2-trailers", "h2-trailers-announced", "h2-trailers-only", "h2-cut-body", "h2-cut-body-length",
		"h2-reset-body", "h2-reset", "h2-refused", "h2-needs-h1", "h2-no-answer-close", "h2-goaway-refuses", "h2-goaway-after", "h2-goaway-running",
		"h2-early-hints", "h2-gzip", "h2-bare-answer", "h2-204", "h2-304", "h2-large-headers", "h2-ping"} {
		add(name, twice(3*time.Second))
	}
	add("h2-idle-close", twice(4*time.Second))
	add("h2-idle-130s", twice(130*time.Second))
	add("h2-slow-answer", twice(133*time.Second))
	add("h2-stalled-body", twice(133*time.Second))
	add("h2-silent-close", func(app *http2App) string {
		wait(app.done, 4*time.Second)
		app.begin()
		app.get()
		return "after 4 s of silence: " + app.read(2*time.Second)
	})
	add("h2-stream", func(app *http2App) string {
		app.get()
		var out []string
		for range 4 {
			out = append(out, app.read(1100*time.Millisecond))
		}
		return strings.Join(out, " ")
	})
	add("h2-one-stream", func(app *http2App) string {
		wait(app.done, 500*time.Millisecond)
		app.get()
		app.read(time.Second)
		app.get()
		return app.read(2 * time.Second)
	})
	add("h2-head", func(app *http2App) string {
		app.request("HEAD", true, "user-agent", "app/1")
		return app.read(time.Second)
	})
	add("h2-no-user-agent", func(app *http2App) string { app.request("GET", true); return app.read(time.Second) })
	add("h2-echo", func(app *http2App) string {
		id := app.request("POST", false, "user-agent", "app/1", "content-length", "4", "cookie", "a=1", "cookie", "b=2", "te", "trailers", "x-custom", "1")
		app.data(id, true, "body")
		return app.read(time.Second)
	})
	add("h2-request-trailers", func(app *http2App) string {
		id := app.request("POST", false, "user-agent", "app/1", "trailer", "x-sum")
		app.data(id, false, "body")
		app.headers(id, true, "x-sum", "abc")
		return app.read(time.Second)
	})
	add("h2-both-ways", func(app *http2App) string {
		id := app.request("POST", false, "user-agent", "app/1")
		app.data(id, false, "one")
		first := app.read(time.Second)
		app.data(id, false, "two")
		second := app.read(time.Second)
		app.data(id, true, "")
		return first + " " + second + " " + app.read(time.Second)
	})
	add("h2-early-413", func(app *http2App) string {
		id := app.request("POST", false, "user-agent", "app/1", "content-length", "100000")
		app.data(id, false, strings.Repeat("x", 10_000))
		return app.read(3 * time.Second)
	})
	return cases
}
