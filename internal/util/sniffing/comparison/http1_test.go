//go:build go1.25

package comparison

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- server

const ok2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// readRequest reads one request as raw bytes: head and body.
func readRequest(reader *bufio.Reader) (head, body string, err error) {
	head, err = readHead(reader)
	if err != nil {
		return head, "", err
	}
	body, err = readBody(reader, head)
	return head, body, err
}

func readHead(reader *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		line, err := reader.ReadString('\n')
		b.WriteString(line)
		if err != nil {
			return b.String(), err
		}
		if line == "\r\n" {
			return b.String(), nil
		}
	}
}

var lengthPattern = regexp.MustCompile(`(?i)\r\ncontent-length: *(\d+)`)

func readBody(reader *bufio.Reader, head string) (string, error) {
	if m := lengthPattern.FindStringSubmatch(head); m != nil {
		n, _ := strconv.Atoi(m[1])
		b := make([]byte, n)
		n, err := io.ReadFull(reader, b)
		return string(b[:n]), err
	}
	if strings.Contains(strings.ToLower(head), "transfer-encoding: chunked") {
		var b strings.Builder
		for {
			line, err := reader.ReadString('\n')
			b.WriteString(line)
			if err != nil || line == "\r\n" {
				return b.String(), err
			}
		}
	}
	return "", nil
}

func respond(status, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
}

func serveHTTP1(conn *tls.Conn, raw *connection, testCase string) {
	reader := bufio.NewReader(conn)
	send := func(s string) { io.WriteString(conn, s) }
	next := func() bool { _, _, err := readRequest(reader); return err == nil }
	normal := func() {
		for next() {
			send(ok2)
		}
	}
	reset := raw.Reset
	if testCase == "silent-close" {
		time.Sleep(2 * time.Second)
		conn.Close()
		return
	}
	if testCase == "silent-close-tcp" {
		time.Sleep(2 * time.Second)
		return
	}
	if testCase == "expect-ok" || testCase == "expect-refused" || testCase == "early-413" || testCase == "answer-before-body-end" || testCase == "body-in-parts" {
		head, err := readHead(reader)
		if err != nil {
			return
		}
		switch testCase {
		case "expect-ok":
			send("HTTP/1.1 100 Continue\r\n\r\n")
			body, _ := readBody(reader, head)
			send(respond("200 OK", "got "+body))
		case "expect-refused":
			send("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			time.Sleep(time.Second)
			conn.Close()
			return
		case "early-413":
			send("HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			conn.CloseWrite()
			time.Sleep(500 * time.Millisecond)
			return
		case "body-in-parts": // the answer needs only the first part
			part := make([]byte, 2)
			io.ReadFull(reader, part)
			send(respond("200 OK", "got "+string(part)))
			io.ReadFull(reader, part)
		case "answer-before-body-end":
			send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly")
			readBody(reader, head)
		}
		normal()
		return
	}
	head, body, err := readRequest(reader)
	if err != nil {
		return
	}
	switch testCase {
	case "url-percent", "url-pipe", "url-braces", "url-quote", "url-utf8", "echo", "odd-url", "delete-body", "tls-client-cert-asked", "no-user-agent", "post-empty":
		send(respond("200 OK", head+body))
	case "idle-close":
		send(ok2)
		time.Sleep(2 * time.Second)
		conn.Close()
		return
	case "idle-408":
		send(ok2)
		time.Sleep(2 * time.Second)
		send("HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		conn.Close()
		return
	case "app-leaves":
		time.Sleep(5 * time.Second)
		send(ok2)
	case "idle-close-tcp":
		send(ok2)
		time.Sleep(2 * time.Second)
		return
	case "chunked":
		send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	case "chunked-trailer":
		send("HTTP/1.1 200 OK\r\nTrailer: X-Sum\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: abc\r\n\r\n")
	case "cut-length":
		send("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhalf")
		time.Sleep(time.Second)
		return
	case "cut-chunked":
		send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n")
		time.Sleep(time.Second)
		return
	case "cut-head":
		send("HTTP/1.1 200 OK\r\nContent-Le")
		time.Sleep(time.Second)
		return
	case "no-answer-close":
		conn.Close()
		return
	case "no-answer-reset":
		reset()
		return
	case "until-close":
		send("HTTP/1.1 200 OK\r\n\r\nuntil close")
		time.Sleep(time.Second)
		conn.Close()
		return
	case "until-close-cut":
		send("HTTP/1.1 200 OK\r\n\r\nuntil close")
		time.Sleep(time.Second)
		reset()
		return
	case "until-close-stream", "chunked-stream":
		send("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n")
		if testCase == "chunked-stream" {
			send("Transfer-Encoding: chunked\r\n")
		}
		send("\r\n")
		for range 3 {
			time.Sleep(time.Second)
			if testCase == "chunked-stream" {
				send("4\r\ntick\r\n")
			} else {
				send("tick")
			}
		}
		if testCase == "chunked-stream" {
			send("0\r\n\r\n")
			time.Sleep(3 * time.Second)
		}
		conn.Close()
		return
	case "early-hints-together":
		send("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n" + ok2)
	case "early-hints-apart":
		send("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
		time.Sleep(time.Second)
		send(ok2)
	case "upgrade-first-message":
		send("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x05hello")
		time.Sleep(3 * time.Second)
		return
	case "early-hints-order":
		send("HTTP/1.1 103 Early Hints\r\n\r\n")
		time.Sleep(time.Second)
		send(respond("200 OK", "answer to "+strings.Fields(head)[1]))
		for {
			head, _, err := readRequest(reader)
			if err != nil {
				return
			}
			send(respond("200 OK", "answer to "+strings.Fields(head)[1]))
		}
	case "upgrade-first-message-apart": // its own TLS record, right after the 101
		send("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		send("\x81\x05hello")
		time.Sleep(3 * time.Second)
		return
	case "upgrade-other":
		send("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: chat\r\n\r\n")
		io.Copy(conn, reader)
		return
	case "websocket-cut", "websocket-close", "websocket-slow-frame", "websocket-idle":
		send("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		time.Sleep(time.Second)
		switch testCase {
		case "websocket-cut":
			send("\x81\x05hello")
			time.Sleep(time.Second)
			reset()
		case "websocket-close":
			send("\x88\x02\x03\xe8") // close frame, then the server waits for the app's answer
			b := make([]byte, 8)
			io.ReadFull(reader, b)
			conn.Close()
		case "websocket-slow-frame":
			send("\x81\x0ahello")
			time.Sleep(3 * time.Second)
			send("world")
			time.Sleep(time.Second)
		case "websocket-idle":
			time.Sleep(130 * time.Second)
			send("\x81\x05hello")
			time.Sleep(3 * time.Second)
		}
		return
	case "slow-answer":
		time.Sleep(130 * time.Second)
		send(ok2)
	case "stalled-body":
		send("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
		time.Sleep(130 * time.Second)
		send("world")
	case "lenient-newlines":
		send("HTTP/1.1 200 OK\nContent-Length: 2\n\nok")
	case "lenient-no-reason":
		send("HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok")
	case "lenient-header-name":
		send("HTTP/1.1 200 OK\r\nX Bad Name: 1\r\nContent-Length: 2\r\n\r\nok")
	case "lenient-header-no-colon":
		send("HTTP/1.1 200 OK\r\nnonsense line\r\nContent-Length: 2\r\n\r\nok")
	case "lenient-two-lengths":
		send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok")
	case "lenient-latin1":
		send("HTTP/1.1 200 OK\r\nX-Name: caf\xe9\r\nContent-Length: 2\r\n\r\nok")
	case "header-case-order":
		send("HTTP/1.1 200 OK\r\nx-lower: 1\r\nETag: \"a\"\r\nX-CamelID: 2\r\nContent-Length: 2\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nok")
	case "large-headers":
		send("HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("x", 100_000) + "\r\nContent-Length: 2\r\n\r\nok")
	case "head":
		send("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")
	case "status-204":
		send("HTTP/1.1 204 No Content\r\n\r\n")
	case "status-304":
		send("HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n")
	case "gzip":
		send("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x08\x00")
	case "http10-answer":
		send("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
		time.Sleep(time.Second)
		conn.Close()
		return
	case "connection-close-answer":
		send("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
		time.Sleep(2 * time.Second)
		conn.Close()
		return
	default: // two-requests, pipelined, post, app-half-close, tls-*, idle-130s
		send(ok2)
	}
	normal()
}

// ---- app

type http1App struct {
	conn  *tls.Conn
	start time.Time
	mu    sync.Mutex
	got   strings.Builder
	end   error
	endAt string
	done  chan struct{}
}

func openHTTP1(network *network, protocols ...string) (*http1App, error) {
	if len(protocols) == 0 {
		protocols = []string{"http/1.1"}
	}
	conn, err := network.openTLS(protocols...)
	if err != nil {
		return nil, err
	}
	app := &http1App{conn: conn, start: time.Now(), done: make(chan struct{})}
	go func() {
		b := make([]byte, 64*1024)
		for {
			n, err := conn.Read(b)
			app.mu.Lock()
			app.got.Write(b[:n])
			if err != nil {
				app.end, app.endAt = err, secondsSince(app.start)
				app.mu.Unlock()
				close(app.done)
				return
			}
			app.mu.Unlock()
		}
	}()
	return app, nil
}

// read waits d, or until the connection ends, and returns what came since the last read.
func (app *http1App) read(d time.Duration) string {
	wait(app.done, d)
	app.mu.Lock()
	defer app.mu.Unlock()
	got := app.got.String()
	app.got.Reset()
	state := "open"
	if app.end != nil {
		state = describeEnd(app.end) + "@" + app.endAt
	}
	return fmt.Sprintf("%s [%s]", normalize(got), state)
}

func (app *http1App) send(s string) string {
	if _, err := io.WriteString(app.conn, s); err != nil {
		return "write-failed "
	}
	return ""
}

// normalize sorts the header lines of each head and lowers their names, so only real differences stay.
var headPattern = regexp.MustCompile(`(?s)HTTP/1\.\d \d\d\d[^\r\n]*\r\n.*?\r\n\r\n`)

func normalize(got string) string {
	got = headPattern.ReplaceAllStringFunc(got, func(head string) string {
		lines := strings.Split(strings.TrimSuffix(head, "\r\n\r\n"), "\r\n")
		for i, line := range lines[1:] {
			if name, value, found := strings.Cut(line, ":"); found {
				lines[i+1] = strings.ToLower(name) + ":" + shorten(value)
			}
		}
		return strings.Join(append(lines[:1:1], sorted(lines[1:])...), " | ") + " || "
	})
	if got == "" {
		return "nothing"
	}
	return fmt.Sprintf("%q", shorten(got))
}

func request(method, path, name, extra, body string) string {
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s.test\r\nUser-Agent: app/1\r\n%s\r\n%s", method, path, name, extra, body)
}

func http1Cases() []testCase {
	var cases []testCase
	add := func(name string, run func(app *http1App, get string) string, protocols ...string) {
		cases = append(cases, testCase{name, func(network *network) string {
			app, err := openHTTP1(network, protocols...)
			if err != nil {
				return "no connection: " + describeEnd(err)
			}
			defer app.conn.Close()
			return run(app, request("GET", "/", name, "", ""))
		}})
	}
	// one request, then a second one on the same connection
	twice := func(app *http1App, get string) string {
		first := app.send(get) + app.read(3*time.Second)
		return first + " THEN " + app.send(get) + app.read(3*time.Second)
	}
	once := func(d time.Duration) func(*http1App, string) string {
		return func(app *http1App, get string) string { return app.send(get) + app.read(d) }
	}
	for _, name := range []string{"two-requests", "chunked", "chunked-trailer", "early-hints-together", "early-hints-apart",
		"status-204", "status-304", "gzip", "http10-answer", "connection-close-answer", "large-headers",
		"lenient-newlines", "lenient-no-reason", "lenient-header-name", "lenient-header-no-colon", "lenient-two-lengths", "lenient-latin1",
		"tls-client-cert-asked", "tls-12"} {
		add(name, twice)
	}
	add("tls-no-alpn", twice, "h2", "http/1.1")
	for _, name := range []string{"cut-length", "cut-chunked", "cut-head", "no-answer-close", "no-answer-reset", "until-close", "until-close-cut"} {
		add(name, once(5*time.Second))
	}
	// the app says nothing for 4 s; the server closes after 2 s
	for _, name := range []string{"silent-close", "silent-close-tcp"} {
		add(name, func(app *http1App, get string) string {
			return "silent: " + app.read(4*time.Second) + " THEN " + app.send(get) + app.read(2*time.Second)
		})
	}
	for _, name := range []string{"idle-close", "idle-close-tcp", "idle-408"} {
		add(name, func(app *http1App, get string) string {
			first := app.send(get) + app.read(time.Second)
			return first + " idle: " + app.read(4*time.Second) + " THEN " + app.send(get) + app.read(2*time.Second)
		})
	}
	for _, name := range []string{"until-close-stream", "chunked-stream"} {
		add(name, func(app *http1App, get string) string {
			out := app.send(get)
			for range 4 {
				out += app.read(1500*time.Millisecond) + " "
			}
			return out
		})
	}
	add("head", func(app *http1App, get string) string {
		return app.send(request("HEAD", "/", "head", "", "")) + app.read(time.Second) + " THEN " + app.send(get) + app.read(2*time.Second)
	})
	add("header-case-order", func(app *http1App, get string) string {
		app.send(get)
		wait(app.done, time.Second)
		app.mu.Lock()
		defer app.mu.Unlock()
		return fmt.Sprintf("%q", app.got.String())
	})
	add("pipelined", func(app *http1App, get string) string { return app.send(get+get) + app.read(2*time.Second) })
	add("idle-130s", func(app *http1App, get string) string {
		first := app.send(get) + app.read(130*time.Second)
		return first + " THEN " + app.send(get) + app.read(2*time.Second)
	})
	add("slow-answer", once(135*time.Second))
	add("stalled-body", once(135*time.Second))
	add("echo", func(app *http1App, get string) string {
		return app.send("POST /a?b=1 HTTP/1.1\r\nx-lower: 1\r\nHost: echo.test\r\nUser-Agent: app/1\r\nX-CamelID: 2\r\nAccept-Encoding: br\r\nContent-Length: 4\r\nCookie: a=1\r\n\r\nbody") + app.read(time.Second)
	})
	add("no-user-agent", func(app *http1App, get string) string {
		return app.send("GET / HTTP/1.1\r\nHost: no-user-agent.test\r\n\r\n") + app.read(time.Second)
	})
	add("odd-url", func(app *http1App, get string) string {
		return app.send(request("GET", "/a%zz|b?c={d}&e=%", "odd-url", "", "")) + app.read(2*time.Second)
	})
	for name, path := range map[string]string{"url-percent": "/a?b=100%", "url-pipe": "/a?b=c|d", "url-braces": "/a?b={c}", "url-quote": "/a?b=\"c\"", "url-utf8": "/a?b=\u00fc"} {
		add(name, func(app *http1App, get string) string {
			return app.send(request("GET", path, name, "", "")) + app.read(time.Second)
		})
	}
	add("url-percent-path", func(app *http1App, get string) string {
		return app.send(request("GET", "/100%", "url-percent", "", "")) + app.read(time.Second)
	})
	add("early-hints-order", func(app *http1App, get string) string {
		first := app.send(request("GET", "/first", "early-hints-order", "", "")) + app.read(3*time.Second)
		return first + " THEN " + app.send(request("GET", "/second", "early-hints-order", "", "")) + app.read(2*time.Second)
	})
	add("delete-body", func(app *http1App, get string) string {
		return app.send(request("DELETE", "/x", "delete-body", "Content-Length: 4\r\n", "body")) + app.read(2*time.Second)
	})
	add("post-chunked", func(app *http1App, get string) string {
		return app.send(request("POST", "/", "post-chunked", "Transfer-Encoding: chunked\r\n", "4\r\nbody\r\n0\r\n\r\n")) + app.read(time.Second) +
			" THEN " + app.send(get) + app.read(time.Second)
	})
	for _, name := range []string{"expect-ok", "expect-refused"} {
		add(name, func(app *http1App, get string) string {
			first := app.send(request("POST", "/", name, "Expect: 100-continue\r\nContent-Length: 4\r\n", "")) + app.read(3*time.Second)
			return first + " THEN body " + app.send("body") + app.read(2*time.Second)
		})
	}
	add("early-413", func(app *http1App, get string) string {
		app.send(request("POST", "/", "early-413", "Content-Length: 5000000\r\n", ""))
		for range 50 {
			if app.send(strings.Repeat("x", 100_000)) != "" {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		return app.read(3 * time.Second)
	})
	add("answer-before-body-end", func(app *http1App, get string) string {
		first := app.send(request("POST", "/", "answer-before-body-end", "Content-Length: 4\r\n", "bo")) + app.read(3*time.Second)
		return first + " THEN rest " + app.send("dy") + app.read(2*time.Second)
	})
	add("post-empty", func(app *http1App, get string) string {
		return app.send(request("POST", "/", "post-empty", "Content-Length: 0\r\n", "")) + app.read(time.Second)
	})
	add("body-in-parts", func(app *http1App, get string) string {
		first := app.send(request("POST", "/", "body-in-parts", "Content-Length: 4\r\n", "bo")) + app.read(time.Second)
		return first + " THEN " + app.send("dy") + app.read(time.Second) + " THEN " + app.send(get) + app.read(time.Second)
	})
	// Nothing to see for the app: this checks that the sniffer ends too.
	add("app-leaves", func(app *http1App, get string) string {
		app.send(get)
		wait(app.done, time.Second)
		app.conn.Close()
		return "left"
	})
	add("app-half-close", func(app *http1App, get string) string {
		app.send(get)
		app.conn.CloseWrite()
		return app.read(3 * time.Second)
	})
	const upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
	for _, name := range []string{"upgrade-first-message", "upgrade-first-message-apart", "websocket-cut", "websocket-slow-frame"} {
		add(name, func(app *http1App, get string) string {
			return app.send(request("GET", "/", name, upgrade, "")) + app.read(2500*time.Millisecond) + " THEN " + app.read(4*time.Second)
		})
	}
	add("websocket-idle", func(app *http1App, get string) string {
		return app.send(request("GET", "/", "websocket-idle", upgrade, "")) + app.read(2*time.Second) + " THEN " + app.read(132*time.Second)
	})
	add("websocket-close", func(app *http1App, get string) string {
		return app.send(request("GET", "/", "websocket-close", upgrade, "")) + app.read(2*time.Second) +
			" THEN " + app.send("\x88\x82\x00\x00\x00\x00\x03\xe8") + app.read(2*time.Second)
	})
	add("upgrade-other", func(app *http1App, get string) string {
		return app.send(request("GET", "/", "upgrade-other", "Connection: Upgrade\r\nUpgrade: chat\r\n", "")) + app.read(time.Second) +
			" THEN " + app.send("ping") + app.read(time.Second)
	})
	return cases
}
