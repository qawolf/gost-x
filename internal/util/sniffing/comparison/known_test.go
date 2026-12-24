//go:build go1.25

package comparison

// Each reason names one fault or one harmless difference. A fix removes its cases from knownDifferences.

// Faults that break an app.
const (
	faultTrailers     = "the trailers of an HTTP/2 answer are dropped, so every gRPC call fails"
	faultCutAnswer    = "an HTTP/2 answer that breaks in the middle looks complete"
	faultRefusal      = "an HTTP/2 refusal becomes a 503, so the app cannot retry on the real signal"
	faultIdleClose    = "the app is not told that the HTTP/1.1 server closed the idle connection"
	faultChunkedClose = "the connection closes after each HTTP/1.1 chunked answer"
	faultSlowAnswer   = "an HTTP/1.1 answer that takes longer than ReadTimeout is lost"
	faultHeldAnswer   = "an HTTP/1.1 answer waits until the request body is complete"
	faultFirstMessage = "a WebSocket message in the same TLS record as the 101 is lost"
	faultEarlyHints   = "after an HTTP/1.1 103, each request gets the answer of the one before"
	faultPercentPath  = "an HTTP/1.1 path with a bare % closes the connection"
	faultHeldFrame    = "a WebSocket frame waits until it is complete"
)

// Differences that rarely matter.
const (
	minorHeaders      = "header names, their order, or added headers"
	minorBrokenAnswer = "a broken HTTP/1.1 answer is repaired or refused"
	minorCloseTime    = "the gateway closes earlier than the server, after the announced end"
	minorGoaway       = "the gateway announces the end of the HTTP/2 connection with GOAWAY"
	minorEarlyHints   = "an HTTP/2 103 is dropped"
	minorGzip         = "the gateway asks for gzip and unpacks the answer when the app did not ask"
)

type knownDifference struct {
	why            string
	withDecryption string // what the app sees today
}

var knownDifferences = map[string]knownDifference{
	"h2-trailers": {faultTrailers,
		`s1:"{:status=200 content-type=application/grpc}message END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},
	"h2-trailers-announced": {faultTrailers,
		`s1:"{:status=200 content-type=application/grpc}message END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},

	"h2-cut-body": {faultCutAnswer,
		`s0:" GOAWAY(NO_ERROR)" s1:"{:status=200}half END" [closed@2s] THEN nothing [closed@2s]`},
	"h2-cut-body-length": {faultCutAnswer,
		`s0:" GOAWAY(NO_ERROR)" s1:"{:status=200 content-length=1000}half END" [closed@2s] THEN nothing [closed@2s]`},
	"h2-reset-body": {faultCutAnswer,
		`s1:"{:status=200}half END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},

	"h2-reset": {faultRefusal,
		`s1:"{:status=503 content-length=0} END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},
	"h2-refused": {faultRefusal,
		`s1:"{:status=503 content-length=0} END" [open] THEN s3:"{:status=503 content-length=0} END" [open]`},
	"h2-needs-h1": {faultRefusal,
		`s1:"{:status=503 content-length=0} END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},
	"h2-no-answer-close": {faultRefusal,
		`s0:" GOAWAY(NO_ERROR)" s1:"{:status=503 content-length=0} END" [closed@1s] THEN nothing [closed@1s]`},
	"h2-goaway-refuses": {faultRefusal,
		`s0:" GOAWAY(NO_ERROR)" s1:"{:status=503 content-length=0} END" [closed@1s] THEN nothing [closed@1s]`},

	"silent-close": {faultIdleClose,
		`silent: nothing [open] THEN nothing [closed@4s]`},
	"silent-close-tcp": {faultIdleClose,
		`silent: nothing [open] THEN nothing [closed@4s]`},
	"idle-close": {faultIdleClose,
		`"HTTP/1.1 200 OK | content-length: 2 || ok" [open] idle: nothing [open] THEN nothing [closed@5s]`},
	"idle-close-tcp": {faultIdleClose,
		`"HTTP/1.1 200 OK | content-length: 2 || ok" [open] idle: nothing [open] THEN nothing [closed@5s]`},

	"chunked": {faultChunkedClose,
		`"HTTP/1.1 200 OK | transfer-encoding: chunked || 5\r\nhello\r\n0\r\n\r\n" [closed@0s] THEN nothing [closed@0s]`},
	"chunked-trailer": {faultChunkedClose,
		`"HTTP/1.1 200 OK | trailer: X-Sum | transfer-encoding: chunked || 5\r\nhello\r\n0\r\nX-Sum: abc\r\n\r\n" [closed@0s] THEN nothing [closed@0s]`},
	"chunked-stream": {faultChunkedClose,
		`"HTTP/1.1 200 OK | content-type: text/event-stream | transfer-encoding: chunked || 4\r\ntick\r\n" [open] "4\r\ntick\r\n4\r\ntick\r\n0\r\n\r\n" [closed@3s] nothing [closed@3s] nothing [closed@3s] `},

	"slow-answer": {faultSlowAnswer,
		`nothing [closed@120s]`},

	"expect-ok": {faultHeldAnswer,
		`nothing [open] THEN body "HTTP/1.1 100 Continue | content-length: 0 || HTTP/1.1 200 OK | content-length: 8 || got body" [open]`},
	"expect-refused": {faultHeldAnswer,
		`nothing [open] THEN body "HTTP/1.1 417 Expectation Failed | connection: close | content-length: 0 || " [closed@3s]`},
	"early-413": {faultHeldAnswer,
		`nothing [closed@2s]`},
	"answer-before-body-end": {faultHeldAnswer,
		`nothing [open] THEN rest "HTTP/1.1 200 OK | content-length: 5 || early" [open]`},

	"upgrade-first-message": {faultFirstMessage,
		`"HTTP/1.1 101 Switching Protocols | connection: Upgrade | upgrade: websocket || " [open] THEN nothing [closed@3s]`},

	"early-hints-together": {faultEarlyHints,
		`"HTTP/1.1 103 Early Hints | link: </a.css>; rel=preload || " [open] THEN "HTTP/1.1 200 OK | content-length: 2 || ok" [open]`},
	"early-hints-apart": {faultEarlyHints,
		`"HTTP/1.1 103 Early Hints | link: </a.css>; rel=preload || " [open] THEN "HTTP/1.1 200 OK | content-length: 2 || ok" [open]`},
	"early-hints-order": {faultEarlyHints,
		`"HTTP/1.1 103 Early Hints\r\n\r\n" [open] THEN "HTTP/1.1 200 OK | content-length: 16 || answer to /first" [open]`},

	"url-percent-path": {faultPercentPath,
		`nothing [closed@0s]`},
	"odd-url": {faultPercentPath,
		`nothing [closed@0s]`},

	"websocket-slow-frame": {faultHeldFrame,
		`"HTTP/1.1 101 Switching Protocols | connection: Upgrade | upgrade: websocket || " [open] THEN "\x81\nhelloworld" [closed@5s]`},

	"header-case-order": {minorHeaders,
		`"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nEtag: \"a\"\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Camelid: 2\r\nX-Lower: 1\r\n\r\nok"`},
	"echo": {minorHeaders,
		`"HTTP/1.1 200 OK | content-length: 143 || POST /a?b=1 HTTP/1.1\r\nHost: echo.test\r\nUser-Agent: app/1\r\nContent-Length: 4\r\nAccept-Encoding: br\r\nCookie: a=1\r\nX-Camelid: 2\r\nX-Lower: 1\r\n\r\nbody" [open]`},
	"no-user-agent": {minorHeaders,
		`"HTTP/1.1 200 OK | content-length: 76 || GET / HTTP/1.1\r\nHost: no-user-agent.test\r\nUser-Agent: Go-http-client/1.1\r\n\r\n" [open]`},
	"until-close": {minorHeaders,
		`"HTTP/1.1 200 OK | connection: close || until close" [closed@1s]`},
	"until-close-cut": {minorHeaders,
		`"HTTP/1.1 200 OK | connection: close || until close" [closed@1s]`},
	"until-close-stream": {minorHeaders,
		`"HTTP/1.1 200 OK | connection: close | content-type: text/event-stream || tick" [open] "ticktick" [closed@3s] nothing [closed@3s] nothing [closed@3s] `},
	"h2-no-user-agent": {minorHeaders,
		`s1:"{:status=200}:authority=h2-no-user-agent.test :method=GET :path=/ :scheme=https accept-encoding=gzip user-agent=Go-http-client/2.0 body= trailers= END" [open]`},
	"h2-echo": {minorHeaders,
		`s1:"{:status=200}:authority=h2-echo.test :method=POST :path=/ :scheme=https accept-encoding=gzip content-length=4 cookie=a=1 cookie=b=2 te=trailers user-agent=app/1 x-custom=1 body=body trailers= END" [open]`},
	"h2-request-trailers": {minorHeaders,
		`s1:"{:status=200}:authority=h2-request-trailers.test :method=POST :path=/ :scheme=https accept-encoding=gzip trailer=X-Sum user-agent=app/1 body=body trailers=x-sum=abc END" [open]`},

	"lenient-newlines": {minorBrokenAnswer,
		`"HTTP/1.1 200 OK | content-length: 2 || ok" [open] THEN "HTTP/1.1 200 OK | content-length: 2 || ok" [open]`},
	"lenient-no-reason": {minorBrokenAnswer,
		`"HTTP/1.1 200 200 | content-length: 2 || ok" [open] THEN "HTTP/1.1 200 OK | content-length: 2 || ok" [open]`},
	"lenient-header-name": {minorBrokenAnswer,
		`"HTTP/1.1 200 OK | content-length: 2 || ok" [open] THEN "HTTP/1.1 200 OK | content-length: 2 || ok" [open]`},
	"lenient-header-no-colon": {minorBrokenAnswer,
		`nothing [closed@0s] THEN nothing [closed@0s]`},
	"lenient-two-lengths": {minorBrokenAnswer,
		`"HTTP/1.1 200 OK | content-length: 2 || ok" [open] THEN "HTTP/1.1 200 OK | content-length: 2 || ok" [open]`},
	"cut-head": {minorBrokenAnswer,
		`nothing [closed@1s]`},

	"http10-answer": {minorCloseTime,
		`"HTTP/1.0 200 OK | connection: close | content-length: 2 || ok" [closed@0s] THEN nothing [closed@0s]`},
	"connection-close-answer": {minorCloseTime,
		`"HTTP/1.1 200 OK | connection: close | content-length: 2 || ok" [closed@0s] THEN nothing [closed@0s]`},
	"h2-goaway-running": {minorCloseTime,
		`s0:" GOAWAY(NO_ERROR)" s1:"{:status=200}late END" [closed@3s] THEN nothing [closed@3s]`},

	"h2-idle-close": {minorGoaway,
		`s0:" GOAWAY(NO_ERROR)" s1:"{:status=200 content-length=2}ok END" [closed@3s] THEN nothing [closed@3s]`},

	"h2-early-hints": {minorEarlyHints,
		`s1:"{:status=200 content-length=2}ok END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},

	"h2-gzip": {minorGzip,
		`s1:"{:status=200}ok END" [open] THEN s3:"{:status=200 content-length=2}ok END" [open]`},
}
