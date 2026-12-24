package sniffing

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-gost/core/recorder"
	xlogger "github.com/go-gost/x/logger"
	xrecorder "github.com/go-gost/x/recorder"
)

type stubRoundTripper struct{ resp *http.Response }

func (s *stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) { return s.resp, nil }

type captureRecorder struct{ rows [][]byte }

func (c *captureRecorder) Record(_ context.Context, b []byte, _ ...recorder.RecordOption) error {
	c.rows = append(c.rows, b)
	return nil
}

func TestH2HandlerRecordsBodyCopyError(t *testing.T) {
	for _, tt := range []struct {
		name     string
		httpBody bool
		cut      bool
	}{
		{"complete", false, false},
		{"complete with body recording", true, false},
		{"cut", false, true},
		{"cut with body recording", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var body io.Reader = strings.NewReader("abcd")
			if tt.cut {
				// The upstream body fails the way it does when the client resets the stream.
				body = io.MultiReader(body, iotest.ErrReader(context.Canceled))
			}
			rec := &captureRecorder{}
			h := &h2Handler{
				transport:       &stubRoundTripper{resp: &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(body)}},
				recorder:        rec,
				recorderOptions: &recorder.Options{HTTPBody: tt.httpBody, MaxBodySize: 1024},
				recorderObject:  &xrecorder.HandlerRecorderObject{},
				log:             xlogger.Nop(),
			}
			req := httptest.NewRequest("GET", "https://example.com/path", nil)
			req.RequestURI = "/path"
			func() {
				defer func() {
					if aborted := recover() == http.ErrAbortHandler; aborted != tt.cut {
						t.Errorf("the client's stream was reset: %t, want %t", aborted, tt.cut)
					}
				}()
				h.ServeHTTP(httptest.NewRecorder(), req)
			}()

			if len(rec.rows) != 1 {
				t.Fatalf("rows = %d, want 1", len(rec.rows))
			}
			var row struct {
				Err string `json:"err"`
			}
			if err := json.Unmarshal(rec.rows[0], &row); err != nil {
				t.Fatal(err)
			}
			if tt.cut && !strings.HasPrefix(row.Err, "write response: ") {
				t.Errorf("err = %q, want a write response error", row.Err)
			}
			if !tt.cut && row.Err != "" {
				t.Errorf("err = %q, want none", row.Err)
			}
		})
	}
}

// slowRoundTripper answers with a body that sends one byte every gap, n times.
type slowRoundTripper struct {
	n   int
	gap time.Duration
}

func (s *slowRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < s.n; i++ {
			time.Sleep(s.gap)
			pw.Write([]byte("x"))
		}
		pw.Close()
	}()
	header := http.Header{"Content-Type": {"text/event-stream"}}
	return &http.Response{StatusCode: 200, Header: header, Body: pr, ContentLength: -1}, nil
}

func TestH2HandlerStreamsBody(t *testing.T) {
	h := &h2Handler{
		transport:       &slowRoundTripper{n: 3, gap: 300 * time.Millisecond},
		recorder:        &captureRecorder{},
		recorderOptions: &recorder.Options{HTTPBody: true, MaxBodySize: 1024},
		recorderObject:  &xrecorder.HandlerRecorderObject{},
		log:             xlogger.Nop(),
	}
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	start := time.Now()
	resp, err := srv.Client().Get(srv.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto = %s, want HTTP/2", resp.Proto)
	}
	if head := time.Since(start); head > 200*time.Millisecond {
		t.Errorf("header after %s, want it before the first body byte", head)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatal(err)
	}
	if first := time.Since(start); first > 600*time.Millisecond {
		t.Errorf("first byte after %s, want it about 300 ms in, not at the body end", first)
	}
}
