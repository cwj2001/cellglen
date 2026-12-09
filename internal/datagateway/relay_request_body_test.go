package datagateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type publicTailReadGate struct {
	io.ReadCloser
	ctx       context.Context
	remaining int64
	flushed   <-chan struct{}
	result    chan error
}

func (b *publicTailReadGate) Read(p []byte) (int, error) {
	tail := b.remaining == 0
	if tail {
		select {
		case <-b.flushed:
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		}
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	if tail {
		select {
		case b.result <- err:
		default:
		}
	}
	return n, err
}

type publicFlushGate struct {
	http.ResponseWriter
	once    sync.Once
	flushed chan struct{}
}

func (w *publicFlushGate) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *publicFlushGate) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.once.Do(func() { close(w.flushed) })
	return err
}
func (w *publicFlushGate) Flush() { _ = w.FlushError() }

func TestPublicKeepsResponseCompleteWhileFinishingRequest(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-time.After(1200 * time.Millisecond):
			io.WriteString(w, "last\n")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(origin.Close)
	target, err := url.Parse(origin.URL)
	must(t, err)
	transport := &http.Transport{Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	handler := NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: transport}, nil })
	observed := make(chan *publicTailReadGate, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flushed := make(chan struct{})
		body := &publicTailReadGate{ReadCloser: r.Body, ctx: r.Context(), remaining: r.ContentLength, flushed: flushed, result: make(chan error, 1)}
		r.Body = body
		observed <- body
		handler.ServeHTTP(&publicFlushGate{ResponseWriter: w, flushed: flushed}, r)
	}))
	t.Cleanup(server.Close)
	for _, tc := range []struct{ method, path, port string }{{"POST", "/process.Process/Start", "49983"}, {"GET", "/files", "49983"}, {"POST", "/application", "8080"}} {
		t.Run(tc.path, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, tc.method, server.URL+tc.path, strings.NewReader("input"))
			must(t, err)
			request.Header.Set("E2b-Sandbox-Id", "sandbox")
			request.Header.Set("E2b-Sandbox-Port", tc.port)
			request.Header.Set("X-Access-Token", strings.Repeat("t", 48))
			response, err := server.Client().Do(request)
			must(t, err)
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			var input *publicTailReadGate
			select {
			case input = <-observed:
			case <-ctx.Done():
				t.Fatal("actual public request interception missing")
			}
			var tailErr error
			select {
			case tailErr = <-input.result:
			case <-ctx.Done():
				t.Fatal("actual public outgoing tail read did not settle")
			}
			if readErr != nil || response.StatusCode != http.StatusOK || string(body) != "first\nlast\n" {
				t.Fatalf("public response truncated at request tail: status=%d body=%q readErr=%v tailReadErr=%v", response.StatusCode, body, readErr, tailErr)
			}
		})
	}
}
