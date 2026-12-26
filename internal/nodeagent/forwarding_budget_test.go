package nodeagent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func budgetRequest(t *testing.T, ctx context.Context, rawURL string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	mustOK(t, err)
	return r
}

func TestForwardingPerSandboxCap(t *testing.T) {
	for limit, want := range map[int]int{0: 64, 1: 1, 7: 7, 16: 16, 40: 40, 64: 64, 128: 64, 256: 64, 512: 64, 4096: 64} {
		tr := newGuestTransport(limit)
		for i := range want {
			if got, err := tr.acquire("noisy", false); err != nil || got == nil {
				t.Fatalf("limit %d refused permit %d", limit, i+1)
			}
		}
		noisy, err := tr.acquire("noisy", false)
		mustOK(t, err)
		neighbor, err := tr.acquire("neighbor", false)
		mustOK(t, err)
		if noisy != nil || int(tr.limit) > want && neighbor == nil {
			t.Fatalf("limit %d did not isolate the sandbox at %d requests", limit, want)
		}
	}
}

func TestForwardingReserveIsBoundedAtBothCaps(t *testing.T) {
	transport := newGuestTransport(80)
	defer transport.CloseIdleConnections()
	acquire := func(sandbox string, reserve, want bool) {
		t.Helper()
		tr, err := transport.acquire(sandbox, reserve)
		mustOK(t, err)
		if (tr != nil) != want {
			t.Fatalf("sandbox %s with reserve=%t: admitted=%t, want %t", sandbox, reserve, tr != nil, want)
		}
	}
	for range 64 {
		acquire("noisy", false, true)
	}
	for range 8 {
		acquire("noisy", true, true)
	}
	acquire("noisy", true, false) // node still has capacity; sandbox reserve is bounded
	for range 8 {
		acquire("neighbor", false, true)
	}
	acquire("neighbor", false, false)
	for range 8 {
		acquire("neighbor", true, true)
	}
	acquire("neighbor", true, false)
	transport.release("noisy")
	acquire("neighbor", true, true)
}

func TestGuestTransportPerSandboxBudget(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer guest.Close()
	transport := newGuestTransport(65)
	defer transport.CloseIdleConnections()
	request := func(id string, want int) io.ReadCloser {
		t.Helper()
		resp, err := transport.RoundTripFor(id, budgetRequest(t, t.Context(), guest.URL))
		mustOK(t, err)
		if resp.StatusCode != want {
			resp.Body.Close()
			t.Fatalf("sandbox %q: status=%d, want %d", id, resp.StatusCode, want)
		}
		return resp.Body
	}
	var held [64]io.ReadCloser
	for i := range held {
		held[i] = request("noisy", 200)
	}
	request("noisy", 503).Close()
	request("neighbor", 200).Close()
	held[0].Close()
	held[0] = request("noisy", 200)
	for _, body := range held {
		body.Close()
	}
	if transport.active.Load() != 0 || len(transport.activeBySandbox) != 0 {
		t.Fatal("closed responses retained forwarding permits")
	}
}

func TestGuestForwardingBudgetHoldsStreamingBody(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			io.WriteString(w, "last\n")
		case <-r.Context().Done():
		}
	}))
	defer guest.Close()
	transport := newGuestTransport(1)
	defer transport.CloseIdleConnections()
	first, err := transport.RoundTrip(budgetRequest(t, context.Background(), guest.URL))
	mustOK(t, err)
	defer first.Body.Close()
	assertFull := func() {
		t.Helper()
		response, err := transport.RoundTrip(budgetRequest(t, context.Background(), guest.URL))
		mustOK(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		mustOK(t, err)
		if response.StatusCode != 503 || response.Header.Get("Retry-After") != "1" || response.Header.Get("Cache-Control") != "no-store" || !strings.Contains(string(body), "guest request capacity") || calls.Load() != 1 {
			t.Fatal("capacity refusal changed status, cache policy, or contacted guest")
		}
	}
	assertFull()
	prefix := make([]byte, 6)
	_, err = io.ReadFull(first.Body, prefix)
	mustOK(t, err)
	assertFull()
	close(release)
	_, err = io.ReadAll(first.Body)
	mustOK(t, err)
	next, err := transport.RoundTrip(budgetRequest(t, context.Background(), guest.URL))
	mustOK(t, err)
	_, err = io.Copy(io.Discard, next.Body)
	mustOK(t, err)
	mustOK(t, next.Body.Close())
	if calls.Load() != 2 {
		t.Fatal("refused request was queued or EOF did not release capacity")
	}
}

type budgetTestBody struct {
	reads    io.Reader
	closes   atomic.Int32
	closed   chan struct{}
	closeErr error
}

func (b *budgetTestBody) Read(p []byte) (int, error) { return b.reads.Read(p) }
func (b *budgetTestBody) Close() error {
	if b.closes.Add(1) == 1 && b.closed != nil {
		close(b.closed)
	}
	return b.closeErr
}

type budgetDuplexBody struct {
	*budgetTestBody
	writes atomic.Int32
}

func (b *budgetDuplexBody) Write(p []byte) (int, error) { b.writes.Add(1); return len(p), nil }

type budgetErrorReader struct{}

func (budgetErrorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestForwardingBodyTerminationAndDuplex(t *testing.T) {
	for _, termination := range []string{"eof", "error", "close", "cancel"} {
		t.Run(termination, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			upstream := &budgetTestBody{reads: strings.NewReader(""), closed: make(chan struct{}), closeErr: errors.New("close failed")}
			if termination == "error" {
				upstream.reads = budgetErrorReader{}
			}
			var released atomic.Int32
			body := newForwardingBody(ctx, upstream, func() {
				if upstream.closes.Load() != 1 {
					t.Error("permit released before upstream close")
				}
				released.Add(1)
			})
			if _, ok := body.(io.Writer); ok {
				t.Fatal("ordinary response acquired a false Writer")
			}
			switch termination {
			case "eof", "error":
				_, _ = body.Read(make([]byte, 1))
			case "close":
				_ = body.Close()
			case "cancel":
				cancel()
			}
			select {
			case <-upstream.closed:
			case <-time.After(3 * time.Second):
				t.Fatal("termination did not close upstream")
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if body.Close() != upstream.closeErr {
						t.Error("close error was not cached")
					}
				}()
			}
			wg.Wait()
			if upstream.closes.Load() != 1 || released.Load() != 1 {
				t.Fatal("termination settled more than once")
			}
		})
	}
	upstream := &budgetDuplexBody{budgetTestBody: &budgetTestBody{reads: strings.NewReader("")}}
	var released atomic.Int32
	body := newForwardingBody(context.Background(), upstream, func() { released.Add(1) })
	writer, ok := body.(io.Writer)
	if !ok {
		t.Fatal("duplex response lost Writer")
	}
	_, err := body.Read(make([]byte, 1))
	if err != io.EOF || released.Load() != 0 {
		t.Fatal("read-half EOF released duplex lifetime")
	}
	_, err = writer.Write([]byte("still writable"))
	mustOK(t, err)
	mustOK(t, body.Close())
	if released.Load() != 1 || upstream.writes.Load() != 1 {
		t.Fatal("duplex close failed to settle lifetime")
	}
}

func TestGuestForwardingBudgetFailureAndCanceledRequest(t *testing.T) {
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	transport := newGuestTransport(1)
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := transport.RoundTrip(budgetRequest(t, ctx, guest.URL)); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request admitted")
	}
	if calls.Load() != 0 {
		t.Fatal("canceled request contacted guest")
	}
	guest.Close()
	if _, err := transport.RoundTrip(budgetRequest(t, context.Background(), guest.URL)); err == nil {
		t.Fatal("closed upstream unexpectedly succeeded")
	}
	if transport.active.Load() != 0 {
		t.Fatal("upstream failure retained permit")
	}
}

func TestForwardingBodyCanceledCallbackHandoff(t *testing.T) {
	for range 64 {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		upstream := &budgetTestBody{reads: strings.NewReader("")}
		var releases atomic.Int32
		body := newForwardingBody(ctx, upstream, func() { releases.Add(1) })
		mustOK(t, body.Close())
		if upstream.closes.Load() != 1 || releases.Load() != 1 {
			t.Fatal("cancellation callback handoff lost or duplicated settlement")
		}
	}
}
