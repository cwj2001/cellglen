package nodeagent

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const defaultMaxConcurrentGuestRequests = 256

// Admission is bounded per node and per sandbox. Idle connections must not
// follow a reused slot address from one sandbox to another.
type guestTransport struct {
	*http.Transport
	vsock interface {
		VsockTransport(string) (*http.Transport, error)
		EvictVsock(string)
	}
	limit         int64
	perSandbox    int
	healthReserve int
	active        atomic.Int64

	mu              sync.RWMutex
	activeBySandbox map[string]int
	sandboxes       map[string]*http.Transport
}

func newGuestTransport(limit int) *guestTransport {
	t := &guestTransport{
		Transport:       firecracker.NewSlotPeerHTTPTransport(),
		activeBySandbox: make(map[string]int),
		sandboxes:       make(map[string]*http.Transport),
	}
	t.setLimit(limit)
	return t
}

func (t *guestTransport) setLimit(limit int) {
	if limit == 0 {
		limit = defaultMaxConcurrentGuestRequests
	}
	t.mu.Lock()
	t.limit = int64(limit)
	t.perSandbox = min(limit, 64)
	t.healthReserve = max(8, limit/16)
	t.mu.Unlock()
}

func (t *guestTransport) acquire(sandboxID string, useReserve bool) (*http.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	reserve := 0
	if useReserve {
		reserve = t.healthReserve
	}
	// Subtract to avoid overflowing an explicitly configured large limit.
	if t.active.Load()-t.limit >= int64(reserve) || sandboxID != "" && t.activeBySandbox[sandboxID] >= t.perSandbox+reserve {
		return nil, nil
	}
	if sandboxID == "" {
		t.active.Add(1)
		return t.Transport, nil
	}
	tr := t.sandboxes[sandboxID]
	if t.vsock != nil {
		guest, err := t.vsock.VsockTransport(sandboxID)
		if err != nil {
			return nil, err
		}
		if guest != nil {
			tr = guest
			t.sandboxes[sandboxID] = guest
		}
	}
	t.active.Add(1)
	t.activeBySandbox[sandboxID]++
	if tr == nil {
		tr = t.Transport.Clone()
		if tr.MaxIdleConnsPerHost <= 0 {
			tr.MaxIdleConnsPerHost = 64
		}
		tr.MaxIdleConns = max(tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
		t.sandboxes[sandboxID] = tr
	}
	return tr, nil
}

func (t *guestTransport) release(sandboxID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sandboxID != "" {
		t.activeBySandbox[sandboxID]--
		if t.activeBySandbox[sandboxID] == 0 {
			delete(t.activeBySandbox, sandboxID)
		}
	}
	t.active.Add(-1)
}

func (t *guestTransport) Evict(sandboxID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	tr := t.sandboxes[sandboxID]
	delete(t.sandboxes, sandboxID)
	t.mu.Unlock()
	if t.vsock != nil {
		t.vsock.EvictVsock(sandboxID)
	}
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (t *guestTransport) CloseIdleConnections() {
	if t == nil {
		return
	}
	if t.Transport != nil {
		t.Transport.CloseIdleConnections()
	}
	t.mu.Lock()
	sandboxes := t.sandboxes
	t.sandboxes = make(map[string]*http.Transport)
	t.mu.Unlock()
	for id, tr := range sandboxes {
		if t.vsock != nil {
			t.vsock.EvictVsock(id)
		}
		tr.CloseIdleConnections()
	}
}

func (t *guestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.RoundTripFor("", r)
}

func (t *guestTransport) RoundTripFor(sandboxID string, r *http.Request) (*http.Response, error) {
	return t.roundTripFor(sandboxID, r, nil, false)
}

// Use the validated envd route, never an app endpoint or client-supplied
// priority header. Exec, file transfers, PTY attach/input and streaming RPCs
// cannot borrow these permits, even if their request body is empty.
func shortEnvdUnary(r *http.Request) bool {
	if r.ContentLength < 0 || r.ContentLength > 64<<10 || len(r.TransferEncoding) != 0 {
		return false
	}
	switch r.URL.Path {
	case "/health", "/envs":
		return r.Method == http.MethodGet && r.ContentLength == 0
	case "/pty":
		return r.Method == http.MethodPost || r.ContentLength == 0 && (r.Method == http.MethodGet || r.Method == http.MethodDelete)
	case "/pty/resize",
		"/process.Process/List", "/process.Process/Update", "/process.Process/SendSignal", "/process.Process/CloseStdin",
		"/filesystem.Filesystem/Stat":
		return r.Method == http.MethodPost
	}
	return false
}

func (t *guestTransport) roundTripFor(sandboxID string, r *http.Request, rollout map[string]string, reserve bool) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		closeRefusedRequest(r)
		return nil, err
	}
	transport, err := t.acquire(sandboxID, reserve)
	if err != nil {
		closeRefusedRequest(r)
		return nil, err
	}
	if transport == nil {
		// RoundTripper may close the request body asynchronously. The front
		// proxy prepares a connection-closing response, then settles its
		// original input under a read deadline after copying the response.
		closeRefusedRequest(r)
		const message = "sandbox guest request capacity exhausted\n"
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Status:     "503 Service Unavailable",
			Header: http.Header{
				"Content-Type":   {"text/plain; charset=utf-8"},
				"Cache-Control":  {"no-store"},
				"Retry-After":    {"1"},
				"Content-Length": {strconv.Itoa(len(message))},
			},
			Body:          io.NopCloser(strings.NewReader(message)),
			ContentLength: int64(len(message)),
			Request:       r,
		}, nil
	}
	release := func() { t.release(sandboxID) }
	if err := r.Context().Err(); err != nil {
		release()
		closeRefusedRequest(r)
		return nil, err
	}
	if len(rollout) != 0 && r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/process.Process/Start":
			if err := applyRolloutDefaults(r, rollout); err != nil {
				release()
				return nil, &guestproxy.Error{Status: http.StatusBadRequest, Message: "invalid guest process start"}
			}
		case "/exec":
			if !applyRolloutExecDefaults(r, rollout) {
				release()
				// Return a guest-shaped response on both local and remote
				// paths; a RoundTrip error on the relay would become a 502.
				const message = "{\"message\":\"invalid exec request\",\"code\":400}\n"
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Status:     "400 Bad Request",
					Header: http.Header{
						"Content-Type":   {"application/json"},
						"Cache-Control":  {"no-store"},
						"Content-Length": {strconv.Itoa(len(message))},
					},
					Body:          io.NopCloser(strings.NewReader(message)),
					ContentLength: int64(len(message)),
					Request:       r,
				}, nil
			}
		}
	}
	response, err := transport.RoundTrip(r)
	if err != nil {
		release()
		return nil, err
	}
	response.Body = newForwardingBody(r.Context(), response.Body, release)
	return response, nil
}

func closeRefusedRequest(r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody {
		go r.Body.Close()
	}
}

// forwardingBody closes the real upstream before returning its permit. The
// callback handoff tolerates cancellation before AfterFunc returns, without
// waiting for a callback from inside that same callback.
type forwardingBody struct {
	io.ReadCloser
	once    sync.Once
	err     error
	release func()
	mu      sync.Mutex
	settled bool
	stop    func() bool
}

func newForwardingBody(ctx context.Context, upstream io.ReadCloser, release func()) io.ReadCloser {
	body := &forwardingBody{ReadCloser: upstream, release: release}
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	body.mu.Lock()
	if body.settled {
		stop()
	} else {
		body.stop = stop
	}
	body.mu.Unlock()
	if duplex, ok := upstream.(io.ReadWriteCloser); ok {
		if halfCloser, ok := upstream.(interface{ CloseWrite() error }); ok {
			return &forwardingHalfCloseBody{
				forwardingDuplexBody: forwardingDuplexBody{forwardingBody: body, writer: duplex},
				halfCloser:           halfCloser,
			}
		}
		return &forwardingDuplexBody{forwardingBody: body, writer: duplex}
	}
	return body
}

func (b *forwardingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		_ = b.Close()
	}
	return n, err
}

func (b *forwardingBody) Close() error {
	b.once.Do(func() {
		b.mu.Lock()
		b.settled = true
		stop := b.stop
		b.stop = nil
		b.mu.Unlock()
		if stop != nil {
			stop()
		}
		b.err = b.ReadCloser.Close()
		b.release()
	})
	return b.err
}

type forwardingDuplexBody struct {
	*forwardingBody
	writer io.Writer
}

func (b *forwardingDuplexBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		_ = b.Close()
	}
	return n, err
}

func (b *forwardingDuplexBody) Write(p []byte) (int, error) { return b.writer.Write(p) }

// Only actual half-close support is exposed. Closing the write half must leave
// reads, the request context, and the forwarding permit alive for the reply.
type forwardingHalfCloseBody struct {
	forwardingDuplexBody
	halfCloser interface{ CloseWrite() error }
}

func (b *forwardingHalfCloseBody) CloseWrite() error { return b.halfCloser.CloseWrite() }
