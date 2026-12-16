package nodeagent

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultMaxConcurrentGuestRequests = 64

// guestTransport is the single node-to-guest transport for local and remote
// forwarding. Admission is nonblocking and independent of the idle pool size.
type guestTransport struct {
	*http.Transport
	limit  int64
	active atomic.Int64
}

func newGuestTransport(limit int) *guestTransport {
	if limit == 0 {
		limit = defaultMaxConcurrentGuestRequests
	}
	return &guestTransport{
		Transport: &http.Transport{Proxy: nil, MaxIdleConns: 128, MaxIdleConnsPerHost: 32, IdleConnTimeout: 30 * time.Second},
		limit:     int64(limit),
	}
}

func (t *guestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		closeRefusedRequest(r)
		return nil, err
	}
	for {
		active := t.active.Load()
		if active >= t.limit {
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
					"Content-Length": {strconv.Itoa(len(message))},
				},
				Body:          io.NopCloser(strings.NewReader(message)),
				ContentLength: int64(len(message)),
				Request:       r,
			}, nil
		}
		if t.active.CompareAndSwap(active, active+1) {
			break
		}
	}
	release := func() { t.active.Add(-1) }
	if err := r.Context().Err(); err != nil {
		release()
		closeRefusedRequest(r)
		return nil, err
	}
	response, err := t.Transport.RoundTrip(r)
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
