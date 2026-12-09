package nodeagent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type relayTailReadGate struct {
	io.ReadCloser
	context   context.Context
	remaining int64
	flushed   <-chan struct{}
	entered   chan struct{}
	result    chan error
	once      sync.Once
}

func (b *relayTailReadGate) Read(p []byte) (int, error) {
	tail := b.remaining == 0
	if tail {
		b.once.Do(func() { close(b.entered) })
		select {
		case <-b.flushed:
		case <-b.context.Done():
			return 0, b.context.Err()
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

type relayFlushGate struct {
	http.ResponseWriter
	once    sync.Once
	flushed chan struct{}
}

func (w *relayFlushGate) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *relayFlushGate) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.once.Do(func() { close(w.flushed) })
	return err
}
func (w *relayFlushGate) Flush() { _ = w.FlushError() }

// The request remains the actual HTTP server body. Only the outgoing writer's
// legal post-Content-Length read waits until the real downstream flush finishes.
func TestRelayKeepsResponseCompleteWhileFinishingRequest(t *testing.T) {
	var listeners [2]net.Listener
	for range 20 {
		first, err := net.Listen("tcp", "127.0.0.1:0")
		mustOK(t, err)
		port := first.Addr().(*net.TCPAddr).Port
		if port == 65535 {
			first.Close()
			continue
		}
		second, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port+1)))
		if err != nil {
			first.Close()
			continue
		}
		listeners = [2]net.Listener{first, second}
		break
	}
	if listeners[0] == nil {
		t.Fatal("owned adjacent listeners unavailable")
	}
	guest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	})
	for _, listener := range listeners {
		server := &http.Server{Handler: guest}
		go server.Serve(listener)
		t.Cleanup(func() { server.Close() })
	}
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	port := listeners[0].Addr().(*net.TCPAddr).Port
	h := newHarnessConfig(t, resources, port, port+1)
	h.cfg.ManagementBodyTimeoutSeconds = 1
	h.cfg.HTTPPorts = []int{8080}
	h.agent, err = New(h.cfg, h.engine, h.resources)
	mustOK(t, err)
	tlsConfig, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	observations := make(chan *relayTailReadGate, 3)
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength == 5 && (strings.HasSuffix(r.URL.Path, "/process.Process/Start") || strings.HasSuffix(r.URL.Path, "/files") || strings.HasSuffix(r.URL.Path, "/application")) {
			flushed := make(chan struct{})
			body := &relayTailReadGate{ReadCloser: r.Body, context: r.Context(), remaining: r.ContentLength, flushed: flushed, entered: make(chan struct{}), result: make(chan error, 1)}
			r.Body = body
			observations <- body
			w = &relayFlushGate{ResponseWriter: w, flushed: flushed}
		}
		h.agent.Handler().ServeHTTP(w, r)
	}))
	h.server.TLS = tlsConfig
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)
	instance, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := h.client.Remove(ctx, instance.ID); err != nil {
			t.Errorf("owned fake instance cleanup: %v", err)
		}
	})
	for _, tc := range []struct {
		port         int
		method, path string
	}{{core.EnvdPort, "POST", "/process.Process/Start"}, {core.EnvdPort, "GET", "/files"}, {8080, "POST", "/application"}} {
		t.Run(tc.path, func(t *testing.T) {
			target, transport, err := h.client.DataTarget(context.Background(), instance.ID, instance.AccessToken, tc.port)
			mustOK(t, err)
			target.Path += tc.path
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, tc.method, target.String(), strings.NewReader("input"))
			mustOK(t, err)
			response, err := transport.RoundTrip(request)
			mustOK(t, err)
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			var observed *relayTailReadGate
			select {
			case observed = <-observations:
			case <-ctx.Done():
				t.Fatal("actual incoming body interception missing")
			}
			select {
			case <-observed.entered:
			case <-ctx.Done():
				t.Fatal("actual outgoing tail read did not reach controlled boundary")
			}
			var tailErr error
			select {
			case tailErr = <-observed.result:
			case <-ctx.Done():
				t.Fatal("actual outgoing tail read did not settle")
			}
			if readErr != nil || response.StatusCode != http.StatusOK || string(body) != "first\nlast\n" {
				t.Fatalf("response truncated while request tail read completed: status=%d body=%q readErr=%v tailReadErr=%v", response.StatusCode, body, readErr, tailErr)
			}
		})
	}
}
