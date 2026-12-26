package nodeagent

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestWebSocketSaturationLeavesEnvdReserve(t *testing.T) {
	const appPort = 8080
	base, listeners := listenApplicationPorts(t)
	f := newStreamFixture(t, "controller", false, 60, base, base+2, func(cfg *Config) {
		cfg.HTTPPorts = []int{appPort}
		cfg.MaxConcurrentGuestRequests = 1
	})
	startGuest := func(port int, handler http.HandlerFunc) {
		t.Helper()
		hostPort, ok := f.Instance.HostPort(port)
		if !ok || listeners[hostPort] == nil {
			t.Fatalf("no owned listener for guest port %d", port)
		}
		s := httptest.NewUnstartedServer(handler)
		s.Listener.Close()
		s.Listener = listeners[hostPort]
		s.Start()
		t.Cleanup(s.Close)
	}
	var appCalls, envdCalls atomic.Int32
	startGuest(appPort, func(w http.ResponseWriter, r *http.Request) {
		appCalls.Add(1)
		if r.URL.Path != "/echo" || r.Header.Get("Upgrade") != "websocket" {
			w.WriteHeader(http.StatusOK)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(io.Discard, rw)
	})
	startGuest(core.EnvdPort, func(w http.ResponseWriter, r *http.Request) {
		envdCalls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request := func(service Service, port int, method, path, body string) (*http.Request, http.RoundTripper) {
		t.Helper()
		target, tr, err := service.DataTarget(ctx, f.Instance.ID, f.Instance.AccessToken, port)
		mustOK(t, err)
		target.Path += path
		r, err := http.NewRequestWithContext(ctx, method, target.String(), strings.NewReader(body))
		mustOK(t, err)
		return r, tr
	}
	r, relay := request(f.Service, appPort, http.MethodGet, "/echo", "")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
	held, err := relay.RoundTrip(r)
	mustOK(t, err)
	defer held.Body.Close()
	if held.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("opening websocket returned %d", held.StatusCode)
	}

	check := func(service Service, port int, method, path, body string, want int) {
		t.Helper()
		r, transport := request(service, port, method, path, body)
		r.Header.Set("X-Cellglen-Priority", "health")
		response, err := transport.RoundTrip(r)
		mustOK(t, err)
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		mustOK(t, err)
		if response.StatusCode != want || want == http.StatusServiceUnavailable && response.Header.Get("Retry-After") != "1" {
			t.Fatalf("%s %s port %d: status %d, Retry-After %q; want status %d", method, path, port, response.StatusCode, response.Header.Get("Retry-After"), want)
		}
	}
	for _, svc := range []Service{f.Agent, f.Service} {
		check(svc, appPort, http.MethodGet, "/health", "", http.StatusServiceUnavailable)
		check(svc, core.EnvdPort, http.MethodGet, "/pty/attach", "", http.StatusServiceUnavailable)
		check(svc, core.EnvdPort, http.MethodPost, "/process.Process/Start", "{}", http.StatusServiceUnavailable)
		check(svc, core.EnvdPort, http.MethodPost, "/process.Process/List", strings.Repeat(" ", (64<<10)+1), http.StatusServiceUnavailable)
		check(svc, core.EnvdPort, http.MethodGet, "/health", "", http.StatusNoContent)
		check(svc, core.EnvdPort, http.MethodPost, "/process.Process/List", "{}", http.StatusNoContent)
	}
	if appCalls.Load() != 1 || envdCalls.Load() != 4 {
		t.Fatalf("unexpected guest contacts: app=%d envd=%d", appCalls.Load(), envdCalls.Load())
	}
}
