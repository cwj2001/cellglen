package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

type forwardPeerEngine struct {
	admissionPeerEngine
	id      string
	mu      sync.Mutex
	resolve func() (netip.Addr, error)
}

func (e *forwardPeerEngine) DirectPeerAddr(id string) (netip.Addr, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if id != e.id {
		return netip.Addr{}, errors.New("unexpected sandbox in peer lookup")
	}
	return e.resolve()
}

func (e *forwardPeerEngine) setPeer(peer netip.Addr, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resolve = func() (netip.Addr, error) { return peer, err }
}

func TestDirectPeerForwarding(t *testing.T) {
	const appPort = 8080
	const path = "/files?raw=a%2Fb"
	const callerHost = "caller.example:8443"
	peer := netip.MustParseAddr("10.200.0.3")
	moved := netip.MustParseAddr("10.200.0.5")
	appHost := netip.AddrPortFrom(peer, appPort).String()
	envdHost := netip.AddrPortFrom(peer, core.EnvdPort).String()

	h := peerAdmissionHarness(t)
	h.cfg.HTTPPorts = []int{appPort}
	engine := &forwardPeerEngine{admissionPeerEngine: admissionPeerEngine{h.engine}}
	engine.setPeer(peer, nil)
	a, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	h.agent = a
	q := h.request()
	engine.id = q.ID
	i, err := a.Create(t.Context(), q)
	mustOK(t, err)
	token := i.AccessToken

	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.RequestURI != path {
			t.Errorf("guest request URI = %q", r.RequestURI)
		}
		for _, name := range []string{HeaderNodeID, HeaderIncarnation, HeaderClusterID, HeaderGeneration, HeaderPublicHost, "X-API-KEY", "E2b-Sandbox-Id", "E2b-Sandbox-Port"} {
			if len(r.Header.Values(name)) != 0 {
				t.Errorf("private header %s reached guest", name)
			}
		}
		switch r.Host {
		case callerHost:
			if r.Header.Get("X-Forwarded-Host") != callerHost || r.Header.Get("X-Forwarded-For") == "192.0.2.9" ||
				r.Header.Get("X-Forwarded-Proto") == "fake" || r.Header.Get("Forwarded") != "" {
				t.Errorf("direct forwarding trusted client metadata: forwarded Host %q, peer %q, scheme %q",
					r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Proto"))
			}
			if len(r.Header.Values("X-Access-Token")) != 0 || r.Header.Get("Authorization") != "Bearer application-only" {
				t.Error("application credentials changed or sandbox token leaked")
			}
		case envdHost:
			if values := r.Header.Values("X-Access-Token"); len(values) != 1 || values[0] != token {
				t.Error("envd did not receive the sandbox token")
			}
		default:
			t.Errorf("unexpected guest Host: %q", r.Host)
		}
		w.Header().Set("X-Guest-Response", "forwarded")
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, r.Host)
	}))
	t.Cleanup(guest.Close)

	// Use real HTTP streams while routing the fixture's slot IPs to its owned listener.
	dial := a.guestTransport.DialContext
	a.guestTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != appHost && addr != envdHost {
			return nil, fmt.Errorf("unexpected guest dial address %q", addr)
		}
		return dial(ctx, network, guest.Listener.Addr().String())
	}

	tlsConfig, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(a.Handler())
	h.server.TLS = tlsConfig
	h.server.StartTLS()
	relayTransport, err := transport(h.controller, h.cfg.ControllerIdentity, h.cfg.ID)
	mustOK(t, err)
	t.Cleanup(relayTransport.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request := func(rawURL string, port int, accessToken string) *http.Request {
		q, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		mustOK(t, err)
		headers(q, h.cfg.ID, a.Incarnation(), h.cfg.ClusterID, i.Owner.Generation)
		q.Header.Set("E2b-Sandbox-Id", i.ID)
		q.Header.Set("E2b-Sandbox-Port", strconv.Itoa(port))
		q.Header.Set("X-Access-Token", accessToken)
		q.Host = callerHost
		q.Header.Set("X-API-KEY", "must-not-leak")
		if port == appPort {
			q.Header.Set("Authorization", "Bearer application-only")
			q.Header.Set("X-Forwarded-Host", "fake.example")
			q.Header.Set("X-Forwarded-Proto", "fake")
			q.Header.Set("X-Forwarded-For", "192.0.2.9")
			q.Header.Set("Forwarded", "for=192.0.2.9")
		}
		return q
	}
	relay := func(port int, accessToken string) (*http.Response, error) {
		return relayTransport.RoundTrip(request(h.server.URL+"/v1/executions/"+i.ID+path, port, accessToken))
	}
	checkResponse := func(r *http.Response, err error, status int, body string) {
		t.Helper()
		mustOK(t, err)
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		mustOK(t, err)
		if r.StatusCode != status || string(b) != body {
			t.Fatalf("response = %d %q, want %d %q", r.StatusCode, b, status, body)
		}
		if status == http.StatusAccepted && r.Header.Get("X-Guest-Response") != "forwarded" {
			t.Fatal("guest response header lost")
		}
	}
	for port, host := range map[int]string{appPort: appHost, core.EnvdPort: envdHost} {
		target, local, err := a.DataTarget(ctx, i.ID, token, port)
		mustOK(t, err)
		if target.Scheme != "http" || target.Host != host {
			t.Fatalf("target = %s, want http://%s", target.String(), host)
		}
		expectedHost := host
		if port == appPort {
			expectedHost = callerHost
		}
		r, err := local.RoundTrip(request(target.String()+path, port, token))
		checkResponse(r, err, http.StatusAccepted, expectedHost)
		r, err = relay(port, token)
		checkResponse(r, err, http.StatusAccepted, expectedHost)
	}

	target, local, err := a.DataTarget(ctx, i.ID, token, appPort)
	mustOK(t, err)
	engine.setPeer(moved, nil)
	r, err := local.RoundTrip(request(target.String()+path, appPort, token))
	if r != nil || err == nil || err.Error() != "execution target changed" {
		t.Fatal("local transport accepted a changed peer")
	}
	engine.mu.Lock()
	engine.resolve = func() (netip.Addr, error) {
		engine.resolve = func() (netip.Addr, error) { return moved, nil }
		return peer, nil
	}
	engine.mu.Unlock()
	r, err = relay(appPort, token)
	checkResponse(r, err, http.StatusBadGateway, "execution relay unavailable\n")

	checkProblem := func(err error, status int, message string) {
		t.Helper()
		var problem *guestproxy.Error
		if !errors.As(err, &problem) || problem.Status != status || problem.Message != message {
			t.Fatalf("local error = %v, want %d %q", err, status, message)
		}
	}
	engine.setPeer(netip.Addr{}, errors.New("missing slot"))
	for _, tc := range []struct {
		port, status   int
		token, message string
	}{
		{appPort, http.StatusUnauthorized, strings.Repeat("x", len(token)), "invalid sandbox credentials"},
		{9090, http.StatusForbidden, token, "sandbox port is not exposed"},
		{appPort, http.StatusBadGateway, token, "sandbox endpoint unavailable"},
	} {
		_, _, err := a.DataTarget(ctx, i.ID, tc.token, tc.port)
		checkProblem(err, tc.status, tc.message)
		r, err := relay(tc.port, tc.token)
		checkResponse(r, err, tc.status, tc.message+"\n")
	}
	_, err = local.RoundTrip(request(target.String()+path, appPort, token))
	checkProblem(err, http.StatusBadGateway, "sandbox endpoint unavailable")
	for _, invalid := range []netip.Addr{{}, netip.IPv6Loopback(), netip.MustParseAddr("::ffff:10.200.0.3")} {
		engine.setPeer(invalid, nil)
		_, _, err := a.DataTarget(ctx, i.ID, token, appPort)
		checkProblem(err, http.StatusBadGateway, "sandbox endpoint unavailable")
	}
	if calls.Load() != 4 {
		t.Fatalf("guest received %d requests, want 4 authorized forwards", calls.Load())
	}
}

func TestDirectPeerSlotReuseNeverPoolsAcrossSandboxes(t *testing.T) {
	const path = "/process.Process/Start"
	peer := netip.MustParseAddr("10.200.0.3")
	host := netip.AddrPortFrom(peer, core.EnvdPort).String()
	h := peerAdmissionHarness(t)
	engine := &forwardPeerEngine{admissionPeerEngine: admissionPeerEngine{h.engine}}
	engine.setPeer(peer, nil)
	a, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	h.agent = a

	var current atomic.Pointer[httptest.Server]
	var dials atomic.Int32
	dial := a.guestTransport.DialContext
	a.guestTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != host {
			return nil, fmt.Errorf("unexpected guest dial address %q", addr)
		}
		dials.Add(1)
		return dial(ctx, network, current.Load().Listener.Addr().String())
	}

	for k := 1; k <= 20; k++ {
		name := fmt.Sprintf("sbx-%d", k)
		q := h.request()
		q.OperationID = name
		q.ID, err = core.ExecutionIDForOperation(a.routeTag, false, name)
		mustOK(t, err)
		engine.mu.Lock()
		engine.id = q.ID
		engine.mu.Unlock()
		i, err := a.Create(t.Context(), q)
		mustOK(t, err)

		var calls atomic.Int32
		guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.RequestURI != path || r.Header.Get("X-Access-Token") != i.AccessToken {
				t.Errorf("%s: unexpected guest request", name)
			}
			if calls.Add(1) == 1 {
				io.WriteString(w, name)
				return
			}
			// After the second reply, simulate net-down without a FIN or RST.
			// Even one byte on this retired connection is a cross-sandbox write.
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			done := make(chan struct{})
			defer close(done)
			t.Cleanup(func() { conn.Close(); <-done })
			if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(name), name); err != nil {
				t.Error(err)
				return
			}
			if _, err := buf.ReadByte(); err == nil {
				t.Errorf("received data on retired %s connection", name)
				_ = conn.(*net.TCPConn).SetLinger(0)
				_ = conn.Close()
			}
		}))
		t.Cleanup(guest.Close)
		current.Store(guest)
		target, local, err := a.DataTarget(t.Context(), i.ID, i.AccessToken, core.EnvdPort)
		mustOK(t, err)
		client := http.Client{Transport: local, Timeout: 2 * time.Second}
		for range 2 {
			resp, err := client.Post(target.String()+path, "application/json", nil)
			mustOK(t, err)
			body, err := io.ReadAll(resp.Body)
			mustOK(t, resp.Body.Close())
			mustOK(t, err)
			if resp.StatusCode != http.StatusOK || string(body) != name {
				t.Fatalf("%s: got %d %q", name, resp.StatusCode, body)
			}
			if got := dials.Load(); got != int32(k) {
				t.Fatalf("%s: got %d total dials, want %d (one per sandbox)", name, got, k)
			}
		}
		mustOK(t, a.Remove(t.Context(), i.ID))
	}
	a.guestTransport.mu.RLock()
	defer a.guestTransport.mu.RUnlock()
	if n := len(a.guestTransport.sandboxes); n != 0 {
		t.Fatalf("%d sandbox transports left after removal", n)
	}
}
