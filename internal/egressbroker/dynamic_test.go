package egressbroker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestValidateAndMatchDynamicRoutes(t *testing.T) {
	// Reject invalid routes: bare wildcard, *.com, non-443 port, forbidden header, CRLF value, dup host, dup header case.
	for _, bad := range [][]DynamicRoute{
		{{Host: "*", Headers: map[string][]byte{"Authorization": []byte("Bearer x")}}},
		{{Host: "*.com", Headers: map[string][]byte{"Authorization": []byte("Bearer x")}}},
		{{Host: "1.2.3.4", Headers: map[string][]byte{"Authorization": []byte("Bearer x")}}},
		{{Host: "api.example.com", Port: 8443, Headers: map[string][]byte{"Authorization": []byte("Bearer x")}}},
		{{Host: "api.example.com", Headers: map[string][]byte{"Host": []byte("evil.com")}}},
		{{Host: "api.example.com", Headers: map[string][]byte{"X-Key": []byte("ok\r\nX-Injected: bad")}}},
		{{Host: "api.example.com", Headers: map[string][]byte{"X-Key": []byte("a"), "x-key": []byte("b")}}},
		{{Host: "api.example.com", Headers: nil}},
		{
			{Host: "API.Example.COM", Headers: map[string][]byte{"X-Key": []byte("a")}},
			{Host: "api.example.com", Headers: map[string][]byte{"X-Key": []byte("b")}},
		},
	} {
		if _, err := ValidateDynamicRoutes(bad); err == nil {
			t.Fatalf("ValidateDynamicRoutes unexpectedly accepted %+v", bad)
		}
	}

	routes, err := ValidateDynamicRoutes([]DynamicRoute{
		{Host: "*.Example.COM", Headers: map[string][]byte{"X-Rule": []byte("broad")}},
		{Host: "*.sub.example.com", Headers: map[string][]byte{"X-Rule": []byte("narrow")}},
		{Host: "exact.sub.example.com", Headers: map[string][]byte{"X-Rule": []byte("exact")}},
	})
	if err != nil {
		t.Fatalf("ValidateDynamicRoutes failed: %v", err)
	}
	// Exact wins over narrow and broad wildcards.
	m, ok := MatchDynamicRoute(routes, "exact.sub.example.com", 443)
	if !ok || string(m.Headers["X-Rule"]) != "exact" {
		t.Fatalf("expected exact match, got ok=%v headers=%v", ok, m.Headers)
	}
	// Longest wildcard suffix wins over broader wildcard.
	m, ok = MatchDynamicRoute(routes, "other.sub.example.com", 443)
	if !ok || string(m.Headers["X-Rule"]) != "narrow" {
		t.Fatalf("expected narrow wildcard match, got ok=%v headers=%v", ok, m.Headers)
	}
	// Broad wildcard matches sibling.
	m, ok = MatchDynamicRoute(routes, "foo.example.com", 443)
	if !ok || string(m.Headers["X-Rule"]) != "broad" {
		t.Fatalf("expected broad wildcard match, got ok=%v headers=%v", ok, m.Headers)
	}
	// Apex does not match wildcard.
	if _, ok := MatchDynamicRoute(routes, "example.com", 443); ok {
		t.Fatal("apex must not match wildcard")
	}

	// ClearDynamicRoutes zeros underlying byte buffers.
	cloned := CloneDynamicRoutes(routes)
	buf := cloned[0].Headers["X-Rule"]
	ClearDynamicRoutes(cloned)
	for _, b := range buf {
		if b != 0 {
			t.Fatalf("ClearDynamicRoutes failed to wipe secret byte: %v", buf)
		}
	}
}

func TestDynamicDialerBlocksSSRFAndRebinding(t *testing.T) {
	cases := []struct {
		name string
		ips  []netip.Addr
	}{
		{"metadata-v4", []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		{"loopback-v4", []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{"rfc1918", []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		{"slot-subnet", []netip.Addr{netip.MustParseAddr("172.30.0.2")}},
		{"4in6", []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}},
		{"split-rebind", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.200.0.5")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dial := newDynamicDialer(nil, nil, false, nil, IPResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return tc.ips, nil
			}), time.Second, dialDependencies{})
			conn, err := dial(context.Background(), "tcp", "api.example.com:443")
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, ErrSSRFBlocked) {
				t.Fatalf("expected ErrSSRFBlocked for %s, got %v", tc.name, err)
			}
		})
	}
	// Raw IP literals are always rejected.
	dial := newDynamicDialer(nil, nil, false, nil, nil, time.Second, dialDependencies{})
	if _, err := dial(context.Background(), "tcp", "93.184.216.34:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for raw IP literal, got %v", err)
	}
}

func TestDynamicRouteTransparentTLSInjectionAndPrecedence(t *testing.T) {
	// Upstream HTTPS server echoes received headers.
	var mu sync.Mutex
	var gotAuth, gotExtra, gotHost string
	upstream, upstreamPort, caFile := startDomainTLSUpstream(t, t.TempDir(), "dyn-ca.pem", []string{"api.example.com", "a.sub.example.com", "b.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotExtra = r.Header.Get("X-Tenant")
		gotHost = r.Host
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth":  r.Header.Get("Authorization"),
			"extra": r.Header.Get("X-Tenant"),
		})
	}))
	_ = upstream

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse test CA")
	}

	var auditMu sync.Mutex
	var events []AuditEvent
	b, err := NewBroker(Config{}, Options{
		AllowEmptyRoutes: true,
		NodeID:           "node-1",
		AuditSink: func(ev AuditEvent) {
			auditMu.Lock()
			events = append(events, ev)
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewBroker(AllowEmptyRoutes) failed: %v", err)
	}
	defer b.Close()

	// Route dynamic client to our local test TLS upstream (package-internal test wiring).
	b.dynamicTransport.TLSClientConfig.RootCAs = pool
	b.dynamicTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(upstreamPort))))
	}

	ca, err := GenerateEphemeralCA("sb-dyn")
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()

	dynRoutes, err := ValidateDynamicRoutes([]DynamicRoute{
		{Host: "api.example.com", Headers: map[string][]byte{"Authorization": []byte("Bearer fixture-token-exact"), "X-Tenant": []byte("t-exact")}},
		{Host: "*.example.com", Headers: map[string][]byte{"Authorization": []byte("Bearer fixture-token-wild")}},
	})
	if err != nil {
		t.Fatal(err)
	}

	grantFn := func(ctx context.Context) (AuthGrant, error) {
		return AuthGrant{
			SandboxID:     "sb-dyn",
			Owner:         core.ExecutionOwner{NodeID: "node-1", Incarnation: "inc-1", Generation: 1},
			DynamicRoutes: CloneDynamicRoutes(dynRoutes),
			CA:            ca,
			ExpiresAt:     time.Now().Add(time.Minute),
			StreamCtx:     ctx,
		}, nil
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", b.TLSConfigForSlot(grantFn))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: b.HandlerForSlot(grantFn)}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	guestPool := x509.NewCertPool()
	guestPool.AppendCertsFromPEM(ca.CertPEM())
	guestClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: guestPool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, ln.Addr().String())
			},
		},
	}

	// 1. Exact host overrides guest's spoofed Authorization header with real secret.
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/v1/models", nil)
	req.Header.Set("Authorization", "Bearer spoofed-by-guest")
	resp, err := guestClient.Do(req)
	if err != nil {
		t.Fatalf("guest request to exact host failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}
	mu.Lock()
	if gotAuth != "Bearer fixture-token-exact" || gotExtra != "t-exact" || gotHost != "api.example.com" {
		t.Fatalf("unexpected upstream headers: auth=%q extra=%q host=%q", gotAuth, gotExtra, gotHost)
	}
	mu.Unlock()

	// 2. Wildcard host injects wildcard secret.
	resp2, err := guestClient.Get("https://b.example.com/ping")
	if err != nil {
		t.Fatalf("guest request to wildcard host failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for wildcard, got %d", resp2.StatusCode)
	}
	mu.Lock()
	if gotAuth != "Bearer fixture-token-wild" {
		t.Fatalf("expected wildcard secret, got %q", gotAuth)
	}
	mu.Unlock()

	// 3. Ungranted SNI aborts TLS handshake immediately.
	if resp3, err := guestClient.Get("https://ungranted.other.org/"); err == nil {
		resp3.Body.Close()
		t.Fatal("ungranted SNI should have aborted TLS handshake")
	}

	// 4. Audit events NEVER contain secret values.
	auditMu.Lock()
	defer auditMu.Unlock()
	if len(events) < 2 {
		t.Fatalf("expected audit events, got %d", len(events))
	}
	rawAudit, _ := json.Marshal(events)
	for _, leaked := range []string{"fixture-token-exact", "fixture-token-wild", "t-exact"} {
		if strings.Contains(string(rawAudit), leaked) {
			t.Fatalf("audit leaked secret %q: %s", leaked, rawAudit)
		}
	}
}

func TestDynamicTransportDisablesConnectionReuse(t *testing.T) {
	b, err := NewBroker(Config{}, Options{AllowEmptyRoutes: true, NodeID: "node-1"})
	if err != nil {
		t.Fatalf("NewBroker failed: %v", err)
	}
	defer b.Close()

	if !b.dynamicTransport.DisableKeepAlives {
		t.Fatal("dynamicTransport.DisableKeepAlives must be true to prevent cross-sandbox denyOut bypass")
	}
	if b.dynamicTransport.ForceAttemptHTTP2 {
		t.Fatal("dynamicTransport.ForceAttemptHTTP2 must be false to prevent cross-sandbox H2 connection pooling")
	}
	if b.dynamicTransport.TLSNextProto == nil || len(b.dynamicTransport.TLSNextProto) != 0 {
		t.Fatalf("dynamicTransport.TLSNextProto must be empty non-nil map, got %v", b.dynamicTransport.TLSNextProto)
	}
}
