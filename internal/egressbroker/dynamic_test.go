package egressbroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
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

func tier2FixtureRoute() DynamicRoute {
	return DynamicRoute{
		Host: "api.example.test",
		Substitutions: []PlaceholderSubstitution{{
			Placeholder: "fixture-ph-a",
			Secret:      []byte("synthetic-key"),
		}},
	}
}

func TestDynamicSubstitutionCanonicalOwnership(t *testing.T) {
	route := tier2FixtureRoute()
	route.Host = "*.EXAMPLE.TEST"
	route.Headers = map[string][]byte{"X-Tenant": []byte("synthetic-tenant")}
	route.SecretHeaders = []string{"X-Tenant"}
	first := &route.Substitutions[0]
	first.Methods = []string{"POST", "GET", "GET"}
	first.PathPrefixes = []string{"/v2", "/v1/", "/v2"}
	first.Surfaces = []PlaceholderSurface{SurfaceHeader, SurfaceQuery, SurfaceBody, SurfacePath}
	first.HeaderNames = []string{"X-SECRET", "x-secret"}
	first.QueryParams = []string{"userId", "userID", "userId"}
	route.Substitutions = append(route.Substitutions, PlaceholderSubstitution{
		Placeholder: "fixture-ph-b",
		Secret:      []byte("min4"),
		EnvVar:      "API_KEY",
	})
	input := []DynamicRoute{route}
	defer ClearDynamicRoutes(input)
	got, err := ValidateDynamicRoutes(input)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(got)
	expected := DynamicRoute{
		Host: "*.example.test", Port: 443,
		Headers:       map[string][]byte{"X-Tenant": []byte("synthetic-tenant")},
		SecretHeaders: []string{"x-tenant"},
		Substitutions: []PlaceholderSubstitution{
			{
				Placeholder:  "fixture-ph-a",
				Secret:       []byte("synthetic-key"),
				Methods:      []string{"GET", "POST"},
				PathPrefixes: []string{"/v1/", "/v2"},
				Surfaces:     []PlaceholderSurface{SurfaceHeader, SurfaceQuery, SurfaceBody, SurfacePath},
				HeaderNames:  []string{"x-secret"},
				QueryParams:  []string{"userID", "userId"},
			},
			{
				Placeholder: "fixture-ph-b",
				Secret:      []byte("min4"),
				EnvVar:      "API_KEY",
				Surfaces:    []PlaceholderSurface{SurfaceHeader},
			},
		},
	}
	change := func(r *DynamicRoute) {
		r.Headers["X-Tenant"][0] = 'X'
		r.SecretHeaders[0] = "changed"
		sub := &r.Substitutions[0]
		sub.Secret[0] = 'X'
		sub.Methods[0] = "DELETE"
		sub.PathPrefixes[0] = "/changed"
		sub.Surfaces[0] = SurfacePath
		sub.HeaderNames[0] = "x-changed"
		sub.QueryParams[0] = "changed"
	}
	change(&input[0])
	if !reflect.DeepEqual(got[0], expected) {
		t.Fatal("validation failed to canonicalize or retained caller aliases")
	}
	cloned := CloneDynamicRoutes(got)
	change(&cloned[0])
	if !reflect.DeepEqual(got[0], expected) {
		t.Fatal("clone affected the original route")
	}

	substitutions := got[0].Substitutions
	secret, fixed := substitutions[0].Secret, got[0].Headers["X-Tenant"]
	ClearDynamicRoutes(got)
	if !bytes.Equal(secret, make([]byte, len(secret))) || !bytes.Equal(fixed, make([]byte, len(fixed))) ||
		substitutions[0].Secret != nil || got[0].Substitutions != nil {
		t.Fatal("retirement left secret bytes or references")
	}
	if cloned[0].Substitutions[1].Secret[0] != 'm' || cloned[0].Headers["X-Tenant"][0] != 'X' {
		t.Fatal("retiring a route wiped an independently owned clone")
	}
	ClearDynamicRoutes(cloned)
}

func TestSubstitutionHeaderWhitespace(t *testing.T) {
	for _, tc := range []struct {
		secret   string
		surfaces []PlaceholderSurface
		valid    bool
	}{
		{" leading", nil, false}, // omitted surfaces default to header
		{"trailing ", []PlaceholderSurface{SurfaceQuery, SurfaceHeader}, false},
		{"\tleading", []PlaceholderSurface{SurfaceHeader}, false},
		{"trailing\t", nil, false},
		{"internal space", nil, true},
		{" both ", []PlaceholderSurface{SurfaceQuery, SurfaceBody, SurfacePath}, true},
	} {
		route := tier2FixtureRoute()
		route.Substitutions[0].Secret = []byte(tc.secret)
		route.Substitutions[0].Surfaces = tc.surfaces
		got, err := ValidateDynamicRoutes([]DynamicRoute{route})
		if (err == nil) != tc.valid || tc.valid && string(got[0].Substitutions[0].Secret) != tc.secret {
			t.Errorf("wrong whitespace handling for surfaces %v: %v", tc.surfaces, err)
		}
		ClearDynamicRoutes(got)
	}
}

func TestDynamicSubstitutionRejectsUnsafeRules(t *testing.T) {
	editSub := func(fn func(*PlaceholderSubstitution)) func(*DynamicRoute) {
		return func(r *DynamicRoute) { fn(&r.Substitutions[0]) }
	}
	cases := map[string]func(*DynamicRoute){
		"missing placeholder": editSub(func(s *PlaceholderSubstitution) { s.Placeholder = ""; s.EnvVar = "VALID_KEY" }),
		"short placeholder":   editSub(func(s *PlaceholderSubstitution) { s.Placeholder = strings.Repeat("x", 11) }),
		"long placeholder":    editSub(func(s *PlaceholderSubstitution) { s.Placeholder = strings.Repeat("x", 129) }),
		"reserved prefix":     editSub(func(s *PlaceholderSubstitution) { s.Placeholder = "cg_PH_" + strings.Repeat("x", 23) }),
		"url metacharacter":   editSub(func(s *PlaceholderSubstitution) { s.Placeholder = "fixture%ph-xx" }),
		"unicode placeholder": editSub(func(s *PlaceholderSubstitution) { s.Placeholder = "fixture-ph-é" }),
		"missing secret":      editSub(func(s *PlaceholderSubstitution) { s.Secret = nil }),
		"short secret":        editSub(func(s *PlaceholderSubstitution) { s.Secret = []byte("123") }),
		"long secret":         editSub(func(s *PlaceholderSubstitution) { s.Secret = bytes.Repeat([]byte("x"), 16<<10+1) }),
		"invalid UTF-8 secret": editSub(func(s *PlaceholderSubstitution) {
			s.Secret = append([]byte("synthetic-key"), 0xff)
		}),
		"control secret": editSub(func(s *PlaceholderSubstitution) { s.Secret = []byte("synthetic-key\r\n") }),
		"DEL secret":     editSub(func(s *PlaceholderSubstitution) { s.Secret = []byte("synthetic-key\x7f") }),
		"path slash": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.Secret = []PlaceholderSurface{SurfacePath}, []byte("synthetic-key/slash")
		}),
		"path backslash": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.Secret = []PlaceholderSurface{SurfacePath}, []byte("synthetic-key\\backslash")
		}),
		"invalid env name": editSub(func(s *PlaceholderSubstitution) { s.EnvVar = "INVALID-NAME" }),
		"reserved env":     editSub(func(s *PlaceholderSubstitution) { s.EnvVar = "PATH" }),
		"unknown surface":  editSub(func(s *PlaceholderSubstitution) { s.Surfaces = []PlaceholderSurface{"cookie"} }),
		"duplicate surface": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces = []PlaceholderSurface{SurfaceBody, SurfaceBody}
		}),
		"header selector without header surface": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.HeaderNames = []PlaceholderSurface{SurfaceQuery}, []string{"X-Key"}
		}),
		"query selector without query surface": editSub(func(s *PlaceholderSubstitution) {
			s.QueryParams = []string{"api_key"}
		}),
		"query selector empty": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.QueryParams = []PlaceholderSurface{SurfaceQuery}, []string{""}
		}),
		"query selector control": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.QueryParams = []PlaceholderSurface{SurfaceQuery}, []string{"api\x7fkey"}
		}),
		"query selector unicode control": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.QueryParams = []PlaceholderSurface{SurfaceQuery}, []string{"api\u0085key"}
		}),
		"query selector invalid UTF-8": editSub(func(s *PlaceholderSubstitution) {
			s.Surfaces, s.QueryParams = []PlaceholderSurface{SurfaceQuery}, []string{"api\xffkey"}
		}),
		"lowercase method": editSub(func(s *PlaceholderSubstitution) { s.Methods = []string{"get"} }),
		"forbidden method": editSub(func(s *PlaceholderSubstitution) { s.Methods = []string{"CONNECT"} }),
		"relative path":    editSub(func(s *PlaceholderSubstitution) { s.PathPrefixes = []string{"relative"} }),
		"encoded path":     editSub(func(s *PlaceholderSubstitution) { s.PathPrefixes = []string{"/%2f"} }),
		"path traversal":   editSub(func(s *PlaceholderSubstitution) { s.PathPrefixes = []string{"/a/../b"} }),
		"path invalid UTF-8": editSub(func(s *PlaceholderSubstitution) {
			s.PathPrefixes = []string{"/path\xff"}
		}),
		"provider route": func(r *DynamicRoute) { r.ProviderRoute = "provider" },
		"bare wildcard":  func(r *DynamicRoute) { r.Host = "*" },
		"public wildcard": func(r *DynamicRoute) {
			r.Host = "*.com"
		},
		"fixed header selector overlap": func(r *DynamicRoute) {
			r.Substitutions[0].HeaderNames = []string{"x-key"}
			r.Headers = map[string][]byte{"X-Key": []byte("fixed")}
		},
	}
	for _, name := range []string{"http_proxy", "HTTPS_PROXY", "AWS_CA_BUNDLE", "Bash_Env", "Node_TLS_Reject_Unauthorized"} {
		cases["protected env "+name] = editSub(func(s *PlaceholderSubstitution) { s.EnvVar = name })
	}
	for _, name := range []string{
		"Host", "Content-Length", "Content-Type", "CONTENT-ENCODING", "Accept-Encoding",
		"Connection", "Keep-Alive", "Transfer-Encoding", "TE", "Trailer", "Upgrade",
		"Proxy-Authenticate", "pRoXy-Authorization", "Proxy-Connection", "Proxy-Example", "invalid header", "\u212Aey",
	} {
		cases["forbidden header "+name] = editSub(func(s *PlaceholderSubstitution) { s.HeaderNames = []string{name} })
	}
	for _, name := range []string{"CONTENT-TYPE", "Content-Encoding"} {
		cases["body conflicts with fixed "+name] = func(r *DynamicRoute) {
			// Body on a different substitution still forbids fixed media metadata.
			r.Substitutions = append(r.Substitutions, PlaceholderSubstitution{
				Placeholder: "fixture-ph-b", Secret: []byte("another-key"), Surfaces: []PlaceholderSurface{SurfaceBody},
			})
			r.Headers = map[string][]byte{name: []byte("synthetic-fixed-value")}
		}
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			route := tier2FixtureRoute()
			mutate(&route)
			got, err := ValidateDynamicRoutes([]DynamicRoute{route})
			defer ClearDynamicRoutes(got)
			if err == nil || got != nil || strings.Contains(err.Error(), "synthetic-key") {
				t.Fatalf("unsafe rule accepted or secret-bearing error returned: %v", err)
			}
		})
	}
}

func TestDynamicSubstitutionNamesAcrossSandbox(t *testing.T) {
	for name, together := range map[string]func(*PlaceholderSubstitution, *PlaceholderSubstitution){
		"duplicate placeholder": func(a, b *PlaceholderSubstitution) { b.Placeholder = a.Placeholder },
		"case insensitive overlap": func(a, b *PlaceholderSubstitution) {
			b.Placeholder = "x-" + strings.ToUpper(a.Placeholder) + "-suffix"
		},
		"duplicate env var": func(a, b *PlaceholderSubstitution) {
			a.EnvVar, b.EnvVar = "API_KEY", "API_KEY"
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := tier2FixtureRoute(), tier2FixtureRoute()
			b.Host, b.Substitutions[0].Placeholder = "other.example.test", "fixture-ph-b"
			together(&a.Substitutions[0], &b.Substitutions[0])
			for _, input := range [][]DynamicRoute{{a, b}, {b, a}} {
				got, err := ValidateDynamicRoutes(input)
				defer ClearDynamicRoutes(got)
				if err == nil || got != nil {
					t.Fatal("overlapping names across hosts accepted")
				}
			}
			if string(a.Substitutions[0].Secret) != "synthetic-key" || string(b.Substitutions[0].Secret) != "synthetic-key" {
				t.Fatal("failure wiped caller-owned credentials")
			}
		})
	}
}

func TestDynamicSubstitutionQuotas(t *testing.T) {
	check := func(t *testing.T, input []DynamicRoute, want bool) {
		t.Helper()
		out, err := ValidateDynamicRoutes(input)
		defer ClearDynamicRoutes(out)
		if (err == nil) != want {
			t.Fatalf("admission success=%v, want %v: %v", err == nil, want, err)
		}
	}
	routes := make([]DynamicRoute, 3)
	for i := range routes {
		routes[i].Host = fmt.Sprintf("host-%d.example.test", i)
		for j := range 33 {
			routes[i].Substitutions = append(routes[i].Substitutions, PlaceholderSubstitution{
				Placeholder: fmt.Sprintf("fixture-ph-%d-%02d", i, j),
				Secret:      []byte("min4"),
			})
		}
	}
	check(t, routes[:1], false) // 33 on one host, independent of byte budget.
	routes[0].Substitutions = routes[0].Substitutions[:32]
	routes[1].Substitutions = routes[1].Substitutions[:32]
	routes[2].Substitutions = routes[2].Substitutions[:1]
	routes[0].Headers = make(map[string][]byte)
	for i := range 16 {
		routes[0].Headers[fmt.Sprintf("X-Fixed-%d", i)] = []byte("fixed")
	}
	check(t, routes[:2], true) // 64 across the sandbox and 16 fixed headers on one host.
	check(t, routes, false)    // 65 spread across three hosts.
	routes[0].Headers["X-Extra"] = []byte("fixed")
	check(t, routes[:1], false)
	ClearDynamicRoutes(routes)

	route := tier2FixtureRoute()
	sub := &route.Substitutions[0]
	sub.Placeholder = strings.Repeat("a", 128)
	sub.Secret = bytes.Repeat([]byte("x"), 16<<10)
	sub.Surfaces = []PlaceholderSurface{SurfaceHeader, SurfaceQuery}
	for i := range 32 {
		sub.HeaderNames = append(sub.HeaderNames, fmt.Sprintf("x-sub-%d", i))
		sub.QueryParams = append(sub.QueryParams, fmt.Sprintf("param-%d", i))
	}
	check(t, []DynamicRoute{route}, true)
	sub.Placeholder = "cg_ph_" + strings.Repeat("a", 24)
	check(t, []DynamicRoute{route}, true)
	sub.HeaderNames = append(sub.HeaderNames, "x-extra")
	check(t, []DynamicRoute{route}, false)
	sub.HeaderNames = sub.HeaderNames[:32]
	sub.QueryParams = append(sub.QueryParams, "extra")
	check(t, []DynamicRoute{route}, false)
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
	b.dynamic.roots = pool
	b.dynamic.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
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
