package egressbroker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

type routeTestProvider func(context.Context, CredentialRequest) (Credential, error)

func (p routeTestProvider) Resolve(ctx context.Context, req CredentialRequest) (Credential, error) {
	return p(ctx, req)
}

func TestStreamRouteValidation(t *testing.T) {
	_, _, caPath := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{"internal.example.test"}, http.NotFoundHandler())
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	base := CredentialRouteConfig{Name: "internal", Origin: "https://internal.example.test", Secretless: true, CAPEM: string(pem)}
	if err := ValidateStreamRoutes([]CredentialRouteConfig{base}); err != nil {
		t.Fatalf("secretless route with inline CA: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*CredentialRouteConfig)
	}{
		{"cleartext origin", func(r *CredentialRouteConfig) { r.Origin = "http://internal.example.test" }},
		{"host secret file", func(r *CredentialRouteConfig) { r.SecretFile = "/etc/shadow" }},
		{"host CA file", func(r *CredentialRouteConfig) { r.CAFile = caPath }},
		{"secretless ref", func(r *CredentialRouteConfig) { r.SecretRef = "repo-token" }},
		{"secretless header", func(r *CredentialRouteConfig) { r.HeaderName = "Authorization" }},
		{"secretless prefix", func(r *CredentialRouteConfig) { r.HeaderPrefix = "Bearer " }},
		{"secretless env", func(r *CredentialRouteConfig) { r.EnvVar = "TOKEN" }},
		{"secretless placeholder", func(r *CredentialRouteConfig) { r.RequirePlaceholder = "token" }},
		{"no credential source", func(r *CredentialRouteConfig) { r.Secretless = false }},
		{"invalid inline CA", func(r *CredentialRouteConfig) { r.CAPEM = "not PEM" }},
		{"oversized inline CA", func(r *CredentialRouteConfig) { r.CAPEM = string(pem) + strings.Repeat("\n", MaxCABundleBytes) }},
		{"overlap hard loopback floor", func(r *CredentialRouteConfig) {
			r.AllowPrivateUpstream = true
			r.AllowedPrivateCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.change(&r)
			if err := ValidateStreamRoutes([]CredentialRouteConfig{r}); err == nil {
				t.Fatal("accepted invalid dynamic credential route")
			}
		})
	}
	trusted := base
	trusted.CAFile = caPath
	if err := ValidateConfigFields(Config{Routes: []CredentialRouteConfig{trusted}}); err == nil {
		t.Fatal("trusted local route allowed an ambiguous combination of caFile and caPem")
	}

	base.Secretless, base.SecretRef, base.HeaderName = false, "repo-token", "Authorization"
	if err := ValidateStreamRoutes([]CredentialRouteConfig{base}); err != nil {
		t.Fatalf("publish should not require a local credential provider: %v", err)
	}
	cleartext := base
	cleartext.Origin = "http://internal.example.test"
	if err := ValidateStreamRoutes([]CredentialRouteConfig{cleartext}); err == nil {
		t.Fatal("accepted cleartext credential injection")
	}
	for _, ref := range []string{"/etc/shadow", "vault/team/repo", "sec_anything"} {
		r := base
		r.SecretRef = ref
		if err := ValidateStreamRoutes([]CredentialRouteConfig{r}); err == nil {
			t.Errorf("accepted invalid secretRef %q", ref)
		}
	}
	b, err := NewBroker(Config{}, Options{AllowEmptyRoutes: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{base}); err == nil {
		t.Fatal("node accepted a dynamic secretRef without a provider")
	}
}

func TestStreamRoutePrepareSwapSecretlessAndSecretRef(t *testing.T) {
	const host = "business.example.test"
	const localHost = "local.example.test"
	const token = "private-fixture-token"
	var calls atomic.Int64
	var upstreamCalls atomic.Int64
	seen := make(chan CredentialRequest, 4)
	_, port, caPath := startDomainTLSUpstream(t, t.TempDir(), "private.pem", []string{host, localHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("X-Observed-SNI", r.TLS.ServerName)
		w.Header().Set("X-Echo-Credential", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusNoContent)
	}))
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + host + ":" + itoaPort(port)
	local := CredentialRouteConfig{Name: "local", Origin: "https://" + localHost + ":" + itoaPort(port), Secretless: true, CAPEM: string(pem),
		AllowPrivateUpstream: true, AllowedPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")}}
	b, err := NewBroker(Config{Routes: []CredentialRouteConfig{local}}, Options{
		Resolver: IPResolverFunc(wiringResolver), DialContext: fixtureUpstreamDial,
		CredentialProvider: routeTestProvider(func(_ context.Context, r CredentialRequest) (Credential, error) {
			calls.Add(1)
			seen <- r
			return Credential{HeaderName: "Authorization", HeaderValue: []byte(token)}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	client := wiringGuest(t, b)
	business := local
	business.Name, business.Origin = "business", origin
	business.AllowedMethods = []string{"GET"}
	business.AllowedPathPrefixes = []string{"/v1"}
	commit, err := b.PrepareDynamicRoutes([]CredentialRouteConfig{business})
	if err != nil {
		t.Fatal(err)
	}
	if b.HasAllRoutes([]string{business.Name}) {
		t.Fatal("prepared dynamic route became visible before commit")
	}
	commit()
	request := func(method, target, hostOverride, guestCredential string) (int, http.Header) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if hostOverride != "" {
			r.Host = hostOverride
		}
		if guestCredential != "" {
			r.Header.Set("Authorization", guestCredential)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	if status, header := request("GET", origin+"/v1/models", "", "guest-credential"); status != http.StatusNoContent ||
		header.Get("X-Observed-SNI") != host || header.Get("X-Echo-Credential") != "guest-credential" || calls.Load() != 0 {
		t.Fatalf("secretless request did not preserve headers/SNI without provider access: %d %v calls=%d", status, header, calls.Load())
	}
	for _, r := range []struct{ method, path, host string }{
		{"GET", "/v1/models", localHost},
		{"POST", "/v1/models", ""},
		{"GET", "/v123", ""},
	} {
		if status, _ := request(r.method, origin+r.path, r.host, ""); status != http.StatusForbidden {
			t.Fatalf("secretless request bypassed SNI, method or path checks: %+v status=%d", r, status)
		}
	}
	if upstreamCalls.Load() != 1 {
		t.Fatal("invalid requests reached upstream")
	}

	secret := business
	secret.Secretless, secret.SecretRef, secret.HeaderName, secret.HeaderPrefix = false, "vault-repo", "Authorization", "Bearer "
	for _, bad := range []CredentialRouteConfig{
		{Name: "local", Origin: origin, Secretless: true},
		{Name: "other", Origin: local.Origin, Secretless: true},
		{Name: "bad-ca", Origin: origin, Secretless: true, CAPEM: "broken"},
	} {
		if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{bad}); err == nil {
			t.Fatal("invalid replacement unexpectedly became active")
		}
	}
	if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{secret}); err != nil {
		t.Fatal(err)
	}
	if status, header := request("GET", origin+"/v1/models", "", "guest-credential"); status != http.StatusNoContent ||
		header.Get("X-Echo-Credential") != "Bearer [REDACTED]" || calls.Load() != 1 {
		t.Fatalf("credential route did not inject and redact only the provider credential: %d %v calls=%d", status, header, calls.Load())
	}
	if got := <-seen; got.Route != "vault-repo" || got.Host != host || got.Method != "GET" || got.SandboxID != "sb-wire" {
		t.Fatalf("credential provider received wrong request: %+v", got)
	}

	if _, err := b.PrepareLocalRoutes([]CredentialRouteConfig{business}); err == nil {
		t.Fatal("trusted reload unexpectedly shadowed active Stream 2 route")
	}
	local.Name = "local-reloaded"
	commitLocal, err := b.PrepareLocalRoutes([]CredentialRouteConfig{local})
	if err != nil {
		t.Fatal(err)
	}
	commitLocal()
	if got := b.RouteNames(); !slices.Equal(got, []string{"business", "local-reloaded"}) {
		t.Fatalf("local reload did not retain Stream 2 routes: %v", got)
	}
	// A Stream 1 update always wins, even if the formerly valid stream route
	// has pooled TLS connections or was prepared before this hard exclusion.
	b.ProtectControlAddresses(business.AllowedPrivateCIDRs)
	if status, _ := request("GET", origin+"/v1/models", "", ""); status != http.StatusForbidden {
		t.Fatalf("controller address already in a live route was not blocked: %d", status)
	}
	if err := b.ReplaceDynamicRoutes(nil); err != nil {
		t.Fatal(err)
	}
	if got := b.RouteNames(); !slices.Equal(got, []string{"local-reloaded"}) {
		t.Fatalf("Stream 2 retirement removed local routes or retained a retired route: %v", got)
	}
	alias := netip.MustParseAddr("172.30.0.1")
	hosts, err := b.SyntheticHostsForRoutes([]string{"business", "local-reloaded"}, alias)
	if err != nil || len(hosts) != 1 || hosts[localHost] != alias {
		t.Fatalf("retirement disrupted DNS for a still-available route: %v %v", hosts, err)
	}
}

func TestStreamRouteUpstream502Reasons(t *testing.T) {
	const host = "upstream.example.test"
	_, port, caPath := startDomainTLSUpstream(t, t.TempDir(), "upstream.pem", []string{host}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "opaque payload")
	}))
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + host + ":" + itoaPort(port)
	for _, tc := range []struct {
		reason string
		lookup error
		dial   error
		caPEM  string
	}{
		{reason: "upstream_dns_error", lookup: &net.DNSError{Err: "private DNS error detail"}},
		{reason: "upstream_timeout_error", lookup: context.DeadlineExceeded},
		{reason: "upstream_tls_error"},
		{reason: "upstream_dial_error", dial: syscall.ECONNREFUSED},
		{reason: "upstream_encoding_error", caPEM: string(pem)},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			var audit AuditEvent
			b, err := NewBroker(Config{}, Options{
				AllowEmptyRoutes: true, AuditSink: func(ev AuditEvent) { audit = ev },
				CredentialProvider: routeTestProvider(func(context.Context, CredentialRequest) (Credential, error) {
					return Credential{HeaderName: "Authorization", HeaderValue: []byte("fixture-credential")}, nil
				}),
				Resolver: IPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
					if tc.lookup != nil {
						return nil, tc.lookup
					}
					return wiringResolver(ctx, network, host)
				}),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if tc.dial != nil {
						return nil, tc.dial
					}
					return fixtureUpstreamDial(ctx, network, addr)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Close)
			route := CredentialRouteConfig{Name: "upstream", Origin: origin, CAPEM: tc.caPEM,
				SecretRef: "upstream-key", HeaderName: "Authorization",
				AllowPrivateUpstream: true, AllowedPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")}}
			if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{route}); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/v1", nil)
			r.Host = net.JoinHostPort(host, itoaPort(port))
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: host}
			w := httptest.NewRecorder()
			b.HandlerForSlot(func(context.Context) (AuthGrant, error) {
				return AuthGrant{SandboxID: "sandbox", Owner: core.ExecutionOwner{Generation: 1},
					AllowedRoutes: []string{"upstream"}, ExpiresAt: time.Now().Add(time.Minute)}, nil
			}).ServeHTTP(w, r)
			var result struct{ Reason string }
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusBadGateway || result.Reason != tc.reason || audit.Reason != tc.reason || audit.Verdict != "deny" {
				t.Fatalf("wrong upstream failure classification: status=%d response=%q audit=%+v", w.Code, w.Body, audit)
			}
			if strings.Contains(w.Body.String(), "private DNS error detail") || strings.Contains(w.Body.String(), "fixture-credential") {
				t.Fatalf("upstream failure leaked private details: %q", w.Body)
			}
		})
	}
}

func TestProtectControlAddressesOverridesPreparedRoute(t *testing.T) {
	ip := netip.MustParseAddr("10.10.8.1")
	b, err := NewBroker(Config{}, Options{
		AllowEmptyRoutes: true,
		Resolver:         IPResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("TCP dial attempted to a hard protected controller address")
			return nil, syscall.ECONNREFUSED
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	pins := []netip.Prefix{netip.PrefixFrom(ip, 32)}
	route := CredentialRouteConfig{Name: "race", Origin: "https://upstream.example.test", Secretless: true,
		AllowPrivateUpstream: true, AllowedPrivateCIDRs: pins}
	commit, err := b.PrepareDynamicRoutes([]CredentialRouteConfig{route})
	if err != nil {
		t.Fatal(err)
	}
	b.ProtectControlAddresses(pins)
	commit()
	dial := b.table.Load().routes[route.Name].transport.DialContext
	if _, err := dial(t.Context(), "tcp", "upstream.example.test:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("prepared route bypassed newer Stream 1 protection: %v", err)
	}
}
