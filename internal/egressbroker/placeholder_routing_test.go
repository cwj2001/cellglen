package egressbroker

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestSharedOriginPlaceholderSelectionAcrossReload(t *testing.T) {
	upstream, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := r.Header.Get("Authorization") + r.Header.Get("X-Key")
		if strings.Contains(value, PlaceholderPrefix) {
			t.Error("placeholder reached upstream")
		}
		w.Header().Set("X-Value", value)
		io.WriteString(w, value)
	}))
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	provider := func(name string) CredentialProvider {
		return routeTestProvider(func(_ context.Context, q CredentialRequest) (Credential, error) {
			calls = append(calls, name+":"+q.Route)
			header, value := "Authorization", "one1"
			if q.Route == "second" {
				value = "two2"
			}
			if q.Route == "third" {
				header, value = "X-Key", "key3"
			}
			return Credential{HeaderName: header, HeaderValue: []byte(value)}, nil
		})
	}
	local := CredentialRouteConfig{Name: "first", Origin: "https://" + protocolHost, HeaderName: "Authorization", HeaderPrefix: "Bearer ", EnvVar: "FIRST", AllowedMethods: []string{"GET"}, AllowedPathPrefixes: []string{"/common", "/first"}, CAPEM: string(pem)}
	second := local
	second.Name, second.EnvVar, second.SecretRef = "second", "SECOND", "second"
	second.AllowedMethods = []string{"POST", "GET"}
	second.AllowedPathPrefixes = []string{"/common", "/second"}
	third := second
	third.Name, third.SecretRef, third.EnvVar, third.HeaderName, third.HeaderPrefix = "third", "third", "THIRD", "X-Key", ""
	opts := protocolOptions(upstream)
	opts.CredentialProvider, opts.StreamCredentialProvider = provider("local"), provider("stream")
	var audit AuditEvent
	opts.AuditSink = func(e AuditEvent) { audit = e }
	b, err := NewBroker(Config{Routes: []CredentialRouteConfig{local}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{second, third}); err != nil {
		t.Fatal(err)
	}
	g := protocolGrant()
	g.AllowedRoutes = b.RouteNames()
	g.Placeholders, _, err = b.GenerateSandboxPlaceholders(g.AllowedRoutes)
	if err != nil {
		t.Fatal(err)
	}
	handler := b.HandlerForSlot(func(context.Context) (AuthGrant, error) {
		grant := g
		grant.DynamicRoutes = CloneDynamicRoutes(g.DynamicRoutes)
		return grant, nil
	})
	first, other, extra := g.Placeholders["first"], g.Placeholders["second"], g.Placeholders["third"]
	call := func(method, path, auth, key, reason, route string) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		r.Host = protocolHost
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: protocolHost}
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		if key != "" {
			r.Header.Set("X-Key", key)
		}
		w := httptest.NewRecorder()
		before := len(calls)
		handler.ServeHTTP(w, r)
		if audit.Reason != reason || audit.Route != route {
			t.Fatalf("reason=%s route=%s, want %s %s", audit.Reason, audit.Route, reason, route)
		}
		if reason != "allowed" {
			if w.Code != 403 || len(calls) != before || route == "" && audit.RuleID != "broker:denied" {
				t.Fatalf("refusal status=%d, rule=%s, provider calls=%d", w.Code, audit.RuleID, len(calls)-before)
			}
			return
		}
		prefix, want := "stream:", "Bearer [REDACTED]"
		if route == "first" {
			prefix = "local:"
		}
		if route == "third" {
			want = "[REDACTED]"
		}
		if w.Code != 200 || w.Body.String() != want || w.Header().Get("X-Value") != want || !slices.Equal(calls[before:], []string{prefix + route}) {
			t.Fatalf("status=%d; wrong provider or failed four-byte credential redaction for %s", w.Code, route)
		}
	}
	call("GET", "/common", first, "", "allowed", "first")
	call("GET", "/common", other, "", "allowed", "second")
	call("GET", "/common", "", extra, "allowed", "third")
	call("GET", "/common", "", "", "placeholder_mismatch", "")
	call("GET", "/common", "bogus", "", "placeholder_mismatch", "")
	call("GET", "/common", first, extra, "ambiguous_placeholder", "")
	call("GET", "/second", first, "", "path_not_allowed", "first")
	call("POST", "/common", first, "", "method_not_allowed", "first")
	call("GET", "/common?value="+other, first, "", "cross_route_placeholder_exfiltration", "first")
	call("GET", "/common/"+other, first, "", "cross_route_placeholder_exfiltration", "first")
	call("GET", "/common", first, "prefix-"+extra, "cross_route_placeholder_exfiltration", "first")
	unshared := second
	unshared.EnvVar = ""
	if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{unshared}); err == nil {
		t.Fatal("origin without a placeholder shadowed local route")
	}
	call("GET", "/common", other, "", "allowed", "second")
	if err := b.ReplaceDynamicRoutes(nil); err != nil {
		t.Fatal(err)
	}
	call("GET", "/common", other, "", "cross_route_placeholder_exfiltration", "first")
	call("GET", "/common", first, "", "allowed", "first")
}

func TestSharedOriginConfiguration(t *testing.T) {
	left := CredentialRouteConfig{Name: "left", Origin: "https://api.example.com", HeaderName: "Authorization", RequirePlaceholder: "left-value", SecretFile: "/secrets/left"}
	right := left
	right.Name, right.Origin, right.RequirePlaceholder = "right", "https://API.EXAMPLE.COM:443", "right-value"
	check := func(ok bool, routes ...CredentialRouteConfig) {
		t.Helper()
		if err := ValidateConfigFields(Config{Routes: routes}); (err == nil) != ok {
			t.Fatalf("want valid=%t, err=%v", ok, err)
		}
	}
	check(true, left, right)
	right.RequirePlaceholder = left.RequirePlaceholder
	right.HeaderName = "authorization"
	check(false, left, right)
	right.HeaderName = "X-Other"
	check(false, left, right)
	right.RequirePlaceholder = ""
	check(false, left, right)
	check(false, right, left)
	right.EnvVar = "OTHER"
	check(true, left, right)
}

func TestSecretHeaderProvenanceSurvivesSealing(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	for _, tc := range []struct{ in, want []string }{
		{nil, nil}, {[]string{}, []string{}}, {[]string{"X-KEY", "x-key"}, []string{"x-key"}},
	} {
		route := DynamicRoute{Host: protocolHost, Headers: map[string][]byte{"X-Key": []byte("example-token")}, SecretHeaders: tc.in}
		sealed, err := SealDynamicRoutes(key, "cluster", "subject", []DynamicRoute{route})
		if err != nil {
			t.Fatal(err)
		}
		opened, err := OpenDynamicRoutes(key, "cluster", "subject", sealed)
		if err != nil {
			t.Fatal(err)
		}
		clone := CloneDynamicRoutes(opened)
		ClearDynamicRoutes(opened)
		got := clone[0].SecretHeaders
		if (got == nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
			t.Fatalf("lost provenance: got %#v, want %#v", got, tc.want)
		}
		ClearDynamicRoutes(clone)
	}
	if _, err := ValidateDynamicRoutes([]DynamicRoute{{Host: protocolHost, Headers: map[string][]byte{"X-A": []byte("one")}, SecretHeaders: []string{"x-b"}}}); err == nil {
		t.Fatal("accepted nonexistent secret header")
	}
}

func TestDynamicRedactionProvenanceAndBounds(t *testing.T) {
	const echoed = "application/json true 1 shortxx abcdefgh sample-token"
	upstream, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", echoed)
		io.WriteString(w, echoed)
	}))
	for _, tc := range []struct {
		secrets []string
		want    string
	}{
		{nil, "[REDACTED] true 1 shortxx [REDACTED] [REDACTED]"},
		{[]string{}, echoed},
		{[]string{"x-eight", "x-short", "authorization"}, "application/json true 1 shortxx [REDACTED] [REDACTED]"},
	} {
		b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(upstream))
		if err != nil {
			t.Fatal(err)
		}
		client := wiringGuest(t, b, DynamicRoute{Host: protocolHost, SecretHeaders: tc.secrets, Headers: map[string][]byte{
			"Accept": []byte("application/json"), "X-Flag": []byte("true"), "X-Count": []byte("1"), "X-Short": []byte("shortxx"), "X-Eight": []byte("abcdefgh"), "Authorization": []byte("Bearer sample-token"),
		}})
		resp, err := client.Get("https://" + protocolHost)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != tc.want || resp.Header.Get("X-Echo") != tc.want {
			t.Fatalf("unexpected echoed response: %q, error %v", body, err)
		}
	}
	var patterns []string
	for n := range 34 {
		v := strings.Repeat("a", 8+n) + strconv.Itoa(n)
		patterns = append(patterns, v, v)
	}
	longest, shortest := patterns[len(patterns)-1], patterns[0]
	patterns = boundedRedactionPatterns(patterns)
	if len(patterns) != 32 || !slices.Contains(patterns, longest) || slices.Contains(patterns, shortest) {
		t.Fatal("pattern limit lost a longer distinct credential")
	}
}
