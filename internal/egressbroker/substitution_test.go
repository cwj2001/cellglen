package egressbroker

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	accountA = "cg_acct_a_token"
	accountB = "cg_acct_b_token"
)

func TestSubstitutionSameURLAndMultipleSurfaces(t *testing.T) {
	const keyA = `id"&<>=?#% +λ`
	const keyB = `key\"<&=>?#%`
	const quotedA = `id\"&<>=?#% +λ`
	const quotedB = `key\\\"<&=>?#%`
	const rawJSON = "{\n  \"n\": 1234567890123456789012.3450, \"n\":1e200, \"untouched\":\"\\u0061\", " + `"arr":["\u0063g_acct_a_token","cg_acct_b_token/cg_acct_a_token"]}`
	const wantJSON = "{\n  \"n\": 1234567890123456789012.3450, \"n\":1e200, \"untouched\":\"\\u0061\", " + `"arr":["` + quotedA + `","` + quotedB + `/` + quotedA + `"]}`
	type observed struct{ uri, key, other, body string }
	requests := make(chan observed, 1)
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.ContentLength != int64(len(body)) || len(r.TransferEncoding) != 0 || r.Header.Get("X-Tenant") != "fixed-value" {
			t.Error("lost fixed header or incorrect upstream framing")
		}
		requests <- observed{r.RequestURI, r.Header.Get("Authorization"), r.Header.Get("X-Key"), string(body)}
		echo := r.Header.Get("Authorization") + "|" + r.Header.Get("X-Key") + "|" + r.URL.Path + "|" + r.RequestURI + "|" + string(body) + "|fixed-value"
		w.Header().Set("X-Receipt", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusUnprocessableEntity)
		for _, part := range []string{echo[:4], echo[4:]} {
			io.WriteString(w, part)
			w.(http.Flusher).Flush()
		}
	}))
	audits := make(chan AuditEvent, 4)
	opts := protocolOptions(up)
	opts.AuditSink = func(ev AuditEvent) { audits <- ev }
	b, err := NewBroker(Config{DynamicCAFile: ca}, opts)
	if err != nil {
		t.Fatal(err)
	}
	client := wiringGuest(t, b, DynamicRoute{Host: protocolHost, Headers: map[string][]byte{"X-Tenant": []byte("fixed-value")}, Substitutions: []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte(keyA), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfacePath, SurfaceQuery, SurfaceBody}, HeaderNames: []string{"authorization", "X-Key"}, QueryParams: []string{"api_key"}, Methods: []string{"POST"}, PathPrefixes: []string{"/v1/"}},
		{Placeholder: accountB, Secret: []byte(keyB), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceQuery, SurfaceBody}},
	}})
	const base = "/v1/orders"
	const multi = "/v1/%6frders/p-" + accountA + "?z=1&api%5fkey=%63g_acct_a_token&z=" + accountB + "&bare&z="
	wantMulti := "/v1/%6frders/p-" + url.PathEscape(keyA) + "?z=1&api%5fkey=" + url.QueryEscape(keyA) + "&z=" + url.QueryEscape(keyB) + "&bare&z="
	for _, tc := range []struct {
		path, auth, other, media, body string
		want                           observed
	}{
		{base, accountA, "", "", "", observed{base, "Bearer " + keyA, "", ""}},
		{base, accountB, "", "", "", observed{base, "Bearer " + keyB, "", ""}},
		{multi, accountA, accountB + ":" + accountA, "application/problem+json; charset=UTF-8", rawJSON, observed{wantMulti, "Bearer " + keyA, keyB + ":" + keyA, wantJSON}},
		{multi, accountB, accountA, "application/x-www-form-urlencoded", "k=" + accountA + "&k=" + accountB + "&empty=&bare", observed{wantMulti, "Bearer " + keyB, keyA, "k=" + url.QueryEscape(keyA) + "&k=" + url.QueryEscape(keyB) + "&empty=&bare"}},
	} {
		req, err := http.NewRequest(http.MethodPost, "https://"+protocolHost+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Tenant", "guest")
		req.Header.Set("Authorization", "Bearer "+tc.auth)
		if tc.other != "" {
			req.Header.Set("X-Key", tc.other)
		}
		if tc.media != "" {
			req.Header.Set("Content-Type", tc.media)
			req.ContentLength = -1 // inbound chunked, outbound exact length
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 422 || resp.Header.Get("X-Receipt") != "Bearer [REDACTED]" {
			t.Fatalf("wrong status or leaked response header, status=%d, read=%v", resp.StatusCode, err)
		}
		if got := <-requests; got != tc.want {
			t.Fatalf("wrong upstream request for %s", tc.path)
		}
		ev := <-audits
		if ev.Path != req.URL.Path || ev.Reason != "allowed" || ev.Route != "dynamic" {
			t.Fatal("audit lost the original decoded path or route")
		}
		logged, _ := json.Marshal(ev)
		for _, pattern := range []string{keyA, keyB, quotedA, quotedB, url.QueryEscape(keyA), url.QueryEscape(keyB), url.PathEscape(keyA), "fixed-value"} {
			if strings.Contains(string(body), pattern) || strings.Contains(string(logged), pattern) {
				t.Fatal("credential disclosed by response or audit")
			}
		}
		if !strings.Contains(string(body), "[REDACTED]") {
			t.Fatal("missing redaction marker")
		}
	}
}

func TestSubstitutionIsNonRecursive(t *testing.T) {
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Input") != accountB+":abcd:"+accountB {
			t.Error("re-scanned injected bytes")
		}
		io.WriteString(w, r.Header.Get("X-Input"))
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	c := wiringGuest(t, b, DynamicRoute{Host: protocolHost, Substitutions: []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte(accountB)}, {Placeholder: accountB, Secret: []byte("abcd")},
	}})
	r, _ := http.NewRequest("GET", "https://"+protocolHost, nil)
	r.Header.Set("X-Input", accountA+":"+accountB+":"+accountA)
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "[REDACTED]:[REDACTED]:[REDACTED]" {
		t.Fatal("missing four-byte redaction")
	}
}

func substitutionRequest(t *testing.T, b *Broker, g AuthGrant, host, method, path string, headers http.Header, body string) *httptest.ResponseRecorder {
	t.Helper()
	var input io.Reader
	if body != "" {
		input = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, input)
	req.Host = host
	req.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: host}
	if headers != nil {
		req.Header = headers
	}
	w := httptest.NewRecorder()
	b.HandlerForSlot(func(context.Context) (AuthGrant, error) {
		g.DynamicRoutes = CloneDynamicRoutes(g.DynamicRoutes)
		return g, nil
	}).ServeHTTP(w, req)
	return w
}

func TestJSONResponseRedaction(t *testing.T) {
	const (
		staticHost  = "static.example.com"
		dynamicHost = "dynamic.example.com"
		secret      = `a+&<>"\%` // exactly the dynamic token minimum
		pathSecret  = `&<>"`     // path substitutions forbid backslashes
		ampSecret   = "fixture +&=?%"
	)
	dir := t.TempDir()
	up, _, ca := startDomainTLSUpstream(t, dir, "ca.pem", []string{protocolHost, dynamicHost, staticHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var value string
		want := secret
		switch r.URL.Path {
		case "/header":
			value, want = r.Header.Get("Authorization"), "Bearer "+secret
		case "/ampersand":
			value, want = r.Header.Get("X-Key"), ampSecret
		case "/key":
			value = r.FormValue("key")
		case "/body":
			if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
				t.Error("invalid upstream JSON")
			}
		default:
			value, want = strings.TrimPrefix(r.URL.Path, "/"), pathSecret
		}
		if value != want {
			t.Error("upstream did not receive the expected credential")
		}
		enc := json.NewEncoder(w)
		if r.Header.Get("X-Escape-HTML") == "off" {
			enc.SetEscapeHTML(false)
		}
		_ = enc.Encode([2]string{value, strings.TrimPrefix(value, "Bearer ")})
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca, Routes: []CredentialRouteConfig{{
		Name: "static", Origin: "https://" + staticHost, CAFile: ca, HeaderName: "Authorization",
		HeaderPrefix: "Bearer ", SecretFile: writeSecretFile(t, dir, "key", secret, 0o600),
	}}}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	g := protocolGrant()
	g.AllowedRoutes = b.RouteNames()
	g.DynamicRoutes, err = ValidateDynamicRoutes([]DynamicRoute{
		{Host: dynamicHost, Headers: map[string][]byte{"Authorization": []byte("Bearer " + secret)}},
		{Host: protocolHost, Substitutions: []PlaceholderSubstitution{
			{Placeholder: accountA, Secret: []byte(secret), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceQuery, SurfaceBody}},
			{Placeholder: accountB, Secret: []byte(pathSecret), Surfaces: []PlaceholderSurface{SurfacePath}},
			{Placeholder: "header_only_token", Secret: []byte(ampSecret)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(g.DynamicRoutes)
	for _, tc := range []struct {
		name, host, path string
		headers          http.Header
		body, want       string
	}{
		{"header", protocolHost, "/header", http.Header{"Authorization": {"Bearer " + accountA}}, "", "Bearer [REDACTED]"},
		{"ampersand", protocolHost, "/ampersand", http.Header{"X-Key": {"header_only_token"}}, "", "[REDACTED]"},
		{"query", protocolHost, "/key?key=" + accountA, http.Header{}, "", "[REDACTED]"},
		{"path", protocolHost, "/" + accountB, http.Header{}, "", "[REDACTED]"},
		{"json", protocolHost, "/body", http.Header{"Content-Type": {"application/json"}}, `"` + accountA + `"`, "[REDACTED]"},
		{"form", protocolHost, "/key", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, "key=" + accountA, "[REDACTED]"},
		{"dynamic", dynamicHost, "/header", http.Header{}, "", "[REDACTED]"},
		{"static", staticHost, "/header", http.Header{}, "", "Bearer [REDACTED]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"default", "off"} {
				tc.headers.Set("X-Escape-HTML", mode)
				w := substitutionRequest(t, b, g, tc.host, "POST", tc.path, tc.headers, tc.body)
				var got [2]string
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != [2]string{tc.want, "[REDACTED]"} {
					t.Errorf("HTML escaping %s: incorrect guest JSON redaction (status %d)", mode, w.Code)
				}
			}
		})
	}
}

func TestSubstitutionAuthorization(t *testing.T) {
	const other = "foreign_token_123"
	const jsonType = "application/json"
	const formType = "application/x-www-form-urlencoded"
	const encoded = "%63g_acct_a_token"
	const secret = "never-reveal-this"
	var ev AuditEvent
	var calls atomic.Int32
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(204)
	}))
	opts := protocolOptions(up)
	opts.AuditSink = func(e AuditEvent) { ev = e }
	b, err := NewBroker(Config{DynamicCAFile: ca}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	g := protocolGrant()
	g.DynamicRoutes, err = ValidateDynamicRoutes([]DynamicRoute{
		{Host: protocolHost, Headers: map[string][]byte{"X-Owned": []byte("fixed")}, Substitutions: []PlaceholderSubstitution{
			{Placeholder: accountA, Secret: []byte(secret), Methods: []string{"POST"}, PathPrefixes: []string{"/v1"}, Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceQuery}, HeaderNames: []string{"X-Token"}, QueryParams: []string{"key"}},
			{Placeholder: accountB, Secret: []byte("other-secret"), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceBody}},
		}},
		{Host: "*.example.com", Substitutions: []PlaceholderSubstitution{{Placeholder: other, Secret: []byte("wildcard-only")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(g.DynamicRoutes)
	for _, tc := range []struct {
		name, method, path string
		headers            http.Header
		media, body        string
		status             int
	}{
		{"method", "GET", "/v1", http.Header{"X-Token": {accountA}}, "", "", 403},
		{"prefix-boundary", "POST", "/v10?key=" + accountA, nil, "", "", 403},
		{"path", "POST", "/v1/" + encoded, nil, "", "", 403},
		{"header-name", "POST", "/v1", http.Header{"X-" + strings.ToUpper(accountA): {"foo"}}, "", "", 403},
		{"header-value", "POST", "/v1", http.Header{"X-Not-Token": {accountA}}, "", "", 403},
		{"multi-header", "POST", "/v1", http.Header{"X-Token": {accountA, "also"}}, "", "", 400},
		{"multi-header-foreign-last", "POST", "/v1", http.Header{"X-Token": {accountA, other}}, "", "", 403},
		{"multi-header-foreign-first", "POST", "/v1", http.Header{"X-Token": {other, accountA}}, "", "", 403},
		{"multi-header-foreign-elsewhere", "POST", "/v1", http.Header{"X-Token": {accountA, "also"}, "X-Other": {other}}, "", "", 403},
		{"case-duplicate", "POST", "/v1", http.Header{"X-Token": {accountA}, "x-token": {"also"}}, "", "", 400},
		{"fixed-owner", "POST", "/v1", http.Header{"X-Owned": {accountB}}, "", "", 403},
		{"connection-option", "POST", "/v1", http.Header{"Connection": {"X-Token"}, "X-Token": {accountA}}, "", "", 403},
		{"other-host", "POST", "/v1", http.Header{"X-Token": {other}}, "", "", 403},
		{"query-name", "POST", "/v1?" + encoded + "=a", nil, "", "", 403},
		{"query-bare", "POST", "/v1?" + accountA, nil, "", "", 403},
		{"query-case", "POST", "/v1?Key=" + accountA, nil, "", "", 403},
		{"query-surface", "POST", "/v1?key=" + accountB, nil, "", "", 403},
		{"bad-query-early", "POST", "/v1?broken=%ZZ&leak=" + encoded, nil, "", "", 403},
		{"bad-query-value", "POST", "/v1?leak=%ZZ" + accountA, nil, "", "", 403},
		{"bad-query-only", "POST", "/v1?key=" + accountA + "&bad=%ZZ", nil, "", "", 400},
		{"json-key", "POST", "/v1", nil, jsonType, `{"\u0063g_acct_b_token"  : 1}`, 403},
		{"json-escaped", "POST", "/v1", nil, jsonType, `["\u0063g_acct_a_token"]`, 403},
		{"json-wrong-route", "POST", "/v1", nil, jsonType, `{"x":"` + other + `"}`, 403},
		{"json-malformed", "POST", "/v1", nil, jsonType, `["` + accountB + `"`, 400},
		{"json-malformed-foreign", "POST", "/v1", nil, jsonType, `["` + accountB + `",` + accountA, 403},
		{"json-depth", "POST", "/v1", nil, jsonType, strings.Repeat("[", 10001) + `"` + accountB + `"` + strings.Repeat("]", 10001), 400},
		{"form-key", "POST", "/v1", nil, formType, "%63g_acct_b_token=val", 403},
		{"form-bare", "POST", "/v1", nil, formType, accountB, 403},
		{"form-value", "POST", "/v1", nil, formType, "key=" + encoded, 403},
		{"form-bad", "POST", "/v1", nil, formType, "x=%ZZ", 400},
		{"form-bad-foreign", "POST", "/v1", nil, formType, "bad=%ZZ&key=" + encoded, 403},
		{"form-bad-raw", "POST", "/v1", nil, formType, "key=" + accountA + "%ZZ", 403},
		{"media-json-first", "POST", "/v1", http.Header{"Content-Type": {jsonType, "text/plain"}}, "", `"` + accountB + `"`, 400},
		{"media-json-last", "POST", "/v1", http.Header{"Content-Type": {"text/plain", jsonType}}, "", `"` + accountB + `"`, 400},
		{"media-form-first", "POST", "/v1", http.Header{"Content-Type": {formType, "text/plain"}}, "", "k=" + accountB, 400},
		{"media-form-last", "POST", "/v1", http.Header{"Content-Type": {"text/plain", formType}}, "", "k=" + accountB, 400},
		{"media-stripped", "POST", "/v1", http.Header{"Connection": {"Content-Type"}}, jsonType, `"` + accountB + `"`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.headers == nil {
				tc.headers = make(http.Header)
			}
			if tc.media != "" {
				tc.headers.Set("Content-Type", tc.media)
			}
			w := substitutionRequest(t, b, g, protocolHost, tc.method, tc.path, tc.headers, tc.body)
			if w.Code != tc.status || ev.Status != tc.status || ev.Verdict != "deny" || tc.status == 403 && ev.Reason != "cross_route_placeholder_exfiltration" {
				t.Fatalf("status=%d, reason=%s, want %d", w.Code, ev.Reason, tc.status)
			}
			if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), accountA) || strings.Contains(w.Body.String(), accountB) {
				t.Error("denial echoed request or secret")
			}
		})
	}
	for _, name := range []string{"Host", "Content-Length", "Transfer-Encoding", "Connection", "Proxy-Other", "Te", "Keep-Alive", "Upgrade", "Trailer", "Content-Type", "Content-Encoding", "Accept-Encoding"} {
		w := substitutionRequest(t, b, g, protocolHost, "POST", "/v1", http.Header{name: {accountB}}, "")
		if w.Code != 403 {
			t.Errorf("wildcard permitted %s: %d", name, w.Code)
		}
	}
	w := substitutionRequest(t, b, g, "ungranted.test", "POST", "/v1", http.Header{"X-Token": {accountA}}, "")
	if w.Code != 403 || ev.Reason != "route_not_granted" || calls.Load() != 0 {
		t.Fatal("unauthorized request reached upstream")
	}
}

func TestNamedAndDynamicSubstitutionIsolation(t *testing.T) {
	const namedHost = "named.example.com"
	const staticToken = "named_token_1"
	var calls atomic.Int32
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost, namedHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer expected-key" {
			t.Error("wrong upstream credential")
		}
		io.WriteString(w, r.Header.Get("Authorization"))
	}))
	opts := protocolOptions(up)
	var observed AuditEvent
	opts.AuditSink = func(e AuditEvent) { observed = e }
	opts.StreamCredentialProvider = routeTestProvider(func(context.Context, CredentialRequest) (Credential, error) {
		return Credential{HeaderName: "Authorization", HeaderValue: []byte("expected-key")}, nil
	})
	b, err := NewBroker(Config{DynamicCAFile: ca}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	err = b.ReplaceDynamicRoutes([]CredentialRouteConfig{{Name: "named", Origin: "https://" + namedHost, HeaderName: "Authorization", HeaderPrefix: "Bearer ", RequirePlaceholder: staticToken, SecretRef: "named", CAPEM: string(pem)}})
	if err != nil {
		t.Fatal(err)
	}
	g := protocolGrant()
	g.AllowedRoutes = []string{"named"}
	g = admitTestGrant(t, b, g)
	g.DynamicRoutes, err = ValidateDynamicRoutes([]DynamicRoute{{Host: protocolHost, Substitutions: []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte("expected-key"), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceBody}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(g.DynamicRoutes)
	for _, tc := range []struct{ host, own, foreign string }{{namedHost, staticToken, accountA}, {protocolHost, accountA, staticToken}} {
		h := http.Header{"Authorization": {"Bearer " + tc.own}}
		w := substitutionRequest(t, b, g, tc.host, "POST", "/v1", h, "")
		if w.Code != 200 || w.Body.String() != "Bearer [REDACTED]" || h.Get("Authorization") != "Bearer "+tc.own {
			t.Fatalf("failed parity or mutated guest header on %s: %d (%s)", tc.host, w.Code, observed.Reason)
		}
		for _, path := range []string{"/v1/" + tc.foreign, "/v1?bad=%ZZ&leak=%" + fmt.Sprintf("%02x", tc.foreign[0]) + tc.foreign[1:], "/v1"} {
			h = h.Clone()
			if path == "/v1" {
				h.Set("X-Wrong", tc.foreign)
			}
			w = substitutionRequest(t, b, g, tc.host, "POST", path, h, "")
			if w.Code != 403 || observed.Reason != "cross_route_placeholder_exfiltration" {
				t.Fatalf("%s cross-route status %d (%s)", tc.host, w.Code, observed.Reason)
			}
		}
	}
	// Static table requirement and the session projection may differ after a reload.
	g.Placeholders["named"] = "old_session_placeholder"
	for _, ph := range []string{staticToken, "old_session_placeholder"} {
		w := substitutionRequest(t, b, g, protocolHost, "POST", "/", http.Header{"Content-Type": {"application/json"}}, `"`+ph+`"`)
		if w.Code != 403 {
			t.Error("lost retired or required static placeholder")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected upstream calls")
	}
}

func TestSubstitutionUpstreamErrorsAndCompressedEcho(t *testing.T) {
	const secret = `secret +"&?`
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Query().Get("key") != secret || string(raw) != `"secret +\"&?"` {
			t.Error("wrong error-path credential")
		}
		if r.URL.Path == "/error" {
			// net/http's redirect parse error includes the credential-bearing URL.
			w.Header().Set("Location", "https://"+r.URL.RawQuery+"%ZZ")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Echo", r.URL.RawQuery)
		w.WriteHeader(http.StatusUnauthorized)
		z := gzip.NewWriter(w)
		fmt.Fprintf(z, "%s|%s|%s", secret, raw, r.URL.RawQuery)
		z.Close()
	}))
	var ev AuditEvent
	opts := protocolOptions(up)
	opts.AuditSink = func(e AuditEvent) { ev = e }
	g := protocolGrant()
	g.DynamicRoutes[0].Substitutions = []PlaceholderSubstitution{{
		Placeholder: accountA, Secret: []byte(secret), Surfaces: []PlaceholderSurface{SurfaceQuery, SurfaceBody},
	}}
	for _, tc := range []struct {
		path       string
		compressed bool
		status     int
	}{
		{"/error", false, 502}, {"/gzip", false, 502}, {"/gzip", true, 401},
	} {
		b, err := NewBroker(Config{DynamicCAFile: ca, AllowCompressedUpstream: tc.compressed}, opts)
		if err != nil {
			t.Fatal(err)
		}
		w := substitutionRequest(t, b, g, protocolHost, "POST", tc.path+"?key="+accountA, http.Header{"Content-Type": {"application/json"}}, `"`+accountA+`"`)
		b.Close()
		if w.Code != tc.status || ev.Status != tc.status {
			t.Fatalf("status %d, audit %s", w.Code, ev.Reason)
		}
		if tc.status == 401 && (w.Body.String() != `[REDACTED]|"[REDACTED]"|key=[REDACTED]` || w.Header().Get("X-Echo") != "key=[REDACTED]") {
			t.Error("compressed response not redacted")
		}
		if strings.Contains(fmt.Sprint(w.Body.String(), w.Header(), ev), "secret") {
			t.Error("transport error or response exposed a substituted credential")
		}
	}
}

func TestSubstitutionRequestLimits(t *testing.T) {
	var calls atomic.Int32
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || r.ContentLength != n {
			t.Error("unbounded or truncated upstream body")
		}
		w.WriteHeader(204)
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	g := protocolGrant()
	g.DynamicRoutes, err = ValidateDynamicRoutes([]DynamicRoute{{Host: protocolHost, Substitutions: []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte(strings.Repeat("A", 16<<10)), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfacePath, SurfaceQuery, SurfaceBody}},
		{Placeholder: accountB, Secret: []byte("short"), Surfaces: []PlaceholderSurface{SurfacePath, SurfaceBody}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(g.DynamicRoutes)
	const big = 1 << 20
	const form = "application/x-www-form-urlencoded"
	const jsonType = "application/json"
	for _, tc := range []struct {
		name, path, header, media, body string
		status                          int
	}{
		{"header-at", "/", accountA, "", "", 204},
		{"header-over", "/", "X" + accountA, "", "", 400},
		{"path-at", "/" + strings.Repeat("p", (16<<10)-6) + accountB, "", "", "", 204},
		{"path-over", "/" + accountA, "", "", "", 400},
		{"query-at", "/?q=" + strings.Repeat(accountA, 3) + strings.Repeat("v", (16<<10)-2), "", "", "", 204},
		{"query-over", "/?q=" + strings.Repeat(accountA, 4), "", "", "", 414},
		{"query-input", "/?a=" + strings.Repeat("v", 64<<10), "", "", "", 414},
		{"body-at", "/", "", jsonType, `"` + strings.Repeat("v", big-2) + `"`, 204},
		{"body-over", "/", "", form, "k=" + strings.Repeat("v", big-1), 413},
		{"json-expansion", "/", "", jsonType, `"` + strings.Repeat(accountA, 64) + `"`, 413},
		{"form-expansion", "/", "", form, "k=" + strings.Repeat(accountA, 64), 413},
		{"json-tail", "/", "", jsonType, `"` + accountA + strings.Repeat("x", big-(16<<10)-1) + `"`, 413},
		{"form-tail", "/", "", form, "k=" + accountA + "&b=" + strings.Repeat("x", big-(16<<10)), 413},
		{"deep-valid", "/", "", jsonType, strings.Repeat("[", 10000) + `"` + accountB + `"` + strings.Repeat("]", 10000), 204},
		{"empty-form", "/", "", form, "", 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			if tc.header != "" {
				h.Set("X-Token", tc.header)
			}
			if tc.media != "" {
				h.Set("Content-Type", tc.media)
			}
			before := calls.Load()
			w := substitutionRequest(t, b, g, protocolHost, "POST", tc.path, h, tc.body)
			if w.Code != tc.status || (calls.Load() != before) != (tc.status == 204) {
				t.Fatalf("status %d, want %d; forwarded=%t", w.Code, tc.status, calls.Load() != before)
			}
		})
	}
	small, err := NewBroker(Config{DynamicCAFile: ca, MaxRequestBodyBytes: 64}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	c := wiringGuest(t, small, g.DynamicRoutes...)
	for _, data := range []string{"k=" + strings.Repeat("a", 63), "k=" + accountA} {
		r, _ := http.NewRequest("POST", "https://"+protocolHost, strings.NewReader(data))
		r.Header.Set("Content-Type", form)
		r.ContentLength = -1
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 413 {
			t.Errorf("chunked input or expanded output escaped configured cap: %d", resp.StatusCode)
		}
	}
}

func TestSubstitutionEncodedLimits(t *testing.T) {
	// Each raw replacement fits with room to spare. The exact boundary is
	// determined by the wire encoding, including earlier fields and quotes.
	const secret = "!!!\" +&\u2028\u2029"
	const query = "%21%21%21%22+%2B%26%E2%80%A8%E2%80%A9"
	const segment = "%21%21%21%22%20+&%E2%80%A8%E2%80%A9"
	const quoted = `!!!\" +&\u2028\u2029`
	const bodyLimit = 64
	var calls atomic.Int32
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		switch r.Header.Get("Content-Type") {
		case "application/json":
			if len(body) != bodyLimit || !strings.HasSuffix(string(body), `\t\u0000`+quoted+`"`) {
				t.Error("wrong JSON encoding at limit")
			}
		case "application/x-www-form-urlencoded":
			if len(body) != bodyLimit || !strings.HasSuffix(string(body), query) {
				t.Error("wrong form encoding at limit")
			}
		default:
			if r.URL.RawQuery != "" {
				if len(r.URL.RawQuery) != 64<<10 || !strings.HasSuffix(r.URL.RawQuery, query) {
					t.Error("wrong query encoding at limit")
				}
			} else if len(r.URL.EscapedPath()) != 16<<10 || !strings.HasSuffix(r.URL.EscapedPath(), segment) {
				t.Error("wrong path encoding at limit")
			}
		}
		w.WriteHeader(204)
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca, MaxRequestBodyBytes: bodyLimit}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	g := protocolGrant()
	g.DynamicRoutes[0].Substitutions = []PlaceholderSubstitution{{
		Placeholder: accountA, Secret: []byte(secret), Surfaces: []PlaceholderSurface{SurfaceQuery, SurfacePath, SurfaceBody},
	}}
	for _, tc := range []struct {
		name, media, prefix, suffix, encoded string
		limit, over                          int
	}{
		{"query", "", "k=" + accountA + "&k=", "", query, 64 << 10, 414},
		{"path", "", "/" + accountA + "/", "", segment, 16 << 10, 400},
		{"form", "application/x-www-form-urlencoded", "k=a&v=", "", query, bodyLimit, 413},
		{"json", "application/json", `  "`, `\t\u0000`, quoted, bodyLimit, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := ""
			if tc.name == "json" {
				end = `"`
			}
			fixed := strings.ReplaceAll(tc.prefix, accountA, tc.encoded) + tc.suffix + tc.encoded + end
			for extra, status := range []int{204, tc.over} {
				input := tc.prefix + strings.Repeat("x", tc.limit-len(fixed)+extra) + tc.suffix + accountA + end
				path, body := "/", input
				h := make(http.Header)
				switch tc.name {
				case "query":
					path, body = "/?"+input, ""
				case "path":
					path, body = input, ""
				default:
					h.Set("Content-Type", tc.media)
				}
				w := substitutionRequest(t, b, g, protocolHost, "POST", path, h, body)
				if w.Code != status {
					t.Fatalf("encoded size %d: got %d, want %d", tc.limit+extra, w.Code, status)
				}
			}
		})
	}
	if calls.Load() != 4 {
		t.Fatal("over-limit encoding reached upstream")
	}
}

func TestSubstitutionRedactionBudget(t *testing.T) {
	var calls atomic.Int32
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		io.WriteString(w, r.Header.Get("X-Fixed")+r.URL.Path+"|"+r.URL.EscapedPath()+"|"+r.URL.RawQuery)
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	var tokens []string
	route := DynamicRoute{Host: protocolHost}
	for i := range 32 {
		token := fmt.Sprintf("credential_%02d", i)
		tokens = append(tokens, token)
		route.Substitutions = append(route.Substitutions, PlaceholderSubstitution{
			Placeholder: token, Secret: []byte(fmt.Sprintf(`key%02d +"`, i)), Surfaces: []PlaceholderSurface{SurfacePath, SurfaceQuery, SurfaceBody},
		})
	}
	g := protocolGrant()
	path := "/" + strings.Join(tokens, "/")
	withQuery := path + "?q=" + strings.Join(tokens, ",")
	body, _ := json.Marshal(tokens)
	for _, tc := range []struct {
		fixed, target, body string
		status              int
	}{
		{"", withQuery, string(body), 200}, // 32 raw + 32 path + 32 query + 32 JSON
		{"one-extra-secret", withQuery, string(body), 403},
		{"one-extra-secret", withQuery, `{}`, 403}, // JSON echoes count even without a JSON substitution
		{"one-extra-secret", path, `{}`, 200},      // unused query forms do not count
		{`key00 +"`, withQuery, string(body), 200}, // duplicate required pattern
	} {
		if tc.fixed != "" {
			route.Headers = map[string][]byte{"X-Fixed": []byte(tc.fixed)}
		}
		g.DynamicRoutes, err = ValidateDynamicRoutes([]DynamicRoute{route})
		if err != nil {
			t.Fatal(err)
		}
		w := substitutionRequest(t, b, g, protocolHost, "POST", tc.target, http.Header{"Content-Type": {"application/json"}}, tc.body)
		ClearDynamicRoutes(g.DynamicRoutes)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "key") || strings.Contains(w.Body.String(), "extra-secret") {
			t.Fatalf("incorrect redaction budget: got %d want %d", w.Code, tc.status)
		}
	}
	if calls.Load() != 3 {
		t.Fatal("over-budget request reached upstream")
	}
}

func TestSubstitutionBodyStreamingAndMedia(t *testing.T) {
	const token = `"` + accountA + `"`
	started := make(chan struct{}, 1)
	received := make(chan string, 1)
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var first [1]byte
		if _, err := io.ReadFull(r.Body, first[:]); err != nil {
			return
		}
		started <- struct{}{}
		data, err := io.ReadAll(r.Body)
		if err == nil {
			received <- string(first[:]) + string(data)
		}
		w.WriteHeader(204)
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	c := wiringGuest(t, b, DynamicRoute{Host: protocolHost, Substitutions: []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte("full-secret"), Surfaces: []PlaceholderSurface{SurfaceBody}, Methods: []string{"POST"}, PathPrefixes: []string{"/active"}},
	}})
	for _, tc := range []struct {
		media, path string
		encoding    []string
	}{
		{"application/json", "/inactive", nil},
		{"application/json; charset=iso-8859-1", "/active", nil},
		{"application/+json", "/active", nil},
		{"application/octet-stream", "/active", nil},
		{"multipart/form-data; boundary=x", "/active", nil},
		{"text/json", "/active", nil},
		{"application/json", "/active", []string{"identity", "gzip"}},
		{"application/json", "/active", []string{"identity, br"}},
		{"application/x-www-form-urlencoded", "/active", []string{"deflate"}},
	} {
		reader, writer := io.Pipe()
		req, _ := http.NewRequest("POST", "https://"+protocolHost+tc.path, reader)
		req.Header.Set("Content-Type", tc.media)
		req.Header["Content-Encoding"] = tc.encoding
		done := make(chan error, 1)
		go func() {
			resp, err := c.Do(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode != 204 {
					err = fmt.Errorf("unexpected status %d", resp.StatusCode)
				}
			}
			done <- err
		}()
		if _, err := io.WriteString(writer, token[:1]); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case err := <-done:
			t.Fatalf("stopped streaming %s: %v", tc.media, err)
		case <-time.After(2 * time.Second):
			writer.Close()
			t.Fatal("buffered an unchecked body")
		}
		io.WriteString(writer, token[1:])
		writer.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := <-received; got != token {
			t.Fatal("changed opaque bytes")
		}
	}
	for _, tc := range []struct{ payload, want string }{
		{token, `"full-secret"`},
		{`{"malformed":`, `{"malformed":`},
	} {
		req, _ := http.NewRequest("POST", "https://"+protocolHost+"/active", strings.NewReader(tc.payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header["Content-Encoding"] = []string{"identity", "IDENTITY"}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatalf("unexpected status %d", resp.StatusCode)
		}
		<-started
		if got := <-received; got != tc.want {
			t.Error("wrong identity payload")
		}
	}
}

func TestSubstitutionBodyHTTP1Reuse(t *testing.T) {
	up, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `"rotatable"` {
			t.Error("unexpected request body")
		}
		w.WriteHeader(204)
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(up))
	if err != nil {
		t.Fatal(err)
	}
	client := wiringGuest(t, b, DynamicRoute{Host: protocolHost, Substitutions: []PlaceholderSubstitution{{Placeholder: accountA, Secret: []byte("rotatable"), Surfaces: []PlaceholderSurface{SurfaceBody}}}})
	for i := range 8 {
		var reused atomic.Bool
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }})
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+protocolHost, strings.NewReader(`"`+accountA+`"`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.ProtoMajor != 1 || resp.StatusCode != 204 || reused.Load() != (i > 0) {
			t.Fatalf("HTTP/1 request %d: status %d, reused %t", i, resp.StatusCode, reused.Load())
		}
	}
}

type substitutionDeadlineWriter struct {
	*httptest.ResponseRecorder
	set func(time.Time)
}

func (w substitutionDeadlineWriter) SetReadDeadline(d time.Time) error { w.set(d); return nil }

func TestSubstitutionReadDeadlineCancellation(t *testing.T) {
	b, err := NewBroker(Config{}, Options{AllowEmptyRoutes: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	for _, cause := range []string{"revoke", "expire", "done"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := protocolGrant()
				g.DynamicRoutes[0].Substitutions = []PlaceholderSubstitution{{Placeholder: accountA, Secret: []byte("synthetic-key"), Surfaces: []PlaceholderSurface{SurfaceBody}}}
				stream, revoke := context.WithCancel(t.Context())
				defer revoke()
				g.StreamCtx = stream
				reader, writer := io.Pipe()
				defer writer.Close()
				req := httptest.NewRequestWithContext(t.Context(), "POST", "/", reader)
				req.Header.Set("Content-Type", "application/json")
				req.Host = protocolHost
				req.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: protocolHost}
				deadlines := make(chan time.Time, 3)
				release := make(chan struct{})
				w := substitutionDeadlineWriter{httptest.NewRecorder(), func(d time.Time) {
					deadlines <- d
					if !d.IsZero() && !d.After(time.Now()) {
						reader.CloseWithError(context.Canceled)
						<-release
					}
				}}
				complete := make(chan struct{})
				go func() {
					defer close(complete)
					b.HandlerForSlot(func(context.Context) (AuthGrant, error) { return g, nil }).ServeHTTP(w, req)
				}()
				synctest.Wait()
				if len(deadlines) != 1 || !(<-deadlines).Equal(g.ExpiresAt) {
					t.Fatal("body read not bounded by lease")
				}
				want := 403
				switch cause {
				case "done":
					// A rejected document completes the read without any upstream call.
					io.WriteString(writer, `{"`+accountA+`":1}`)
					writer.Close()
				case "revoke":
					revoke()
				case "expire":
					time.Sleep(time.Until(g.ExpiresAt))
					want = 410
				}
				synctest.Wait()
				if len(deadlines) != 1 || (<-deadlines).IsZero() != (cause == "done") {
					t.Fatal("expected reset after normal read or immediate deadline on cancellation")
				}
				if cause != "done" {
					select {
					case <-complete:
						t.Fatal("handler returned during deadline callback")
					default:
					}
				}
				close(release)
				<-complete
				synctest.Wait()
				if len(deadlines) != 0 || w.Code != want {
					t.Fatalf("status %d want %d; unexpected late deadlines: %d", w.Code, want, len(deadlines))
				}
			})
		})
	}
}
