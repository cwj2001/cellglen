package guestproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func handshakeRequest() *http.Request {
	r := request("GET", "/echo")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("Upgrade", "WebSocket")
	r.Header.Set("Connection", "keep-alive, UpGrAdE")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
	return r
}

func TestWebSocketHandshakePolicy(t *testing.T) {
	r := handshakeRequest()
	v, problem := InspectValidated(r, "/echo")
	if problem != nil || !v.Request().WebSocket {
		t.Fatalf("valid application handshake: %+v, %v", v.Request(), problem)
	}
	bound := NewOutboundBinding(v)
	r.URL.RawPath = "/echo"
	bound.Bind(r)
	r.Header.Del("Upgrade")
	r.Header.Del("Connection")
	r = r.WithContext(context.WithValue(r.Context(), outboundBindingKey{}, &bound))
	if _, ok := MatchValidatedOutbound(r, "sbx-owned", "current-token", 8080); ok {
		t.Fatal("websocket reused HTTP fast path after rewrite")
	}
	for name, change := range map[string]func(*http.Request){
		"envd":               func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "49983") },
		"CONNECT":            func(r *http.Request) { r.Method = "CONNECT" },
		"POST":               func(r *http.Request) { r.Method = "POST" },
		"body":               func(r *http.Request) { r.ContentLength = 1 },
		"transfer":           func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"h2c":                func(r *http.Request) { r.Header.Set("Upgrade", "h2c") },
		"empty":              func(r *http.Request) { r.Header.Set("Upgrade", "") },
		"duplicate":          func(r *http.Request) { r.Header.Add("Upgrade", "websocket") },
		"missing Upgrade":    func(r *http.Request) { r.Header.Del("Upgrade") },
		"missing Connection": func(r *http.Request) { r.Header.Set("Connection", "upgrade-insecure-requests") },
		"missing key":        func(r *http.Request) { r.Header.Del("Sec-WebSocket-Key") },
		"duplicate key":      func(r *http.Request) { r.Header.Add("Sec-WebSocket-Key", r.Header.Get("Sec-WebSocket-Key")) },
		"bad base64":         func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", "??????????????????????==") },
		"wrong length":       func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAAAA") },
		"missing version":    func(r *http.Request) { r.Header.Del("Sec-WebSocket-Version") },
		"duplicate version":  func(r *http.Request) { r.Header.Add("Sec-WebSocket-Version", "13") },
		"wrong version":      func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "12") },
	} {
		t.Run(name, func(t *testing.T) {
			r := handshakeRequest()
			change(r)
			if _, problem := Inspect(r, "/files"); problem == nil || problem.Status != 403 || problem.Message != "sandbox tunnels and upgrades are not exposed" {
				t.Fatalf("handshake not refused: %v", problem)
			}
		})
	}
}

func TestWebSocketUpgradeOriginPolicy(t *testing.T) {
	const host = "8080-sbx-owned.apps.example"
	const same = "https://" + host
	for _, tc := range []struct {
		name                        string
		h                           http.Header
		allow                       []string
		defaultOK, wantOK, mappedOK bool
	}{
		{name: "absent", defaultOK: true, wantOK: true},
		{name: "same", h: http.Header{"Origin": {same}}, defaultOK: true, wantOK: true},
		{name: "same default listener", h: http.Header{"Origin": {same + ":443"}}, defaultOK: true, wantOK: true},
		{name: "mismatched", h: http.Header{"Origin": {"https://evil.example"}}},
		{name: "mapped listener", h: http.Header{"Origin": {same + ":8443"}}, mappedOK: true},
		{name: "wrong scheme even on mapped listener", h: http.Header{"Origin": {"http://" + host + ":8443"}}},
		{name: "same domain but different sandbox", h: http.Header{"Origin": {"https://8080-sbx-other.apps.example:8443"}}},
		{name: "duplicate", h: http.Header{"Origin": {same, same}}},
		{name: "combined", h: http.Header{"Origin": {same + ", " + same}}},
		{name: "noncanonical duplicate", h: http.Header{"Origin": {same}, "origin": {"https://evil.example"}}},
		{name: "empty", h: http.Header{"Origin": {""}}},
		{name: "nil", h: http.Header{"Origin": nil}},
		{name: "explicit allowlist", h: http.Header{"Origin": {"https://ui.example"}}, allow: []string{"https://ui.example:443"}, wantOK: true},
		{name: "malformed even in allowlist", h: http.Header{"Origin": {same + "/path"}}, allow: []string{same + "/path"}},
		{name: "connection removes origin", h: http.Header{"Origin": {same}, "Connection": {"Upgrade, origin"}}},
		{name: "client relay proof", h: http.Header{"Origin": {"https://evil.example"}, relayWebSocketOriginHeader: {"https://evil.example"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, hostSelection := range []bool{false, true} {
				r := handshakeRequest()
				r.Host = host
				opts := InspectOptions{AllowedWebSocketOrigins: tc.allow}
				if hostSelection {
					opts.SandboxDomain = "apps.example"
					r.Header.Del("E2b-Sandbox-Id")
					r.Header.Del("E2b-Sandbox-Port")
				}
				for k, v := range tc.h {
					r.Header[k] = v
				}
				if got := IsValidWebSocketUpgrade(r); got != tc.defaultOK {
					t.Errorf("default upgrade allowed=%t, want %t", got, tc.defaultOK)
				}
				v, problem := InspectValidatedWithOptions(r, "/echo", opts)
				if tc.wantOK || hostSelection && tc.mappedOK {
					selected := v.Request()
					if problem != nil || !selected.WebSocket || selected.ID != "sbx-owned" || r.Header.Get("Origin") != tc.h.Get("Origin") {
						t.Errorf("valid Origin or selection lost: %+v, %v", selected, problem)
					}
				} else if problem == nil || problem.Status != 403 {
					t.Errorf("invalid Origin allowed: %v", problem)
				}
			}
		})
	}
}

func TestWebSocketOriginUsesConnectionSchemeAndSandboxSuffix(t *testing.T) {
	for _, tc := range []struct {
		name, host, origin string
		cleartext, allow   bool
		want               bool
	}{
		{"both ports mapped", "8080-sbx-owned.apps.example:9443", "https://8080-sbx-owned.apps.example:8443", false, false, true},
		{"ordinary subdomain", "admin.apps.example", "https://admin.apps.example:8443", false, false, false},
		{"nested subdomain", "8080-sbx-owned.nested.apps.example", "https://8080-sbx-owned.nested.apps.example:8443", false, false, false},
		{"invalid guest port", "65536-sbx-owned.apps.example", "https://65536-sbx-owned.apps.example:8443", false, false, false},
		{"same port on ordinary subdomain", "admin.apps.example:8443", "https://admin.apps.example:8443", false, false, true},
		{"explicit mapped ordinary origin", "admin.apps.example", "https://admin.apps.example:8443", false, true, true},
		{"no relaxation outside suffix", "foreign.example", "https://foreign.example:8443", false, false, false},
		{"no relaxation for suffix lookalike", "foreignapps.example", "https://foreignapps.example:8443", false, false, false},
		{"no relaxation at suffix apex", "apps.example", "https://apps.example:8443", false, false, false},
		{"different guest port subdomain", "8080-sbx-owned.apps.example", "https://8081-sbx-owned.apps.example:8443", false, false, false},
		{"TLS request cannot use cleartext origin", "8080-sbx-owned.apps.example", "http://8080-sbx-owned.apps.example", false, false, false},
		{"cleartext cannot use TLS origin", "8080-sbx-owned.apps.example", "https://8080-sbx-owned.apps.example:8443", true, false, false},
		{"explicit cross-scheme origin", "8080-sbx-owned.apps.example", "https://8080-sbx-owned.apps.example:8443", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := handshakeRequest()
			r.Host = tc.host
			r.Header.Set("Origin", tc.origin)
			if tc.cleartext {
				// An absolute-form request target or forwarded header cannot
				// change the connection scheme used by ingress policy.
				r.TLS = nil
				r.Header.Set("X-Forwarded-Proto", "https")
			}
			opts := InspectOptions{SandboxDomain: "Apps.Example"}
			if tc.allow {
				opts.AllowedWebSocketOrigins = []string{tc.origin}
			}
			_, problem := InspectValidatedWithOptions(r, "/echo", opts)
			if (problem == nil) != tc.want {
				t.Fatalf("allowed=%t, want %t (%v)", problem == nil, tc.want, problem)
			}
		})
	}
}

func TestWebSocketOriginSurvivesVerifiedRelayRewrites(t *testing.T) {
	r := handshakeRequest()
	const origin = "https://sandbox.example"
	r.Header.Set("Origin", origin)
	v, problem := InspectValidated(r, "/echo")
	if problem != nil {
		t.Fatal(problem)
	}
	b := NewOutboundBinding(v)
	value, ok := b.ContextValue(outboundBindingKey{})
	if !ok {
		t.Fatal("missing verified gateway binding")
	}
	rewritten := r.Clone(context.WithValue(r.Context(), outboundBindingKey{}, value))
	rewritten.Host = "127.0.0.1:59000"
	selected := v.Request()
	routed, problem := InspectWithTarget(rewritten, selected.ID, selected.Token, selected.GuestPort, "/echo")
	if problem != nil || !routed.WebSocket || rewritten.Header.Get("Origin") != origin {
		t.Fatalf("local Host rewrite lost verified Origin: %+v, %v", routed, problem)
	}
	changed := rewritten.Clone(rewritten.Context())
	changed.Header.Del("Origin")
	if _, problem := InspectWithTarget(changed, selected.ID, selected.Token, selected.GuestPort, "/echo"); problem == nil || problem.Status != 403 {
		t.Fatalf("gateway proof allowed a stripped Origin: %v", problem)
	}

	// The pinned gateway transport re-inspects after stripping private headers
	// and adding its execution selectors; the HTTP hop does not carry context.
	StripPrivateHeaders(rewritten.Header, nil)
	rewritten.Header.Set("E2b-Sandbox-Id", selected.ID)
	rewritten.Header.Set("E2b-Sandbox-Port", "8080")
	if _, problem := InspectWithOptions(rewritten, "/echo", InspectOptions{}); problem != nil {
		t.Fatalf("outgoing relay rejected verified ingress Origin: %v", problem)
	}
	incoming := rewritten.Clone(context.Background())
	if _, problem := InspectWithOptions(incoming, "/echo", InspectOptions{}); problem == nil || problem.Status != 403 {
		t.Fatalf("untrusted request accepted a relay proof: %v", problem)
	}
	for _, raw := range []string{"", "https://evil.example", "https://sandbox.example/path"} {
		changed := incoming.Clone(incoming.Context())
		changed.Header.Set("Origin", raw)
		if _, problem := InspectWithOptions(changed, "/echo", InspectOptions{AllowPublicAppHeader: true}); problem == nil || problem.Status != 403 {
			t.Errorf("relay accepted changed Origin %q: %v", raw, problem)
		}
	}
	duplicate := incoming.Clone(incoming.Context())
	duplicate.Header.Add(relayWebSocketOriginHeader, origin)
	if _, problem := InspectWithOptions(duplicate, "/echo", InspectOptions{AllowPublicAppHeader: true}); problem == nil || problem.Status != 403 {
		t.Fatalf("relay accepted an ambiguous Origin proof: %v", problem)
	}
	relayed, problem := InspectWithOptions(incoming, "/echo", InspectOptions{AllowPublicAppHeader: true})
	if problem != nil || !relayed.WebSocket {
		t.Fatalf("authenticated relay rejected original Origin: %+v, %v", relayed, problem)
	}
	out := incoming.Clone(incoming.Context())
	out.Host = "127.0.0.1:59001"
	StripPrivateHeaders(out.Header, nil)
	if routed, problem := InspectWithTarget(out, selected.ID, selected.Token, selected.GuestPort, "/echo"); problem != nil ||
		!routed.WebSocket || out.Header.Get("Origin") != origin || out.Header.Get(relayWebSocketOriginHeader) != "" {
		t.Fatalf("final Host rewrite changed verified Origin or leaked proof: %+v, %v", routed, problem)
	}
}

type hijackWriter struct {
	*httptest.ResponseRecorder
	conn     net.Conn
	onHijack func()
}

func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.onHijack != nil {
		w.onHijack()
	}
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestUpgradeStreamRevocation(t *testing.T) {
	for _, when := range []string{"normal", "during hijack", "after hijack"} {
		t.Run(when, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			w := &hijackWriter{ResponseRecorder: httptest.NewRecorder(), conn: server}
			r, finish := BindStreamIO(w, handshakeRequest())
			completed := 0
			AfterStreamIO(r.Context(), func() { completed++ })
			if when == "during hijack" {
				w.onHijack = func() { RevokeStreamIO(r.Context()) }
			}
			wrapped := BindUpgradeWriter(r.Context(), w)
			response := &http.Response{StatusCode: 101, Body: server, Header: http.Header{"Connection": {"Upgrade"}}}
			PrepareStreamResponse(r.Context(), wrapped, response)
			if response.Body != server || response.Close || response.Header.Get("Connection") != "Upgrade" {
				t.Fatal("upgrade response lost duplex body or framing")
			}
			conn, _, err := http.NewResponseController(wrapped).Hijack()
			if when == "during hijack" {
				if err == nil || conn != nil || err.Error() != "sandbox stream revoked" {
					t.Fatalf("revoked handshake established: %v", err)
				}
			} else if err != nil || conn != server {
				t.Fatalf("hijack failed: %v", err)
			} else if when == "normal" {
				conn.Close()
			} else {
				RevokeStreamIO(r.Context())
			}
			if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("downstream not closed: %v", err)
			}
			func() {
				defer func() {
					v := recover()
					if when != "normal" && v != http.ErrAbortHandler || when == "normal" && v != nil {
						t.Fatalf("unexpected finish panic: %v", v)
					}
				}()
				finish()
			}()
			if completed != 1 || w.Flushed {
				t.Fatalf("completed %d times, flushed=%v", completed, w.Flushed)
			}
		})
	}
}
