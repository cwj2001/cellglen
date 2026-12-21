package guestproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestDynamicHTTPPorts(t *testing.T) {
	for _, empty := range [][]int{nil, {}} {
		if got, err := NormalizeSandboxHTTPPorts(empty, 0); got != nil || err != nil {
			t.Errorf("empty ports: %v, %v", got, err)
		}
	}
	if _, err := NormalizeSandboxHTTPPorts(nil, -1); err == nil {
		t.Error("accepted negative limit")
	}
	for _, bad := range []int{0, -1, 65536, core.EnvdPort} {
		if _, err := NormalizeSandboxHTTPPorts([]int{80, bad}, 0); err == nil {
			t.Errorf("accepted invalid port %d", bad)
		}
	}

	ports := []int{65535, 8080, 1, 8080, 1}
	before := slices.Clone(ports)
	got, err := NormalizeSandboxHTTPPorts(ports, 3)
	if err != nil || !slices.Equal(got, []int{1, 8080, 65535}) || !slices.Equal(ports, before) {
		t.Fatalf("normalized %v: got %v, %v; input now %v", before, got, err, ports)
	}
	if _, err := NormalizeSandboxHTTPPorts(ports, 2); err == nil {
		t.Error("accepted three distinct ports with a limit of two")
	}
	seventeen := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}
	if got, err := NormalizeSandboxHTTPPorts(seventeen[:16], 0); err != nil || !slices.Equal(got, seventeen[:16]) {
		t.Errorf("at default limit: %v, %v", got, err)
	}
	if _, err := NormalizeSandboxHTTPPorts(seventeen, 0); err == nil {
		t.Error("accepted 17 distinct ports with the default limit")
	}
}

func TestScopedPortToken(t *testing.T) {
	const key, id, port = "sandbox-token", "Sb-1", 8080
	expires := time.Unix(101, 0)
	now := expires.Add(-time.Nanosecond)
	token, err := MintScopedPortToken(key, id, port, expires)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(exp string) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte("scoped_port_v2\x00Sb-1:8080:" + exp))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	sig := sign("101")
	if token != "v2_101."+sig {
		t.Fatalf("unexpected wire format: %q", token)
	}
	if err := VerifyScopedPortToken(key, token, id, port, now); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	for _, at := range []time.Time{expires, expires.Add(time.Second)} {
		if err := VerifyScopedPortToken(key, token, id, port, at); err != ErrExpiredScopedPortToken {
			t.Errorf("at expiry + %v: %v", at.Sub(expires), err)
		}
	}
	tampered := "v2_101." + strings.Repeat("A", len(sig))
	if err := VerifyScopedPortToken(key, tampered, id, port, expires.Add(time.Second)); err != ErrInvalidScopedPortToken {
		t.Errorf("tampered expired token disclosed expiry: %v", err)
	}
	for _, bad := range []string{
		"", "v2_", "v2_101", "v2_." + sig, "v1_101." + sig, "101." + sig,
		token + ".extra", "v2_101.." + sig[1:], token[:len(token)-1], token + "=",
		tampered, "v2_102." + sig, "v2_0101." + sig,
	} {
		if err := VerifyScopedPortToken(key, bad, id, port, now); err != ErrInvalidScopedPortToken {
			t.Errorf("invalid token %q: %v", bad, err)
		}
	}
	for _, exp := range []string{"0101", "+101", "-101", "0", "9223372036854775808"} {
		if err := VerifyScopedPortToken(key, "v2_"+exp+"."+sign(exp), id, port, now); err != ErrInvalidScopedPortToken {
			t.Errorf("noncanonical signed expiry %q: %v", exp, err)
		}
	}
	for _, tc := range []struct {
		key, id string
		port    int
	}{
		{"wrong", id, port}, {key, "sb-1", port}, {key, id, 8081},
	} {
		if err := VerifyScopedPortToken(tc.key, token, tc.id, tc.port, now); err != ErrInvalidScopedPortToken {
			t.Errorf("wrong credentials or scope %+v: %v", tc, err)
		}
	}
}

func TestScopedPortTokenInvalidInputs(t *testing.T) {
	expires := time.Unix(101, 0)
	for _, tc := range []struct {
		key, id string
		port    int
	}{
		{"", "sbx", 80}, {"key", "", 80}, {"key", "bad:id", 80}, {"key", "-sbx", 80},
		{"key", "sbx", 0}, {"key", "sbx", -1}, {"key", "sbx", 65536}, {"key", "sbx", core.EnvdPort},
	} {
		if token, err := MintScopedPortToken(tc.key, tc.id, tc.port, expires); token != "" || err != ErrInvalidScopedPortToken {
			t.Errorf("mint for %+v: %q, %v", tc, token, err)
		}
		// A correct MAC must not override the target restrictions.
		token := "v2_101." + scopedPortSignature(tc.key, tc.id, tc.port, "101")
		if err := VerifyScopedPortToken(tc.key, token, tc.id, tc.port, time.Unix(100, 0)); err != ErrInvalidScopedPortToken {
			t.Errorf("verify for %+v: %v", tc, err)
		}
	}
	for _, sec := range []int64{-1, 0} {
		if _, err := MintScopedPortToken("key", "sbx", 80, time.Unix(sec, 0)); err != ErrInvalidScopedPortToken {
			t.Errorf("mint with expiry %d: %v", sec, err)
		}
	}
}

func TestScopedPortTokenFileSeparation(t *testing.T) {
	now := time.Unix(100, 0)
	for _, op := range []string{"read", "write"} {
		auth := SignedFileAuth{Path: "scoped_port_v2", Operation: op, Username: "8080", Expiration: "101"}
		auth.Signature = SignFileHMAC("key", auth.Path, op, auth.Username, auth.Expiration)
		for _, bad := range []string{auth.Signature, "v2_101." + strings.TrimPrefix(auth.Signature, "v2_")} {
			if err := VerifyScopedPortToken("key", bad, op, 8080, now); err != ErrInvalidScopedPortToken {
				t.Errorf("file %s signature as a port token: %v", op, err)
			}
		}
		token, err := MintScopedPortToken("key", op, 8080, time.Unix(101, 0))
		if err != nil {
			t.Fatal(err)
		}
		auth.Signature = "v2_" + strings.TrimPrefix(token, "v2_101.")
		if VerifySignedFile("key", auth, now) {
			t.Errorf("port token authorized a file %s", op)
		}
	}
}

func TestDynamicApplicationPortSelectionAndLiveAccess(t *testing.T) {
	const id, key, port = "Sb-1", "current-sandbox-token", 49100
	portText := strconv.Itoa(port)
	i := core.Instance{
		ID: id, AccessToken: key,
		Ports:    []core.PortMapping{{GuestPort: port}, {GuestPort: port + 1}, {GuestPort: core.EnvdPort}},
		Metadata: map[string]string{HTTPPortsMetadata: `[49100,49100]`},
	}
	expires := time.Now().Add(time.Hour)
	mint := func(id string, port int, at time.Time) string {
		t.Helper()
		token, err := MintScopedPortToken(key, id, port, at)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	scoped := mint(id, port, expires)
	for _, mode := range []string{"http headers", "https host", "websocket host"} {
		t.Run(mode, func(t *testing.T) {
			for _, token := range []string{key, scoped} {
				host := portText + "-" + id + ".apps.example"
				var r *http.Request
				switch mode {
				case "http headers":
					r = httptest.NewRequest(http.MethodGet, "http://gateway.example/app", nil)
					r.Header.Set("E2b-Sandbox-Id", id)
					r.Header.Set("E2b-Sandbox-Port", portText)
				case "https host":
					r = httptest.NewRequest(http.MethodGet, "https://"+host+"/app", nil)
				case "websocket host":
					r = handshakeRequest()
					r.Host = host
					r.Header.Del("E2b-Sandbox-Id")
					r.Header.Del("E2b-Sandbox-Port")
					r.Header.Set("Origin", "https://"+host)
				}
				r.Header.Set("X-Access-Token", token)
				v, problem := InspectValidatedWithOptions(r, "/app", InspectOptions{SandboxDomain: "apps.example"})
				selected := v.Request()
				if problem != nil || selected.ID != id || selected.GuestPort != port || selected.Token != token || selected.PublicApp ||
					selected.WebSocket != (mode == "websocket host") {
					t.Fatalf("wrong app selection: %+v, %v", selected, problem)
				}
				if problem := selected.CheckAccess(&i, nil); problem != nil {
					t.Fatalf("live mapped app rejected: %v", problem)
				}
			}
		})
	}
	for _, tc := range []struct {
		name, id, token string
		port, status    int
	}{
		{"wrong execution", "Sb-2", scoped, port, 401},
		{"wrong token claim ID", id, mint("sb-1", port, expires), port, 401},
		{"wrong token claim port", id, scoped, port + 1, 401},
		{"expired", id, mint(id, port, time.Unix(1, 0)), port, 401},
		{"reserved envd", id, scoped, core.EnvdPort, 401},
		{"mapped but undeclared", id, key, port + 1, 403},
		{"unmapped token grant", id, mint(id, port+2, expires), port + 2, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(http.MethodGet, "/health")
			r.Header.Set("E2b-Sandbox-Id", tc.id)
			r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(tc.port))
			r.Header.Set("X-Access-Token", tc.token)
			selected, problem := Inspect(r, "/health")
			if problem != nil {
				t.Fatalf("authentication attempted before live inspection: %v", problem)
			}
			if problem := selected.CheckAccess(&i, nil); problem == nil || problem.Status != tc.status {
				t.Fatalf("wanted %d, got %v", tc.status, problem)
			}
		})
	}

	tcp := tcpTestRequest()
	tcp.Header.Set("E2b-Sandbox-Id", id)
	tcp.Header.Set("E2b-Sandbox-Port", portText)
	i.Metadata[TCPPortsMetadata] = id + ":[" + portText + "]"
	for _, tc := range []struct {
		token  string
		status int
	}{{key, 0}, {scoped, 401}} {
		tcp.Header.Set("X-Access-Token", tc.token)
		v, problem := InspectTCPTunnel(tcp, "")
		if problem != nil {
			t.Fatal(problem)
		}
		selected := v.Request()
		if problem := selected.CheckAccess(&i, nil); tc.status == 0 && problem != nil || tc.status != 0 && (problem == nil || problem.Status != tc.status) {
			t.Fatalf("TCP grant ignored credential scope: %v", problem)
		}
	}
	i.AccessToken = "replacement"
	selected := TargetSelection(t.Context(), id, scoped, port)
	if problem := selected.CheckAccess(&i, nil); problem == nil || problem.Status != 401 {
		t.Fatalf("old scoped credential survived rotation: %v", problem)
	}
}

func TestDynamicPortDeclarationsCannotWidenLiveAccess(t *testing.T) {
	i := core.Instance{
		ID: "sbx-owned", AccessToken: "current-token",
		Ports:    []core.PortMapping{{GuestPort: 8080, HostPort: 59000}, {GuestPort: core.EnvdPort, HostPort: 59001}},
		Metadata: make(map[string]string),
	}
	r := request(http.MethodGet, "/")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Del("X-Access-Token")
	public := []int{8080}
	selected, problem := InspectWithOptions(r, "/", InspectOptions{PublicAppPorts: public})
	if problem != nil || !selected.PublicApp || selected.CheckAccess(&i, public) != nil {
		t.Fatalf("legacy public app denied without declaration: %+v, %v", selected, problem)
	}
	if problem := selected.CheckAccess(&i, nil); problem == nil || problem.Status != 401 {
		t.Fatalf("ingress public policy replaced the node's public opt-in: %v", problem)
	}
	for _, raw := range []string{"", "null", `{"8080":true}`, "[]", "[8081]", "[8080,8081]", "[8080,49983]", "[8080,0]", "[8080,65536]", "[8080,null]"} {
		i.Metadata[HTTPPortsMetadata] = raw
		if problem := selected.CheckAccess(&i, public); problem == nil || problem.Status != 403 {
			t.Errorf("declaration %q granted app access: %v", raw, problem)
		}
	}
	i.Metadata[HTTPPortsMetadata] = "[8080]"
	if problem := selected.CheckAccess(&i, public); problem != nil {
		t.Fatalf("valid mapped public declaration denied: %v", problem)
	}
	r.Header.Set("X-Access-Token", "v2_bad")
	selected, problem = InspectWithOptions(r, "/", InspectOptions{PublicAppPorts: public})
	if problem != nil || selected.PublicApp {
		t.Fatalf("supplied token fell back to public access: %+v, %v", selected, problem)
	}
	if problem := selected.CheckAccess(&i, public); problem == nil || problem.Status != 401 {
		t.Fatalf("bogus scoped token granted public access: %v", problem)
	}
}

func TestWebSocketOrigin(t *testing.T) {
	const host = "8080-sbx.apps.example"
	allowed := []string{"*", "bad", "HTTPS://App.Example.", "http://local.example:8080"}
	for _, tc := range []struct {
		origin, sandbox string
		allow           []string
		want            bool
	}{
		{"", "", nil, true},
		{"https://" + host, host, nil, true},
		{"HTTPS://8080-SBX.apps.Example.:443", host, nil, true},
		{"https://" + host, host + ".:443", nil, true},
		{"http://" + host, host + ":80", nil, true},
		{"http://" + host + ":80", host, nil, true},
		{"http://" + host + ":9999", host, nil, false},
		{"https://" + host + ":80", host, nil, false},
		{"https://" + host + ":8443", host + ":8443", nil, true},
		{"https://" + host, host + ":8443", nil, false},
		{"https://" + host + ".evil.com", host, nil, false},
		{"https://sub." + host, host, nil, false},
		{"http://127.0.0.1:8080", "127.0.0.1:8080", nil, true},
		{"http://[::1]:8080", "[::1]:8080", nil, true},
		{"https://[::1]", "[::1]", nil, true},
		{"http://[::1]:8080", "[::1]", nil, false},
		{"https://app.example", host, allowed, true},
		{"https://app.example:443", "", allowed, true},
		{"http://local.example:8080", "bad:host", allowed, true},
		{"http://app.example", host, allowed, false},
		{"http://app.example:443", host, allowed, false},
		{"https://app.example:8443", host, allowed, false},
		{"https://app.example.evil.com", host, allowed, false},
		{"https://app.example", "", []string{"*"}, false},
		{"https://app.example", "", nil, false},
	} {
		err := ValidateWebSocketOrigin(tc.origin, tc.allow, tc.sandbox)
		if (err == nil) != tc.want {
			t.Errorf("origin %q, sandbox %q, allow %q: want allowed=%t, got %v", tc.origin, tc.sandbox, tc.allow, tc.want, err)
		}
	}
}

func TestWebSocketOriginMalformed(t *testing.T) {
	for _, raw := range []string{
		"null", "NULL", " null ", " ", "\t", "*", "ws://app.example", "javascript:alert(1)", "file://app.example",
		"https:", "https:app.example", "https://", "https://:443", "https://app.example/", "https://app.example/path",
		"https://app.example?q=1", "https://app.example?", "https://app.example#frag", "https://app.example#",
		"https://user:pass@app.example", " https://app.example", "https://app.example ", "https://app.\nexample",
		"https://app.\u00a0example", "https://app.example\x00", "https://app.example..", "https://*.example",
		"https://app.example:", "https://app.example:0", "https://app.example:0443", "https://app.example:65536",
		"https://app.example:abc", "https://app.example:443:443", "https://::1", "https://[::1", "https://[app.example]",
	} {
		if ValidateWebSocketOrigin(raw, []string{raw}, "app.example") == nil {
			t.Errorf("accepted malformed origin %q", raw)
		}
		if ValidateWebSocketOrigin("https://app.example", []string{raw}, "") == nil {
			t.Errorf("matched malformed allowlist entry %q", raw)
		}
	}
	for _, host := range []string{"app.example:", "app.example:0443", "app.example:443:443", "app.example..", "app.example/", "user@app.example", "https://app.example", "[app.example]"} {
		if ValidateWebSocketOrigin("https://app.example", nil, host) == nil {
			t.Errorf("matched malformed sandbox host %q", host)
		}
	}
}
