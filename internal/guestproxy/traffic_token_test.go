package guestproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestDeriveTrafficAccessToken(t *testing.T) {
	const want = "d42d8adafd180638166413273b57341a93dbf05bab148f226a1f06193207dfa4"
	if got := DeriveTrafficAccessToken("master-token", "sandbox"); got != want {
		t.Fatalf("traffic token does not match the HMAC-SHA256 wire format: %q", got)
	}
}

func TestTrafficTokenAuthenticationIsolation(t *testing.T) {
	const id, master, app, undeclared = "sandbox", "master-token", 49999, 49998
	i := core.Instance{ID: id, AccessToken: master, Ports: []core.PortMapping{
		{GuestPort: core.EnvdPort}, {GuestPort: undeclared}, {GuestPort: app},
	}, Metadata: map[string]string{HTTPPortsMetadata: "[49999]", TCPPortsMetadata: "sandbox:[49999]"}}
	traffic := DeriveTrafficAccessToken(master, id)
	wrongTraffic := DeriveTrafficAccessToken(master, "other-sandbox")
	scoped, err := MintScopedPortToken(master, id, app, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	files := "/files?" + (url.Values{"path": {"/tmp/file"}, "signature": {SignFileV1(master, "/tmp/file", "read", "", "")}}).Encode()
	opts := InspectOptions{SandboxDomain: "apps.example", PublicAppPorts: []int{app}, AllowScopedPortCookie: true}
	for _, tc := range []struct {
		name, path string
		port       int
		header     http.Header
		want       int
	}{
		{"traffic alone", "/execute", app, http.Header{HeaderTrafficAccessToken: {traffic}}, 0},
		{"both valid", "/execute", app, http.Header{HeaderTrafficAccessToken: {traffic}, "X-Access-Token": {master}}, 0},
		{"no cookie or public fallback", "/execute", app, http.Header{HeaderTrafficAccessToken: {wrongTraffic}}, 401},
		{"valid master does not rescue invalid traffic", "/execute", app, http.Header{HeaderTrafficAccessToken: {wrongTraffic}, "X-Access-Token": {master}}, 401},
		{"scoped token does not satisfy dual auth", "/execute", app, http.Header{HeaderTrafficAccessToken: {traffic}, "X-Access-Token": {scoped}}, 401},
		{"empty access token is not absent", "/execute", app, http.Header{HeaderTrafficAccessToken: {traffic}, "X-Access-Token": {""}}, 401},
		{"empty traffic token is not absent", "/execute", app, http.Header{HeaderTrafficAccessToken: {""}, "X-Access-Token": {master}}, 401},
		{"duplicate", "/execute", app, http.Header{HeaderTrafficAccessToken: {traffic, traffic}}, 401},
		{"joined duplicate", "/execute", app, http.Header{HeaderTrafficAccessToken: {traffic + "," + traffic}}, 401},
		{"noncanonical key", "/execute", app, http.Header{"e2b-traffic-access-token": {traffic}}, 401},
		{"envd rejects both", "/health", core.EnvdPort, http.Header{HeaderTrafficAccessToken: {traffic}, "X-Access-Token": {master}}, 401},
		{"envd cannot use signed URL", files, core.EnvdPort, http.Header{HeaderTrafficAccessToken: {traffic}}, 401},
		{"bootstrap cannot issue cookie", PortCookieBootstrapPath + "?token=" + scoped, app, http.Header{HeaderTrafficAccessToken: {traffic}}, 401},
		{"undeclared app port", "/execute", undeclared, http.Header{HeaderTrafficAccessToken: {traffic}}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://"+strconv.Itoa(tc.port)+"-"+id+".apps.example"+tc.path, nil)
			r.Header = tc.header.Clone()
			r.AddCookie(opts.NewScopedPortCookie(scoped))
			if !HasSelection(r) {
				t.Fatal("traffic credential did not select the data plane")
			}
			selected, problem := InspectWithOptions(r, r.URL.EscapedPath(), opts)
			if problem == nil {
				if selected.TrafficToken == "" || selected.PublicApp || selected.CookieToken || selected.SignedFile != nil {
					t.Fatal("traffic token did not select exclusive application authentication")
				}
				problem = selected.CheckAccess(&i, opts.PublicAppPorts)
			}
			if (problem == nil) != (tc.want == 0) || problem != nil && problem.Status != tc.want {
				t.Fatalf("authorization error = %#v, want status %d", problem, tc.want)
			}
		})
	}

	// An empty sandbox secret must not make a publicly computable HMAC valid.
	uninitialized := i
	uninitialized.AccessToken = ""
	selected := Request{ID: id, GuestPort: app, TrafficToken: DeriveTrafficAccessToken("", id)}
	if problem := selected.CheckAccess(&uninitialized, nil); problem == nil || problem.Status != http.StatusUnauthorized {
		t.Fatal("uninitialized binding accepted a traffic token")
	}
}

func TestTrafficTokenCannotAuthorizeTCPTunnel(t *testing.T) {
	const id, master, port = "sandbox", "master-token", 49999
	i := core.Instance{ID: id, AccessToken: master, Ports: []core.PortMapping{{GuestPort: port}},
		Metadata: map[string]string{TCPPortsMetadata: `sandbox:[49999]`}}
	r := httptest.NewRequest(http.MethodGet, "http://sandbox.example/", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", TCPTunnelUpgradeProtocol)
	r.Header.Set(HeaderTCPTunnelVersion, TCPTunnelProtocolVersion)
	r.Header.Set("E2b-Sandbox-Id", id)
	r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(port))
	r.Header.Set("X-Access-Token", master)
	v, problem := InspectTCPTunnel(r, "")
	if problem != nil {
		t.Fatal(problem)
	}
	selected := v.Request()
	if problem = selected.CheckAccess(&i, nil); problem != nil {
		t.Fatal(problem)
	}
	traffic := DeriveTrafficAccessToken(master, id)
	r.Header.Set(HeaderTrafficAccessToken, traffic)
	if _, problem := InspectTCPTunnel(r, ""); problem == nil || problem.Status != http.StatusUnauthorized {
		t.Fatal("TCP ingress ignored the explicit traffic token")
	}
	selected.TrafficToken = traffic
	if problem := selected.CheckAccess(&i, nil); problem == nil || problem.Status != http.StatusUnauthorized {
		t.Fatal("TCP admission fell back to the master token")
	}
}

func TestTrafficTokenPinnedForLocalForwarding(t *testing.T) {
	const id, app = "sandbox", 49999
	traffic := DeriveTrafficAccessToken("master", id)
	r := httptest.NewRequest(http.MethodPost, "http://49999-sandbox.apps.example/execute", nil)
	r.Header.Set(HeaderTrafficAccessToken, traffic)
	opts := InspectOptions{SandboxDomain: "apps.example"}
	v, problem := InspectValidatedWithOptions(r, "/execute", opts)
	if problem != nil {
		t.Fatal(problem)
	}
	ctx := WithTrafficTokenAuth(r.Context(), traffic)
	handoff := NewOutboundBinding(v)
	out := r.Clone(ctx)
	// Bind the rewritten guest URL, including the gateway's escaped path.
	out.URL.Path, out.URL.RawPath = v.Request().Path, v.Request().RawPath
	out.Trailer = http.Header{"e2b-traffic-access-token": {"injected"}, "Other": {"kept"}}
	StripPrivateHeaders(out.Header, nil)
	StripPrivateHeaders(out.Trailer, nil)
	for _, h := range []http.Header{out.Header, out.Trailer} {
		if _, found := strictHeader(h, HeaderTrafficAccessToken); found {
			t.Fatal("traffic credential survived private field stripping")
		}
	}
	if out.Trailer.Get("Other") != "kept" {
		t.Fatal("stripping removed an ordinary trailer")
	}
	handoff.Bind(out)
	out = out.WithContext(context.WithValue(ctx, outboundBindingKey{}, &handoff))
	if selected, ok := MatchValidatedOutbound(out, id, "", app); !ok || selected.TrafficToken != traffic {
		t.Fatal("validated application handoff lost its traffic token")
	}
	slow, problem := InspectWithTargetOptions(out, id, "", app, "/execute", opts)
	if problem != nil || slow.TrafficToken != traffic {
		t.Fatal("target reinspection lost its traffic token")
	}
	changed := out.WithContext(WithTrafficTokenAuth(out.Context(), strings.Repeat("0", 64)))
	if _, ok := MatchValidatedOutbound(changed, id, "", app); ok {
		t.Fatal("modified traffic credential reused validation")
	}
}
