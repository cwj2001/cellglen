package guestproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestScopedPortCookieSelection(t *testing.T) {
	const id, port = "sandbox", 8080
	const master = "sandbox-master-token"
	token, err := MintScopedPortToken(master, id, port, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	opts := InspectOptions{SandboxDomain: "apps.example.com", AllowScopedPortCookie: true, PublicAppPorts: []int{port}}
	instance := &core.Instance{ID: id, AccessToken: master, Ports: []core.PortMapping{{GuestPort: port, HostPort: 1}}}
	for _, tc := range []struct {
		name, host, cookie string
		headers            []string
		disabled           bool
		wantToken          string
		wantCookie, public bool
		status             int
	}{
		{name: "matched host", cookie: token, wantToken: token, wantCookie: true},
		{name: "explicit token wins", cookie: master, headers: []string{master}, wantToken: master},
		{name: "empty header pins authentication", cookie: token, headers: []string{""}, status: 401},
		{name: "duplicate header pins authentication", cookie: token, headers: []string{master, master}, status: 401},
		{name: "master cookie does not fall back to public", cookie: master, status: 401},
		{name: "empty cookie permits public port", public: true},
		{name: "non-sandbox host ignores cookie", host: "app.example.com", cookie: master, public: true},
		{name: "envd ignores cookie", host: "49983-sandbox.apps.example.com", cookie: token, status: 401},
		{name: "disabled cookie does not authenticate", disabled: true, cookie: token, public: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := tc.host
			if host == "" {
				host = "8080-sandbox.apps.example.com"
			}
			r := httptest.NewRequest(http.MethodGet, "https://"+host+"/health", nil)
			if tc.host == "app.example.com" {
				r.Header.Set("E2b-Sandbox-Id", id)
				r.Header.Set("E2b-Sandbox-Port", "8080")
			}
			r.AddCookie(opts.NewScopedPortCookie(tc.cookie))
			if tc.headers != nil {
				r.Header["X-Access-Token"] = tc.headers
			}
			policy := opts
			policy.AllowScopedPortCookie = !tc.disabled
			selected, problem := InspectWithOptions(r, r.URL.EscapedPath(), policy)
			if tc.status != 0 {
				if problem == nil || problem.Status != tc.status {
					t.Fatalf("inspection = %v, want HTTP %d", problem, tc.status)
				}
				return
			}
			if problem != nil || selected.Token != tc.wantToken || selected.CookieToken != tc.wantCookie || selected.PublicApp != tc.public {
				t.Fatal("incorrect credential selection")
			}
			if err := selected.CheckAccess(instance, opts.PublicAppPorts); err != nil {
				t.Fatalf("access: %v", err)
			}
		})
	}
}

func TestScopedPortCookieIngressOrigin(t *testing.T) {
	const origin = "https://8080-sandbox.apps.example.com"
	const sibling = "https://8080-other.apps.example.com"
	opts := InspectOptions{SandboxDomain: "apps.example.com", AllowScopedPortCookie: true, AllowPublicAppHeader: true}
	for _, tc := range []struct {
		method string
		header http.Header
		allow  bool
	}{
		{"GET", http.Header{"Origin": {sibling}}, true},
		{"HEAD", nil, true},
		{"OPTIONS", nil, true},
		{"POST", http.Header{"Origin": {origin}}, true},
		{"POST", http.Header{"Origin": {sibling}, "Sec-Fetch-Site": {"same-origin"}}, false},
		{"POST", http.Header{"Origin": {origin + ":8443"}}, false},
		{"POST", http.Header{"Origin": {"http://8080-sandbox.apps.example.com"}}, false},
		{"POST", http.Header{"Origin": {""}, "Sec-Fetch-Site": {"none"}}, false},
		{"POST", http.Header{"Origin": {origin, origin}}, false},
		{"POST", http.Header{"Origin": {origin}, "Connection": {"keep-alive, Origin"}}, false},
		{"POST", nil, false},
		{"PUT", http.Header{"Sec-Fetch-Site": {"same-origin"}}, true},
		{"PATCH", http.Header{"Sec-Fetch-Site": {"none"}}, true},
		{"DELETE", http.Header{"Sec-Fetch-Site": {"same-site"}}, false},
		{"DELETE", http.Header{"Sec-Fetch-Site": {"same-origin", "none"}}, false},
	} {
		r := httptest.NewRequest(tc.method, origin+"/action", nil)
		r.AddCookie(opts.NewScopedPortCookie("v2_scoped"))
		for k, v := range tc.header {
			r.Header[k] = v
		}
		v, problem := InspectValidatedWithOptions(r, "/action", opts)
		if tc.allow {
			if problem != nil || !v.Request().CookieToken {
				t.Fatalf("%s %v: expected cookie access, got %v", tc.method, tc.header, problem)
			}
		} else if problem == nil || problem.Status != http.StatusForbidden {
			t.Fatalf("%s %v: expected 403, got %v", tc.method, tc.header, problem)
		}
	}
}

func TestPortCookieModesNeverMatchMaster(t *testing.T) {
	const id, port = "sandbox", 8080
	i := &core.Instance{ID: id, AccessToken: "v2_master-access-token", Ports: []core.PortMapping{{GuestPort: port, HostPort: 1}}}
	if e := (&Request{ID: id, GuestPort: port, Token: i.AccessToken}).CheckAccess(i, nil); e != nil {
		t.Fatalf("ordinary header should still accept the master: %v", e)
	}
	for _, bootstrap := range []bool{false, true} {
		selected := TargetSelection(WithPortCookieAuth(t.Context(), bootstrap), id, i.AccessToken, port)
		if e := selected.CheckAccess(i, []int{port}); e == nil || e.Status != 401 {
			t.Fatalf("bootstrap=%v mapped master check = %v", bootstrap, e)
		}
		if e := selected.CheckDirectAccess(i, []int{port}, true); e == nil || e.Status != 401 {
			t.Fatalf("bootstrap=%v direct master check = %v", bootstrap, e)
		}
	}
}
