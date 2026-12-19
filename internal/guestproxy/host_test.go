package guestproxy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestSandboxDomainAndHost(t *testing.T) {
	label := strings.Repeat("x", 63)
	maxDomain := strings.Repeat(label+".", 3) + label[:61]
	for _, value := range []string{"", "x", "APP-1.Example", maxDomain} {
		if got, err := NormalizeSandboxDomain(value); err != nil || got != strings.ToLower(value) {
			t.Errorf("normalize %q: %q, %v", value, got, err)
		}
	}
	for _, bad := range []string{".example", "example.", "a..b", "-a", "a-", "a_b", "a b", "a\t", "é", "K", "https://host", "host:443", "host/path", "*.example", "192.0.2.1", "::1", "[::1]", label + "x", maxDomain + "x"} {
		if _, err := NormalizeSandboxDomain(bad); err == nil {
			t.Errorf("accepted invalid domain %q", bad)
		}
	}
	const domain = "apps.example"
	for _, host := range []string{"8080-sBx-123.apps.example", "8080-sBx-123.ApPs.Example:443", "8080-sBx-123.apps.example.", "8080-sBx-123.APPS.EXAMPLE.:65535"} {
		p, id, ok := ParseSandboxHost(host, domain)
		if !ok || p != 8080 || id != "sBx-123" || !HasHostSelection(&http.Request{Host: host}, domain) {
			t.Errorf("lost selector from %q: %d %q %t", host, p, id, ok)
		}
	}
	for _, host := range []string{"", "apps.example", "evil.8080-id.apps.example", "80-id.sub.apps.example", "80-id.apps.example.evil", "80-id.apps.example..", "80-id.apps.example:0", "80-id.apps.example:080", "80-id.apps.example:65536", "80-id.apps.example:", "80-id.apps.example:80:80", "[::1]:8080", "080-id.apps.example", "0-id.apps.example", "65536-id.apps.example", "80-.apps.example", "80--id.apps.example", "80-ä.apps.example", "80-i/d.apps.example", "80-" + strings.Repeat("a", 65) + ".apps.example"} {
		if p, id, ok := ParseSandboxHost(host, domain); ok || id != "" || p != 0 || HasHostSelection(&http.Request{Host: host}, domain) {
			t.Errorf("accepted bad host %q", host)
		}
	}
	if _, _, ok := ParseSandboxHost("80-id.apps.example", ""); ok || HasHostSelection(nil, domain) {
		t.Fatal("disabled or missing host selected a sandbox")
	}
}

func TestPublicAppPortPolicy(t *testing.T) {
	for _, bad := range [][]int{{core.EnvdPort}, {0}, {-1}, {65536}, {8080, 80, 8080}} {
		if _, err := NormalizePublicAppPorts(bad); err == nil {
			t.Errorf("accepted public ports %v", bad)
		}
	}
	if got, err := NormalizePublicAppPorts([]int{}); got != nil || err != nil {
		t.Fatalf("empty list: %v, %v", got, err)
	}
	ports := []int{65535, 1, 8080}
	got, err := NormalizePublicAppPorts(ports)
	if err != nil || !slices.Equal(got, []int{1, 8080, 65535}) || ports[0] != 65535 {
		t.Fatalf("public ports not independently sorted: %v, %v", got, err)
	}
}

func TestHostSelectionConflictsAndAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name          string
		port          string
		headers       http.Header
		public, relay bool
		want          int
	}{
		{"host only", "8080", http.Header{"X-Access-Token": {"secret"}}, false, false, 200},
		{"agree", "8080", http.Header{"X-Access-Token": {"secret"}, "E2b-Sandbox-Id": {"Sb-X"}, "E2b-Sandbox-Port": {"8080"}}, false, false, 200},
		{"other ID", "8080", http.Header{"E2b-Sandbox-Id": {"sb-x"}}, true, false, 401},
		{"empty ID", "8080", http.Header{"E2b-Sandbox-Id": {""}}, true, false, 401},
		{"duplicate ID", "8080", http.Header{"E2b-Sandbox-Id": {"Sb-X", "Sb-X"}}, true, false, 401},
		{"other port", "8080", http.Header{"E2b-Sandbox-Port": {"8081"}}, true, false, 403},
		{"empty port", "8080", http.Header{"E2b-Sandbox-Port": nil}, true, false, 403},
		{"duplicate port", "8080", http.Header{"E2b-Sandbox-Port": {"8080", "8080"}}, true, false, 403},
		{"default private", "8080", nil, false, false, 401},
		{"opt in", "8080", nil, true, false, 200},
		{"other app", "8081", nil, true, false, 401},
		{"never envd", "49983", http.Header{"X-Cellglen-Public-App": {"1"}}, true, true, 401},
		{"missing token value", "8080", http.Header{"X-Access-Token": nil}, true, false, 401},
		{"empty token", "8080", http.Header{"X-Access-Token": {""}}, true, false, 401},
		{"duplicate token", "8080", http.Header{"X-Access-Token": {"secret", "secret"}}, true, false, 401},
		{"token precedence", "8080", http.Header{"X-Access-Token": {"secret"}}, true, false, 200},
		{"spoofed opt in", "8080", http.Header{"X-Cellglen-Public-App": {"1"}}, false, false, 401},
		{"authenticated relay", "8080", http.Header{"X-Cellglen-Public-App": {"1"}}, false, true, 200},
		{"duplicate marker", "8080", http.Header{"X-Cellglen-Public-App": {"1", "1"}}, false, true, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://"+tc.port+"-Sb-X.example/files", nil)
			r.Header = tc.headers
			opts := InspectOptions{SandboxDomain: "example", AllowPublicAppHeader: tc.relay}
			if tc.public {
				opts.PublicAppPorts = []int{8080}
			}
			v, problem := InspectValidatedWithOptions(r, "/files", opts)
			got := v.Request()
			if tc.want != 200 {
				if problem == nil || problem.Status != tc.want || got != (Request{}) {
					t.Fatalf("wanted %d, got %+v, %v", tc.want, got, problem)
				}
				return
			}
			if problem != nil || got.ID != "Sb-X" || got.GuestPort != 8080 || got.Token != r.Header.Get("X-Access-Token") || got.PublicApp != (got.Token == "") {
				t.Fatalf("wrong selection: %+v, %v", got, problem)
			}
		})
	}
}
