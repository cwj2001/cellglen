package guestproxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func request(method, pathname string) *http.Request {
	r := httptest.NewRequest(method, "https://sandbox.example/", nil)
	r.URL.Path = pathname
	r.Header.Set("E2b-Sandbox-Id", "sbx-owned")
	r.Header.Set("E2b-Sandbox-Port", "49983")
	r.Header.Set("X-Access-Token", "current-token")
	return r
}

func TestInspectKeepsGuestSelectionAndCanonicalRoute(t *testing.T) {
	r := request(http.MethodPost, "/process.Process/Start")
	r.SetBasicAuth("user", "")
	got, err := Inspect(r, "/%70rocess.Process/Start")
	if err != nil || got.ID != "sbx-owned" || got.Token != "current-token" || got.Path != "/process.Process/Start" {
		t.Fatalf("accepted data-plane request changed: %#v %v", got, err)
	}
	if user, password, ok := r.BasicAuth(); !ok || user != "user" || password != "" {
		t.Fatal("inspection mutated guest user selection")
	}
}

func TestInspectAcceptsGuestObservationRoutes(t *testing.T) {
	for _, pathname := range []string{"/envs", "/metrics"} {
		t.Run(pathname, func(t *testing.T) {
			r := request(http.MethodGet, pathname)
			got, err := Inspect(r, pathname)
			if err != nil || got.ID != "sbx-owned" || got.Token != "current-token" || got.GuestPort != 49983 || got.Path != pathname || got.RawPath != "" {
				t.Fatalf("guest observation selector/path rejected or changed: %#v %v", got, err)
			}
		})
	}
}

func TestInspectRejectsGuestObservationContractViolations(t *testing.T) {
	cases := []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"post", func(r *http.Request) { r.Method = http.MethodPost }, http.StatusForbidden},
		{"head", func(r *http.Request) { r.Method = http.MethodHead }, http.StatusForbidden},
		{"put", func(r *http.Request) { r.Method = http.MethodPut }, http.StatusForbidden},
		{"patch", func(r *http.Request) { r.Method = http.MethodPatch }, http.StatusForbidden},
		{"delete", func(r *http.Request) { r.Method = http.MethodDelete }, http.StatusForbidden},
		{"options", func(r *http.Request) { r.Method = http.MethodOptions }, http.StatusForbidden},
		{"missing-id", func(r *http.Request) { r.Header.Del("E2b-Sandbox-Id") }, http.StatusUnauthorized},
		{"invalid-id", func(r *http.Request) { r.Header.Set("E2b-Sandbox-Id", "../foreign") }, http.StatusUnauthorized},
		{"missing-token", func(r *http.Request) { r.Header.Del("X-Access-Token") }, http.StatusUnauthorized},
		{"empty-token", func(r *http.Request) { r.Header.Set("X-Access-Token", "") }, http.StatusUnauthorized},
		{"missing-port", func(r *http.Request) { r.Header.Del("E2b-Sandbox-Port") }, http.StatusForbidden},
		{"invalid-port", func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "049983") }, http.StatusForbidden},
		{"duplicate-id", func(r *http.Request) { r.Header.Add("E2b-Sandbox-Id", "sbx-owned") }, http.StatusUnauthorized},
		{"duplicate-token", func(r *http.Request) { r.Header.Add("X-Access-Token", "current-token") }, http.StatusUnauthorized},
		{"duplicate-port", func(r *http.Request) { r.Header.Add("E2b-Sandbox-Port", "49983") }, http.StatusForbidden},
		{"connect", func(r *http.Request) { r.Method = http.MethodConnect }, http.StatusForbidden},
		{"upgrade", func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }, http.StatusForbidden},
		{"connection-upgrade", func(r *http.Request) { r.Header.Set("Connection", "keep-alive, UpGrAdE") }, http.StatusForbidden},
	}
	for _, pathname := range []string{"/envs", "/metrics"} {
		for _, tc := range cases {
			t.Run(pathname+"/"+tc.name, func(t *testing.T) {
				r := request(http.MethodGet, pathname)
				tc.change(r)
				if _, err := Inspect(r, pathname); err == nil || err.Status != tc.status {
					t.Fatalf("invalid guest observation request accepted or wrong refusal: %v", err)
				}
			})
		}
	}
}

func TestInspectRejectsAdministrativeGuestObservationNeighbors(t *testing.T) {
	for _, pathname := range []string{"/init", "/freeze", "/bootstrap/storage-v1", "/envs/init", "/metrics/reset", "/envs/../init", "/metrics/%252e%252e/freeze"} {
		t.Run(pathname, func(t *testing.T) {
			if _, err := Inspect(request(http.MethodGet, pathname), pathname); err == nil || err.Status != http.StatusForbidden {
				t.Fatalf("administrative or observation subroute exposed: %v", err)
			}
		})
	}
}

func TestInspectAcceptsDeclaredApplicationSelectorAndPath(t *testing.T) {
	r := request(http.MethodGet, "/api/widgets")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("Authorization", "Bearer application-credential")
	got, err := Inspect(r, "/api/widgets")
	if err != nil || got.ID != "sbx-owned" || got.Token != "current-token" || got.Path != "/api/widgets" {
		t.Fatalf("application selector/path rejected or changed: %#v %v", got, err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer application-credential" {
		t.Fatalf("application authorization changed: %q", got)
	}
}

func TestInspectRejectsAdministrativeAndEncodedRoutes(t *testing.T) {
	for _, pathname := range []string{"/init", "/freeze", "/bootstrap/storage-v1", "/broker", "/broker/ca", "/broker/other", "/%62roker/ca", "/broker/%63a", "/./broker/ca", "/broker//ca", "/files/../broker/ca", "/process.Process/../init", "/%252e%252e/init", "/files%5c..%5cinit", "/health%00", "/process.Process/Start%252fExtra"} {
		t.Run(pathname, func(t *testing.T) {
			for _, method := range []string{http.MethodPost, http.MethodGet} {
				r := request(method, pathname)
				_, err := Inspect(r, pathname)
				if err == nil || err.Status != http.StatusForbidden {
					t.Fatalf("administrative route %s %s was exposed: %v", method, pathname, err)
				}
			}
		})
	}
}

func TestInspectRejectsDuplicateIdentityHeaders(t *testing.T) {
	for _, header := range []string{"E2b-Sandbox-Id", "E2b-Sandbox-Port", "X-Access-Token"} {
		t.Run(header, func(t *testing.T) {
			r := request(http.MethodGet, "/files")
			r.Header.Add(header, r.Header.Get(header))
			if _, err := Inspect(r, "/files"); err == nil {
				t.Fatal("ambiguous sandbox credentials were accepted")
			}
		})
	}
}

func TestInspectDoesNotTurnOtherAuthorizationIntoGuestSelection(t *testing.T) {
	r := request(http.MethodGet, "/files")
	r.Header.Set("Authorization", "Bearer unrelated-controller-secret")
	if _, err := Inspect(r, "/files"); err == nil || err.Status != http.StatusBadRequest || strings.Contains(err.Message, "unrelated-controller-secret") {
		t.Fatalf("invalid authorization was accepted or disclosed: %v", err)
	}
	r.SetBasicAuth("user", "password")
	if _, err := Inspect(r, "/files"); err == nil || err.Status != http.StatusBadRequest {
		t.Fatalf("guest Basic password was accepted: %v", err)
	}
}

func TestInspectRejectsNoncanonicalPortAndInvalidSandbox(t *testing.T) {
	r := request(http.MethodGet, "/health")
	r.Header.Set("E2b-Sandbox-Port", "049983")
	if _, err := Inspect(r, "/health"); err == nil || err.Status != http.StatusForbidden {
		t.Fatalf("noncanonical guest port accepted: %v", err)
	}
	r.Header.Set("E2b-Sandbox-Port", "49983")
	r.Header.Set("E2b-Sandbox-Id", "../foreign")
	if _, err := Inspect(r, "/health"); err == nil || err.Status != http.StatusUnauthorized {
		t.Fatalf("invalid sandbox identifier accepted: %v", err)
	}
}

func TestMatchTokenRequiresCurrentNonemptyIdentity(t *testing.T) {
	if !MatchToken("new-current-token", "new-current-token") || MatchToken("new-current-token", "old-current-token") || MatchToken("new-current-token", "short") || MatchToken("", "") {
		t.Fatal("current nonempty token authorization violated")
	}
}

func TestApplicationPathsAndAuthorizationRemainOpaque(t *testing.T) {
	for _, escaped := range []string{"/init", "/a%2Fb/%252e%252e//widgets", "/healthz", "/v2/sandboxes", "/files%5c..%5cinit"} {
		r := request(http.MethodPatch, "/")
		r.Header.Set("E2b-Sandbox-Port", "8080")
		r.SetBasicAuth("application-user", "application-password")
		got, err := Inspect(r, escaped)
		if err != nil || got.RawPath != escaped || got.GuestPort != 8080 {
			t.Fatalf("application path changed or rejected: %#v %v", got, err)
		}
		if user, password, ok := r.BasicAuth(); !ok || user != "application-user" || password != "application-password" {
			t.Fatal("application Basic authorization changed")
		}
	}
}

func TestInspectRejectsNoncanonicalSelectorsAndTunnels(t *testing.T) {
	for _, port := range []string{"0", "65536", "-1", "+80", "080", " 80", "80 ", "8e1", "80,80", ""} {
		r := request(http.MethodGet, "/health")
		r.Header.Set("E2b-Sandbox-Port", port)
		if _, err := Inspect(r, "/health"); err == nil {
			t.Fatalf("invalid port selector accepted: %q", port)
		}
	}
	for _, port := range []string{"8080", "49983"} {
		for _, change := range []func(*http.Request){
			func(r *http.Request) { r.Method = http.MethodConnect },
			func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
			func(r *http.Request) { r.Header.Set("Connection", "keep-alive, UpGrAdE") },
		} {
			r := request(http.MethodGet, "/health")
			r.Header.Set("E2b-Sandbox-Port", port)
			change(r)
			if _, err := Inspect(r, "/health"); err == nil || err.Status != http.StatusForbidden {
				t.Fatal("tunnel or upgrade accepted")
			}
		}
	}
}

func TestHasSelectionIncludesEmptyAndPartialCredentials(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://sandbox.example/healthz", nil)
	if HasSelection(r) {
		t.Fatal("ordinary health request selected guest dispatch")
	}
	for _, key := range []string{"E2b-Sandbox-Id", "E2b-Sandbox-Port", "X-Access-Token"} {
		r.Header = http.Header{key: {""}}
		if !HasSelection(r) {
			t.Fatalf("empty selector escaped guest dispatch: %s", key)
		}
	}
}
