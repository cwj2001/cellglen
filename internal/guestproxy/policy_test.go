package guestproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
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
	for _, pathname := range []string{
		"/internal/volumes/mount", "/internal/volumes/unmount", "/internal/volumes/sync", "/internal/%76olumes/mount", "/process.Process/../internal/volumes/unmount",
		"/init", "/freeze", "/bootstrap/storage-v1", "/bootstrap/sharedfs-v1", "/bootstrap/%73haredfs-v1", "/broker", "/broker/ca", "/broker/other", "/%62roker/ca", "/broker/%63a", "/./broker/ca", "/broker//ca", "/files/../broker/ca", "/process.Process/../init", "/%252e%252e/init", "/files%5c..%5cinit", "/health%00", "/process.Process/Start%252fExtra",
	} {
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
	for _, port := range []string{"0", "65536", "99999", "100000", "18446744073709551617", "-1", "+80", "080", " 80", "80 ", "8e1", "80,80", "1\x00", "９", ""} {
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
		for _, spelling := range []string{key, strings.ToUpper(key), strings.ToLower(key)} {
			r.Header = http.Header{spelling: {""}}
			if !HasSelection(r) {
				t.Fatalf("empty selector escaped guest dispatch: %s", spelling)
			}
		}
	}
}

func TestInspectSelectorBoundaries(t *testing.T) {
	r := request(http.MethodGet, "/health")
	for _, id := range []string{"0", "aZ09_.-", "A" + strings.Repeat(".", 63)} {
		r.Header.Set("E2b-Sandbox-Id", id)
		for _, port := range []int{1, 9, 10, 8080, core.EnvdPort, 65535} {
			r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(port))
			got, err := Inspect(r, "/health")
			if err != nil || got.ID != id || got.GuestPort != port {
				t.Fatalf("valid selector %q:%d changed or refused: %v", id, port, err)
			}
		}
	}
	for _, id := range []string{"", "-a", "_a", ".a", "ab/c", "a b", "a\n", "a\x00", "é", "a\xff", strings.Repeat("a", 65)} {
		r.Header.Set("E2b-Sandbox-Id", id)
		if _, err := Inspect(r, "/health"); err == nil || err.Status != http.StatusUnauthorized {
			t.Errorf("invalid identifier %q: %v", id, err)
		}
	}
}

func TestInspectWithTarget(t *testing.T) {
	const id, token = "sbx-1", "pinned-token"
	r := request(http.MethodPost, "/")
	r.Header.Add("X-Access-Token", "not-authoritative")
	r.Header.Set("Connection", "keep-alive, , upgrade-insecure-requests")
	r.SetBasicAuth("user", "")
	for _, path := range []string{"/files", "//files", "files", "/tmp/../%2566iles"} {
		got, err := InspectWithTarget(r, id, token, core.EnvdPort, path)
		if err != nil || got != (Request{ID: id, Token: token, GuestPort: core.EnvdPort, Path: "/files"}) {
			t.Errorf("envd path %q: %+v, %v", path, got, err)
		}
	}
	for _, path := range []string{"/process.Process/Start", "/filesystem.Filesystem/ListDir"} {
		got, err := InspectWithTarget(&http.Request{Method: http.MethodPost}, id, token, core.EnvdPort, path)
		if err != nil || got.Path != path {
			t.Errorf("headerless RPC %q: %+v, %v", path, got, err)
		}
	}
	r.Header.Set("Authorization", "Bearer application")
	const escaped = "/api%2Fv1//%252e"
	got, err := InspectWithTarget(r, id, token, 8080, escaped)
	if err != nil || got != (Request{ID: id, Token: token, GuestPort: 8080, Path: "/api/v1//%2e", RawPath: escaped}) {
		t.Fatalf("application selection: %+v, %v", got, err)
	}
	if r.Header.Get("Authorization") != "Bearer application" || len(r.Header["X-Access-Token"]) != 2 {
		t.Fatal("inspection modified the input headers")
	}
}

func TestInspectWithTargetRefusals(t *testing.T) {
	const id, token, envd = "sbx-1", "pinned-token", core.EnvdPort
	for _, tc := range []struct {
		name, method, path string
		id, token          string
		port               int
		header             http.Header
		status             int
	}{
		{"connect", "CONNECT", "/files", id, token, envd, nil, 403},
		{"upgrade", "GET", "/", id, token, 8080, http.Header{"Upgrade": {""}}, 403},
		{"connection", "GET", "/files", id, token, envd, http.Header{"Connection": {"keep-alive", "close,, \tUpGrAdE ,other"}}, 403},
		{"identifier", "GET", "/files", "a/b", token, envd, nil, 401},
		{"token", "GET", "/", id, "", 8080, nil, 401},
		{"zero-port", "GET", "/", id, token, 0, nil, 403},
		{"negative-port", "GET", "/", id, token, -1, nil, 403},
		{"large-port", "GET", "/", id, token, 65536, nil, 403},
		{"application-relative", "GET", "api", id, token, 8080, nil, 400},
		{"application-escape", "GET", "/bad%", id, token, 8080, nil, 400},
		{"envd-escape", "GET", "/bad%", id, token, envd, nil, 403},
		{"envd-private", "GET", "/files/%252e%252e/init", id, token, envd, nil, 403},
		{"envd-method", "POST", "/health", id, token, envd, nil, 403},
		{"envd-user", "GET", "/files", id, token, envd, http.Header{"Authorization": {"Bearer app"}}, 400},
		{"envd-password", "GET", "/files", id, token, envd, http.Header{"Authorization": {"Basic dXNlcjpwdw=="}}, 400},
		{"envd-duplicate", "GET", "/files", id, token, envd, http.Header{"Authorization": {"Basic dXNlcjo=", "Basic dXNlcjo="}}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{Method: tc.method, Header: tc.header}
			got, err := InspectWithTarget(r, tc.id, tc.token, tc.port, tc.path)
			if err == nil || err.Status != tc.status || got != (Request{}) {
				t.Fatalf("wanted refusal %d without a selection, got %+v, %v", tc.status, got, err)
			}
		})
	}
}

func TestValidatedOutboundBinding(t *testing.T) {
	const escaped = "/api%2Fv1"
	in := request(http.MethodGet, "/api/v1")
	in.Header.Set("E2b-Sandbox-Port", "8080")
	v, err := InspectValidated(in, escaped)
	want := Request{ID: "sbx-owned", Token: "current-token", GuestPort: 8080, Path: "/api/v1", RawPath: escaped}
	if err != nil || v.Request() != want {
		t.Fatalf("unexpected validation: %+v, %v", v.Request(), err)
	}
	for _, tc := range []struct {
		name   string
		change func(*http.Request, *Request)
	}{
		{"with-context", nil},
		{"cloned-url", func(r *http.Request, _ *Request) { r.URL = r.Clone(r.Context()).URL }},
		{"missing-url", func(r *http.Request, _ *Request) { r.URL = nil }},
		{"path", func(r *http.Request, _ *Request) { r.URL.Path = "/other" }},
		{"raw-path", func(r *http.Request, _ *Request) { r.URL.RawPath = "/api%2fv1" }},
		{"method", func(r *http.Request, _ *Request) { r.Method = http.MethodConnect }},
		{"id", func(_ *http.Request, target *Request) { target.ID = "sbx-other" }},
		{"token", func(_ *http.Request, target *Request) { target.Token = "changed-token" }},
		{"port", func(_ *http.Request, target *Request) { target.GuestPort = core.EnvdPort }},
		{"upgrade", func(r *http.Request, _ *Request) { r.Header.Set("Upgrade", "websocket") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := in.Clone(in.Context())
			out.URL.RawPath = escaped
			b := NewOutboundBinding(v)
			b.Bind(out)
			value, ok := b.ContextValue(outboundBindingKey{})
			if !ok || value != &b {
				t.Fatal("missing outbound binding")
			}
			if _, ok := b.ContextValue(struct{}{}); ok {
				t.Fatal("binding claimed an unrelated context key")
			}
			// Like ReverseProxy's trace installation, change only the request shell.
			r := out.WithContext(context.WithValue(out.Context(), outboundBindingKey{}, value))
			target := v.Request()
			if tc.change != nil {
				tc.change(r, &target)
			}
			got, matched := MatchValidatedOutbound(r, target.ID, target.Token, target.GuestPort)
			if tc.change == nil {
				if !matched || got != want {
					t.Fatalf("valid handoff lost: %+v, matched=%v", got, matched)
				}
			} else if matched || got != (Request{}) {
				t.Fatal("changed outbound request retained its validation")
			}
		})
	}
}

func TestValidatedOutboundRejectsUnboundOrForgedRequests(t *testing.T) {
	r := request(http.MethodGet, "/files")
	v, err := InspectValidated(r, "/files")
	if err != nil {
		t.Fatal(err)
	}
	want := v.Request()
	reject := func(b *OutboundBinding) {
		t.Helper()
		ctx := context.WithValue(r.Context(), outboundBindingKey{}, b)
		if _, ok := MatchValidatedOutbound(r.WithContext(ctx), want.ID, want.Token, want.GuestPort); ok {
			t.Fatal("unverified or unbound request matched")
		}
	}
	reject(nil)
	reject(&OutboundBinding{req: want, method: r.Method, boundURL: r.URL})
	failed, problem := InspectValidated(r, "/init")
	if problem == nil {
		t.Fatal("private route validated")
	}
	for _, invalid := range []ValidatedRequest{{}, failed} {
		b := NewOutboundBinding(invalid)
		b.Bind(r)
		if _, ok := b.ContextValue(outboundBindingKey{}); ok {
			t.Fatal("unverified request published a binding")
		}
		reject(&b)
	}
	b := NewOutboundBinding(v)
	b.Bind(nil)
	b.Bind(&http.Request{})
	reject(&b)
	r.URL.Path = "/init"
	b.Bind(r)
	r.URL.Path = want.Path
	reject(&b)
	r.URL.RawPath = "/%66iles"
	b.Bind(r)
	r.URL.RawPath = want.RawPath
	reject(&b)
}

func TestInspectEnvdExecAndReconnectablePTYRoutes(t *testing.T) {
	for pathname, allowed := range map[string]string{
		"/exec":       "POST",
		"/pty":        "GET POST DELETE",
		"/pty/attach": "GET",
		"/pty/input":  "POST",
		"/pty/resize": "POST",
		"/pty/close":  "",
		"/exec/raw":   "",
		"/freeze":     "",
		"/init":       "",
	} {
		for _, method := range []string{"GET", "POST", "DELETE", "PUT", "HEAD", "PATCH", "OPTIONS"} {
			t.Run(method+pathname, func(t *testing.T) {
				r := request(method, pathname)
				r.URL.RawQuery = "shell_id=shell-123"
				req, problem := InspectWithOptions(r, pathname, InspectOptions{AllowPublicAppHeader: true})
				if !strings.Contains(allowed, method) {
					if problem == nil || problem.Status != http.StatusForbidden {
						t.Fatalf("unauthorized route: %+v, %v", req, problem)
					}
					return
				}
				if problem != nil || req.Path != pathname || r.URL.RawQuery != "shell_id=shell-123" {
					t.Fatalf("authenticated request not preserved: %+v, %v", req, problem)
				}
				r.Header.Del("X-Access-Token")
				r.Header.Set("X-CellGlen-Public-App", "1")
				r.URL.RawQuery += "&path=f&signature=v1_example"
				if _, problem := InspectWithOptions(r, pathname, InspectOptions{AllowPublicAppHeader: true}); problem == nil ||
					problem.Status != http.StatusUnauthorized {
					t.Fatalf("public relay marker or file signature exposed a control route: %v", problem)
				}
			})
		}
	}
}

func TestInspectWorkspaceCheckpointRoutes(t *testing.T) {
	allow := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/workspace/checkpoints"},
		{http.MethodPost, "/workspace/checkpoints"},
		{http.MethodPost, "/workspace/checkpoints/step-1/restore"},
		{http.MethodDelete, "/workspace/checkpoints/step-1"},
	}
	for _, tc := range allow {
		t.Run("allow/"+tc.method+"_"+tc.path, func(t *testing.T) {
			got, err := Inspect(request(tc.method, tc.path), tc.path)
			if err != nil || got.Path != tc.path {
				t.Fatalf("expected %s %s allowed, got %#v err=%v", tc.method, tc.path, got, err)
			}
		})
	}
	deny := []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/workspace/checkpoints"},
		{http.MethodPut, "/workspace/checkpoints"},
		{http.MethodGet, "/workspace/checkpoints/step-1"},
		{http.MethodPost, "/workspace/checkpoints/step-1"},
		{http.MethodGet, "/workspace/checkpoints/step-1/restore"},
		{http.MethodDelete, "/workspace/checkpoints/step-1/restore"},
		{http.MethodPost, "/workspace/checkpoints/a/b/restore"},
		{http.MethodDelete, "/workspace/checkpoints/a/b"},
		{http.MethodPost, "/workspace/checkpoints//restore"},
		{http.MethodPost, "/workspace/checkpoints/../init"},
	}
	for _, tc := range deny {
		t.Run("deny/"+tc.method+"_"+tc.path, func(t *testing.T) {
			if _, err := Inspect(request(tc.method, tc.path), tc.path); err == nil || err.Status != http.StatusForbidden {
				t.Fatalf("expected %s %s forbidden, got err=%v", tc.method, tc.path, err)
			}
		})
	}
}
