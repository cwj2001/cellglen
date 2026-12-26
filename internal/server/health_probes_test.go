package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthProbePostgresAndStaticStability(t *testing.T) {
	d := newExecutionRouter(time.Minute)
	n := &executionNode{seen: time.Now(), draining: true}
	d.byID["a"] = n
	var calls int
	pgErr := errors.New("postgres://private:password@db/internal")
	p := healthProbes{nodes: d.readiness, pg: func(ctx context.Context) error {
		calls++
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("unbounded database ping")
		}
		return pgErr
	}}
	check := func(query string, code int, reason string, checks map[string]bool, pings int) {
		t.Helper()
		w := httptest.NewRecorder()
		p.ready(w, httptest.NewRequest(http.MethodGet, "/readyz"+query, nil))
		var status struct {
			readinessStatus
			Checks map[string]bool `json:"checks"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if w.Code != code || status.Ready != (code == 200) || status.Admitting || status.Reason != reason ||
			!maps.Equal(status.Checks, checks) || calls != pings || strings.Contains(w.Body.String(), "password") {
			t.Fatalf("%s: status %d %s (pings=%d)", query, w.Code, w.Body, calls)
		}
	}
	check("?verbose", 503, "pg_unavailable", map[string]bool{"nodes": true, "pg": false}, 1)
	check("?exclude=pg", 200, "", nil, 1)
	check("?verbose&exclude=pg", 200, "", map[string]bool{"nodes": true}, 1)
	pgErr = nil
	check("?verbose", 200, "", map[string]bool{"nodes": true, "pg": true}, 2)
	n.seen = time.Now().Add(-2 * d.lease)
	check("?exclude=nodes&exclude=pg&verbose", 503, "no_eligible_nodes", map[string]bool{"nodes": false}, 2)
	n.policyDirectoryInvalid = true
	check("", 503, "configuration_superseded", nil, 3)
}

func TestShutdownWithdrawsOnlyReadiness(t *testing.T) {
	s := &Server{sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)}}
	s.router.byID["a"] = &executionNode{seen: time.Now()}
	routes := s.routes()
	probes := s.WithHealthProbes(routes)
	check := func(h http.Handler, path string, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != code {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body)
		}
		if code == 503 {
			var status readinessStatus
			if json.Unmarshal(w.Body.Bytes(), &status) != nil || status.Ready || status.Admitting || status.Reason != "shutting_down" {
				t.Fatalf("incorrect shutdown readiness: %s", w.Body)
			}
		}
	}
	check(probes, "/readyz", 200)
	s.BeginShutdown()
	check(routes, "/readyz", 503)
	check(probes, "/readyz?verbose&exclude=pg", 503)
	check(probes, "/healthz", 204)
	check(probes, "/livez", 200)
}

func TestHealthProbeLivenessAndGuestRouting(t *testing.T) {
	s := &Server{sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)}}
	h := s.WithHealthProbes(http.NotFoundHandler())
	for _, test := range []struct {
		method, path string
		guest        bool
		code         int
		want         string
	}{
		{"GET", "/livez", false, 200, "ok\n"},
		{"GET", "/livez?verbose", false, 200, `"process":true`},
		{"GET", "/readyz?verbose", false, 503, `"checks":{"nodes":false}`},
		{"GET", "/readyz?exclude=pg", true, 404, ""},
		{"GET", "/livez", true, 404, ""},
		{"POST", "/livez", false, 404, ""},
		{"GET", "/%6civez", false, 404, ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(test.method, test.path, nil)
		if test.guest {
			r.Header.Set("E2b-Sandbox-Id", "sandbox")
		}
		h.ServeHTTP(w, r)
		if w.Code != test.code || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("%+v: %d %s", test, w.Code, w.Body)
		}
	}
}
