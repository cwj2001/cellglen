package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestControllerPrometheusBearerAuth(t *testing.T) {
	const previous = "previous-metrics-api-key"
	const rotated = "rotated-metrics-api-key"
	const wrong = "wrong-metrics-api-key"
	cluster := newFailoverTestCluster(0)
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.NodeFailover = &NodeFailoverConfig{Observer: cluster, Relocator: cluster, Leases: cluster.leases}
		cfg.PreviousAPIKeySHA256 = fmtHash(previous)
		if _, err := NewServerHotReloader("", cfg); err != nil {
			t.Fatal(err)
		}
	})

	request := func(t *testing.T, method, path string, auth, keys []string, want int) (string, http.Header) {
		t.Helper()
		r, err := http.NewRequest(method, f.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range auth {
			r.Header.Add("Authorization", value)
		}
		for _, value := range keys {
			r.Header.Add("X-API-KEY", value)
		}
		resp, err := f.public.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		for _, private := range []string{f.key, previous, rotated, wrong} {
			if strings.Contains(body, private) {
				t.Fatal("controller response disclosed a raw credential")
			}
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, resp.StatusCode, want)
		}
		return body, resp.Header
	}

	const red = "/v1/diagnostics/red/metrics"
	for _, route := range []struct{ path, family string }{
		{red, "sandbox_operation_duration_seconds histogram"},
		{"/v1/diagnostics/failover/metrics", "cellglen_failover_relocations_attempted_total counter"},
		{"/v1/diagnostics/nodes/node-a/metrics", "sandbox_node_diagnostic_observed_timestamp_seconds gauge"},
		{"/v1/diagnostics/nodes/metrics", "sandbox_node_diagnostic_scrape_success gauge"},
	} {
		t.Run(route.path, func(t *testing.T) {
			for _, attempt := range []struct {
				name       string
				auth, keys []string
				want       int
			}{
				{"current", []string{"Bearer " + f.key}, nil, 200},
				{"previous", []string{"bearer " + previous}, nil, 200},
				{"legacy", nil, []string{f.key}, 200},
				{"missing", nil, nil, 401},
				{"wrong", []string{"Bearer " + wrong}, nil, 401},
				{"wrong-scheme", []string{"Basic " + f.key}, nil, 401},
				{"mixed", []string{"Bearer " + f.key}, []string{f.key}, 401},
				{"empty-mixed", []string{""}, []string{f.key}, 401},
				{"duplicate-bearer", []string{"Bearer " + f.key, "Bearer " + previous}, nil, 401},
				{"joined-bearer", []string{"Bearer " + f.key + ", Bearer " + previous}, nil, 401},
				{"duplicate-legacy", nil, []string{f.key, previous}, 401},
			} {
				t.Run(attempt.name, func(t *testing.T) {
					body, header := request(t, http.MethodGet, route.path, attempt.auth, attempt.keys, attempt.want)
					if attempt.want == 200 && (header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" ||
						header.Get("Cache-Control") != "no-store" || !strings.Contains(body, "# TYPE "+route.family+"\n")) {
						t.Fatal("successful authentication did not return a Prometheus scrape")
					}
				})
			}
		})
	}

	for _, path := range []string{
		"/v2/sandboxes", "/sandboxes/metrics", "/v1/diagnostics/nodes/node-a",
		"/v1/diagnostics/sandboxes/example-sandbox/egress/metrics",
	} {
		request(t, http.MethodGet, path, []string{"Bearer " + f.key}, nil, 401)
	}
	request(t, http.MethodGet, "/v2/sandboxes", []string{"Bearer " + wrong}, []string{f.key}, 200)
	request(t, http.MethodHead, red, []string{"Bearer " + f.key}, nil, 401)
	request(t, http.MethodHead, red, nil, []string{f.key}, 200)

	if err := f.app.cfg.hot.Keys.ReloadFromHashes(fmtHash(rotated), fmtHash(f.key)); err != nil {
		t.Fatal(err)
	}
	request(t, http.MethodGet, red, []string{"Bearer " + rotated}, nil, 200)
	request(t, http.MethodGet, red, []string{"Bearer " + f.key}, nil, 200)
	request(t, http.MethodGet, red, []string{"Bearer " + previous}, nil, 401)
}
