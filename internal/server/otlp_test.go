package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
)

func TestControllerTraceAdmission(t *testing.T) {
	var mu sync.Mutex
	var exported []string
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct {
			ResourceSpans []struct {
				ScopeSpans []struct{ Spans []struct{ Name string } }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, rs := range batch.ResourceSpans {
			for _, scope := range rs.ScopeSpans {
				for _, span := range scope.Spans {
					exported = append(exported, span.Name)
				}
			}
		}
		io.WriteString(w, `{}`)
	}))
	defer collector.Close()
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.OTLP = &observability.OTLPConfig{Enabled: true, Endpoint: collector.URL, QueueSize: 8, BatchSize: 16, FlushIntervalMs: 60000}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	f := serveRegistryController(t, app, nil)
	defer f.server.Close()
	parent, err := observability.NewTraceContext(true)
	if err != nil {
		t.Fatal(err)
	}
	// Even a caller-selected sampled trace must not bypass authentication.
	for i := range 32 {
		req := httptest.NewRequest("POST", "/v2/sandboxes", nil)
		if i%2 == 0 {
			req.Header.Set("traceparent", parent.String())
		}
		req.Header.Set("X-API-KEY", "invalid")
		w := httptest.NewRecorder()
		app.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthorized create returned %d", w.Code)
		}
	}
	call := func(client *http.Client, method, path string, key, sampled bool, want int) http.Header {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if key {
			req.Header.Set("X-API-KEY", f.key)
		}
		if sampled {
			req.Header.Set("traceparent", parent.String())
		}
		if path == "/exec" {
			req.Header.Set("E2b-Sandbox-Id", "unknown")
			req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
			req.Header.Set("X-Access-Token", strings.Repeat("x", 48))
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, err = io.Copy(io.Discard, res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%s %s: got %d, want %d, err=%v", method, path, res.StatusCode, want, err)
		}
		return res.Header
	}
	call(f.public, "GET", "/unknown", false, true, 404)
	call(f.public, "POST", "/internal/nodes/node-a/drain", false, true, 403)
	call(f.public, "POST", "/exec", false, true, 401)
	call(f.public, "GET", "/livez", false, false, 200)
	call(f.public, "GET", "/readyz?verbose", false, false, 503)
	call(f.public, "GET", "/healthz", false, false, 204)
	const scrape = "/v1/diagnostics/red/metrics"
	header := call(f.public, "GET", scrape, true, false, 200)
	if tc, ok, err := observability.ExtractTraceparent(header); err != nil || ok && tc.IsSampled() {
		t.Fatalf("routine scrape unexpectedly sampled: %v, %v", tc, err)
	}
	// Legitimate failures must not be lost to a blanket status-code filter.
	call(f.public, "GET", "/sandboxes/unknown", true, false, 404)
	call(f.public, "GET", "/v2/cluster/events", true, false, 200)
	call(f.admin, "GET", "/internal/nodes", false, false, 200)
	call(f.admin, "GET", "/internal/nodes/registry", false, false, 200)
	call(f.public, "GET", scrape, true, true, 200)
	f.server.Close()
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	if lost := app.otlp.DroppedCount(); lost != 0 {
		t.Fatalf("lost %d spans to noise", lost)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"GET /sandboxes/{id}", "GET /v2/cluster/events", "GET /internal/nodes", "GET /internal/nodes/registry", "GET " + scrape}
	if !slices.Equal(exported, want) {
		t.Fatalf("exported %q, want only authorized operations %q", exported, want)
	}
}

func TestTraceLifecycleAndPhaseAncestry(t *testing.T) {
	type span struct {
		Name, TraceID, SpanID, ParentSpanID string
		Kind                                int
		Status                              struct{ Code int }
	}
	var mu sync.Mutex
	var spans []span
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct {
			ResourceSpans []struct{ ScopeSpans []struct{ Spans []span } }
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(raw, &batch) != nil || bytes.Contains(raw, []byte("private-test")) || bytes.Contains(raw, []byte("test-key")) {
			t.Error("invalid or sensitive trace export")
		}
		mu.Lock()
		defer mu.Unlock()
		for _, rs := range batch.ResourceSpans {
			for _, scope := range rs.ScopeSpans {
				spans = append(spans, scope.Spans...)
			}
		}
		io.WriteString(w, `{}`)
	}))
	defer collector.Close()
	s, node := keyedCreateServer(t)
	node.envdSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/exec" {
			t.Error("unexpected guest path")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer node.envdSrv.Close()
	var err error
	s.otlp, err = observability.NewOTLPExporter(observability.OTLPConfig{Enabled: true, Endpoint: collector.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeTelemetry()
	cluster := day2TestCluster{nodes: map[string]Day2DrainState{"node-a": {}, "node-b": {}}}
	s.day2, err = NewDay2OpsHandler(cluster.config(t, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	s.day2.otlp = s.otlp
	srv := httptest.NewServer(s.otlp.HTTPHandler(s.routes(), true))
	defer srv.Close()
	parent, err := observability.NewTraceContext(true)
	if err != nil {
		t.Fatal(err)
	}
	var id, token string
	request := func(method, path, body string, want int) ([]byte, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("traceparent", parent.String())
		if path == "/exec" {
			r.Header.Set("E2b-Sandbox-Id", id)
			r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
			r.Header.Set("X-Access-Token", token)
		} else {
			r.Header.Set("X-API-KEY", "test-key")
		}
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || resp.Header.Get(phaseTraceHeader) != "" {
			t.Fatalf("%s: status %d, body %s, err %v", path, resp.StatusCode, raw, err)
		}
		tc, ok, err := observability.ExtractTraceparent(resp.Header)
		if err != nil || !ok || tc.TraceID != parent.TraceID {
			t.Fatalf("response trace: %v, %v", tc, err)
		}
		return raw, tc.SpanID.String()
	}
	created, createParent := request("POST", "/v2/sandboxes", `{"envVars":{"PRIVATE":"private-test"}}`, 201)
	var descriptor struct{ SandboxID, EnvdAccessToken string }
	if err := json.Unmarshal(created, &descriptor); err != nil {
		t.Fatal(err)
	}
	id, token = descriptor.SandboxID, descriptor.EnvdAccessToken
	request("POST", "/exec", `{"command":"private-test"}`, 204)
	request("POST", "/v1/sandboxes/"+id+"/suspend", `{"level":"hibernate","operationID":"sleep"}`, 200)
	request("POST", "/v1/sandboxes/"+id+"/resume", `{"operationID":"wake"}`, 200)
	for _, action := range []string{"attach", "detach"} {
		request("POST", "/v2/sandboxes/"+id+"/volumes/"+action, `{}`, 501)
	}
	request("DELETE", "/sandboxes/"+id, "", 204)
	request("POST", "/v2/nodes/node-a/drain", `{"maxUnavailable":1,"dryRun":true}`, 200)
	raw, _ := request("GET", "/v1/diagnostics/red/metrics", "", 200)
	if !bytes.Contains(raw, []byte("cellglen_otlp_spans_dropped_total 0\n")) {
		t.Error("missing exporter counter")
	}
	if err := s.closeTelemetry(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	byName, byID := make(map[string]span), make(map[string]span)
	for _, sp := range spans {
		if sp.TraceID != parent.TraceID.String() || sp.SpanID == "" || byID[sp.SpanID].Name != "" || strings.Contains(sp.Name, id) {
			t.Fatalf("invalid or identifying span: %+v", sp)
		}
		byName[sp.Name], byID[sp.SpanID] = sp, sp
	}
	for _, name := range []string{"create", "exec", "pause", "resume", "delete", "volume.attach", "volume.detach", "node.drain"} {
		sp := byName[name]
		server := byID[sp.ParentSpanID]
		status := observability.StatusOK
		if strings.HasPrefix(name, "volume.") {
			status = observability.StatusError
		}
		if sp.Kind != observability.SpanKindInternal || sp.Status.Code != status || server.Kind != observability.SpanKindServer || server.ParentSpanID != parent.SpanID.String() {
			t.Errorf("%s: child %+v, server %+v", name, sp, server)
		}
	}
	if byName["create"].ParentSpanID != createParent || byName["create/node_create"].ParentSpanID != byName["create"].SpanID || byName["create/placement"].ParentSpanID != byName["create"].SpanID {
		t.Error("cold-start phase ancestry did not match the HTTP response")
	}
}

func TestLoadTelemetryStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.json")
	for _, tc := range []struct {
		fields string
		valid  bool
	}{
		{`"otlp":{"enabled":true,"endpoint":"http://127.0.0.1:4318"}`, true},
		{`"otlp":{"enabled":true,"endpiont":"https://collector"}`, false},
		{`"otlp":{"queueSize":-1}`, false},
		{`"sandboxMetrics":{"enabled":false,"unknown":1}`, false},
		{`"sandboxMetrics":{"enabled":true}`, false},
	} {
		if err := os.WriteFile(path, []byte(`{"managementBodyTimeoutSeconds":2,`+tc.fields+`}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.fields, err)
		}
	}
}
