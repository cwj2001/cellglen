package nodeagent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/prometheus/common/expfmt"
)

func TestNodeMetricsRequiresOperatorRole(t *testing.T) {
	h, engine := autoPauseHarness(t, 12000, 12005)
	h.cfg.MetricsIdentity = "scraper"
	h.cfg.DataGatewayIdentities = []string{"gateway"}
	_, err := NewReloaderTLS(&h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	startSuspensionHarness(t, h, engine, false)
	for _, tc := range []struct {
		role, path  string
		pins, guest bool
		want        int
	}{
		{"controller", "/metrics", false, false, 403},
		{"controller", "/metrics", true, false, 200},
		{"gateway", "/metrics", true, false, 403},
		{"stranger", "/metrics", true, false, 403},
		{"scraper", "/metrics", false, false, 200},
		{"scraper", "/metrics", false, true, 403},
		{"scraper", "/metrics?query=1", false, false, 403},
		{"scraper", "/v1/commands", true, false, 403},
	} {
		tr, err := transport(h.ca.identity(t, tc.role), tc.role, h.cfg.ID)
		mustOK(t, err)
		req, err := http.NewRequestWithContext(t.Context(), "GET", h.server.URL+tc.path, nil)
		mustOK(t, err)
		if tc.pins {
			headers(req, h.cfg.ID, "", h.cfg.ClusterID, 0)
		}
		if tc.guest {
			req.Header.Set("E2b-Sandbox-Id", "selected")
		}
		resp, err := tr.RoundTrip(req)
		mustOK(t, err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()
		mustOK(t, err)
		if resp.StatusCode != tc.want {
			t.Fatalf("%+v: %d", tc, resp.StatusCode)
		}
		if tc.want != 200 {
			if bytes.Contains(body, []byte("# HELP")) {
				t.Error("denied request exposed metrics")
			}
			continue
		}
		if resp.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
			t.Fatal("unsafe scrape headers")
		}
		var parser expfmt.TextParser
		families, err := parser.TextToMetricFamilies(bytes.NewReader(body))
		mustOK(t, err)
		expiry := families["sandbox_tls_cert_expiry_seconds"].GetMetric()
		if len(expiry) != 1 || expiry[0].GetGauge().GetValue() <= 0 || expiry[0].GetGauge().GetValue() > 3600 {
			t.Fatal("node scrape did not report the serving leaf's remaining lifetime")
		}
		if families["sandbox_operation_duration_seconds"] == nil || families["sandbox_node_egress_denied_packets_total"] == nil || families["cellglen_otlp_spans_dropped_total"] != nil || families["cellglen_sandbox_active"] != nil || bytes.Contains(body, []byte("sandbox_id=")) {
			t.Error("node scrape omitted live metrics or exposed opt-in telemetry")
		}
	}
}

func TestNodeCommandSpansAndDetachedStartup(t *testing.T) {
	type span struct {
		Name, TraceID, SpanID, ParentSpanID string
		Kind                                int
	}
	var mu sync.Mutex
	var spans []span
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			ResourceSpans []struct{ ScopeSpans []struct{ Spans []span } }
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(raw, &payload) != nil || bytes.Contains(raw, []byte("restored-value")) {
			t.Error("unsafe OTLP batch")
		}
		mu.Lock()
		defer mu.Unlock()
		for _, rs := range payload.ResourceSpans {
			for _, scope := range rs.ScopeSpans {
				spans = append(spans, scope.Spans...)
			}
		}
		io.WriteString(w, `{}`)
	}))
	defer collector.Close()
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30, StartupCPUMilliPerVCPU: 1000,
		StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: 8, MaxWaitSeconds: 10},
	}, overflowObservation{})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 12000, 12005)
	h.engine.version, h.engine.restoreVersion = "0.10.0-source", "0.11.0-destination"
	base := &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
	engine := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2}
	h.cfg.OTLP = &observability.OTLPConfig{Enabled: true, Endpoint: collector.URL}
	startRemoteSuspensionHarness(t, h, engine, false)
	waitBalloonCapacity(t, h.agent)
	installTestVolumes(t, h.agent, "work")
	// A routine scrape must not introduce an unrelated sampled root in the
	// command trace checked below.
	scrape, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.server.URL+"/metrics", nil)
	mustOK(t, err)
	headers(scrape, h.cfg.ID, "", h.cfg.ClusterID, 0)
	resp, err := h.client.http.Do(scrape)
	mustOK(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	mustOK(t, err)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated scrape failed: %d", resp.StatusCode)
	}
	parent, err := observability.NewTraceContext(true)
	mustOK(t, err)
	ctx := observability.WithTraceContext(t.Context(), parent)
	q := h.request()
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	_, err = h.client.WaitReady(ctx, i.ID)
	mustOK(t, err)
	_, err = h.client.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"})
	mustOK(t, err)
	mustOK(t, h.client.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"}))
	_, err = h.client.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	_, err = h.client.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, i.ID))
	h.server.Close()
	mustOK(t, h.agent.Close())
	mu.Lock()
	defer mu.Unlock()
	byName, byID := map[string]span{}, map[string]span{}
	for _, sp := range spans {
		if sp.TraceID != parent.TraceID.String() {
			t.Errorf("broken ancestry: %+v", sp)
		}
		byName[sp.Name], byID[sp.SpanID] = sp, sp
	}
	for _, name := range []string{"create", "pause", "resume", "delete", "volume.attach", "volume.detach"} {
		op := byName[name]
		server := byID[op.ParentSpanID]
		if op.Kind != observability.SpanKindInternal || server.Kind != observability.SpanKindServer || server.ParentSpanID != parent.SpanID.String() {
			t.Errorf("%s: wrong node RPC ancestry %+v / %+v", name, op, server)
		}
	}
	for _, name := range []string{"create/nodeagent", "nodeagent/async_startup"} {
		if byName[name].ParentSpanID != byName["create"].SpanID || byName[name].SpanID == "" {
			t.Errorf("missing or detached phase %s", name)
		}
	}
}

func TestNodeTelemetryConfiguration(t *testing.T) {
	for _, raw := range []string{
		`{"otlp":{"enabled":true,"endpoint":"http://127.0.0.1:4318","bad":true}}`,
		`{"otlp":{"enabled":true,"endpoint":"file:///invalid"}}`,
		`{"metricsIdentity":"proxy","dataGatewayIdentities":["proxy"]}`,
		`{"metricsIdentity":"control","controllerIdentity":"control"}`,
		`{"sandboxMetrics":{"enabled":true}}`,
		`{"sandboxMetrics":{"enabled":false,"unbounded":true}}`,
		`{"sandboxMetrics":{"maxBackups":0}}`,
	} {
		if _, err := decodeNodeConfig(strings.NewReader(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	_, err := decodeNodeConfig(strings.NewReader(`{"otlp":{"enabled":true,"endpoint":"http://127.0.0.1:4318"},"sandboxMetrics":{"enabled":false},"metricsIdentity":"monitor"}`))
	mustOK(t, err)
}
