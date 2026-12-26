package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
)

// Read only after the async worker has drained and joined.
type sandboxEventBackend struct {
	events []observability.RuntimeEvent
}

func (b *sandboxEventBackend) Write(_ context.Context, events []observability.RuntimeEvent) error {
	b.events = append(b.events, events...)
	return nil
}

func (*sandboxEventBackend) Close() error { return nil }

func TestServerLifecycleEventsAndRED(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	n.service = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}
	backend := &sandboxEventBackend{}
	guard, err := newControllerWriteGuard(WriteGuardConfig{Burst: 4, Now: func() time.Time { return time.Unix(1, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	const key = "test-key"
	s := &Server{sandboxGateway: &sandboxGateway{
		cfg:        Config{TemplateID: "test", ManagementBodyTimeoutSeconds: 2, DefaultStorageMode: "none", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60},
		apiKeyHash: sha256.Sum256([]byte(key)), router: d, writeGuard: guard,
		eventSink: observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{}),
	}}
	t.Cleanup(func() { s.closeEventSink() })
	srv := httptest.NewServer(s.routes())
	defer srv.Close()
	f := &controllerHTTPFixture{server: srv, public: srv.Client()}
	const metrics = "/v1/diagnostics/red/metrics"
	diagnosticHTTP(t, f, metrics, "", 401)
	diagnosticHTTP(t, f, metrics, "bad", 401)
	call := func(method, path, body string, want int) []byte {
		t.Helper()
		res, data := doE2BReq(t, srv, key, method, path, body)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, data)
		}
		return data
	}
	var result struct{ SandboxID string }
	if err := json.Unmarshal(call("POST", "/v2/sandboxes", `{}`, 201), &result); err != nil {
		t.Fatal(err)
	}
	path := "/sandboxes/" + result.SandboxID
	call("POST", "/v1"+path+"/suspend", `{"level":"hibernate","operationID":"sleep"}`, 200)
	call("POST", "/v1"+path+"/resume", `{"operationID":"wake"}`, 200)
	call("POST", "/v1/snapshots/unknown/restore", `{}`, 404)
	call("DELETE", path, "", 204)
	call("DELETE", path, "", 404)
	call("POST", "/sandboxes", `{"nodeSelector":{"matchLabels":{"zone":"missing"}}}`, 503)
	d.mu.Lock()
	n.draining = true
	d.updateEligible(n)
	d.mu.Unlock()
	call("POST", "/sandboxes", `{}`, 503)
	if data := call("POST", "/sandboxes", `{}`, 503); !strings.Contains(string(data), `"reason":"rate"`) {
		t.Fatalf("expected write guard rate rejection: %s", data)
	}
	body, header := diagnosticHTTP(t, f, metrics, key, 200)
	if got := header.Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("content type: %s", got)
	}
	for _, name := range []string{"sandbox_shared_chunk_cache_hit_ratio", "sandbox_balloon_", "sandbox_tiered_demotions_total", "sandbox_psi_memory_some_avg10"} {
		if strings.Contains(string(body), name) {
			t.Errorf("reported %s without a node observation", name)
		}
	}
	for _, line := range []string{
		`sandbox_operation_duration_seconds_count{operation="create"} 4`,
		`sandbox_operation_errors_total{operation="create"} 3`,
		`sandbox_operation_duration_seconds_count{operation="delete"} 2`,
		`sandbox_operation_errors_total{operation="delete"} 1`,
		`sandbox_operation_duration_seconds_count{operation="hibernate"} 1`,
		`sandbox_operation_duration_seconds_count{operation="restore"} 2`,
		`sandbox_operation_errors_total{operation="restore"} 1`,
		`sandbox_admission_rejections_total{reason="label_mismatch"} 1`,
		`sandbox_admission_rejections_total{reason="capacity"} 1`,
		`sandbox_admission_rejections_total{reason="write_guard"} 1`,
	} {
		if !strings.Contains(string(body), line+"\n") {
			t.Errorf("missing metric: %s", line)
		}
	}
	if err := s.closeEventSink(); err != nil {
		t.Fatal(err)
	}
	if len(backend.events) != 2 || backend.events[0].Type != observability.EventSandboxCreated || backend.events[0].TemplateID != "test" || backend.events[1].Type != observability.EventSandboxDeleted {
		t.Fatalf("unexpected successful lifecycle events: %+v", backend.events)
	}
	for _, event := range backend.events {
		if event.SandboxID != result.SandboxID || event.NodeID != n.config.ID || event.Time.IsZero() {
			t.Fatalf("wrong lifecycle identity: %+v", event)
		}
	}
}

func TestForkAndRestoreWriteAdmission(t *testing.T) {
	s, svc := keyedCreateServer(t)
	svc.snapshots = make(map[string]core.Snapshot)
	id := requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "source", `{}`))
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{MinLimit: 1, MaxLimit: 1})
	s.writeGuard = aimdAdmission{g}
	backend := &sandboxEventBackend{}
	s.eventSink = observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{})
	t.Cleanup(func() { s.closeEventSink() })
	srv := httptest.NewServer(s.routes())
	defer srv.Close()
	fork := "/sandboxes/" + id + "/fork"
	release := acquireAIMDWrite(t, g)
	for _, path := range []string{fork, "/v2/sandboxes/" + id + "/checkpoints/step/fork", "/v1/snapshots/snap/restore", "/v1/checkpoints/cp/restore"} {
		resp, data := doE2BReq(t, srv, "test-key", "POST", path, `{}`)
		if resp.StatusCode != 503 || !strings.Contains(string(data), `"reason":"concurrency"`) {
			t.Fatalf("unguarded %s: %d %s", path, resp.StatusCode, data)
		}
	}
	release(0, nil)
	resp, data := doE2BReq(t, srv, "test-key", "POST", fork, `{"count":2}`)
	var results []struct{ Sandbox struct{ SandboxID string } }
	if resp.StatusCode != 201 || json.Unmarshal(data, &results) != nil || len(results) != 2 {
		t.Fatalf("fork failed: %d", resp.StatusCode)
	}
	if err := s.closeEventSink(); err != nil {
		t.Fatal(err)
	}
	if len(backend.events) != 2 {
		t.Fatalf("got %d fork events", len(backend.events))
	}
	for i, event := range backend.events {
		if event.Type != observability.EventSandboxCreated || event.SandboxID == "" || event.SandboxID != results[i].Sandbox.SandboxID || event.NodeID != svc.owner.NodeID || event.TemplateID != "base" ||
			event.Resources != (observability.ResourceCounters{VCPUs: 1, MemoryMB: 512, DiskMB: 1024}) {
			t.Fatalf("wrong fork event: %+v", event)
		}
	}
	_, data = doE2BReq(t, srv, "test-key", "GET", "/v1/diagnostics/red/metrics", "")
	for _, line := range []string{
		`sandbox_operation_duration_seconds_count{operation="create"} 4`,
		`sandbox_operation_errors_total{operation="create"} 2`,
		`sandbox_operation_errors_total{operation="restore"} 2`,
		`sandbox_admission_rejections_total{reason="write_guard"} 4`,
	} {
		if !strings.Contains(string(data), line+"\n") {
			t.Errorf("missing metric: %s", line)
		}
	}
}

func TestWriteAPISheddingRED(t *testing.T) {
	for _, cfg := range []WriteGuardConfig{
		{Mode: "static", MaxConcurrentWrites: 1},
		{Mode: "aimd", MinLimit: 1, MaxLimit: 1},
	} {
		t.Run(cfg.Mode, func(t *testing.T) {
			s, _ := keyedCreateServer(t)
			guard, err := newControllerWriteGuard(cfg)
			if err != nil {
				t.Fatal(err)
			}
			s.metadataGuard = guard
			release, err := guard.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer release(0, nil)
			srv := httptest.NewServer(s.routes())
			defer srv.Close()
			resp, body := doE2BReq(t, srv, "test-key", "POST", "/secrets", `{}`)
			if resp.StatusCode != 503 || !strings.Contains(string(body), `"reason":"concurrency"`) {
				t.Fatalf("write was not shed: %d %s", resp.StatusCode, body)
			}
			resp, body = doE2BReq(t, srv, "test-key", "GET", "/v1/diagnostics/red/metrics", "")
			if resp.StatusCode != 200 || !strings.Contains(string(body), `sandbox_admission_rejections_total{reason="write_guard"} 1`+"\n") {
				t.Fatalf("missing write rejection: %d %s", resp.StatusCode, body)
			}
		})
	}
}

func TestEventSinkHTTPFlushOnClose(t *testing.T) {
	batches := make(chan []observability.RuntimeEvent, 2)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct{ Events []observability.RuntimeEvent }
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&batch) != nil {
			t.Error("bad event batch")
		}
		batches <- batch.Events
		w.WriteHeader(204)
	}))
	defer endpoint.Close()
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) { c.EventSink = &EventSinkConfig{HTTPEndpoint: endpoint.URL} })
	headers := map[string]string{"Idempotency-Key": "replay-create"}
	var id string
	for range 2 {
		created := f.request(f.public, "POST", "/sandboxes", `{"envVars":{"PRIVATE":"retained"}}`, headers, 201)
		id = created["sandboxID"].(string)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	close(batches)
	var events []observability.RuntimeEvent
	for batch := range batches {
		events = append(events, batch...)
	}
	if len(events) != 2 || events[0].Type != observability.EventSandboxCreated || events[1].Type != observability.EventSandboxDeleted || events[0].SandboxID != id || events[1].SandboxID != id {
		t.Fatalf("incorrect HTTP events on replay: %+v", events)
	}
}

func TestControllerOutboxRetainsFailedHTTPDelivery(t *testing.T) {
	received := make(chan observability.RuntimeEvent, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct{ Events []observability.RuntimeEvent }
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Events) != 1 {
			t.Error("expected one runtime event")
		} else {
			select {
			case received <- batch.Events[0]:
			default:
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(endpoint.Close)
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) {
		c.EventSink = &EventSinkConfig{HTTPEndpoint: endpoint.URL, OutboxDir: filepath.Join(t.TempDir(), "outbox")}
	})
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	select {
	case ev := <-received:
		if ev.EventID == "" || ev.Type != observability.EventSandboxCreated || ev.SandboxID != id {
			t.Fatalf("incorrect outbox payload: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("controller did not attempt event delivery")
	}
	body, _ := diagnosticHTTP(t, f, controllerREDMetrics, f.key, http.StatusOK)
	for _, metric := range []string{"cellglen_event_outbox_depth 1", "cellglen_event_outbox_evicted_total 0"} {
		if !strings.Contains(string(body), "\n"+metric+"\n") {
			t.Errorf("controller missing %s", metric)
		}
	}
}

func TestEventSinkConfig(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	for _, bad := range []EventSinkConfig{
		{}, {JSONLPath: "events.jsonl", HTTPEndpoint: "https://events.example"},
		{JSONLPath: "  "}, {JSONLPath: "events.jsonl", MaxBytes: -1}, {JSONLPath: "events.jsonl", MaxBackups: -1},
		{JSONLPath: "events.jsonl", OutboxDir: "outbox"}, {HTTPEndpoint: "https://events.example", OutboxDir: "  "},
		{HTTPEndpoint: "file:///tmp/events"}, {HTTPEndpoint: "http://"}, {HTTPEndpoint: "https://events.example", MaxBytes: 1},
	} {
		cfg.EventSink = &bad
		if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "eventSink") {
			t.Fatalf("invalid event sink %+v: %v", bad, err)
		}
	}
}
