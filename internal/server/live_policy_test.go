package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

func controllerOutboxReceiver(t *testing.T, status int) (string, <-chan []observability.RuntimeEvent) {
	t.Helper()
	batches := make(chan []observability.RuntimeEvent, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Events []observability.RuntimeEvent }
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || r.Header.Get("X-CellGlen-Outbox-Batch") == "" {
			t.Error("expected a durable outbox POST")
		}
		select {
		case batches <- body.Events:
		default:
			t.Error("outbox receiver got more batches than the test consumed")
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, batches
}

func awaitControllerOutboxIDs(t *testing.T, batches <-chan []observability.RuntimeEvent, ids ...string) {
	t.Helper()
	pending := make(map[string]bool, len(ids))
	for _, id := range ids {
		pending[id] = true
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for len(pending) > 0 {
		select {
		case batch := <-batches:
			for _, event := range batch {
				delete(pending, event.EventID)
			}
		case <-deadline.C:
			t.Fatalf("outbox receiver missing event IDs: %v", pending)
		}
	}
}

func emitControllerOutboxIDs(t *testing.T, app *Server, ids ...string) {
	t.Helper()
	sink := app.currentSink()
	for _, id := range ids {
		if sink == nil || !sink.Emit(observability.RuntimeEvent{Type: observability.EventSandboxCreated, EventID: id, SandboxID: id}) {
			t.Fatalf("could not enqueue event %q", id)
		}
	}
}

func TestControllerStreamPolicyKeepsOutboxPin(t *testing.T) {
	oldURL, oldBatches := controllerOutboxReceiver(t, http.StatusNoContent)
	newURL, newBatches := controllerOutboxReceiver(t, http.StatusNoContent)
	cfg := registryControllerConfig(t, newControllerCA(t))
	dir := filepath.Join(t.TempDir(), "outbox")
	cfg.EventSink = &EventSinkConfig{HTTPEndpoint: oldURL, OutboxDir: dir}
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	if _, err := NewServerHotReloader(path, &cfg); err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	publish := func(sink string, want int) {
		t.Helper()
		body := `{"schemaVersion":1,"clusterId":"test","scope":{"kind":"cluster"},"observability":{"eventSink":` + sink + `}}`
		resp := day2Request(app, http.MethodPost, "/internal/admin/policy", body, "test-key")
		if resp.Code != want {
			t.Fatalf("publish eventSink %s: status %d, want %d: %s", sink, resp.Code, want, resp.Body)
		}
	}

	publish(`{"outboxDir":"untrusted"}`, http.StatusBadRequest)
	publish(`{"jsonlPath":"untrusted"}`, http.StatusBadRequest)
	publish(`{"batchSize":1,"queueSize":16}`, http.StatusCreated)
	emitControllerOutboxIDs(t, app, "omitted-endpoint")
	awaitControllerOutboxIDs(t, oldBatches, "omitted-endpoint")

	endpoint := `{"httpEndpoint":"` + newURL + `"}`
	publish(endpoint, http.StatusCreated)
	if live := app.liveConfig().EventSink; live == nil || live.OutboxDir != dir {
		t.Fatalf("effective sink did not keep its outbox: %+v", live)
	}
	emitControllerOutboxIDs(t, app, "new-endpoint")
	awaitControllerOutboxIDs(t, newBatches, "new-endpoint")

	publish(`null`, http.StatusCreated)
	if app.currentSink() != nil {
		t.Fatal("eventSink:null left a live sink")
	}
	publish(endpoint, http.StatusCreated)
	emitControllerOutboxIDs(t, app, "reenabled-endpoint")
	awaitControllerOutboxIDs(t, newBatches, "reenabled-endpoint")

	// SIGHUP selects the startup endpoint again, without replacing the outbox.
	if err := app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	emitControllerOutboxIDs(t, app, "local-reload")
	awaitControllerOutboxIDs(t, oldBatches, "local-reload")
}

func TestControllerCredentialedEventOutboxReloadKeepsPathsAndDestinationPinned(t *testing.T) {
	type delivery struct{ id, authorization string }
	deliveries := make(chan delivery, 8)
	collector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct{ Events []observability.RuntimeEvent }
		if r.URL.Path != "/events" || r.Method != http.MethodPost || r.Header.Get("X-CellGlen-Outbox-Batch") == "" ||
			json.NewDecoder(r.Body).Decode(&batch) != nil {
			t.Error("expected a POST from the durable event outbox to the pinned path")
		}
		for _, event := range batch.Events {
			select {
			case deliveries <- delivery{event.EventID, r.Header.Get("Authorization")}:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	root := t.TempDir()
	target := EventSinkConfig{
		HTTPEndpoint: collector.URL + "/events", HeadersFile: filepath.Join(root, "headers.json"),
		CAFile: filepath.Join(root, "ca.pem"), OutboxDir: filepath.Join(root, "outbox"),
	}
	writeHeaders := func(raw string) {
		t.Helper()
		if err := os.WriteFile(target.HeadersFile, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeHeaders(`{"Authorization":"Bearer initial"}`)
	if err := os.WriteFile(target.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: collector.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.EventSink = &target
	path := filepath.Join(root, "controller.json")
	writeReloadConfig(t, path, cfg)
	if _, err := NewServerHotReloader(path, &cfg); err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	emit := func(id, authorization string) {
		t.Helper()
		emitControllerOutboxIDs(t, app, id)
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		for {
			select {
			case got := <-deliveries:
				// Stopping delivery can leave an acknowledged HTTP request in
				// the outbox for another attempt, so match by the stable ID.
				if got.id == id {
					if got.authorization != authorization {
						t.Fatalf("event %q was not authenticated with the expected header", id)
					}
					return
				}
			case <-deadline.C:
				t.Fatalf("no authenticated delivery of %q", id)
			}
		}
	}
	publish := func(sink string, want int) {
		t.Helper()
		body := `{"schemaVersion":1,"clusterId":"test","scope":{"kind":"cluster"},"observability":{"eventSink":` + sink + `}}`
		resp := day2Request(app, http.MethodPost, "/internal/admin/policy", body, "test-key")
		if resp.Code != want {
			t.Fatalf("publish event sink: status %d, want %d: %s", resp.Code, want, resp.Body)
		}
	}

	emit("startup", "Bearer initial")
	publish(`{"headersFile":"/untrusted"}`, http.StatusBadRequest)
	publish(`{"caFile":"/untrusted"}`, http.StatusBadRequest)
	publish(`{"httpEndpoint":"`+collector.URL+`/different-path"}`, http.StatusBadRequest)
	for _, change := range []func(*EventSinkConfig){
		func(c *EventSinkConfig) { c.HTTPEndpoint = collector.URL + "/different-path" },
		func(c *EventSinkConfig) { c.HeadersFile = filepath.Join(root, "different.json") },
		func(c *EventSinkConfig) { c.CAFile = "" },
	} {
		next := target
		change(&next)
		cfg.EventSink = &next
		writeReloadConfig(t, path, cfg)
		if err := app.ReloadLocalConfig(); err == nil || !strings.Contains(err.Error(), "pinned eventSink credentials") {
			t.Fatalf("expected a pin violation, got %v", err)
		}
	}

	cfg.EventSink = &target
	writeReloadConfig(t, path, cfg)
	writeHeaders(`{"Authorization":["malformed"]}`)
	if err := app.ReloadLocalConfig(); err == nil {
		t.Fatal("reload accepted malformed headers at the pinned path")
	}
	emit("after-rejected-reload", "Bearer initial")
	writeHeaders(`{"Authorization":"Bearer rotated"}`)
	if err := app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	emit("after-rotation", "Bearer rotated")

	publish(`null`, http.StatusCreated)
	publish(`{}`, http.StatusCreated)
	emit("after-policy-reenable", "Bearer rotated")
}

func TestControllerSignalReloadRejectsOutboxPinChanges(t *testing.T) {
	for _, tc := range []struct {
		name, initial, next string
	}{
		{"add", "", "outbox"},
		{"move", "outbox", "other"},
		{"clear with HTTP enabled", "outbox", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := registryControllerConfig(t, newControllerCA(t))
			root := t.TempDir()
			path := func(name string) string {
				if name == "" {
					return ""
				}
				return filepath.Join(root, name)
			}
			cfg.EventSink = &EventSinkConfig{HTTPEndpoint: "https://events.example.test", OutboxDir: path(tc.initial)}
			configFile := filepath.Join(root, "controller.json")
			writeReloadConfig(t, configFile, cfg)
			if _, err := NewServerHotReloader(configFile, &cfg); err != nil {
				t.Fatal(err)
			}
			app, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()

			cfg.EventSink = &EventSinkConfig{HTTPEndpoint: cfg.EventSink.HTTPEndpoint, OutboxDir: path(tc.next)}
			writeReloadConfig(t, configFile, cfg)
			if err := app.ReloadLocalConfig(); err == nil || !strings.Contains(err.Error(), "pinned event outbox") {
				t.Fatalf("want pinned outbox rejection, got %v", err)
			}
		})
	}
}

func TestControllerOutboxReloadAbortThenCommitReplaysPending(t *testing.T) {
	oldURL, oldBatches := controllerOutboxReceiver(t, http.StatusServiceUnavailable)
	newURL, newBatches := controllerOutboxReceiver(t, http.StatusNoContent)
	cfg := registryControllerConfig(t, newControllerCA(t))
	dir := filepath.Join(t.TempDir(), "outbox")
	cfg.EventSink = &EventSinkConfig{HTTPEndpoint: oldURL, OutboxDir: dir}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })

	cfg.EventSink = &EventSinkConfig{HTTPEndpoint: newURL, OutboxDir: dir}
	app.policyStream.writer.Lock()
	defer app.policyStream.writer.Unlock()
	_, abort, err := app.prepareControllerPolicy(controlstreams.PolicyBundle{}, &cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	abort()
	commit, abort, err := app.prepareControllerPolicy(controlstreams.PolicyBundle{}, &cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	committed := false
	defer func() {
		if !committed {
			abort()
		}
	}()

	// Admit only after prepare: the pending rows must flow through the shared
	// worker, not a second worker's startup snapshot of the outbox.
	emitControllerOutboxIDs(t, app, "pending-a", "pending-b")
	awaitControllerOutboxIDs(t, oldBatches, "pending-a", "pending-b")
	commit()
	committed = true
	awaitControllerOutboxIDs(t, newBatches, "pending-a", "pending-b")
}

func TestColocatedLocalNodeKeepsControllerOutboxAcrossStreamPolicy(t *testing.T) {
	oldURL, oldBatches := controllerOutboxReceiver(t, http.StatusNoContent)
	newURL, newBatches := controllerOutboxReceiver(t, http.StatusNoContent)
	cfg := registryControllerConfig(t, newControllerCA(t))
	dir := filepath.Join(t.TempDir(), "outbox")
	cfg.EventSink = &EventSinkConfig{HTTPEndpoint: oldURL, OutboxDir: dir}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })

	resources, err := worker.NewNodeResourcesWithObservationSource(
		worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30},
		newControllerResourceObservations(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	engine := &controllerStateEngine{cfg: cfg.Worker, live: map[string]core.Instance{}, version: "test"}
	svc, err := nodeagent.NewLocal(nodeagent.Config{
		ID:                           "local",
		StateDir:                     filepath.Join(t.TempDir(), "execution"),
		ClusterID:                    cfg.ClusterID,
		ControllerIdentity:           cfg.ControllerIdentity,
		TemplateID:                   cfg.TemplateID,
		Worker:                       cfg.Worker,
		PortMin:                      42000,
		PortMax:                      42000,
		MaxInstances:                 1,
		MaxSnapshots:                 4,
		ManagementBodyTimeoutSeconds: 2,
	}, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	agent := svc.(*nodeagent.Agent)
	app.wireEmbeddedEvents(agent)
	app.router.mu.Lock()
	n := &executionNode{config: core.NodeConfig{ID: "local", TemplateID: cfg.TemplateID, MaxInstances: 1, PortMin: 42000, PortMax: 42000}, service: agent}
	app.router.byID["local"] = n
	app.router.mu.Unlock()

	publish := func(sink string) {
		t.Helper()
		body := `{"schemaVersion":1,"clusterId":"test","scope":{"kind":"cluster"},"observability":{"eventSink":` + sink + `}}`
		resp := day2Request(app, http.MethodPost, "/internal/admin/policy", body, "test-key")
		if resp.Code != http.StatusCreated {
			t.Fatalf("publish %s: status %d: %s", sink, resp.Code, resp.Body)
		}
	}

	// Omitting httpEndpoint must keep the controller-injected durable outbox sink on the local node.
	publish(`{"batchSize":1,"queueSize":16}`)
	if agent.EventSink() == nil || agent.EventSink() != app.currentSink() {
		t.Fatalf("local agent sink clobbered on tuning-only stream policy: got %p want %p", agent.EventSink(), app.currentSink())
	}
	if !agent.EventSink().Emit(observability.RuntimeEvent{Type: observability.EventSandboxCreated, EventID: "local-tuned", SandboxID: "local-tuned"}) {
		t.Fatal("emit on local agent sink failed")
	}
	awaitControllerOutboxIDs(t, oldBatches, "local-tuned")

	// Changing httpEndpoint must update the shared controller durable outbox sink without replacing it with a non-outbox sink.
	publish(`{"httpEndpoint":"` + newURL + `"}`)
	if agent.EventSink() == nil || agent.EventSink() != app.currentSink() {
		t.Fatalf("local agent sink diverged on endpoint stream policy: got %p want %p", agent.EventSink(), app.currentSink())
	}
	if !agent.EventSink().Emit(observability.RuntimeEvent{Type: observability.EventSandboxCreated, EventID: "local-repointed", SandboxID: "local-repointed"}) {
		t.Fatal("emit on local agent sink failed")
	}
	awaitControllerOutboxIDs(t, newBatches, "local-repointed")
}
