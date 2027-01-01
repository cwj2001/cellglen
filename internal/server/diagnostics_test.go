package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The probe delegates every successful read to the actual SQLite-backed node;
// it can hold requests to exercise the controller's work bound, not echo DTOs.
type diagnosticServiceProbe struct {
	nodeagent.Service
	reader  nodeagent.DiagnosticService
	calls   atomic.Int32
	entered chan struct{}
	hold    <-chan struct{}
	budget  atomic.Int64
	mutate  func(diagnostics.Query, *diagnostics.Node)
}

func (p *diagnosticServiceProbe) Diagnostics(ctx context.Context, q diagnostics.Query) (diagnostics.Node, error) {
	p.calls.Add(1)
	if deadline, ok := ctx.Deadline(); ok {
		p.budget.Store(int64(time.Until(deadline)))
	}
	if p.entered != nil {
		p.entered <- struct{}{}
	}
	if p.hold != nil {
		select {
		case <-p.hold:
		case <-ctx.Done():
			return diagnostics.Node{}, ctx.Err()
		}
	}
	result, err := p.reader.Diagnostics(ctx, q)
	if err == nil && p.mutate != nil {
		p.mutate(q, &result)
	}
	return result, err
}

func installDiagnosticProbe(t *testing.T, f *controllerHTTPFixture, id string) *diagnosticServiceProbe {
	t.Helper()
	f.app.router.mu.Lock()
	defer f.app.router.mu.Unlock()
	n := f.app.router.byID[id]
	reader, ok := n.service.(nodeagent.DiagnosticService)
	if !ok {
		t.Fatal("real node transport lacks diagnostics")
	}
	p := &diagnosticServiceProbe{Service: n.service, reader: reader}
	n.service = p
	return p
}

func diagnosticHTTP(t *testing.T, f *controllerHTTPFixture, path, key string, want int) ([]byte, http.Header) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, f.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		r.Header.Set("X-API-KEY", key)
	}
	response, err := f.public.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, diagnostics.MaxResponseBytes+1))
	if err != nil || response.StatusCode != want || len(raw) > diagnostics.MaxResponseBytes {
		t.Fatalf("diagnostic HTTP status=%d want=%d bytes=%d error=%v", response.StatusCode, want, len(raw), err)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("diagnostic response is cacheable")
	}
	return raw, response.Header
}

func TestREDUsesEmbeddedNodeObservations(t *testing.T) {
	names := []string{
		"sandbox_shared_chunk_cache_hit_ratio",
		"sandbox_balloon_reclaimed_bytes",
		"sandbox_tiered_demotions_total",
		"sandbox_psi_memory_some_avg10",
	}
	t.Run("embedded", func(t *testing.T) {
		f, _ := autoPauseHTTPFixture(t, false)
		scrape := func(t *testing.T, samples ...string) {
			t.Helper()
			raw, _ := diagnosticHTTP(t, f, controllerREDMetrics, f.key, 200)
			text := string(raw)
			if strings.Contains(text, "cellglen_postgres_pool_") {
				t.Fatal("reported a PostgreSQL pool on an embedded SQLite controller")
			}
			for _, sample := range samples {
				if !strings.Contains(text, "\n"+sample+"\n") {
					t.Errorf("missing RED sample: %s", sample)
				}
			}
			if strings.Count(text, `sandbox_operation_duration_seconds_count{operation="create"}`) != 1 {
				t.Fatal("scrape duplicated or omitted controller operations")
			}
		}
		baseline := make([]string, 0, len(names))
		for _, name := range names {
			baseline = append(baseline, name+" 0")
		}
		scrape(t, baseline...)

		agent := f.app.router.nodes()[0].service.(*nodeagent.Agent)
		m := agent.REDMetrics()
		m.SetSharedChunkCacheHitRatio(0.75)
		m.AddTieredDemotions(3)
		scrape(t, "sandbox_shared_chunk_cache_hit_ratio 0.75", "sandbox_tiered_demotions_total 3")
		m.SetSharedChunkCacheHitRatio(0)
		scrape(t, "sandbox_shared_chunk_cache_hit_ratio 0", "sandbox_tiered_demotions_total 3")

		t.Run("psi_recovery", func(t *testing.T) {
			if runtime.GOOS != "linux" {
				t.Skip("cgroup PSI is Linux-specific")
			}
			root := t.TempDir()
			pressure, err := nodeagent.NewPSIPressureController(nodeagent.PSIPressureConfig{})
			if err != nil {
				t.Fatal(err)
			}
			agent.SetPSIController(pressure, root)
			const full = "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
			const suffix = " avg60=0.00 avg300=0.00 total=0\n" + full
			if err := os.WriteFile(filepath.Join(root, "io.pressure"), []byte("some avg10=0.00"+suffix), 0600); err != nil {
				t.Fatal(err)
			}
			for _, avg := range []string{"8", "0"} {
				if err := os.WriteFile(filepath.Join(root, "memory.pressure"), []byte("some avg10="+avg+suffix), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := agent.PressureSnapshot(t.Context()); err != nil {
					t.Fatal(err)
				}
				scrape(t, "sandbox_psi_memory_some_avg10 "+avg)
			}
		})
	})
	t.Run("remote", func(t *testing.T) {
		f, _ := autoPauseHTTPFixture(t, true)
		raw, _ := diagnosticHTTP(t, f, controllerREDMetrics, f.key, 200)
		text := string(raw)
		for _, name := range append(names, "cellglen_sandbox_unexpected_exits_total") {
			if strings.Contains(text, name) {
				t.Errorf("remote controller synthesized an unobserved metric: %s", name)
			}
		}
	})
}

type diagnosticExitEngine struct {
	*controllerStateEngine
	exits map[string]worker.UnexpectedExitObservation // guarded by mu
}

func (e *diagnosticExitEngine) ListLiveSandboxIDs(context.Context) (map[string]bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids := make(map[string]bool, len(e.live))
	for id := range e.live {
		if !e.exits[id].Exited {
			ids[id] = true
		}
	}
	return ids, nil
}

func (e *diagnosticExitEngine) InspectUnexpectedExit(_ context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.exits[i.ID], nil
}

func TestFailedSandboxManagementHTTP(t *testing.T) {
	cfg, state := newJournalHTTPNode(t, "test", 5)
	cfg.MaxInstances, cfg.PortMin, cfg.PortMax = 2, 40000, 40001
	cfg.UnexpectedExitSweepSeconds = 1
	engine := &diagnosticExitEngine{controllerStateEngine: state}
	f := newJournalHTTPFixture(t, cfg, engine, true, func(handler http.Handler) *httptest.Server {
		app := handler.(*Server)
		app.volumes = &volumeAPI{}
		app.spawnKeys = &spawnCapabilityKeys{current: sha256.Sum256([]byte("fixture seed"))}
		app.cfg.TCPDomain, app.cfg.TCPPublicPort = "tcp-gateway.example", 6443
		app.handler = app.routes()
		return httptest.NewServer(handler)
	})
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	running := f.create(http.StatusCreated)["sandboxID"].(string)
	engine.mu.Lock()
	engine.exits = map[string]worker.UnexpectedExitObservation{
		id: {Reason: "oom_killed", Exited: true, OOMKilled: true, Signal: 9, ObservedAt: time.Now().UTC()},
	}
	engine.mu.Unlock()

	deadline := time.Now().Add(4 * time.Second)
	for {
		i, err := f.app.owned(t.Context(), id)
		if i.State == "failed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("exit did not settle: state=%q err=%v", i.State, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	v2, legacy, v1 := "/v2/sandboxes/"+id, "/sandboxes/"+id, "/v1/sandboxes/"+id
	details := f.request(f.public, "GET", v2, "", nil, http.StatusOK)
	exit, _ := details["exit"].(map[string]any)
	if details["state"] != "failed" || details["errorCode"] != "oom_killed" || details["envdAccessToken"] != nil ||
		details["failureReason"] == nil || details["failureReason"] == "" || exit["oomKilled"] != true || exit["signal"] != float64(9) {
		t.Fatalf("invalid terminal details: %v", details)
	}
	f.request(f.public, "GET", legacy, "", nil, http.StatusNotFound)
	for _, list := range []string{"/v2/sandboxes", "/sandboxes"} {
		for _, tc := range []struct {
			query string
			ids   []string
			total string
		}{
			{"", []string{running}, "1"},
			{"?includeTerminal=false", []string{running}, "1"},
			{"?state=failed", []string{id}, ""},
			{"?state=running,failed", []string{running, id}, "1"},
			{"?state=running&includeTerminal=true", []string{running, id}, "1"},
			{"?includeTerminal=true", []string{running, id}, "1"},
			{"?state=failed&includeTerminal=false", []string{id}, ""},
		} {
			resp, raw := doE2BReq(t, f.server, f.key, "GET", list+tc.query, "")
			var rows []map[string]any
			if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &rows) != nil || len(rows) != len(tc.ids) ||
				resp.Header.Get("X-Total-Running") != tc.total {
				t.Fatalf("GET %s%s: status=%d headers=%v body=%s", list, tc.query, resp.StatusCode, resp.Header, raw)
			}
			for j, row := range rows {
				if row["sandboxID"] != tc.ids[j] || tc.ids[j] == id && !reflect.DeepEqual(row, details) {
					t.Fatalf("GET %s%s: unexpected row %v", list, tc.query, row)
				}
			}
		}
		for _, query := range []string{"?includeTerminal=1", "?includeTerminal=", "?includeTerminal=true&includeTerminal=false",
			"?state=queued,failed", "?state=starting&includeTerminal=true"} {
			f.request(f.public, "GET", list+query, "", nil, http.StatusBadRequest)
		}
	}

	// A source failure must be classified even when no fork can be admitted.
	node := f.app.router.nodes()[0]
	if err := f.app.router.observe(node.info.Heartbeat, NodeCondition{Type: NodeConditionMemoryPressure, Status: ConditionTrue}); err != nil {
		t.Fatal(err)
	}
	if f.app.router.admits(node) {
		t.Fatal("capacity guard fixture did not exclude the source node")
	}
	for _, tc := range []struct{ method, path, body string }{
		{"POST", v2 + "/connect", `{"timeout":20}`},
		{"POST", legacy + "/pause", `{}`},
		{"POST", legacy + "/timeout", `{"timeout":20}`},
		{"PUT", legacy + "/network", `{}`},
		{"POST", legacy + "/fork", `{}`},
		{"POST", legacy + "/snapshots", `{}`},
		{"GET", legacy + "/metrics", ""},
		{"POST", v1 + "/resume", `{"operationID":"resume"}`},
		{"POST", v1 + "/suspend", `{"level":"resident","operationID":"suspend"}`},
		{"POST", v1 + "/snapshots", ""},
		{"POST", v1 + "/storage/refresh", ""},
		{"POST", v2 + "/ports/8080/token", ""},
		{"POST", v2 + "/tcp-endpoint", `{"port":8080}`},
		{"POST", v2 + "/spawn-capability", spawnTestOptions},
		{"GET", v2 + "/volumes", ""},
		{"POST", v2 + "/volumes/attach", `{"volumeID":"work"}`},
		{"POST", v2 + "/volumes/detach", `{"volumeID":"work"}`},
		{"POST", v2 + "/checkpoints/step", `{"step":"before"}`},
		{"GET", v2 + "/checkpoints/steps", ""},
		{"POST", v2 + "/rewind", `{"step":"before"}`},
		{"POST", v2 + "/checkpoints/step/fork", `{"step":"before","count":1}`},
	} {
		problem := f.request(f.public, tc.method, tc.path, tc.body, map[string]string{"Content-Type": "application/json"}, http.StatusGone)
		if problem["code"] != float64(http.StatusGone) || problem["error_code"] != "sandbox_oom_killed" ||
			problem["message"] == nil || problem["message"] == "" || problem["hint"] == nil || problem["hint"] == "" || problem["envdAccessToken"] != nil {
			t.Fatalf("%s %s: invalid terminal refusal %v", tc.method, tc.path, problem)
		}
	}
	metrics := f.request(f.public, "GET", "/sandboxes/metrics?sandbox_ids="+id, "", nil, http.StatusOK)
	if metrics == nil || len(metrics) != 0 {
		t.Fatalf("failed sandbox was not skipped by batch metrics: %v", metrics)
	}

	batch := fmt.Sprintf(`{"items":[{"op":"delete","sandboxID":%q}]}`, id)
	resp, raw := doE2BReq(t, f.server, f.key, "POST", "/v2/sandboxes/batch", batch)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch delete: %d %s", resp.StatusCode, raw)
	}
	rewindAPITestJSON(t, string(raw), fmt.Sprintf(`{"results":[
		{"index":0,"op":"delete","status":204,"sandboxID":%q}
	],"succeeded":1,"failed":0}`, id))
	f.request(f.public, "DELETE", v2, "", nil, http.StatusNoContent)
	f.request(f.public, "GET", v2, "", nil, http.StatusNotFound)
	f.request(f.public, "POST", v2+"/connect", "", nil, http.StatusNotFound)
	f.request(f.public, "POST", legacy+"/fork", "", nil, http.StatusNotFound)
	if rows := suspensionList(t, f, "?state=failed"); len(rows) != 0 {
		t.Fatalf("dismissed failure remained in the catalog: %v", rows)
	}
	logs := f.request(f.public, "GET", v2+"/logs", "", nil, http.StatusOK)
	if !reflect.DeepEqual(logs["exit"], details["exit"]) {
		t.Fatalf("dismissal erased exit evidence: %v", logs)
	}
}

func TestREDReportsEmbeddedUnexpectedExitsOnce(t *testing.T) {
	const metric = "cellglen_sandbox_unexpected_exits_total"
	exitCode := 1
	observations := []worker.UnexpectedExitObservation{
		{Reason: "oom_killed", OOMKilled: true, Signal: 9},
		{Reason: "signaled", Signal: 15},
		{Reason: "exited", ExitCode: &exitCode},
		{Reason: "process_missing"},
	}
	cfg, state := newJournalHTTPNode(t, "test", 5)
	cfg.PortMin, cfg.PortMax = 40000, 40003
	cfg.MaxInstances = len(observations)
	cfg.UnexpectedExitSweepSeconds = 1
	engine := &diagnosticExitEngine{controllerStateEngine: state}
	f := newJournalHTTPFixture(t, cfg, engine, false, httptest.NewServer)

	// Release all observations together after the real node admits the sandboxes.
	exits := make(map[string]worker.UnexpectedExitObservation, len(observations))
	for _, obs := range observations {
		id := f.create(http.StatusCreated)["sandboxID"].(string)
		obs.Exited, obs.ObservedAt = true, time.Now().UTC()
		exits[id] = obs
	}
	engine.mu.Lock()
	engine.exits = exits
	engine.mu.Unlock()

	deadline := time.Now().Add(5 * time.Second)
	var text string
	for {
		raw, _ := diagnosticHTTP(t, f, controllerREDMetrics, f.key, http.StatusOK)
		text = "\n" + string(raw)
		allObserved := true
		for _, obs := range observations {
			if !strings.Contains(text, "\n"+metric+`{reason="`+obs.Reason+`"} 1`+"\n") {
				allObserved = false
				break
			}
		}
		if allObserved {
			break
		}
		if time.Now().After(deadline) {
			for line := range strings.SplitSeq(text, "\n") {
				if strings.Contains(line, metric) {
					t.Log(line)
				}
			}
			t.Fatal("scrape did not report one unexpected exit for each reason")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Count(text, "\n# HELP "+metric+" ") != 1 ||
		strings.Count(text, "\n# TYPE "+metric+" counter\n") != 1 ||
		strings.Count(text, "\n"+metric+"{") != len(observations) {
		t.Fatal("scrape duplicated unexpected exit metadata or series")
	}
}

func TestDiagnosticHTTPRealNodePaginationOwnerAndSecretRedaction(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 3)
	const canary = "PRIVATE_HTTP_DIAGNOSTIC_CANARY"
	var secrets []string
	var ids []string
	for range 4 {
		created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained","SECRET":"`+canary+`"},"metadata":{"private":"`+canary+`"}}`, nil, 201)
		ids = append(ids, created["sandboxID"].(string))
		secrets = append(secrets, created["envdAccessToken"].(string))
	}
	probes := []*diagnosticServiceProbe{installDiagnosticProbe(t, f, "node-a"), installDiagnosticProbe(t, f, "node-b")}
	before := make(map[string]core.Instance)
	for _, engine := range f.engines {
		engine.mu.Lock()
		for id, instance := range engine.live {
			before[id] = instance
		}
		engine.mu.Unlock()
		secrets = append(secrets, engine.cfg.Home, engine.storage["dataset-a"].CredentialsFile)
	}
	secrets = append(secrets, canary)
	// Closing policy storage proves diagnostics uses the existing owner directory,
	// not cluster SQL or candidate/admission reconciliation.
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	f.app.router.mu.RLock()
	next := f.app.router.next
	f.app.router.mu.RUnlock()
	for _, id := range ids {
		owner := before[id].Owner
		raw, _ := diagnosticHTTP(t, f, "/v1/diagnostics/sandboxes/"+id+"?limit=1", f.key, 200)
		var view diagnostics.Node
		if json.Unmarshal(raw, &view) != nil || view.Owner != owner || view.Sandbox == nil || view.Sandbox.ID != id || len(view.Operations) > 1 {
			t.Fatal("sandbox diagnostic lost actual recorded owner or binding")
		}
		for _, secret := range secrets {
			if strings.Contains(string(raw), secret) {
				t.Fatal("sandbox diagnostic exported private execution inputs")
			}
		}
	}
	for index, id := range []string{"node-a", "node-b"} {
		raw, _ := diagnosticHTTP(t, f, "/v1/diagnostics/nodes/"+id, f.key, 200)
		var summary diagnostics.Node
		if json.Unmarshal(raw, &summary) != nil || summary.Owner.NodeID != id ||
			!nodeagent.ValidateDiagnosticResult(diagnostics.Query{Kind: "summary"}, summary) {
			t.Fatal("summary lost its recorded owner or valid bounded diagnostic shape")
		}
		if summary.Capacity == nil {
			// Bounded resource observation may be busy or unavailable; it must
			// remain explicit partial evidence, never fabricated zero capacity.
			if summary.Availability != "partial" || summary.ReasonCode == "" {
				t.Fatal("summary omitted capacity without an explicit partial reason")
			}
		} else if len(summary.Capacity.Unsupported) == 0 {
			t.Fatal("observed capacity omitted explicit unsupported bounds")
		}
		seen := make(map[string]bool)
		cursor := ""
		for pages := 0; ; pages++ {
			if pages > 8 {
				t.Fatal("diagnostic cursor did not finish")
			}
			raw, _ = diagnosticHTTP(t, f, "/v1/diagnostics/nodes/"+id+"/operations?limit=1&cursor="+url.QueryEscape(cursor), f.key, 200)
			var page diagnostics.Node
			if json.Unmarshal(raw, &page) != nil || len(page.Operations) > 1 {
				t.Fatal("real node operation count bound failed")
			}
			for _, op := range page.Operations {
				if seen[op.Key] || op.Key == "" || op.State == "" {
					t.Fatal("operation pagination repeated or lost recorded identity/state")
				}
				seen[op.Key] = true
				exact, _ := diagnosticHTTP(t, f, "/v1/diagnostics/nodes/"+id+"/operation?key="+url.QueryEscape(op.Key), f.key, 200)
				var single diagnostics.Node
				if json.Unmarshal(exact, &single) != nil || len(single.Operations) != 1 || !reflect.DeepEqual(single.Operations[0], op) {
					t.Fatal("exact lookup disagreed with persisted operation page")
				}
			}
			for _, secret := range secrets {
				if strings.Contains(string(raw), secret) {
					t.Fatal("operation diagnostics leaked private execution inputs")
				}
			}
			if page.NextCursor == "" {
				if page.Truncated {
					t.Fatal("complete page claims truncation")
				}
				break
			}
			if !page.Truncated || page.NextCursor == cursor {
				t.Fatal("continuation lacks explicit truncation or progress")
			}
			other := "node-b"
			if index == 1 {
				other = "node-a"
			}
			diagnosticHTTP(t, f, "/v1/diagnostics/nodes/"+other+"/operations?cursor="+url.QueryEscape(page.NextCursor), f.key, 400)
			diagnosticHTTP(t, f, "/v1/diagnostics/sandboxes/"+ids[0]+"?cursor="+url.QueryEscape(page.NextCursor), f.key, 400)
			cursor = page.NextCursor
		}
		if len(seen) == 0 {
			t.Fatal("source-real journal had no operations")
		}
	}
	for _, p := range probes {
		if p.budget.Load() <= 0 || p.budget.Load() > int64(diagnosticTimeout) {
			t.Fatal("diagnostics lost finite RPC budget")
		}
	}
	after := make(map[string]core.Instance)
	for _, engine := range f.engines {
		engine.mu.Lock()
		for id, instance := range engine.live {
			after[id] = instance
		}
		engine.mu.Unlock()
	}
	f.app.router.mu.RLock()
	unchanged := f.app.router.next == next
	f.app.router.mu.RUnlock()
	if !reflect.DeepEqual(before, after) || !unchanged {
		t.Fatal("diagnostics changed live authority or placement selection")
	}
}

func TestDiagnosticHTTPAuthenticationValidationCapabilityAndUnavailable(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	ownerIndex, otherIndex := f.ownerAndOtherNode(instance.Owner)
	owner := installDiagnosticProbe(t, f, instance.Owner.NodeID)
	other := installDiagnosticProbe(t, f, f.heartbeats[otherIndex].ID)
	base := "/v1/diagnostics/nodes/" + instance.Owner.NodeID
	for _, path := range []string{base, base + "/operations", base + "/backlog", base + "/operation?key=x", "/v1/diagnostics/sandboxes/" + id} {
		diagnosticHTTP(t, f, path, "", 401)
		diagnosticHTTP(t, f, path, "wrong-key", 401)
		f.request(f.nodeClients[0], "GET", path, "", map[string]string{"X-API-KEY": ""}, 401)
	}
	for _, suffix := range []string{"?limit=1", "/operation", "/operation?key=", "/operation?key=a&key=b", "/operation?key=a&limit=1", "/operation?key=" + url.QueryEscape(strings.Repeat("é", 129)), "/operations?limit=0", "/operations?limit=101", "/operations?limit=-1", "/operations?limit=+1", "/operations?limit=1&limit=1", "/operations?cursor=" + strings.Repeat("a", diagnostics.MaxCursorBytes+1), "/operations?offset=1", "/operations?cursor=x;limit=1", "/operations?cursor=%FF"} {
		diagnosticHTTP(t, f, base+suffix, f.key, 400)
	}
	for _, suffix := range []string{"/backlog?key=x", "/backlog?limit=0", "/backlog?limit=101", "/backlog?limit=1&limit=2", "/backlog?sandboxID=x", "/backlog?cursor=" + strings.Repeat("a", diagnostics.MaxCursorBytes+1)} {
		diagnosticHTTP(t, f, base+suffix, f.key, 400)
	}
	diagnosticHTTP(t, f, "/v1/diagnostics/nodes/missing", f.key, 404)
	diagnosticHTTP(t, f, "/v1/diagnostics/sandboxes/unmapped", f.key, 404)
	if owner.calls.Load() != 0 || other.calls.Load() != 0 {
		t.Fatal("auth/invalid/unmapped request reached a node")
	}
	f.app.router.mu.Lock()
	n := f.app.router.byID[instance.Owner.NodeID]
	n.info.Diagnostics = false
	f.app.router.mu.Unlock()
	diagnosticHTTP(t, f, base, f.key, 501)
	f.app.router.mu.Lock()
	n.capabilityObserved = false
	f.app.router.mu.Unlock()
	diagnosticHTTP(t, f, base, f.key, 503)
	f.app.router.mu.Lock()
	n.capabilityObserved, n.info.Diagnostics = true, true
	n.service = struct{ nodeagent.Service }{owner.Service}
	f.app.router.mu.Unlock()
	diagnosticHTTP(t, f, base, f.key, 501)
	f.app.router.mu.Lock()
	n.service = owner
	f.app.router.mu.Unlock()
	f.nodes[ownerIndex].Close()
	diagnosticHTTP(t, f, "/v1/diagnostics/sandboxes/"+id, f.key, 503)
	if owner.calls.Load() != 1 || other.calls.Load() != 0 {
		t.Fatal("unavailable owner caused diagnostic retry or fallback")
	}
}

func TestDiagnosticHTTPRefusesConcurrentWorkWithoutQueueing(t *testing.T) {
	f := newControllerHTTPFixture(t)
	p := installDiagnosticProbe(t, f, "node-a")
	release := make(chan struct{})
	defer close(release)
	p.entered, p.hold = make(chan struct{}, diagnosticConcurrency), release
	finished := make(chan int, diagnosticConcurrency)
	for range diagnosticConcurrency {
		go func() {
			r := httptest.NewRequest("GET", "/v1/diagnostics/nodes/node-a", nil)
			r.Header.Set("X-API-KEY", f.key)
			w := httptest.NewRecorder()
			f.app.ServeHTTP(w, r)
			finished <- w.Code
		}()
	}
	for range diagnosticConcurrency {
		select {
		case <-p.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("diagnostic work did not enter bounded slots")
		}
	}
	// Exercise the same controller surface as the admitted requests, without
	// unrelated controller TLS setup while their delegation budgets are running.
	busyRequest := httptest.NewRequest("GET", "/v1/diagnostics/nodes/node-a", nil)
	busyRequest.Header.Set("X-API-KEY", f.key)
	busyResponse := httptest.NewRecorder()
	f.app.ServeHTTP(busyResponse, busyRequest)
	if busyResponse.Code != 503 || busyResponse.Body.Len() > diagnostics.MaxResponseBytes || busyResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("saturated diagnostic request lost refusal, response-size or no-cache bounds")
	}
	if p.calls.Load() != diagnosticConcurrency {
		t.Fatal("busy request reached backend")
	}
	// All controller slots were occupied together above. Drain one real node
	// read at a time: the node's independent fail-fast authority lock may
	// legitimately refuse a burst, which is not this controller-limit assertion.
	for range diagnosticConcurrency {
		select {
		case release <- struct{}{}:
		case status := <-finished:
			t.Fatalf("held diagnostic completed before release status=%d", status)
		}
		if status := <-finished; status != 200 {
			t.Fatalf("held diagnostic status=%d", status)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("GET", "/v1/diagnostics/nodes/node-a", nil).WithContext(ctx)
	r.Header.Set("X-API-KEY", f.key)
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, r)
	if w.Code != 503 || len(f.app.diagnosticSlots) != 0 || p.calls.Load() != diagnosticConcurrency {
		t.Fatal("cancelled diagnostic leaked a slot or reached backend")
	}
}

func TestDiagnosticResponseGuardUsesEncodedBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		value  string
		status int
	}{
		{"fits", strings.Repeat("x", diagnostics.MaxResponseBytes-3), 200},
		{"one_byte_over", strings.Repeat("x", diagnostics.MaxResponseBytes-2), 503},
		{"escaped_bytes", strings.Repeat("<", diagnostics.MaxResponseBytes/6+1), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeDiagnosticJSON(w, tc.value)
			if w.Code != tc.status || w.Body.Len() > diagnostics.MaxResponseBytes || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response guard failed encoded-byte or cache bound")
			}
		})
	}
}

func TestDiagnosticHTTPLocalAuthorityAndEmptyCompletePage(t *testing.T) {
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal(err)
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: "/private/LOCAL_CREDENTIAL_CANARY", ReadinessSHA256: strings.Repeat("a", 64)}
	engine := &controllerStateEngine{version: "0.11.7-fixture.node", cfg: profile, storage: map[string]core.Storage{"dataset": storage}, live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: make(map[string]string)}
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	service, err := nodeagent.NewLocal(nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: "local", StateDir: filepath.Join(t.TempDir(), "journal"), ClusterID: "local-diagnostic", TemplateID: "test", Worker: profile, StorageBindings: []core.StorageBinding{{ID: "dataset", Storage: storage}}, PortMin: 40000, PortMax: 40000, MaxInstances: 1, MaxSnapshots: 4}, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	info, err := service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key := "local-diagnostic-management-key"
	router := newExecutionRouter(time.Minute)
	if err := router.install(&executionNode{config: core.NodeConfig{ID: "local"}, info: info, service: service, seen: time.Now().Add(-time.Hour), draining: true, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	app := &Server{sandboxGateway: &sandboxGateway{router: router, apiKeyHash: sha256.Sum256([]byte(key))}}
	mux := http.NewServeMux()
	app.registerDiagnosticRoutes(mux)
	app.handler = mux
	server := httptest.NewServer(app)
	t.Cleanup(server.Close)
	f := &controllerHTTPFixture{server: server, public: server.Client(), key: key}
	for _, kind := range []string{"summary", "operations", "backlog"} {
		path := "/v1/diagnostics/nodes/local"
		if kind != "summary" {
			path += "/" + kind
		}
		var raw []byte
		var view diagnostics.Node
		deadline := time.NewTimer(5 * time.Second)
		tick := time.NewTicker(10 * time.Millisecond)
		for {
			raw, _ = diagnosticHTTP(t, f, path, key, 200)
			if json.Unmarshal(raw, &view) != nil {
				t.Fatal("local HTTP returned invalid diagnostics")
			}
			if kind != "summary" || view.Capacity != nil {
				break
			}
			// NodeResources samples asynchronously. An immediate missing/busy
			// frame must remain explicit, not become a fabricated zero frame.
			if view.Availability != "partial" || view.ReasonCode == "" {
				t.Fatal("unknown local capacity was not explicitly partial")
			}
			select {
			case <-deadline.C:
				t.Fatal("local diagnostics never observed a real resource frame")
			case <-tick.C:
			}
		}
		deadline.Stop()
		tick.Stop()
		if json.Unmarshal(raw, &view) != nil || view.Owner != info.Owner || view.Version != diagnostics.Version || view.Truncated || view.NextCursor != "" || len(view.Operations) != 0 || len(view.Backlog) != 0 {
			t.Fatal("local HTTP lost identity or empty complete page semantics")
		}
		if kind == "summary" && (view.Capacity == nil || view.Capacity.ObservedAt.IsZero()) {
			t.Fatal("local HTTP omitted real resource snapshot")
		}
		if strings.Contains(string(raw), "LOCAL_CREDENTIAL_CANARY") || strings.Contains(string(raw), profile.Home) {
			t.Fatal("local diagnostics exported private paths")
		}
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.live) != 0 || len(engine.snapshots) != 0 {
		t.Fatal("local diagnostics created authority")
	}
}

func TestDiagnosticHTTPRejectsMalformedRemoteObservations(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	p := installDiagnosticProbe(t, f, instance.Owner.NodeID)
	page, err := p.reader.Diagnostics(context.Background(), diagnostics.Query{Kind: "operations", Limit: 1})
	if err != nil || len(page.Operations) != 1 {
		t.Fatal("source-real node did not retain its create operation")
	}
	var mode atomic.Int32
	// Fault injection changes an actual node observation at the Service seam;
	// no response is constructed as a substitute for SQLite diagnostics.
	p.mutate = func(q diagnostics.Query, result *diagnostics.Node) {
		switch mode.Load() {
		case 1:
			result.Operations = []diagnostics.Operation{}
		case 2:
			result.Operations[0].Key = "different-operation"
		case 3:
			result.Operations[0].State = "PRIVATE_FUTURE_STATE_CANARY"
		case 4:
			result.Sandbox.ID = "different-sandbox"
		case 5:
			result.Availability = "PRIVATE_FUTURE_AVAILABILITY_CANARY"
		case 6:
			result.Sandbox.Owner.Generation++
		}
	}
	exact := "/v1/diagnostics/nodes/" + instance.Owner.NodeID + "/operation?key=" + url.QueryEscape(page.Operations[0].Key)
	sandbox := "/v1/diagnostics/sandboxes/" + id
	for _, tc := range []struct {
		name string
		mode int32
		path string
	}{
		{"available_exact_empty", 1, exact},
		{"wrong_operation", 2, exact},
		{"future_operation_state", 3, exact},
		{"wrong_sandbox", 4, sandbox},
		{"future_availability", 5, sandbox},
		{"sandbox_owner_mismatch", 6, sandbox},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.mode)
			raw, _ := diagnosticHTTP(t, f, tc.path, f.key, 503)
			if strings.Contains(string(raw), "PRIVATE_") || strings.Contains(string(raw), "different-") {
				t.Fatal("gateway exported malformed remote diagnostic fields")
			}
		})
	}
}

func TestDiagnosticHTTPRecoversPersistedFixedTemplateOwnerCapabilityOnHeartbeat(t *testing.T) {
	var offline atomic.Int32
	f := newControllerHTTPFixtureWithHandler(t, func(index int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if offline.Load() == int32(index+1) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	created := f.create(201)
	id := created["sandboxID"].(string)
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	index, _ := f.ownerAndOtherNode(instance.Owner)
	cfg := f.app.cfg
	if cfg.TemplateID == "" {
		t.Fatal("fixture does not exercise fixed-template capability recovery")
	}
	offline.Store(int32(index + 1))
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restarted.Close() })
	tc, err := restarted.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(restarted)
	endpoint.TLS = tc
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.app, f.server = restarted, endpoint
	p := installDiagnosticProbe(t, f, instance.Owner.NodeID)
	f.app.router.mu.RLock()
	n := f.app.router.byID[instance.Owner.NodeID]
	unobserved := !n.capabilityObserved && !n.info.Diagnostics && n.info.Owner == instance.Owner
	f.app.router.mu.RUnlock()
	if !unobserved {
		t.Fatal("restart did not retain unavailable persisted owner without invented capability")
	}
	// Recovery and ordinary diagnostics must not need the policy database.
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	path := "/v1/diagnostics/sandboxes/" + id
	diagnosticHTTP(t, f, path, f.key, 503)
	if p.calls.Load() != 0 {
		t.Fatal("diagnostic request dispatched to an unavailable owner")
	}
	offline.Store(0)
	f.heartbeat(index)
	f.app.router.mu.RLock()
	recovered := n.capabilityObserved && n.info.Diagnostics && n.info.Owner == instance.Owner
	f.app.router.mu.RUnlock()
	if !recovered {
		t.Fatal("trusted heartbeat failed to recover fixed-template diagnostic capability")
	}
	raw, _ := diagnosticHTTP(t, f, path, f.key, 200)
	var view diagnostics.Node
	if json.Unmarshal(raw, &view) != nil || view.Owner != instance.Owner || view.Sandbox == nil || view.Sandbox.ID != id {
		t.Fatal("recovered diagnostic lost original persisted execution owner")
	}
	f.heartbeat(index)
	if p.calls.Load() != 1 {
		t.Fatal("stable heartbeat unexpectedly dispatched diagnostics")
	}
}

func TestDiagnosticAdmissionRefreshCopiesCapabilityOnlyAfterIdentityValidation(t *testing.T) {
	f := newControllerHTTPFixture(t)
	n := f.app.router.byID[f.heartbeats[0].ID]
	info, err := n.service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.app.router.mu.Lock()
	n.info.Diagnostics = false
	f.app.router.mu.Unlock()
	// The capability must follow the trusted refresh, never an unvalidated
	// heartbeat payload.
	wrong := info
	wrong.Owner.Incarnation = "wrong-birth"
	if f.app.router.refreshAdmission(n, wrong) {
		t.Fatal("wrong owner was accepted as an admission observation")
	}
	f.app.router.mu.RLock()
	changed := n.info.Diagnostics
	f.app.router.mu.RUnlock()
	if changed {
		t.Fatal("untrusted observation changed diagnostic capability")
	}
	f.app.router.refreshAdmission(n, info)
	f.app.router.mu.RLock()
	learned := n.info.Diagnostics == info.Diagnostics && n.capabilityObserved
	f.app.router.mu.RUnlock()
	if !info.Diagnostics || !learned {
		t.Fatal("validated admission observation failed to copy declared diagnostic capability")
	}
}

type diagnosticBacklogEngine struct {
	*controllerStateEngine
	failRemove atomic.Bool
	failProof  atomic.Bool
	removes    atomic.Int32
}

func (e *diagnosticBacklogEngine) Remove(ctx context.Context, instance core.Instance) error {
	e.removes.Add(1)
	if e.failRemove.Load() {
		return errors.New("BACKLOG_PRIVATE_NATIVE_ERROR_CANARY")
	}
	return e.controllerStateEngine.Remove(ctx, instance)
}

func (e *diagnosticBacklogEngine) ProveInstance(ctx context.Context, instance core.Instance, storage core.Storage) error {
	if e.failProof.Load() {
		return errors.New("BACKLOG_PROOF_UNAVAILABLE_CANARY")
	}
	return e.controllerStateEngine.ProveInstance(ctx, instance, storage)
}

func TestDiagnosticHTTPBacklogFindsPendingDeleteAndUnknownBindingWithoutHistoryScan(t *testing.T) {
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal(err)
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: "/private/BACKLOG_CREDENTIAL_CANARY", ReadinessSHA256: strings.Repeat("a", 64)}
	engine := &diagnosticBacklogEngine{controllerStateEngine: &controllerStateEngine{version: "0.11.7-fixture.node", cfg: profile, storage: map[string]core.Storage{"dataset": storage}, live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: make(map[string]string)}}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	cfg := nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: "local", StateDir: filepath.Join(t.TempDir(), "journal"), ClusterID: "backlog-diagnostic", TemplateID: "test", Worker: profile, StorageBindings: []core.StorageBinding{{ID: "dataset", Storage: storage}}, PortMin: 40000, PortMax: 40001, MaxInstances: 2, MaxSnapshots: 4}
	service, err := nodeagent.NewLocal(cfg, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	if err := service.ApplyPolicy(context.Background(), nodeagent.NodePolicy{Version: 1, MaxInstances: 2, MaxSnapshots: 4}); err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		info, err := service.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Heartbeat.Accepting {
			break
		}
		select {
		case <-deadline.C:
			raw, _ := json.Marshal(info)
			t.Fatalf("source-real backlog fixture did not obtain admission observation: %s", raw)
		case <-tick.C:
		}
	}
	create := func() core.Instance {
		t.Helper()
		instance, err := service.Create(context.Background(), nodeagent.CreateRequest{TemplateID: "test", StorageBindingID: "dataset", TimeoutSeconds: 300, EnvVars: map[string]string{"PRIVATE": "retained", "SECRET": "BACKLOG_ENV_CANARY"}, Metadata: map[string]string{"private": "BACKLOG_METADATA_CANARY"}})
		if err != nil {
			t.Fatal(err)
		}
		return instance
	}
	for range diagnostics.DefaultLimit + 5 {
		instance := create()
		if err := service.Remove(context.Background(), instance.ID); err != nil {
			t.Fatal(err)
		}
	}
	unknown := create()
	deleting := create()
	engine.failRemove.Store(true)
	var pending *nodeagent.Error
	if err := service.Remove(context.Background(), deleting.ID); !errors.As(err, &pending) || !pending.Pending {
		t.Fatal("native delete uncertainty did not retain a pending operation")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	// The embedded engine normally proves readiness. Make its actual proof
	// unavailable before reopening so production recovery retains an unknown
	// binding independently of the original completed create operation.
	engine.failProof.Store(true)
	restarted, err := nodeagent.NewLocal(cfg, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	service = restarted
	info, err := service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key := "backlog-management-key"
	router := newExecutionRouter(time.Minute)
	if err := router.install(&executionNode{config: core.NodeConfig{ID: "local"}, info: info, service: service, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	app := &Server{sandboxGateway: &sandboxGateway{router: router, apiKeyHash: sha256.Sum256([]byte(key))}}
	mux := http.NewServeMux()
	app.registerDiagnosticRoutes(mux)
	app.handler = mux
	server := httptest.NewServer(app)
	t.Cleanup(server.Close)
	f := &controllerHTTPFixture{server: server, public: server.Client(), key: key}
	raw, _ := diagnosticHTTP(t, f, "/v1/diagnostics/sandboxes/"+unknown.ID, key, 200)
	var unsettled diagnostics.Node
	if json.Unmarshal(raw, &unsettled) != nil || unsettled.Sandbox == nil || unsettled.Sandbox.Phase != "unknown" {
		t.Fatal("production startup recovery did not retain unknown binding evidence")
	}
	raw, _ = diagnosticHTTP(t, f, "/v1/diagnostics/nodes/local/operation?key="+url.QueryEscape("create:"+unknown.ID), key, 200)
	var completed diagnostics.Node
	if json.Unmarshal(raw, &completed) != nil || len(completed.Operations) != 1 || completed.Operations[0].Phase != "done" || completed.Operations[0].State != "succeeded" {
		t.Fatal("restart did not preserve completed create operation independently of unknown binding")
	}
	beforeRemoves := engine.removes.Load()
	seen := make(map[string]diagnostics.BacklogItem)
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > 4 {
			t.Fatal("bounded backlog scanned completed operation history")
		}
		raw, _ := diagnosticHTTP(t, f, "/v1/diagnostics/nodes/local/backlog?limit=1&cursor="+url.QueryEscape(cursor), key, 200)
		var page diagnostics.Node
		if json.Unmarshal(raw, &page) != nil || len(page.Backlog) > 1 || len(page.Operations) != 0 {
			t.Fatal("backlog mixed historical operations or exceeded row bound")
		}
		for _, item := range page.Backlog {
			fact := item.Source + ":" + item.Key
			if _, duplicate := seen[fact]; duplicate {
				t.Fatal("backlog continuation repeated a source fact")
			}
			seen[fact] = item
		}
		for _, secret := range []string{"BACKLOG_PRIVATE_NATIVE_ERROR_CANARY", "BACKLOG_PROOF_UNAVAILABLE_CANARY", "BACKLOG_CREDENTIAL_CANARY", "BACKLOG_ENV_CANARY", "BACKLOG_METADATA_CANARY", profile.Home} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("backlog exported private native/request/storage bytes")
			}
		}
		if page.NextCursor == "" {
			if page.Truncated {
				t.Fatal("complete backlog page claims truncation")
			}
			break
		}
		if !page.Truncated || page.NextCursor == cursor {
			t.Fatal("backlog pagination did not explicitly advance")
		}
		diagnosticHTTP(t, f, "/v1/diagnostics/nodes/local/operations?cursor="+url.QueryEscape(page.NextCursor), key, 400)
		cursor = page.NextCursor
	}
	unknownFact, foundUnknown := seen["bindings:"+unknown.ID]
	deleteFact, foundDelete := seen["operations:remove:"+deleting.ID]
	if !foundUnknown || unknownFact.Phase != "unknown" || !foundDelete || deleteFact.Phase != "pending" || len(seen) != 3 {
		t.Fatalf("backlog omitted retained unsettled facts: unknown=%t delete=%t rows=%d", foundUnknown, foundDelete, len(seen))
	}
	if _, leakedCompleted := seen["operations:create:"+unknown.ID]; leakedCompleted {
		t.Fatal("backlog treated completed create as unsettled operation")
	}
	engine.mu.Lock()
	live := len(engine.live)
	engine.mu.Unlock()
	if engine.removes.Load() != beforeRemoves || live != 2 {
		t.Fatal("diagnostic backlog retried deletion or changed retained execution authority")
	}
}
