package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestSchedulingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.json")
	load := func(extra string) (Config, error) {
		t.Helper()
		body := `{"listen":"127.0.0.1:0","managementBodyTimeoutSeconds":2,"templateId":"test",
			"defaultTimeoutSeconds":30,"maxTimeoutSeconds":60,"maxInstances":1,"portMin":40000,"portMax":40001,
			"worker":{"cpuCount":1,"memoryMB":128,"diskSizeMB":256,"operationTimeoutSeconds":2},
			"apiKeySha256":"` + strings.Repeat("a", 64) + `"` + extra + `}`
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	legacy, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := NormalizeConfigFields(legacy)
	if err != nil || cfg.WriteGuard != nil || cfg.PlacementProfile != "" || cfg.PlacementP2C || cfg.NodeTaints != nil {
		t.Fatalf("legacy controller opted into admission or placement: %v", err)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil || strings.Contains(string(encoded), `"placementP2C"`) || strings.Contains(string(encoded), `"nodeTaints"`) || strings.Contains(string(encoded), `"writeGuard"`) {
		t.Fatalf("legacy config gained scheduling fields: %s (%v)", encoded, err)
	}
	cfg, err = load(`,"placementProfile":"capacity-v1","placementP2C":true,"nodeTaints":{"local":[{"key":"pool","effect":"NoSchedule"}]},"writeGuard":{"mode":"aimd","minLimit":1,"initialLimit":2,"maxLimit":4,"targetRTT":5000000}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeConfigFields(cfg); err != nil || !cfg.PlacementP2C || len(cfg.NodeTaints["local"]) != 1 || cfg.WriteGuard.TargetRTT != 5*time.Millisecond {
		t.Fatalf("valid local scheduling configuration: %v", err)
	}
	for _, extra := range []string{`,"writeGuard":{"mode":"aimd","maxLimits":1}`, `,"nodeTaints":{"local":[{"key":"pool","effect":"NoSchedule","typo":true}]}`} {
		if _, err := load(extra); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("unknown configuration field in %s: %v", extra, err)
		}
	}
	for _, tc := range []struct{ fields, want string }{
		{`{"writeGuard":{"mode":"other"}}`, "mode"},
		{`{"writeGuard":{"mode":"static","burst":-1}}`, "burst"},
		{`{"writeGuard":{"mode":"static","minLimit":1}}`, "aimd"},
		{`{"writeGuard":{"mode":"aimd","burst":1}}`, "static"},
		{`{"writeGuard":{"mode":"aimd","minLimit":8,"maxLimit":4}}`, "writeGuard"},
		{`{"writeGuard":{"mode":"aimd","targetRTT":-1}}`, "RTT"},
		{`{"placementP2C":true}`, "capacity-v1"},
		{`{"maxConcurrentCreates":-1}`, "maxConcurrentCreates"},
		{`{"nodeTaints":{"absent":[]}}`, "nodeTaints"},
		{`{"nodeRegistry":{"enabled":true},"nodeTaints":{"worker":[]}}`, "nodeRegistry"},
		{`{"nodeTaints":{"local":[{"key":"pool","effect":"bogus"}]}}`, "nodeTaints[local]"},
	} {
		invalid := legacy
		if err := json.Unmarshal([]byte(tc.fields), &invalid); err != nil {
			t.Fatal(err)
		}
		if _, err := NormalizeConfigFields(invalid); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: expected %q, got %v", tc.fields, tc.want, err)
		}
	}
}

func TestSchedulingStaticWriteGuard(t *testing.T) {
	for _, raw := range []string{`{"burst":1}`, `{"mode":"static","burst":1}`} {
		var cfg WriteGuardConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Now = func() time.Time { return time.Unix(1, 0) }
		guard, err := newControllerWriteGuard(cfg)
		if err != nil {
			t.Fatal(err)
		}
		h := guard.WrapWriteHandler(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		for _, tc := range []struct {
			method string
			status int
		}{{"POST", 204}, {"GET", 204}, {"POST", 503}} {
			w := httptest.NewRecorder()
			h(w, httptest.NewRequest(tc.method, "/secrets", nil))
			if w.Code != tc.status || tc.status == 503 && (w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), `"reason":"rate"`)) {
				t.Fatalf("%s %s: %d %s", raw, tc.method, w.Code, w.Body)
			}
		}
		if m := guard.Snapshot(); m.Allowed != 1 || m.ShedRate != 1 || m.InFlight != 0 {
			t.Fatalf("%s: %+v", raw, m)
		}
	}
}

func TestSchedulingAIMDWriteFeedback(t *testing.T) {
	now := time.Unix(1, 0)
	guard, err := newControllerWriteGuard(WriteGuardConfig{Mode: "aimd", MinLimit: 1, InitialLimit: 4, MaxLimit: 8, TargetRTT: 5 * time.Millisecond, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	adaptive := guard.(aimdAdmission).AIMDWriteGuard
	for _, tc := range []struct {
		status int
		rtt    time.Duration
		limit  int
	}{{500, time.Millisecond, 2}, {204, 6 * time.Millisecond, 1}, {204, time.Millisecond, 2}} {
		h := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			now = now.Add(tc.rtt)
			w.WriteHeader(tc.status)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/secrets", nil))
		if m := adaptive.Snapshot(); w.Code != tc.status || m.LastRTT != tc.rtt || m.Limit != tc.limit || m.InFlight != 0 {
			t.Fatalf("write %+v: status %d, metrics %+v", tc, w.Code, m)
		}
	}
	failure := errors.New("store unavailable")
	if err := guard.Execute(t.Context(), func(context.Context) error { return failure }); !errors.Is(err, failure) || adaptive.Snapshot().Limit != 1 {
		t.Fatalf("store error not fed back: %v, %+v", err, adaptive.Snapshot())
	}
	hold, err := guard.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	guard.WrapWriteHandler(func(http.ResponseWriter, *http.Request) { t.Fatal("ran refused write") })(w, httptest.NewRequest("POST", "/secrets", nil))
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), `"reason":"concurrency"`) {
		t.Fatalf("AIMD refusal: %d %s", w.Code, w.Body)
	}
	hold(3*time.Millisecond, context.Canceled)
	if m := guard.Snapshot(); m.Allowed != 5 || m.ShedConcurrency != 1 || m.InFlight != 0 || adaptive.Snapshot().LastRTT != 3*time.Millisecond || adaptive.Snapshot().Limit != 1 {
		t.Fatalf("explicit release: %+v, %+v", m, adaptive.Snapshot())
	}
}

func TestAIMDPlacementRefusals(t *testing.T) {
	s, _ := keyedCreateServer(t)
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{})
	before := g.Snapshot().CWND
	for _, err := range []error{ErrNoMatchingLabelNode, &nodeagent.Error{Code: "node_capacity", Cleaned: true}} {
		w := httptest.NewRecorder()
		g.WrapWriteHandler(func(w http.ResponseWriter, _ *http.Request) {
			s.creationError(w, err)
		})(w, httptest.NewRequest("POST", "/sandboxes", nil))
		if w.Code != 503 || g.Snapshot().CWND != before {
			t.Fatalf("placement error %v affected write admission: status=%d window=%v", err, w.Code, g.Snapshot().CWND)
		}
	}
}

func TestControllerAIMDLatencyBudgets(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.WriteGuard = &WriteGuardConfig{Mode: "aimd"}
	s, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	creates := s.writeGuard.(aimdAdmission).AIMDWriteGuard
	metadata := s.metadataGuard.(aimdAdmission).AIMDWriteGuard
	for _, rtt := range []time.Duration{150, 300} {
		acquireAIMDWrite(t, creates)(rtt*time.Millisecond, nil)
	}
	acquireAIMDWrite(t, metadata)(30*time.Millisecond, nil)
	if creates.Snapshot().Decreases != 0 || metadata.Snapshot().Decreases != 1 {
		t.Fatal("VM restores and PG writes should not share the same latency objective")
	}
	acquireAIMDWrite(t, creates)(2*time.Second, nil)
	if creates.Snapshot().Decreases != 1 {
		t.Fatal("slow sandbox restore did not back off")
	}
}

func TestConfiguredAIMDAndNodeTaints(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.WriteGuard = &WriteGuardConfig{Mode: "aimd", MinLimit: 2, MaxLimit: 2}
		cfg.NodeTaints = map[string][]NodeTaint{"node-a": {{Key: "pool", Value: "gpu", Effect: TaintEffectNoSchedule}}}
	})
	hold, err := f.app.writeGuard.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer hold(0, nil)
	const body = `{"templateID":"test","envVars":{"PRIVATE":"retained"},"tolerations":[{"key":"pool","value":"gpu"}]}`
	if result := f.request(f.public, "POST", "/sandboxes", body, map[string]string{"X-Write-Priority": "batch"}, 503); result["reason"] != "concurrency" {
		t.Fatalf("batch consumed interactive reserve: %v", result)
	}
	if result := f.create(503); result["message"] != "no accepting execution node" {
		t.Fatalf("missing hard taint refusal: %v", result)
	}
	f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
}

func schedulingHTTP(t *testing.T, d *executionRouter, nodes []*executionNode, cfg Config) *httptest.Server {
	t.Helper()
	for _, n := range nodes {
		n.service = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}
	}
	return controlPlaneHTTP(t, d, cfg)
}

func checkSchedulingCreate(t *testing.T, srv *httptest.Server, d *executionRouter, body, owner string) {
	t.Helper()
	resp, data := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", body)
	if owner == "" {
		if resp.StatusCode != 503 || !strings.Contains(string(data), "no accepting execution node") {
			t.Fatalf("%s: want placement refusal, got %d %s", body, resp.StatusCode, data)
		}
		return
	}
	var desc struct{ SandboxID string }
	if resp.StatusCode != 201 || json.Unmarshal(data, &desc) != nil {
		t.Fatalf("%s: %d %s", body, resp.StatusCode, data)
	}
	if n, err := d.resolve(desc.SandboxID); err != nil || n.config.ID != owner {
		t.Fatalf("%s: want owner %s, got %s", body, owner, data)
	}
}

func TestHeartbeatConditionPlacement(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run(profile, func(t *testing.T) {
			app, _ := keyedCreateServer(t)
			n := app.router.nodes()[0]
			ca := newControllerCA(t)
			app.cfg = registryControllerConfig(t, ca)
			app.cfg.NodeRegistry, app.cfg.Nodes = nil, []core.NodeConfig{n.config}
			app.cfg.PlacementProfile, app.cfg.ClusterID = profile, app.router.cluster
			f := serveRegistryController(t, app, nil)
			h := n.heartbeat
			client := controllerHTTPClient(t, ca.identity(t, h.ID), h.ID)
			headers := map[string]string{
				nodeagent.HeaderNodeID: h.ID, nodeagent.HeaderIncarnation: h.Incarnation,
				nodeagent.HeaderClusterID: app.cfg.ClusterID, nodeagent.HeaderGeneration: "0",
			}
			heartbeat := func(conditions string, want int) {
				t.Helper()
				body, err := json.Marshal(struct {
					core.NodeHeartbeat
					Conditions json.RawMessage `json:"conditions,omitempty"`
				}{h, json.RawMessage(conditions)})
				if err != nil {
					t.Fatal(err)
				}
				got := f.request(client, "POST", "/internal/nodes/heartbeat", string(body), headers, want)
				if want == 400 && got["message"] != "invalid node heartbeat" {
					t.Fatalf("unexpected heartbeat rejection: %v", got)
				}
			}
			const pressure = `[{"type":"MemoryPressure","status":"True","reason":"LowMemory","message":"low","lastTransitionTime":"2026-01-01T00:00:00Z"}]`
			heartbeat(pressure, 200)
			f.create(503)
			heartbeat(`[{"type":"MemoryPressure","status":"invalid"}]`, 400)
			heartbeat(`[{"type":"MemoryPressure","status":"False","typo":true}]`, 400)
			f.create(503)
			heartbeat("", 200)
			f.create(201)
			heartbeat(pressure, 200)
			heartbeat(`[{"type":"MemoryPressure","status":"False"}]`, 200)
			f.create(201)
		})
	}
}

func TestPolledConditionsRespectObservationOrder(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	info := n.service.(*capacityTestService).info
	pressure := nodeagent.NodeConditionReport{Type: "MemoryPressure", Status: "True"}
	info.Conditions = []nodeagent.NodeConditionReport{pressure}
	if d.refreshAdmission(n, info) || d.readiness().Admitting {
		t.Fatal("admission probe ignored memory pressure")
	}
	info.Conditions[0].Status = "False"
	if d.admits(n) {
		t.Fatal("router retained caller-owned condition storage")
	}
	start, _ := d.beginObservation(n)
	if !d.recordObservation(n, info, d.cluster, start) || !d.readiness().Admitting {
		t.Fatal("recovery did not reopen admission")
	}
	start, _ = d.beginObservation(n)
	if err := d.observe(info.Heartbeat, NodeCondition{Type: NodeConditionKVMUnavailable, Status: ConditionTrue}); err != nil {
		t.Fatal(err)
	}
	if !d.recordObservation(n, info, d.cluster, start) || d.admits(n) {
		t.Fatal("late poll erased a newer heartbeat")
	}
	info.Conditions = nil
	start, _ = d.beginObservation(n)
	if !d.recordObservation(n, info, d.cluster, start) || !d.admits(n) {
		t.Fatal("empty condition report did not clear pressure")
	}
	info.Conditions = []nodeagent.NodeConditionReport{pressure, pressure}
	start, _ = d.beginObservation(n)
	if d.recordObservation(n, info, d.cluster, start) || !d.admits(n) {
		t.Fatal("invalid condition report changed admission")
	}
	info.Conditions = info.Conditions[:1]
	start, _ = d.beginObservation(n)
	if !d.recordObservation(n, info, d.cluster, start) || d.admits(n) {
		t.Fatal("accepted poll did not apply memory pressure")
	}
}

func TestTargetedAdmissionBlockers(t *testing.T) {
	for _, block := range []string{"condition", "taint", "fence", "drain"} {
		t.Run(block, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			switch block {
			case "condition":
				capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
					info.Conditions = []nodeagent.NodeConditionReport{{Type: "KVMUnavailable", Status: "Unknown"}}
				})
			case "taint":
				d.setNodeTaints(map[string][]NodeTaint{n.config.ID: {{Key: "pool", Effect: TaintEffectNoSchedule}}})
			case "fence":
				n.registryFencedAt = time.Now()
			case "drain":
				n.draining = true
			}
			s := &Server{sandboxGateway: &sandboxGateway{router: d, cfg: Config{NodeFailover: &NodeFailoverConfig{}, MaxTimeoutSeconds: 60}}}
			cmd := nodeagent.CreateRequest{TemplateID: "test", StorageMode: "none", TimeoutSeconds: 30}
			if _, status, _ := s.createIntentAdmission(t.Context(), n.info.Owner, cmd); status == 0 {
				t.Fatal("fresh create intent bypassed admission")
			}
			a := &serverFailover{Server: s}
			health, err := a.ObserveNodes(t.Context())
			if err != nil || len(health) != 1 || health[0].AvailableSlots != 0 {
				t.Fatalf("blocked owner offered failover capacity: %+v, %v", health, err)
			}
		})
	}
}

func TestSchedulingP2CTieBreak(t *testing.T) {
	for _, tc := range []struct {
		name          string
		enabled, warm bool
		availableCPU  int64
		want          string
	}{
		{"default retains node ID order", false, false, 7000, "node-00"},
		{"equal candidates follow first draw", true, false, 7000, "node-01"},
		{"ready template beats first draw", true, true, 7000, "node-00"},
		{"affinity beats a small pressure difference", true, true, 6500, "node-00"},
		{"pressure precedes affinity", true, true, 5000, "node-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 2)
			capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
				*info.Placement.Capacity.Values.AvailableCPUMilli = tc.availableCPU
				if tc.warm {
					info.Heartbeat.ReadyTemplates = []string{"test"}
				}
			})
			d.placementNext = 1
			d.p2cDraw = func(int) int { return 0 }
			srv := schedulingHTTP(t, d, nodes, Config{PlacementProfile: "capacity-v1", PlacementP2C: tc.enabled})
			checkSchedulingCreate(t, srv, d, `{}`, tc.want)
		})
	}
}

func setSchedulingTestTaints(d *executionRouter, taints map[string][]NodeTaint) {
	d.mu.Lock()
	d.setNodeTaints(taints)
	d.mu.Unlock()
}

func TestSchedulingCreateTaints(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run(profile, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 6)
			srv := schedulingHTTP(t, d, nodes, Config{PlacementProfile: profile, PlacementP2C: profile == "capacity-v1", NodeLabels: map[string]map[string]string{"node-00": {"pool": "gpu"}}})
			taints := map[string][]NodeTaint{
				"node-04": {{Key: "cost", Effect: TaintEffectPreferNoSchedule}, {Key: "zone", Effect: TaintEffectPreferNoSchedule}},
				"node-05": {{Key: "busy", Effect: TaintEffectPreferNoSchedule}},
			}
			for _, n := range nodes[:4] {
				taints[n.config.ID] = []NodeTaint{{Key: "pool", Value: "gpu", Effect: TaintEffectNoSchedule}}
			}
			setSchedulingTestTaints(d, taints)
			taints["node-00"][0].Effect = TaintEffectPreferNoSchedule
			delete(taints, "node-01")
			// Hard refusals cannot exhaust the four-owner sample; soft ones
			// prefer the fewer unmatched effects without blocking either owner.
			checkSchedulingCreate(t, srv, d, `{}`, "node-05")
			checkSchedulingCreate(t, srv, d, `{"tolerations":[{"key":"zone"},{"key":"cost"}]}`, "node-04")
			const gpu = `{"nodeSelector":{"matchLabels":{"pool":"gpu"}}`
			checkSchedulingCreate(t, srv, d, gpu+`}`, "")
			checkSchedulingCreate(t, srv, d, gpu+`,"tolerations":[{"key":"pool","value":"cpu"}]}`, "")
			checkSchedulingCreate(t, srv, d, gpu+`,"tolerations":[{"key":"pool","operator":"Exists"}]}`, "node-00")
			setSchedulingTestTaints(d, nil)
			checkSchedulingCreate(t, srv, d, gpu+`}`, "node-00")
		})
	}
}

func TestSchedulingStrictTolerationsAndSnapshotOwner(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	srv := schedulingHTTP(t, d, nodes, Config{})
	for _, body := range []string{
		`{"tolerations":[{"key":"pool","operator":"Exists","value":"x"}]}`,
		`{"tolerations":[{"key":"pool","effect":"bad"}]}`,
		`{"tolerations":[{"key":"pool","operater":"Exists"}]}`,
		`{"tolerations":[],"tolerations":[]}`, `{"Tolerations":[]}`, `{"unknown":true}`,
	} {
		if resp, data := doE2BReq(t, srv, "test-key", "POST", "/sandboxes", body); resp.StatusCode != 400 {
			t.Errorf("%s: got %d %s", body, resp.StatusCode, data)
		}
	}
	n := nodes[0]
	id, err := core.NewExecutionID(n.info.RouteTag, true)
	if err != nil {
		t.Fatal(err)
	}
	service := n.service.(*e2bCompatMockService)
	service.mu.Lock()
	service.snapshots = map[string]core.Snapshot{id: {ID: id, StorageMode: "none"}}
	service.mu.Unlock()
	setSchedulingTestTaints(d, map[string][]NodeTaint{n.config.ID: {{Key: "pool", Effect: TaintEffectNoSchedule}}})
	checkSchedulingCreate(t, srv, d, `{"templateID":"`+id+`"}`, "")
	checkSchedulingCreate(t, srv, d, `{"templateID":"`+id+`","tolerations":[{"key":"pool"}]}`, n.config.ID)
}

func TestSchedulingRefreshRechecksTaints(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run(profile, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			info := n.service.(*capacityTestService).info
			info.Placement = capacityTestProjection(info, 2, 7000)
			probe := &heldSelectionInfo{info: info, entered: make(chan struct{}), release: make(chan struct{})}
			n.service, n.heartbeat.Accepting, n.placement.info = probe, false, nil
			go func() {
				select {
				case <-probe.entered:
					setSchedulingTestTaints(d, map[string][]NodeTaint{n.config.ID: {{Key: "pool", Effect: TaintEffectNoSchedule}}})
					close(probe.release)
				case <-t.Context().Done():
				}
			}()
			var err error
			if profile == "capacity-v1" {
				_, _, err = d.capacityCandidate(t.Context(), &capacityRequest{templateID: "test", storage: placementStorage{Mode: "none"}})
			} else {
				_, _, err = d.selectCandidate(t.Context(), "test", true, nil, nil, nil, false)
			}
			d.mu.RLock()
			defer d.mu.RUnlock()
			if err == nil || !n.heartbeat.Accepting || len(d.selections) != 0 {
				t.Fatalf("refresh bypassed taints or failed to observe accepting owner: %v", err)
			}
		})
	}
}
