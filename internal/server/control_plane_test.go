package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/phasetrace"
)

func controlPlaneHTTP(t *testing.T, d *executionRouter, cfg Config) *httptest.Server {
	t.Helper()
	cfg.ManagementBodyTimeoutSeconds, cfg.DefaultTimeoutSeconds, cfg.MaxTimeoutSeconds = 2, 30, 60
	cfg.TemplateID, cfg.DefaultStorageMode = "test", "none"
	s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: d, apiKeyHash: sha256.Sum256([]byte("test-key"))}}
	srv := httptest.NewServer(s.routes())
	t.Cleanup(srv.Close)
	return srv
}

func TestCreateNodeSelector(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run(profile, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 6)
			for _, n := range nodes {
				n.service = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}
			}
			srv := controlPlaneHTTP(t, d, Config{PlacementProfile: profile, NodeLabels: map[string]map[string]string{
				"node-00": {"zone": "west", "disk": "ssd"},
				"node-04": {"zone": "east"}, "node-05": {"zone": "east", "disk": "ssd"},
			}})
			for _, tc := range []struct {
				selector string
				status   int
				owner    string
			}{
				{`{}`, 201, "node-00"},
				{`{"matchLabels":{"zone":"east"},"preferredLabels":[{"weight":10,"matchLabels":{"disk":"ssd"}}]}`, 201, "node-05"},
				{`{"matchExpressions":[{"key":"zone","operator":"In","values":["west"]}]}`, 201, "node-00"},
				{`{"matchLabels":{"zone":"missing"}}`, 503, ""},
				{`{"matchLabels":{"BAD":"east"}}`, 400, ""},
				{`{"matchLabel":{"zone":"east"}}`, 400, ""},
			} {
				resp, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", `{"nodeSelector":`+tc.selector+`}`)
				if resp.StatusCode != tc.status || tc.status == 503 && !strings.Contains(string(body), LabelPlacementRefusalReason) {
					t.Fatalf("%s: %d %s", tc.selector, resp.StatusCode, body)
				}
				if tc.owner != "" {
					var desc struct{ SandboxID string }
					if err := json.Unmarshal(body, &desc); err != nil {
						t.Fatal(err)
					}
					if n, err := d.resolve(desc.SandboxID); err != nil || n.config.ID != tc.owner {
						t.Fatalf("%s: expected %s, got %s", tc.selector, tc.owner, body)
					}
				}
			}
			snapshot, err := core.NewExecutionID(nodes[0].info.RouteTag, true)
			if err != nil {
				t.Fatal(err)
			}
			resp, body := doE2BReq(t, srv, "test-key", "POST", "/sandboxes", `{"templateID":"`+snapshot+`","nodeSelector":{"matchLabels":{"zone":"east"}}}`)
			if resp.StatusCode != 503 || !strings.Contains(string(body), LabelPlacementRefusalReason) {
				t.Fatalf("snapshot owner bypassed selector: %d %s", resp.StatusCode, body)
			}
		})
	}
}

func TestSnapshotCreateRetainsHardPlacementWithoutPreferences(t *testing.T) {
	f, _, boot := asyncHTTPFixture(t, "node-a", 3, 0, true, false)
	boot()
	node := f.app.router.nodes()[0]
	f.app.cfg.NodeLabels = map[string]map[string]string{node.config.ID: {"zone": "east", "disk": "ssd", "pool": "data"}}
	source := requireKeyedCreate(t, submitAsync(f, "/v2/sandboxes", "", "", `{"nodeSelector":{
		"matchLabels":{"zone":"east"},"matchExpressions":[{"key":"pool","operator":"Exists"}],
		"preferredLabels":[{"weight":1,"matchLabels":{"disk":"ssd"}}]}}`))
	snap, err := node.service.Capture(t.Context(), source, "placement")
	if err != nil {
		t.Fatal(err)
	}
	child := requireKeyedCreate(t, submitAsync(f, "/v2/sandboxes", "", "", `{"templateID":"`+snap.ID+`","nodeSelector":{"matchLabels":{"pool":"data"}}}`))
	instance, err := node.service.Instance(t.Context(), child)
	if err != nil {
		t.Fatal(err)
	}
	expected := core.Placement{Labels: map[string]string{"zone": "east", "pool": "data"},
		Expressions: []core.LabelRequirement{{Key: "pool", Operator: LabelOpExists}}}
	if !instance.Placement.Equal(expected) {
		t.Fatalf("snapshot child misplaced: %+v", instance.Placement)
	}
}

func TestLoadRejectsInvalidNodeLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.json")
	if err := os.WriteFile(path, []byte(`{"managementBodyTimeoutSeconds":2,"nodeLabels":{"local":{"zone":"not valid"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "nodeLabels") {
		t.Fatalf("invalid node labels: %v", err)
	}
}

type observedCreateService struct {
	*e2bCompatMockService
	onCreate func(context.Context)
}

func (s observedCreateService) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	s.onCreate(ctx)
	return s.e2bCompatMockService.Create(ctx, req)
}

func TestCreateBurstPressure(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run(profile, func(t *testing.T) {
			cfg := Config{PlacementProfile: profile, BurstPressure: &BurstPressureConfig{SoftRatePerSec: .001, HardRatePerSec: .002}}
			d, nodes := capacityTestRouter(t, 2)
			d.burst = configurationRouter(cfg).burst
			for _, n := range nodes {
				n.service = observedCreateService{&e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}, func(context.Context) {
					if got := d.burst.InFlight(n.config.ID); got != 1 {
						t.Errorf("in-flight creates = %d", got)
					}
				}}
			}
			srv := controlPlaneHTTP(t, d, cfg)
			for _, want := range nodes {
				d.mu.Lock()
				d.next = 0 // Don't let ordinary rotation explain the second choice.
				d.mu.Unlock()
				resp, body := doE2BReq(t, srv, "test-key", "POST", "/sandboxes", `{}`)
				var desc struct{ SandboxID string }
				if resp.StatusCode != 201 || json.Unmarshal(body, &desc) != nil {
					t.Fatalf("%d %s", resp.StatusCode, body)
				}
				if got, err := d.resolve(desc.SandboxID); err != nil || got != want || d.burst.InFlight(want.config.ID) != 0 {
					t.Fatalf("expected completed create on %s, got %s; pressure=%+v", want.config.ID, body, d.burst.Snapshot(time.Now()))
				}
			}
		})
	}
}

func TestControllerWriteGuard(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.WriteGuard = &WriteGuardConfig{Burst: 1, Now: func() time.Time { return time.Unix(1, 0) }}
	})
	f.request(f.public, "POST", "/sandboxes", `{}`, map[string]string{"X-API-KEY": "bad"}, 401)
	id := f.create(201)["sandboxID"].(string)
	// Metadata has its own burst; consume it before checking both gates.
	f.request(f.public, "POST", "/secrets", `{"name":"test-key","value":"fixture-value"}`, nil, 201)
	for _, path := range []string{"/sandboxes", "/v2/sandboxes", "/v1/create-intents", "/secrets"} {
		r := httptest.NewRequest("POST", path, nil)
		r.Header.Set("X-API-KEY", f.key)
		w := httptest.NewRecorder()
		f.app.ServeHTTP(w, r)
		if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), `"reason":"rate"`) {
			t.Fatalf("%s: %d %v %s", path, w.Code, w.Header(), w.Body.String())
		}
	}
	f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestBatchMetricsServerRoute(t *testing.T) {
	d := newExecutionRouter(time.Minute)
	id := installBatchMetricsNode(t, d, "one").add(t, "running")
	srv := controlPlaneHTTP(t, d, Config{})
	const path = "/sandboxes/metrics?sandbox_ids="
	if resp, _ := doE2BReq(t, srv, "", "GET", path+id, ""); resp.StatusCode != 401 {
		t.Fatalf("missing API key: %d", resp.StatusCode)
	}
	batch := strings.Repeat(id+",", MaxBatchMetricsSandboxIDs-1) + id
	if resp, _ := doE2BReq(t, srv, "test-key", "GET", path+batch+","+id, ""); resp.StatusCode != 400 {
		t.Fatalf("oversized batch: %d", resp.StatusCode)
	}
	resp, body := doE2BReq(t, srv, "test-key", "GET", path+batch, "")
	var metrics map[string][]SandboxMetric
	if resp.StatusCode != 200 || json.Unmarshal(body, &metrics) != nil || len(metrics[id]) != 1 || metrics[id][0].CPUUsedPct != 12.5 {
		t.Fatalf("batch metrics: %d %s", resp.StatusCode, body)
	}
	resp, body = doE2BReq(t, srv, "test-key", "GET", "/sandboxes/"+id+"/metrics", "")
	var single []SandboxMetric
	if resp.StatusCode != 200 || json.Unmarshal(body, &single) != nil || len(single) != 1 || single[0] != metrics[id][0] {
		t.Fatalf("single metrics: %d %s", resp.StatusCode, body)
	}
}

func TestCreateTraceDecodeRefusalOnlyAfterAuth(t *testing.T) {
	srv := controlPlaneHTTP(t, nil, Config{PhaseTrace: true})
	for _, key := range []string{"wrong", "test-key"} {
		r, err := http.NewRequest("POST", srv.URL+"/sandboxes", strings.NewReader("{"))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-API-KEY", key)
		r.Header.Set(phaseTraceHeader, "1")
		res, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		raw := res.Header.Get(phaseTraceHeader)
		if key == "wrong" {
			if res.StatusCode != 401 || raw != "" {
				t.Fatalf("unauthorized trace: %d %q", res.StatusCode, raw)
			}
			continue
		}
		var timings map[string]int64
		if res.StatusCode != 400 || json.Unmarshal([]byte(raw), &timings) != nil {
			t.Fatalf("bad response: %d %q", res.StatusCode, raw)
		}
		if _, ok := timings["create/decode"]; !ok {
			t.Fatalf("decode failure not traced: %v", timings)
		}
	}
}

func TestCreatePhaseTraceOptIn(t *testing.T) {
	for _, tc := range []struct {
		enabled bool
		header  string
		traced  bool
	}{
		{false, "1", false}, {true, "", false}, {true, "0", false}, {true, "1", true},
	} {
		d, nodes := capacityTestRouter(t, 1)
		n := nodes[0]
		n.service = observedCreateService{&e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}, func(ctx context.Context) {
			if (phasetrace.FromContext(ctx) != nil) != tc.traced {
				t.Errorf("wrong recorder state for %+v", tc)
			}
		}}
		srv := controlPlaneHTTP(t, d, Config{PhaseTrace: tc.enabled})
		post := func(path, body string, status int, phase string) string {
			t.Helper()
			r, err := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("X-API-KEY", "test-key")
			if tc.header != "" {
				r.Header.Set(phaseTraceHeader, tc.header)
			}
			resp, err := srv.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != status {
				t.Fatalf("%s: %d", path, resp.StatusCode)
			}
			raw := resp.Header.Get(phaseTraceHeader)
			if tc.traced && phase != "" {
				var totals map[string]int64
				if err := json.Unmarshal([]byte(raw), &totals); err != nil {
					t.Fatal(err)
				}
				if _, ok := totals[phase]; !ok {
					t.Fatalf("missing %s: %s", phase, raw)
				}
				if path == "/sandboxes" {
					for _, key := range []string{"create/entry", "create/auth", "create/decode", "create/placement"} {
						if _, ok := totals[key]; !ok {
							t.Fatalf("missing %s: %s", key, raw)
						}
					}
				}
			} else if raw != "" {
				t.Fatalf("unexpected trace: %s", raw)
			}
			var desc struct{ SandboxID string }
			if status == 201 && json.NewDecoder(resp.Body).Decode(&desc) != nil {
				t.Fatal("invalid create response")
			}
			return desc.SandboxID
		}
		id := post("/sandboxes", `{}`, 201, "create/node_create")
		post("/v2/sandboxes/"+id+"/connect", `{}`, 200, "connect/instance")
		post("/sandboxes/"+id+"/pause", `{}`, 204, "")
		post("/v1/sandboxes/"+id+"/resume", `{"operationID":"resume-test"}`, 200, "resume/node_resume")
	}
	var gw sandboxGateway
	w, r := httptest.NewRecorder(), httptest.NewRequest("POST", "/sandboxes", nil)
	r.Header.Set(phaseTraceHeader, "1")
	if allocs := testing.AllocsPerRun(100, func() { gw.traceRequest(w, r, "create") }); allocs != 0 {
		t.Fatalf("disabled trace allocated %g times", allocs)
	}
}
