package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

type controllerCatalogEngine struct {
	*controllerStateEngine
	catalog []worker.TemplateMetadata
}

func (e *controllerCatalogEngine) TemplateCatalog() []worker.TemplateMetadata {
	return slices.Clone(e.catalog)
}

func multiTemplateDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func catalogFromTemplates(templates []worker.TemplateConfig) []worker.TemplateMetadata {
	sorted := worker.NormalizeTemplates(templates)
	out := make([]worker.TemplateMetadata, 0, len(sorted))
	for _, t := range sorted {
		out = append(out, worker.TemplateMetadata{
			ID:             t.ID,
			ManifestSHA256: multiTemplateDigest(t.ID),
			Profile:        imagespec.Profile{CPUCount: t.CPUCount, MemoryMB: t.MemoryMB, DiskSizeMB: t.DiskSizeMB},
		})
	}
	return out
}

func TestControllerTwoTemplatesSameNode(t *testing.T) {
	templates := []worker.TemplateConfig{
		{ID: "alpha", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		{ID: "beta", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
	}
	f := newControllerHTTPFixtureWithEngine(t, nil, 1, 4,
		func(cfg *Config) {
			cfg.TemplateID = "alpha"
		},
		func(_ int, nodeCfg *nodeagent.Config) {
			nodeCfg.TemplateID = "alpha"
			nodeCfg.Worker.Templates = templates
		},
		func(engine *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
			return &controllerCatalogEngine{controllerStateEngine: engine, catalog: catalogFromTemplates(templates)}
		},
	)

	// Public read-only catalog lists both validated templates.
	catalog := f.request(f.public, http.MethodGet, "/v1/templates", "", nil, http.StatusOK)
	if catalog["defaultTemplateID"] != "alpha" || catalog["complete"] != true {
		t.Fatalf("unexpected template catalog header: %+v", catalog)
	}
	rawEntries, ok := catalog["templates"].([]any)
	if !ok || len(rawEntries) != 2 {
		t.Fatalf("expected 2 templates in catalog: %+v", catalog)
	}
	first := rawEntries[0].(map[string]any)
	second := rawEntries[1].(map[string]any)
	if first["templateID"] != "alpha" || first["default"] != true || first["readyNodes"].(float64) != 1 || second["templateID"] != "beta" || second["cpuCount"].(float64) != 2 || second["memoryMB"].(float64) != 256 || second["diskSizeMB"].(float64) != 512 {
		t.Fatalf("unexpected template catalog entries: %+v", rawEntries)
	}

	// Admin /internal/nodes includes readyTemplates.
	nodes := observerAdminNodes(t, f)
	if len(nodes) != 1 || !slices.Equal(nodes[0].ReadyTemplates, []string{"alpha", "beta"}) {
		t.Fatalf("admin node view missing readyTemplates: %+v", nodes)
	}

	// Create from BOTH templates on the same node, plus omitted-template default create.
	createdAlpha := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"alpha","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	createdBeta := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"beta","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	createdDefault := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)

	if createdAlpha["templateID"] != "alpha" || createdBeta["templateID"] != "beta" || createdDefault["templateID"] != "alpha" {
		t.Fatalf("unexpected created template IDs: alpha=%v beta=%v default=%v", createdAlpha["templateID"], createdBeta["templateID"], createdDefault["templateID"])
	}
	betaID := createdBeta["sandboxID"].(string)
	betaInfo := f.request(f.public, http.MethodGet, "/sandboxes/"+betaID, "", nil, http.StatusOK)
	if betaInfo["templateID"] != "beta" || betaInfo["cpuCount"].(float64) != 2 || betaInfo["memoryMB"].(float64) != 256 || betaInfo["diskSizeMB"].(float64) != 512 {
		t.Fatalf("beta sandbox geometry wrong: %+v", betaInfo)
	}

	// Filter list by template returns exact matches.
	listReq, _ := http.NewRequest(http.MethodGet, f.server.URL+"/v2/sandboxes?template=beta", nil)
	listReq.Header.Set("X-API-KEY", f.key)
	listResp, err := f.public.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	defer listResp.Body.Close()
	var listed []map[string]any
	if listResp.StatusCode != http.StatusOK || json.NewDecoder(listResp.Body).Decode(&listed) != nil || len(listed) != 1 || listed[0]["sandboxID"] != betaID {
		t.Fatalf("template list filter failed: status=%d items=%+v", listResp.StatusCode, listed)
	}

	// Unknown template returns 404.
	f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"unknown","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusNotFound)

	// Snapshot + restore of beta preserves beta template and 2/256/512 geometry.
	snap := f.request(f.public, http.MethodPost, "/v1/sandboxes/"+betaID+"/snapshots", "", nil, http.StatusCreated)
	restored := f.request(f.public, http.MethodPost, "/v1/snapshots/"+snap["id"].(string)+"/restore", `{}`, nil, http.StatusCreated)
	restoredInfo := f.request(f.public, http.MethodGet, "/sandboxes/"+restored["sandboxID"].(string), "", nil, http.StatusOK)
	if restoredInfo["templateID"] != "beta" || restoredInfo["cpuCount"].(float64) != 2 || restoredInfo["memoryMB"].(float64) != 256 || restoredInfo["diskSizeMB"].(float64) != 512 {
		t.Fatalf("restored beta sandbox lost template or geometry: %+v", restoredInfo)
	}

	// Create-intent accepts beta on this owner and refuses unknown template.
	owner := map[string]any{"nodeId": "node-a", "incarnation": f.heartbeats[0].Incarnation, "generation": 1}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+createdDefault["sandboxID"].(string), "", nil, http.StatusNoContent)
	intentBody, _ := json.Marshal(map[string]any{
		"version":   1,
		"clusterId": "controller-test",
		"owner":     owner,
		"key":       "intent-beta",
		"spec":      map[string]any{"templateID": "beta", "storageBindingID": "dataset-a", "timeout": 300, "envVars": map[string]string{"PRIVATE": "retained"}},
	})
	intentResp := f.request(f.public, http.MethodPost, "/v1/create-intents", string(intentBody), nil, http.StatusCreated)
	if intentResp["sandbox"].(map[string]any)["templateID"] != "beta" {
		t.Fatalf("create-intent did not bind beta template: %+v", intentResp)
	}
	badIntentBody, _ := json.Marshal(map[string]any{
		"version":   1,
		"clusterId": "controller-test",
		"owner":     owner,
		"key":       "intent-missing",
		"spec":      map[string]any{"templateID": "missing", "storageBindingID": "dataset-a", "timeout": 300, "envVars": map[string]string{"PRIVATE": "retained"}},
	})
	f.request(f.public, http.MethodPost, "/v1/create-intents", string(badIntentBody), nil, http.StatusBadRequest)
}

func TestControllerTemplateAwarePlacement(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run("profile="+profile, func(t *testing.T) {
			nodeTemplates := [][]worker.TemplateConfig{
				{
					{ID: "base", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
					{ID: "python", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
				},
				{
					{ID: "base", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
					{ID: "rust", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
				},
			}
			var sequences [2]atomic.Uint64
			var creates [2]atomic.Int32
			f := newControllerHTTPFixtureWithEngine(t, func(index int, next http.Handler) http.Handler {
				handler := next
				if profile == "capacity-v1" {
					handler = capacityHTTPInfo(next, &sequences[index], func(info *nodeagent.NodeInfo) {
						if info.TemplateCatalog != nil && info.Placement != nil && info.Placement.Catalog == nil {
							info.Placement.Catalog = &nodeagent.PlacementCatalog{Availability: "available", Epoch: multiTemplateDigest("epoch")[:32], Revision: 1, Complete: true}
						}
					})
				}
				return interceptObserverOperation(handler, "create", func(w http.ResponseWriter, r *http.Request) {
					creates[index].Add(1)
					handler.ServeHTTP(w, r)
				})
			}, 2, 4,
				func(cfg *Config) {
					cfg.TemplateID = "base"
					cfg.PlacementProfile = profile
				},
				func(index int, nodeCfg *nodeagent.Config) {
					nodeCfg.TemplateID = "base"
					nodeCfg.Worker.Templates = nodeTemplates[index]
				},
				func(engine *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
					return &controllerCatalogEngine{controllerStateEngine: engine, catalog: catalogFromTemplates(engine.cfg.Templates)}
				},
			)
			if profile == "capacity-v1" {
				for _, n := range f.app.router.nodes() {
					f.app.observeNode(context.Background(), n)
				}
			}

			// python routes ONLY to node-a; node-b never receives a create.
			py := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"python","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
			nodePy, err := f.app.router.resolve(py["sandboxID"].(string))
			if err != nil || nodePy.config.ID != "node-a" || creates[1].Load() != 0 {
				t.Fatalf("python placement wrong: node=%v err=%v createsB=%d", nodePy, err, creates[1].Load())
			}

			// rust routes ONLY to node-b; node-a receives no additional create.
			beforeA := creates[0].Load()
			rs := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"rust","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
			nodeRs, err := f.app.router.resolve(rs["sandboxID"].(string))
			if err != nil || nodeRs.config.ID != "node-b" || creates[0].Load() != beforeA {
				t.Fatalf("rust placement wrong: node=%v err=%v createsA=%d (was %d)", nodeRs, err, creates[0].Load(), beforeA)
			}

			// Unknown template returns 404 without contacting any node.
			beforeA, beforeB := creates[0].Load(), creates[1].Load()
			f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"missing","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusNotFound)
			if creates[0].Load() != beforeA || creates[1].Load() != beforeB {
				t.Fatal("unknown template dispatched create to a node")
			}

			// Drain node-a: python returns 503 and never falls back to node-b; rust still succeeds on node-b.
			policyA := f.request(f.admin, http.MethodGet, "/internal/nodes/node-a/policy", "", nil, http.StatusOK)
			drainBody, _ := json.Marshal(map[string]any{
				"actionId":         "drain-node-a",
				"incarnation":      policyA["incarnation"],
				"expectedRevision": policyA["revision"],
				"maxInstances":     policyA["maxInstances"],
				"maxSnapshots":     policyA["maxSnapshots"],
			})
			f.request(f.admin, http.MethodPost, "/internal/nodes/node-a/drain", string(drainBody), nil, http.StatusNoContent)

			beforeB = creates[1].Load()
			f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"python","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusServiceUnavailable)
			if creates[1].Load() != beforeB {
				t.Fatal("unavailable template fell back to node without that template")
			}
			f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"rust","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
		})
	}
}

func TestControllerCapacityV1UsesPerTemplateGeometry(t *testing.T) {
	templates := []worker.TemplateConfig{
		{ID: "small", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		{ID: "large", CPUCount: 4, MemoryMB: 512, DiskSizeMB: 512},
	}
	var sequences [2]atomic.Uint64
	f := newControllerHTTPFixtureWithEngine(t, func(index int, next http.Handler) http.Handler {
		return capacityHTTPInfo(next, &sequences[index], func(info *nodeagent.NodeInfo) {
			if info.TemplateCatalog != nil && info.Placement != nil && info.Placement.Catalog == nil {
				info.Placement.Catalog = &nodeagent.PlacementCatalog{Availability: "available", Epoch: multiTemplateDigest("epoch-geom")[:32], Revision: 1, Complete: true}
			}
			v := info.Placement.Capacity.Values
			if index == 0 {
				// node-a fits small (1000m) but NOT large (4000m).
				*v.AvailableCPUMilli = 2000
			} else {
				// node-b fits large (4000m).
				*v.AvailableCPUMilli = 6000
			}
		})
	}, 2, 4,
		func(cfg *Config) {
			cfg.TemplateID = "small"
			cfg.PlacementProfile = "capacity-v1"
		},
		func(_ int, nodeCfg *nodeagent.Config) {
			nodeCfg.TemplateID = "small"
			nodeCfg.Worker.Templates = templates
		},
		func(engine *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
			return &controllerCatalogEngine{controllerStateEngine: engine, catalog: catalogFromTemplates(templates)}
		},
	)
	for _, n := range f.app.router.nodes() {
		f.app.observeNode(context.Background(), n)
	}
	large := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"large","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	node, err := f.app.router.resolve(large["sandboxID"].(string))
	if err != nil || node.config.ID != "node-b" {
		t.Fatalf("capacity-v1 did not use large template CPU geometry (4 vCPU): placed on %v err=%v", node, err)
	}
}

func TestControllerNoDefaultTemplateRequiresExplicitSelection(t *testing.T) {
	templates := []worker.TemplateConfig{
		{ID: "python", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		{ID: "rust", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
	}
	f := newControllerHTTPFixtureWithEngine(t, nil, 1, 4,
		func(cfg *Config) {
			cfg.TemplateID = ""
		},
		func(_ int, nodeCfg *nodeagent.Config) {
			nodeCfg.TemplateID = ""
			nodeCfg.Worker.Templates = templates
		},
		func(engine *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
			return &controllerCatalogEngine{controllerStateEngine: engine, catalog: catalogFromTemplates(templates)}
		},
	)
	// Omitting templateID without a default must return 400.
	f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusBadRequest)
	// Explicit selection of both templates works on the catalog-only node.
	py := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"python","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	rs := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"rust","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	if py["templateID"] != "python" || rs["templateID"] != "rust" {
		t.Fatalf("unexpected template selections: py=%v rs=%v", py["templateID"], rs["templateID"])
	}
}

func TestControllerUnobservedNodeDoesNotClaim404(t *testing.T) {
	d := newExecutionRouter(60_000_000_000)
	n := &executionNode{
		config:             core.NodeConfig{ID: "node-a", TemplateID: "", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, MaxInstances: 2, PortMin: 40000, PortMax: 40001},
		info:               nodeagent.NodeInfo{Owner: core.ExecutionOwner{NodeID: "node-a", Incarnation: "inc-a", Generation: 1}, RouteTag: core.ExecutionRouteTag("node-a", "inc-a", "cluster")},
		capabilityObserved: false,
	}
	if err := d.install(n); err != nil {
		t.Fatal(err)
	}
	known, complete := d.templateStatus("python")
	if known || complete {
		t.Fatalf("unobserved node should report known=false complete=false, got known=%t complete=%t", known, complete)
	}
}

func startLocalMultiTemplateNode(t *testing.T, id, cluster, defaultTemplate string, templates []worker.TemplateConfig, portBase, maxInstances int) (*executionNode, nodeagent.Service) {
	t.Helper()
	sorted := worker.NormalizeTemplates(templates)
	baseCPU, baseMem, baseDisk := sorted[0].CPUCount, sorted[0].MemoryMB, sorted[0].DiskSizeMB
	if defaultTemplate != "" {
		for _, tc := range sorted {
			if tc.ID == defaultTemplate {
				baseCPU, baseMem, baseDisk = tc.CPUCount, tc.MemoryMB, tc.DiskSizeMB
				break
			}
		}
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	profile := worker.Config{
		Home:                    home,
		CPUCount:                baseCPU,
		MemoryMB:                baseMem,
		DiskSizeMB:              baseDisk,
		OperationTimeoutSeconds: 2,
		Templates:               sorted,
	}
	baseEngine := &controllerStateEngine{
		version:   "0.11.7-fixture.node",
		cfg:       profile,
		storage:   map[string]core.Storage{},
		live:      make(map[string]core.Instance),
		snapshots: make(map[string]core.Instance),
		files:     make(map[string]string),
	}
	engine := &controllerCatalogEngine{
		controllerStateEngine: baseEngine,
		catalog:               catalogFromTemplates(sorted),
	}
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "pool"),
		MemoryPoolBytes: 2 << 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	svc, err := nodeagent.NewLocal(nodeagent.Config{
		ManagementBodyTimeoutSeconds: 2,
		ID:                           id,
		StateDir:                     filepath.Join(t.TempDir(), "journal"),
		ClusterID:                    cluster,
		TemplateID:                   defaultTemplate,
		Worker:                       profile,
		PortMin:                      portBase,
		PortMax:                      portBase + maxInstances - 1,
		MaxInstances:                 maxInstances,
		MaxSnapshots:                 8,
	}, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	if err := svc.ApplyPolicy(context.Background(), nodeagent.NodePolicy{Version: 1, MaxInstances: maxInstances, MaxSnapshots: 8}); err != nil {
		t.Fatal(err)
	}
	info, err := svc.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !info.Heartbeat.Accepting {
		if time.Now().After(deadline) {
			t.Fatalf("local node %s did not become accepting", id)
		}
		time.Sleep(10 * time.Millisecond)
		info, err = svc.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
	node := &executionNode{
		config: core.NodeConfig{
			ID:           id,
			TemplateID:   defaultTemplate,
			CPUCount:     baseCPU,
			MemoryMB:     baseMem,
			DiskSizeMB:   baseDisk,
			PortMin:      portBase,
			PortMax:      portBase + maxInstances - 1,
			MaxInstances: maxInstances,
		},
		info:               info,
		service:            svc,
		heartbeat:          info.Heartbeat,
		seen:               time.Now(),
		policyVersion:      1,
		maxSnapshots:       8,
		capabilityObserved: true,
	}
	return node, svc
}

func gatewayRequestJSON(t *testing.T, handler http.Handler, method, path, body string, want int) map[string]any {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		var msg map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&msg)
		t.Fatalf("%s %s status=%d want=%d body=%v", method, path, resp.StatusCode, want, msg)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func TestGatewayTwoTemplatesSameNodeLocal(t *testing.T) {
	templates := []worker.TemplateConfig{
		{ID: "alpha", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		{ID: "beta", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
	}
	node, _ := startLocalMultiTemplateNode(t, "local", "local-multi", "alpha", templates, 43000, 4)
	router := newExecutionRouter(time.Minute)
	router.cluster = "local-multi"
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	start, ok := router.beginObservation(node)
	if !ok || !router.recordObservation(node, node.info, router.cluster, start) {
		t.Fatal("failed to record local multi-template node observation")
	}
	gateway := &sandboxGateway{
		cfg: Config{
			ManagementBodyTimeoutSeconds: 2,
			ClusterID:                    "local-multi",
			TemplateID:                   "alpha",
			DefaultTimeoutSeconds:        300,
			MaxTimeoutSeconds:            600,
		},
		router:   router,
		bindings: map[string]core.Storage{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/templates", gateway.templates)
	mux.HandleFunc("POST /v2/sandboxes", gateway.managementInput(gateway.create))
	mux.HandleFunc("GET /sandboxes/{id}", gateway.info)
	mux.HandleFunc("POST /v1/sandboxes/{id}/snapshots", gateway.managementInput(gateway.capture))
	mux.HandleFunc("POST /v1/snapshots/{id}/restore", gateway.managementInput(gateway.restore))

	// GET /v1/templates returns both validated templates with accurate geometry & digests.
	cat := gatewayRequestJSON(t, mux, http.MethodGet, "/v1/templates", "", http.StatusOK)
	if cat["defaultTemplateID"] != "alpha" || cat["complete"] != true {
		t.Fatalf("unexpected template catalog header: %v", cat)
	}
	items := cat["templates"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 templates in catalog, got %d: %v", len(items), items)
	}
	first := items[0].(map[string]any)
	second := items[1].(map[string]any)
	if first["templateID"] != "alpha" || first["default"] != true || first["readyNodes"] != float64(1) || first["cpuCount"] != float64(1) {
		t.Fatalf("unexpected alpha catalog entry: %v", first)
	}
	if second["templateID"] != "beta" || second["readyNodes"] != float64(1) || second["cpuCount"] != float64(2) || second["memoryMB"] != float64(256) {
		t.Fatalf("unexpected beta catalog entry: %v", second)
	}

	// Create from both templates and via default on the same node.
	alpha := gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"alpha","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusCreated)
	beta := gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"beta","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusCreated)
	def := gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusCreated)
	if alpha["templateID"] != "alpha" || beta["templateID"] != "beta" || def["templateID"] != "alpha" {
		t.Fatalf("unexpected created template IDs: alpha=%v beta=%v def=%v", alpha["templateID"], beta["templateID"], def["templateID"])
	}
	alphaInfo := gatewayRequestJSON(t, mux, http.MethodGet, "/sandboxes/"+alpha["sandboxID"].(string), "", http.StatusOK)
	betaInfo := gatewayRequestJSON(t, mux, http.MethodGet, "/sandboxes/"+beta["sandboxID"].(string), "", http.StatusOK)
	if alphaInfo["templateID"] != "alpha" || alphaInfo["cpuCount"] != float64(1) || alphaInfo["memoryMB"] != float64(128) || alphaInfo["diskSizeMB"] != float64(256) {
		t.Fatalf("unexpected alpha sandbox info: %v", alphaInfo)
	}
	if betaInfo["templateID"] != "beta" || betaInfo["cpuCount"] != float64(2) || betaInfo["memoryMB"] != float64(256) || betaInfo["diskSizeMB"] != float64(512) {
		t.Fatalf("unexpected beta sandbox info: %v", betaInfo)
	}

	// Unknown template refuses cleanly with 404 when all nodes are observed.
	gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"gamma","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusNotFound)

	// Capture snapshot of beta and restore: preserves beta template & geometry.
	snap := gatewayRequestJSON(t, mux, http.MethodPost, "/v1/sandboxes/"+beta["sandboxID"].(string)+"/snapshots", "", http.StatusCreated)
	restored := gatewayRequestJSON(t, mux, http.MethodPost, "/v1/snapshots/"+snap["id"].(string)+"/restore", `{}`, http.StatusCreated)
	restoredInfo := gatewayRequestJSON(t, mux, http.MethodGet, "/sandboxes/"+restored["sandboxID"].(string), "", http.StatusOK)
	if restoredInfo["templateID"] != "beta" || restoredInfo["cpuCount"] != float64(2) || restoredInfo["memoryMB"] != float64(256) || restoredInfo["diskSizeMB"] != float64(512) {
		t.Fatalf("restored sandbox did not preserve beta template/geometry: %v", restoredInfo)
	}

	// Without controller default template, omitted templateID must refuse with 400.
	gateway.cfg.TemplateID = ""
	gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusBadRequest)
}

func TestGatewayMultiNodeTemplateAwarePlacementLocal(t *testing.T) {
	for _, profile := range []string{"", "capacity-v1"} {
		t.Run("profile="+profile, func(t *testing.T) {
			tA := []worker.TemplateConfig{
				{ID: "alpha", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
				{ID: "shared", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
			}
			tB := []worker.TemplateConfig{
				{ID: "beta", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
				{ID: "shared", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
			}
			nodeA, _ := startLocalMultiTemplateNode(t, "node-a", "cluster-multi", "shared", tA, 43100, 4)
			nodeB, _ := startLocalMultiTemplateNode(t, "node-b", "cluster-multi", "shared", tB, 43200, 4)
			router := newExecutionRouter(time.Minute)
			router.cluster = "cluster-multi"
			router.placementProfile = profile
			router.defaultProfile = imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}
			for _, n := range []*executionNode{nodeA, nodeB} {
				if err := router.install(n); err != nil {
					t.Fatal(err)
				}
				start, ok := router.beginObservation(n)
				if !ok || !router.recordObservation(n, n.info, router.cluster, start) {
					t.Fatalf("observation rejected for %s", n.config.ID)
				}
			}
			gateway := &sandboxGateway{
				cfg: Config{
					ManagementBodyTimeoutSeconds: 2,
					ClusterID:                    "cluster-multi",
					TemplateID:                   "shared",
					PlacementProfile:             profile,
					DefaultTimeoutSeconds:        300,
					MaxTimeoutSeconds:            600,
				},
				router:   router,
				bindings: map[string]core.Storage{},
			}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /v1/templates", gateway.templates)
			mux.HandleFunc("POST /v2/sandboxes", gateway.managementInput(gateway.create))

			alpha := gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"alpha","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusCreated)
			if owner, err := router.resolve(alpha["sandboxID"].(string)); err != nil || owner.config.ID != "node-a" {
				t.Fatalf("alpha routed to %v err=%v want node-a", owner, err)
			}
			beta := gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"beta","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusCreated)
			if owner, err := router.resolve(beta["sandboxID"].(string)); err != nil || owner.config.ID != "node-b" {
				t.Fatalf("beta routed to %v err=%v want node-b", owner, err)
			}
			gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"missing","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusNotFound)

			// Mark node-b draining: beta must return 503 (never 404, never routed to node-a).
			router.mu.Lock()
			nodeB.draining = true
			router.updateEligible(nodeB)
			router.mu.Unlock()
			gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", `{"templateID":"beta","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, http.StatusServiceUnavailable)
		})
	}
}

func TestRouterCapacityV1UsesPerTemplateGeometry(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	templates := []nodeagent.TemplateInfo{
		{TemplateID: "large", ManifestSHA256: multiTemplateDigest("large"), Profile: imagespec.Profile{CPUCount: 4, MemoryMB: 1024, DiskSizeMB: 2048}, Ready: true},
		{TemplateID: "small", ManifestSHA256: multiTemplateDigest("small"), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}, Ready: true},
	}
	for i, n := range nodes {
		n.config.TemplateID = "small"
		availCPU := int64(2000)
		availMem := int64(512 << 20)
		if i == 1 {
			availCPU = 6000
			availMem = 2 << 30
		}
		capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
			info.Heartbeat.TemplateID = "small"
			info.Heartbeat.ReadyTemplates = []string{"large", "small"}
			info.TemplateCatalog = slices.Clone(templates)
			info.Placement.Catalog = &nodeagent.PlacementCatalog{
				Availability: "available",
				Epoch:        strings.Repeat("b", 32),
				Revision:     1,
				Complete:     true,
			}
			v := info.Placement.Capacity.Values
			*v.MemoryPoolBytes = 2 << 30
			*v.AvailableCPUMilli = availCPU
			*v.AvailableMemoryBytes = availMem
		})
	}
	// Large template (4 vCPU, 1024 MiB) fits ONLY node-01, NOT node-00.
	largeReq := capacityRequest{templateID: "large", profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	if _, fit := d.rankCapacity(nodes[0], &largeReq, time.Now()); fit {
		t.Fatal("node-00 should not fit 4-vCPU/1024-MiB large template")
	}
	if _, fit := d.rankCapacity(nodes[1], &largeReq, time.Now()); !fit {
		t.Fatal("node-01 should fit 4-vCPU/1024-MiB large template")
	}
	// Small template (1 vCPU, 128 MiB) fits BOTH nodes.
	smallReq := capacityRequest{templateID: "small", profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	if _, fit := d.rankCapacity(nodes[0], &smallReq, time.Now()); !fit {
		t.Fatal("node-00 should fit 1-vCPU/128-MiB small template")
	}
	// Heartbeat with malformed ReadyTemplates must be rejected without mutating node state.
	badHB := nodes[0].heartbeat
	badHB.ReadyTemplates = []string{"unknown-template"}
	if err := d.observe(badHB); err == nil {
		t.Fatal("accepted heartbeat advertising template outside validated catalog")
	}
	badUnsorted := nodes[0].heartbeat
	badUnsorted.ReadyTemplates = []string{"small", "large"}
	if err := d.observe(badUnsorted); err == nil {
		t.Fatal("accepted heartbeat with unsorted ReadyTemplates")
	}
}

type pendingCheckpointService struct {
	nodeagent.Service
	inspections atomic.Int32
}

func (s *pendingCheckpointService) CheckpointInfo(_ context.Context, receipt checkpointstore.Receipt) (checkpointstore.Descriptor, error) {
	s.inspections.Add(1)
	return checkpointstore.Descriptor{ID: receipt.ID, TemplateID: "beta"}, nil
}

func (s *pendingCheckpointService) RestoreCheckpoint(context.Context, checkpointstore.Receipt, nodeagent.CreateRequest) (core.Instance, error) {
	return core.Instance{}, &nodeagent.Error{Code: "pending", Pending: true}
}

func TestCheckpointRestore202PinsCapturedGeometryOnMultiTemplateNode(t *testing.T) {
	templates := []worker.TemplateConfig{
		{ID: "alpha", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		{ID: "beta", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
	}
	node, svc := startLocalMultiTemplateNode(t, "node-a", "cluster-cp", "alpha", templates, 43300, 4)
	receiver := &pendingCheckpointService{Service: svc}
	node.service = receiver
	router := newExecutionRouter(time.Minute)
	router.cluster = "cluster-cp"
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	start, ok := router.beginObservation(node)
	if !ok || !router.recordObservation(node, node.info, router.cluster, start) {
		t.Fatal("failed to observe multi-template node")
	}
	gateway := &sandboxGateway{
		cfg: Config{
			ManagementBodyTimeoutSeconds: 2,
			ClusterID:                    "cluster-cp",
			TemplateID:                   "alpha",
			DefaultTimeoutSeconds:        300,
			MaxTimeoutSeconds:            600,
		},
		router:   router,
		bindings: map[string]core.Storage{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/checkpoints/{id}/restore", gateway.managementInput(gateway.restoreCheckpoint))

	body := `{"manifestSHA256":"` + strings.Repeat("a", 64) + `","nodeID":"node-a","operationID":"op-restore-1"}`
	resp := gatewayRequestJSON(t, mux, http.MethodPost, "/v1/checkpoints/cp-1/restore", body, http.StatusAccepted)
	if resp["templateID"] != "beta" || resp["templateManifestSHA256"] != multiTemplateDigest("beta") ||
		resp["cpuCount"] != float64(2) || resp["memoryMB"] != float64(256) || resp["diskSizeMB"] != float64(512) {
		t.Fatalf("202 did not pin the captured template and geometry: %v", resp)
	}
	// Retrying the exact returned 202 payload must also succeed (202), never 409.
	retryPayload, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	gatewayRequestJSON(t, mux, http.MethodPost, "/v1/checkpoints/cp-1/restore", string(retryPayload), http.StatusAccepted)
	if got := receiver.inspections.Load(); got != 1 {
		t.Fatalf("continuation re-inspected the receipt: %d inspections", got)
	}
}
