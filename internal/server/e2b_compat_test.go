package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

type e2bCompatMockService struct {
	nodeagent.Service
	mu        sync.Mutex
	owner     core.ExecutionOwner
	routeTag  string
	instances map[string]core.Instance
	snapshots map[string]core.Snapshot
	metricsTS int64
	envdSrv   *httptest.Server
	onRestore func(ctx context.Context) error
}

func newE2BCompatMockService(t *testing.T, nodeID, clusterID string) *e2bCompatMockService {
	t.Helper()
	owner := core.ExecutionOwner{NodeID: nodeID, Incarnation: "inc-" + nodeID, Generation: 1}
	tag := core.ExecutionRouteTag(nodeID, owner.Incarnation, clusterID)
	m := &e2bCompatMockService{
		owner:     owner,
		routeTag:  tag,
		instances: make(map[string]core.Instance),
		snapshots: make(map[string]core.Snapshot),
		metricsTS: 1796800000,
	}
	m.envdSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ts":           m.metricsTS,
				"cpu_count":    2,
				"cpu_used_pct": 12.5,
				"mem_total":    536870912,
				"mem_used":     104857600,
				"mem_cache":    20971520,
				"disk_total":   1073741824,
				"disk_used":    268435456,
			})
			return
		}
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(m.envdSrv.Close)
	return m
}

func (m *e2bCompatMockService) Info(context.Context) (nodeagent.NodeInfo, error) {
	return nodeagent.NodeInfo{
		Owner:              m.owner,
		RouteTag:           m.routeTag,
		PoolIdentity:       "pool-1",
		NativeHomeIdentity: "home-1",
		PortMin:            24000,
		PortMax:            24100,
		MaxInstances:       32,
		MaxSnapshots:       32,
		PolicyVersion:      1,
		TemplateCatalog: []nodeagent.TemplateInfo{
			{TemplateID: "base", Ready: true, Managed: new(false), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024}},
		},
		Heartbeat: core.NodeHeartbeat{
			ID:             m.owner.NodeID,
			Incarnation:    m.owner.Incarnation,
			TemplateID:     "base",
			CPUCount:       1,
			MemoryMB:       512,
			DiskSizeMB:     1024,
			Accepting:      true,
			ReadyTemplates: []string{"base"},
		},
	}, nil
}

func (m *e2bCompatMockService) Create(_ context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	cap, err := egress.Resolve(egress.Ceiling{
		Version:    1,
		Mode:       egress.Allow,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}, req.Egress)
	if err != nil {
		return core.Instance{}, &nodeagent.Error{Code: "egress_not_permitted", Cleaned: true}
	}
	inst := core.Instance{
		ID:               req.ID,
		TemplateID:       req.TemplateID,
		StorageMode:      req.StorageMode,
		StorageBindingID: req.StorageBindingID,
		AccessToken:      "tok-" + req.ID,
		CPUCount:         1,
		MemoryMB:         512,
		DiskSizeMB:       1024,
		CreatedAt:        now,
		ExpiresAt:        now.Add(time.Duration(req.TimeoutSeconds) * time.Second),
		Metadata:         req.Metadata,
		Owner:            m.owner,
		State:            "running",
		Egress:           cap,
		Ports:            []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24001}},
		EnvdObservation: core.EnvdObservation{
			Version: "0.10.0+cellglen.native1",
			Origin:  core.EnvdObservationOrigin{Owner: m.owner, SandboxID: req.ID, OperationKey: "create:" + req.OperationID},
		},
	}
	inst.AcceptEnvdObservation(inst.EnvdObservation.Origin)
	m.instances[inst.ID] = inst
	return inst, nil
}

func (m *e2bCompatMockService) Instance(_ context.Context, id string) (core.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	return inst, nil
}

func (m *e2bCompatMockService) Instances(_ context.Context, _ nodeagent.CatalogRequest) (nodeagent.InstancePage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.Instance, 0, len(m.instances))
	for _, i := range m.instances {
		out = append(out, i)
	}
	return nodeagent.InstancePage{Items: out, Complete: true}, nil
}

func (m *e2bCompatMockService) SetTimeout(_ context.Context, req nodeagent.TimeoutRequest) (core.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[req.ID]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	next := time.Now().UTC().Add(time.Duration(req.TimeoutSeconds) * time.Second)
	if !req.ExtendOnly || next.After(inst.ExpiresAt) {
		inst.ExpiresAt = next
	}
	m.instances[req.ID] = inst
	return inst, nil
}

func (m *e2bCompatMockService) Remove(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.instances[id]; !ok {
		return nodeagent.ErrNotFound
	}
	delete(m.instances, id)
	return nil
}

func (m *e2bCompatMockService) Capture(_ context.Context, id, operation string) (core.Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return core.Snapshot{}, nodeagent.ErrNotFound
	}
	snap := core.Snapshot{
		ID:               operation,
		SourceID:         id,
		StorageMode:      inst.StorageMode,
		StorageBindingID: inst.StorageBindingID,
		Owner:            m.owner,
		CreatedAt:        time.Now().UTC(),
		State:            "ready",
		Egress:           inst.Egress,
	}
	m.snapshots[snap.ID] = snap
	return snap, nil
}

func (m *e2bCompatMockService) Snapshot(_ context.Context, id string) (core.Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.snapshots[id]
	if !ok {
		return core.Snapshot{}, nodeagent.ErrNotFound
	}
	return s, nil
}

func (m *e2bCompatMockService) Snapshots(_ context.Context, _ nodeagent.CatalogRequest) (nodeagent.SnapshotPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.Snapshot, 0, len(m.snapshots))
	for _, s := range m.snapshots {
		out = append(out, s)
	}
	return nodeagent.SnapshotPage{Items: out, Complete: true}, nil
}

func (m *e2bCompatMockService) RemoveSnapshot(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.snapshots[id]; !ok {
		return nodeagent.ErrNotFound
	}
	delete(m.snapshots, id)
	return nil
}

func (m *e2bCompatMockService) RestoreSandbox(ctx context.Context, snapshotID string, req nodeagent.CreateRequest) (core.Instance, error) {
	m.mu.Lock()
	hook := m.onRestore
	m.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return core.Instance{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	snap, ok := m.snapshots[snapshotID]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	now := time.Now().UTC()
	inst := core.Instance{
		ID:               req.ID,
		TemplateID:       "base",
		StorageMode:      snap.StorageMode,
		StorageBindingID: snap.StorageBindingID,
		AccessToken:      "tok-" + req.ID,
		CPUCount:         1,
		MemoryMB:         512,
		DiskSizeMB:       1024,
		CreatedAt:        now,
		ExpiresAt:        now.Add(time.Duration(req.TimeoutSeconds) * time.Second),
		Owner:            m.owner,
		State:            "running",
		Egress:           snap.Egress,
		Ports:            []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24001}},
		EnvdObservation: core.EnvdObservation{
			Version: "0.10.0+cellglen.native1",
			Origin:  core.EnvdObservationOrigin{Owner: m.owner, SandboxID: req.ID, OperationKey: "restore:" + req.OperationID},
		},
	}
	inst.AcceptEnvdObservation(inst.EnvdObservation.Origin)
	m.instances[inst.ID] = inst
	return inst, nil
}

func (m *e2bCompatMockService) Suspend(_ context.Context, id, level, _ string) (core.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	state := "paused"
	if level == "hibernate" {
		state = "hibernated"
	}
	inst.State = state
	m.instances[id] = inst
	return inst, nil
}

func (m *e2bCompatMockService) Resume(_ context.Context, id, op string) (core.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	inst.State = "running"
	inst.EnvdObservation = core.EnvdObservation{
		Version: "0.10.0+cellglen.native1",
		Origin:  core.EnvdObservationOrigin{Owner: m.owner, SandboxID: id, OperationKey: "resume:" + op},
	}
	inst.AcceptEnvdObservation(inst.EnvdObservation.Origin)
	m.instances[id] = inst
	return inst, nil
}

func (m *e2bCompatMockService) RefreshStorage(context.Context, string, string) (core.Instance, error) {
	return core.Instance{}, nil
}
func (m *e2bCompatMockService) ApplyPolicy(context.Context, nodeagent.NodePolicy) error {
	return nil
}
func (m *e2bCompatMockService) DataTarget(_ context.Context, id, token string, _ int) (url.URL, http.RoundTripper, error) {
	m.mu.Lock()
	inst, ok := m.instances[id]
	m.mu.Unlock()
	if !ok || inst.AccessToken != token {
		return url.URL{}, nil, nodeagent.ErrDenied
	}
	u, _ := url.Parse(m.envdSrv.URL)
	return *u, http.DefaultTransport, nil
}
func (m *e2bCompatMockService) Close() error { return nil }

var _ nodeagent.SuspensionService = (*e2bCompatMockService)(nil)

func newE2BCompatServer(t *testing.T) (*httptest.Server, *e2bCompatMockService, string) {
	t.Helper()
	return newE2BCompatServerWithForkLimit(t, 0)
}

func newE2BCompatServerWithForkLimit(t *testing.T, forkLimit int) (*httptest.Server, *e2bCompatMockService, string) {
	t.Helper()
	apiKey := "test-key"
	hash := sha256.Sum256([]byte(apiKey))
	clusterID := "e2b-compat"
	svc := newE2BCompatMockService(t, "node-1", clusterID)
	info, _ := svc.Info(context.Background())

	router := newExecutionRouter(time.Minute)
	router.cluster = clusterID
	nodeCfg := core.NodeConfig{ID: "node-1", TemplateID: "base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, MaxInstances: 32, PortMin: 24000, PortMax: 24100}
	n := &executionNode{config: nodeCfg, info: info, service: svc, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 32, capabilityObserved: true}
	if err := router.install(n); err != nil {
		t.Fatal(err)
	}
	start, ok := router.beginObservation(n)
	if !ok || !router.recordObservation(n, info, clusterID, start) {
		t.Fatal("failed to record mock node observation")
	}

	gw := &sandboxGateway{
		cfg: Config{
			ClusterID:                    clusterID,
			TemplateID:                   "base",
			DefaultStorageMode:           "none",
			DefaultTimeoutSeconds:        300,
			MaxTimeoutSeconds:            3600,
			MaxForkConcurrency:           forkLimit,
			ManagementBodyTimeoutSeconds: 10,
			APIKeySHA256:                 hex.EncodeToString(hash[:]),
		},
		apiKeyHash: hash,
		bindings: map[string]core.Storage{
			"dataset-a": {Endpoint: "https://s3.example.com", Bucket: "b", CredentialsFile: filepath.Join(t.TempDir(), "cred")},
		},
		router: router,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/sandboxes", gw.api(gw.create))
	mux.HandleFunc("POST /v2/sandboxes/{id}/connect", gw.api(gw.connect))
	mux.HandleFunc("GET /sandboxes/{id}", gw.api(gw.info))
	mux.HandleFunc("DELETE /sandboxes/{id}", gw.api(gw.kill))
	mux.HandleFunc("GET /sandboxes/{id}/metrics", gw.api(gw.e2bMetrics))
	mux.HandleFunc("POST /sandboxes/{id}/pause", gw.api(gw.e2bPause))
	mux.HandleFunc("POST /sandboxes/{id}/snapshots", gw.api(gw.e2bCreateSnapshot))
	mux.HandleFunc("POST /sandboxes/{id}/fork", gw.api(gw.e2bFork))
	mux.HandleFunc("GET /snapshots", gw.api(gw.e2bListSnapshots))
	mux.HandleFunc("GET /v2/templates", gw.api(gw.e2bTemplates))
	mux.HandleFunc("GET /templates/aliases/{alias}", gw.api(gw.e2bTemplateAlias))
	mux.HandleFunc("DELETE /templates/{templateID}", gw.api(gw.e2bDeleteTemplateOrSnapshot))
	for _, unimpl := range []string{"/volumes", "/volumes/", "/v3/templates", "/teams", "/teams/"} {
		mux.HandleFunc(unimpl, gw.api(gw.notImplemented))
	}
	mux.HandleFunc("/", gw.unmatched)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, svc, apiKey
}

func doE2BReq(t *testing.T, srv *httptest.Server, apiKey, method, path, body string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-KEY", apiKey)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

type lostRestoreReply struct {
	nodeagent.Service
	first nodeagent.CreateRequest
	calls int
}

func (n *lostRestoreReply) RestoreSandbox(ctx context.Context, snapshotID string, q nodeagent.CreateRequest) (core.Instance, error) {
	n.calls++
	i, err := n.Service.RestoreSandbox(ctx, snapshotID, q)
	if n.calls == 1 && err == nil {
		n.first = q
		return core.Instance{}, io.ErrUnexpectedEOF
	}
	return i, err
}

func TestSnapshotRestoreReportsRetiredHooks(t *testing.T) {
	s, node := keyedCreateServer(t)
	snapshot, err := core.NewExecutionID(s.router.nodes()[0].info.RouteTag, true)
	if err != nil {
		t.Fatal(err)
	}
	node.onRestore = func(context.Context) error {
		return &nodeagent.Error{Code: "execution_failed", StartupStage: "retired lifecycle hooks", Cleaned: true}
	}
	w := keyedCreate(t.Context(), s, "/v2/sandboxes", "legacy", fmt.Sprintf(`{"templateID":%q}`, snapshot))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), worker.ErrRetiredCheckpointHooks.Error()) {
		t.Fatalf("missing migration guidance: %d %s", w.Code, w.Body)
	}
}

func TestKeyedSnapshotValidationAndOwnerReplay(t *testing.T) {
	for _, state := range []string{"full", "draining"} {
		t.Run(state, func(t *testing.T) {
			f, _, boot := asyncHTTPFixture(t, "node-a", 2, 0, false, false)
			boot()
			node := f.app.router.nodes()[0]
			source := requireKeyedCreate(t, submitAsync(f, "/sandboxes", "", "", `{}`))
			snapshot, err := node.service.Capture(t.Context(), source, "")
			if err != nil {
				t.Fatal(err)
			}
			lost := &lostRestoreReply{Service: node.service}
			node.service = lost
			post := func(body string) *httptest.ResponseRecorder {
				return submitAsync(f, "/sandboxes", "", "restore", body)
			}
			prefix := `{"templateID":"` + snapshot.ID + `"`
			invalid := prefix + `,"network":{"rules":{"api.example.com":[{"transform":{"headers":{"Authorization":"${e2b.secrets.missing}"}}}]}}}`
			if w := post(invalid); w.Code != 400 || !strings.Contains(w.Body.String(), "network") || lost.calls != 0 {
				t.Fatalf("invalid restore: %d %s, calls=%d", w.Code, w.Body, lost.calls)
			}
			for _, clock := range []string{"-1", "9223372037"} {
				w := post(prefix + `,"deterministic":{"fixedClockUnix":` + clock + `}}`)
				if w.Code != 400 || !strings.Contains(w.Body.String(), "fixedClockUnix") || lost.calls != 0 {
					t.Fatalf("restore clock %s: %d %s, calls=%d", clock, w.Code, w.Body, lost.calls)
				}
			}
			body := prefix + `,"deterministic":{"fixedClockUnix":9223372036}}`
			if w := post(body); w.Code != 502 || lost.first.ID == "" || lost.first.Deterministic == nil || lost.first.Deterministic.FixedClockUnix != 9223372036 {
				t.Fatalf("invalid request retained a binding or dispatch failed: %d %s", w.Code, w.Body)
			}
			f.app.router.mu.Lock()
			node.draining = state == "draining"
			node.heartbeat.Accepting = state != "full"
			node.heartbeat.ActiveInstances = node.config.MaxInstances
			f.app.router.updateEligible(node)
			f.app.router.mu.Unlock()
			if id := requireKeyedCreate(t, post(body)); id != lost.first.ID || lost.calls != 2 || node.outstanding != 0 {
				t.Fatalf("restore replay changed identity or leaked a selection: id=%s calls=%d outstanding=%d", id, lost.calls, node.outstanding)
			}
		})
	}
}

func TestKeyedSnapshotBindFailureReportsStoreError(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	id := f.create(201)["sandboxID"].(string)
	snapshot, err := f.app.router.nodes()[0].service.Capture(t.Context(), id, "")
	if err != nil {
		t.Fatal(err)
	}
	db := f.app.idempotency.pg
	if _, err := db.Exec(`ALTER TABLE cellglen_create_idempotency ADD CHECK (owner_node_id='')`); err != nil {
		t.Fatal(err)
	}
	guard := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{TargetRTT: time.Hour})
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/sandboxes", strings.NewReader(`{"templateID":"`+snapshot.ID+`"}`))
	r.Header.Set("Idempotency-Key", "bind-error")
	w := httptest.NewRecorder()
	f.app.managementInput(guard.WrapWriteHandler(f.app.withCreateIdempotency(f.app.create)))(w, r)
	if w.Code != 503 || guard.Snapshot().Decreases != 1 {
		t.Fatalf("bind failure hidden from write guard: %d %s %+v", w.Code, w.Body, guard.Snapshot())
	}
}

func TestCreateRejectsHTTPPortsMetadata(t *testing.T) {
	srv, _, key := newE2BCompatServer(t)
	resp, body := doE2BReq(t, srv, key, "POST", "/v2/sandboxes", `{"metadata":{"cellglen.httpPorts":"[8080]"}}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("direct HTTP port metadata: %d %s", resp.StatusCode, body)
	}
}

func TestE2BCompatCoreRoutes(t *testing.T) {
	srv, _, apiKey := newE2BCompatServer(t)

	// 1. Unmatched routes return 404 (not 401), deferred E2B endpoints return 501.
	resp, _ := doE2BReq(t, srv, apiKey, http.MethodGet, "/no-such-route", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown route status = %d, want 404", resp.StatusCode)
	}
	resp, _ = doE2BReq(t, srv, apiKey, http.MethodGet, "/volumes", "")
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("/volumes status = %d, want 501", resp.StatusCode)
	}

	// 2. Templates discovery (GET /v2/templates & GET /templates/aliases/{alias}).
	resp, raw := doE2BReq(t, srv, apiKey, http.MethodGet, "/v2/templates", "")
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"templateID":"base"`) {
		t.Fatalf("GET /v2/templates = %d %s", resp.StatusCode, raw)
	}
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodGet, "/templates/aliases/base", "")
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"templateID":"base"`) {
		t.Fatalf("GET /templates/aliases/base = %d %s", resp.StatusCode, raw)
	}
	resp, _ = doE2BReq(t, srv, apiKey, http.MethodGet, "/templates/aliases/missing", "")
	if resp.StatusCode != 404 {
		t.Fatalf("GET /templates/aliases/missing = %d, want 404", resp.StatusCode)
	}

	// 3. Create with volumeMounts alias + allowOut + verify network & volumeMounts readback.
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/v2/sandboxes",
		`{"templateID":"base","volumeMounts":[{"name":"dataset-a","path":"/dataset"}],"network":{"allowOut":["api.github.com"]}}`)
	if resp.StatusCode != 201 {
		t.Fatalf("create with volumeMounts = %d %s", resp.StatusCode, raw)
	}
	var created map[string]any
	_ = json.Unmarshal(raw, &created)
	sid := created["sandboxID"].(string)

	resp, raw = doE2BReq(t, srv, apiKey, http.MethodGet, "/sandboxes/"+sid, "")
	if resp.StatusCode != 200 {
		t.Fatalf("getInfo = %d %s", resp.StatusCode, raw)
	}
	var info map[string]any
	_ = json.Unmarshal(raw, &info)
	netObj, ok := info["network"].(map[string]any)
	if !ok {
		t.Fatalf("getInfo missing network readback: %s", raw)
	}
	allowOut, _ := json.Marshal(netObj["allowOut"])
	if !strings.Contains(string(allowOut), "api.github.com") {
		t.Fatalf("network.allowOut missing api.github.com: %s", raw)
	}
	if !strings.Contains(string(raw), `"volumeMounts":[{"name":"dataset-a","path":"/dataset"}]`) {
		t.Fatalf("volumeMounts readback mismatch: %s", raw)
	}

	// 4. GET /sandboxes/{id}/metrics returns E2B SandboxMetric[] from guest envd /metrics.
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodGet, "/sandboxes/"+sid+"/metrics", "")
	if resp.StatusCode != 200 {
		t.Fatalf("getMetrics = %d %s", resp.StatusCode, raw)
	}
	var metrics []map[string]any
	if err := json.Unmarshal(raw, &metrics); err != nil || len(metrics) != 1 || metrics[0]["cpuCount"].(float64) != 2 || metrics[0]["timestampUnix"].(float64) != 1796800000 {
		t.Fatalf("unexpected metrics payload: %s", raw)
	}

	// 5. E2B Pause (POST /sandboxes/{id}/pause -> 204, second -> 409) & Connect auto-resume (-> 201).
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/sandboxes/"+sid+"/pause", "")
	if resp.StatusCode != 204 {
		t.Fatalf("pause = %d %s", resp.StatusCode, raw)
	}
	resp, _ = doE2BReq(t, srv, apiKey, http.MethodPost, "/sandboxes/"+sid+"/pause", "")
	if resp.StatusCode != 409 {
		t.Fatalf("second pause = %d, want 409", resp.StatusCode)
	}
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/v2/sandboxes/"+sid+"/connect", `{"timeout":600}`)
	if resp.StatusCode != 201 || !strings.Contains(string(raw), `"envdAccessToken"`) {
		t.Fatalf("connect auto-resume = %d %s", resp.StatusCode, raw)
	}

	// 6. E2B Snapshots: create -> list -> boot via POST /v2/sandboxes -> delete via DELETE /templates/{id}.
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/sandboxes/"+sid+"/snapshots", `{}`)
	if resp.StatusCode != 201 {
		t.Fatalf("createSnapshot = %d %s", resp.StatusCode, raw)
	}
	var snapInfo struct {
		SnapshotID string   `json:"snapshotID"`
		Names      []string `json:"names"`
	}
	if json.Unmarshal(raw, &snapInfo) != nil || !core.IsSnapshotID(snapInfo.SnapshotID) || len(snapInfo.Names) != 1 {
		t.Fatalf("unexpected snapshot info: %s", raw)
	}
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodGet, "/snapshots?sandboxID="+sid, "")
	if resp.StatusCode != 200 || !strings.Contains(string(raw), snapInfo.SnapshotID) {
		t.Fatalf("listSnapshots = %d %s", resp.StatusCode, raw)
	}
	for _, override := range []string{
		`"metadata":{"key":"value"}`, `"envVars":{"A":"b"}`, `"allow_internet_access":false`,
		`"allow_internet_access":true`, `"allowInternetAccess":false`, `"network":{"allowOut":["1.1.1.1"]}`, `"egress":{"mode":"deny"}`,
		`"egress":{"credentialRoutes":["example"]}`,
	} {
		resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/v2/sandboxes", `{"templateID":"`+snapInfo.SnapshotID+`",`+override+`}`)
		if resp.StatusCode != 400 || !strings.Contains(string(raw), "snapshot restore") {
			t.Errorf("snapshot override %s: %d %s", override, resp.StatusCode, raw)
		}
	}
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/v2/sandboxes", `{"templateID":"`+snapInfo.SnapshotID+`","metadata":{},"envVars":{}}`)
	if resp.StatusCode != 201 || !strings.Contains(string(raw), `"sandboxID"`) {
		t.Fatalf("Sandbox.create(snapshotId) = %d %s", resp.StatusCode, raw)
	}
	var fromSnap map[string]any
	_ = json.Unmarshal(raw, &fromSnap)
	resp, _ = doE2BReq(t, srv, apiKey, http.MethodDelete, "/templates/"+snapInfo.SnapshotID, "")
	if resp.StatusCode != 204 {
		t.Fatalf("deleteSnapshot via DELETE /templates/{id} = %d, want 204", resp.StatusCode)
	}
	_, _ = doE2BReq(t, srv, apiKey, http.MethodDelete, "/sandboxes/"+fromSnap["sandboxID"].(string), "")

	// 7. E2B Fork (POST /sandboxes/{id}/fork -> 201 SandboxForkResult[] with temp snapshot cleaned up).
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodPost, "/sandboxes/"+sid+"/fork", `{"count":2,"timeout":300}`)
	if resp.StatusCode != 201 {
		t.Fatalf("fork = %d %s", resp.StatusCode, raw)
	}
	var forks []map[string]any
	if err := json.Unmarshal(raw, &forks); err != nil || len(forks) != 2 {
		t.Fatalf("unexpected fork response: %s", raw)
	}
	for idx, item := range forks {
		sb, ok := item["sandbox"].(map[string]any)
		if !ok || sb["sandboxID"] == "" {
			t.Fatalf("fork[%d] missing sandbox: %s", idx, raw)
		}
		_, _ = doE2BReq(t, srv, apiKey, http.MethodDelete, "/sandboxes/"+sb["sandboxID"].(string), "")
	}
	// Verify temporary fork snapshot was cleaned up.
	resp, raw = doE2BReq(t, srv, apiKey, http.MethodGet, "/snapshots", "")
	if resp.StatusCode != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("fork leaked temporary snapshot: %s", raw)
	}

	// Clean up source sandbox.
	resp, _ = doE2BReq(t, srv, apiKey, http.MethodDelete, "/sandboxes/"+sid, "")
	if resp.StatusCode != 204 {
		t.Fatalf("kill = %d, want 204", resp.StatusCode)
	}
}

type orphanReclaimMock struct {
	nodeagent.Service
	mu         sync.Mutex
	createErr  error
	onCreate   func()
	createdIDs []string
	removedIDs []string
}

func (m *orphanReclaimMock) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	m.mu.Lock()
	m.createdIDs = append(m.createdIDs, q.ID)
	err := m.createErr
	cb := m.onCreate
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
	if err != nil {
		return core.Instance{}, err
	}
	inst := core.Instance{ID: q.ID, TemplateID: q.TemplateID, State: "running", AccessToken: strings.Repeat("t", 32)}
	return inst, nil
}

func (m *orphanReclaimMock) Remove(_ context.Context, id string) error {
	m.mu.Lock()
	m.removedIDs = append(m.removedIDs, id)
	m.mu.Unlock()
	return nil
}

func TestAnonymousCreateFailureAndAbortReclaimsOrphan(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		cancelMid   bool
		wantReclaim bool
		wantStatus  int
	}{
		{
			name:        "post-boot-uncleaned-failure-reclaims",
			err:         &nodeagent.Error{Code: "execution_failed", Pending: true, Started: true, Cleaned: false},
			wantReclaim: true,
			wantStatus:  http.StatusBadGateway,
		},
		{
			name:        "pre-admission-refusal-does-not-reclaim",
			err:         &nodeagent.Error{Code: "node_capacity", Cleaned: true},
			wantReclaim: false,
			wantStatus:  http.StatusServiceUnavailable,
		},
		{
			name:        "post-boot-already-cleaned-does-not-reclaim",
			err:         &nodeagent.Error{Code: "execution_failed", Started: true, Cleaned: true},
			wantReclaim: false,
			wantStatus:  http.StatusBadGateway,
		},
		{
			name:        "client-abort-after-create-success-reclaims",
			err:         nil,
			cancelMid:   true,
			wantReclaim: true,
			wantStatus:  http.StatusOK,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			router := newExecutionRouter(time.Minute)
			node := checkpointHTTPNode("node-a", &checkpointHTTPAuthority{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mock := &orphanReclaimMock{createErr: tc.err}
			if tc.cancelMid {
				mock.onCreate = cancel
			}
			node.service = mock
			if err := router.install(node); err != nil {
				t.Fatal(err)
			}
			gw := &sandboxGateway{
				router: router,
				cfg:    Config{ManagementBodyTimeoutSeconds: 2, TemplateID: "template", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60},
			}
			srv := httptest.NewServer(gw.managementInput(gw.create))
			defer srv.Close()
			if tc.cancelMid {
				// Use a handler wrapper so cancel happens on the server's request context.
				srv.Close()
				srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					rctx, rcancel := context.WithCancel(r.Context())
					mock.mu.Lock()
					mock.onCreate = rcancel
					mock.mu.Unlock()
					gw.managementInput(gw.create)(w, r.WithContext(rctx))
				}))
				defer srv.Close()
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v2/sandboxes", strings.NewReader(`{"templateID":"template","storageMode":"none"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !tc.cancelMid && resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, tc.wantStatus, body)
			}
			mock.mu.Lock()
			created := append([]string(nil), mock.createdIDs...)
			removed := append([]string(nil), mock.removedIDs...)
			mock.mu.Unlock()
			if len(created) != 1 {
				t.Fatalf("expected 1 create call, got %d", len(created))
			}
			if tc.wantReclaim {
				if len(removed) != 1 || removed[0] != created[0] {
					t.Fatalf("expected orphan %q to be reclaimed, removed=%v", created[0], removed)
				}
			} else if len(removed) != 0 {
				t.Fatalf("unexpected reclaim for %s: removed=%v", tc.name, removed)
			}
		})
	}
}

func TestE2BForkConcurrency(t *testing.T) {
	// Block all restores before the first one completes to measure the
	// per-request limit without relying on response timing.
	for _, tc := range []struct{ configured, want int }{{0, 8}, {4, 4}, {1, 1}, {16, 16}, {-1, 0}, {17, 0}} {
		t.Run(fmt.Sprint(tc.configured), func(t *testing.T) {
			cfg, err := NormalizeConfigFields(Config{
				Listen: "127.0.0.1:0", ManagementBodyTimeoutSeconds: 2, TemplateID: "base",
				DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600,
				MaxInstances: 1, PortMin: 40000, PortMax: 40000, APIKeySHA256: strings.Repeat("a", 64),
				MaxForkConcurrency: tc.configured,
				Worker:             worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2},
			})
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), "maxForkConcurrency") {
					t.Fatalf("out-of-range concurrency: %v", err)
				}
				return
			}
			if err != nil || cfg.MaxForkConcurrency != tc.want {
				t.Fatalf("fork limit=%d want=%d: %v", cfg.MaxForkConcurrency, tc.want, err)
			}
			srv, svc, key := newE2BCompatServerWithForkLimit(t, cfg.MaxForkConcurrency)
			resp, raw := doE2BReq(t, srv, key, "POST", "/v2/sandboxes", `{"templateID":"base"}`)
			var source struct{ SandboxID string }
			if resp.StatusCode != 201 || json.Unmarshal(raw, &source) != nil || source.SandboxID == "" {
				t.Fatalf("create source: %d %s", resp.StatusCode, raw)
			}

			synctest.Test(t, func(t *testing.T) {
				const count = 20
				entered := make(chan struct{}, count)
				release := make(chan struct{})
				svc.mu.Lock()
				svc.onRestore = func(context.Context) error {
					entered <- struct{}{}
					<-release
					return nil
				}
				svc.mu.Unlock()
				req := httptest.NewRequest("POST", "/sandboxes/"+source.SandboxID+"/fork", strings.NewReader(`{"count":20}`))
				req.Header.Set("X-API-KEY", key)
				req.Header.Set("Content-Type", "application/json")
				w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
				go srv.Config.Handler.ServeHTTP(w, req)
				synctest.Wait()
				if got := len(entered); got != tc.want {
					t.Errorf("fork started %d concurrent restores, want %d", got, tc.want)
				}
				close(release)
				synctest.Wait()
				var results []struct{ Sandbox struct{ SandboxID string } }
				if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &results) != nil || len(results) != count {
					t.Fatalf("fork: %d %s", w.Code, w.Body)
				}
				for _, child := range results {
					if child.Sandbox.SandboxID == "" {
						t.Fatal("fork did not return every restored child")
					}
				}
			})
		})
	}
}

func TestE2BForkReclaimsFastChildrenWhenRequestCanceled(t *testing.T) {
	srv, svc, apiKey := newE2BCompatServer(t)

	// Create source sandbox.
	resp, raw := doE2BReq(t, srv, apiKey, http.MethodPost, "/v2/sandboxes", `{"templateID":"base"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create source failed: %d %s", resp.StatusCode, raw)
	}
	var src map[string]any
	_ = json.Unmarshal(raw, &src)
	srcID := src["sandboxID"].(string)

	// Hook RestoreSandbox so child #1 succeeds immediately while child #2 cancels the request!
	reqCtx, cancelReq := context.WithCancel(context.Background())
	defer cancelReq()
	var callMu sync.Mutex
	calls := 0
	svc.mu.Lock()
	svc.onRestore = func(ctx context.Context) error {
		callMu.Lock()
		calls++
		n := calls
		callMu.Unlock()
		if n == 1 {
			return nil
		}
		cancelReq()
		<-ctx.Done()
		return ctx.Err()
	}
	svc.mu.Unlock()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, srv.URL+"/sandboxes/"+srcID+"/fork", strings.NewReader(`{"count":2}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Content-Type", "application/json")
	_, _ = http.DefaultClient.Do(req)

	// Wait briefly for server handler goroutine cleanup to complete.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		svc.mu.Lock()
		instCount := len(svc.instances)
		snapCount := len(svc.snapshots)
		svc.mu.Unlock()
		if instCount == 1 && snapCount == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	t.Fatalf("expected only source instance (1) and 0 temp snapshots after canceled fork, got instances=%d snapshots=%d", len(svc.instances), len(svc.snapshots))
}
