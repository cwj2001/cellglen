package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Use the actual execution journal, admission gates and agent catalog. Only
// native VM operations are substituted; provisioning requires registration.
type onlineTemplateEngine struct {
	*controllerStateEngine
	registered map[string]worker.TemplateMetadata
}

func (e *onlineTemplateEngine) RegisterTemplate(_ context.Context, spec worker.TemplateConfig) (worker.TemplateMetadata, error) {
	m, err := fctemplate.Read(spec.Dir)
	if err != nil {
		return worker.TemplateMetadata{}, err
	}
	if err = m.ValidateArtifacts(spec.Dir); err != nil {
		return worker.TemplateMetadata{}, err
	}
	digest, err := m.Identity()
	if err != nil {
		return worker.TemplateMetadata{}, err
	}
	meta := worker.TemplateMetadata{ID: spec.ID, Manifest: m, ManifestSHA256: digest, Profile: imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.registered[spec.ID] = meta
	return meta, nil
}
func (e *onlineTemplateEngine) UnregisterTemplate(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.registered[id]; !ok {
		return errors.New("template never registered")
	}
	delete(e.registered, id)
	return nil
}
func (e *onlineTemplateEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if i.TemplateID == "base" {
		return e.controllerStateEngine.Provision(ctx, i, storage)
	}
	e.mu.Lock()
	meta, ok := e.registered[i.TemplateID]
	e.mu.Unlock()
	if !ok || meta.Profile != (imagespec.Profile{CPUCount: i.CPUCount, MemoryMB: i.MemoryMB, DiskSizeMB: i.DiskSizeMB}) {
		return core.LifecycleResult{}, errors.New("template not registered with requested geometry")
	}
	return e.controllerStateEngine.Provision(ctx, i, storage)
}

func onlineTemplateNodeConfig(cluster string, node core.NodeConfig, profile worker.Config, store *templatebuild.StoreConfig) nodeagent.Config {
	return nodeagent.Config{ID: node.ID, ClusterID: cluster, TemplateID: node.TemplateID, Worker: profile, StateDir: filepath.Join(filepath.Dir(profile.Home), "journal"), PortMin: node.PortMin, PortMax: node.PortMax, MaxInstances: node.MaxInstances, MaxSnapshots: 8, TemplateStore: store}
}

func newOnlineTemplateController(t *testing.T, cfg *templatebuild.Config, nodeCount int) *controllerHTTPFixture {
	t.Helper()
	return onlineTemplateController(t, cfg, nodeCount, store.Config{DataDir: filepath.Join(t.TempDir(), "policy")})
}

func onlineTemplateController(t *testing.T, cfg *templatebuild.Config, nodeCount int, db store.Config) *controllerHTTPFixture {
	t.Helper()
	const key = "test-online-builds"
	gw := &sandboxGateway{cfg: Config{ClusterID: "controller-test", ControllerIdentity: "controller", TemplateID: "base", DefaultStorageMode: "none", DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600, ManagementBodyTimeoutSeconds: 5}, apiKeyHash: sha256.Sum256([]byte(key)), router: newExecutionRouter(time.Minute)}
	gw.router.cluster = gw.cfg.ClusterID
	gw.bindings = map[string]core.Storage{"dataset-a": {}}
	app := &Server{sandboxGateway: gw}
	fixture := &controllerHTTPFixture{t: t, app: app, key: key}
	if cfg != nil && cfg.Enabled {
		gw.cfg.DataDir, gw.cfg.PostgresDSNFile, gw.cfg.PostgresSchema = db.DataDir, db.DSNFile, db.Schema
		var err error
		app.policy, err = openClusterPolicy(t.Context(), gw.cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { app.policy.Close() })
		gw.templateMetadata = app.policy.db
		cfg.WorkDir = t.TempDir()
		if cfg.Store.LocalDir == "" {
			cfg.Store = templatebuild.StoreConfig{LocalDir: t.TempDir()}
		}
		cfg.DefaultDiskSizeMB = 1
		cfg.DefaultMemoryMB = 128
		build, err := templatebuild.NormalizeConfigFields(*cfg)
		if err != nil {
			t.Fatal(err)
		}
		gw.cfg.TemplateBuild = &build
		gw.templateBuilds, err = templatebuild.NewManager(build, app.policy.db, gw.syncTemplateToCluster, gw.removeTemplateFromCluster)
		if err != nil {
			t.Fatal(err)
		}
	}
	if nodeCount > 0 {
		resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 2 << 30}, newControllerResourceObservations())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resources.Close() })
		fixture.resources = resources
		for index := range nodeCount {
			id := "node-" + string(rune('a'+index))
			profile := worker.Config{Home: filepath.Join(t.TempDir(), "worker"), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 5}
			if err := os.Mkdir(profile.Home, 0700); err != nil {
				t.Fatal(err)
			}
			engine := &onlineTemplateEngine{controllerStateEngine: &controllerStateEngine{cfg: profile, version: "0.11.7-fixture.node", live: map[string]core.Instance{}, snapshots: map[string]core.Instance{}, allowEmptyEnv: true}, registered: make(map[string]worker.TemplateMetadata)}
			fixture.engines = append(fixture.engines, engine.controllerStateEngine)
			port := 44000 + index*4
			node := core.NodeConfig{ID: id, TemplateID: "base", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, PortMin: port, PortMax: port + 3, MaxInstances: 4}
			gw.cfg.Nodes = append(gw.cfg.Nodes, node)
			service, err := nodeagent.NewLocal(onlineTemplateNodeConfig(gw.cfg.ClusterID, node, profile, &cfg.Store), engine, resources)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { service.Close() })
			if err := service.ApplyPolicy(t.Context(), nodeagent.NodePolicy{Version: 1, MaxInstances: 4, MaxSnapshots: 8}); err != nil {
				t.Fatal(err)
			}
			requireControllerResourceReady(t, resources, profile)
			info, err := service.Info(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			n := &executionNode{config: node, info: info, service: service, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 8, capabilityObserved: true}
			if err := gw.router.install(n); err != nil {
				t.Fatal(err)
			}
			fixture.heartbeats = append(fixture.heartbeats, info.Heartbeat)
		}
	}
	if gw.templateBuilds != nil {
		t.Cleanup(func() { gw.templateBuilds.Close() })
	}
	mux := http.NewServeMux()
	gw.registerTemplateV3Routes(mux)
	gw.registerCheckpointRoutes(mux)
	mux.HandleFunc("GET /v1/templates", gw.api(gw.templates))
	mux.HandleFunc("GET /v2/templates", gw.api(gw.e2bTemplates))
	mux.HandleFunc("GET /templates/aliases/{alias}", gw.api(gw.e2bTemplateAlias))
	mux.HandleFunc("DELETE /templates/{templateID}", gw.api(gw.e2bDeleteTemplateOrSnapshot))
	mux.HandleFunc("POST /sandboxes", gw.api(gw.create))
	mux.HandleFunc("POST /v2/sandboxes", gw.api(gw.create))
	mux.HandleFunc("POST /v1/create-intents", gw.api(gw.postCreateIntent))
	mux.HandleFunc("GET /sandboxes/{id}", gw.api(gw.info))
	mux.HandleFunc("DELETE /sandboxes/{id}", gw.api(gw.kill))
	mux.HandleFunc("POST /internal/nodes/heartbeat", app.managementInput(app.heartbeat))
	fixture.server = httptest.NewServer(mux)
	fixture.public = fixture.server.Client()
	t.Cleanup(fixture.server.Close)
	return fixture
}

func TestOnlineTemplatesDisabled(t *testing.T) {
	for _, cfg := range []*templatebuild.Config{nil, {Backend: "fake"}} {
		f := newOnlineTemplateController(t, cfg, 0)
		for _, req := range []struct {
			method, path string
			status       int
		}{
			{"GET", "/v3/templates", 200},
			{"GET", "/v3/templates/id/builds/bid/status", 404},
			{"POST", "/v3/templates", 501},
			{"POST", "/v3/templates/id/builds/bid", 501},
			{"DELETE", "/v3/templates/id", 501},
		} {
			resp, data := doE2BReq(t, f.server, f.key, req.method, req.path, "")
			if resp.StatusCode != req.status {
				t.Errorf("disabled %v: %d %s", req, resp.StatusCode, data)
			}
		}
		resp, _ := doE2BReq(t, f.server, "wrong-key", "POST", "/v3/templates", `{}`)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatal("unauthenticated request reached handler")
		}
	}
}

func TestOnlineTemplateRequestsRejectInvalidInput(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake"}, 1)
	for _, body := range []string{
		`{}`, `{"alias":"missing-image"}`, `{"templateID":"a.b","image":"alpine"}`, `{"templateID":"a/b","image":"alpine"}`, `{"alias":"-bad","fromImage":"alpine"}`,
		`{"baseImage":"alpine","fromImage":"debian"}`, `{"fromImage":"-flag"}`, `{"fromImage":"ok","other":1}`, `{"image":"alpine","image":"debian"}`, `{"image":"alpine"} {}`,
		`{"dockerfile":"FROM alpine\nCOPY ../host /x"}`, `{"dockerfile":"FROM alpine\nRUN --mount=type=secret cat /run/secret"}`, `{"dockerfile":"FROM alpine\n#` + strings.Repeat("a", 65536) + `"}`,
		`{"image":"base","buildArgs":{"arg":"line\nfeed"}}`, `{"image":"base","buildArgs":{"a":"1","a":"2"}}`, `{"image":"base","tags":["bad tag"]}`, `{"image":"base","readyCmd":"true"}`,
		`{"image":"base","cpuCount":9}`, `{"image":"base","memoryMB":127}`, `{"image":"base","diskSizeMB":-1}`, `{"image":"base","cpuCount":0}`,
	} {
		f.request(f.public, "POST", "/v3/templates", body, nil, http.StatusBadRequest)
	}
	f.request(f.public, "POST", "/v3/templates", `{"templateID":"base","image":"alpine"}`, nil, 409)
	f.request(f.public, "POST", "/v3/templates", `{"templateID":"different","alias":"base","image":"alpine"}`, nil, 409)
	f.request(f.public, "DELETE", "/v3/templates/base", "", nil, 501)
	f.request(f.public, "DELETE", "/v3/templates/missing", "", nil, 404)
	f.request(f.public, "POST", "/v3/templates/nope/builds/nope", "", nil, 404)
	f.request(f.public, "GET", "/v3/templates/nope/builds/nope/status", "", nil, 404)
}

func TestOnlineTemplateBrowserPreset(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{Delay: time.Hour}}, 0)
	f.request(f.public, "POST", "/v3/templates", `{"templateID":"web","preset":"browser","chromiumFlags":["--ignore-certificate-errors"]}`, nil, http.StatusBadRequest)
	f.request(f.public, "POST", "/v3/templates", `{"templateID":"web","preset":"browser","shmMiB":512,"chromiumFlags":["--headless=new","--lang=en-GB"]}`, nil, http.StatusAccepted)
	rec, err := f.app.templateBuilds.GetTemplate(t.Context(), "web")
	if err != nil || rec.Spec.Preset != "browser" || rec.Spec.ShmMiB != 512 || !slices.Equal(rec.Spec.ChromiumFlags, []string{"--headless=new", "--lang=en-GB"}) {
		t.Fatalf("reserved browser spec: %+v, %v", rec.Spec, err)
	}
}

func awaitOnlineTemplate(t *testing.T, f *controllerHTTPFixture, build map[string]any, want string) (string, map[string]any) {
	t.Helper()
	path := "/v3/templates/" + build["templateID"].(string) + "/builds/" + build["buildID"].(string) + "/status"
	deadline := time.Now().Add(10 * time.Second)
	for {
		status := f.request(f.public, "GET", path, "", nil, 200)
		if status["status"] == want {
			return path, status
		}
		if status["status"] != "building" || time.Now().After(deadline) {
			t.Fatalf("wanted %s, got %+v", want, status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOnlineTemplateTwoNodes(t *testing.T) {
	// Hold the native seam until the client has observed the in-progress state.
	gate := make(chan struct{})
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{OnBuild: func(templatebuild.BuildRequest) { <-gate }}}, 2)
	release := sync.OnceFunc(func() { close(gate) })
	defer release()
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","fromImage":"python:3.12","cpuCount":2,"diskSizeMB":2,"tags":["v1"],"startCmd":"python -m http.server","readyCmd":"test -d /tmp"}`, nil, 202)
	if build["templateID"] != "runtime" || build["status"] != "building" || build["alias"] != "py" || build["cpuCount"] != float64(2) || build["buildID"] == "" {
		t.Fatalf("build = %+v", build)
	}
	path := "/v3/templates/runtime/builds/" + build["buildID"].(string)
	for _, method := range []string{"POST", "GET"} {
		url, code := path, 202
		if method == "GET" {
			url += "/status"
			code = 200
		}
		if status := f.request(f.public, method, url, "", nil, code); status["status"] != "building" || status["buildID"] != build["buildID"] {
			t.Fatalf("in-flight status = %+v", status)
		}
	}
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 409)
	f.request(f.public, "POST", "/v3/templates", `{"name":"py","image":"busybox"}`, nil, 409)
	release()
	statusPath, status := awaitOnlineTemplate(t, f, build, "ready")
	logs := status["logs"].([]any)
	if len(logs) == 0 || len(status["logEntries"].([]any)) != len(logs) || len(status["manifestSHA256"].(string)) != 64 || len(status["bundleSHA256"].(string)) != 64 || status["bundleBytes"].(float64) <= 0 || !slices.Equal(status["syncedNodes"].([]any), []any{"node-a", "node-b"}) || status["finishedAt"] == nil {
		t.Fatalf("ready status = %+v", status)
	}
	for _, offset := range []int{1, len(logs), len(logs) + 42} {
		page := f.request(f.public, "GET", statusPath+"?logsOffset="+strconv.Itoa(offset), "", nil, 200)
		if !slices.Equal(page["logs"].([]any), logs[min(offset, len(logs)):]) {
			t.Fatalf("offset %d returned %+v", offset, page)
		}
	}
	for _, offset := range []string{"-1", "bad", "1&logsOffset=2"} {
		f.request(f.public, "GET", statusPath+"?logsOffset="+offset, "", nil, 400)
	}
	if got := f.request(f.public, "POST", path, `{}`, nil, 202); got["status"] != "ready" {
		t.Fatalf("duplicate trigger started another build: %v", got)
	}
	for _, route := range []string{"/v1/templates", "/v2/templates", "/v3/templates"} {
		resp, raw := doE2BReq(t, f.server, f.key, "GET", route, "")
		var entries []templateCatalogEntry
		if route == "/v1/templates" {
			var cat templateCatalogResponse
			if err := json.Unmarshal(raw, &cat); err != nil {
				t.Fatal(err)
			}
			entries = cat.Templates
		} else if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || !slices.ContainsFunc(entries, func(e templateCatalogEntry) bool {
			return e.TemplateID == "runtime" && e.ReadyNodes == 2 && e.DiskSizeMB == 2
		}) {
			t.Fatalf("%s = %s", route, raw)
		}
		if route == "/v2/templates" && (!strings.Contains(string(raw), `"aliases":["py"]`) || !strings.Contains(string(raw), build["buildID"].(string))) {
			t.Fatalf("missing alias/build: %s", raw)
		}
	}
	alias := f.request(f.public, "GET", "/templates/aliases/py", "", nil, 200)
	if alias["templateID"] != "runtime" || alias["readyNodes"] != float64(2) {
		t.Fatalf("alias = %v", alias)
	}
	sandbox := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"runtime"}`, nil, 201)
	id := sandbox["sandboxID"].(string)
	info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	if info["templateID"] != "runtime" || info["state"] != "running" || info["cpuCount"] != float64(2) {
		t.Fatalf("sandbox = %v", info)
	}
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 409)
	f.request(f.public, "DELETE", "/templates/runtime", "", nil, 409)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 204)
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"runtime"}`, nil, 404)
	f.request(f.public, "GET", "/templates/aliases/py", "", nil, 404)
	f.request(f.public, "GET", statusPath, "", nil, 404)
	for _, n := range f.app.router.nodes() {
		info, err := n.service.Info(t.Context())
		if err != nil || !slices.Equal(info.Heartbeat.ReadyTemplates, []string{"base"}) {
			t.Fatalf("catalog after removal: %+v %v", info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(f.app.cfg.TemplateBuild.Store.LocalDir, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("bundle not removed: %v", err)
	}
}

func TestOnlineTemplateFailure(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{FailFunc: func(templatebuild.BuildRequest) error { return errors.New("test build failed") }}}, 2)
	build := f.request(f.public, "POST", "/v3/templates", `{"image":"alpine"}`, nil, 202)
	if id := build["templateID"].(string); !strings.HasPrefix(id, "tpl-") || len(id) != 20 {
		t.Fatalf("generated ID %q", id)
	}
	_, status := awaitOnlineTemplate(t, f, build, "error")
	if !strings.Contains(status["error"].(string), "test build failed") || status["reason"].(map[string]any)["message"] != status["error"] || len(status["logs"].([]any)) == 0 || len(status["syncedNodes"].([]any)) != 0 {
		t.Fatalf("failure = %+v", status)
	}
	for _, n := range f.app.router.nodes() {
		info, err := n.service.Info(t.Context())
		if err != nil || !slices.Equal(info.Heartbeat.ReadyTemplates, []string{"base"}) {
			t.Fatalf("unexpected template: %+v %v", info, err)
		}
	}
	f.request(f.public, "DELETE", "/templates/"+build["templateID"].(string), "", nil, 204)
}

func TestOnlineTemplateTotalSyncFailure(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake", AutoSyncNodes: new(true)}, 2)
	for _, n := range f.app.router.nodes() {
		if err := n.service.Close(); err != nil {
			t.Fatal(err)
		}
	}
	build := f.request(f.public, "POST", "/v3/templates", `{"image":"alpine"}`, nil, 202)
	_, status := awaitOnlineTemplate(t, f, build, "error")
	failures := status["syncErrors"].(map[string]any)
	if len(status["syncedNodes"].([]any)) != 0 || len(failures) != 2 || failures["node-a"] != "closed" || failures["node-b"] != "closed" {
		t.Fatalf("sync results = %+v", status)
	}
	if !strings.Contains(status["error"].(string), "no execution node synced template") || status["reason"].(map[string]any)["message"] != status["error"] {
		t.Fatalf("sync failure = %+v", status)
	}
}

func TestOnlineTemplatePartialSyncFailure(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake", AutoSyncNodes: new(true)}, 2)
	if err := f.app.router.nodes()[0].service.Close(); err != nil {
		t.Fatal(err)
	}
	build := f.request(f.public, "POST", "/v3/templates", `{"image":"alpine"}`, nil, 202)
	_, status := awaitOnlineTemplate(t, f, build, "ready")
	failures := status["syncErrors"].(map[string]any)
	if !slices.Equal(status["syncedNodes"].([]any), []any{"node-b"}) || len(failures) != 1 || failures["node-a"] != "closed" {
		t.Fatalf("partial sync = %+v", status)
	}
}

func TestOnlineTemplateListOrder(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake", AutoSyncNodes: new(false)}, 1)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"alpha","image":"alpine"}`, nil, 202)
	awaitOnlineTemplate(t, f, build, "ready")
	for _, route := range []string{"/v2/templates", "/v3/templates"} {
		resp, raw := doE2BReq(t, f.server, f.key, "GET", route, "")
		var entries []templateCatalogEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || len(entries) != 2 || entries[0].TemplateID != "alpha" || entries[1].TemplateID != "base" {
			t.Fatalf("%s = %s", route, raw)
		}
	}
}

func TestOnlineTemplateHeartbeatDiscovery(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake", AutoSyncNodes: new(false)}, 2)
	build := f.request(f.public, "POST", "/v3/templates", `{"name":"tooling","dockerfile":"FROM alpine\nRUN echo ok"}`, nil, 202)
	_, status := awaitOnlineTemplate(t, f, build, "ready")
	if len(status["syncedNodes"].([]any)) != 0 {
		t.Fatal("auto-sync was disabled")
	}
	n := f.app.router.nodes()[0]
	_, err := n.service.(nodeagent.TemplateSyncService).SyncTemplate(t.Context(), nodeagent.TemplateSyncRequest{TemplateID: "tooling", BuildID: build["buildID"].(string), ManifestSHA256: status["manifestSHA256"].(string), BundleSHA256: status["bundleSHA256"].(string)})
	if err != nil {
		t.Fatal(err)
	}
	if known, _ := f.app.router.templateStatus("tooling"); known {
		t.Fatal("independent pull was prematurely visible")
	}
	info, err := n.service.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ca := newControllerCA(t)
	tlsCfg, err := nodeagent.ServerTLS(ca.identity(t, "controller"))
	if err != nil {
		t.Fatal(err)
	}
	private := httptest.NewUnstartedServer(f.server.Config.Handler)
	private.TLS = tlsCfg
	private.StartTLS()
	defer private.Close()
	peer := &controllerHTTPFixture{t: t, server: private, nodeClients: []*http.Client{controllerHTTPClient(t, ca.identity(t, "node-a"), "node-a")}, heartbeats: []core.NodeHeartbeat{info.Heartbeat}}
	peer.heartbeat(0)
	if known, _ := f.app.router.templateStatus("tooling"); !known {
		t.Fatal("heartbeat did not refresh catalog")
	}
	if got := f.request(f.public, "GET", "/templates/aliases/tooling", "", nil, 200); got["readyNodes"] != float64(1) {
		t.Fatalf("independent node readiness: %+v", got)
	}
	f.request(f.public, "DELETE", "/templates/tooling", "", nil, 204)
	f.request(f.public, "GET", "/templates/aliases/tooling", "", nil, 404)
}
