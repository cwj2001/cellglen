package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type intentCatalogEngine struct {
	*controllerCatalogEngine
	starts atomic.Int32
}

func (e *intentCatalogEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	e.starts.Add(1)
	return e.controllerCatalogEngine.Provision(ctx, i, storage)
}

type intentGenerationService struct {
	nodeagent.Service
	beforeCreate func() error
}

func (s *intentGenerationService) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	if s.beforeCreate != nil {
		replace := s.beforeCreate
		s.beforeCreate = nil
		if err := replace(); err != nil {
			return core.Instance{}, err
		}
	}
	return s.Service.Create(ctx, req)
}

func TestCreateIntentTemplateGenerationAtAdmissionAndReplay(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 0)
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 5}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal(err)
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset-a", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: filepath.Join(t.TempDir(), "node.json"), ReadinessSHA256: strings.Repeat("a", 64)}
	base := &controllerStateEngine{cfg: profile, version: "0.11.7-fixture.node", storage: map[string]core.Storage{"dataset-a": storage}, live: make(map[string]core.Instance)}
	engine := &intentCatalogEngine{controllerCatalogEngine: &controllerCatalogEngine{controllerStateEngine: base, catalog: catalogFromTemplates([]worker.TemplateConfig{{ID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}})}}
	service := &intentGenerationService{}
	node := &executionNode{config: core.NodeConfig{ID: "node-a", TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, PortMin: 44000, PortMax: 44003, MaxInstances: 4}, service: service, capabilityObserved: true, seen: time.Now()}
	cfg := onlineTemplateNodeConfig(f.app.cfg.ClusterID, node.config, profile, nil)
	cfg.StateDir = filepath.Join(t.TempDir(), "journal")
	cfg.StorageBindings = []core.StorageBinding{{ID: "dataset-a", Storage: storage}}
	// Restart the same owner with a different engine catalog, retaining both
	// the real journal and any running execution. Do not change the request.
	start := func(digest string) error {
		if service.Service != nil {
			if err := service.Close(); err != nil {
				return err
			}
		}
		engine.catalog[0].ManifestSHA256 = digest
		svc, err := nodeagent.NewLocal(cfg, engine, resources)
		if err == nil {
			service.Service = svc
		}
		return err
	}
	first, second := multiTemplateDigest("first"), multiTemplateDigest("second")
	if err := start(first); err != nil {
		t.Fatal(err)
	}
	defer func() { service.Close() }()
	observe := func() {
		t.Helper()
		info, err := service.Info(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		node.info, node.heartbeat = info, info.Heartbeat
	}
	observe()
	if err := f.app.router.install(node); err != nil {
		t.Fatal(err)
	}
	f.heartbeats = []core.NodeHeartbeat{node.heartbeat}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/create-intents", f.app.managementInput(f.app.postCreateIntent))
	mux.HandleFunc("GET /v1/create-intents/{descriptor}", f.app.getCreateIntent)
	body := intentFixtureBody(t, f, "generation")
	post := func(body string, want int) map[string]any {
		t.Helper()
		return gatewayRequestJSON(t, mux, "POST", "/v1/create-intents", body, want)
	}
	service.beforeCreate = func() error { return start(second) }
	refusal := post(body, 409)
	if refusal["code"] != "template_manifest_mismatch" || refusal["acceptance"] != "unaccepted" || refusal["state"] != "not_accepted" || engine.starts.Load() != 0 {
		t.Fatalf("stale static generation crossed admission: %v, starts=%d", refusal, engine.starts.Load())
	}
	requireIntentNoSandbox(t, refusal)

	// Publish the replacement and retry the unconsumed key. Its accepted pin
	// must survive another replacement without becoming part of the client spec.
	observe()
	rec := templatebuild.BuildRecord{BuildID: "build-2", Spec: templatebuild.BuildSpec{TemplateID: "test", Alias: "py"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := f.app.policy.db.ReserveTemplate(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	rec.Status, rec.ManifestSHA256 = templatebuild.StatusReady, second
	if err := f.app.policy.db.UpdateTemplateBuild(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	created := post(body, 201)
	accepted, err := decodeCreateIntent([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	accepted.Spec.ID, accepted.Spec.OperationID = created["sandboxID"].(string), created["operationId"].(string)
	accepted.Spec.TemplateManifestSHA256 = second
	if _, err := service.CreateResult(t.Context(), nodeagent.CreateResultRequest{ID: accepted.Spec.ID, OperationID: accepted.Spec.OperationID, Expected: &accepted.Spec}); err != nil {
		t.Fatalf("accepted command did not bind the published generation: %v", err)
	}
	if err := start(first); err != nil {
		t.Fatal(err)
	}
	observe()
	path := "/v1/create-intents/" + created["descriptor"].(string)
	for _, got := range []map[string]any{post(body, 201), gatewayRequestJSON(t, mux, "GET", path, "", 200)} {
		if got["state"] != "ready" || got["descriptor"] != created["descriptor"] || got["expiresAt"] != created["expiresAt"] || got["sandbox"].(map[string]any)["envdAccessToken"] != created["sandbox"].(map[string]any)["envdAccessToken"] {
			t.Fatal("replay did not preserve the accepted execution")
		}
	}
	changed := strings.Replace(body, `"timeout":300`, `"timeout":301`, 1)
	if got := post(changed, 409); got["message"] != "operation_conflict" || engine.starts.Load() != 1 {
		t.Fatalf("changed intent did not conflict without a new start: %v, starts=%d", got, engine.starts.Load())
	}
}
