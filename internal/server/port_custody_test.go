package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Reopen both the execution journal and the controller's on-disk directory.
// Only the native Firecracker engine is substituted.
func TestDirectPeerLocalControllerPortRestart(t *testing.T) {
	ctx := t.Context()
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.ID = "local"
	controller := privatePublicationConfig(t, Config{ClusterID: cfg.ClusterID, TemplateID: cfg.TemplateID,
		MaxInstances: cfg.MaxInstances, MaxSnapshots: cfg.MaxSnapshots, Worker: cfg.Worker})
	cfg.StateDir = filepath.Join(controller.DataDir, "execution")
	resources := portCustodyResources(t)
	start := func(first bool) nodeagent.NodeInfo {
		t.Helper()
		controller.PortMin, controller.PortMax, controller.HTTPPorts = cfg.PortMin, cfg.PortMax, cfg.HTTPPorts
		policy, err := openClusterPolicy(ctx, controller)
		if err != nil {
			t.Fatal(err)
		}
		defer policy.Close()
		s := &Server{sandboxGateway: &sandboxGateway{cfg: controller}, policy: policy}
		if err := s.configureLocalDirectory(ctx); err != nil {
			t.Fatal(err)
		}
		defer s.router.close()
		a, err := nodeagent.NewLocal(cfg, policyDirectPeerEngine{engine}, resources)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		info, err := a.Info(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if first {
			if _, err := policy.db.RegisterNode(ctx, configurationNodeProof(info)); err != nil {
				t.Fatal(err)
			}
		}
		n, err := policy.db.Node(ctx, "local")
		if err != nil || n.Incarnation != info.Owner.Incarnation || n.PortMin != cfg.PortMin || n.PortMax != cfg.PortMax ||
			validateNodeInfo(n.NodeConfig, info, cfg.ClusterID) != nil || !slices.Equal(info.HTTPPorts, cfg.HTTPPorts) {
			t.Fatalf("controller lost local owner or port declaration: %+v, %v", n, err)
		}
		s.cfg.Worker.CPUCount++
		if err := s.configureLocalDirectory(ctx); err == nil {
			t.Fatal("local restart accepted a different execution profile")
		}
		return info
	}
	cfg.PortMin, cfg.PortMax, cfg.HTTPPorts = 41000, 41005, []int{8080}
	before := start(true)
	cfg.PortMin, cfg.PortMax, cfg.HTTPPorts = 42000, 42000, []int{9000, 9001}
	after := start(false)
	if after.Owner != before.Owner || after.NativeHomeIdentity != before.NativeHomeIdentity || after.PoolIdentity != before.PoolIdentity {
		t.Fatal("port update replaced execution custody")
	}
}

func portCustodyResources(t *testing.T) *worker.NodeResources {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30,
	}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestPublishDirectPeerPortChangeRequiresQuiescentOwner(t *testing.T) {
	ctx := t.Context()
	pg := testpg.New(t)
	ca := newControllerCA(t)
	controller := registryControllerConfig(t, ca)
	controller.NodeRegistry = nil
	controller.PostgresDSNFile, controller.PostgresSchema = pg.DSNFile, pg.Schema
	cfg, engine := newJournalHTTPNode(t, controller.TemplateID, 5)
	cfg.Listen, cfg.ControlPlaneURL, cfg.ControllerIdentity = "127.0.0.1:0", "https://127.0.0.1:1", controller.ControllerIdentity
	cfg.TLS = ca.identity(t, cfg.ID)
	cfg.PortMin, cfg.PortMax, cfg.HTTPPorts = 41000, 41005, []int{8080}
	resources := portCustodyResources(t)
	var current atomic.Pointer[nodeagent.Agent]
	start := func() string {
		t.Helper()
		a, err := nodeagent.New(cfg, policyDirectPeerEngine{engine}, resources)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		current.Store(a)
		return a.Incarnation()
	}
	incarnation := start()
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current.Load().Handler().ServeHTTP(w, r)
	}))
	var err error
	endpoint.TLS, err = nodeagent.ServerTLS(cfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	endpoint.StartTLS()
	defer endpoint.Close()
	controller.Nodes = []core.NodeConfig{{ID: cfg.ID, Address: endpoint.URL, TemplateID: cfg.TemplateID,
		MaxInstances: cfg.MaxInstances, PortMin: cfg.PortMin, PortMax: cfg.PortMax,
		CPUCount: cfg.Worker.CPUCount, MemoryMB: cfg.Worker.MemoryMB, DiskSizeMB: cfg.Worker.DiskSizeMB}}
	if _, err := PublishConfiguration(ctx, controller, 0); err != nil {
		t.Fatal(err)
	}
	controller.Nodes[0].PortMin, controller.Nodes[0].PortMax = 42000, 42000
	if _, err := PublishConfiguration(ctx, controller, 1); err == nil {
		t.Fatal("published a range the owner has not adopted")
	}
	if err := current.Load().Close(); err != nil {
		t.Fatal(err)
	}
	cfg.PortMin, cfg.PortMax, cfg.HTTPPorts = 42000, 42000, []int{9000}
	if start() != incarnation {
		t.Fatal("port change replaced the journal owner")
	}
	engine.mu.Lock()
	engine.snapshots["retained"] = core.Instance{}
	engine.mu.Unlock()
	if _, err := PublishConfiguration(ctx, controller, 1); !errors.Is(err, store.ErrOwnerMismatch) {
		t.Fatalf("published without physical quiescence: %v", err)
	}
	engine.mu.Lock()
	delete(engine.snapshots, "retained")
	engine.mu.Unlock()
	receipt, err := PublishConfiguration(ctx, controller, 1)
	if err != nil || receipt.Revision != 2 {
		t.Fatalf("quiescent publication: %+v, %v", receipt, err)
	}
	app, err := New(ctx, controller)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.router.mu.RLock()
	defer app.router.mu.RUnlock()
	info := app.router.byID[cfg.ID].info
	if info.Owner.Incarnation != incarnation || info.PortMin != 42000 || info.PortMax != 42000 || !slices.Equal(info.HTTPPorts, cfg.HTTPPorts) {
		t.Fatal("joined controller did not observe the same direct peer's new ports")
	}
}
