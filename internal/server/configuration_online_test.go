package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/store"
)

const onlineConfigPath = "/internal/admin/publish-config"

func onlineConfigBody(t *testing.T, cfg Config, revision uint64) string {
	t.Helper()
	request, err := NewOnlineConfigurationRequest(cfg, revision)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestOnlineStaticConfigPolicyPreservesOwnerAndRejectsUnsafeUpdate(t *testing.T) {
	var infoUnavailable atomic.Bool
	f := newControllerHTTPFixtureWithCapacity(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if infoUnavailable.Load() {
				http.Error(w, "Info unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 3)
	peer := policyReconcilerPeer(t, f, 300)
	ctx := t.Context()
	db := f.app.policy.db
	initial, err := db.Configuration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, err := db.ReadNodePolicy(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.app.cfg
	cfg.Nodes = slices.Clone(cfg.Nodes)
	cfg.Nodes[0].MaxInstances, cfg.MaxSnapshots = 2, cfg.MaxSnapshots-1
	body := onlineConfigBody(t, cfg, initial.Revision)
	post := func(body string, status int) map[string]any {
		return f.request(f.admin, http.MethodPost, onlineConfigPath, body, nil, status)
	}
	f.request(f.public, http.MethodPost, onlineConfigPath, body, map[string]string{"X-API-KEY": f.key}, http.StatusForbidden)
	f.request(f.nodeClients[0], http.MethodPost, onlineConfigPath, body, nil, http.StatusForbidden)
	post(strings.Replace(body, `"controller-test"`, `"different-cluster"`, 1), http.StatusConflict)
	post(strings.Replace(body, `"maxSnapshots":`, `"secretsKeyFile":"/etc/controller/secret","maxSnapshots":`, 1), http.StatusBadRequest)
	post(strings.Replace(body, `"node-a":2`, `"node-a":2,"node-a":3`, 1), http.StatusBadRequest)
	unsafe := cfg
	unsafe.Nodes = slices.Clone(unsafe.Nodes)
	unsafe.Nodes[0].PortMax++
	post(onlineConfigBody(t, unsafe, initial.Revision), http.StatusConflict)
	infoUnavailable.Store(true)
	post(body, http.StatusServiceUnavailable)
	infoUnavailable.Store(false)
	if current, err := db.Configuration(ctx); err != nil || current.Revision != initial.Revision {
		t.Fatalf("rejected publication changed revision: %+v %v", current, err)
	}

	decision := post(body, http.StatusOK)
	if decision["Revision"] != float64(initial.Revision+1) || decision["PreviousRevision"] != float64(initial.Revision) {
		t.Fatalf("incorrect CAS receipt: %v", decision)
	}
	if replay := post(body, http.StatusOK); replay["ID"] != decision["ID"] || replay["Revision"] != decision["Revision"] {
		t.Fatalf("exact replay did not return the original receipt: %v", replay)
	}
	notExact := cfg
	notExact.MaxSnapshots--
	peer.request(peer.admin, http.MethodPost, onlineConfigPath, onlineConfigBody(t, notExact, initial.Revision), nil, http.StatusConflict)
	infoUnavailable.Store(true)
	peer.request(peer.admin, http.MethodPost, onlineConfigPath, body, nil, http.StatusServiceUnavailable)
	infoUnavailable.Store(false)
	peerReceipt := peer.request(peer.admin, http.MethodPost, onlineConfigPath, body, nil, http.StatusOK)
	if peerReceipt["ID"] != decision["ID"] || peerReceipt["Revision"] != decision["Revision"] {
		t.Fatalf("explicit replica adoption did not return the same receipt: %v", peerReceipt)
	}
	policyReconcilerSweep(t, peer)
	post(onlineConfigBody(t, cfg, 0), http.StatusConflict)
	after, err := db.ReadNodePolicy(ctx, "node-a")
	if err != nil || after.Incarnation != before.Incarnation || after.PoolIdentity != before.PoolIdentity || after.NativeHomeIdentity != before.NativeHomeIdentity ||
		after.Policy.MaxInstances != 2 || after.Policy.MaxSnapshots != cfg.MaxSnapshots || after.Policy.Version <= before.Policy.Version {
		t.Fatalf("publication lost owner or policy: before %+v after %+v: %v", before, after, err)
	}
	policyReconcilerSweep(t, f)
	var node core.Node
	for _, n := range observerAdminNodes(t, f) {
		if n.ID == "node-a" {
			node = n
		}
	}
	if node.MaxInstances != 2 || node.Incarnation != before.Incarnation || !node.LeaseFresh {
		t.Fatalf("live directory did not retain the updated owner: %+v", node)
	}
	adminNode, err := f.app.remoteClient(cfg.Nodes[0], after.Incarnation)
	if err != nil {
		t.Fatal(err)
	}
	defer adminNode.Close()
	policyReconcilerRequireRealPolicy(t, adminNode, desiredPolicy{
		State: core.NodeReady, Revision: int64(after.Policy.Version), MaxInstances: 2, MaxSnapshots: cfg.MaxSnapshots,
	})
}

func TestOnlineRegistrySchedulingPolicyCAS(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	row, resources := registryAgent(t, ca, "registered-node")
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	f := serveRegistryController(t, app, resources)
	registerExecutionNode(t, f, row)
	pollDirectory(t, app, 1)
	awaitRegisteredLease(t, f, row.NodeID)
	cfg.NodeLabels = map[string]map[string]string{row.NodeID: {"zone": "east"}}
	cfg.NodeTaints = map[string][]NodeTaint{row.NodeID: {{Key: "maintenance", Effect: TaintEffectNoSchedule}}}
	body := onlineConfigBody(t, cfg, 1)
	got := f.request(f.admin, http.MethodPost, onlineConfigPath, body, nil, http.StatusOK)
	if got["Revision"] != float64(2) || got["PreviousRevision"] != float64(1) {
		t.Fatalf("incorrect registry receipt: %v", got)
	}
	f.request(f.admin, http.MethodPost, onlineConfigPath, body, nil, http.StatusConflict)
	pollDirectory(t, app, 2)
	rows, revision, err := app.registryAPI.cfg.Store.ListNodes(t.Context())
	if err != nil || revision != 2 || len(rows) != 1 || rows[0].Incarnation != row.Incarnation || rows[0].Address != row.Address ||
		rows[0].Labels["zone"] != "east" || !slices.Equal(rows[0].Taints, cfg.NodeTaints[row.NodeID]) {
		t.Fatalf("registry update did not preserve ownership or atomically change scheduling policy: %+v %d %v", rows, revision, err)
	}

	// A same-owner fence does not prove authority to republish its policy.
	fenced, err := app.registryAPI.cfg.Store.FenceNodeIncarnation(t.Context(), row.NodeID, row.Incarnation)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeLabels[row.NodeID] = nil // explicit clear
	f.request(f.admin, http.MethodPost, onlineConfigPath, onlineConfigBody(t, cfg, fenced.Revision), nil, http.StatusConflict)
	rows, revision, err = app.registryAPI.cfg.Store.ListNodes(t.Context())
	if err != nil || revision != fenced.Revision || len(rows) != 1 || rows[0].Labels["zone"] != "east" || rows[0].FencedIncarnation != row.Incarnation {
		t.Fatalf("rejected fenced publication changed registry row: %+v %d %v", rows, revision, err)
	}
	cfg.NodeLabels["second-node"] = nil
	if _, err = NewOnlineConfigurationRequest(cfg, revision); err == nil {
		t.Fatal("one expected revision cannot guard two registry rows")
	}
}

func TestJoinConfigurationControllerRingPreservesSavedIdentity(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	cfg := f.app.cfg
	old := cfg.ControllerIdentity
	cfg.ControllerIdentity = "controller-next"
	cfg.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: cfg.ControllerIdentity}, {CommonName: old}}
	join := func(c Config) (*Server, error) {
		s := &Server{sandboxGateway: &sandboxGateway{cfg: c}, policy: f.app.policy}
		return s, s.joinDirectory(t.Context())
	}
	if s, err := join(cfg); err != nil || s.policyPublication.Configuration.ControllerIdentity != old {
		t.Fatalf("controller identity ring did not join saved custody: %v", err)
	}
	cfg.ControllerIdentities = cfg.ControllerIdentities[:1]
	if _, err := join(cfg); !errors.Is(err, store.ErrConfigurationConflict) {
		t.Fatalf("unrelated controller identity joined saved custody: %v", err)
	}
}

func TestOnlineStaticConfigReconciliationDoesNotAcceptUnpublishedLimit(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	targets, rows, publication := policyReconcilerSnapshot(t, f)
	rows[0].Config.MaxInstances++
	rows[0].Desired.Policy.MaxInstances++
	rows[0].Desired.Policy.Version++
	f.app.router.reconcilePolicyViews(targets, rows, publication)
	f.app.router.mu.RLock()
	defer f.app.router.mu.RUnlock()
	if n := targets[0].node; !n.policyDirectoryInvalid || n.config.MaxInstances != targets[0].config.MaxInstances {
		t.Fatal("unpublished capacity drift was treated as an authorized online publication")
	}
}
