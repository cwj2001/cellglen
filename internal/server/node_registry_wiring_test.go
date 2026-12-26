package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

func registryControllerConfig(t *testing.T, ca *controllerCA) Config {
	t.Helper()
	files := ca.identity(t, "controller")
	return privatePublicationConfig(t, Config{Listen: "127.0.0.1:0", TLS: &files, ClusterID: "test", ControllerIdentity: "controller",
		APIKeySHA256: fmtHash("test-key"), NodeRegistry: &NodeRegistryConfig{Enabled: true, PollIntervalSeconds: 1}, NodeLeaseSeconds: 3,
		ManagementBodyTimeoutSeconds: 2, TemplateID: "test", DefaultStorageMode: "none", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, MaxInstances: 1,
		Worker: worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 5}})
}

// Use a real pinned client and node journal, substituting only the VM engine.
func registryAgent(t *testing.T, ca *controllerCA, id string) (registerNodeRequest, *worker.NodeResources) {
	t.Helper()
	cfg, engine := newJournalHTTPNode(t, "test", 5)
	cfg.ID = id
	cfg.PortMin, cfg.PortMax = 42000, 42000
	cfg.Listen, cfg.ControlPlaneURL, cfg.ControllerIdentity = "127.0.0.1:0", "https://127.0.0.1:1", "controller"
	cfg.TLS = ca.identity(t, cfg.ID)
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	agent, err := nodeagent.New(cfg, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Close() })
	endpoint := httptest.NewUnstartedServer(agent.Handler())
	endpoint.TLS, err = nodeagent.ServerTLS(cfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	requireControllerResourceReady(t, resources, cfg.Worker)
	return registerNodeRequest{NodeID: cfg.ID, Identity: cfg.ID, Incarnation: agent.Incarnation(), Address: endpoint.URL, Labels: map[string]string{"zone": "west"}}, resources
}

func serveRegistryController(t *testing.T, app *Server, resources *worker.NodeResources) *controllerHTTPFixture {
	t.Helper()
	tc, err := app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(app)
	srv.TLS = tc
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &controllerHTTPFixture{t: t, app: app, server: srv, public: srv.Client(), key: "test-key", resources: resources,
		admin: controllerHTTPClient(t, *app.cfg.TLS, app.cfg.ControllerIdentity)}
}

func registerExecutionNode(t *testing.T, f *controllerHTTPFixture, row registerNodeRequest) {
	t.Helper()
	data, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusCreated
	if row.ExpectedRevision != 0 {
		status = http.StatusOK
	}
	f.request(f.admin, "POST", "/internal/nodes/register", string(data), nil, status)
}

func pollDirectory(t *testing.T, s *Server, revision uint64) {
	t.Helper()
	if _, err := s.directory.PollOnce(t.Context()); err != nil || s.directory.AppliedRevision() != revision {
		t.Fatalf("applied revision %d, want %d: %v", s.directory.AppliedRevision(), revision, err)
	}
}

// A directory revision installs routes without waiting on any node's Info.
func awaitRegisteredLease(t *testing.T, f *controllerHTTPFixture, id string) core.Node {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range observerAdminNodes(t, f) {
			if n.ID == id && n.LeaseFresh {
				return n
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("registered owner %s did not authenticate", id)
	return core.Node{}
}

func TestRegistryRefreshExecution(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	cfg.PlacementProfile = "capacity-v1"
	path := filepath.Join(t.TempDir(), "events.jsonl")
	cfg.EventSink = &EventSinkConfig{JSONLPath: path, MaxBytes: 1, MaxBackups: 1}
	row, resources := registryAgent(t, ca, "node-a")
	replacement, _ := registryAgent(t, ca, "node-a")
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	f := serveRegistryController(t, app, resources)
	f.request(f.public, "GET", "/internal/nodes/registry", "", nil, 403)
	f.request(f.admin, "POST", "/internal/nodes/register", registryTestBody+`{}`, nil, 400)
	registerExecutionNode(t, f, row)
	// Exercise the actual background refresh and subsequent lease renewal.
	f.heartbeats = []core.NodeHeartbeat{{Incarnation: row.Incarnation}}
	deadline := time.Now().Add(5 * time.Second)
	for app.directory.AppliedRevision() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("registration never reached the running controller")
		}
		time.Sleep(10 * time.Millisecond)
	}
	first := awaitObserverFresh(t, f, observerAdminNode(t, f).LastHeartbeat)
	node := app.router.nodes()[0]
	if first.ID != row.NodeID || first.Address != row.Address || !first.LeaseFresh {
		t.Fatalf("registered node not observed: %+v", first)
	}
	create := func(zone string, status int) map[string]any {
		t.Helper()
		return f.request(f.public, "POST", "/v2/sandboxes", `{"nodeSelector":{"matchLabels":{"zone":"`+zone+`"}}}`, nil, status)
	}
	id := create("west", 201)["sandboxID"].(string)
	if got, err := app.router.resolve(id); err != nil || got != node {
		t.Fatalf("wrong owner for created sandbox: %v", err)
	}
	f.request(f.admin, "PUT", "/internal/nodes/node-a/labels", `{"expectedRevision":1,"labels":{"zone":"east"}}`, nil, 200)
	pollDirectory(t, app, 2)
	create("west", 503)
	scores, err := app.placementLabels("test", &LabelSelector{MatchLabels: map[string]string{"zone": "east"}}, nil, nil, false, nil)
	if _, ok := scores[node]; err != nil || !ok {
		t.Fatalf("relabel lost active owner: %v", err)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	replacement.ExpectedRevision = 2
	registerExecutionNode(t, f, replacement)
	pollDirectory(t, app, 3)
	if _, err := app.router.resolve(id); !errors.Is(err, nodeagent.ErrNotFound) || node.routeCtx.Err() == nil {
		t.Fatal("replacement retained the old incarnation's route")
	}
	current := awaitRegisteredLease(t, f, replacement.NodeID)
	if current.Incarnation != replacement.Incarnation || current.Address != replacement.Address || !current.LeaseFresh {
		t.Fatalf("replacement did not authenticate: %+v", current)
	}
	replacement.Identity, replacement.ExpectedRevision = "wrong-role", 3
	invalid, err := json.Marshal(replacement)
	if err != nil {
		t.Fatal(err)
	}
	f.request(f.admin, "POST", "/internal/nodes/register", string(invalid), nil, 400)
	pollDirectory(t, app, 3)
	if _, err := app.router.candidateFor(t.Context(), "test"); err != nil {
		t.Fatal(err)
	}
	f.request(f.admin, "DELETE", "/internal/nodes/node-a?expectedRevision=3&force=true", "", nil, 204)
	pollDirectory(t, app, 4)
	if _, err := app.router.candidateFor(t.Context(), "test"); err == nil || len(observerAdminNodes(t, f)) != 0 {
		t.Fatal("removed node remained selectable")
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-app.directory.done:
	default:
		t.Fatal("Close did not join the registry watcher")
	}
	for file, kind := range map[string]observability.EventType{path + ".1": observability.EventSandboxCreated, path: observability.EventSandboxDeleted} {
		data, err := os.ReadFile(file)
		var event observability.RuntimeEvent
		if err != nil || json.Unmarshal(data, &event) != nil || event.Type != kind || event.SandboxID != id || event.NodeID != row.NodeID {
			t.Fatalf("missing rotated %s event: %s, %v", kind, data, err)
		}
	}
}

func TestRegistryActiveDrain(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	cfg.NodeRegistry.PollIntervalSeconds = 3600
	row, resources := registryAgent(t, ca, "node-a")
	peer, _ := registryAgent(t, ca, "node-b")
	peer.Labels["zone"] = "east"
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	f := serveRegistryController(t, app, resources)
	registerExecutionNode(t, f, row)
	registerExecutionNode(t, f, peer)
	pollDirectory(t, app, 2)
	awaitRegisteredLease(t, f, row.NodeID)
	awaitRegisteredLease(t, f, peer.NodeID)
	f.request(f.public, "POST", "/v2/nodes/node-a/drain", `{"maxUnavailable":1}`, nil, 200)
	pollDirectory(t, app, 3)
	nodes := observerAdminNodes(t, f)
	if !slices.ContainsFunc(nodes, func(n core.Node) bool { return n.ID == row.NodeID && n.State == core.NodeDraining }) {
		t.Fatal("registry refresh lost the drain")
	}
	f.request(f.public, "POST", "/v2/nodes/node-b/drain", `{"maxUnavailable":1}`, nil, 409)
	f.request(f.public, "POST", "/v2/nodes/node-a/drain", `{"maxUnavailable":1}`, nil, 200)
	snapshot, ok := app.directory.Snapshot()
	if !ok || len(snapshot.FencedIncarnations) != 0 {
		t.Fatal("active drain incorrectly granted failover authority")
	}
	pollDirectory(t, app, 3)

	f.heartbeats = []core.NodeHeartbeat{{ID: row.NodeID, Incarnation: row.Incarnation}}
	const ready = "/v2/nodes/node-a/ready"
	const create = `{"nodeSelector":{"matchLabels":{"zone":"west"}}}`
	f.request(f.public, "POST", ready, `{}`, map[string]string{"X-API-KEY": "wrong"}, 401)
	f.request(f.public, "POST", ready, `{"expectedRevision":0}`, nil, 400)
	f.request(f.public, "POST", ready, `{"expectedRevision":99}`, nil, 409)
	f.request(f.public, "POST", "/v2/sandboxes", create, nil, 503)
	for index, level := range []string{"resident", "hibernate"} {
		before := readDesiredNodePolicy(t, f)
		if index == 0 {
			f.request(f.public, "POST", ready, `{}`, nil, 200)
		} else {
			f.state(0, "ready")
		}
		pollDirectory(t, app, uint64(4+2*index))
		after := readDesiredNodePolicy(t, f)
		if before.State != "draining" || after.State != "ready" || after.Revision != before.Revision+1 {
			t.Fatalf("registry ready: before=%+v after=%+v", before, after)
		}
		f.request(f.admin, "POST", "/internal/nodes/node-a/ready", nodePolicyRequestBody(before), nil, 409)
		id := f.request(f.public, "POST", "/v2/sandboxes", create, nil, 201)["sandboxID"].(string)
		f.request(f.public, "POST", "/v1/sandboxes/"+id+"/suspend", `{"level":"`+level+`","operationID":"before-drain"}`, nil, 200)
		result := f.request(f.public, "POST", "/v2/nodes/node-a/drain", `{"maxUnavailable":1}`, nil, 200)
		if result["status"] != "completed" || result["terminated"] != float64(1) || result["remaining"] != float64(0) {
			t.Fatalf("non-portable %s drain: %v", level, result)
		}
		f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 404)
	}
	var uncordoned int
	for _, ev := range app.day2.cfg.Events.List(0, 0, row.NodeID) {
		if ev.Kind == observability.EventNodeUncordoned {
			uncordoned++
		}
	}
	if uncordoned != 2 {
		t.Fatalf("got %d uncordon events, want one per ready transition", uncordoned)
	}
}

func TestRegistryRefreshPreservesDrainAndFence(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	n.registered, n.draining = true, true
	d.updateEligible(n)
	s := &Server{sandboxGateway: &sandboxGateway{router: d}}
	row := RegisteredNode{NodeID: n.config.ID, Identity: n.config.ID, Incarnation: n.info.Owner.Incarnation}
	poll := func(rev uint64) {
		t.Helper()
		row.UpdatedAt = time.Now().Add(time.Duration(rev) * time.Second)
		if err := s.applyNodeDirectory(t.Context(), buildNodeDirectory([]RegisteredNode{row}, rev)); err != nil {
			t.Fatal(err)
		}
		if ready := d.readiness(); !ready.Ready || ready.Admitting || ready.EligibleNodes != 0 {
			t.Fatalf("blocked owner counted as admitting: %+v", ready)
		}
		if _, err := d.candidate(t.Context()); err == nil {
			t.Fatal("blocked owner accepted placement")
		}
		if _, _, err := d.capacityCandidate(t.Context(), &capacityRequest{templateID: "test", storage: placementStorage{Mode: "none"}}); err == nil {
			t.Fatal("blocked owner accepted capacity placement")
		}
	}
	poll(1)
	if !n.draining || !n.registryFencedAt.IsZero() {
		t.Fatal("directory refresh changed an operator drain")
	}
	row.FencedIncarnation = row.Incarnation
	poll(2)
	fenceTime := row.UpdatedAt
	n.draining = false // A subsequent policy ready must not undo the fence.
	d.updateEligible(n)
	row.Labels = map[string]string{"zone": "east"}
	poll(3)
	if n.draining || !n.registryFencedAt.Equal(fenceTime) {
		t.Fatal("relabel changed the original fence time or recreated a drain")
	}
	id, err := core.NewExecutionID(n.info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	if owner, err := d.resolve(id); err != nil || owner != n {
		t.Fatal("fencing removed the existing sandbox route")
	}
}

func TestRegistryTaintsRefresh(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	row, resources := registryAgent(t, ca, "node-a")
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	f := serveRegistryController(t, app, resources)
	row.Taints = []NodeTaint{{Key: "pool", Value: "gpu", Effect: TaintEffectNoSchedule}}
	registerExecutionNode(t, f, row)
	pollDirectory(t, app, 1)
	awaitRegisteredLease(t, f, row.NodeID)
	snapshot, ok := app.directory.Snapshot()
	if !ok || !slices.Equal(snapshot.NodeTaints[row.NodeID], row.Taints) {
		t.Fatalf("missing directory taints: %+v", snapshot.NodeTaints)
	}
	snapshot.NodeTaints[row.NodeID][0].Value = "cpu"
	f.create(503)
	f.request(f.public, "POST", "/v2/sandboxes", `{"tolerations":[{"key":"pool","value":"cpu"}]}`, nil, 503)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"tolerations":[{"key":"pool","value":"gpu"}]}`, nil, 201)
	f.request(f.public, "DELETE", "/sandboxes/"+created["sandboxID"].(string), "", nil, 204)

	f.request(f.admin, "PUT", "/internal/nodes/node-a/taints", `{"expectedRevision":1,"taints":[]}`, nil, 200)
	pollDirectory(t, app, 2)
	f.create(201)
}

func TestRegistryPostgresServerRefreshAndStaticPrecedence(t *testing.T) {
	pg := testpg.New(t)
	base := newControllerHTTPFixture(t)
	base.request(base.admin, "GET", "/internal/nodes/registry", "", nil, 404)
	cfg := base.app.cfg
	cfg.PostgresDSNFile, cfg.PostgresSchema, cfg.DataDir = pg.DSNFile, pg.Schema, pg.DataDir
	cfg.NodeRegistry = &NodeRegistryConfig{Enabled: true, PollIntervalSeconds: 3600}
	cfg.NodeLabels = map[string]map[string]string{"node-a": {"zone": "static"}}
	cfg.NodeTaints = map[string][]NodeTaint{"node-a": {{Key: "static", Effect: TaintEffectNoSchedule}}}
	cfg.APIKeySHA256 = fmtHash("test-key")
	cfg.Nodes = cfg.Nodes[:1]
	if _, err := PublishConfiguration(t.Context(), cfg, 0); err != nil {
		t.Fatal(err)
	}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	f := serveRegistryController(t, a, base.resources)
	peer := policyReconcilerPeer(t, f, cfg.NodeLeaseSeconds)
	b := peer.app
	static := b.router.nodes()[0]
	f.request(base.nodeClients[0], "POST", "/internal/nodes/register", registryTestBody, nil, 403)
	registerExecutionNode(t, f, registerNodeRequest{NodeID: "node-b", Identity: "node-b", Address: base.nodes[1].URL, Incarnation: base.heartbeats[1].Incarnation, Labels: map[string]string{"zone": "dynamic"}})
	pollDirectory(t, b, 1)
	awaitRegisteredLease(t, peer, "node-b")
	if err := b.reconcilePoliciesOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	body := `{"nodeSelector":{"matchLabels":{"zone":"dynamic"}},"envVars":{"PRIVATE":"retained"}}`
	id := peer.request(peer.public, "POST", "/sandboxes", body, nil, 201)["sandboxID"].(string)
	if owner, err := b.router.resolve(id); err != nil || owner.config.ID != "node-b" {
		t.Fatalf("peer failed to route to registered owner: %v", err)
	}
	peer.request(peer.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	registerExecutionNode(t, f, registerNodeRequest{NodeID: "node-a", Identity: "node-a", Address: "https://collision.example",
		Incarnation: static.info.Owner.Incarnation, Labels: map[string]string{"zone": "wrong"},
		Taints: []NodeTaint{{Key: "dynamic", Effect: TaintEffectNoSchedule}}})
	f.request(f.admin, "POST", "/internal/nodes/node-a/fence", `{"incarnation":"`+static.info.Owner.Incarnation+`"}`, nil, 200)
	pollDirectory(t, b, 3)
	scores, err := b.placementLabels("test", &LabelSelector{MatchLabels: map[string]string{"zone": "static"}}, nil, nil, false, nil)
	b.router.mu.RLock()
	draining := static.draining
	b.router.mu.RUnlock()
	if _, ok := scores[static]; err != nil || !ok || len(scores) != 1 || draining {
		t.Fatalf("registration overrode static placement or fence: %v", err)
	}
	const onStatic = `{"nodeSelector":{"matchLabels":{"zone":"static"}},"envVars":{"PRIVATE":"retained"}`
	peer.request(peer.public, "POST", "/sandboxes", onStatic+`}`, nil, 503)
	created := peer.request(peer.public, "POST", "/sandboxes", onStatic+`,"tolerations":[{"key":"static"}]}`, nil, 201)
	peer.request(peer.public, "DELETE", "/sandboxes/"+created["sandboxID"].(string), "", nil, 204)
	peer.request(peer.admin, "DELETE", "/internal/nodes/node-b?expectedRevision=1&force=true", "", nil, 204)
	peer.request(peer.admin, "DELETE", "/internal/nodes/node-a?expectedRevision=3", "", nil, 204)
	pollDirectory(t, b, 5)
	pollDirectory(t, a, 5)
	if nodes := b.router.nodes(); len(nodes) != 1 || nodes[0] != static || len(observerAdminNodes(t, f)) != 1 {
		t.Fatal("deletion affected the static owner or retained the dynamic owner")
	}
}

func TestRegistryFenceCommitsRelocation(t *testing.T) {
	ctx := t.Context()
	cfg := registryControllerConfig(t, newControllerCA(t))
	now := time.Now().Add(time.Hour)
	cfg.NodeFailover = &NodeFailoverConfig{DeadNodeGracePeriod: time.Second, Now: func() time.Time { return now }}
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	receipt := checkpointtest.Publish(t, store, "pinned", []byte("checkpoint"), nil)
	events := &sandboxEventBackend{}
	d := configurationRouter(cfg)
	s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: d, checkpoints: store, eventSink: observability.NewAsyncEventSink(events, observability.AsyncSinkOptions{})}}
	t.Cleanup(func() { s.closeEventSink() })
	target := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted), lostRestoreACK: true}
	if err := d.install(checkpointHTTPNode("target", target)); err != nil {
		t.Fatal(err)
	}
	if err := s.configureNodeRegistry(ctx); err != nil {
		t.Fatal(err)
	}
	s.failover, err = s.newNodeFailover(ctx, *cfg.NodeFailover)
	if err != nil {
		t.Fatal(err)
	}
	s.handler = s.routes()
	f := serveRegistryController(t, s, nil)
	offline := httptest.NewTLSServer(http.NotFoundHandler())
	offline.Close()
	registerExecutionNode(t, f, registerNodeRequest{NodeID: "source", Identity: "source", Address: offline.URL, Incarnation: "boot-1", Labels: map[string]string{"zone": "east"}})
	pollDirectory(t, s, 1)
	source, err := d.checkpointReceiver("source")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { source.service.Close() })
	id, err := core.NewExecutionID(source.info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutPin(ctx, checkpointstore.Pin{Version: 1, SandboxID: id, NodeID: "source", CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, PinnedAt: now.UTC()}); err != nil {
		t.Fatal(err)
	}
	f.request(f.admin, "POST", "/internal/nodes/source/fence", `{"incarnation":"old"}`, nil, 409)
	reconcileFailover(t, s.failover)
	if target.contacts != 0 {
		t.Fatal("stale fence authorized a restore")
	}
	f.request(f.admin, "PUT", "/internal/nodes/source/labels", `{"expectedRevision":1,"labels":{"zone":"west"}}`, nil, 200)
	f.request(f.admin, "POST", "/internal/nodes/source/fence", `{"incarnation":"boot-1"}`, nil, 200)
	pollDirectory(t, s, 3)
	health, err := s.failover.cfg.Observer.ObserveNodes(ctx)
	if err != nil || !slices.ContainsFunc(health, func(n ObservedNodeHealth) bool { return n.NodeID == "source" && n.Labels["zone"] == "west" && n.Fenced }) {
		t.Fatalf("missing registry health: %+v, %v", health, err)
	}
	if err := s.failover.ReconcileOnce(ctx); err == nil || target.creates != 1 {
		t.Fatalf("fenced source did not attempt restore with lost ACK: %v", err)
	}
	now = now.Add(time.Second)
	reconcileFailover(t, s.failover)
	pins, err := store.ListPins(ctx, receipt.ID)
	if err != nil || len(pins) != 1 || pins[0].NodeID != "target" || pins[0].SandboxID == id {
		t.Fatalf("wrong final pins: %+v, %v", pins, err)
	}
	if err := s.closeEventSink(); err != nil {
		t.Fatal(err)
	}
	if len(events.events) != 1 || events.events[0].Type != EventSandboxRelocated || events.events[0].SandboxID != id+"->"+pins[0].SandboxID || events.events[0].NodeID != "source->target" {
		t.Fatalf("expected one committed relocation: %+v", events.events)
	}
}

type gatewayDirectoryRecorder struct {
	nodes []datagateway.Node
	err   error
}

func (g *gatewayDirectoryRecorder) SetNodes(nodes []datagateway.Node) error {
	g.nodes = nodes
	return g.err
}

func TestGatewayDirectoryUpdater(t *testing.T) {
	ctx := t.Context()
	store := NewInMemoryNodeRegistry()
	row, err := store.RegisterNode(ctx, registryTestNode("worker"))
	if err != nil {
		t.Fatal(err)
	}
	g := &gatewayDirectoryRecorder{err: errors.New("gateway rejected directory")}
	w, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{Store: store, OnUpdate: GatewayDirectoryUpdater(g)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.PollOnce(ctx); !errors.Is(err, g.err) {
		t.Fatalf("gateway error was lost: %v", err)
	}
	g.err = nil
	if changed, err := w.PollOnce(ctx); err != nil || !changed || !slices.Equal(g.nodes, []datagateway.Node{row.GatewayNode()}) {
		t.Fatalf("retry did not publish gateway nodes: %+v, %v", g.nodes, err)
	}
	if err := store.RemoveNode(ctx, row.NodeID, row.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := w.PollOnce(ctx); err != nil || len(g.nodes) != 0 {
		t.Fatalf("gateway retained removed endpoint: %+v, %v", g.nodes, err)
	}
}

func TestGatewayDirectoryPollRoutes(t *testing.T) {
	ctx := t.Context()
	ca := newControllerCA(t)
	row := registryTestNode("worker")
	id, err := core.NewExecutionID(core.ExecutionRouteTag(row.NodeID, row.Incarnation, "cluster"), false)
	if err != nil {
		t.Fatal(err)
	}
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifiedRole(r, "gateway") || r.URL.Path != "/v1/executions/"+id+"/health" ||
			r.Header.Get(nodeagent.HeaderNodeID) != row.NodeID || r.Header.Get(nodeagent.HeaderIncarnation) != row.Incarnation {
			t.Error("wrong gateway identity or owner")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	relay.TLS, err = nodeagent.ServerTLS(ca.identity(t, row.Identity))
	if err != nil {
		t.Fatal(err)
	}
	relay.StartTLS()
	defer relay.Close()
	row.Address = relay.URL
	public := ca.identity(t, "public")
	g, err := datagateway.New(datagateway.Config{
		Listen: "127.0.0.1:0", ClusterID: "cluster", GatewayIdentity: "gateway", TLS: ca.identity(t, "gateway"),
		PublicTLS: datagateway.PublicTLS{CertFile: public.CertFile, KeyFile: public.KeyFile},
		Nodes:     []datagateway.Node{registryTestNode("initial").GatewayNode()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	srv := httptest.NewServer(g)
	defer srv.Close()
	store := NewInMemoryNodeRegistry()
	watcher, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{Store: store, OnUpdate: GatewayDirectoryUpdater(g)})
	if err != nil {
		t.Fatal(err)
	}
	pollAndGet := func(want int) {
		t.Helper()
		if changed, err := watcher.PollOnce(ctx); err != nil || !changed {
			t.Fatalf("directory refresh: changed=%v, err=%v", changed, err)
		}
		req, err := http.NewRequestWithContext(ctx, "GET", srv.URL+"/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("E2b-Sandbox-Id", id)
		req.Header.Set("E2b-Sandbox-Port", "49983")
		req.Header.Set("X-Access-Token", strings.Repeat("t", 48))
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("gateway after revision %d: got %d, want %d", watcher.AppliedRevision(), resp.StatusCode, want)
		}
	}
	pollAndGet(401)
	registered, err := store.RegisterNode(ctx, row)
	if err != nil {
		t.Fatal(err)
	}
	pollAndGet(204)
	if err := store.RemoveNode(ctx, row.NodeID, registered.Revision); err != nil {
		t.Fatal(err)
	}
	pollAndGet(401)
}

func TestNodeRegistryConfig(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	for _, mutate := range []func(*Config){
		func(c *Config) { c.NodeRegistry = &NodeRegistryConfig{Enabled: true, PollIntervalSeconds: -1} },
		func(c *Config) { c.ControllerIdentity = "bad identity" },
		func(c *Config) { c.TLS = nil },
		func(c *Config) { c.ClusterID = "" },
	} {
		bad := cfg
		mutate(&bad)
		if _, err := NormalizeConfigFields(bad); err == nil || !strings.Contains(err.Error(), "nodeRegistry") {
			t.Fatalf("invalid registry config: %v", err)
		}
	}
	cfg.NodeRegistry = &NodeRegistryConfig{}
	cfg.ClusterID, cfg.ControllerIdentity, cfg.TLS, cfg.PortMin, cfg.PortMax = "", "", nil, 42000, 42000
	if _, err := NormalizeConfigFields(cfg); err != nil {
		t.Fatalf("disabled registry changed local defaults: %v", err)
	}
}
