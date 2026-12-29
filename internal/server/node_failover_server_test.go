package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestControllerFailoverLifecycle(t *testing.T) {
	const metrics = "/v1/diagnostics/failover/metrics"
	off := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	if off.app.failover != nil || off.app.failoverDone != nil {
		t.Fatal("default controller started node failover")
	}
	off.request(off.public, "GET", metrics, "", nil, 404)

	cluster := newFailoverTestCluster(1)
	entered := make(chan struct{})
	cluster.restore = func(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
		close(entered)
		<-ctx.Done()
		return RelocationResult{}, ctx.Err()
	}
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.NodeFailover = &NodeFailoverConfig{Observer: cluster, Relocator: cluster, Leases: cluster.leases}
	})
	awaitObserverEvent(t, entered)
	f.request(f.public, "GET", metrics, "", map[string]string{"X-API-KEY": "bad"}, 401)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", metrics, nil)
	r.Header.Set("X-API-KEY", f.key)
	f.app.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "cellglen_failover_relocations_attempted_total 1\n") {
		t.Fatalf("failover diagnostics: %d %s", w.Code, w.Body.String())
	}
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.app.failoverDone:
	default:
		t.Fatal("Close did not join failover")
	}
	cluster.requireLeasesFree(t)
}

func TestFailoverFreshRegistryFenceTripsPartitionBreaker(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	n.registryFencedAt = time.Now().Add(-time.Hour)
	a := &serverFailover{Server: &Server{sandboxGateway: &sandboxGateway{router: d, cfg: Config{NodeFailover: &NodeFailoverConfig{}}}}}
	health, err := a.ObserveNodes(t.Context())
	if err != nil || len(health) != 1 || !health[0].Healthy || !health[0].Fenced || health[0].Draining || health[0].AvailableSlots != 0 {
		t.Fatalf("fresh fence: %+v, %v", health, err)
	}
	f := newFailoverTestCluster(1)
	f.nodes = append(f.nodes, health[0])
	c := newTestFailoverController(t, f.config("ctrl"))
	reconcileFailover(t, c)
	if f.listings != 0 || c.Metrics().Snapshot().NodesDetectedDead != 1 {
		t.Fatal("fresh fence did not trip breaker or became a relocation source before lease expiry")
	}
	f.nodes[2].Fenced, f.nodes[2].FencedAt = false, time.Time{}
	reconcileFailover(t, c)
	if len(f.restores) != 1 {
		t.Fatal("relocation stayed blocked after partition cleared")
	}
}

func TestFailoverFencedCheckpointReplay(t *testing.T) {
	ctx := t.Context()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	receipt := checkpointtest.Publish(t, store, "pinned", []byte("checkpoint"), nil)
	d := newExecutionRouter(time.Minute)
	source := checkpointHTTPNode("source", &checkpointHTTPAuthority{unavailable: true})
	source.draining = true
	source.seen = time.Now().Add(-time.Hour)
	target := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted), lostRestoreACK: true}
	receiver := checkpointHTTPNode("target", target)
	for _, n := range []*executionNode{source, receiver} {
		if err := d.install(n); err != nil {
			t.Fatal(err)
		}
	}
	id, err := core.NewExecutionID(source.info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	pin := checkpointstore.Pin{Version: 1, SandboxID: id, NodeID: source.config.ID, CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, PinnedAt: time.Now().UTC()}
	if err := store.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	cfg := &NodeFailoverConfig{Now: func() time.Time { return now }, DeadNodeGracePeriod: time.Second, FencedIncarnations: map[string]string{"source": "old-incarnation"}}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: Config{DefaultTimeoutSeconds: 60, NodeFailover: cfg}, router: d, checkpoints: store}}
	s.failover, err = s.newNodeFailover(ctx, *cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := s.failover
	reconcileFailover(t, c)
	now = now.Add(time.Hour)
	reconcileFailover(t, c)
	if target.contacts != 0 || c.Metrics().Snapshot().NodesDetectedDead != 0 {
		t.Fatal("expired heartbeat, drain and stale fence triggered relocation")
	}
	cfg.FencedIncarnations["source"] = source.info.Owner.Incarnation
	reconcileFailover(t, c)
	if target.contacts != 0 {
		t.Fatal("heartbeat age substituted for fence grace")
	}
	now = now.Add(time.Second)
	if err := c.ReconcileOnce(ctx); err == nil || target.creates != 1 {
		t.Fatalf("lost restore ACK: creates=%d err=%v", target.creates, err)
	}
	// The original receiver is now full. An ambiguous result must replay on
	// that receiver rather than starting a second sandbox on a free node.
	receiver.heartbeat.ActiveInstances = receiver.config.MaxInstances
	other := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted)}
	if err := d.install(checkpointHTTPNode("other", other)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	reconcileFailover(t, c)
	reconcileFailover(t, c)
	pins, err := store.ListPins(ctx, receipt.ID)
	if err != nil || len(pins) != 1 || pins[0].NodeID != "target" || pins[0].ManifestSHA256 != receipt.ManifestSHA256 || pins[0].SandboxID == id {
		t.Fatalf("wrong final pins: %+v, %v", pins, err)
	}
	if target.creates != 1 || target.contacts != 2 || other.contacts != 0 || c.Metrics().Snapshot().RelocationsSucceeded != 1 {
		t.Fatalf("restore replay: creates=%d contacts=%d other=%d metrics=%+v", target.creates, target.contacts, other.contacts, c.Metrics().Snapshot())
	}
	if !target.accepted[pins[0].SandboxID].request.AdoptCheckpointPin {
		t.Fatal("replacement restore left the receiver without responsibility for its pin")
	}
	stale := FailoverSandbox{SourceNodeID: "source", SandboxID: id, PinnedCheckpointID: receipt.ID, PinnedManifestSHA256: receipt.ManifestSHA256, PinnedManifestVersion: receipt.Version}
	if err := c.cfg.Relocator.VerifyPinnedCheckpoint(ctx, stale); !errors.Is(err, ErrUnpinnedCheckpoint) {
		t.Fatalf("stale listing authorized after pin transfer: %v", err)
	}
}

type recoveryFixture struct {
	a      *serverFailover
	source *executionNode
	target *checkpointHTTPAuthority
	id     string
}

func newRecoveryFixture(t *testing.T, store *checkpointstore.Store) recoveryFixture {
	t.Helper()
	return recoveryOnNodes(t, store, "source", "target")
}

func recoveryOnNodes(t *testing.T, store *checkpointstore.Store, from, to string) recoveryFixture {
	t.Helper()
	router := newExecutionRouter(time.Minute)
	source := checkpointHTTPNode(from, &checkpointHTTPAuthority{unavailable: true})
	source.seen = time.Time{}
	source.registryFencedAt = time.Now().Add(-time.Hour)
	target := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted)}
	for _, n := range []*executionNode{source, checkpointHTTPNode(to, target)} {
		if err := router.install(n); err != nil {
			t.Fatal(err)
		}
	}
	id, err := core.NewExecutionID(source.info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &NodeFailoverConfig{}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: Config{DefaultTimeoutSeconds: 60, NodeFailover: cfg}, router: router, checkpoints: store}}
	s.failover, err = s.newNodeFailover(t.Context(), *cfg)
	if err != nil {
		t.Fatal(err)
	}
	return recoveryFixture{s.failover.cfg.Observer.(*serverFailover), source, target, id}
}

func (f recoveryFixture) pin(t *testing.T, r checkpointstore.Receipt, when time.Time) {
	t.Helper()
	err := f.a.checkpoints.PutPin(t.Context(), checkpointstore.Pin{Version: 1, SandboxID: f.id, NodeID: f.source.config.ID,
		CheckpointID: r.ID, ManifestSHA256: r.ManifestSHA256, PinnedAt: when})
	if err != nil {
		t.Fatal(err)
	}
}

func (f recoveryFixture) publish(t *testing.T, base checkpointstore.Receipt, id string, modify func(*checkpointstore.ForkSpec)) checkpointstore.Receipt {
	t.Helper()
	_, spec, err := f.a.checkpoints.InspectFork(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	spec.SourceID = f.id
	spec.Origin = f.source.info.Owner
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	spec.Version, spec.Egress, spec.GuestPorts = 4, &policy, []int{core.EnvdPort}
	spec.WorkspaceLeases = checkpointstore.WorkspaceFree
	if modify != nil {
		modify(&spec)
	}
	path := filepath.Join(t.TempDir(), "archive")
	if err := checkpointtest.WriteArchive(t.Context(), path, []byte(`{"capture":"fixture"}`), []byte(id), false); err != nil {
		t.Fatal(err)
	}
	r, err := f.a.checkpoints.Publish(t.Context(), id, path, spec)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFailoverRequiresCapturedPlacement(t *testing.T) {
	ctx := t.Context()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoveryFixture(t, store)
	base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
	head := f.publish(t, base, "gpu", func(spec *checkpointstore.ForkSpec) {
		spec.RequiredLabels = map[string]string{"gpu": "a100"}
		spec.RequiredExpressions = []core.LabelRequirement{{Key: "pool", Operator: LabelOpNotIn, Values: []string{"spot"}}}
		spec.Metadata = map[string]string{"requiredLabels": "{}"}
	})
	f.pin(t, head, time.Now().UTC())
	list, err := f.a.ListNodeSandboxes(ctx, "source")
	if err != nil || len(list) != 1 || list[0].RequiredLabels["gpu"] != "a100" {
		t.Fatalf("discover constrained source: %+v, %v", list, err)
	}
	sb := list[0]
	target := ObservedNodeHealth{NodeID: "target", Healthy: true, AvailableSlots: 1, Templates: []string{sb.TemplateID}}
	for _, labels := range []map[string]string{nil, {"gpu": "other"}, {"gpu": "a100", "pool": "spot"}} {
		target.Labels = labels
		if _, err := f.a.SelectTarget(ctx, sb, []ObservedNodeHealth{target}); !errors.Is(err, ErrNoHealthyTarget) {
			t.Fatalf("selected incompatible node %v: %v", labels, err)
		}
	}
	target.Labels = map[string]string{"gpu": "a100"}
	if _, err := f.a.SelectTarget(ctx, sb, []ObservedNodeHealth{target}); err != nil {
		t.Fatal(err)
	}
	weakened := sb
	weakened.RequiredLabels = nil
	if err := f.a.VerifyPinnedCheckpoint(ctx, weakened); !errors.Is(err, checkpointstore.ErrConflict) {
		t.Fatalf("accepted weakened recovery proof: %v", err)
	}
	sb.PendingReplacementID, err = replacementID(f.a.router.byID["target"].info.RouteTag, sb.SandboxID, head.ManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	target.Labels = nil
	if _, err := f.a.SelectTarget(ctx, sb, []ObservedNodeHealth{target}); !errors.Is(err, ErrNoHealthyTarget) {
		t.Fatalf("replayed at relabelled receiver: %v", err)
	}
}

func TestFailoverRestoreConcurrentRegistryLabels(t *testing.T) {
	ctx := t.Context()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoveryFixture(t, store)
	base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
	head := f.publish(t, base, "placed", func(spec *checkpointstore.ForkSpec) {
		spec.RequiredLabels = map[string]string{"gpu": "a100"}
	})
	f.pin(t, head, time.Now().UTC())
	sandboxes, err := f.a.ListNodeSandboxes(ctx, "source")
	if err != nil || len(sandboxes) != 1 {
		t.Fatalf("discover constrained source: %v", err)
	}
	lease, acquired, err := f.a.failover.cfg.Leases.TryAcquireRelocationLease(ctx, f.id, "source", "controller", time.Minute)
	if err != nil || !acquired {
		t.Fatalf("acquire lease: %v", err)
	}
	defer f.a.failover.cfg.Leases.ReleaseRelocationLease(ctx, lease)
	req := RelocationRestoreRequest{Sandbox: sandboxes[0], TargetNodeID: "target", Lease: lease}
	n := f.a.router.byID[req.TargetNodeID]
	n.registered = true
	publish := func(rev uint64, gpu string) error {
		row := RegisteredNode{NodeID: n.config.ID, Identity: n.config.ID, Address: n.config.Address,
			Incarnation: n.info.Owner.Incarnation, Labels: map[string]string{"gpu": gpu}}
		return f.a.applyNodeDirectory(ctx, buildNodeDirectory([]RegisteredNode{row}, rev))
	}

	// Both revisions must veto relocation, even under a valid lease. Publish
	// through the real directory writer while the effect check reads labels.
	var wg sync.WaitGroup
	wg.Go(func() {
		for rev := range uint64(128) {
			if err := publish(rev+1, []string{"h100", "v100"}[rev%2]); err != nil {
				t.Errorf("publish labels: %v", err)
				return
			}
		}
	})
	for range 128 {
		if _, err := f.a.RestoreSandbox(ctx, req); !errors.Is(err, ErrNoHealthyTarget) {
			t.Errorf("incompatible receiver was not refused: %v", err)
			break
		}
	}
	wg.Wait()
	if f.target.contacts != 0 {
		t.Fatal("restore reached an incompatible receiver")
	}
	if err := publish(129, "a100"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.RestoreSandbox(ctx, req); err != nil || f.target.creates != 1 {
		t.Fatalf("compatible receiver did not accept restore: %v", err)
	}
}

func TestFailoverAuthoritativeHead(t *testing.T) {
	for _, kind := range []string{"ancestor", "adopted", "siblings", "independent"} {
		t.Run(kind, func(t *testing.T) {
			var mu sync.Mutex
			objects := make(map[string][]byte)
			var scans []string
			cfg := checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if q := r.URL.Query(); q.Get("list-type") == "2" {
					scans = append(scans, q.Get("prefix"))
				}
				checkpointtest.ServeObjects(w, r, objects)
			}))
			store, err := checkpointstore.Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			f := newRecoveryFixture(t, store)
			base := checkpointtest.Publish(t, store, "z-base", []byte("base"), nil)
			desc, err := store.Inspect(t.Context(), base)
			if err != nil {
				t.Fatal(err)
			}
			parent := &checkpointstore.ParentRef{CheckpointID: base.ID, BaseArchiveSHA256: desc.ArchiveSHA256, BaseArchiveBytes: desc.ArchiveBytes}
			now := time.Now().UTC()
			var head checkpointstore.Receipt
			switch kind {
			case "ancestor", "siblings":
				// Neither lexical order nor a newer clock on the ancestor
				// may win over a verified parent link.
				head = checkpointtest.Publish(t, store, "a-child", []byte("child"), parent)
				f.pin(t, base, now.Add(time.Hour))
				if kind == "siblings" {
					sibling := checkpointtest.Publish(t, store, "sibling", []byte("sibling"), parent)
					f.pin(t, sibling, now.Add(2*time.Hour))
				}
			case "adopted":
				// A prior failover retained the import; a later full
				// hibernation has no incremental parent link to it.
				_, spec, err := store.InspectFork(t.Context(), base)
				if err != nil {
					t.Fatal(err)
				}
				f.id, err = replacementID(f.a.router.byID["source"].info.RouteTag, spec.SourceID, base.ManifestSHA256)
				if err != nil {
					t.Fatal(err)
				}
				f.pin(t, base, now.Add(-time.Hour))
				head = f.publish(t, base, "new-capture", nil)
			case "independent":
				f.pin(t, base, now.Add(-time.Hour))
				head = checkpointtest.Publish(t, store, "unrelated", []byte("unrelated"), nil)
			}
			f.pin(t, head, now)
			list, err := f.a.ListNodeSandboxes(t.Context(), "source")
			mu.Lock()
			if len(scans) != 1 || scans[0] != cfg.Prefix+"/v1/pins/" {
				t.Errorf("discovery scans = %v", scans)
			}
			mu.Unlock()
			if kind == "siblings" || kind == "independent" {
				if !errors.Is(err, ErrAmbiguousRecoveryHead) || len(list) != 0 {
					t.Fatalf("split heads: %+v, %v", list, err)
				}
				if err := f.a.failover.ReconcileOnce(t.Context()); !errors.Is(err, ErrAmbiguousRecoveryHead) || f.target.contacts != 0 {
					t.Fatalf("ambiguous relocation: contacts=%d, %v", f.target.contacts, err)
				}
				return
			}
			if err != nil || len(list) != 1 || list[0].receipt() != head {
				t.Fatalf("authoritative head: %+v, %v", list, err)
			}
			reconcileFailover(t, f.a.failover)
			reconcileFailover(t, f.a.failover)
			if f.target.creates != 1 || f.target.contacts != 1 {
				t.Fatalf("duplicate recovery: creates=%d contacts=%d", f.target.creates, f.target.contacts)
			}
			for _, accepted := range f.target.accepted {
				if accepted.receipt != head {
					t.Fatalf("restored historical receipt: %+v", accepted.receipt)
				}
			}
			if stale, err := f.a.ListNodeSandboxes(t.Context(), "source"); err != nil || len(stale) != 0 {
				t.Fatalf("ancestor resurfaced after transfer: %+v, %v", stale, err)
			}
		})
	}
}

func TestFailoverIncompletePinScanCannotRecoverAncestor(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)
	var stall, readAncestor, blockedOnHead atomic.Bool
	cfg := checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stall.Load() && r.Method == http.MethodGet {
			switch {
			case strings.HasSuffix(r.URL.Path, "/manifests/a-ancestor"):
				readAncestor.Store(true)
			case strings.HasSuffix(r.URL.Path, "/manifests/z-head"):
				blockedOnHead.Store(true)
				<-r.Context().Done()
				return
			}
		}
		mu.Lock()
		defer mu.Unlock()
		checkpointtest.ServeObjects(w, r, objects)
	}))
	store, err := checkpointstore.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoveryFixture(t, store)
	base := checkpointtest.Publish(t, store, "a-ancestor", []byte("base"), nil)
	desc, err := store.Inspect(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	parent := &checkpointstore.ParentRef{CheckpointID: base.ID, BaseArchiveSHA256: desc.ArchiveSHA256, BaseArchiveBytes: desc.ArchiveBytes}
	head := checkpointtest.Publish(t, store, "z-head", []byte("head"), parent)
	now := time.Now().UTC()
	f.pin(t, base, now)
	f.pin(t, head, now.Add(time.Second))
	f.a.failover.cfg.NodeListTimeout = 750 * time.Millisecond
	stall.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	err = f.a.failover.ReconcileOnce(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || !readAncestor.Load() || !blockedOnHead.Load() || f.target.contacts != 0 {
		t.Fatalf("incomplete history: err=%v, caller=%v, ancestor read=%t, head stalled=%t, restores=%d",
			err, ctx.Err(), readAncestor.Load(), blockedOnHead.Load(), f.target.contacts)
	}
	stall.Store(false)
	f.a.failover.cfg.NodeListTimeout = 3 * time.Second
	reconcileFailover(t, f.a.failover)
	if f.target.creates != 1 {
		t.Fatalf("complete scan did not recover the head: %d restores", f.target.creates)
	}
	for _, accepted := range f.target.accepted {
		if accepted.receipt != head {
			t.Fatalf("recovered %s, want %s", accepted.receipt.ID, head.ID)
		}
	}
}

func TestFailoverChainedAdoptionThenFullHibernation(t *testing.T) {
	ctx := t.Context()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	// Each hop starts with a fresh controller and only the currently
	// relevant nodes. No in-memory history or old route is available.
	move := func(f recoveryFixture, r checkpointstore.Receipt) checkpointstore.Pin {
		t.Helper()
		reconcileFailover(t, f.a.failover)
		pins, err := store.ListPins(ctx, r.ID)
		if err != nil || len(pins) != 1 || pins[0].NodeID != f.target.owner.NodeID || pins[0].AdoptedFrom != f.id ||
			f.target.contacts != 1 || f.target.accepted[pins[0].SandboxID].receipt != r {
			t.Fatalf("handoff from %s: pins=%+v contacts=%d err=%v", f.source.config.ID, pins, f.target.contacts, err)
		}
		return pins[0]
	}
	base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
	a := recoveryOnNodes(t, store, "node-a", "node-b")
	original := a.publish(t, base, "z-original", nil)
	a.pin(t, original, time.Now().UTC())
	b := recoveryOnNodes(t, store, "node-b", "node-c")
	b.id = move(a, original).SandboxID
	imported := move(b, original)
	c := recoveryOnNodes(t, store, "node-c", "node-d")
	c.id = imported.SandboxID
	head := c.publish(t, original, "a-full-on-c", nil)
	c.pin(t, head, imported.PinnedAt.Add(time.Minute))
	list, err := c.a.ListNodeSandboxes(ctx, "node-c")
	if err != nil || len(list) != 1 || list[0].receipt() != head || list[0].SandboxID != c.id {
		t.Fatalf("new full did not supersede the chained import: %+v, %v", list, err)
	}

	// A second independent full on C is not ordered by its timestamp.
	divergent := c.publish(t, original, "another-full-on-c", nil)
	c.pin(t, divergent, imported.PinnedAt.Add(2*time.Minute))
	if err := c.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrAmbiguousRecoveryHead) || c.target.contacts != 0 {
		t.Fatalf("divergent capture bypassed ambiguity: contacts=%d err=%v", c.target.contacts, err)
	}
	if err := store.DeletePin(ctx, divergent.ID, c.id); err != nil {
		t.Fatal(err)
	}
	move(c, head)
	if pins, err := store.ListPins(ctx, original.ID); err != nil || len(pins) != 0 {
		t.Fatalf("old import resurfaced after moving C: %+v, %v", pins, err)
	}
}

func TestFailoverRejectsUnverifiedAdoption(t *testing.T) {
	ctx := t.Context()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoveryFixture(t, store)
	base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
	now := time.Now().UTC()
	if err := store.PutPin(ctx, checkpointstore.Pin{Version: 1, CheckpointID: base.ID, ManifestSHA256: base.ManifestSHA256,
		NodeID: "source", SandboxID: f.id, AdoptedFrom: "unrelated", PinnedAt: now}); err != nil {
		t.Fatal(err)
	}
	f.pin(t, f.publish(t, base, "newer", nil), now.Add(time.Hour))
	if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrAmbiguousRecoveryHead) || f.target.contacts != 0 {
		t.Fatalf("unverified adoption suppressed a divergent head: contacts=%d err=%v", f.target.contacts, err)
	}
}

func TestFailoverRequiresSourceWorkspaceEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		leases checkpointstore.WorkspaceLeases
	}{
		{"empty", checkpointstore.WorkspaceFree},
		{"bound", checkpointstore.WorkspaceLeased},
		{"unproven", ""},
		{"unversioned-sandbox", ""},
	} {
		for _, catalog := range []string{"disabled", "independent"} {
			t.Run(tc.name+"/"+catalog, func(t *testing.T) {
				ctx := t.Context()
				store, err := checkpointstore.Open(checkpointtest.New(t).Config)
				if err != nil {
					t.Fatal(err)
				}
				f := newRecoveryFixture(t, store)
				base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
				head := f.publish(t, base, "head", func(spec *checkpointstore.ForkSpec) {
					spec.WorkspaceLeases = tc.leases
					if tc.name == "unversioned-sandbox" {
						spec.Version, spec.GuestPorts, spec.Egress = 0, nil, nil
					}
					spec.Metadata = map[string]string{"workspaceLeases": "absent"}
				})
				f.pin(t, head, time.Now().UTC())
				if catalog == "independent" {
					f.openVolumeCatalog(t)
				}
				list, err := f.a.ListNodeSandboxes(ctx, "source")
				if err != nil || len(list) != 1 {
					t.Fatalf("discover source: %+v, %v", list, err)
				}
				sb := list[0]
				sb.recovery = nil // Custom listings cannot assert an empty workspace.
				err = f.a.VerifyPinnedCheckpoint(ctx, sb)
				if tc.leases == checkpointstore.WorkspaceFree {
					if err != nil {
						t.Fatal(err)
					}
					reconcileFailover(t, f.a.failover)
					if f.target.creates != 1 {
						t.Fatal("verified empty workspace did not relocate")
					}
					return
				}
				if !errors.Is(err, ErrNonRelocatableStorage) {
					t.Fatalf("custom listing accepted unsafe workspace: %v", err)
				}
				// Exercise the storage veto under a valid lease; an unleased
				// caller is rejected before any checkpoint or template reads.
				lease, held, err := f.a.failover.cfg.Leases.TryAcquireRelocationLease(ctx, sb.SandboxID, sb.SourceNodeID, "controller", time.Minute)
				if err != nil || !held {
					t.Fatalf("acquire lease: %v", err)
				}
				if _, err := f.a.RestoreSandbox(ctx, RelocationRestoreRequest{Sandbox: sb, TargetNodeID: "target", Lease: lease}); !errors.Is(err, ErrNonRelocatableStorage) {
					t.Fatalf("direct restore accepted unsafe workspace: %v", err)
				}
				if err := f.a.failover.cfg.Leases.ReleaseRelocationLease(ctx, lease); err != nil {
					t.Fatal(err)
				}
				if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrNonRelocatableStorage) {
					t.Fatalf("automatic relocation accepted unsafe workspace: %v", err)
				}
				pins, err := store.ListPins(ctx, head.ID)
				if err != nil || len(pins) != 1 || pins[0].SandboxID != f.id || f.target.contacts != 0 {
					t.Fatalf("refusal changed custody: %+v, %v, contacts=%d", pins, err, f.target.contacts)
				}
			})
		}
	}
}

func (f recoveryFixture) openVolumeCatalog(t *testing.T) *volumes.Manager {
	t.Helper()
	catalog, err := volumes.OpenSQLiteStore(t.Context(), filepath.Join(t.TempDir(), "volumes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { catalog.Close() })
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog})
	if err != nil {
		t.Fatal(err)
	}
	f.a.volumes = &volumeAPI{manager: manager, store: catalog}
	return manager
}

func TestFailoverRefusesIncompleteStorage(t *testing.T) {
	for _, kind := range []string{"metadata", "legacy-binding", "unknown-binding", "local-binding", "attached", "suspended-bound"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			store, err := checkpointstore.Open(checkpointtest.New(t).Config)
			if err != nil {
				t.Fatal(err)
			}
			f := newRecoveryFixture(t, store)
			base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
			r := f.publish(t, base, "head", func(spec *checkpointstore.ForkSpec) {
				switch kind {
				case "metadata":
					spec.Metadata = map[string]string{"volumes": "workspace,cache"}
				case "legacy-binding", "unknown-binding", "local-binding":
					spec.StorageMode, spec.StorageBindingID = "binding", "data"
					spec.Endpoint, spec.Bucket = "https://storage.example", "data"
					if kind == "legacy-binding" {
						spec.StorageMode = ""
					}
					if kind == "local-binding" {
						spec.Endpoint = "https://" + core.HostAlias
						f.a.bindings = map[string]core.Storage{"data": {Endpoint: spec.Endpoint, Bucket: spec.Bucket, Addresses: []string{"host"}}}
					}
				}
			})
			f.pin(t, r, time.Now().UTC())
			if kind == "attached" || kind == "suspended-bound" {
				manager := f.openVolumeCatalog(t)
				v, err := manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 8})
				if err != nil {
					t.Fatal(err)
				}
				_, lease, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: v.ID, SandboxID: f.id, NodeID: "source"})
				if err != nil {
					t.Fatal(err)
				}
				if kind == "suspended-bound" {
					if _, _, err := manager.PrepareSuspend(ctx, v.ID, f.id, lease.FenceToken); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrNonRelocatableStorage) {
				t.Fatalf("unsafe restore was not refused: %v", err)
			}
			pins, err := store.ListPins(ctx, r.ID)
			if err != nil || len(pins) != 1 || pins[0].SandboxID != f.id || f.target.contacts != 0 {
				t.Fatalf("unsafe restore changed custody: %+v, %v, contacts=%d", pins, err, f.target.contacts)
			}
		})
	}
}

func TestFailoverLeaseVerification(t *testing.T) {
	now := time.Now()
	store := &InMemoryFailoverLeaseStore{Now: func() time.Time { return now }}
	lease, ok, err := store.TryAcquireRelocationLease(t.Context(), "sb", "source", "a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("acquire: %v, %v", ok, err)
	}
	check := func(ctx context.Context, source, token string, want bool, wantErr error) {
		t.Helper()
		if held, err := store.CheckLease(ctx, "sb", source, token); held != want || !errors.Is(err, wantErr) {
			t.Fatalf("held=%v err=%v, want %v, %v", held, err, want, wantErr)
		}
	}
	check(t.Context(), "source", lease.Token, true, nil)
	check(t.Context(), "other", lease.Token, false, nil)
	check(t.Context(), "source", "stale", false, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check(ctx, "source", lease.Token, false, context.Canceled)
	now = lease.ExpiresAt
	check(t.Context(), "source", lease.Token, false, nil)

	s := &Server{sandboxGateway: &sandboxGateway{}}
	_, err = s.newNodeFailover(t.Context(), NodeFailoverConfig{Leases: &failoverLeaseProbe{FailoverLeaseStore: store}})
	if !errors.Is(err, ErrInvalidFailoverConfig) {
		t.Fatalf("unverifiable custom leases: %v", err)
	}
}

// Exercise a third-party, disk-backed adapter even without a PostgreSQL fixture.
type sqliteTestLeases struct{ *sql.DB }

func (s sqliteTestLeases) TryAcquireRelocationLease(ctx context.Context, id, source, controller string, ttl time.Duration) (RelocationLease, bool, error) {
	now := time.Now()
	l := RelocationLease{SandboxID: id, SourceNodeID: source, ControllerID: controller, Token: rand.Text(), AcquiredAt: now, ExpiresAt: now.Add(ttl)}
	res, err := s.ExecContext(ctx, `INSERT INTO leases VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
		source=excluded.source, controller=excluded.controller, token=excluded.token, expires=excluded.expires WHERE expires<=?`,
		id, source, controller, l.Token, l.ExpiresAt.UnixNano(), now.UnixNano())
	if err != nil {
		return RelocationLease{}, false, err
	}
	n, err := res.RowsAffected()
	return l, n == 1, err
}

func (s sqliteTestLeases) CheckLease(ctx context.Context, id, source, token string) (bool, error) {
	var held bool
	err := s.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM leases WHERE id=? AND source=? AND token=? AND expires>?)`,
		id, source, token, time.Now().UnixNano()).Scan(&held)
	return held, err
}

func (s sqliteTestLeases) ReleaseRelocationLease(ctx context.Context, l RelocationLease) error {
	_, err := s.ExecContext(ctx, `DELETE FROM leases WHERE id=? AND source=? AND controller=? AND token=?`,
		l.SandboxID, l.SourceNodeID, l.ControllerID, l.Token)
	return err
}

func TestFailoverCustomPersistentLeases(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "leases.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE leases(id TEXT PRIMARY KEY, source TEXT, controller TEXT, token TEXT, expires INTEGER)`); err != nil {
		t.Fatal(err)
	}
	leases := &sqliteTestLeases{db}
	testConcurrentServerFailover(t, leases, leases)
}

type gatedFailoverReceiver struct {
	nodeagent.Service
	entered chan struct{}
	proceed chan struct{}
}

func (g *gatedFailoverReceiver) RestoreCheckpoint(ctx context.Context, r checkpointstore.Receipt, req nodeagent.CreateRequest) (core.Instance, error) {
	g.entered <- struct{}{}
	select {
	case <-ctx.Done():
		return core.Instance{}, ctx.Err()
	case <-g.proceed:
		return g.Service.RestoreCheckpoint(ctx, r, req)
	}
}

func testConcurrentServerFailover(t *testing.T, first, second FailoverLeaseStore) {
	t.Helper()
	const count = 3
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	receipt := checkpointtest.Publish(t, store, "shared", []byte("checkpoint"), nil)
	target := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted)}
	gate := &gatedFailoverReceiver{Service: target, entered: make(chan struct{}, count), proceed: make(chan struct{})}
	now := time.Now().Add(time.Hour) // A controller clock ahead of the lease store.
	server := func(id string, leases FailoverLeaseStore) *Server {
		t.Helper()
		source := checkpointHTTPNode("source", &checkpointHTTPAuthority{unavailable: true})
		source.draining, source.seen = true, time.Time{}
		receiver := checkpointHTTPNode("target", target)
		if id == "ctrl-a" {
			receiver.service = gate
		}
		router := newExecutionRouter(time.Minute)
		for _, n := range []*executionNode{source, receiver} {
			if err := router.install(n); err != nil {
				t.Fatal(err)
			}
		}
		cfg := &NodeFailoverConfig{Leases: leases, Now: func() time.Time { return now }, DeadNodeGracePeriod: time.Second,
			FencedIncarnations: map[string]string{"source": source.info.Owner.Incarnation}}
		s := &Server{sandboxGateway: &sandboxGateway{router: router, checkpoints: store,
			cfg: Config{ControllerIdentity: id, DefaultTimeoutSeconds: 60, NodeFailover: cfg}}}
		s.failover, err = s.newNodeFailover(ctx, *cfg)
		if err != nil {
			t.Fatal(err)
		}
		reconcileFailover(t, s.failover) // Start the fence grace period.
		return s
	}
	a, b := server("ctrl-a", first), server("ctrl-b", second)
	for range count {
		id, err := core.NewExecutionID(a.router.byID["source"].info.RouteTag, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PutPin(ctx, checkpointstore.Pin{Version: 1, SandboxID: id, NodeID: "source",
			CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, PinnedAt: now.UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(time.Second)
	// Hold every restore before its ACK. The other controller sees both the
	// source and pending pins, but must not contact the receiver even once.
	done := make(chan error, 1)
	go func() { done <- a.failover.ReconcileOnce(ctx) }()
	for range count {
		awaitObserverEvent(t, gate.entered)
	}
	err = b.failover.ReconcileOnce(ctx)
	close(gate.proceed)
	if err := errors.Join(err, <-done); err != nil {
		t.Fatal(err)
	}
	reconcileFailover(t, b.failover)
	x, y := a.failover.Metrics().Snapshot(), b.failover.Metrics().Snapshot()
	if x.RelocationsSucceeded != count || y.RelocationsSkippedAlreadyLeased != count || target.contacts != count || target.creates != count {
		t.Fatalf("a=%+v b=%+v contacts=%d creates=%d", x, y, target.contacts, target.creates)
	}
	pins, err := store.ListPins(ctx, receipt.ID)
	if err != nil || len(pins) != count {
		t.Fatalf("final pins: %+v, %v", pins, err)
	}
	for _, pin := range pins {
		if accepted, ok := target.accepted[pin.SandboxID]; !ok || pin.NodeID != "target" || accepted.receipt != receipt {
			t.Fatalf("pin does not match a unique restore: %+v", pin)
		}
	}
}
