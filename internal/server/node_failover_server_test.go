package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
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
