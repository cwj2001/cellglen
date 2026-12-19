package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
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
	s.failover, err = s.newNodeFailover(*cfg)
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
