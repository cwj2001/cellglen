package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
)

func TestNodeFailoverConfigDurationJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.json")
	load := func(input string) (Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load(`{"nodeFailover":{
		"controllerId":"controller",
		"deadNodeGracePeriod":"30s",
		"leaseTTL":"2m",
		"pollInterval":"250ms",
		"retryBaseBackoff":"1s",
		"retryMaxBackoff":"1m",
		"nodeListTimeout":"17s",
		"leaseReleaseTimeout":"5s",
		"maxConcurrentRelocations":2,
		"fencedIncarnations":{"old-node":"old-incarnation"}
	}}`)
	want := &NodeFailoverConfig{
		ControllerID: "controller", DeadNodeGracePeriod: 30 * time.Second, LeaseTTL: 2 * time.Minute,
		PollInterval: 250 * time.Millisecond, RetryBaseBackoff: time.Second, RetryMaxBackoff: time.Minute,
		NodeListTimeout: 17 * time.Second, LeaseReleaseTimeout: 5 * time.Second, MaxConcurrentRelocations: 2,
		FencedIncarnations: map[string]string{"old-node": "old-incarnation"},
	}
	if err != nil || !reflect.DeepEqual(cfg.NodeFailover, want) {
		t.Fatalf("node failover config: %+v, %v; want %+v", cfg.NodeFailover, err, want)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := load(string(encoded))
	if err != nil || !reflect.DeepEqual(roundTrip.NodeFailover, want) {
		t.Fatalf("legacy integer-nanosecond round trip: %+v, %v", roundTrip.NodeFailover, err)
	}
	for _, fields := range []string{
		`"leaseTTl":"1s"`, `"leaseTTL":"1s","leaseTTL":2000000000`, `"leaseTTL":null`,
		`"leaseTTL":9223372036854775808`, `"leaseTTL":"2562048h"`, `"leaseTTL":1.5`, `"observer":{}`,
	} {
		if _, err := load(`{"nodeFailover":{` + fields + `}}`); err == nil {
			t.Errorf("accepted invalid failover configuration: %s", fields)
		}
	}
}

// The discovery view may lag behind the active pins. Keep both so that a
// second controller can acquire a released lease on a stale listing.
type failoverTestCluster struct {
	nodes     []ObservedNodeHealth
	sandboxes []FailoverSandbox
	leases    *InMemoryFailoverLeaseStore
	list      func(string) ([]FailoverSandbox, error)
	missing   string
	restore   func(context.Context, RelocationRestoreRequest) (RelocationResult, error)
	pinErr    error

	mu           sync.Mutex
	observations int
	listings     int
	verified     []string
	restores     []RelocationRestoreRequest
	updates      []PinUpdate
	pins         map[string]PinUpdate
}

func newFailoverTestCluster(count int) *failoverTestCluster {
	f := &failoverTestCluster{
		nodes: []ObservedNodeHealth{
			{NodeID: "source", Incarnation: "boot-1", Fenced: true, FencedAt: time.Now().Add(-time.Minute)},
			{NodeID: "target", Healthy: true, Templates: []string{"base"}, Labels: map[string]string{"zone": "west"}, AvailableSlots: 32},
		},
		leases: &InMemoryFailoverLeaseStore{},
		pins:   make(map[string]PinUpdate),
	}
	for i := range count {
		id := fmt.Sprintf("sb-%02d", i)
		f.sandboxes = append(f.sandboxes, FailoverSandbox{
			SandboxID: id, SourceNodeID: "source", TemplateID: "base", RequiredLabels: map[string]string{"zone": "west"},
			PinnedCheckpointID: "checkpoint-" + id, PinnedManifestSHA256: fmt.Sprintf("%064x", i+1), CheckpointPinned: true,
			Metadata: map[string]string{"tenant": "tenant-" + id},
		})
	}
	return f
}

func (f *failoverTestCluster) config(id string) NodeFailoverConfig {
	return NodeFailoverConfig{ControllerID: id, Observer: f, Leases: f.leases, Relocator: f, Now: f.leases.Now}
}

func (f *failoverTestCluster) ObserveNodes(ctx context.Context) ([]ObservedNodeHealth, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.observations++
	return f.nodes, ctx.Err()
}

func (f *failoverTestCluster) ListNodeSandboxes(ctx context.Context, nodeID string) ([]FailoverSandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listings++
	if f.list != nil {
		return f.list(nodeID)
	}
	var result []FailoverSandbox
	for _, sb := range f.sandboxes {
		if _, moved := f.pins[sb.SandboxID]; !moved && sb.SourceNodeID == nodeID {
			result = append(result, sb)
		}
	}
	return result, ctx.Err()
}

func (f *failoverTestCluster) VerifyPinnedCheckpoint(ctx context.Context, sb FailoverSandbox) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verified = append(f.verified, sb.SandboxID)
	if _, moved := f.pins[sb.SandboxID]; moved {
		return ErrUnpinnedCheckpoint
	}
	if sb.PinnedCheckpointID == f.missing {
		return ErrCheckpointMissing
	}
	return ctx.Err()
}

func failoverRestored(req RelocationRestoreRequest) RelocationResult {
	sb := req.Sandbox
	return RelocationResult{
		SandboxID: sb.SandboxID, PreservedIdentity: true, Metadata: sb.Metadata,
		SourceNodeID: sb.SourceNodeID, TargetNodeID: req.TargetNodeID,
		CheckpointID: sb.PinnedCheckpointID, ManifestSHA256: sb.PinnedManifestSHA256,
	}
}

func (f *failoverTestCluster) RestoreSandbox(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
	f.mu.Lock()
	f.restores = append(f.restores, req)
	f.mu.Unlock()
	if f.restore != nil {
		return f.restore(ctx, req)
	}
	return failoverRestored(req), ctx.Err()
}

func (f *failoverTestCluster) UpdateActivePin(ctx context.Context, update PinUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, update)
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.pinErr != nil {
		return f.pinErr
	}
	if _, moved := f.pins[update.SandboxID]; moved {
		return errors.New("pin already transferred")
	}
	f.pins[update.SandboxID] = update
	return nil
}

func (f *failoverTestCluster) requireLeasesFree(t *testing.T) {
	t.Helper()
	for _, sb := range f.sandboxes {
		lease, ok, err := f.leases.TryAcquireRelocationLease(t.Context(), sb.SandboxID, sb.SourceNodeID, "probe", time.Minute)
		if err != nil || !ok {
			t.Fatalf("lease not released for %s: acquired=%v err=%v", sb.SandboxID, ok, err)
		}
		if err := f.leases.ReleaseRelocationLease(t.Context(), lease); err != nil {
			t.Fatal(err)
		}
	}
}

func newTestFailoverController(t *testing.T, cfg NodeFailoverConfig) *NodeFailoverController {
	t.Helper()
	c, err := NewNodeFailoverController(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func reconcileFailover(t *testing.T, c *NodeFailoverController) {
	t.Helper()
	if err := c.ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestNodeFailoverMultiControllerSplitBrainPrevention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const count = 12
		f := newFailoverTestCluster(count)
		f.restore = func(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
			// Virtual time cannot advance until both controllers have tried
			// every lease. Neither can finish a restore before contention.
			time.Sleep(5 * time.Millisecond)
			result := failoverRestored(req)
			if req.Sandbox.SandboxID == "sb-00" {
				result.PreservedIdentity = false
				result.ReplacementSandboxID = "replacement"
			}
			return result, ctx.Err()
		}
		cfg := f.config("ctrl-a")
		cfg.MaxConcurrentRelocations = count
		a := newTestFailoverController(t, cfg)
		cfg.ControllerID = "ctrl-b"
		b := newTestFailoverController(t, cfg)
		start := make(chan struct{})
		done := make(chan error, 2)
		for _, c := range []*NodeFailoverController{a, b} {
			go func() {
				<-start
				done <- c.ReconcileOnce(t.Context())
			}()
		}
		synctest.Wait()
		close(start)
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		x, y := a.Metrics().Snapshot(), b.Metrics().Snapshot()
		if x.RelocationsSucceeded+y.RelocationsSucceeded != count || x.RelocationsAttempted+y.RelocationsAttempted != count ||
			x.RelocationsSkippedAlreadyLeased+y.RelocationsSkippedAlreadyLeased != count || x.RelocationsFailed+y.RelocationsFailed != 0 {
			t.Fatalf("unexpected controller totals: a=%+v b=%+v", x, y)
		}
		if len(f.restores) != count || len(f.updates) != count || len(f.pins) != count {
			t.Fatalf("restores=%d updates=%d pins=%d", len(f.restores), len(f.updates), len(f.pins))
		}
		restored := make(map[string]RelocationRestoreRequest)
		for _, req := range f.restores {
			id := req.Sandbox.SandboxID
			if _, duplicate := restored[id]; duplicate {
				t.Fatalf("duplicate restore for %s", id)
			}
			restored[id] = req
		}
		for _, sb := range f.sandboxes {
			req, ok := restored[sb.SandboxID]
			if !ok || req.TargetNodeID != "target" || req.Lease.SandboxID != sb.SandboxID || req.Lease.SourceNodeID != "source" ||
				req.Lease.Token == "" || !maps.Equal(req.Sandbox.Metadata, sb.Metadata) ||
				(req.Lease.ControllerID != "ctrl-a" && req.Lease.ControllerID != "ctrl-b") {
				t.Fatalf("wrong restore request for %s: %+v", sb.SandboxID, req)
			}
			want := PinUpdate{
				SandboxID: sb.SandboxID, ReplacementSandboxID: sb.SandboxID,
				CheckpointID: sb.PinnedCheckpointID, ManifestSHA256: sb.PinnedManifestSHA256,
				OldNodeID: "source", NewNodeID: "target", LeaseToken: req.Lease.Token,
			}
			if sb.SandboxID == "sb-00" {
				want.ReplacementSandboxID = "replacement"
			}
			if got := f.pins[sb.SandboxID]; got != want {
				t.Fatalf("active pin = %+v, want %+v", got, want)
			}
		}
		f.requireLeasesFree(t)
	})
}

func TestNodeFailoverStaleListingAfterLeaseRelease(t *testing.T) {
	f := newFailoverTestCluster(1)
	f.list = func(string) ([]FailoverSandbox, error) { return f.sandboxes, nil }
	a := newTestFailoverController(t, f.config("ctrl-a"))
	b := newTestFailoverController(t, f.config("ctrl-b"))
	reconcileFailover(t, a)
	if err := b.ReconcileOnce(t.Context()); !errors.Is(err, ErrUnpinnedCheckpoint) {
		t.Fatalf("stale source pin: %v", err)
	}
	if len(f.restores) != 1 || len(f.updates) != 1 || b.Metrics().Snapshot().RelocationsFailed != 1 {
		t.Fatalf("stale listing replayed: restores=%d updates=%d metrics=%+v", len(f.restores), len(f.updates), b.Metrics().Snapshot())
	}
	f.requireLeasesFree(t)
}

func TestNodeFailoverTransientUnreachableNotRelocated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		n := &f.nodes[0]
		n.Fenced = false
		n.UnhealthySince = time.Now()
		cfg := f.config("ctrl")
		cfg.DeadNodeGracePeriod = 10 * time.Second
		c := newTestFailoverController(t, cfg)
		reconcileFailover(t, c)
		time.Sleep(10 * cfg.DeadNodeGracePeriod)
		reconcileFailover(t, c)
		n.Healthy = true
		reconcileFailover(t, c)
		n.Fenced = true // Even a stale positive fence cannot override health.
		reconcileFailover(t, c)
		if got := c.Metrics().Snapshot(); got != (FailoverMetricsSnapshot{}) || f.listings != 0 || len(f.restores) != 0 {
			t.Fatalf("false failover: metrics=%+v listings=%d restores=%d", got, f.listings, len(f.restores))
		}
	})
}

func TestNodeFailoverFencedGracePeriodRespected(t *testing.T) {
	f := newFailoverTestCluster(2)
	start := time.Unix(1700000000, 0)
	const grace = 30 * time.Second
	f.nodes[0].FencedAt = start
	f.nodes[0].UnhealthySince = start.Add(-time.Hour)
	now := start.Add(grace / 2)
	f.leases.Now = func() time.Time { return now }
	c := newTestFailoverController(t, f.config("ctrl"))
	reconcileFailover(t, c)
	if got := c.Metrics().Snapshot(); got != (FailoverMetricsSnapshot{}) || f.listings != 0 {
		t.Fatalf("premature failover: %+v listings=%d", got, f.listings)
	}
	now = start.Add(grace)
	reconcileFailover(t, c)
	want := FailoverMetricsSnapshot{NodesDetectedDead: 1, RelocationsAttempted: 2, RelocationsSucceeded: 2}
	if got := c.Metrics().Snapshot(); got != want || len(f.pins) != 2 {
		t.Fatalf("at grace boundary: %+v pins=%v", got, f.pins)
	}
	now = now.Add(time.Minute)
	reconcileFailover(t, c)
	if got := c.Metrics().Snapshot(); got != want || f.listings != 2 {
		t.Fatalf("repeated dead observation: %+v listings=%d", got, f.listings)
	}
}

func TestNodeFailoverFirstObservedFenceIncarnationAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(0)
		n := &f.nodes[0]
		n.FencedAt = time.Time{}
		n.UnhealthySince = time.Now().Add(-time.Hour)
		cfg := f.config("ctrl")
		cfg.DeadNodeGracePeriod = 2 * time.Second
		c := newTestFailoverController(t, cfg)
		check := func(dead uint64) {
			t.Helper()
			reconcileFailover(t, c)
			if got := c.Metrics().Snapshot().NodesDetectedDead; got != dead {
				t.Fatalf("dead transitions=%d, want %d", got, dead)
			}
		}
		check(0)
		time.Sleep(time.Second)
		n.Incarnation = "boot-2"
		check(0)
		time.Sleep(time.Second)
		check(0)
		time.Sleep(time.Second)
		check(1)
		n.Incarnation = "boot-3"
		check(1)
		time.Sleep(cfg.DeadNodeGracePeriod)
		check(2)
		n.Healthy, n.Fenced = true, false
		check(2)
		n.Healthy, n.Fenced = false, true
		check(2)
		time.Sleep(cfg.DeadNodeGracePeriod)
		check(3)
	})
}

func TestFailoverPartitionBreaker(t *testing.T) {
	f := newFailoverTestCluster(1)
	for i := range 18 {
		f.nodes = append(f.nodes, ObservedNodeHealth{NodeID: fmt.Sprintf("peer-%d", i), Healthy: i >= 9, Fenced: i == 9})
	}
	now := time.Unix(1_800_000_000, 0)
	f.leases.Now = func() time.Time { return now }
	f.nodes[0].FencedAt = now.Add(-time.Minute)
	c := newTestFailoverController(t, f.config("ctrl"))

	var logs bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	checkWarning := func() {
		t.Helper()
		dec := json.NewDecoder(&logs)
		var warning struct {
			Level      string `json:"level"`
			DeadNodes  int    `json:"deadNodes"`
			TotalNodes int    `json:"totalNodes"`
		}
		if err := dec.Decode(&warning); err != nil || warning.Level != "WARN" || warning.DeadNodes != 11 || warning.TotalNodes != 20 {
			t.Fatalf("want partition warning for 11/20 nodes; got %+v, %v", warning, err)
		}
		if err := dec.Decode(&warning); err != io.EOF {
			t.Fatalf("expected one warning per window; extra entry or error: %+v, %v", warning, err)
		}
	}

	// One failed source, nine unreachable peers and one fenced peer: 11/20.
	reconcileFailover(t, c)
	checkWarning()
	now = now.Add(29 * time.Second)
	reconcileFailover(t, c)
	if logs.Len() != 0 {
		t.Fatalf("repeated partition warning before the cooldown: %s", &logs)
	}
	now = now.Add(time.Second)
	reconcileFailover(t, c)
	checkWarning()
	if f.listings != 0 || len(f.restores) != 0 {
		t.Fatal("failover ran during a 55% partition")
	}
	f.nodes[11].Fenced = false
	reconcileFailover(t, c)
	if len(f.pins) != 1 || logs.Len() != 0 {
		t.Fatal("failover did not resume quietly below 55%")
	}

	const key = "scrape-key"
	s := &Server{sandboxGateway: &sandboxGateway{apiKeyHash: sha256.Sum256([]byte(key))}, failover: c}
	mux := http.NewServeMux()
	s.registerDiagnosticRoutes(mux)
	r := httptest.NewRequest(http.MethodGet, "/v1/diagnostics/failover/metrics", nil)
	r.Header.Set("X-API-KEY", key)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "cellglen_failover_partition_suppressions_total 3\n") {
		t.Fatalf("failover scrape did not count each suppression: %d %s", w.Code, w.Body)
	}
}

func TestFailoverReservesTargetSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(3)
		f.nodes[1].AvailableSlots = 1
		other := f.nodes[1]
		other.NodeID = "other"
		f.nodes = append(f.nodes, other)
		f.restore = func(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
			time.Sleep(time.Second) // All three selections precede either completion.
			return failoverRestored(req), ctx.Err()
		}
		c := newTestFailoverController(t, f.config("ctrl"))
		if err := c.ReconcileOnce(t.Context()); !errors.Is(err, ErrNoHealthyTarget) || len(f.restores) != 2 || f.restores[0].TargetNodeID == f.restores[1].TargetNodeID {
			t.Fatalf("overbooked targets: restores=%v err=%v", f.restores, err)
		}
		if f.nodes[1].AvailableSlots != 1 || f.nodes[2].AvailableSlots != 1 {
			t.Fatal("selection mutated the observer snapshot")
		}
		reconcileFailover(t, c)
		if len(f.pins) != 3 {
			t.Fatal("next observation did not replenish target slots")
		}
	})
}

func TestNodeFailoverBoundedConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(16)
		var active, peak atomic.Int32
		f.restore = func(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
			n := active.Add(1)
			defer active.Add(-1)
			for prev := peak.Load(); n > prev; prev = peak.Load() {
				if peak.CompareAndSwap(prev, n) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			return failoverRestored(req), ctx.Err()
		}
		cfg := f.config("ctrl")
		cfg.MaxConcurrentRelocations = 3
		c := newTestFailoverController(t, cfg)
		reconcileFailover(t, c)
		if peak.Load() != 3 || active.Load() != 0 || c.Metrics().Snapshot().RelocationsSucceeded != 16 || len(f.pins) != 16 {
			t.Fatalf("peak=%d active=%d pins=%d metrics=%+v", peak.Load(), active.Load(), len(f.pins), c.Metrics().Snapshot())
		}
	})
}

func TestNodeFailoverStorageRefusalIsTerminalForReceipt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		sb := &f.sandboxes[0]
		sb.Metadata["volumes"] = "workspace"
		c := newTestFailoverController(t, f.config("ctrl"))
		if err := c.ReconcileOnce(t.Context()); !errors.Is(err, ErrNonRelocatableStorage) {
			t.Fatalf("volume refusal: %v", err)
		}
		time.Sleep(time.Hour)
		reconcileFailover(t, c)
		if len(f.restores) != 0 || len(f.updates) != 0 || c.Metrics().Snapshot().RelocationsFailed != 1 {
			t.Fatalf("unsafe receipt retried: %+v", c.Metrics().Snapshot())
		}
		f.requireLeasesFree(t)
		delete(sb.Metadata, "volumes")
		sb.PinnedCheckpointID, sb.PinnedManifestSHA256 = "new-head", strings.Repeat("a", 64)
		reconcileFailover(t, c)
		if len(f.restores) != 1 || f.restores[0].Sandbox.PinnedCheckpointID != "new-head" {
			t.Fatal("a new checkpoint inherited the previous refusal")
		}
	})
}

func TestNodeFailoverRetryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		transient := errors.New("receiver temporarily unavailable")
		var failuresLeft int
		f.restore = func(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
			if failuresLeft > 0 {
				failuresLeft--
				return RelocationResult{}, transient
			}
			return failoverRestored(req), ctx.Err()
		}
		cfg := f.config("ctrl")
		cfg.RetryMaxBackoff = 3 * time.Second
		c := newTestFailoverController(t, cfg)
		var want FailoverMetricsSnapshot
		want.NodesDetectedDead = 1
		// Reintroduce the same sandbox after success. Its next failure must
		// start at 1s again, not continue the old exponential sequence.
		for _, windows := range [][]int{{1, 2}, {1, 2, 3, 3}} {
			delete(f.pins, f.sandboxes[0].SandboxID)
			failuresLeft = len(windows)
			for _, seconds := range windows {
				if err := c.ReconcileOnce(t.Context()); !errors.Is(err, transient) {
					t.Fatalf("expected transient failure: %v", err)
				}
				want.RelocationsAttempted++
				want.RelocationsFailed++
				f.requireLeasesFree(t)
				time.Sleep(time.Duration(seconds)*time.Second - time.Nanosecond)
				reconcileFailover(t, c)
				if got := c.Metrics().Snapshot(); got != want {
					t.Fatalf("retried before %ds: %+v, want %+v", seconds, got, want)
				}
				time.Sleep(time.Nanosecond)
			}
			reconcileFailover(t, c)
			want.RelocationsAttempted++
			want.RelocationsSucceeded++
			if got := c.Metrics().Snapshot(); got != want || len(f.pins) != 1 {
				t.Fatalf("after retry: %+v, want %+v, pins=%d", got, want, len(f.pins))
			}
		}
	})
}

func TestNodeFailoverTargetSelectionTemplateAndLabels(t *testing.T) {
	sb := FailoverSandbox{SourceNodeID: "source", TemplateID: "base", RequiredLabels: map[string]string{"zone": "west", "pool": ""}}
	node := func(id string, slots int) ObservedNodeHealth {
		return ObservedNodeHealth{NodeID: id, Healthy: true, AvailableSlots: slots, Templates: []string{"other", "base"}, Labels: map[string]string{"zone": "west", "pool": ""}}
	}
	wrong, missing, mismatch := node("wrong", 100), node("missing", 100), node("mismatch", 100)
	wrong.Templates = []string{"other"}
	delete(missing.Labels, "pool")
	mismatch.Labels["zone"] = "east"
	draining, fenced, down := node("draining", 100), node("fenced", 100), node("down", 100)
	draining.Draining, fenced.Fenced, down.Healthy = true, true, false
	rejected := []ObservedNodeHealth{node("source", 100), wrong, missing, mismatch, draining, fenced, down, node("full", 0), node("negative", -1)}
	s := DefaultRelocationTargetSelector{}
	if _, err := s.SelectTarget(t.Context(), sb, rejected); !errors.Is(err, ErrNoHealthyTarget) {
		t.Fatalf("incompatible candidates: %v", err)
	}
	candidates := append(rejected, node("a", 2), node("z", 9), node("b", 9))
	for range 2 {
		got, err := s.SelectTarget(t.Context(), sb, candidates)
		if err != nil || got.NodeID != "b" {
			t.Fatalf("selected %q, want b: %v", got.NodeID, err)
		}
		slices.Reverse(candidates)
	}
}

func TestNodeFailoverFailClosedUnpinnedAndMissingCheckpoint(t *testing.T) {
	f := newFailoverTestCluster(4)
	f.sandboxes[0].CheckpointPinned = false
	f.sandboxes[1].PinnedCheckpointID = ""
	f.sandboxes[2].PinnedManifestSHA256 = ""
	f.missing = f.sandboxes[3].PinnedCheckpointID
	c := newTestFailoverController(t, f.config("ctrl"))
	err := c.ReconcileOnce(t.Context())
	if !errors.Is(err, ErrUnpinnedCheckpoint) || !errors.Is(err, ErrCheckpointMissing) {
		t.Fatalf("missing checkpoint errors: %v", err)
	}
	want := FailoverMetricsSnapshot{NodesDetectedDead: 1, RelocationsAttempted: 4, RelocationsFailed: 4}
	if got := c.Metrics().Snapshot(); got != want || !slices.Equal(f.verified, []string{f.sandboxes[3].SandboxID}) || len(f.restores) != 0 || len(f.updates) != 0 {
		t.Fatalf("metrics=%+v verified=%v restores=%d updates=%d", got, f.verified, len(f.restores), len(f.updates))
	}
	f.requireLeasesFree(t)
}

func TestNodeFailoverMetricsAndPrometheus(t *testing.T) {
	f := newFailoverTestCluster(9)
	f.sandboxes[0].CheckpointPinned = false
	f.sandboxes[1].CheckpointPinned = false
	for _, sb := range f.sandboxes[5:] {
		lease, ok, err := f.leases.TryAcquireRelocationLease(t.Context(), sb.SandboxID, sb.SourceNodeID, "peer", time.Minute)
		if !ok || err != nil {
			t.Fatalf("peer lease: %v", err)
		}
		defer f.leases.ReleaseRelocationLease(t.Context(), lease)
	}
	c := newTestFailoverController(t, f.config("ctrl"))
	if err := c.ReconcileOnce(t.Context()); !errors.Is(err, ErrUnpinnedCheckpoint) {
		t.Fatalf("reconcile error: %v", err)
	}
	want := FailoverMetricsSnapshot{NodesDetectedDead: 1, RelocationsAttempted: 5, RelocationsSucceeded: 3, RelocationsFailed: 2, RelocationsSkippedAlreadyLeased: 4}
	if got := c.Metrics().Snapshot(); got != want {
		t.Fatalf("snapshot=%+v, want %+v", got, want)
	}
	var buf bytes.Buffer
	if err := c.Metrics().WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	var parser expfmt.TextParser
	families, err := parser.TextToMetricFamilies(&buf)
	wantCounters := map[string]float64{
		"cellglen_failover_nodes_detected_dead_total":                1,
		"cellglen_failover_partition_suppressions_total":             0,
		"cellglen_failover_relocations_attempted_total":              5,
		"cellglen_failover_relocations_succeeded_total":              3,
		"cellglen_failover_relocations_failed_total":                 2,
		"cellglen_failover_relocations_skipped_already_leased_total": 4,
	}
	if err != nil || len(families) != len(wantCounters) {
		t.Fatalf("parse Prometheus exposition: families=%d err=%v", len(families), err)
	}
	for name, value := range wantCounters {
		family := families[name]
		if family == nil || family.GetType() != dto.MetricType_COUNTER || family.GetHelp() == "" || len(family.Metric) != 1 || family.Metric[0].GetCounter().GetValue() != value {
			t.Errorf("want %s counter %v with help; got %v", name, value, family)
		}
	}
	r, w := io.Pipe()
	r.Close()
	defer w.Close()
	if err := c.Metrics().WritePrometheus(w); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writer error lost: %v", err)
	}
}

func TestNodeFailoverRunLoopContextCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		f.nodes[0].FencedAt = time.Now()
		cfg := f.config("ctrl")
		cfg.PollInterval = 2 * time.Second
		cfg.DeadNodeGracePeriod = cfg.PollInterval
		c := newTestFailoverController(t, cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		checkProgress := func(observations, relocated int) {
			t.Helper()
			synctest.Wait()
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.observations != observations || len(f.restores) != relocated || len(f.pins) != relocated {
				t.Fatalf("observations=%d restores=%d pins=%d, want %d observations and %d relocations", f.observations, len(f.restores), len(f.pins), observations, relocated)
			}
		}
		checkProgress(1, 0)
		time.Sleep(cfg.PollInterval)
		checkProgress(2, 1)
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("Run returned %v", err)
		}
		f.requireLeasesFree(t)
	})
}

func TestNodeFailoverLeaseExpiryAndTokenValidation(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := &InMemoryFailoverLeaseStore{Now: func() time.Time { return now }}
	acquire := func(source, controller string, want bool) RelocationLease {
		t.Helper()
		lease, ok, err := s.TryAcquireRelocationLease(t.Context(), "sb", source, controller, time.Minute)
		if err != nil || ok != want {
			t.Fatalf("acquire for %s: ok=%v err=%v, want %v", controller, ok, err, want)
		}
		return lease
	}
	first := acquire("source", "a", true)
	if first.Token == "" || first.AcquiredAt != now || first.ExpiresAt != now.Add(time.Minute) {
		t.Fatalf("invalid initial lease: %+v", first)
	}
	acquire("source", "a", false)
	now = first.ExpiresAt.Add(-time.Nanosecond)
	acquire("other-source", "b", false)
	now = first.ExpiresAt
	second := acquire("source", "a", true)
	if first.Token == second.Token || second.Token == "" {
		t.Fatal("lease token reused on expiry")
	}
	if err := s.ReleaseRelocationLease(t.Context(), first); !errors.Is(err, ErrRelocationLeaseHeld) {
		t.Fatalf("stale token release: %v", err)
	}
	acquire("source", "b", false)
	if err := s.ReleaseRelocationLease(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	third := acquire("source", "b", true)
	if err := s.ReleaseRelocationLease(t.Context(), third); err != nil {
		t.Fatal(err)
	}
}

type failoverLeaseProbe struct {
	FailoverLeaseStore
	acquireErr   error
	afterAcquire func(context.Context)
	onRelease    func(context.Context)
}

func (s *failoverLeaseProbe) TryAcquireRelocationLease(ctx context.Context, sandboxID, sourceNodeID, controllerID string, ttl time.Duration) (RelocationLease, bool, error) {
	if s.acquireErr != nil {
		return RelocationLease{}, false, s.acquireErr
	}
	lease, ok, err := s.FailoverLeaseStore.TryAcquireRelocationLease(ctx, sandboxID, sourceNodeID, controllerID, ttl)
	if ok && s.afterAcquire != nil {
		s.afterAcquire(ctx)
	}
	return lease, ok, err
}

func (s *failoverLeaseProbe) ReleaseRelocationLease(ctx context.Context, lease RelocationLease) error {
	if s.onRelease != nil {
		s.onRelease(ctx)
	}
	return s.FailoverLeaseStore.ReleaseRelocationLease(ctx, lease)
}

func TestNodeFailoverLeaseErrorsAndBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		probe := &failoverLeaseProbe{FailoverLeaseStore: f.leases, acquireErr: fmt.Errorf("conflict: %w", ErrRelocationLeaseHeld)}
		cfg := f.config("ctrl")
		cfg.Leases = probe
		c := newTestFailoverController(t, cfg)
		reconcileFailover(t, c)
		probe.acquireErr = errors.New("lease store unavailable")
		if err := c.ReconcileOnce(t.Context()); !errors.Is(err, probe.acquireErr) {
			t.Fatalf("lease error: %v", err)
		}
		probe.acquireErr = nil
		reconcileFailover(t, c)
		want := FailoverMetricsSnapshot{NodesDetectedDead: 1, RelocationsFailed: 1, RelocationsSkippedAlreadyLeased: 1}
		if got := c.Metrics().Snapshot(); got != want || len(f.restores) != 0 {
			t.Fatalf("lease failure metrics=%+v restores=%d", got, len(f.restores))
		}
		time.Sleep(time.Second)
		reconcileFailover(t, c)
		if len(f.pins) != 1 {
			t.Fatal("lease acquisition was not retried")
		}
	})
}

func TestNodeFailoverLateLeaseAcquisitionIsReleasedWithoutRestore(t *testing.T) {
	for _, tc := range []struct {
		name         string
		parent, want time.Duration
	}{
		{name: "default", want: 5 * time.Second},
		{name: "shorter parent", parent: time.Second, want: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFailoverTestCluster(1)
				cfg := f.config("ctrl")
				var releases int
				cfg.Leases = &failoverLeaseProbe{FailoverLeaseStore: f.leases, afterAcquire: func(ctx context.Context) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) != tc.want {
						t.Errorf("acquire deadline = %s from now, want %s", time.Until(deadline), tc.want)
						return
					}
					<-ctx.Done()
				}, onRelease: func(ctx context.Context) {
					releases++
					if err := ctx.Err(); err != nil {
						t.Errorf("late acquisition cleanup inherited cancellation: %v", err)
					}
				}}
				c := newTestFailoverController(t, cfg)
				ctx := t.Context()
				if tc.parent != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.parent)
					defer cancel()
				}
				if err := c.ReconcileOnce(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("late lease acquisition: %v", err)
				}
				if releases != 1 || len(f.verified) != 0 || len(f.restores) != 0 || len(f.updates) != 0 {
					t.Fatalf("late lease was used or leaked: releases=%d verifies=%d restores=%d updates=%d", releases, len(f.verified), len(f.restores), len(f.updates))
				}
				f.requireLeasesFree(t)
			})
		})
	}
}

type failoverListingProbe struct {
	NodeHealthObserver
	list func(context.Context, string) ([]FailoverSandbox, error)
}

func (o failoverListingProbe) ListNodeSandboxes(ctx context.Context, id string) ([]FailoverSandbox, error) {
	return o.list(ctx, id)
}

func TestNodeFailoverTimeoutNeverUsesIncompleteHistory(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit time.Duration
		err   error
	}{
		{name: "late nil error"},
		{name: "late partial result", limit: 2 * time.Second, err: partialFailoverListingError{ErrAmbiguousRecoveryHead}},
		{name: "wrapped deadline in partial result", err: partialFailoverListingError{context.DeadlineExceeded}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFailoverTestCluster(1)
				cfg := f.config("ctrl")
				cfg.NodeListTimeout = tc.limit
				wantBudget := tc.limit
				if wantBudget == 0 {
					wantBudget = 30 * time.Second
				}
				older := slices.Clone(f.sandboxes)
				f.sandboxes[0].PinnedCheckpointID = "newer-head"
				var complete bool
				cfg.Observer = failoverListingProbe{NodeHealthObserver: f, list: func(ctx context.Context, id string) ([]FailoverSandbox, error) {
					if complete {
						return f.ListNodeSandboxes(ctx, id)
					}
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) != wantBudget {
						t.Errorf("list deadline = %s from now, want %s", time.Until(deadline), wantBudget)
						return nil, errors.New("unexpected listing budget")
					}
					if !errors.Is(tc.err, context.DeadlineExceeded) {
						<-ctx.Done()
					}
					return older, tc.err
				}}
				c := newTestFailoverController(t, cfg)
				if err := c.ReconcileOnce(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("incomplete listing did not report its timeout: %v", err)
				}
				if len(f.verified) != 0 || len(f.restores) != 0 {
					t.Fatal("incomplete history authorized the older checkpoint")
				}
				complete = true
				reconcileFailover(t, c)
				if len(f.restores) != 1 || f.restores[0].Sandbox.PinnedCheckpointID != "newer-head" {
					t.Fatalf("complete retry did not recover the newer head: %+v", f.restores)
				}
			})
		})
	}
}

func TestNodeFailoverCancellationReleasesLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(3)
		f.restore = func(ctx context.Context, _ RelocationRestoreRequest) (RelocationResult, error) {
			<-ctx.Done()
			return RelocationResult{}, ctx.Err()
		}
		cfg := f.config("ctrl")
		cfg.MaxConcurrentRelocations = 1
		cfg.LeaseReleaseTimeout = 3 * time.Second
		var releases int
		cfg.Leases = &failoverLeaseProbe{FailoverLeaseStore: f.leases, onRelease: func(ctx context.Context) {
			releases++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != cfg.LeaseReleaseTimeout || ctx.Err() != nil {
				t.Errorf("invalid cleanup context: deadline=%v err=%v", deadline, ctx.Err())
			}
		}}
		c := newTestFailoverController(t, cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- c.ReconcileOnce(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled reconcile: %v", err)
		}
		if releases != 1 || len(f.restores) != 1 || len(f.updates) != 0 {
			t.Fatalf("releases=%d restores=%d updates=%d", releases, len(f.restores), len(f.updates))
		}
		f.requireLeasesFree(t)
	})
}

func TestNodeFailoverTargetAndPinFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		f.nodes[1].AvailableSlots = 0
		c := newTestFailoverController(t, f.config("ctrl"))
		if err := c.ReconcileOnce(t.Context()); !errors.Is(err, ErrNoHealthyTarget) || len(f.restores) != 0 {
			t.Fatalf("no target: err=%v restores=%d", err, len(f.restores))
		}
		f.requireLeasesFree(t)
		f.nodes[1].AvailableSlots = 1
		f.pinErr = errors.New("pin compare failed")
		time.Sleep(time.Second)
		if err := c.ReconcileOnce(t.Context()); !errors.Is(err, f.pinErr) || len(f.updates) != 1 || len(f.pins) != 0 {
			t.Fatalf("pin failure: err=%v updates=%d pins=%d", err, len(f.updates), len(f.pins))
		}
		f.requireLeasesFree(t)
		f.pinErr = nil
		reconcileFailover(t, c)
		if got := c.Metrics().Snapshot(); got.RelocationsFailed != 2 || got.RelocationsSucceeded != 0 || got.RelocationsAttempted != 2 {
			t.Fatalf("failed pin counted as success or retried immediately: %+v", got)
		}
		time.Sleep(2 * time.Second)
		reconcileFailover(t, c)
		if len(f.pins) != 1 || c.Metrics().Snapshot().RelocationsSucceeded != 1 {
			t.Fatal("pin transfer was not retried")
		}
	})
}

func TestNodeFailoverExpiredRestoreCannotCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFailoverTestCluster(1)
		cfg := f.config("ctrl")
		cfg.LeaseTTL = time.Second
		f.restore = func(_ context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
			time.Sleep(2 * time.Second)
			return failoverRestored(req), nil
		}
		c := newTestFailoverController(t, cfg)
		if err := c.ReconcileOnce(t.Context()); !errors.Is(err, context.DeadlineExceeded) || len(f.updates) != 0 || c.Metrics().Snapshot().RelocationsFailed != 1 {
			t.Fatalf("late restore: err=%v updates=%d metrics=%+v", err, len(f.updates), c.Metrics().Snapshot())
		}
	})
}

func TestNodeFailoverRejectsMismatchedRestoreReceipt(t *testing.T) {
	f := newFailoverTestCluster(1)
	f.restore = func(_ context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
		result := failoverRestored(req)
		result.ManifestSHA256 = strings.Repeat("b", 64)
		return result, nil
	}
	c := newTestFailoverController(t, f.config("ctrl"))
	if err := c.ReconcileOnce(t.Context()); err == nil || len(f.updates) != 0 || c.Metrics().Snapshot().RelocationsFailed != 1 {
		t.Fatalf("conflicting receipt: err=%v updates=%d metrics=%+v", err, len(f.updates), c.Metrics().Snapshot())
	}
	f.requireLeasesFree(t)
}

func TestNodeFailoverListingFailureAndWrongSource(t *testing.T) {
	f := newFailoverTestCluster(2)
	other := f.nodes[0]
	other.NodeID = "other"
	// Two fenced sources must stay below the partition threshold.
	f.nodes = append(f.nodes, other, ObservedNodeHealth{NodeID: "peer", Healthy: true})
	listErr := errors.New("source listing unavailable")
	f.sandboxes[0].SourceNodeID = "target"
	f.sandboxes[1].SourceNodeID = "other"
	f.list = func(nodeID string) ([]FailoverSandbox, error) {
		if nodeID == "source" {
			return nil, listErr
		}
		return f.sandboxes, nil
	}
	c := newTestFailoverController(t, f.config("ctrl"))
	if err := c.ReconcileOnce(t.Context()); !errors.Is(err, listErr) {
		t.Fatalf("listing error: %v", err)
	}
	if len(f.restores) != 1 || len(f.pins) != 1 || f.pins[f.sandboxes[1].SandboxID].OldNodeID != "other" {
		t.Fatalf("invalid source relocated or independent work lost: restores=%v pins=%v", f.restores, f.pins)
	}
}

func TestNodeFailoverInvalidConfig(t *testing.T) {
	f := newFailoverTestCluster(0)
	for _, tc := range []struct {
		name   string
		change func(*NodeFailoverConfig)
	}{
		{"controller ID", func(c *NodeFailoverConfig) { c.ControllerID = " " }},
		{"observer", func(c *NodeFailoverConfig) { c.Observer = nil }},
		{"leases", func(c *NodeFailoverConfig) { c.Leases = nil }},
		{"relocator", func(c *NodeFailoverConfig) { c.Relocator = nil }},
		{"grace", func(c *NodeFailoverConfig) { c.DeadNodeGracePeriod = -1 }},
		{"lease TTL", func(c *NodeFailoverConfig) { c.LeaseTTL = -1 }},
		{"concurrency", func(c *NodeFailoverConfig) { c.MaxConcurrentRelocations = -1 }},
		{"poll interval", func(c *NodeFailoverConfig) { c.PollInterval = -1 }},
		{"retry base", func(c *NodeFailoverConfig) { c.RetryBaseBackoff = -1 }},
		{"retry max", func(c *NodeFailoverConfig) { c.RetryMaxBackoff = -1 }},
		{"inverted backoff", func(c *NodeFailoverConfig) { c.RetryBaseBackoff = 2 * time.Minute }},
		{"node list timeout", func(c *NodeFailoverConfig) { c.NodeListTimeout = -1 }},
		{"release timeout", func(c *NodeFailoverConfig) { c.LeaseReleaseTimeout = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.config("ctrl")
			tc.change(&cfg)
			if c, err := NewNodeFailoverController(cfg); c != nil || !errors.Is(err, ErrInvalidFailoverConfig) {
				t.Fatalf("invalid config: controller=%v err=%v", c, err)
			}
		})
	}
}
