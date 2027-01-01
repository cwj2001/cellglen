package nodeagent

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type suspensionRemovalOptions struct {
	failRemove, withoutConfirmation, leaveResident, loseArtifact bool
}

type suspensionRemovalProbe struct {
	*suspensionStateEngine
	options suspensionRemovalOptions
	calls   []string
}

func (e *suspensionRemovalProbe) note(call string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, call)
}

func (e *suspensionRemovalProbe) expectCalls(t *testing.T, want ...string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.Equal(e.calls, want) {
		t.Fatalf("removal evidence sequence = %v, want %v", e.calls, want)
	}
}

func (e *suspensionRemovalProbe) ProveInstanceAbsent(ctx context.Context, id string) error {
	e.note("absence")
	return e.suspensionStateEngine.ProveInstanceAbsent(ctx, id)
}

func (e *suspensionRemovalProbe) ProveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.note("artifact")
	return e.stateEngine.ProveSnapshot(ctx, s)
}

func (e *suspensionRemovalProbe) Remove(ctx context.Context, i core.Instance) error {
	e.note("remove")
	if e.options.leaveResident {
		return nil
	}
	if err := e.stateEngine.Remove(ctx, i); err != nil {
		return err
	}
	if e.options.loseArtifact {
		e.mu.Lock()
		clear(e.artifacts)
		e.mu.Unlock()
	}
	return nil
}

type suspensionRemovalSettlementEngine struct {
	*suspensionRemovalProbe
	resources *worker.NodeResources
	unsettled atomic.Bool
	removals  atomic.Int64
}

func (e *suspensionRemovalSettlementEngine) Remove(ctx context.Context, i core.Instance) error {
	e.removals.Add(1)
	if err := e.suspensionRemovalProbe.Remove(ctx, i); err != nil {
		return err
	}
	if e.options.failRemove {
		return errors.New("native removal not durably settled")
	}
	return nil
}

func (e *suspensionRemovalSettlementEngine) ConfirmInstanceAbsent(ctx context.Context, id, home string) error {
	e.note("confirm")
	if err := e.suspensionStateEngine.ProveInstanceAbsent(ctx, id); err != nil {
		return err
	}
	if e.unsettled.Load() {
		return errors.New("native removal not durably settled")
	}
	return e.resources.ConfirmAbsent(id, home)
}

func newSuspensionRemovalSettlementFixture(t *testing.T, options suspensionRemovalOptions) (*harness, Service, *suspensionRemovalSettlementEngine, core.Instance) {
	t.Helper()
	ctx := t.Context()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 1 << 30,
	}, &staticDiskObservationSource{obs: worker.ResourceObservation{CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30}})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 12000, 12003)
	e := &suspensionRemovalSettlementEngine{
		suspensionRemovalProbe: &suspensionRemovalProbe{
			suspensionStateEngine: &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}},
			options:               options,
		},
		resources: r,
	}
	var engine worker.Engine = e
	if options.withoutConfirmation {
		engine = e.suspensionRemovalProbe
	}
	s := startRemoteSuspensionHarness(t, h, engine, true)
	waitBalloonCapacity(t, h.agent)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	claim, err := r.Acquire(ctx, i.ID, h.cfg.Worker.Home, 1000, suspensionRemovalCharge)
	mustOK(t, err)
	mustOK(t, claim.Finish(true, true))
	return h, s, e, i
}

const suspensionRemovalCharge = 64 << 20

func TestSuspensionRemovalProofSequence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options suspensionRemovalOptions
		pending bool
		charged bool
		calls   []string
	}{
		{name: "guarded", calls: []string{"artifact", "remove", "confirm", "artifact"}},
		{name: "without-confirmation", options: suspensionRemovalOptions{withoutConfirmation: true}, calls: []string{"artifact", "remove", "absence", "artifact"}},
		{name: "guarded-resident-remains", options: suspensionRemovalOptions{leaveResident: true}, pending: true, charged: true, calls: []string{"artifact", "remove", "confirm"}},
		{name: "legacy-resident-remains", options: suspensionRemovalOptions{withoutConfirmation: true, leaveResident: true}, pending: true, charged: true, calls: []string{"artifact", "remove", "absence"}},
		{name: "artifact-lost-after-removal", options: suspensionRemovalOptions{loseArtifact: true}, pending: true, calls: []string{"artifact", "remove", "confirm", "artifact"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h, s, e, i := newSuspensionRemovalSettlementFixture(t, tc.options)
			got, err := s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "removal-proof")
			if tc.pending {
				requirePending(t, err)
				record, err := h.agent.suspension(i.ID)
				mustOK(t, err)
				if record.Stage != "remove-intent" {
					t.Fatalf("unproven removal advanced to %q", record.Stage)
				}
			} else {
				mustOK(t, err)
				sameSuspensionIdentity(t, i, got, "hibernated")
			}
			e.expectCalls(t, tc.calls...)
			var want int64
			if tc.charged {
				want = suspensionRemovalCharge
			}
			if got := h.resources.Status().CommittedMemoryBytes; got != want {
				t.Fatalf("committed memory = %d, want %d", got, want)
			}
		})
	}
}

func TestSuspensionReconcileWaitsForNativeRemovalSettlement(t *testing.T) {
	ctx := t.Context()
	h, s, e, i := newSuspensionRemovalSettlementFixture(t, suspensionRemovalOptions{failRemove: true})
	r := h.resources
	e.unsettled.Store(true)
	_, err := s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "settlement")
	requirePending(t, err)
	mustOK(t, e.suspensionStateEngine.ProveInstanceAbsent(ctx, i.ID))
	e.expectCalls(t, "artifact", "remove")
	pending, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	if pending.Stage != "remove-intent" {
		t.Fatalf("failed removal did not preserve the removal intent: %q", pending.Stage)
	}
	_, err = s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "settlement")
	requirePending(t, err)
	report, err := s.Reconcile(ctx, pending.Key)
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || r.Status().CommittedMemoryBytes != suspensionRemovalCharge || e.removals.Load() != 1 {
		t.Fatalf("reconciliation forgot unsettled residency or replayed native removal: %+v", report)
	}
	e.unsettled.Store(false)
	report, err = s.Reconcile(ctx, pending.Key)
	mustOK(t, err)
	if report.Recovered != 1 || len(report.Unknown) != 0 || r.Status().CommittedMemoryBytes != 0 || e.removals.Load() != 1 {
		t.Fatalf("reconciliation did not settle without replay: %+v", report)
	}
	e.expectCalls(t, "artifact", "remove", "absence", "confirm", "absence", "confirm", "absence", "confirm", "artifact")
	got, err := s.Instance(ctx, i.ID)
	mustOK(t, err)
	sameSuspensionIdentity(t, i, got, "hibernated")
}

func TestRemoveReconcileRetriesNativeRemovalSettlement(t *testing.T) {
	ctx := t.Context()
	h, s, e, i := newSuspensionRemovalSettlementFixture(t, suspensionRemovalOptions{})
	_, err := h.agent.journal.db.Exec(`CREATE TRIGGER stop_removal_projection BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='removed' BEGIN SELECT RAISE(ABORT, 'removal projection interrupted'); END`)
	mustOK(t, err)
	requirePending(t, s.Remove(ctx, i.ID))
	mustOK(t, e.ProveInstanceAbsent(ctx, i.ID))
	_, err = h.agent.journal.db.Exec(`DROP TRIGGER stop_removal_projection`)
	mustOK(t, err)

	e.unsettled.Store(true)
	key := "remove:" + i.ID
	report, err := s.Reconcile(ctx, key)
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "resource_release_unconfirmed" ||
		h.resources.Status().CommittedMemoryBytes != suspensionRemovalCharge {
		t.Fatalf("removal reconciliation crossed the durability failure: %+v", report)
	}
	e.unsettled.Store(false)
	report, err = s.Reconcile(ctx, key)
	mustOK(t, err)
	if report.Recovered != 1 || len(report.Unknown) != 0 || h.resources.Status().CommittedMemoryBytes != 0 || e.removals.Load() != 1 {
		t.Fatalf("removal completion was not retried without native replay: %+v", report)
	}
}
