package nodeagent

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type suspensionRemovalSettlementEngine struct {
	*suspensionStateEngine
	resources  *worker.NodeResources
	failRemove bool
	unsettled  atomic.Bool
	removals   atomic.Int64
}

func (e *suspensionRemovalSettlementEngine) Remove(ctx context.Context, i core.Instance) error {
	e.removals.Add(1)
	if err := e.stateEngine.Remove(ctx, i); err != nil {
		return err
	}
	if e.failRemove {
		return errors.New("native removal not durably settled")
	}
	return nil
}

func (e *suspensionRemovalSettlementEngine) ConfirmInstanceAbsent(ctx context.Context, id, home string) error {
	if err := e.ProveInstanceAbsent(ctx, id); err != nil {
		return err
	}
	if e.unsettled.Load() {
		return errors.New("native removal not durably settled")
	}
	return e.resources.ConfirmAbsent(id, home)
}

func newSuspensionRemovalSettlementFixture(t *testing.T, failRemove bool) (*harness, Service, *suspensionRemovalSettlementEngine, core.Instance) {
	t.Helper()
	ctx := t.Context()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 1 << 30,
	}, &staticDiskObservationSource{obs: worker.ResourceObservation{CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30}})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 12000, 12003)
	e := &suspensionRemovalSettlementEngine{
		suspensionStateEngine: &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}},
		resources:             r,
		failRemove:            failRemove,
	}
	s := startRemoteSuspensionHarness(t, h, e, true)
	waitBalloonCapacity(t, h.agent)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	claim, err := r.Acquire(ctx, i.ID, h.cfg.Worker.Home, 1000, suspensionRemovalCharge)
	mustOK(t, err)
	mustOK(t, claim.Finish(true, true))
	return h, s, e, i
}

const suspensionRemovalCharge = 64 << 20

func TestSuspensionReconcileWaitsForNativeRemovalSettlement(t *testing.T) {
	ctx := t.Context()
	h, s, e, i := newSuspensionRemovalSettlementFixture(t, true)
	r := h.resources
	e.unsettled.Store(true)
	_, err := s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "settlement")
	requirePending(t, err)
	mustOK(t, e.ProveInstanceAbsent(ctx, i.ID))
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
	got, err := s.Instance(ctx, i.ID)
	mustOK(t, err)
	sameSuspensionIdentity(t, i, got, "hibernated")
}

func TestRemoveReconcileRetriesNativeRemovalSettlement(t *testing.T) {
	ctx := t.Context()
	h, s, e, i := newSuspensionRemovalSettlementFixture(t, false)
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
