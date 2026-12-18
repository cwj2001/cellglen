package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Keep the existing native custody and signed checkpoint store fixtures. Only
// the dependency decision and the boundary before reading an export can vary.
type independentBackingTestEngine struct {
	*remoteSuspensionEngine
	liveRef         bool
	liveBacking     string
	localOnly       bool
	diffHead        string
	diffBase        string
	referenceErr    error
	beforeExport    func(context.Context) error
	beforeInspect   func(context.Context) error
	confirmedAbsent map[string]int
}

var _ worker.IndependentSuspensionBackingEngine = (*independentBackingTestEngine)(nil)
var _ worker.SnapshotCacheAbsenceConfirmer = (*independentBackingTestEngine)(nil)

func (e *independentBackingTestEngine) ConfirmSnapshotCacheAbsent(ctx context.Context, snapshotID string) error {
	if err := e.ProveCheckpointGraphAbsent(ctx, snapshotID); err != nil {
		return err
	}
	e.mu.Lock()
	if e.confirmedAbsent == nil {
		e.confirmedAbsent = map[string]int{}
	}
	e.confirmedAbsent[snapshotID]++
	e.mu.Unlock()
	return nil
}

func (e *independentBackingTestEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, op worker.SuspensionIntent) (string, error) {
	e.mu.Lock()
	localOnly := e.localOnly
	e.mu.Unlock()
	if !localOnly {
		return e.remoteSuspensionEngine.CaptureSuspended(ctx, i, id, op)
	}
	if err := e.ProveResidentPaused(ctx, i); err != nil {
		return "", err
	}
	capture, err := e.model.CaptureCheckpoint(ctx, i, id)
	return capture.Reference, err
}

func (e *independentBackingTestEngine) InspectSuspensionBacking(ctx context.Context, i core.Instance, s core.Snapshot) (worker.CheckpointMember, error) {
	e.mu.Lock()
	hook := e.beforeInspect
	e.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return worker.CheckpointMember{}, err
		}
	}
	return e.remoteSuspensionEngine.InspectSuspensionBacking(ctx, i, s)
}

func (e *independentBackingTestEngine) BackingStillReferenced(ctx context.Context, id, active, backing string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.referenceErr != nil {
		return false, e.referenceErr
	}
	_, live := e.live[id]
	liveMatched := e.liveRef && live && (e.liveBacking == "" || e.liveBacking == backing)
	return liveMatched || active != "" && active == e.diffHead && backing == e.diffBase, ctx.Err()
}

func (e *independentBackingTestEngine) ExportCheckpoint(ctx context.Context, s core.Snapshot, evidence worker.CheckpointCapture, path string) error {
	e.mu.Lock()
	hook := e.beforeExport
	e.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return err
		}
	}
	return e.checkpointBackend.ExportCheckpoint(ctx, s, evidence, path)
}

type independentBackingFixture struct {
	*harness
	e       *independentBackingTestEngine
	service Service
	local   bool
	request CreateRequest
	i       core.Instance
}

func independentBackingServices(t *testing.T, run func(*testing.T, *independentBackingFixture)) {
	t.Helper()
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, _ *remoteSuspensionStore, _ Service, local bool) {
		h.stop()
		h.cfg.MaxSnapshots = 2
		e := &independentBackingTestEngine{remoteSuspensionEngine: base}
		e.restoreVersion = "0.12.0-resumed"
		s := startRemoteSuspensionHarness(t, h, e, local)
		q := suspensionEnvdRequest(t, h)
		i, err := s.Create(t.Context(), q)
		mustOK(t, err)
		run(t, &independentBackingFixture{h, e, s, local, q, i})
	})
}

func (f *independentBackingFixture) hibernate(t *testing.T, op string) core.Snapshot {
	t.Helper()
	ended, err := f.service.(SuspensionService).Suspend(t.Context(), f.i.ID, "hibernate", op)
	mustOK(t, err)
	sameSuspensionIdentity(t, f.i, ended, "hibernated")
	r, err := f.agent.suspension(f.i.ID)
	mustOK(t, err)
	s, phase, err := f.agent.journal.snapshot(r.SnapshotID)
	mustOK(t, err)
	if r.Stage != "hibernated" || phase != "ready" {
		t.Fatalf("hibernate %s left stage %s, snapshot phase %s", op, r.Stage, phase)
	}
	mustOK(t, f.e.ProveSnapshot(t.Context(), s))
	return s
}

func (f *independentBackingFixture) resume(t *testing.T, op string) {
	t.Helper()
	running, err := f.service.(SuspensionService).Resume(t.Context(), f.i.ID, op)
	mustOK(t, err)
	sameSuspensionIdentity(t, f.i, running, "running")
	requireEnvdVersion(t, running, f.e.restoreVersion)
}

func (f *independentBackingFixture) check(t *testing.T, count int, backingIDs ...string) suspensionRecord {
	t.Helper()
	f.agent.mu.Lock()
	defer f.agent.mu.Unlock()
	r, err := f.agent.suspension(f.i.ID)
	mustOK(t, err)
	if f.agent.snapshotCount != count || len(f.agent.reservedSnapshots) != count || len(r.Backings) != len(backingIDs) {
		t.Fatalf("stage %s: snapshots=%d reservations=%d backings=%d, want %d snapshots and %d backings", r.Stage, f.agent.snapshotCount, len(f.agent.reservedSnapshots), len(r.Backings), count, len(backingIDs))
	}
	if r.Stage == "running" && r.SnapshotID != "" {
		t.Fatal("running execution still owns a current restore source")
	}
	for idx, id := range backingIDs {
		_, phase, err := f.agent.journal.snapshot(id)
		mustOK(t, err)
		if r.Backings[idx].SnapshotID != id || phase != suspensionBackingPhase || !f.agent.reservedSnapshots[id] {
			t.Fatalf("backing %d lost its original identity or admission", idx)
		}
	}
	return r
}

func (f *independentBackingFixture) removed(t *testing.T, id string) {
	t.Helper()
	mustOK(t, f.e.ProveSnapshotAbsent(t.Context(), id))
	mustOK(t, f.e.ProveCheckpointGraphAbsent(t.Context(), id))
	_, phase, err := f.agent.journal.snapshot(id)
	mustOK(t, err)
	if phase != "removed" {
		t.Fatalf("absent artifact still has binding phase %s", phase)
	}
}

func (f *independentBackingFixture) remove(t *testing.T) {
	t.Helper()
	mustOK(t, f.service.Remove(t.Context(), f.i.ID))
	mustOK(t, f.e.ProveInstanceAbsent(t.Context(), f.i.ID))
	f.check(t, 0)
	if f.agent.instanceCount != 0 {
		t.Fatal("deleted sandbox still consumes admission")
	}
	refs, err := f.e.SnapshotRefs(t.Context())
	mustOK(t, err)
	if len(refs) != 0 {
		t.Fatalf("native snapshot inventory still contains %d members", len(refs))
	}
}

func TestSuspensionBackingDetachedCycles(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		for cycle := range 6 {
			s := f.hibernate(t, fmt.Sprintf("sleep-%d", cycle))
			f.check(t, 1)
			f.resume(t, fmt.Sprintf("wake-%d", cycle))
			f.check(t, 0)
			f.removed(t, s.ID)
		}
		f.remove(t)
	})
}

func TestSuspensionBackingLiveReferenceUntilRehibernate(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		f.e.mu.Lock()
		f.e.liveRef = true
		f.e.mu.Unlock()
		s := f.hibernate(t, "first")
		for cycle := range 5 {
			f.resume(t, fmt.Sprintf("wake-%d", cycle))
			r := f.check(t, 1, s.ID)
			if r.Backings[0].Kind != "captured" || r.Backings[0].Retiring {
				t.Fatal("live restore lost captured backing custody")
			}
			mustOK(t, f.e.ProveSnapshot(t.Context(), s))
			previous := s.ID
			s = f.hibernate(t, fmt.Sprintf("sleep-%d", cycle))
			f.check(t, 1)
			f.removed(t, previous)
		}
		f.remove(t)
		f.removed(t, s.ID)
	})
}

func TestSuspensionBackingActiveDiffProtectsOnlyItsBase(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		first := f.hibernate(t, "first")
		f.e.mu.Lock()
		f.e.liveRef = true
		f.e.mu.Unlock()
		f.resume(t, "wake-first")
		head, err := core.ExecutionIDForOperation(f.agent.routeTag, true, "hibernate:"+f.i.ID+":second")
		mustOK(t, err)
		f.e.mu.Lock()
		f.e.liveRef, f.e.diffHead, f.e.diffBase = false, head, first.ID
		f.e.mu.Unlock()
		second := f.hibernate(t, "second")
		before := f.check(t, 2, first.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), first))
		// Restoring the detached child may retire only that child, not an older
		// backing that is still referenced by the live execution.
		f.e.mu.Lock()
		f.e.liveRef, f.e.liveBacking = true, first.ID
		f.e.mu.Unlock()
		f.resume(t, "wake-second")
		after := f.check(t, 1, first.ID)
		if !reflect.DeepEqual(before.Backings, after.Backings) {
			t.Fatal("detached child retirement rewrote its older backing")
		}
		f.removed(t, second.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), first))
		f.e.mu.Lock()
		f.e.liveRef, f.e.liveBacking = false, ""
		f.e.mu.Unlock()
		f.hibernate(t, "third")
		f.check(t, 1)
		f.removed(t, first.ID)
		f.remove(t)
	})
}

func TestSuspensionBackingExportCompletionReleasesDetachedSource(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		s := f.hibernate(t, "sleep")
		entered, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		f.e.mu.Lock()
		f.e.beforeExport = func(ctx context.Context) error {
			close(entered)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		f.e.mu.Unlock()
		done := make(chan struct{})
		var version int
		var publishErr error
		go func() {
			defer close(done)
			receipt, err := f.service.PublishCheckpoint(t.Context(), s.ID, "explicit")
			version, publishErr = receipt.Version, err
		}()
		defer func() { unblock(); <-done }()
		select {
		case <-entered:
		case <-done:
			t.Fatalf("publication returned before reading its source: %v", publishErr)
		}
		f.resume(t, "wake")
		f.check(t, 1, s.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), s))
		unblock()
		<-done
		mustOK(t, publishErr)
		if version != 1 {
			t.Fatalf("receipt version %d", version)
		}
		f.check(t, 0)
		f.removed(t, s.ID)
		requireSuspensionEnvdReady(t, f.service, f.request, f.i, f.e.restoreVersion)
		f.remove(t)
	})
}

func TestSuspensionBackingInterruptedExportRetainsSourceUntilRetry(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		s := f.hibernate(t, "sleep")
		f.e.mu.Lock()
		f.e.beforeExport = func(context.Context) error { return errors.New("interrupted export") }
		f.e.mu.Unlock()
		_, err := f.service.PublishCheckpoint(t.Context(), s.ID, "explicit")
		requirePending(t, err)
		f.e.mu.Lock()
		f.e.beforeExport = nil
		f.e.mu.Unlock()
		f.resume(t, "wake")
		f.check(t, 1, s.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), s))
		if _, err = f.service.PublishCheckpoint(t.Context(), s.ID, "different"); !NotAccepted(err) {
			t.Fatal("a new publication acquired a private runtime backing")
		}
		// The durable export also protects the old entry across a second
		// hibernation. Its retry must retire index zero, not the newer pin.
		second := f.hibernate(t, "sleep-again")
		f.check(t, 2, s.ID)
		f.e.mu.Lock()
		f.e.liveRef = true
		f.e.mu.Unlock()
		f.resume(t, "wake-again")
		f.check(t, 2, s.ID, second.ID)
		f.e.mu.Lock()
		f.e.liveRef = false
		f.e.mu.Unlock()
		receipt, err := f.service.PublishCheckpoint(t.Context(), s.ID, "explicit")
		mustOK(t, err)
		if receipt.Version != 1 {
			t.Fatal("retry did not publish the retained source")
		}
		f.check(t, 1, second.ID)
		f.removed(t, s.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), second))
		requireSuspensionEnvdReady(t, f.service, f.request, f.i, f.e.restoreVersion)
		f.remove(t)
	})
}

func TestSuspensionBackingRemoteToLocal(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		_, err := f.service.(SuspensionService).Suspend(t.Context(), f.i.ID, "remote", "remote-sleep")
		mustOK(t, err)
		remote := f.check(t, 0)
		f.resume(t, "remote-wake")
		backed := f.check(t, 1, remote.SnapshotID)
		if backed.Backings[0].Kind != "imported" {
			t.Fatal("remote resume did not retain its imported graph")
		}
		f.agent.releaseUnreferencedBackingsAfterExport(t.Context(), remote.SnapshotID)
		f.check(t, 1, remote.SnapshotID)
		mustOK(t, f.e.ProveCheckpointGraph(t.Context(), remote.SnapshotID, *backed.Backings[0].Graph))
		local := f.hibernate(t, "local-sleep")
		f.check(t, 1)
		f.removed(t, remote.SnapshotID)
		f.remove(t)
		f.removed(t, local.ID)
	})
}

func TestSuspensionBackingRetirementRecoversAfterNativeRemoval(t *testing.T) {
	for _, level := range []string{"hibernate", "remote"} {
		t.Run(level, func(t *testing.T) {
			independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
				f.e.mu.Lock()
				f.e.liveRef = true
				f.e.mu.Unlock()
				_, err := f.service.(SuspensionService).Suspend(t.Context(), f.i.ID, level, "first")
				mustOK(t, err)
				first, err := f.agent.suspension(f.i.ID)
				mustOK(t, err)
				f.resume(t, "wake")
				_, err = f.agent.journal.db.Exec(fmt.Sprintf(`CREATE TRIGGER interrupt_backing BEFORE UPDATE ON bindings
					WHEN OLD.id='%s' AND NEW.phase='removed' BEGIN SELECT RAISE(FAIL,'projection lost'); END`, first.SnapshotID))
				mustOK(t, err)
				_, err = f.service.(SuspensionService).Suspend(t.Context(), f.i.ID, "hibernate", "second")
				requirePending(t, err)
				pending := f.check(t, 2, first.SnapshotID)
				if pending.Stage != "remove-intent" || !pending.Backings[0].Retiring {
					t.Fatal("native removal was not preceded by durable retirement intent")
				}
				mustOK(t, f.e.ProveCheckpointGraphAbsent(t.Context(), first.SnapshotID))
				_, err = f.agent.journal.db.Exec("DROP TRIGGER interrupt_backing")
				mustOK(t, err)
				f.stop()
				f.service = startRemoteSuspensionHarness(t, f.harness, f.e, f.local)
				mustOK(t, f.agent.validateSuspensionBackingOwnership(t.Context()))
				second := f.hibernate(t, "second")
				if second.ID != pending.SnapshotID || f.e.captures != 2 {
					t.Fatal("retirement recovery replayed or replaced the accepted capture")
				}
				f.check(t, 1)
				f.removed(t, first.SnapshotID)
				f.remove(t)
				f.removed(t, second.ID)
			})
		})
	}
}

func TestSuspensionBackingReferenceErrorFailsClosed(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		first := f.hibernate(t, "first")
		f.e.mu.Lock()
		f.e.referenceErr = errors.New("native reference inspection unavailable")
		f.e.mu.Unlock()
		f.resume(t, "wake")
		f.check(t, 1, first.ID)
		f.agent.releaseUnreferencedBackingsAfterExport(t.Context(), first.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), first))
		_, err := f.service.(SuspensionService).Suspend(t.Context(), f.i.ID, "hibernate", "second")
		requirePending(t, err)
		pending := f.check(t, 2, first.ID)
		if pending.Stage != "remove-intent" || pending.Backings[0].Retiring {
			t.Fatal("unproven disposal crossed the retirement intent fence")
		}
		mustOK(t, f.e.ProveSnapshot(t.Context(), first))
		f.e.mu.Lock()
		f.e.referenceErr = nil
		f.e.mu.Unlock()
		_, err = f.service.Reconcile(t.Context(), pending.Key)
		mustOK(t, err)
		if f.check(t, 2, first.ID).Backings[0].Retiring {
			t.Fatal("read-only reconciliation started native disposal")
		}
		mustOK(t, f.e.ProveSnapshot(t.Context(), first))
		f.hibernate(t, "second")
		f.removed(t, first.ID)
		f.remove(t)
	})
}

func TestSuspensionBackingOtherSandboxAndUnreadableReferences(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		s := f.hibernate(t, "sleep")
		db := f.agent.journal.db
		_, err := db.Exec(`INSERT INTO authority(key,value) VALUES('suspension:other',?)`, []byte(fmt.Sprintf(`{"snapshotID":%q}`, s.ID)))
		mustOK(t, err)
		f.resume(t, "wake")
		f.check(t, 1, s.ID)
		_, err = db.Exec(`UPDATE authority SET value=? WHERE key='suspension:other'`, []byte(fmt.Sprintf(`{"backings":[{"snapshotID":%q}]}`, s.ID)))
		mustOK(t, err)
		f.hibernate(t, "next")
		f.check(t, 2, s.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), s))
		_, err = db.Exec(`UPDATE authority SET value='{' WHERE key='suspension:other'`)
		mustOK(t, err)
		f.agent.releaseUnreferencedBackingsAfterExport(t.Context(), s.ID)
		f.check(t, 2, s.ID)
		_, err = db.Exec(`DELETE FROM authority WHERE key='suspension:other'`)
		mustOK(t, err)
		_, err = db.Exec(`INSERT INTO checkpoint_publications VALUES('bad','bad','export','{')`)
		mustOK(t, err)
		f.agent.releaseUnreferencedBackingsAfterExport(t.Context(), s.ID)
		f.check(t, 2, s.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), s))
		_, err = db.Exec(`DELETE FROM checkpoint_publications WHERE key='bad'`)
		mustOK(t, err)
		f.agent.releaseUnreferencedBackingsAfterExport(t.Context(), s.ID)
		f.check(t, 1)
		f.removed(t, s.ID)
		f.remove(t)
	})
}

func TestSuspensionBackingRunningWitnessAllowsOnlyCapturedSubsequence(t *testing.T) {
	witness := backingAuthorityFixture(t)
	imported, captured := witness.Backings[0], witness.Backings[1]
	older := captured
	older.SnapshotID = "older"
	witness.Backings = []suspensionBacking{older, imported, captured}
	for _, test := range []struct {
		name     string
		backings []suspensionBacking
		match    bool
	}{
		{"unchanged", witness.Backings, true},
		{"retire-first", []suspensionBacking{imported, captured}, true},
		{"retire-last", []suspensionBacking{older, imported}, true},
		{"retire-both", []suspensionBacking{imported}, true},
		{"missing-import", []suspensionBacking{older, captured}, false},
		{"reordered", []suspensionBacking{captured, imported}, false},
		{"duplicated", []suspensionBacking{imported, captured, captured}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := witness
			r.Backings = test.backings
			if matchesRunningObservationWitness(witness, r) != test.match {
				t.Fatal("running proof accepted the wrong custody transition")
			}
		})
	}
	for _, change := range []func(*suspensionRecord){
		func(r *suspensionRecord) { r.Format = 0 },
		func(r *suspensionRecord) { r.PreviousKey = "resume:original:other" },
		func(r *suspensionRecord) { r.Backings[1].Graph.Members[0].Digest = "altered" },
		func(r *suspensionRecord) { r.Backings[2].Retiring = true },
	} {
		r := backingAuthorityFixture(t)
		r.Backings = append([]suspensionBacking{older}, r.Backings...)
		change(&r)
		if matchesRunningObservationWitness(witness, r) {
			t.Fatal("altered authority matched the original running witness")
		}
	}
}

func TestSuspensionBackingAlreadyAbsentConfirmsCacheAbsent(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		f.e.mu.Lock()
		f.e.liveRef = true
		f.e.mu.Unlock()
		s := f.hibernate(t, "sleep")
		f.resume(t, "wake")
		f.check(t, 1, s.ID)
		// Simulate crash right after RemoveAll: artifact is already absent on
		// disk before re-hibernation retires the backing.
		f.e.mu.Lock()
		f.e.liveRef = false
		f.e.mu.Unlock()
		mustOK(t, f.e.RemoveSnapshot(t.Context(), s))
		second := f.hibernate(t, "sleep-2")
		f.check(t, 1)
		f.removed(t, s.ID)
		f.e.mu.Lock()
		confirmed := f.e.confirmedAbsent[s.ID]
		f.e.mu.Unlock()
		if confirmed == 0 {
			t.Fatal("already-absent backing recovery did not call ConfirmSnapshotCacheAbsent")
		}
		// Simulate already-absent detached source on resume as well.
		mustOK(t, f.e.RemoveSnapshot(t.Context(), second))
		f.agent.mu.Lock()
		r, err := f.agent.suspension(f.i.ID)
		f.agent.mu.Unlock()
		mustOK(t, err)
		mustOK(t, f.agent.retireLocalSuspensionSource(t.Context(), f.i.ID, r, false, true))
		f.e.mu.Lock()
		confirmed2 := f.e.confirmedAbsent[second.ID]
		f.e.mu.Unlock()
		if confirmed2 == 0 {
			t.Fatal("already-absent local source recovery did not call ConfirmSnapshotCacheAbsent")
		}
		f.remove(t)
	})
}

func TestSuspensionBackingExportCompletesDuringResumeReleasesBacking(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		f.agent.mu.Lock()
		f.agent.policy.MaxSnapshots = 1
		f.agent.mu.Unlock()
		s := f.hibernate(t, "sleep")
		exportEntered, releaseExport := make(chan struct{}), make(chan struct{})
		inspectEntered, releaseInspect := make(chan struct{}), make(chan struct{})
		unblockExport := sync.OnceFunc(func() { close(releaseExport) })
		unblockInspect := sync.OnceFunc(func() { close(releaseInspect) })
		f.e.mu.Lock()
		f.e.beforeExport = func(ctx context.Context) error {
			close(exportEntered)
			select {
			case <-releaseExport:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		f.e.beforeInspect = func(ctx context.Context) error {
			close(inspectEntered)
			select {
			case <-releaseInspect:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		f.e.mu.Unlock()
		exportDone := make(chan error, 1)
		go func() {
			_, err := f.service.PublishCheckpoint(t.Context(), s.ID, "race-export")
			exportDone <- err
		}()
		defer func() { unblockExport(); unblockInspect() }()
		<-exportEntered

		resumeDone := make(chan error, 1)
		go func() {
			_, err := f.service.(SuspensionService).Resume(t.Context(), f.i.ID, "race-wake")
			resumeDone <- err
		}()
		// retainRestoredAncestry has already returned true and entered
		// pinSuspensionBacking while a.active[i.ID] is still held. Finish the
		// export now so releaseExportBacking misses, then let resume finish.
		<-inspectEntered
		unblockExport()
		mustOK(t, <-exportDone)
		unblockInspect()
		mustOK(t, <-resumeDone)

		// Post-resume release must have freed the backing immediately so
		// MaxSnapshots=1 is never stalled.
		f.check(t, 0)
		f.removed(t, s.ID)
		next := f.hibernate(t, "sleep-after-race")
		f.check(t, 1)
		f.remove(t)
		f.removed(t, next.ID)
	})
}

func TestSuspensionBackingLocalOnlyProtectsLiveRawVM(t *testing.T) {
	independentBackingServices(t, func(t *testing.T, f *independentBackingFixture) {
		f.agent.mu.Lock()
		f.agent.checkpoints = nil
		f.agent.mu.Unlock()
		f.e.mu.Lock()
		f.e.liveRef = true
		f.e.localOnly = true
		f.e.mu.Unlock()
		first := f.hibernate(t, "local-only-1")
		f.resume(t, "local-only-wake-1")
		// Live raw VM must keep its snapshot pinned even when checkpoints == nil.
		f.check(t, 1, first.ID)
		mustOK(t, f.e.ProveSnapshot(t.Context(), first))
		second := f.hibernate(t, "local-only-2")
		f.check(t, 1)
		f.removed(t, first.ID)
		// Detached compact snapshot still retires immediately when checkpoints == nil.
		f.e.mu.Lock()
		f.e.liveRef = false
		f.e.mu.Unlock()
		f.resume(t, "local-only-wake-2")
		f.check(t, 0)
		f.removed(t, second.ID)
		f.remove(t)
	})
}
