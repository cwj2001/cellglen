package nodeagent

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/mattn/go-sqlite3"
)

func leavePendingRewind(t *testing.T, h *harness, s Service) (core.Instance, StepCheckpoint) {
	t.Helper()
	ctx := t.Context()
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	id := rewindIdentity(i)
	target := rewindTestCapture(t, h.agent.rewind, id, "target")
	rewindTestCapture(t, h.agent.rewind, id, "current")
	_, err = h.agent.journal.db.Exec(`CREATE TRIGGER fail_rewind_completion BEFORE UPDATE OF generation ON step_catalogs
		WHEN NEW.generation>OLD.generation BEGIN SELECT RAISE(ABORT,'rewind completion unavailable'); END`)
	mustOK(t, err)
	if _, err := h.agent.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: target.Name}); err == nil {
		t.Fatal("test rewind completed instead of leaving a durable target")
	}
	_, err = h.agent.journal.db.Exec("DROP TRIGGER fail_rewind_completion")
	mustOK(t, err)
	checkPendingRewindTarget(t, h.agent, target)
	return i, target
}

func checkPendingRewindTarget(t *testing.T, a *Agent, target StepCheckpoint) {
	t.Helper()
	var snapshotID, ref string
	mustOK(t, a.journal.reader().QueryRow(`SELECT s.snapshot_id,o.value FROM step_catalogs c
		JOIN step_checkpoints s ON s.sandbox_id=c.sandbox_id AND s.sequence=c.pending_sequence
		JOIN authority o ON o.key='step:'||c.sandbox_id||':'||s.snapshot_id
		WHERE c.sandbox_id=?`, target.SandboxID).Scan(&snapshotID, &ref))
	if snapshotID != target.Artifact.Meta["snapshotID"] || ref != target.Artifact.Meta["engineRef"] {
		t.Fatalf("pending rewind lost the exact owned target: snapshot=%q reference=%q", snapshotID, ref)
	}
}

func TestRewindDurableCustodyFenceBlocksIntentAndReentry(t *testing.T) {
	for _, phase := range []string{"ready", "rewind-pending"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			h, _ := guardedRemovalHarness(t)
			e := &nativeStepEngine{stateEngine: h.engine}
			s := startRemoteSuspensionHarness(t, h, e, true)
			a := h.agent
			waitBalloonCapacity(t, a)
			var i core.Instance
			var target StepCheckpoint
			if phase == "rewind-pending" {
				i, target = leavePendingRewind(t, h, s)
			} else {
				var err error
				i, err = s.Create(ctx, h.request())
				mustOK(t, err)
				target = rewindTestCapture(t, a.rewind, rewindIdentity(i), "target")
				rewindTestCapture(t, a.rewind, rewindIdentity(i), "current")
			}
			e.restored = ""
			// Isolate the journal authority; the runtime has not seen the fence.
			_, err := a.journal.db.ExecContext(ctx, "INSERT INTO authority(key,value) VALUES(?,'1')", custodyUnknownKey+i.ID)
			mustOK(t, err)

			_, err = a.rewind.Rewind(ctx, RewindRequest{Identity: rewindIdentity(i), Step: target.Name})
			requireCustodyPending(t, err)
			if e.restored != "" {
				t.Fatal("rewind dispatched native restore despite durable custody fence")
			}
			checkUnpublishedRewind(t, a, target, phase, true)
			if phase == "rewind-pending" {
				// The journal must reject a liveness witness already in hand,
				// not just refuse to retry its pending target.
				requireCustodyPending(t, (agentRewindBackend{a}).recordRewind(ctx, i, target, 0, true))
				checkUnpublishedRewind(t, a, target, phase, true)
			}
		})
	}
}

func TestRewindLateWorkerCustodyFenceRollsBackCompletion(t *testing.T) {
	ctx := t.Context()
	h, _ := guardedRemovalHarness(t)
	e := &nativeStepEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	id := rewindIdentity(i)
	target := rewindTestCapture(t, a.rewind, id, "target")
	rewindTestCapture(t, a.rewind, id, "current")
	reserveGuardedResident(t, h, i.ID)

	// Raise a worker-only fence after final liveness, inside the completion
	// write. A check made only before opening the transaction cannot see it.
	j := a.journal
	setHook := func(hook func(*sqlite3.SQLiteConn) error) {
		t.Helper()
		conn, err := j.db.Conn(ctx)
		mustOK(t, err)
		defer conn.Close()
		mustOK(t, conn.Raw(func(raw any) error { return hook(raw.(*sqlite3.SQLiteConn)) }))
	}
	var fenced bool
	var fenceErr error
	setHook(func(conn *sqlite3.SQLiteConn) error {
		conn.RegisterUpdateHook(func(op int, _ string, table string, _ int64) {
			if op == sqlite3.SQLITE_UPDATE && table == "step_catalogs" && e.restored != "" && !fenced {
				fenceErr = h.resources.RestoreCustodyFence(ctx, i.ID)
				fenced = true
			}
		})
		return nil
	})
	_, err = a.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: target.Name})
	setHook(j.connectHook)

	mustOK(t, fenceErr)
	if !fenced || !h.resources.NativeCustodyUnknown(i.ID) {
		t.Fatal("completion did not encounter the worker fence")
	}
	requireCustodyPending(t, err)
	checkUnpublishedRewind(t, a, target, "rewind-pending", false)
}

func checkUnpublishedRewind(t *testing.T, a *Agent, target StepCheckpoint, phase string, durableFence bool) {
	t.Helper()
	checkCustodyProjection(t, a, target.SandboxID, phase, false, durableFence)
	var generation, active uint64
	var pending sql.NullInt64
	mustOK(t, a.journal.reader().QueryRow(`SELECT generation,active_sequence,pending_sequence FROM step_catalogs
		WHERE sandbox_id=?`, target.SandboxID).Scan(&generation, &active, &pending))
	if generation != 0 || active != 2 || pending.Valid != (phase == "rewind-pending") {
		t.Fatalf("fenced rewind changed the durable catalog: generation=%d active=%d pending=%v", generation, active, pending)
	}
	if pending.Valid {
		checkPendingRewindTarget(t, a, target)
	}
	steps, generation, err := a.rewind.ListStepsWithGeneration(target.SandboxID)
	mustOK(t, err)
	if generation != 0 || len(steps) != 2 || steps[0].Active || steps[1].Name != "current" || !steps[1].Active {
		t.Fatal("fenced rewind published new in-memory generation or active step")
	}
}

func TestBootPreservesPendingRewindAfterAliasRetirement(t *testing.T) {
	for _, name := range []string{"catalog", "legacy"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			h, e, boot := nativeStartupHarness(t)
			s := startRemoteSuspensionHarness(t, h, e, true)
			i, target := leavePendingRewind(t, h, s)
			if name == "legacy" {
				delete(target.Artifact.Meta, rewindVolumeFingerprintKey)
				raw, err := json.Marshal(rewindTarget{Step: target})
				mustOK(t, err)
				_, err = h.agent.journal.db.Exec(`INSERT INTO authority VALUES(?,?);
					DROP TABLE step_checkpoints; DROP TABLE step_catalogs; DELETE FROM authority WHERE key=?`,
					"rewind:"+i.ID, raw, stepCatalogFormatKey)
				mustOK(t, err)
			}
			h.stop()
			endGuardedRun(h, i.ID)
			h.resources = seedRecoveryAlias(t, h.resources, h.cfg, i.ID, "rewinding")
			owned, err := h.resources.HasResponsibility()
			mustOK(t, err)
			if !owned {
				t.Fatal("test did not start with an owned worker alias")
			}
			mustOK(t, h.resources.RetireOrphanAlias(ctx, i.ID, recoveryNativeID, h.cfg.Worker.Home))
			owned, err = h.resources.HasResponsibility()
			mustOK(t, err)
			if owned {
				t.Fatal("native alias retirement left worker custody behind")
			}

			*boot = "abcdef01-1234-4123-8123-123456789abc"
			s = startRemoteSuspensionHarness(t, h, e, true)
			pending, err := s.Instance(ctx, i.ID)
			requirePending(t, err)
			if pending.State != "rewind-pending" {
				t.Fatalf("boot changed the rewind disposition to %q", pending.State)
			}
			checkPendingRewindTarget(t, h.agent, target)
			result, err := h.agent.rewind.Rewind(ctx, RewindRequest{Identity: rewindIdentity(i), Step: target.Name})
			mustOK(t, err)
			if result.Generation != 1 || e.restored != target.Artifact.Meta["snapshotID"] {
				t.Fatalf("rewind retry lost its original target: generation=%d restored=%q", result.Generation, e.restored)
			}
			mustOK(t, s.Remove(ctx, i.ID))
		})
	}
}

func TestBootRejectsUnauthenticatedPendingRewind(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"foreign sandbox owner", `UPDATE bindings SET payload=json_set(CAST(payload AS TEXT),'$.owner.nodeId','foreign') WHERE id=?`},
		{"missing pending target", `UPDATE step_catalogs SET pending_sequence=NULL WHERE sandbox_id=?`},
		{"missing target ownership", `DELETE FROM authority WHERE key=?`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, boot := nativeStartupHarness(t)
			s := startRemoteSuspensionHarness(t, h, e, true)
			i, target := leavePendingRewind(t, h, s)
			key := i.ID
			if tc.name == "missing target ownership" {
				key = stepOwnershipKey(i.ID, target.Artifact.Meta["snapshotID"])
			}
			_, err := h.agent.journal.db.Exec(tc.change, key)
			mustOK(t, err)
			h.stop()
			*boot = "abcdef01-1234-4123-8123-123456789abc"
			a, err := NewLocal(h.cfg, e, h.resources)
			if err == nil {
				a.Close()
			}
			if !errors.Is(err, errInvalidStepCatalog) {
				t.Fatalf("boot did not reject invalid rewind authority before native retirement: %v", err)
			}
			alive, err := e.IsRunning(t.Context(), i)
			mustOK(t, err)
			if !alive {
				t.Fatal("boot dispatched native removal despite invalid rewind authority")
			}
		})
	}
}

func TestGuardedRemovalCancelsPendingRewindOnlyAfterProof(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	s := startRemoteSuspensionHarness(t, h, e, true)
	waitBalloonCapacity(t, h.agent)
	i, target := leavePendingRewind(t, h, s)
	a := h.agent
	ordinary := e.ordinary.Load()
	a.notifyUnknownCustody(i.ID)
	requireCustodyPending(t, s.Remove(ctx, i.ID)) // The guarded proof sees the resident still alive.
	checkCustodyProjection(t, a, i.ID, "rewind-pending", false, true)
	checkPendingRewindTarget(t, a, target)

	endGuardedRun(h, i.ID)
	_, err := a.journal.db.Exec(`CREATE TRIGGER fail_rewind_retirement BEFORE DELETE ON step_catalogs
		BEGIN SELECT RAISE(ABORT,'rewind retirement unavailable'); END`)
	mustOK(t, err)
	requireCustodyPending(t, s.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "rewind-pending", false, true)
	checkPendingRewindTarget(t, a, target)
	_, err = a.journal.db.Exec("DROP TRIGGER fail_rewind_retirement")
	mustOK(t, err)

	mustOK(t, s.Remove(ctx, i.ID))
	mustOK(t, s.Remove(ctx, i.ID))
	checkRetiredRewind(t, h, i.ID)
	if e.ordinary.Load() != ordinary || e.guarded.Load() != 3 {
		t.Fatalf("rewind did not use exactly the guarded absence attempts: ordinary=%d guarded=%d", e.ordinary.Load()-ordinary, e.guarded.Load())
	}
}

func TestGuardedPendingRewindRemovalRetriesTerminalSettlementAfterReboot(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	boot := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return boot, nil }
	s := startRemoteSuspensionHarness(t, h, e, true)
	waitBalloonCapacity(t, h.agent)
	i, _ := leavePendingRewind(t, h, s)
	a := h.agent
	a.notifyUnknownCustody(i.ID)
	endGuardedRun(h, i.ID)
	_, err := a.journal.db.Exec(`CREATE TRIGGER fail_rewind_terminal BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='removed' BEGIN SELECT RAISE(ABORT,'terminal settlement unavailable'); END`)
	mustOK(t, err)
	requireCustodyPending(t, s.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "unknown", false, true)
	if _, err := a.rewind.ListSteps(i.ID); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("proved removal left the cancelled steps visible: %v", err)
	}
	_, err = a.journal.db.Exec("DROP TRIGGER fail_rewind_terminal")
	mustOK(t, err)
	h.stop()

	boot = "abcdef01-1234-4123-8123-123456789abc"
	s = startRemoteSuspensionHarness(t, h, e, true)
	checkRetiredRewind(t, h, i.ID)
	mustOK(t, s.Remove(ctx, i.ID))
	if e.guarded.Load() != 2 {
		t.Fatalf("post-proof failure was not retried through guarded boot removal: %d attempts", e.guarded.Load())
	}
}

func TestOrdinaryPurgeCannotCancelPendingRewind(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	s := startRemoteSuspensionHarness(t, h, e, true)
	waitBalloonCapacity(t, h.agent)
	i, target := leavePendingRewind(t, h, s)
	ordinary := e.ordinary.Load()
	if err := h.agent.rewind.PurgeSandbox(ctx, i.ID); !errors.Is(err, ErrRewindInProgress) {
		t.Fatalf("ordinary purge did not protect the pending target: %v", err)
	}
	checkCustodyProjection(t, h.agent, i.ID, "rewind-pending", false, false)
	checkPendingRewindTarget(t, h.agent, target)
	// Unlike a standalone catalog purge, an explicit DELETE owns the
	// execution reservation and retires the native execution first.
	mustOK(t, s.Remove(ctx, i.ID))
	if e.ordinary.Load() != ordinary+1 || e.guarded.Load() != 0 {
		t.Fatal("explicit DELETE did not use ordinary native retirement")
	}
	checkRetiredRewind(t, h, i.ID)
}

func checkRetiredRewind(t *testing.T, h *harness, sid string) {
	t.Helper()
	a := h.agent
	checkCustodyProjection(t, a, sid, "removed", false, false)
	checkCustodyMarker(t, a, sid, false)
	var generation int64
	if err := a.journal.reader().QueryRow("SELECT generation FROM step_catalogs WHERE sandbox_id=?", sid).Scan(&generation); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("terminal removal retained a step catalog: generation=%d err=%v", generation, err)
	}
	refs, err := h.engine.SnapshotRefs(t.Context())
	mustOK(t, err)
	if len(refs) != 0 || a.hasUnknownCustody(sid) {
		t.Fatalf("terminal removal retained native snapshots or custody: %v", refs)
	}
}
