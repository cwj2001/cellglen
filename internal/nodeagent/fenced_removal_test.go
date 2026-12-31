package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

type guardedRemovalEngine struct {
	*volumeEngine
	resources   *worker.NodeResources
	provisioned func(context.Context, core.Instance) error
	prove       func(context.Context, core.Instance) error
	inventory   func()
	guarded     atomic.Int32
	ordinary    atomic.Int32
	guestVolume atomic.Int32
}

func (e *guardedRemovalEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	out, err := e.volumeEngine.Provision(ctx, i, s)
	if err == nil && e.provisioned != nil {
		err = e.provisioned(ctx, i)
	}
	return out, err
}

func (e *guardedRemovalEngine) Remove(ctx context.Context, i core.Instance) error {
	e.ordinary.Add(1)
	return e.volumeEngine.Remove(ctx, i)
}

func (e *guardedRemovalEngine) RemoveFenced(ctx context.Context, i core.Instance) error {
	e.guarded.Add(1)
	if e.prove != nil {
		if err := e.prove(ctx, i); err != nil {
			return err
		}
	}
	if alive, err := e.IsRunning(ctx, i); err != nil || alive {
		return errors.New("native absence unproven")
	}
	return e.resources.ConfirmAbsent(i.ID, e.cfg.Home)
}

func (e *guardedRemovalEngine) RunningIDs(ctx context.Context) (map[string]bool, error) {
	if e.inventory != nil {
		e.inventory()
	}
	return e.volumeEngine.RunningIDs(ctx)
}

func (e *guardedRemovalEngine) UnmountGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error {
	e.guestVolume.Add(1)
	return errors.New("unexpected guest volume unmount")
}

func (e *guardedRemovalEngine) SyncGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error {
	e.guestVolume.Add(1)
	return errors.New("unexpected guest volume sync")
}

func guardedRemovalHarness(t *testing.T) (*harness, *guardedRemovalEngine) {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: worker.MeasuredHeadroom,
		MemoryPoolBytes: 4 << 30, AllowCrashRebootRebind: true,
	}, &staticDiskObservationSource{obs: worker.ResourceObservation{CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30}})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 12000, 12015)
	return h, &guardedRemovalEngine{volumeEngine: fenceTestVolumeEngine(h), resources: r}
}

func reserveGuardedResident(t *testing.T, h *harness, id string) {
	t.Helper()
	claim, err := h.resources.Acquire(t.Context(), id, h.cfg.Worker.Home, 1000, 64<<20)
	mustOK(t, err)
	mustOK(t, claim.Finish(true, true))
}

func endGuardedRun(h *harness, id string) {
	h.engine.mu.Lock()
	delete(h.engine.live, id)
	h.engine.mu.Unlock()
}

func TestFencedRemovalRequiresProofBeforeTouchingVolumes(t *testing.T) {
	for _, mode := range []string{"agent-only", "worker-only", "worker-after-admission"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			h, e := guardedRemovalHarness(t)
			manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work")
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			startRemoteSuspensionHarness(t, h, e, true)
			a := h.agent
			waitBalloonCapacity(t, a)
			q := h.request()
			q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
			i, err := a.Create(ctx, q)
			mustOK(t, err)
			stage := e.drives[0].HostPath
			writeVolumeMarker(t, stage, "untrusted live writes")
			lease, err := catalog.GetAttachment(ctx, "work", i.ID)
			mustOK(t, err)
			puts := objects.puts.Load()
			switch mode {
			case "agent-only":
				a.fenceCustody(i.ID)
			case "worker-only":
				reserveGuardedResident(t, h, i.ID)
				mustOK(t, h.resources.RestoreCustodyFence(ctx, i.ID))
			case "worker-after-admission":
				reserveGuardedResident(t, h, i.ID)
				a.mu.Lock()
				a.journal.commitAdmission = func(tx *sql.Tx) error {
					if err := tx.Commit(); err != nil {
						return err
					}
					return h.resources.RestoreCustodyFence(ctx, i.ID)
				}
				a.mu.Unlock()
			}
			a.mu.Lock()
			agentFence := a.custodyUnknown[i.ID]
			a.mu.Unlock()
			if mode != "agent-only" && agentFence {
				t.Fatal("test did not isolate worker custody from agent custody")
			}
			e.prove = func(ctx context.Context, proved core.Instance) error {
				current, err := catalog.GetAttachment(ctx, "work", proved.ID)
				if err != nil || current.FenceToken != lease.FenceToken || current.State != lease.State {
					t.Errorf("lease changed before guarded proof: %+v, %v", current, err)
				}
				set, unlock := a.lockVolumes(proved.ID)
				defer unlock()
				if len(set.bindings) != 1 || set.bindings[0].abort || set.bindings[0].detached || set.removePrepared {
					t.Error("volume disposition changed before guarded proof")
				}
				return nil
			}
			requireCustodyPending(t, a.Remove(ctx, i.ID))
			checkCustodyProjection(t, a, i.ID, "unknown", false, true)
			checkVolumeMarker(t, stage, "untrusted live writes")
			a.mu.Lock()
			a.journal.commitAdmission = nil
			a.mu.Unlock()
			endGuardedRun(h, i.ID)
			mustOK(t, a.Remove(ctx, i.ID))
			mustOK(t, a.Remove(ctx, i.ID))
			checkCustodyProjection(t, a, i.ID, "removed", false, false)
			checkCustodyMarker(t, a, i.ID, false)
			if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
				t.Fatalf("lease retained after guarded cleanup: %v", err)
			}
			if e.guarded.Load() != 2 || e.ordinary.Load() != 0 || e.guestVolume.Load() != 0 || objects.puts.Load() != puts || a.hasUnknownCustody(i.ID) {
				t.Fatalf("incorrect guarded cleanup: guarded=%d ordinary=%d guest=%d puts=%d", e.guarded.Load(), e.ordinary.Load(), e.guestVolume.Load(), objects.puts.Load()-puts)
			}
		})
	}
}

func TestWorkerOnlyCustodyBlocksSandboxTransitions(t *testing.T) {
	ctx := t.Context()
	h, guarded := guardedRemovalHarness(t)
	e := &liveTestEngine{volumeEngine: guarded.volumeEngine, slots: 1}
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	store := installTestVolumes(t, a, "work")
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	reserveGuardedResident(t, h, i.ID)
	mustOK(t, h.resources.RestoreCustodyFence(ctx, i.ID))
	a.mu.Lock()
	agentFence := a.custodyUnknown[i.ID]
	a.mu.Unlock()
	if agentFence || !h.resources.NativeCustodyUnknown(i.ID) {
		t.Fatal("fixture did not isolate the worker fence")
	}
	checkCustodyProjection(t, a, i.ID, "ready", false, false)

	_, done, err := a.LocalRewind(ctx, i, true)
	if done != nil {
		done()
	}
	requireCustodyPending(t, err)
	_, err = a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work", MountPath: "/data"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("worker fence did not bar live volume attachment: %v", err)
	}
	_, err = a.Suspend(ctx, i.ID, "resident", "pause")
	requireCustodyPending(t, err)

	checkCustodyProjection(t, a, i.ID, "ready", false, false)
	if _, err := store.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("worker-only fence unexpectedly acquired a volume lease: %v", err)
	}
	if len(e.attached) != 0 || e.pauseCalls != 0 {
		t.Fatalf("worker-only fence reached native transitions: attach=%d pause=%d", len(e.attached), e.pauseCalls)
	}
}

func TestFencedRemovalPreservesDetachedVolumePublication(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	writeVolumeMarker(t, e.drives[0].HostPath, "proved detached data")
	// Model a completed hot detach whose publication was interrupted after
	// the durable drive-detach proof, but before the upload or lease return.
	set, unlock := a.lockVolumes(i.ID)
	set.bindings[0].markDetached()
	err = a.saveVolumeSlots(ctx, i.ID, set)
	unlock()
	mustOK(t, err)
	puts := objects.puts.Load()
	a.fenceCustody(i.ID)
	requireCustodyPending(t, a.Remove(ctx, i.ID))
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); err != nil || objects.puts.Load() != puts {
		t.Fatalf("unproved native removal altered a detached lease: %v", err)
	}
	endGuardedRun(h, i.ID)
	mustOK(t, a.Remove(ctx, i.ID))
	q = h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	_, err = a.Create(ctx, q)
	mustOK(t, err)
	checkVolumeMarker(t, e.drives[0].HostPath, "proved detached data")
}

func TestFencedRemovalReplaysAfterWorkerSettlement(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	reserveGuardedResident(t, h, i.ID)
	mustOK(t, h.resources.RestoreCustodyFence(ctx, i.ID))
	endGuardedRun(h, i.ID)
	_, err = a.journal.db.Exec(`CREATE TEMP TRIGGER interrupt_fenced_terminal BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='removed' BEGIN SELECT RAISE(ABORT,'agent terminal write lost'); END`)
	mustOK(t, err)
	requireCustodyPending(t, a.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "unknown", false, true)
	if h.resources.NativeCustodyUnknown(i.ID) || h.resources.Status().TrackedResidents != 0 || e.guarded.Load() != 1 {
		t.Fatal("worker settlement did not precede the failed agent commit")
	}

	h.stop()
	startRemoteSuspensionHarness(t, h, e, true)
	a = h.agent
	if !a.hasUnknownCustody(i.ID) || h.resources.NativeCustodyUnknown(i.ID) {
		t.Fatal("startup did not retain only the unreconciled agent fence")
	}
	mustOK(t, a.Remove(ctx, i.ID))
	mustOK(t, a.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "removed", false, false)
	var ports int
	mustOK(t, a.journal.db.QueryRow("SELECT COUNT(*) FROM binding_ports WHERE id=?", i.ID).Scan(&ports))
	if ports != 0 || a.hasUnknownCustody(i.ID) || e.guarded.Load() != 2 || e.ordinary.Load() != 0 {
		t.Fatal("guarded replay leaked admission or repeated the wrong native operation")
	}
}

func TestCustodyRestoredBeforeStartupInventory(t *testing.T) {
	for _, evidence := range []string{"marker-only", "sql-only"} {
		t.Run(evidence, func(t *testing.T) {
			ctx := t.Context()
			h, e := guardedRemovalHarness(t)
			startRemoteSuspensionHarness(t, h, e, true)
			a := h.agent
			waitBalloonCapacity(t, a)
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			reserveGuardedResident(t, h, i.ID)
			if evidence == "marker-only" {
				_, err = a.journal.db.Exec(`CREATE TEMP TRIGGER interrupt_async_custody BEFORE UPDATE OF phase ON bindings
					WHEN NEW.phase='unknown' BEGIN SELECT RAISE(ABORT,'agent custody journal unavailable'); END`)
				mustOK(t, err)
			}
			// Invoke the pager notification sink; leave worker SQL unprojected
			// to model a restart immediately after this independent write.
			a.notifyUnknownCustody(i.ID)
			if evidence == "marker-only" {
				checkCustodyMarker(t, a, i.ID, true)
				checkCustodyProjection(t, a, i.ID, "ready", false, false)
			} else {
				checkCustodyMarker(t, a, i.ID, false)
				checkIndeterminateStart(t, a, i.ID)
			}
			if h.resources.NativeCustodyUnknown(i.ID) || h.resources.Status().CommittedMemoryBytes != 0 {
				t.Fatal("fixture already projected the worker's measured-headroom debit")
			}
			h.stop()
			e.inventory = func() {
				if !h.resources.NativeCustodyUnknown(i.ID) || h.resources.Status().CommittedMemoryBytes != 64<<20 {
					t.Error("worker custody was not promoted before native inventory")
				}
			}
			startRemoteSuspensionHarness(t, h, e, true)
			checkIndeterminateStart(t, h.agent, i.ID)
			checkCustodyMarker(t, h.agent, i.ID, false)
		})
	}
}

func TestStartupFinalizationPreservesProjectedCustody(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	e.provisioned = func(ctx context.Context, i core.Instance) error {
		// Exercise the finalizer's transaction check even if the only
		// available asynchronous custody evidence is already in SQLite.
		return a.persistUnknownCustody(ctx, i.ID)
	}
	req := h.request()
	_, err := a.Create(ctx, req)
	requireCustodyPending(t, err)
	checkIndeterminateStart(t, a, req.ID)
	var ready bool
	mustOK(t, a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM deadlines WHERE id=?)", req.ID).Scan(&ready))
	if ready || !a.hasUnknownCustody(req.ID) || e.guarded.Load() != 0 || e.ordinary.Load() != 0 {
		t.Fatal("startup completion overwrote projected custody")
	}
}

func TestCustodyRetryCannotReviveTerminalBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	h, e := guardedRemovalHarness(t)
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	// Leave a marker retry with no independent evidence yet. Have the
	// terminal write own the SQLite writer before the retry can project it.
	a.fenceCustody(i.ID)
	a.mu.Lock()
	a.pendingCustodyPersist = map[string]bool{i.ID: false}
	a.lastPruneAt = a.wallTime().Add(time.Hour)
	a.mu.Unlock()
	tx, err := a.journal.db.BeginTx(ctx, nil)
	mustOK(t, err)
	defer tx.Rollback()
	mustOK(t, terminalBinding(tx, i.ID, "removed"))
	waits := a.journal.db.Stats().WaitCount
	done := make(chan error, 1)
	go func() { done <- a.retryPendingCustody(ctx) }()
	for a.journal.db.Stats().WaitCount == waits {
		select {
		case <-ctx.Done():
			t.Fatal("custody retry did not reach terminal writer")
		case <-time.After(time.Millisecond):
		}
	}
	mustOK(t, tx.Commit())
	mustOK(t, <-done)
	checkCustodyProjection(t, a, i.ID, "removed", false, false)
	checkCustodyMarker(t, a, i.ID, false)
	if a.hasUnknownCustody(i.ID) {
		t.Fatal("stale retry revived the terminal fence")
	}
}

func TestStartupDiscardsMarkersForTerminalOrCollectedBindings(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	var terminal []string
	for _, phase := range []string{"removed", "cancelled"} {
		i, err := a.Create(ctx, h.request())
		mustOK(t, err)
		mustOK(t, a.Remove(ctx, i.ID))
		_, err = a.journal.db.Exec("UPDATE bindings SET phase=? WHERE id=?", phase, i.ID)
		mustOK(t, err)
		terminal = append(terminal, i.ID)
	}
	collected, err := a.newID(false)
	mustOK(t, err)
	terminal = append(terminal, collected)
	for _, id := range terminal {
		if !a.writeCustodyMarker(id) {
			t.Fatal("failed to leave stale marker")
		}
	}
	h.stop()
	startRemoteSuspensionHarness(t, h, e, true)
	for _, id := range terminal {
		checkCustodyMarker(t, h.agent, id, false)
		if h.agent.hasUnknownCustody(id) {
			t.Fatal("startup revived terminal custody")
		}
	}
}

func recordGuardedPendingOperation(t *testing.T, a *Agent, sid, kind, key string) {
	t.Helper()
	q := command{Operation: kind, ID: sid, Key: key}
	raw, err := json.Marshal(q)
	mustOK(t, err)
	_, err = a.journal.db.Exec("INSERT INTO operations(key,sid,digest,phase) VALUES(?,?,?,'pending')", key, sid, digestPayload(raw))
	mustOK(t, err)
	_, err = a.journal.db.Exec("INSERT INTO intents(key,payload) VALUES(?,?)", key, raw)
	mustOK(t, err)
}

func TestBootProjectsRebootRetiredCustodyWithoutAgentEvidence(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	bootID := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	stage := e.drives[0].HostPath
	writeVolumeMarker(t, stage, "untrusted live writes")
	orphan := filepath.Join(a.volumeStageDir(i.ID), "work-fence-999.ext4")
	mustOK(t, os.WriteFile(orphan, []byte("prior lease stage"), 0600))
	lease, err := catalog.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	checkCustodyProjection(t, a, i.ID, "ready", false, false)
	checkCustodyMarker(t, a, i.ID, false)
	cfg := a.cfg
	h.stop()
	endGuardedRun(h, i.ID)
	h.engine.removeErr = true // An incorrect ordinary dispatch must not proceed.
	puts := objects.puts.Load()

	// Exercise the agent's pre-serving startup with the result of an
	// authenticated worker rebind, without requiring a cgroup or a real reboot.
	bootID = "abcdef01-1234-4123-8123-123456789abc"
	j, err := openJournal(cfg, h.resources.Identity())
	mustOK(t, err)
	boot := &Agent{cfg: cfg, engine: e, resources: h.resources, journal: j, local: true, volumeMgr: manager, expiryWheel: NewTimerWheel(TimerWheelConfig{})}
	t.Cleanup(func() { mustOK(t, errors.Join(boot.closeVolumeStages(), j.close())) })
	_, current, err := boot.loadBootIdentity(ctx)
	mustOK(t, err)
	mustOK(t, boot.loadAdmission(ctx, func(id string) bool { return id == i.ID }))
	mustOK(t, boot.recoverVolumes(ctx, nil))
	e.prove = func(ctx context.Context, got core.Instance) error {
		current, err := catalog.GetAttachment(ctx, "work", got.ID)
		if err != nil || current.FenceToken != lease.FenceToken || current.State != lease.State {
			t.Errorf("attachment changed before fenced proof: %+v, %v", current, err)
		}
		if _, err := os.Stat(orphan); err != nil {
			t.Errorf("orphan was disposed of before fenced proof: %v", err)
		}
		return errors.New("fenced native absence unproven")
	}
	err = boot.recoverBootIDChange(ctx, current, nil)
	if e.guarded.Load() != 1 || e.ordinary.Load() != 0 {
		t.Fatalf("boot did not use only guarded removal: guarded=%d ordinary=%d err=%v", e.guarded.Load(), e.ordinary.Load(), err)
	}
	mustOK(t, err)
	checkCustodyProjection(t, boot, i.ID, "unknown", false, true)
	if !boot.hasUnknownCustody(i.ID) || h.resources.NativeCustodyUnknown(i.ID) {
		t.Fatal("reboot retirement was not projected independently of active worker custody")
	}
	remaining, err := catalog.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if remaining.FenceToken != lease.FenceToken || remaining.State != lease.State || objects.puts.Load() != puts {
		t.Fatal("failed guarded proof changed the attachment or published data")
	}
	checkVolumeMarker(t, stage, "untrusted live writes")
}

func TestFencedBootRecoveryKeepsVolumesUntilProofAndSettlesRemoval(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	manager, catalog, objects := fenceTestObjectVolumes(t, nil, "paused-disk", "unresolved-disk")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	bootID := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "paused-disk"}}
	suspended, err := a.Create(ctx, q)
	mustOK(t, err)
	// The volume transition committed, but the VM binding never reached
	// a retained hibernated phase before the crash.
	mustOK(t, a.releaseSandboxVolumes(ctx, suspended.ID, true, false))
	dir := a.volumeStageDir(suspended.ID)
	mustOK(t, os.MkdirAll(dir, 0700))
	orphan := filepath.Join(dir, "paused-disk-fence-999.ext4")
	mustOK(t, os.WriteFile(orphan, []byte("orphan from a prior lease"), 0600))
	q = h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "unresolved-disk"}}
	unresolved, err := a.Create(ctx, q)
	mustOK(t, err)
	unrelated, err := a.Create(ctx, h.request())
	mustOK(t, err)
	for _, i := range []core.Instance{suspended, unresolved} {
		if !a.writeCustodyMarker(i.ID) {
			t.Fatal("failed to leave boot custody marker")
		}
	}
	for _, key := range []string{"remove:" + suspended.ID, "fence-remove:" + suspended.ID} {
		recordGuardedPendingOperation(t, a, suspended.ID, "remove", key)
	}
	_, err = a.journal.db.Exec("UPDATE operations SET phase='pending' WHERE sid=? AND key GLOB 'create:*'", suspended.ID)
	mustOK(t, err)
	h.stop()
	endGuardedRun(h, suspended.ID)
	endGuardedRun(h, unrelated.ID)
	puts := objects.puts.Load()
	e.prove = func(ctx context.Context, i core.Instance) error {
		var volumeID string
		var state volumes.AttachmentState
		switch i.ID {
		case suspended.ID:
			volumeID, state = "paused-disk", volumes.AttachmentStateSuspendedBound
			if _, err := os.Stat(orphan); err != nil {
				t.Errorf("boot discarded a stage before proving native absence: %v", err)
			}
		case unresolved.ID:
			volumeID, state = "unresolved-disk", volumes.AttachmentStateAttached
		default:
			t.Error("unfenced binding went through guarded boot cleanup")
			return errors.New("unexpected fenced sandbox")
		}
		lease, err := catalog.GetAttachment(ctx, volumeID, i.ID)
		if err != nil || lease.State != state {
			t.Errorf("boot released attachment before proving absence: %+v, %v", lease, err)
		}
		return nil
	}
	bootID = "abcdef01-1234-4123-8123-123456789abc"
	startRemoteSuspensionHarness(t, h, e, true)
	a = h.agent
	checkCustodyProjection(t, a, suspended.ID, "removed", false, false)
	checkCustodyProjection(t, a, unresolved.ID, "unknown", false, true)
	checkCustodyProjection(t, a, unrelated.ID, "removed", false, false)
	if _, err := catalog.GetAttachment(ctx, "paused-disk", suspended.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("boot left a suspended-bound lease for a removed VM: %v", err)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("boot retained a staged orphan after proving absence: %v", err)
	}
	if _, err := catalog.GetAttachment(ctx, "unresolved-disk", unresolved.ID); err != nil {
		t.Fatalf("boot detached an unproven VM's lease: %v", err)
	}
	for _, key := range []string{"remove:" + suspended.ID, "fence-remove:" + suspended.ID} {
		var phase string
		var raw []byte
		mustOK(t, a.journal.db.QueryRow("SELECT phase,result FROM operations WHERE key=?", key).Scan(&phase, &raw))
		var out response
		mustOK(t, json.Unmarshal(raw, &out))
		if phase != "done" || out.Code != "" || out.Pending {
			t.Fatalf("boot did not retain removal success for %s: %s %s", key, phase, raw)
		}
	}
	var startPhase string
	var startRaw []byte
	mustOK(t, a.journal.db.QueryRow("SELECT phase,result FROM operations WHERE sid=? AND key GLOB 'create:*'", suspended.ID).Scan(&startPhase, &startRaw))
	var start response
	mustOK(t, json.Unmarshal(startRaw, &start))
	if startPhase != "done" || start.Code != "execution_failed" || !start.CleanupConfirmed || start.Pending {
		t.Fatalf("boot did not settle interrupted startup: %s %s", startPhase, startRaw)
	}
	mustOK(t, a.Remove(ctx, suspended.ID))
	if e.guarded.Load() != 2 || e.ordinary.Load() != 1 || e.guestVolume.Load() != 0 || objects.puts.Load() != puts {
		t.Fatal("boot fell back to blind removal, touched a live volume, or replayed a settled remove")
	}
}

type guardedAdoptionEngine struct {
	*adoptionTestEngine
	prove func(context.Context, core.Instance) error
}

func (e *guardedAdoptionEngine) RemoveFenced(ctx context.Context, i core.Instance) error {
	return e.prove(ctx, i)
}

func (e *guardedAdoptionEngine) Remove(context.Context, core.Instance) error {
	return errors.New("fenced adoption must not use ordinary removal")
}

func TestFencedBootRecoveryPreservesAdoptedRollback(t *testing.T) {
	ctx := t.Context()
	f := newAdoptionFixture(t, false)
	f.backend.restoreErr = indeterminateStartError{startupDisposition{started: true}}
	_, err := f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
	requireCustodyPending(t, err)
	puts := f.objects.puts.Load()
	f.stop()
	mustOK(t, f.resources.Close())
	cfg := f.cfg.NodeResources
	cfg.AllowCrashRebootRebind = true
	r, err := worker.NewNodeResources(cfg)
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	f.resources = r
	f.cfg.BootIDReader = func() (string, error) { return "abcdef01-1234-4123-8123-123456789abc", nil }
	var proved bool
	e := &guardedAdoptionEngine{adoptionTestEngine: f.backend, prove: func(ctx context.Context, i core.Instance) error {
		for _, ref := range f.refs {
			lease, err := f.catalog.SQLiteStore.GetAttachment(ctx, ref.VolumeID, i.ID)
			if err != nil || lease.State != volumes.AttachmentStateAttached || lease.FenceToken != f.tokens[ref.VolumeID] {
				t.Errorf("boot changed adopted %s before proving absence: %+v, %v", ref.VolumeID, lease, err)
			}
		}
		proved = true
		return nil
	}}
	restartCheckpointHarness(t, f.harness, e)
	t.Cleanup(f.stop)
	f.checkAborted(t)
	checkCustodyProjection(t, f.agent, f.req.ID, "removed", false, false)
	if !proved || f.objects.puts.Load() != puts {
		t.Fatal("guarded adoption did not prove native absence or published dirty data")
	}
}
