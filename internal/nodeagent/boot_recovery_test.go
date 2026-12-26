package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

type bootRecoveryEngine struct {
	*volumeEngine
	resources *worker.NodeResources
}

func (e *bootRecoveryEngine) Remove(ctx context.Context, i core.Instance) error {
	if err := e.volumeEngine.Remove(ctx, i); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(e.cfg.Home, "vms", i.ID)); err != nil {
		return err
	}
	return e.resources.ConfirmAbsent(i.ID, e.cfg.Home)
}

func TestBootIDChangeReclaimsVolatilePreservesHibernatedAndVerifiesUnfenced(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	resourceConfig := worker.NodeResourceConfig{
		StateDir: filepath.Join(root, "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 4 << 30,
		AllowCrashRebootRebind: true,
		Disk: &worker.DiskQuotaConfig{
			Root: root, PoolBytes: 2 << 30, HeadroomBytes: 512 << 20, RecoveryReserveBytes: 512 << 20,
			InodePool: 128, HeadroomInodes: 100, RecoveryReserveInodes: 100, MaxSandboxDiskBytes: 1 << 30,
			MaxSandboxInodes: 65536, PerSandboxHostInodes: 64, CacheBudgetBytes: 1 << 30, CacheBudgetInodes: 64,
		},
	}
	src := &staticDiskObservationSource{obs: worker.ResourceObservation{
		CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30,
		Disk: &worker.DiskObservation{TotalBytes: 20 << 30, AvailableBytes: 10 << 30, TotalInodes: 100000, FreeInodes: 50000, SameFS: true,
			StateTotalBytes: 20 << 30, StateAvailBytes: 10 << 30, StateTotalInodes: 100000, StateFreeInodes: 50000},
	}}
	resources, err := worker.NewNodeResourcesWithObservationSource(resourceConfig, src)
	mustOK(t, err)
	defer func() { resources.Close() }()
	h := newHarnessConfig(t, resources, 12000, 12015)
	h.cfg.Worker.Home = filepath.Join(root, "home")
	mustOK(t, os.Mkdir(h.cfg.Worker.Home, 0700))
	h.engine.cfg.Home = h.cfg.Worker.Home
	e := &bootRecoveryEngine{volumeEngine: fenceTestVolumeEngine(h), resources: resources}
	var mode atomic.Int32
	mode.Store(http.StatusServiceUnavailable)
	fenceTestController(t, h, func(w http.ResponseWriter, r *http.Request) {
		if status := int(mode.Load()); status == http.StatusConflict {
			sendFenceHeartbeat(w, one(r, HeaderNodeID), one(r, HeaderIncarnation))
		} else {
			w.WriteHeader(status)
		}
	})
	bootID := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
	manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work", "sleeping")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	defer h.stop()
	startRemoteSuspensionHarness(t, h, e, false)
	s := h.agent
	waitBalloonCapacity(t, s)
	const diskBytes, inodes = 32 << 20, 16
	charge := func(i core.Instance) {
		t.Helper()
		claim, err := resources.AcquireWithDisk(ctx, i.ID, h.cfg.Worker.Home, 500, 64<<20, diskBytes, inodes)
		mustOK(t, err)
		mustOK(t, claim.Finish(true, true))
		mustOK(t, os.MkdirAll(filepath.Join(e.cfg.Home, "vms", i.ID), 0700))
	}
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	running, err := s.Create(ctx, q)
	mustOK(t, err)
	charge(running)
	dirtyStage := e.drives[0].HostPath
	writeVolumeMarker(t, dirtyStage, "unpublished before reboot")
	paused, err := s.Create(ctx, h.request())
	mustOK(t, err)
	charge(paused)
	snapshot, err := s.Capture(ctx, paused.ID, "boot-control-snapshot")
	mustOK(t, err)
	_, err = s.Suspend(ctx, paused.ID, "resident", "boot-paused")
	mustOK(t, err)
	q = h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "sleeping"}}
	hibernated, err := s.Create(ctx, q)
	mustOK(t, err)
	charge(hibernated)
	writeVolumeMarker(t, e.drives[0].HostPath, "committed before hibernate")
	hibernated, err = s.Suspend(ctx, hibernated.ID, "hibernate", "boot-hibernated")
	mustOK(t, err)
	suspendedLease, err := catalog.GetAttachment(ctx, "sleeping", hibernated.ID)
	mustOK(t, err)
	if suspendedLease.State != volumes.AttachmentStateSuspendedBound {
		t.Fatalf("test did not enter durable hibernation: %+v", suspendedLease)
	}
	if st := resources.Status(); st.TrackedResidents != 2 || st.CommittedDiskBytes != 2*diskBytes || st.CommittedDiskInodes != 2*inodes || st.CommittedMemoryBytes != 128<<20 {
		t.Fatalf("test did not leave pre-reboot physical charges: %+v", st)
	}
	var stored string
	mustOK(t, h.agent.journal.db.QueryRowContext(ctx, `SELECT value FROM authority WHERE key='bootID'`).Scan(&stored))
	if stored != bootID {
		t.Fatalf("first boot identity not persisted: %q", stored)
	}
	// Retain an interrupted operation in the journal, and let the simulated
	// kernel reboot destroy guests but leave files and physical charges intact.
	unfinished := command{Operation: "refresh", ID: running.ID, Key: "refresh:interrupted-at-reboot"}
	intent, err := json.Marshal(unfinished)
	mustOK(t, err)
	_, err = h.agent.journal.db.ExecContext(ctx, "INSERT INTO operations(key,sid,digest,phase) VALUES(?,?,?,'pending')", unfinished.Key, running.ID, digest(unfinished))
	mustOK(t, err)
	_, err = h.agent.journal.db.ExecContext(ctx, "INSERT INTO intents(key,payload) VALUES(?,?)", unfinished.Key, intent)
	mustOK(t, err)
	before := objects.puts.Load()
	h.stop()
	mustOK(t, resources.Close())
	e.mu.Lock()
	clear(e.live)
	delete(e.paused, paused.ID)
	delete(e.freeze, paused.ID)
	e.mu.Unlock()
	newResources, err := worker.NewNodeResourcesWithObservationSource(resourceConfig, src)
	mustOK(t, err)
	resources, h.resources, e.resources = newResources, newResources, newResources
	bootID = "abcdef01-1234-4123-8123-123456789abc"
	startRemoteSuspensionHarness(t, h, e, false)
	s = h.agent
	waitBalloonCapacity(t, s)
	for _, i := range []core.Instance{running, paused} {
		if _, err := s.Instance(ctx, i.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("volatile sandbox %s survived reboot: %v", i.ID, err)
		}
		if _, err := os.Stat(filepath.Join(e.cfg.Home, "vms", i.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("volatile sandbox %s retained its disk: %v", i.ID, err)
		}
	}
	if st := resources.Status(); st.TrackedResidents != 0 || st.CommittedMemoryBytes != 0 || st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 {
		t.Fatalf("physical accounting retained dead sandboxes after reboot: %+v", st)
	}
	if _, err := os.Stat(dirtyStage); !errors.Is(err, os.ErrNotExist) || objects.puts.Load() != before {
		t.Fatalf("pre-crash dirty stage not discarded: %v, puts=%d", err, objects.puts.Load()-before)
	}
	if _, err := catalog.GetAttachment(ctx, "work", running.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("pre-crash active lease not detached: %v", err)
	}
	stillSuspended, err := catalog.GetAttachment(ctx, "sleeping", hibernated.ID)
	mustOK(t, err)
	if stillSuspended.State != volumes.AttachmentStateSuspendedBound || stillSuspended.FenceToken != suspendedLease.FenceToken {
		t.Fatalf("boot recovery changed suspended-bound custody: %+v", stillSuspended)
	}
	kept, err := s.Instance(ctx, hibernated.ID)
	mustOK(t, err)
	sameSuspensionIdentity(t, hibernated, kept, "hibernated")
	keptSnapshot, err := s.Snapshot(ctx, snapshot.ID)
	mustOK(t, err)
	if keptSnapshot.Owner != snapshot.Owner || keptSnapshot.SourceID != snapshot.SourceID {
		t.Fatalf("boot recovery changed independent snapshot custody: %+v", keptSnapshot)
	}
	var phase string
	var raw []byte
	mustOK(t, h.agent.journal.db.QueryRowContext(ctx, "SELECT phase,result FROM operations WHERE key=?", unfinished.Key).Scan(&phase, &raw))
	var out response
	mustOK(t, json.Unmarshal(raw, &out))
	if phase != "done" || out.Code != "execution_failed" || !out.CleanupConfirmed {
		t.Fatalf("interrupted operation not settled after cleanup: phase=%q response=%+v", phase, out)
	}
	assertFenceAdmission(t, h, AdmissionFenceBootVerify)
	_, err = s.Create(ctx, h.request())
	assertFenceRefusal(t, AdmissionFenceBootVerify, err)
	_, err = s.Resume(ctx, hibernated.ID, "before-verified")
	assertFenceRefusal(t, AdmissionFenceBootVerify, err)

	// The reboot has been recorded, but a process restart while the controller
	// is still unavailable must not erase the outstanding verification fence.
	h.stop()
	startRemoteSuspensionHarness(t, h, e, false)
	s = h.agent
	assertFenceAdmission(t, h, AdmissionFenceBootVerify)
	mode.Store(http.StatusOK)
	h.agent.heartbeat(ctx)
	assertFenceAdmission(t, h, "")
	if err := h.agent.journal.db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key='bootFencePending'").Scan(&stored); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("successful heartbeat did not clear the durable verification gate: %v", err)
	}
	resumed, err := s.Resume(ctx, hibernated.ID, "after-verified")
	mustOK(t, err)
	sameSuspensionIdentity(t, hibernated, resumed, "running")
	checkVolumeMarker(t, e.drives[0].HostPath, "committed before hibernate")
	mode.Store(http.StatusConflict)
	h.agent.heartbeat(ctx)
	assertFenceAdmission(t, h, AdmissionFenceNodeFenced)
	ids, err := e.RunningIDs(ctx)
	mustOK(t, err)
	if len(ids) != 0 {
		t.Fatalf("explicit fence after reboot left a resumed VM: %v", ids)
	}
}

func TestClearBootFenceVerificationKeepsAgentAvailableDuringWrite(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reason   string
		deleted  bool
		reopened bool
	}{
		{name: "verified", deleted: true, reopened: true},
		{name: "fenced", reason: AdmissionFenceNodeFenced, deleted: true},
		{name: "closed", reason: AdmissionFenceBootVerify, deleted: true},
		{name: "delete_failure", reason: AdmissionFenceBootVerify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, engine := fenceTestHarness(t)
			startRemoteSuspensionHarness(t, h, engine, false)
			a := h.agent
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			_, err := a.journal.db.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES('bootFencePending','1')`)
			mustOK(t, err)
			a.mu.Lock()
			a.bootFencePending = true
			a.lastPruneAt = a.wallTime() // Keep unrelated maintenance off the test writer.
			a.publishPlacementGateLocked()
			a.mu.Unlock()
			if !tc.deleted {
				_, err := a.journal.db.ExecContext(ctx, `CREATE TRIGGER refuse_boot_verification
					BEFORE DELETE ON authority WHEN OLD.key='bootFencePending'
					BEGIN SELECT RAISE(ABORT,'boot verification delete failed'); END`)
				mustOK(t, err)
			}

			// Hold an actual write transaction on the journal's sole writer.
			writer, err := a.journal.db.BeginTx(ctx, nil)
			mustOK(t, err)
			defer writer.Rollback()
			_, err = writer.ExecContext(ctx, `UPDATE authority SET value='1' WHERE key='bootFencePending'`)
			mustOK(t, err)
			waits := a.journal.db.Stats().WaitCount
			done, allowClose := make(chan struct{}), make(chan struct{})
			var reopened bool
			// As with a heartbeat, Close joins verification before closing SQLite.
			a.wg.Go(func() {
				reopened = a.clearBootFenceVerification(ctx)
				close(done)
				<-allowClose
			})
			defer func() {
				_ = writer.Rollback()
				<-done
				close(allowClose)
			}()
			for a.journal.db.Stats().WaitCount == waits {
				select {
				case <-ctx.Done():
					t.Fatal("boot verification did not reach the blocked journal writer")
				case <-time.After(time.Millisecond):
				}
			}
			if !a.mu.TryLock() {
				t.Fatal("boot verification holds Agent.mu while waiting for SQLite")
			}
			a.mu.Unlock()

			if tc.name == "fenced" {
				a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
			} else if tc.name == "closed" {
				go func() { _ = a.Close() }()
				select {
				case <-a.lifeCtx.Done():
				case <-ctx.Done():
					t.Fatal("Close could not reach the lifetime guard while the delete was blocked")
				}
			}
			mustOK(t, writer.Commit())
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("boot verification did not finish after releasing SQLite")
			}

			var markerExists bool
			mustOK(t, a.journal.reader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority WHERE key='bootFencePending')`).Scan(&markerExists))
			a.mu.Lock()
			pending := a.bootFencePending
			a.mu.Unlock()
			got := a.infoEnvelope.current.Load()
			if reopened != tc.reopened || pending == tc.reopened || markerExists == tc.deleted || got.admissionReason != tc.reason || got.closed != (tc.name == "closed") {
				t.Fatalf("boot verification reopened=%t pending=%t durable marker=%t reason=%q closed=%t", reopened, pending, markerExists, got.admissionReason, got.closed)
			}
		})
	}
}
