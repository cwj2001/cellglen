package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

type volumeCustodyEngine struct {
	*liveTestEngine
	unmountErr, freezeErr, syncErr error
	freezeActive, failRemove       bool
	pauseWitness, lostPauseProof   bool
	pausedDrives                   []worker.FCVolumeDrive
	calls                          []string
	removedWhileFrozen             []bool
}

func (e *volumeCustodyEngine) UnmountGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error {
	e.calls = append(e.calls, "unmount")
	return e.unmountErr
}

func (e *volumeCustodyEngine) FreezeGuestVolumeWorkload(context.Context, core.Instance) error {
	e.calls = append(e.calls, "freeze")
	if e.freezeErr == nil {
		e.freezeActive = true
	}
	return e.freezeErr
}

func (e *volumeCustodyEngine) SyncGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error {
	e.calls = append(e.calls, "sync")
	if !e.freezeActive {
		return errors.New("writers were not frozen at sync")
	}
	return e.syncErr
}

func (e *volumeCustodyEngine) Unfreeze(ctx context.Context, i core.Instance) error {
	e.freezeActive = false
	return e.liveTestEngine.Unfreeze(ctx, i)
}

func (e *volumeCustodyEngine) Remove(ctx context.Context, i core.Instance) error {
	e.calls = append(e.calls, "remove")
	e.removedWhileFrozen = append(e.removedWhileFrozen, e.freezeActive)
	if e.failRemove {
		e.failRemove = false
		return errors.New("native remove did not reach shutdown")
	}
	return e.liveTestEngine.Remove(ctx, i)
}

func (e *volumeCustodyEngine) PauseResident(ctx context.Context, i core.Instance, intent worker.SuspensionIntent) error {
	e.pausedDrives = worker.VolumeDrivesFromContext(ctx)
	return e.liveTestEngine.PauseResident(ctx, i, intent)
}

func (e *volumeCustodyEngine) ResidentVolumesSynced(core.Instance) bool {
	return e.pauseWitness && len(e.pausedDrives) != 0
}

func (e *volumeCustodyEngine) ProveResidentPaused(ctx context.Context, i core.Instance) error {
	if e.lostPauseProof {
		return errors.New("native paused custody was lost")
	}
	return e.liveTestEngine.ProveResidentPaused(ctx, i)
}

func TestVolumeRemovalRequiresAQuiescentCut(t *testing.T) {
	busy := worker.ErrGuestVolumeUnmountBusy
	syncFailure := errors.New("syncfs failed")
	for _, tc := range []struct {
		name, wantCalls                       string
		unmountErr, freezeErr, syncErr        error
		dead, retry, paused, witness, lostRun bool
		commit                                bool
		frozenRemovals                        []bool
	}{
		{name: "unmount-complete", wantCalls: "unmount remove", commit: true, frozenRemovals: []bool{false}},
		{name: "all-busy-freeze-sync-and-keep-frozen-through-retry", wantCalls: "unmount freeze sync remove remove", unmountErr: errors.Join(busy, busy), retry: true, commit: true, frozenRemovals: []bool{true, true}},
		{name: "mixed-busy-and-timeout", wantCalls: "unmount remove", unmountErr: errors.Join(busy, context.DeadlineExceeded), frozenRemovals: []bool{false}},
		{name: "all-busy-but-dead", wantCalls: "unmount remove", unmountErr: busy, dead: true, frozenRemovals: []bool{false}},
		{name: "freeze-refused", wantCalls: "unmount freeze remove", unmountErr: busy, freezeErr: context.DeadlineExceeded, frozenRemovals: []bool{false}},
		{name: "sync-refused-after-freeze", wantCalls: "unmount freeze sync remove", unmountErr: busy, syncErr: syncFailure, frozenRemovals: []bool{true}},
		{name: "witnessed-pause", wantCalls: "remove", paused: true, witness: true, commit: true, frozenRemovals: []bool{false}},
		{name: "pause-without-volume-witness", wantCalls: "remove", paused: true, frozenRemovals: []bool{false}},
		{name: "pause-without-native-proof", wantCalls: "remove", paused: true, witness: true, lostRun: true, frozenRemovals: []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13009)
			e := &volumeCustodyEngine{
				liveTestEngine: &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2},
				unmountErr:     tc.unmountErr, freezeErr: tc.freezeErr, syncErr: tc.syncErr,
				failRemove: tc.retry, pauseWitness: tc.witness,
			}
			root := t.TempDir()
			manager, catalog := openTestVolumeManager(t, root, nil)
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			for _, id := range []string{"one", "two"} {
				_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
				mustOK(t, err)
			}
			s := startRemoteSuspensionHarness(t, h, e, true)
			q := h.request()
			q.Volumes = []VolumeAttachmentRequest{{VolumeID: "one"}, {VolumeID: "two", MountPath: "/data"}}
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			const dirty = "guest writes"
			for _, drive := range e.drives {
				writeVolumeMarker(t, drive.HostPath, dirty)
			}
			if tc.paused {
				_, err := h.agent.Suspend(ctx, i.ID, "resident", "pause-only")
				mustOK(t, err)
				r, err := h.agent.suspension(i.ID)
				mustOK(t, err)
				if !slices.Equal(e.pausedDrives, e.drives) || r.Stage != "paused" || r.VolumesSynced {
					t.Fatalf("plain Pause lost worker drives or changed SQLite certification: drives=%+v record=%+v", e.pausedDrives, r)
				}
				e.lostPauseProof = tc.lostRun
			}
			if tc.dead {
				mustOK(t, base.Remove(ctx, i))
			}
			if tc.retry {
				requirePending(t, s.Remove(ctx, i.ID))
				for _, drive := range e.drives {
					checkVolumeMarker(t, drive.HostPath, dirty)
					checkVolumeMarker(t, filepath.Join(root, "images", "volumes", drive.VolumeID, "image.ext4"), strings.Repeat("\x00", len(dirty)))
				}
			}
			mustOK(t, s.Remove(ctx, i.ID))
			if got := strings.Join(e.calls, " "); got != tc.wantCalls || !slices.Equal(e.removedWhileFrozen, tc.frozenRemovals) {
				t.Fatalf("delete sequence = %q, remove while frozen = %v; want %q, %v", got, e.removedWhileFrozen, tc.wantCalls, tc.frozenRemovals)
			}
			want := dirty
			if !tc.commit {
				want = strings.Repeat("\x00", len(dirty))
			}
			for _, drive := range e.drives {
				checkVolumeMarker(t, filepath.Join(root, "images", "volumes", drive.VolumeID, "image.ext4"), want)
				if _, err := catalog.GetAttachment(ctx, drive.VolumeID, i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
					t.Fatalf("volume cleanup retained lease %q: %v", drive.VolumeID, err)
				}
			}
		})
	}
}

func TestUnprovenRemovalPreservesDetachedPendingManifest(t *testing.T) {
	for _, phase := range []string{"dead", "legacy-pause", "unexpected-exit"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13009)
			e := &volumeCustodyEngine{
				liveTestEngine: &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2},
				unmountErr:     io.ErrUnexpectedEOF,
			}
			catalog, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "volumes.sqlite"))
			mustOK(t, err)
			t.Cleanup(func() { catalog.Close() })
			objects := &interruptedVolumeHead{MemoryObjectClient: volumes.NewMemoryObjectClient(), cut: "before-head", beforeFirstPut: func(context.Context) error { return nil }}
			driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: objects, ScratchDir: t.TempDir(), SkipFormat: true})
			mustOK(t, err)
			manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
			mustOK(t, err)
			for _, id := range []string{"active", "work"} {
				_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
				mustOK(t, err)
			}
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			s := startRemoteSuspensionHarness(t, h, e, true)
			q := h.request()
			q.Volumes = []VolumeAttachmentRequest{{VolumeID: "active"}}
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			drive := e.drives[0]
			activeHead, _, err := manager.ReadCommittedHead(ctx, "active", i.ID, h.cfg.ID, drive.FenceToken)
			mustOK(t, err)
			writeVolumeMarker(t, drive.HostPath, "unproven mounted writes")

			_, err = h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work", MountPath: "/data"})
			mustOK(t, err)
			writeVolumeMarker(t, e.attached[0].HostPath, "safe detached writes")
			err = h.agent.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"})
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("expected interruption of detached publication: %v", err)
			}
			positions, err := readVolumePositions(ctx, h.agent.journal.db, i.ID)
			mustOK(t, err)
			pending := positions["work"]
			if !pending.Detached || pending.Abort || pending.PendingManifestKey == "" || pending.PendingManifestSHA256 == "" {
				t.Fatalf("missing independently prepared manifest: %+v", pending)
			}

			switch phase {
			case "dead", "unexpected-exit":
				mustOK(t, base.Remove(ctx, i))
			case "legacy-pause":
				_, err := h.agent.Suspend(ctx, i.ID, "resident", "legacy-pause")
				mustOK(t, err)
			}
			if phase == "unexpected-exit" {
				h.agent.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
				_, currentPhase, err := h.agent.journal.instance(i.ID)
				mustOK(t, err)
				if currentPhase != "removed" || !slices.Equal(e.calls, []string{"remove"}) {
					t.Fatalf("unexpected exit did not settle without guest quiesce: phase=%s calls=%v", currentPhase, e.calls)
				}
			} else {
				mustOK(t, s.Remove(ctx, i.ID))
			}

			for _, stage := range []string{drive.HostPath, e.attached[0].HostPath} {
				if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("working image survived removal: %v", err)
				}
			}
			for _, id := range []string{"active", "work"} {
				if _, err := catalog.GetAttachment(ctx, id, i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
					t.Fatalf("volume %s still holds a lease: %v", id, err)
				}
				_, reader, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: id, SandboxID: "reader", NodeID: h.cfg.ID, ReadOnly: true})
				mustOK(t, err)
				head, _, err := manager.ReadCommittedHead(ctx, id, reader.SandboxID, h.cfg.ID, reader.FenceToken)
				mustOK(t, err)
				if id == "active" && head != activeHead {
					t.Fatalf("unproven active volume was published: %+v", head)
				}
				if id == "work" && (head.ManifestKey != pending.PendingManifestKey || head.ManifestSHA256 != pending.PendingManifestSHA256 || len(e.detached) != 1) {
					t.Fatalf("independent detach did not publish its exact prepared manifest: got %+v, pending %+v; native detach calls %d", head, pending, len(e.detached))
				}
			}
		})
	}
}

func TestLastLiveDetachReleasesQuotaOnlyAfterCleanup(t *testing.T) {
	for _, failure := range []string{"none", "slots", "retained-image", "quota"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			const id = "box"
			root := t.TempDir()
			cfg, model, resources, _ := diskCheckpointTestConfig(t, root, 1<<20)
			cfg.CheckpointStore = nil
			base := &suspensionStateEngine{stateEngine: model.stateEngine}
			e := &inspectingLiveEngine{
				liveTestEngine: &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2},
				beforeMount:    func(worker.FCVolumeDrive) {},
			}
			catalog, err := volumes.NewSQLiteStore(filepath.Join(root, "volumes.sqlite"))
			mustOK(t, err)
			t.Cleanup(func() { catalog.Close() })
			objects := &interruptedVolumeHead{MemoryObjectClient: volumes.NewMemoryObjectClient(), beforeFirstPut: func(context.Context) error { return nil }}
			driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: objects, ScratchDir: t.TempDir(), SkipFormat: true})
			mustOK(t, err)
			manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
			mustOK(t, err)
			for _, volume := range []string{"one", "work"} {
				_, err := manager.Create(ctx, volumes.VolumeSpec{ID: volume, Name: volume, SizeMiB: 1})
				mustOK(t, err)
			}
			cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			s, err := NewLocal(cfg, e, resources)
			mustOK(t, err)
			t.Cleanup(func() { s.Close() })
			a := s.(*Agent)
			now := time.Now()
			i := core.Instance{ID: id, Owner: a.owner(1), TemplateID: cfg.TemplateID, StorageMode: "none", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
				Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: cfg.PortMin}}}
			base.mu.Lock()
			base.live[id] = i
			base.mu.Unlock()
			tx, err := a.journal.db.Begin()
			mustOK(t, err)
			defer tx.Rollback()
			mustOK(t, putBinding(tx, id, "instance", instanceWire(i), i.Ports, "ready"))
			mustOK(t, tx.Commit())
			attach := func(volume, path string) (SandboxVolumeAttachment, error) {
				return a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: id, VolumeID: volume, MountPath: path})
			}
			detach := func(volume string) error {
				return a.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: id, VolumeID: volume})
			}
			_, err = attach("one", "/mnt/one")
			mustOK(t, err)
			_, err = attach("work", "/data")
			mustOK(t, err)
			drive := e.attached[1]
			mustOK(t, a.reserveVolumeQuota(ctx, id, e.attached[0].SizeBytes+drive.SizeBytes, 2))
			const dirty = "one publication before cleanup"
			writeVolumeMarker(t, drive.HostPath, dirty)
			checkQuota := func(want bool) {
				t.Helper()
				keys, err := resources.ListCacheKeys(a.cfg.Worker.Home, volumeQuotaPrefix)
				mustOK(t, err)
				if want && !slices.Equal(keys, []string{volumeQuotaPrefix + id}) || !want && len(keys) != 0 {
					t.Fatalf("quota keys = %v, want reservation=%t", keys, want)
				}
			}
			mustOK(t, detach("one"))
			checkQuota(true)
			checkVolumeMarker(t, drive.HostPath, dirty)

			var db *sql.DB
			var trigger string
			image := filepath.Join(a.volumeStageDir(id), "retained.ext4")
			switch failure {
			case "slots":
				db, trigger = a.journal.db, `BEFORE DELETE ON authority WHEN OLD.key='volume-slots:box'`
			case "retained-image":
				mustOK(t, os.WriteFile(image, []byte("keep"), 0600))
			case "quota":
				db, err = sql.Open("sqlite3", filepath.Join(root, "resources", "resources.sqlite")+"?_busy_timeout=1000")
				mustOK(t, err)
				t.Cleanup(func() { db.Close() })
				trigger = `BEFORE DELETE ON disk_cache WHEN OLD.key='staging-volumes:box'`
			}
			if db != nil {
				_, err = db.Exec(`CREATE TRIGGER fail_live_volume_cleanup ` + trigger + ` BEGIN SELECT RAISE(ABORT, 'cleanup blocked'); END`)
				mustOK(t, err)
			}
			err = detach("work")
			if failure == "none" {
				mustOK(t, err)
			} else {
				var retained *volumeEntry
				checkPending := func(err error) {
					t.Helper()
					if err == nil || errors.Is(err, volumes.ErrAttachmentNotFound) || !a.volumeSummary(id).bound {
						t.Fatalf("failed cleanup lost custody or masked the failure: %v", err)
					}
					checkQuota(true)
					entry, ok := a.volumeState.tryLockExisting(id)
					if !ok || entry == nil {
						t.Fatal("pending cleanup did not leave a retryable volume entry")
					}
					pending := len(entry.set.bindings) == 0 && entry.set.cleanupPending
					a.volumeState.unlock(id, entry)
					if !pending || retained != nil && retained != entry {
						t.Fatal("pending cleanup replaced or reused the volume entry")
					}
					retained = entry
					if _, err := catalog.GetAttachment(ctx, "work", id); !errors.Is(err, volumes.ErrAttachmentNotFound) {
						t.Fatalf("failed cleanup retained or reacquired the released lease: %v", err)
					}
					if len(e.attached) != 2 || len(e.detached) != 2 || objects.attempts.Load() != 1 {
						t.Fatalf("failed cleanup repeated guest or publication work: attach=%d detach=%d publish=%d", len(e.attached), len(e.detached), objects.attempts.Load())
					}
				}
				checkPending(err)
				checkPending(detach("work"))
				_, err = attach("work", "/data")
				checkPending(err)
				if db != nil {
					_, err = db.Exec(`DROP TRIGGER fail_live_volume_cleanup`)
					mustOK(t, err)
				} else {
					data, err := os.ReadFile(image)
					mustOK(t, err)
					if string(data) != "keep" {
						t.Fatalf("quota cleanup touched retained image: %q", data)
					}
					mustOK(t, os.Remove(image))
				}
			}
			// Recover through both live APIs. Exercise attach-first when only
			// the quota release remains; detach otherwise reports the missing
			// attachment only after all outstanding cleanup has succeeded.
			if failure != "quota" {
				if err := detach("work"); !errors.Is(err, volumes.ErrAttachmentNotFound) {
					t.Fatalf("settled detach did not report the absent attachment: %v", err)
				}
				checkQuota(false)
				entry, ok := a.volumeState.tryLockExisting(id)
				if entry != nil {
					a.volumeState.unlock(id, entry)
				}
				if !ok || entry != nil {
					t.Fatal("settled detach retained an empty volume entry")
				}
				if _, err := os.Stat(a.volumeStageDir(id)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("stage directory survived quota release: %v", err)
				}
			}
			e.beforeMount = func(worker.FCVolumeDrive) {
				checkQuota(false)
				if entry, ok := a.volumeState.tryLockExisting(id); ok {
					if entry != nil {
						a.volumeState.unlock(id, entry)
					}
					t.Fatal("guest attach escaped the volume operation lock")
				}
			}
			replacement, err := attach("work", "/data")
			mustOK(t, err)
			if replacement.Slot != 0 || len(e.attached) != 3 || len(e.detached) != 2 || objects.attempts.Load() != 1 {
				t.Fatalf("failed to reuse the cleaned slot without repeating detach or publication: got=%+v attach=%d detach=%d publish=%d",
					replacement, len(e.attached), len(e.detached), objects.attempts.Load())
			}
			checkVolumeMarker(t, e.attached[2].HostPath, dirty)
			positions, err := readVolumePositions(ctx, a.journal.db, id)
			mustOK(t, err)
			if len(positions) != 1 || positions["work"].FenceToken != e.attached[2].FenceToken || e.attached[2].FenceToken <= drive.FenceToken {
				t.Fatalf("reuse did not replace durable custody with the new fence: %+v", positions)
			}
		})
	}
}

type bootRollbackFaultDriver struct {
	*volumes.LocalDriver
	failAbort bool
}

func (d *bootRollbackFaultDriver) Stage(ctx context.Context, vol volumes.Volume, token uint64, dir string) (*volumes.StagedVolume, error) {
	if vol.ID == "third" {
		return nil, errors.New("third drive failed to stage")
	}
	stage, err := d.LocalDriver.Stage(ctx, vol, token, dir)
	if err == nil && vol.ID == "work" {
		f, openErr := os.OpenFile(stage.HostPath, os.O_WRONLY, 0)
		if openErr != nil {
			return stage, openErr
		}
		_, writeErr := f.WriteAt([]byte("aborted boot"), 4096)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return stage, err
		}
	}
	return stage, err
}

func (d *bootRollbackFaultDriver) AbortStage(ctx context.Context, stage *volumes.StagedVolume) error {
	if stage.VolumeID == "work" && d.failAbort {
		return errors.New("rollback could not discard work")
	}
	return d.LocalDriver.AbortStage(ctx, stage)
}

func TestFailedMultiVolumeBootRollbackRecoversWithoutPublication(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeEngine{suspensionStateEngine: base}
	root := t.TempDir()
	catalog, err := volumes.NewSQLiteStore(filepath.Join(root, "volumes.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { catalog.Close() })
	local, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(root, "images"), SkipFormat: true})
	mustOK(t, err)
	driver := &bootRollbackFaultDriver{LocalDriver: local, failAbort: true}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
	mustOK(t, err)
	for _, id := range []string{"first", "work", "third"} {
		_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	s := startRemoteSuspensionHarness(t, h, e, true)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "first"}, {VolumeID: "work", MountPath: "/data"}, {VolumeID: "third", MountPath: "/mnt/third"}}
	_, err = s.Create(ctx, q)
	var disposition *Error
	if !errors.As(err, &disposition) || !disposition.Pending || disposition.Cleaned || disposition.Started || e.starts != 0 {
		t.Fatalf("failed pre-dispatch rollback reported incorrect custody: %+v, native starts=%d", disposition, e.starts)
	}
	for _, id := range []string{"first", "third"} {
		if _, err := catalog.GetAttachment(ctx, id, q.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
			t.Fatalf("completed rollback left a lease for %s: %v", id, err)
		}
	}
	lease, err := catalog.GetAttachment(ctx, "work", q.ID)
	mustOK(t, err)
	positions, err := readVolumePositions(ctx, h.agent.journal.db, q.ID)
	mustOK(t, err)
	p := positions["work"]
	if len(positions) != 1 || !p.Abort || !p.Detached || p.Slot != 1 || p.FenceToken != lease.FenceToken {
		t.Fatalf("rollback did not durably retain exactly the unpublished lease: %+v", positions)
	}
	entries, err := os.ReadDir(h.agent.volumeStageDir(q.ID))
	mustOK(t, err)
	if len(entries) != 1 {
		t.Fatalf("expected one surviving working image: %v", entries)
	}
	stagePath := filepath.Join(h.agent.volumeStageDir(q.ID), entries[0].Name())
	checkVolumeMarker(t, stagePath, "aborted boot")

	h.stop()
	driver.failAbort = false
	startRemoteSuspensionHarness(t, h, e, true)
	if _, err := catalog.GetAttachment(ctx, "work", q.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("restart failed to reclaim rollback lease: %v", err)
	}
	if _, err := os.Stat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restart failed to discard working image: %v", err)
	}
	checkVolumeMarker(t, filepath.Join(root, "images", "volumes", "work", "image.ext4"), strings.Repeat("\x00", len("aborted boot")))
}
