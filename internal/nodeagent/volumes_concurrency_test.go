package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Stop just the node's object reads or immutable manifest writes; no database
// or artificial admission lock is involved in the delay.
type pausedVolumeObjects struct {
	*volumes.MemoryObjectClient
	pauseRead, pauseWrite func()
}

func (c *pausedVolumeObjects) GetObject(ctx context.Context, key string) (io.ReadCloser, volumes.ObjectInfo, error) {
	if c.pauseRead != nil && strings.HasSuffix(key, "/head.json") {
		c.pauseRead()
	}
	return c.MemoryObjectClient.GetObject(ctx, key)
}

func (c *pausedVolumeObjects) PutObject(ctx context.Context, key string, body io.Reader, size int64, opts volumes.PutOptions) (volumes.ObjectInfo, error) {
	if c.pauseWrite != nil && strings.Contains(key, "/manifests/") {
		c.pauseWrite()
	}
	return c.MemoryObjectClient.PutObject(ctx, key, body, size, opts)
}

func TestSlowObjectIOIsolatedPerSandbox(t *testing.T) {
	for _, phase := range []string{"stage", "release"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13009)
			e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 1}
			objects := &pausedVolumeObjects{MemoryObjectClient: volumes.NewMemoryObjectClient()}
			driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: objects, ScratchDir: t.TempDir(), SkipFormat: true})
			mustOK(t, err)
			catalog, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "volumes.db"))
			mustOK(t, err)
			t.Cleanup(func() { catalog.Close() })
			manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
			mustOK(t, err)
			_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
			mustOK(t, err)
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			s := startRemoteSuspensionHarness(t, h, e, true)
			i, err := s.Create(ctx, h.request())
			mustOK(t, err)
			a := h.agent
			var other string
			for n := 0; ; n++ {
				other = fmt.Sprintf("other-%d", n)
				if a.sandboxLocks.ShardIndex(other) == a.sandboxLocks.ShardIndex(i.ID) {
					break
				}
			}
			entered, resume := make(chan struct{}), make(chan struct{})
			pause := func() { close(entered); <-resume }
			attach := func() error {
				_, err := a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"})
				return err
			}
			run := attach
			if phase == "release" {
				mustOK(t, attach())
				objects.pauseWrite = pause
				run = func() error {
					return a.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"})
				}
			} else {
				objects.pauseRead = pause
			}
			done := make(chan error, 1)
			go func() { done <- run() }()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("volume I/O never reached: %v", err)
			case <-time.After(3 * time.Second):
				close(resume)
				t.Fatal("volume I/O did not start")
			}
			observed := make(chan bool, 1)
			go func() {
				a.mu.Lock()
				attached := a.hasVolumesAttached(other) || a.hasWritableVolumesAttached(other)
				a.mu.Unlock()
				a.recordActivity(other, 0)
				set, unlock := a.lockVolumes(other)
				attached = attached || len(set.bindings) != 0
				unlock()
				observed <- attached
			}()
			select {
			case attached := <-observed:
				if attached {
					t.Error("attachment leaked to colliding sandbox")
				}
			case <-time.After(2 * time.Second):
				t.Error("slow object I/O blocked admission, activity or unrelated volume operations")
			}
			close(resume)
			mustOK(t, <-done)
			objects.pauseRead, objects.pauseWrite = nil, nil
			if a.hasVolumesAttached(i.ID) != (phase == "stage") {
				t.Fatal("incorrect attachment summary after I/O")
			}
			mustOK(t, s.Remove(ctx, i.ID))
		})
	}
}

type inspectingLiveEngine struct {
	*liveTestEngine
	beforeMount func(worker.FCVolumeDrive)
}

func (e *inspectingLiveEngine) AttachLiveVolume(ctx context.Context, i core.Instance, d worker.FCVolumeDrive) error {
	e.beforeMount(d)
	return e.liveTestEngine.AttachLiveVolume(ctx, i, d)
}

func TestLiveConfirmationRollbackRecovery(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 1, detachErr: volumes.ErrVolumeBusy}
	dir := t.TempDir()
	catalog, err := volumes.NewSQLiteStore(filepath.Join(dir, "catalog.db"))
	mustOK(t, err)
	t.Cleanup(func() { catalog.Close() })
	driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(dir, "images"), SkipFormat: true})
	mustOK(t, err)
	failed := errors.New("confirmation unavailable")
	faults := &liveVolumeFaults{Store: catalog, confirmErr: failed}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: faults, Driver: driver})
	mustOK(t, err)
	_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
	mustOK(t, err)
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	s := startRemoteSuspensionHarness(t, h, e, true)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	q := LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"}
	_, err = h.agent.AttachSandboxVolume(ctx, q)
	if !errors.Is(err, failed) || !errors.Is(err, worker.ErrLiveVolumeRollback) || !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("lost native compensation failure: %v", err)
	}
	drive := e.attached[0]
	writeVolumeMarker(t, drive.HostPath, "unconfirmed")
	h.stop()
	faults.confirmErr = nil
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	lease, err := catalog.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if lease.State != volumes.AttachmentStateAttaching || lease.FenceToken != drive.FenceToken || !a.hasVolumesAttached(i.ID) {
		t.Fatalf("lost custody on restart: %+v", lease)
	}
	list, err := a.ListSandboxVolumes(ctx, i.ID)
	mustOK(t, err)
	if len(list) != 0 {
		t.Fatalf("unconfirmed mount reported as attached: %+v", list)
	}
	if _, err := a.Suspend(ctx, i.ID, "hibernate", "sleep"); err == nil {
		t.Fatal("hibernated an unconfirmed disk")
	}
	checkVolumeMarker(t, drive.HostPath, "unconfirmed")
	e.detachErr = nil
	mustOK(t, a.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"}))
	if len(e.detached) != 2 || e.detached[1] != drive {
		t.Fatalf("restart bypassed native detach: %+v", e.detached)
	}
	_, err = a.AttachSandboxVolume(ctx, q)
	mustOK(t, err)
	checkVolumeMarker(t, e.attached[1].HostPath, "\x00\x00\x00")
	mustOK(t, a.Remove(ctx, i.ID))
}

func TestFailedLiveMountRetainsStageUntilAbortRecorded(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	refused := errors.New("mount refused")
	e := &inspectingLiveEngine{liveTestEngine: &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 1, attachErr: refused}}
	s := startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	catalog := installTestVolumes(t, a, "work")
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	e.beforeMount = func(d worker.FCVolumeDrive) {
		lease, err := catalog.GetAttachment(ctx, d.VolumeID, i.ID)
		mustOK(t, err)
		if lease.State != volumes.AttachmentStateAttaching || lease.FenceToken != d.FenceToken {
			t.Fatalf("confirmed before native attach: %+v", lease)
		}
		// Fail only the second journal write, after the durable slot intent.
		_, err = a.journal.db.Exec(`CREATE TRIGGER reject_detached BEFORE INSERT ON authority
			WHEN NEW.key GLOB 'volume-slots:*' AND json_extract(CAST(NEW.value AS TEXT), '$.work.detached') = 1
			BEGIN SELECT RAISE(FAIL, 'cannot record detach'); END`)
		mustOK(t, err)
	}
	_, err = a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"})
	if !errors.Is(err, refused) || !strings.Contains(err.Error(), "cannot record detach") {
		t.Fatalf("lost detach journal failure: %v", err)
	}
	lease, err := catalog.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if lease.State != volumes.AttachmentStateAttaching || lease.FenceToken != e.attached[0].FenceToken {
		t.Fatal("lost unconfirmed lease while abort disposition was not durable")
	}
	_, err = os.Stat(e.attached[0].HostPath)
	mustOK(t, err)
	_, err = a.journal.db.Exec(`DROP TRIGGER reject_detached`)
	mustOK(t, err)
	mustOK(t, a.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"}))
	if _, err := os.Stat(e.attached[0].HostPath); !errors.Is(err, os.ErrNotExist) || len(e.detached) != 0 {
		t.Fatalf("retry did not cleanly abort staged image: %v, detaches: %v", err, e.detached)
	}
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("abort retained phantom binding: %v", err)
	}
}
