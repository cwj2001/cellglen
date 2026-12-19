package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func installTestVolumes(t *testing.T, a *Agent, ids ...string) *volumes.SQLiteStore {
	t.Helper()
	store, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "metadata.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { store.Close() })
	driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "images"), SkipFormat: true})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Driver: driver, Store: store})
	mustOK(t, err)
	for _, id := range ids {
		_, err = manager.Create(t.Context(), volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	a.SetVolumeManager(manager)
	return store
}

type volumeEngine struct {
	*suspensionStateEngine
	drives []worker.FCVolumeDrive
	refuse bool
}

func (e *volumeEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	e.drives = worker.VolumeDrivesFromContext(ctx)
	if e.refuse {
		return core.LifecycleResult{}, startupDisposition{clean: true}
	}
	return e.stateEngine.Provision(ctx, i, s)
}

func (e *volumeEngine) Restore(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) (core.LifecycleResult, error) {
	e.drives = worker.VolumeDrivesFromContext(ctx)
	return e.stateEngine.Restore(ctx, i, s, snap)
}

func (e *volumeEngine) RestoreSuspended(ctx context.Context, i core.Instance, storage core.Storage, snap core.Snapshot, intent worker.SuspensionIntent) error {
	e.drives = worker.VolumeDrivesFromContext(ctx)
	return e.suspensionStateEngine.RestoreSuspended(ctx, i, storage, snap, intent)
}

func TestAgentVolumeValidationAndAdmissionRollback(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeEngine{suspensionStateEngine: base}
	s := startRemoteSuspensionHarness(t, h, e, true)
	q := h.request()
	without, err := json.Marshal(q)
	mustOK(t, err)
	q.Volumes = []VolumeAttachmentRequest{}
	empty, err := json.Marshal(q)
	mustOK(t, err)
	if string(empty) != string(without) || strings.Contains(string(empty), `"volumes"`) {
		t.Fatal("an empty volume list changed the pre-volume create digest")
	}
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "alpha"}}
	var nodeErr *Error
	if _, err = s.Create(ctx, q); !errors.As(err, &nodeErr) || nodeErr.Code != "volumes_unavailable" || !NotAccepted(err) {
		t.Fatalf("disabled volumes: %v", err)
	}
	store := installTestVolumes(t, h.agent, "alpha", "beta")
	var mounts []VolumeAttachmentRequest
	for n := range 9 {
		mounts = append(mounts, VolumeAttachmentRequest{VolumeID: fmt.Sprintf("vol%d", n), MountPath: fmt.Sprintf("/data/%d", n)})
	}
	for _, bad := range [][]VolumeAttachmentRequest{
		mounts, {{VolumeID: "alpha"}, {VolumeID: "alpha", MountPath: "/data"}},
		{{VolumeID: "alpha"}, {VolumeID: "beta", MountPath: "/workspace"}},
		{{VolumeID: "alpha", MountPath: "/mnt/p/q"}, {VolumeID: "beta", MountPath: "/mnt/p"}},
		{{VolumeID: "alpha", MountPath: "/home"}}, {{VolumeID: "alpha", MountPath: "/app"}},
	} {
		q.Volumes = bad
		if _, err := s.Create(ctx, q); !errors.As(err, &nodeErr) || nodeErr.Code != "invalid_request" || !NotAccepted(err) {
			t.Fatalf("accepted invalid mounts %+v: %v", bad, err)
		}
	}
	assertFree := func(id string) {
		t.Helper()
		v, err := store.GetVolume(ctx, "alpha")
		mustOK(t, err)
		leases, err := store.ListAttachments(ctx, "alpha")
		mustOK(t, err)
		files, err := os.ReadDir(h.agent.volumeStageDir(id))
		if err != nil && !os.IsNotExist(err) || len(files) != 0 || len(leases) != 0 || v.State != volumes.VolumeStateAvailable {
			t.Fatalf("leaked stage or reservation: %v %+v %s %v", files, leases, v.State, err)
		}
	}
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "alpha"}, {VolumeID: "missing", MountPath: "/data"}}
	if _, err := s.Create(ctx, q); !NotAccepted(err) || e.starts != 0 {
		t.Fatalf("partial attachment reached provision: %v", err)
	}
	assertFree(q.ID)
	q = h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "alpha"}}
	e.refuse = true
	if _, err := s.Create(ctx, q); !NotAccepted(err) || len(e.drives) != 1 {
		t.Fatalf("pre-start refusal lost: %v", err)
	}
	assertFree(q.ID)
}

func TestAgentConfiguredVolumeStore(t *testing.T) {
	h, e := autoPauseHarness(t, 13000, 13009)
	h.cfg.Volumes = &VolumeNodeConfig{MaxTotalBytes: 1 << 20}
	startSuspensionHarness(t, h, e, true)
	// Quota is enforced by the configured local driver before formatting.
	_, err := h.agent.volumeMgr.Create(t.Context(), volumes.VolumeSpec{ID: "large", Name: "large", SizeMiB: 2})
	if !errors.Is(err, volumes.ErrQuotaExceeded) {
		t.Fatalf("configured driver quota: %v", err)
	}
	if _, err := h.agent.volumeStore.GetVolume(t.Context(), "large"); !errors.Is(err, volumes.ErrNotFound) {
		t.Fatalf("failed provision retained metadata: %v", err)
	}
}

func TestAgentVolumeCommitSuspendResumeAndRestore(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeEngine{suspensionStateEngine: base}
	s := startRemoteSuspensionHarness(t, h, e, true)
	store := installTestVolumes(t, h.agent, "alpha", "beta")
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "alpha"}, {VolumeID: "beta", MountPath: "/data", ReadOnly: true}}
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	if len(e.drives) != 2 || e.drives[0].MountPath != "/workspace" || !e.drives[1].ReadOnly || filepath.Dir(e.drives[0].HostPath) != filepath.Join(h.cfg.StateDir, "staged-volumes", i.ID) {
		t.Fatalf("bad startup disks: %+v", e.drives)
	}
	write := func(n int, value string) {
		t.Helper()
		f, err := os.OpenFile(e.drives[n].HostPath, os.O_WRONLY, 0)
		mustOK(t, err)
		_, err = f.WriteAt([]byte(value), 4096)
		mustOK(t, err)
		mustOK(t, f.Close())
	}
	check := func(n int, value string) {
		t.Helper()
		f, err := os.Open(e.drives[n].HostPath)
		mustOK(t, err)
		defer f.Close()
		data := make([]byte, len(value))
		_, err = f.ReadAt(data, 4096)
		mustOK(t, err)
		if string(data) != value {
			t.Fatalf("drive %d: got %q want %q", n, data, value)
		}
	}
	write(0, "persisted")
	write(1, "discarded")
	original := e.drives
	_, err = h.agent.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	for _, drive := range original {
		lease, err := store.GetAttachment(ctx, drive.VolumeID, i.ID)
		mustOK(t, err)
		if _, err := os.Stat(drive.HostPath); !os.IsNotExist(err) || lease.State != volumes.AttachmentStateSuspendedBound || lease.FenceToken != drive.FenceToken {
			t.Fatalf("bad suspended custody: %+v %v", lease, err)
		}
	}
	e.failRestoreClean = true
	if _, err = h.agent.Resume(ctx, i.ID, "refuse"); err == nil {
		t.Fatal("clean restore failure was not surfaced")
	}
	lease, err := store.GetAttachment(ctx, "alpha", i.ID)
	mustOK(t, err)
	if lease.State != volumes.AttachmentStateSuspendedBound {
		t.Fatal("failed restore did not restore the suspended lease")
	}
	_, err = h.agent.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	if len(e.drives) != 2 || e.drives[0].FenceToken != original[0].FenceToken {
		t.Fatalf("resume lost drive fence: %+v", e.drives)
	}
	check(0, "persisted")
	check(1, "\x00\x00\x00")
	write(0, "new value")
	snap, err := s.Capture(ctx, i.ID, "fork")
	mustOK(t, err)
	e.removeErr = true
	requirePending(t, s.Remove(ctx, i.ID))
	check(0, "new value")
	e.removeErr = false
	mustOK(t, s.Remove(ctx, i.ID))
	for _, d := range original {
		v, err := store.GetVolume(ctx, d.VolumeID)
		mustOK(t, err)
		if v.State != volumes.VolumeStateAvailable {
			t.Fatalf("volume %s not detached", v.ID)
		}
	}
	fork := h.request()
	fork.Volumes = q.Volumes[:1]
	restored, err := s.RestoreSandbox(ctx, snap.ID, fork)
	mustOK(t, err)
	if len(e.drives) != 1 || e.drives[0].FenceToken <= original[0].FenceToken {
		t.Fatal("new sandbox reused old lease")
	}
	check(0, "new value")
	mustOK(t, s.Remove(ctx, restored.ID))
}
