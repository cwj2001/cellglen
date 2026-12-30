package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/jackc/pgx/v5/stdlib"
)

func openTestVolumeManager(t *testing.T, root string, clock func() time.Time) (*volumes.Manager, *volumes.SQLiteStore) {
	t.Helper()
	store, err := volumes.NewSQLiteStore(filepath.Join(root, "metadata.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { store.Close() })
	driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(root, "images"), SkipFormat: true})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Driver: driver, Store: store, Clock: clock})
	mustOK(t, err)
	return manager, store
}

func installTestVolumes(t *testing.T, a *Agent, ids ...string) *volumes.SQLiteStore {
	t.Helper()
	manager, store := openTestVolumeManager(t, t.TempDir(), nil)
	for _, id := range ids {
		_, err := manager.Create(t.Context(), volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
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

func (*volumeEngine) SupportsVolumeDrives(string, int, bool) bool { return true }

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

func TestVolumeUnsupportedWorkerRefusedBeforeLease(t *testing.T) {
	h, engine := autoPauseHarness(t, 13000, 13009)
	s := startSuspensionHarness(t, h, engine, true)
	store := installTestVolumes(t, h.agent, "work")
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	_, err := s.Create(t.Context(), q)
	var nodeErr *Error
	if !errors.As(err, &nodeErr) || nodeErr.Code != "volumes_unavailable" || !NotAccepted(err) {
		t.Fatalf("unsupported volume drives: %v", err)
	}
	v, err := store.GetVolume(t.Context(), "work")
	mustOK(t, err)
	if v.Revision != 1 || v.State != volumes.VolumeStateAvailable || engine.starts != 0 {
		t.Fatal("unsupported worker acquired a volume lease or started the sandbox")
	}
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

func TestVolumeLeaseCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, store := openTestVolumeManager(t, t.TempDir(), nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, err := m.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
		mustOK(t, err)
		_, lease, err := m.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: "old", NodeID: "node", LeaseTTL: time.Second})
		mustOK(t, err)
		done := make(chan struct{})
		go func() { m.RunLeaseCleanup(ctx); close(done) }()
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if _, err := store.GetAttachment(ctx, "work", "old"); !errors.Is(err, volumes.ErrAttachmentNotFound) {
			t.Fatalf("expired attachment retained: %v", err)
		}
		_, next, err := m.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: "new", NodeID: "node"})
		mustOK(t, err)
		if next.FenceToken <= lease.FenceToken {
			t.Fatal("reclaimed volume reused an expired fence")
		}
		cancel()
		<-done
	})
}

func TestRemoteAgentCleansUpItsLocalLeasesOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := autoPauseHarness(t, 13000, 13009)
		h.cfg.Volumes = &VolumeNodeConfig{Backend: "local"}
		a, err := New(h.cfg, h.engine, h.resources)
		mustOK(t, err)
		h.agent = a
		ctx := t.Context()
		for _, id := range []string{"expired", "sleeping"} {
			_, err := a.volumeStore.CreateVolume(ctx, volumes.Volume{ID: id, Name: id, SizeMiB: 1})
			mustOK(t, err)
			_, b, err := a.volumeMgr.Attach(ctx, volumes.AttachSpec{VolumeID: id, SandboxID: id, NodeID: a.cfg.ID, LeaseTTL: time.Second})
			mustOK(t, err)
			if id == "sleeping" {
				_, _, err = a.volumeMgr.PrepareSuspend(ctx, id, id, b.FenceToken)
				mustOK(t, err)
			}
		}
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if _, err := a.volumeStore.GetAttachment(ctx, "expired", "expired"); !errors.Is(err, volumes.ErrAttachmentNotFound) {
			t.Fatalf("remote worker retained expired local lease: %v", err)
		}
		b, err := a.volumeStore.GetAttachment(ctx, "sleeping", "sleeping")
		if err != nil || b.State != volumes.AttachmentStateSuspendedBound {
			t.Fatalf("cleanup evicted suspended lease: %+v %v", b, err)
		}
	})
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

func TestAgentSharedVolumeStore(t *testing.T) {
	ctx := t.Context()
	store, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "shared.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { store.Close() })
	objects := volumes.NewMemoryObjectClient()
	driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{
		Client: objects, Prefix: "shared", ScratchDir: t.TempDir(), SkipFormat: true,
	})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: store, Driver: driver})
	mustOK(t, err)
	v, err := manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
	mustOK(t, err)

	h, e := autoPauseHarness(t, 13000, 13009)
	h.cfg.Volumes = &VolumeNodeConfig{Store: store, ObjectClient: objects, ObjectPrefix: "shared"}
	startSuspensionHarness(t, h, e, true)
	scratch, err := os.Stat(filepath.Join(h.cfg.StateDir, "volume-data"))
	mustOK(t, err)
	if !scratch.IsDir() || scratch.Mode().Perm() != 0700 {
		t.Fatalf("bad volume scratch directory: %v", scratch.Mode())
	}
	drives, err := h.agent.AttachSandboxVolumes(ctx, "sandbox", []VolumeAttachmentRequest{{VolumeID: v.ID}})
	mustOK(t, err)
	writeVolumeMarker(t, drives[0].HostPath, "shared data")
	mustOK(t, h.agent.DetachSandboxVolumes(ctx, "sandbox"))
	mustOK(t, h.agent.Close())

	// The caller still owns the store and can read the published image.
	_, err = store.GetVolume(ctx, v.ID)
	mustOK(t, err)
	stage, err := driver.Stage(ctx, v, drives[0].FenceToken, t.TempDir())
	mustOK(t, err)
	defer stage.Release()
	checkVolumeMarker(t, stage.HostPath, "shared data")
}

func TestAgentVolumeObjectPostgresRestart(t *testing.T) {
	ctx := t.Context()
	pg, bucket := testpg.New(t), checkpointtest.New(t)
	raw, err := json.Marshal(map[string]any{
		"checkpointStore": bucket.Config,
		"volumes": map[string]string{
			"backend": "object", "postgresDsnFile": pg.DSNFile,
			"postgresSchema": pg.Schema, "postgresTlsPolicy": "strict",
		},
	})
	mustOK(t, err)
	cfg, err := decodeNodeConfig(bytes.NewReader(raw))
	mustOK(t, err)
	h, _ := autoPauseHarness(t, 13000, 13009)
	h.cfg.CheckpointStore, h.cfg.Volumes = cfg.CheckpointStore, cfg.Volumes
	h.start()

	// Provision independently, using the controller's schema and object prefix.
	conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(pg.DSNFile, store.PostgresTLSStrict)
	mustOK(t, err)
	conn.RuntimeParams["search_path"] = `"` + pg.Schema + `"`
	catalog, err := volumes.OpenPostgresStore(ctx, stdlib.OpenDB(*conn), defaultStatementTimeoutInjected)
	mustOK(t, err)
	defer catalog.Close()
	rc := h.agent.checkpoints.RangeClient().(checkpointstore.MinIORangeObjectClient)
	client, err := volumes.NewMinIOObjectClient(rc.Client, rc.Bucket)
	mustOK(t, err)
	driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{
		Client: client, Prefix: bucket.Config.Prefix + "/volume-store", ScratchDir: t.TempDir(), SkipFormat: true,
	})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
	mustOK(t, err)
	v, err := manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
	mustOK(t, err)

	drives, err := h.agent.AttachSandboxVolumes(ctx, "sandbox", []VolumeAttachmentRequest{{VolumeID: v.ID}})
	mustOK(t, err)
	drive := drives[0]
	writeVolumeMarker(t, drive.HostPath, "dirty on restart")
	mustOK(t, h.agent.Close())
	h.stop()
	h.start()
	lease, err := catalog.GetAttachment(ctx, v.ID, "sandbox")
	mustOK(t, err)
	if lease.FenceToken != drive.FenceToken || lease.NodeID != h.cfg.ID {
		t.Fatalf("restart changed volume custody: %+v", lease)
	}
	checkVolumeMarker(t, drive.HostPath, "dirty on restart")
	mustOK(t, h.agent.DetachSandboxVolumes(ctx, "sandbox"))
	v, err = manager.Get(ctx, v.ID)
	mustOK(t, err)
	if v.State != volumes.VolumeStateAvailable {
		t.Fatalf("shared volume not detached: %+v", v)
	}

	drives, err = h.agent.AttachSandboxVolumes(ctx, "sandbox", []VolumeAttachmentRequest{{VolumeID: v.ID}})
	mustOK(t, err)
	orphan := drives[0]
	writeVolumeMarker(t, orphan.HostPath, "fenced offline")
	h.stop()
	evictions, err := manager.ForceEvictExpiredAt(ctx, time.Now().Add(volumes.MaxLeaseTTL+time.Minute))
	mustOK(t, err)
	if len(evictions) != 1 || evictions[0].FenceToken != orphan.FenceToken {
		t.Fatalf("controller did not evict the offline binding: %+v", evictions)
	}
	h.start()
	if _, err := os.Lstat(orphan.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup left the PostgreSQL-evicted stage: %v", err)
	}

	stage, err := driver.Stage(ctx, v, drive.FenceToken, t.TempDir())
	mustOK(t, err)
	defer stage.Release()
	checkVolumeMarker(t, stage.HostPath, "dirty on restart")
}

func TestAgentVolumeBackendErrors(t *testing.T) {
	for _, tc := range []struct {
		cfg  VolumeNodeConfig
		want string
	}{
		{VolumeNodeConfig{Backend: "unknown"}, `unknown volume backend "unknown"`},
		{VolumeNodeConfig{Backend: "object"}, "object volume backend requires checkpointStore"},
		{VolumeNodeConfig{Backend: "local", PostgresDSNFile: "dsn"}, `postgres volume catalog requires backend "object"`},
		{VolumeNodeConfig{PostgresDSNFile: "dsn"}, `postgres volume catalog requires backend "object"`},
		{VolumeNodeConfig{Backend: "local", ObjectClient: volumes.NewMemoryObjectClient()}, "local volume backend"},
	} {
		a := &Agent{cfg: Config{StateDir: t.TempDir()}}
		if err := a.openVolumeManager(t.Context(), tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("backend %q: got %v, want %q", tc.cfg.Backend, err, tc.want)
		}
	}
}

type quiesceVolumeEngine struct {
	*volumeEngine
	calls        []string
	quiesced     []worker.FCVolumeDrive
	deadline     time.Time
	unmountErr   error
	afterKillErr error
}

func (e *quiesceVolumeEngine) SyncGuestVolumeDrives(ctx context.Context, _ core.Instance, drives []worker.FCVolumeDrive) error {
	e.calls = append(e.calls, "sync")
	e.quiesced = drives
	e.deadline, _ = ctx.Deadline()
	return context.DeadlineExceeded
}

func (e *quiesceVolumeEngine) UnmountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []worker.FCVolumeDrive) error {
	e.calls = append(e.calls, "unmount")
	e.quiesced = drives
	e.deadline, _ = ctx.Deadline()
	if e.unmountErr != nil {
		return e.unmountErr
	}
	live, err := e.IsRunning(ctx, i)
	if err == nil && !live {
		err = errors.New("guest unavailable")
	}
	return err
}

func (e *quiesceVolumeEngine) PauseResident(ctx context.Context, i core.Instance, op worker.SuspensionIntent) error {
	e.calls = append(e.calls, "pause")
	return e.volumeEngine.PauseResident(ctx, i, op)
}

func (e *quiesceVolumeEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, op worker.SuspensionIntent) (string, error) {
	e.calls = append(e.calls, "capture")
	return e.volumeEngine.CaptureSuspended(ctx, i, id, op)
}

func (e *quiesceVolumeEngine) Remove(ctx context.Context, i core.Instance) error {
	e.calls = append(e.calls, "remove")
	if err := e.volumeEngine.Remove(ctx, i); err != nil {
		return err
	}
	return e.afterKillErr
}

type quiesceVolumeBackend struct {
	volumes.Driver
	volumes.Store
	engine *quiesceVolumeEngine
}

func (b *quiesceVolumeBackend) SyncAndRelease(ctx context.Context, stage *volumes.StagedVolume) error {
	b.engine.calls = append(b.engine.calls, "release")
	return b.Driver.SyncAndRelease(ctx, stage)
}

func (b *quiesceVolumeBackend) AbortStage(_ context.Context, stage *volumes.StagedVolume) error {
	b.engine.calls = append(b.engine.calls, "discard")
	return stage.Release()
}

func (b *quiesceVolumeBackend) DetachVolume(ctx context.Context, id, sandbox string, token uint64, now time.Time) (volumes.Volume, error) {
	b.engine.calls = append(b.engine.calls, "detach")
	return b.Store.DetachVolume(ctx, id, sandbox, token, now)
}

func TestAgentVolumeQuiesce(t *testing.T) {
	for _, tc := range []struct {
		name, level, want string
		unmountErr        error
	}{
		{name: "running", want: "unmount remove release detach"},
		{name: "untyped-busy", want: "unmount remove discard detach", unmountErr: errors.New("busy")},
		{name: "paused", level: "resident", want: "pause remove discard detach"},
		{name: "hibernated", level: "hibernate", want: "sync pause capture remove release remove detach"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13009)
			h.cfg.Worker.OperationTimeoutSeconds, base.cfg.OperationTimeoutSeconds = 30, 30
			e := &quiesceVolumeEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, unmountErr: tc.unmountErr}
			store, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "metadata.sqlite"))
			mustOK(t, err)
			t.Cleanup(func() { store.Close() })
			driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: t.TempDir(), SkipFormat: true})
			mustOK(t, err)
			b := &quiesceVolumeBackend{Driver: driver, Store: store, engine: e}
			manager, err := volumes.NewManager(volumes.ManagerConfig{Driver: b, Store: b})
			mustOK(t, err)
			_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
			mustOK(t, err)
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			s := startRemoteSuspensionHarness(t, h, e, true)
			q := h.request()
			q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			if tc.level != "" {
				_, err = h.agent.Suspend(ctx, i.ID, tc.level, "sleep")
				mustOK(t, err)
			}
			if tc.level == "hibernate" {
				// Even a direct call must skip the retained, unstaged lease.
				h.agent.quiesceSandboxVolumes(ctx, i, true)
			}
			mustOK(t, s.Remove(ctx, i.ID))
			if got := strings.Join(e.calls, " "); got != tc.want {
				t.Fatalf("calls: %s, want %s", got, tc.want)
			}
			if tc.level != "resident" && (!slices.Equal(e.quiesced, e.drives) || e.deadline.IsZero() || time.Until(e.deadline) > 5*time.Second) {
				t.Fatalf("quiesced drives %+v, deadline %v", e.quiesced, e.deadline)
			}
		})
	}
}

func TestAgentVolumeCommitSuspendResumeAndRestore(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeEngine{suspensionStateEngine: base}
	remote := startRemoteSuspensionHarness(t, h, e, false)
	s := h.agent
	store := installTestVolumes(t, h.agent, "alpha", "beta")
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "alpha"}, {VolumeID: "beta", MountPath: "/data", ReadOnly: true}}
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	if len(e.drives) != 2 || e.drives[0].MountPath != "/workspace" || !e.drives[1].ReadOnly || filepath.Dir(e.drives[0].HostPath) != filepath.Join(h.cfg.StateDir, "staged-volumes", i.ID) {
		t.Fatalf("bad startup disks: %+v", e.drives)
	}
	write := func(n int, value string) { writeVolumeMarker(t, e.drives[n].HostPath, value) }
	check := func(n int, value string) { checkVolumeMarker(t, e.drives[n].HostPath, value) }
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
	for _, service := range []Service{s, remote} {
		_, err = service.Capture(ctx, i.ID, "fork")
		if !errors.Is(err, ErrRewindVolumesAttached) || !errors.Is(err, ErrConflict) || !NotAccepted(err) {
			t.Fatalf("%T capture with writable volume: %v", service, err)
		}
	}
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
	// The refusal must not have reserved the operation key or snapshot slot.
	source, err := s.Create(ctx, h.request())
	mustOK(t, err)
	snap, err := remote.Capture(ctx, source.ID, "fork")
	mustOK(t, err)
	mustOK(t, s.Remove(ctx, source.ID))
	fork := h.request()
	fork.Volumes = q.Volumes[:1]
	restored, err := s.RestoreSandbox(ctx, snap.ID, fork)
	mustOK(t, err)
	if len(e.drives) != 1 || e.drives[0].VolumeID != "alpha" || e.drives[0].FenceToken <= original[0].FenceToken {
		t.Fatalf("expected a fresh alpha lease, got %+v", e.drives)
	}
	check(0, "new value")
	mustOK(t, s.Remove(ctx, restored.ID))
}

func writeVolumeMarker(t *testing.T, path, marker string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	mustOK(t, err)
	_, err = f.WriteAt([]byte(marker), 4096)
	mustOK(t, err)
	mustOK(t, f.Close())
}

func checkVolumeMarker(t *testing.T, path, marker string) {
	t.Helper()
	f, err := os.Open(path)
	mustOK(t, err)
	defer f.Close()
	got := make([]byte, len(marker))
	_, err = f.ReadAt(got, 4096)
	mustOK(t, err)
	if string(got) != marker {
		t.Fatalf("volume read %q, want %q", got, marker)
	}
}

func TestVolumeRemoveRetriesFailedPublication(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeEngine{suspensionStateEngine: base}
	root := t.TempDir()
	manager, store := openTestVolumeManager(t, root, nil)
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	s := startRemoteSuspensionHarness(t, h, e, true)
	_, err := manager.Create(ctx, volumes.VolumeSpec{ID: "alpha", Name: "alpha", SizeMiB: 1})
	mustOK(t, err)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "alpha"}}
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	drive := e.drives[0]
	writeVolumeMarker(t, drive.HostPath, "retry me")

	// Block the driver's atomic image rename, after it has read the working file.
	dir := filepath.Join(root, "images", "volumes", "alpha")
	blocker := filepath.Join(dir, "image.next")
	mustOK(t, os.Mkdir(blocker, 0700))
	requirePending(t, s.Remove(ctx, i.ID))
	checkVolumeMarker(t, drive.HostPath, "retry me")
	_, err = manager.Stage(ctx, drive.VolumeID, drive.FenceToken, t.TempDir())
	if !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("commit failure did not retain the stage lock: %v", err)
	}

	mustOK(t, os.Remove(blocker))
	mustOK(t, s.Remove(ctx, i.ID))
	checkVolumeMarker(t, filepath.Join(dir, "image.ext4"), "retry me")
	if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("committed stage was not removed: %v", err)
	}
	if _, err := store.GetAttachment(ctx, drive.VolumeID, i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("committed lease was not detached: %v", err)
	}
}

func TestVolumeCancellationRetriesReleasedSetCleanup(t *testing.T) {
	for _, failure := range []string{"slots", "quota"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			const id, volumeID = "box", "work"
			root := t.TempDir()
			a, _, resources, _ := openDiskCheckpointTestAgent(t, root, 1<<20)
			catalog, err := volumes.NewSQLiteStore(filepath.Join(root, "volumes.sqlite"))
			mustOK(t, err)
			t.Cleanup(func() { catalog.Close() })
			driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(root, "images"), SkipFormat: true})
			mustOK(t, err)
			recorder := new(quiesceVolumeEngine)
			backend := &quiesceVolumeBackend{Driver: driver, Store: catalog, engine: recorder}
			manager, err := volumes.NewManager(volumes.ManagerConfig{Store: backend, Driver: backend})
			mustOK(t, err)
			_, err = manager.Create(ctx, volumes.VolumeSpec{ID: volumeID, Name: volumeID, SizeMiB: 1})
			mustOK(t, err)
			a.SetVolumeManager(manager)
			drives, err := a.AttachSandboxVolumes(ctx, id, []VolumeAttachmentRequest{{VolumeID: volumeID}})
			mustOK(t, err)
			mustOK(t, a.reserveVolumeQuota(ctx, id, drives[0].SizeBytes, len(drives)))
			set, unlock := a.lockVolumes(id)
			err = a.saveVolumeSlots(ctx, id, set)
			unlock()
			mustOK(t, err)

			db, trigger := a.journal.db, `BEFORE DELETE ON authority WHEN OLD.key='volume-slots:box'`
			if failure == "quota" {
				db, err = sql.Open("sqlite3", filepath.Join(root, "resources", "resources.sqlite")+"?_busy_timeout=1000")
				mustOK(t, err)
				t.Cleanup(func() { db.Close() })
				trigger = `BEFORE DELETE ON disk_cache WHEN OLD.key='staging-volumes:box'`
			}
			_, err = db.Exec(`CREATE TRIGGER fail_volume_cleanup ` + trigger + ` BEGIN SELECT RAISE(ABORT, 'volume cleanup blocked'); END`)
			mustOK(t, err)
			_, err = a.releaseStoppedVolumes(ctx, id, volumeRelease{})
			if err == nil || !strings.Contains(err.Error(), "volume cleanup blocked") {
				t.Fatalf("expected cleanup to stay pending: %v", err)
			}
			if _, err := catalog.GetAttachment(ctx, volumeID, id); !errors.Is(err, volumes.ErrAttachmentNotFound) {
				t.Fatalf("lease should already be detached: %v", err)
			}
			if _, err := os.Stat(drives[0].HostPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("working image should already be released: %v", err)
			}
			keys, err := resources.ListCacheKeys(a.cfg.Worker.Home, volumeQuotaPrefix)
			mustOK(t, err)
			if !slices.Equal(keys, []string{volumeQuotaPrefix + id}) {
				t.Fatalf("failed cleanup lost its quota reservation: %v", keys)
			}

			_, err = db.Exec(`DROP TRIGGER fail_volume_cleanup`)
			mustOK(t, err)
			_, err = a.releaseStoppedVolumes(ctx, id, volumeRelease{})
			mustOK(t, err)
			positions, err := readVolumePositions(ctx, a.journal.db, id)
			mustOK(t, err)
			if len(positions) != 0 {
				t.Fatalf("cleanup retry left stale slots: %+v", positions)
			}
			keys, err = resources.ListCacheKeys(a.cfg.Worker.Home, volumeQuotaPrefix)
			mustOK(t, err)
			if len(keys) != 0 {
				t.Fatalf("cleanup retry stranded quota: %v", keys)
			}
			if got := strings.Join(recorder.calls, " "); got != "release detach" {
				t.Fatalf("cleanup retry repeated publication or detach: %s", got)
			}
		})
	}
}

type volumeRecoveryEngine struct {
	*volumeEngine
	probeErr error
}

func (e *volumeRecoveryEngine) IsRunning(ctx context.Context, i core.Instance) (bool, error) {
	if e.probeErr != nil {
		return false, e.probeErr
	}
	return e.volumeEngine.IsRunning(ctx, i)
}

func TestVolumeStartupDiscardsOnlyEvictedStagesAfterNativeShutdown(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeRecoveryEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}}
	root := t.TempDir()
	now := time.Now().UTC()
	manager, catalog := openTestVolumeManager(t, root, func() time.Time { return now })
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	svc := startRemoteSuspensionHarness(t, h, e, true)

	// IDs containing the delimiter still use the final fence suffix.
	const evictedID = "work-fence-23"
	for _, id := range []string{evictedID, "kept"} {
		_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: evictedID}, {VolumeID: "kept", MountPath: "/data"}}
	i, err := svc.Create(ctx, q)
	mustOK(t, err)
	evicted, kept := e.drives[0], e.drives[1]
	const dirtyData = "must not be published"
	writeVolumeMarker(t, evicted.HostPath, dirtyData)
	writeVolumeMarker(t, kept.HostPath, "retained dirty data")
	h.stop()

	now = now.Add(time.Hour)
	_, err = manager.RenewLease(ctx, kept.VolumeID, i.ID, kept.FenceToken, volumes.MaxLeaseTTL)
	mustOK(t, err)
	now = now.Add(volumes.MaxLeaseTTL - time.Hour + time.Second)
	stale, err := manager.ForceEvictExpired(ctx)
	mustOK(t, err)
	if len(stale) != 1 || stale[0].VolumeID != evicted.VolumeID || stale[0].FenceToken != evicted.FenceToken {
		t.Fatalf("external sweeper did not evict just the expected lease: %+v", stale)
	}
	_, replacement, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: evictedID, SandboxID: i.ID, NodeID: "another-node"})
	mustOK(t, err)

	stageDir := filepath.Dir(evicted.HostPath)
	unrelated := []string{"other.ext4", "data-fence-01.ext4", "data-fence-0.ext4", "data-fence-2.ext4.bak"}
	for _, name := range unrelated {
		mustOK(t, os.WriteFile(filepath.Join(stageDir, name), []byte(name), 0600))
	}
	outside := filepath.Join(t.TempDir(), "other-fence-1.ext4")
	mustOK(t, os.WriteFile(outside, []byte("outside"), 0600))
	link := filepath.Join(stageDir, "symlink-fence-1.ext4")
	mustOK(t, os.Symlink(outside, link))
	hardlink := filepath.Join(stageDir, "hardlink-fence-1.ext4")
	mustOK(t, os.Link(outside, hardlink))
	nested := filepath.Join(stageDir, "directory-fence-1.ext4", "nested-fence-1.ext4")
	mustOK(t, os.Mkdir(filepath.Dir(nested), 0700))
	mustOK(t, os.WriteFile(nested, []byte("nested"), 0600))
	mirror := filepath.Join(filepath.Dir(stageDir), "directory-link")
	mustOK(t, os.Symlink(filepath.Dir(outside), mirror))

	start := func() error {
		s, err := NewLocal(h.cfg, e, h.resources)
		if err == nil {
			h.agent = s.(*Agent)
		}
		return err
	}
	if err := start(); err == nil || !strings.Contains(err.Error(), "native VM still running") {
		t.Fatalf("startup did not fence the live VM with an orphaned drive: %v", err)
	}
	checkVolumeMarker(t, evicted.HostPath, dirtyData)

	// The native VM died while the agent was down. An unavailable native
	// probe still cannot authorize unlinking.
	mustOK(t, e.Remove(ctx, i))
	probeErr := errors.New("native status unavailable")
	e.probeErr = probeErr
	if err := start(); !errors.Is(err, probeErr) {
		t.Fatalf("startup did not retain unproven native custody: %v", err)
	}
	checkVolumeMarker(t, evicted.HostPath, dirtyData)
	e.probeErr = nil

	// A broken catalog is not an authoritative empty inventory.
	mustOK(t, catalog.Close())
	if err := start(); err == nil {
		t.Fatal("startup accepted an unavailable volume catalog")
	}
	checkVolumeMarker(t, evicted.HostPath, dirtyData)

	manager, catalog = openTestVolumeManager(t, root, func() time.Time { return now })
	h.cfg.Volumes.Manager = manager
	mustOK(t, start())
	if _, err := os.Lstat(evicted.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("offline-evicted stage survived safe startup: %v", err)
	}
	checkVolumeMarker(t, kept.HostPath, "retained dirty data")
	current, err := catalog.GetAttachment(ctx, evictedID, i.ID)
	mustOK(t, err)
	if current.FenceToken != replacement.FenceToken || current.NodeID != replacement.NodeID {
		t.Fatalf("orphan cleanup changed the new lease: %+v", current)
	}
	for _, file := range []string{outside, hardlink, nested, link, mirror} {
		if _, err := os.Lstat(file); err != nil {
			t.Fatalf("unrelated path was removed: %s: %v", file, err)
		}
	}
	for _, name := range unrelated {
		b, err := os.ReadFile(filepath.Join(stageDir, name))
		mustOK(t, err)
		if string(b) != name {
			t.Fatalf("unrelated file %s was modified: %q", name, b)
		}
	}

	// The orphan was discarded, not published as the committed generation.
	backing := filepath.Join(root, "images", "volumes", evictedID, "image.ext4")
	checkVolumeMarker(t, backing, strings.Repeat("\x00", len(dirtyData)))
}

func TestVolumeCustodyAcrossRestart(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &volumeEngine{suspensionStateEngine: base}
	root := t.TempDir()
	now := time.Now().UTC()
	start := func() (Service, *volumes.Manager, *volumes.SQLiteStore) {
		manager, store := openTestVolumeManager(t, root, func() time.Time { return now })
		h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
		return startRemoteSuspensionHarness(t, h, e, true), manager, store
	}

	s, manager, store := start()
	for _, id := range []string{"alpha", "zeta"} {
		_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "zeta"}, {VolumeID: "alpha", MountPath: "/data", ReadOnly: true}}
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	original := e.drives
	writeVolumeMarker(t, original[0].HostPath, "hibernated")
	_, err = h.agent.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	mustOK(t, h.agent.Close())
	h.stop()
	mustOK(t, store.Close())

	// A hibernated sandbox has no working images to reopen. Restore its drive
	// order and original tokens from the persisted suspended bindings.
	s, _, store = start()
	_, err = h.agent.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	if len(e.drives) != len(original) {
		t.Fatalf("resume restored %d drives, want %d", len(e.drives), len(original))
	}
	for idx, want := range original {
		if got := e.drives[idx]; got != want {
			t.Fatalf("resume drive %d = %+v, want %+v", idx, got, want)
		}
	}
	checkVolumeMarker(t, original[0].HostPath, "hibernated")
	writeVolumeMarker(t, original[0].HostPath, "uncommitted")
	before, err := store.GetAttachment(ctx, original[0].VolumeID, i.ID)
	mustOK(t, err)
	mustOK(t, h.agent.Close())
	h.stop()
	mustOK(t, store.Close())
	now = now.Add(time.Minute)

	s, manager, store = start()
	checkVolumeMarker(t, original[0].HostPath, "uncommitted")
	renewed, err := store.GetAttachment(ctx, original[0].VolumeID, i.ID)
	mustOK(t, err)
	if renewed.FenceToken != before.FenceToken || !renewed.LeaseExpiresAt.Equal(before.LeaseExpiresAt.Add(time.Minute)) {
		t.Fatalf("running lease before restart %+v, after %+v", before, renewed)
	}
	_, err = manager.Stage(ctx, original[0].VolumeID, original[0].FenceToken, t.TempDir())
	if !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("startup did not reacquire the existing stage lock: %v", err)
	}
	mustOK(t, s.Remove(ctx, i.ID))
	for _, drive := range original {
		if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("restart removal left %s: %v", drive.HostPath, err)
		}
		if _, err := store.GetAttachment(ctx, drive.VolumeID, i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
			t.Fatalf("restart removal left %s attached: %v", drive.VolumeID, err)
		}
	}
	checkVolumeMarker(t, filepath.Join(root, "images", "volumes", "zeta", "image.ext4"), "uncommitted")
}

type liveTestEngine struct {
	*volumeEngine
	slots                int
	attached, detached   []worker.FCVolumeDrive
	attachErr, detachErr error
}

func (e *liveTestEngine) SupportsLiveVolumeAttach(string) (int, bool) {
	return e.slots, e.slots > 0
}

func (e *liveTestEngine) AttachLiveVolume(_ context.Context, _ core.Instance, d worker.FCVolumeDrive) error {
	e.attached = append(e.attached, d)
	return e.attachErr
}

func (e *liveTestEngine) DetachLiveVolume(_ context.Context, _ core.Instance, d worker.FCVolumeDrive) error {
	e.detached = append(e.detached, d)
	return e.detachErr
}

func TestRecoverInterruptedLiveAttach(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		noStage, abort, keepBoot bool
	}{
		{name: "after-begin", noStage: true},
		{name: "before-slot-intent"},
		{name: "after-abort-intent", abort: true},
		{name: "abort-alongside-boot-drive", abort: true, keepBoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13009)
			e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 1}
			root := t.TempDir()
			manager, catalog := openTestVolumeManager(t, root, nil)
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			s := startRemoteSuspensionHarness(t, h, e, true)
			q := h.request()
			if tc.keepBoot {
				e.slots++
				_, err := manager.Create(ctx, volumes.VolumeSpec{ID: "boot", Name: "boot", SizeMiB: 1})
				mustOK(t, err)
				q.Volumes = []VolumeAttachmentRequest{{VolumeID: "boot", ReadOnly: true}}
			}
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
			mustOK(t, err)
			dir := h.agent.volumeStageDir(i.ID)
			mustOK(t, protectedDir(dir))
			_, lease, err := manager.BeginAttach(ctx, volumes.AttachSpec{
				VolumeID: "work", SandboxID: i.ID, NodeID: h.cfg.ID, MountPath: "/data", LeaseTTL: volumes.MaxLeaseTTL,
			})
			mustOK(t, err)
			var stage *volumes.StagedVolume
			if !tc.noStage {
				stage, err = manager.Stage(ctx, lease.VolumeID, lease.FenceToken, dir)
				mustOK(t, err)
				writeVolumeMarker(t, stage.HostPath, "discard me")
				mustOK(t, stage.Close()) // A crash closes descriptors without unlinking the image.
			}
			if tc.abort {
				// finishLiveDetach recorded the abort but did not release the stage or lease.
				set, unlock := h.agent.lockVolumes(i.ID)
				set.bindings = append(set.bindings, volumeBinding{Attachment: lease, slot: e.slots - 1, detached: true, abort: true})
				err = h.agent.saveVolumeSlots(ctx, i.ID, set)
				unlock()
				mustOK(t, err)
			}
			h.stop()
			if tc.keepBoot {
				// The catalog is briefly unavailable after the image is discarded.
				driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(root, "images"), SkipFormat: true})
				mustOK(t, err)
				faults := &liveVolumeFaults{Store: catalog, nextDetachErr: &controllerVolumeRPCError{Transient: true}}
				h.cfg.Volumes.Manager, err = volumes.NewManager(volumes.ManagerConfig{Store: faults, Driver: driver})
				mustOK(t, err)
			}
			startRemoteSuspensionHarness(t, h, e, true)
			a := h.agent
			if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
				t.Fatalf("interrupted attachment retained its lease: %v", err)
			}
			if stage != nil {
				if _, err := os.Stat(stage.HostPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("interrupted attachment retained its image: %v", err)
				}
			}
			if !tc.keepBoot {
				if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("empty stage directory survived recovery: %v", err)
				}
			}
			if a.volumeSummary(i.ID).bound != tc.keepBoot || len(e.detached) != 0 {
				t.Fatal("recovery changed native custody or retained a phantom binding")
			}
			// Capture before a new attachment could overwrite stale slot records.
			_, err = a.rewind.CaptureStep(ctx, CaptureStepRequest{Identity: rewindIdentity(i), Step: "recovered"})
			mustOK(t, err)
			got, err := a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work", MountPath: "/data", ReadOnly: true})
			mustOK(t, err)
			if got.Slot != e.slots-1 || len(e.attached) != 1 || e.attached[0].FenceToken <= lease.FenceToken {
				t.Fatalf("did not reuse the free slot under a new lease: %+v, %+v", got, e.attached)
			}
			checkVolumeMarker(t, e.attached[0].HostPath, "\x00\x00\x00")
			mustOK(t, a.Remove(ctx, i.ID))
		})
	}
}

func TestLiveVolumesSparseSuspendRewindAndRecovery(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2}
	manager, catalog := openTestVolumeManager(t, t.TempDir(), nil)
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	for _, id := range []string{"boot", "cache", "extra"} {
		_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	s := startRemoteSuspensionHarness(t, h, e, true)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "boot"}}
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	boot := e.drives[0]
	writeVolumeMarker(t, boot.HostPath, "first writer")
	attach := func(volume, path string, ro bool) (SandboxVolumeAttachment, error) {
		return h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: volume, MountPath: path, ReadOnly: ro})
	}
	detach := func(volume string) error {
		return h.agent.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: volume})
	}
	check := func(want ...SandboxVolumeAttachment) {
		t.Helper()
		got, err := h.agent.ListSandboxVolumes(ctx, i.ID)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("list: %+v, %v; want %+v", got, err, want)
		}
	}
	first := SandboxVolumeAttachment{VolumeID: "boot", MountPath: "/workspace"}
	check(first)
	for _, tc := range []struct{ id, path string }{{"boot", "/data"}, {"cache", "/workspace"}, {"cache", "/workspace/nested"}} {
		if _, err := attach(tc.id, tc.path, false); !errors.Is(err, volumes.ErrVolumeBusy) {
			t.Fatalf("overlap %+v: %v", tc, err)
		}
	}
	if _, err := attach("cache", "/etc", true); !errors.Is(err, volumes.ErrInvalidInput) {
		t.Fatalf("reserved path: %v", err)
	}
	if _, err := attach("missing", "/data", false); !errors.Is(err, volumes.ErrNotFound) {
		t.Fatalf("unknown volume: %v", err)
	}
	second, err := attach("cache", "/data/cache", true)
	mustOK(t, err)
	if second != (SandboxVolumeAttachment{VolumeID: "cache", MountPath: "/data/cache", ReadOnly: true, Slot: 1}) || len(e.attached) != 1 {
		t.Fatalf("second attachment: %+v, host: %+v", second, e.attached)
	}
	cache := e.attached[0]
	lease, err := catalog.GetAttachment(ctx, "cache", i.ID)
	mustOK(t, err)
	if lease.State != volumes.AttachmentStateAttached || cache.FenceToken != lease.FenceToken || cache.Slot != 1 || !cache.ReadOnly || cache.SizeBytes != 1<<20 {
		t.Fatalf("fenced drive %+v vs lease %+v", cache, lease)
	}
	if _, err := attach("extra", "/mnt", false); !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("slot limit: %v", err)
	}
	if v, err := catalog.GetVolume(ctx, "extra"); err != nil || v.Revision != 1 {
		t.Fatalf("full VM reserved extra: %+v %v", v, err)
	}
	if !h.agent.hasVolumesAttached(i.ID) || !h.agent.hasWritableVolumesAttached(i.ID) {
		t.Fatal("mixed live bindings lost the writable volume fence")
	}
	stepReq := CaptureStepRequest{Identity: rewindIdentity(i), Step: "sparse"}
	if _, err := h.agent.rewind.CaptureStep(ctx, stepReq); !errors.Is(err, ErrRewindVolumesAttached) {
		t.Fatalf("captured step while writable: %v", err)
	}
	e.detachErr = errors.New("guest busy")
	if err := detach("boot"); !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("busy detach: %v", err)
	}
	check(first, second)
	checkVolumeMarker(t, boot.HostPath, "first writer")
	if l, err := catalog.GetAttachment(ctx, "boot", i.ID); err != nil || l.FenceToken != boot.FenceToken {
		t.Fatalf("lost busy lease: %+v %v", l, err)
	}
	e.detachErr = nil
	mustOK(t, detach("boot"))
	if last := e.detached[len(e.detached)-1]; last != boot {
		t.Fatalf("detached wrong drive: %+v", last)
	}
	check(second)
	if !h.agent.hasVolumesAttached(i.ID) || h.agent.hasWritableVolumesAttached(i.ID) {
		t.Fatal("a read-only live binding must fence forks but permit in-place rewind")
	}
	if err := detach("boot"); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("missing binding: %v", err)
	}
	if _, err := os.Stat(boot.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("released stage: %v", err)
	}
	if _, err := catalog.GetAttachment(ctx, "boot", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("released lease: %v", err)
	}
	step, err := h.agent.rewind.CaptureStep(ctx, stepReq)
	mustOK(t, err)
	_, err = h.agent.rewind.Rewind(ctx, RewindRequest{Identity: stepReq.Identity, Step: step.Name})
	mustOK(t, err)
	if !slices.Equal(e.drives, []worker.FCVolumeDrive{cache}) {
		t.Fatalf("rewind changed sparse slot: %+v", e.drives)
	}
	if _, err := attach("extra", "/data", false); !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("overlapping parent: %v", err)
	}
	_, err = h.agent.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	if _, err := attach("extra", "/mnt", false); !errors.Is(err, ErrConflict) {
		t.Fatalf("attach while suspended: %v", err)
	}
	if err := detach("cache"); !errors.Is(err, ErrConflict) {
		t.Fatalf("detach while suspended: %v", err)
	}
	if _, err := h.agent.ListSandboxVolumes(ctx, i.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("list while suspended: %v", err)
	}
	h.stop()
	startRemoteSuspensionHarness(t, h, e, true)
	_, err = h.agent.Resume(ctx, i.ID, "resume")
	mustOK(t, err)
	if !slices.Equal(e.drives, []worker.FCVolumeDrive{cache}) {
		t.Fatalf("resume renumbered /dev/vdc: %+v", e.drives)
	}
	check(second)
	again, err := attach("boot", "", false)
	mustOK(t, err)
	if again != first || e.attached[1].FenceToken <= boot.FenceToken {
		t.Fatalf("hole reuse: %+v %+v", again, e.attached)
	}
	checkVolumeMarker(t, e.attached[1].HostPath, "first writer")
	check(first, second)
	h.stop()
	startRemoteSuspensionHarness(t, h, e, true)
	check(first, second)
	mustOK(t, detach("boot"))
	mustOK(t, h.agent.Remove(ctx, i.ID))
	if _, err := catalog.GetAttachment(ctx, "cache", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("sparse cleanup kept lease: %v", err)
	}
	if _, err := os.Stat(cache.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sparse cleanup kept stage: %v", err)
	}
	if _, err := h.agent.ListSandboxVolumes(ctx, i.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed VM: %v", err)
	}
}

type stalledVolumeDriver struct{ *volumes.LocalDriver }

func (d stalledVolumeDriver) SyncAndRelease(ctx context.Context, _ *volumes.StagedVolume) error {
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("unbounded publication")
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestStoppedVolumeReleaseSharesOneCleanupBudget(t *testing.T) {
	for _, tighter := range []bool{false, true} {
		t.Run(fmt.Sprint(tighter), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, engine := autoPauseHarness(t, 13000, 13009)
				store, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "metadata.sqlite"))
				mustOK(t, err)
				t.Cleanup(func() { store.Close() })
				driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "images"), SkipFormat: true})
				mustOK(t, err)
				manager, err := volumes.NewManager(volumes.ManagerConfig{Store: store, Driver: stalledVolumeDriver{driver}})
				mustOK(t, err)
				ctx := t.Context()
				_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
				mustOK(t, err)
				h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
				startSuspensionHarness(t, h, engine, true)
				defer h.stop()
				const id = "box"
				drives, err := h.agent.AttachSandboxVolumes(ctx, id, []VolumeAttachmentRequest{{VolumeID: "work"}})
				mustOK(t, err)
				writeVolumeMarker(t, drives[0].HostPath, "retryable")
				want := time.Minute
				run := ctx
				if tighter {
					want = time.Second
					var cancel context.CancelFunc
					run, cancel = context.WithTimeout(ctx, want)
					defer cancel()
				}
				start := time.Now()
				adopted, err := h.agent.releaseStoppedVolumes(run, id, volumeRelease{})
				if adopted || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != want {
					t.Fatalf("stopped publication did not respect its cleanup budget: adopted=%t err=%v elapsed=%s", adopted, err, time.Since(start))
				}
				lease, err := store.GetAttachment(ctx, "work", id)
				mustOK(t, err)
				if lease.FenceToken != drives[0].FenceToken {
					t.Fatalf("timeout changed lease custody: %+v", lease)
				}
				checkVolumeMarker(t, drives[0].HostPath, "retryable")
			})
		})
	}
}

func TestLiveDetachPublicationTimeoutRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, base := autoPauseHarness(t, 13000, 13009)
		e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 1}
		store, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "metadata.sqlite"))
		mustOK(t, err)
		t.Cleanup(func() { store.Close() })
		driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "images"), SkipFormat: true})
		mustOK(t, err)
		manager, err := volumes.NewManager(volumes.ManagerConfig{Store: store, Driver: stalledVolumeDriver{driver}})
		mustOK(t, err)
		ctx := t.Context()
		_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
		mustOK(t, err)
		h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
		s := startRemoteSuspensionHarness(t, h, e, true)
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		req := LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"}
		_, err = h.agent.AttachSandboxVolume(ctx, req)
		mustOK(t, err)
		stage := e.attached[0]
		writeVolumeMarker(t, stage.HostPath, "pending")
		detach := LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"}

		start := time.Now()
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		err = h.agent.DetachSandboxVolume(short, detach)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("publication deadline: %v after %s", err, time.Since(start))
		}
		lease, err := store.GetAttachment(ctx, "work", i.ID)
		mustOK(t, err)
		if lease.FenceToken != stage.FenceToken || len(e.detached) != 1 || h.agent.hasVolumesAttached(i.ID) {
			t.Fatalf("timeout lost custody or kept the drive attached: lease %+v, native detaches %v", lease, e.detached)
		}
		checkVolumeMarker(t, stage.HostPath, "pending")
		if _, err := h.agent.AttachSandboxVolume(ctx, req); !errors.Is(err, volumes.ErrVolumeBusy) {
			t.Fatalf("reused a slot awaiting publication: %v", err)
		}
		h.stop()
		h.cfg.Volumes.Manager, err = volumes.NewManager(volumes.ManagerConfig{Store: store, Driver: driver})
		mustOK(t, err)
		startRemoteSuspensionHarness(t, h, e, true)
		mustOK(t, h.agent.DetachSandboxVolume(ctx, detach))
		if len(e.detached) != 1 {
			t.Fatalf("repeated native detach after recovery: %v", e.detached)
		}
		_, err = h.agent.AttachSandboxVolume(ctx, req)
		mustOK(t, err)
		checkVolumeMarker(t, e.attached[1].HostPath, "pending")
		mustOK(t, h.agent.Remove(ctx, i.ID))
	})
}

type liveVolumeFaults struct {
	volumes.Store
	volumes.Driver
	stageErr, confirmErr, publishErr error
	nextDetachErr                    error
}

func (b *liveVolumeFaults) DetachVolume(ctx context.Context, id, box string, token uint64, now time.Time) (volumes.Volume, error) {
	if err := b.nextDetachErr; err != nil {
		b.nextDetachErr = nil
		return volumes.Volume{}, err
	}
	return b.Store.DetachVolume(ctx, id, box, token, now)
}

func (b *liveVolumeFaults) Stage(ctx context.Context, v volumes.Volume, token uint64, dir string) (*volumes.StagedVolume, error) {
	if b.stageErr != nil {
		return nil, b.stageErr
	}
	return b.Driver.Stage(ctx, v, token, dir)
}

func (b *liveVolumeFaults) ConfirmAttach(ctx context.Context, id, box string, token uint64, now time.Time) (volumes.Attachment, error) {
	if b.confirmErr != nil {
		return volumes.Attachment{}, b.confirmErr
	}
	return b.Store.ConfirmAttach(ctx, id, box, token, now)
}

func (b *liveVolumeFaults) SyncAndRelease(ctx context.Context, stage *volumes.StagedVolume) error {
	if b.publishErr != nil {
		return b.publishErr
	}
	return b.Driver.SyncAndRelease(ctx, stage)
}

func TestLiveVolumeRollbackAndObjectPublication(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2}
	store, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "store.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { store.Close() })
	driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: volumes.NewMemoryObjectClient(), ScratchDir: t.TempDir(), SkipFormat: true})
	mustOK(t, err)
	faults := &liveVolumeFaults{Store: store, Driver: driver}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: faults, Driver: faults})
	mustOK(t, err)
	for _, id := range []string{"work", "other"} {
		_, err = manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	s := startRemoteSuspensionHarness(t, h, e, true)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	attach := LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"}
	detach := LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"}
	failure := errors.New("injected failure")
	for _, failAt := range []*error{&faults.stageErr, &faults.confirmErr, &e.attachErr} {
		*failAt = failure
		if _, err := h.agent.AttachSandboxVolume(ctx, attach); !errors.Is(err, failure) {
			t.Fatalf("lost failure: %v", err)
		}
		*failAt = nil
		if _, err := store.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
			t.Fatalf("lease leaked: %v", err)
		}
		if entries, err := os.ReadDir(h.agent.volumeStageDir(i.ID)); len(entries) != 0 || err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stage leaked: %v %v", entries, err)
		}
	}
	if len(e.attached) != 2 || len(e.detached) != 1 || e.detached[0] != e.attached[0] {
		t.Fatalf("confirmation failure did not roll back the mounted drive: attached=%+v detached=%+v", e.attached, e.detached)
	}
	e.attachErr = worker.ErrLiveVolumeRollback
	if _, err := h.agent.AttachSandboxVolume(ctx, attach); !errors.Is(err, worker.ErrLiveVolumeRollback) {
		t.Fatalf("rollback failure: %v", err)
	}
	retained := e.attached[len(e.attached)-1]
	held, err := store.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if held.State != volumes.AttachmentStateAttaching || held.FenceToken != retained.FenceToken || !h.agent.hasVolumesAttached(i.ID) {
		t.Fatalf("uncertain attach lost custody: %+v", held)
	}
	if _, err := os.Stat(retained.HostPath); err != nil {
		t.Fatalf("uncertain attach discarded stage: %v", err)
	}
	e.attachErr = nil
	mustOK(t, h.agent.DetachSandboxVolume(ctx, detach))
	if e.detached[len(e.detached)-1] != retained {
		t.Fatal("uncertain attaching lease discarded without a verified native detach")
	}
	_, err = h.agent.AttachSandboxVolume(ctx, attach)
	mustOK(t, err)
	stage := e.attached[len(e.attached)-1]
	writeVolumeMarker(t, stage.HostPath, "published object")
	_, err = h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "other", MountPath: "/mnt/other"})
	mustOK(t, err)
	other := e.attached[len(e.attached)-1]
	writeVolumeMarker(t, other.HostPath, "other stage")
	faults.publishErr = failure
	if err := h.agent.DetachSandboxVolume(ctx, detach); !errors.Is(err, failure) {
		t.Fatalf("sync failure: %v", err)
	}
	checkVolumeMarker(t, stage.HostPath, "published object")
	lease, err := store.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if lease.FenceToken != stage.FenceToken {
		t.Fatalf("wrong publication fence: %+v", lease)
	}
	count := len(e.detached)
	faults.publishErr = nil
	mustOK(t, h.agent.DetachSandboxVolume(ctx, detach))
	if len(e.detached) != count {
		t.Fatalf("unmounted twice after publication failure: %+v", e.detached)
	}
	checkVolumeMarker(t, other.HostPath, "other stage")
	if lease, err := store.GetAttachment(ctx, "other", i.ID); err != nil || lease.FenceToken != other.FenceToken {
		t.Fatalf("unrelated volume released: %+v %v", lease, err)
	}
	_, err = h.agent.AttachSandboxVolume(ctx, attach)
	mustOK(t, err)
	checkVolumeMarker(t, e.attached[len(e.attached)-1].HostPath, "published object")
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestLiveVolumeSandboxFences(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}}
	s := startRemoteSuspensionHarness(t, h, e, true)
	store := installTestVolumes(t, h.agent, "work")
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	check := func(id string, want error) {
		t.Helper()
		_, err := h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: id, VolumeID: "work"})
		if !errors.Is(err, want) {
			t.Fatalf("admission returned %v, want %v", err, want)
		}
	}
	check(i.ID, ErrLiveVolumesUnsupported)
	e.slots = 1
	check(h.request().ID, ErrNotFound)
	rewind := agentRewindBackend{h.agent}
	_, _, op, err := rewind.begin(ctx, rewindIdentity(i), false)
	mustOK(t, err)
	check(i.ID, ErrConflict)
	rewind.finishFencedOp(i.ID, op)
	setWallTime(h.agent, i.ExpiresAt)
	check(i.ID, ErrNotFound)
	h.agent.wallNow.Store(nil)
	_, err = h.agent.Suspend(ctx, i.ID, "resident", "pause")
	mustOK(t, err)
	check(i.ID, ErrConflict)
	_, err = h.agent.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	e.removeErr = true
	requirePending(t, s.Remove(ctx, i.ID))
	check(i.ID, ErrConflict)
	e.removeErr = false
	mustOK(t, s.Remove(ctx, i.ID))
	check(i.ID, ErrNotFound)
	v, err := store.GetVolume(ctx, "work")
	mustOK(t, err)
	if v.Revision != 1 || len(e.attached) != 0 {
		t.Fatalf("refused requests acquired custody: %+v %+v", v, e.attached)
	}
}
