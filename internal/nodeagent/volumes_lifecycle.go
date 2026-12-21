package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/jackc/pgx/v5/stdlib"
)

type VolumeNodeConfig struct {
	Backend           string `json:"backend,omitempty"`
	PostgresDSNFile   string `json:"postgresDsnFile,omitempty"`
	PostgresSchema    string `json:"postgresSchema,omitempty"`
	PostgresTLSPolicy string `json:"postgresTlsPolicy,omitempty"`
	MaxTotalBytes     int64  `json:"maxTotalBytes,omitempty"`
	ObjectPrefix      string `json:"objectPrefix,omitempty"`
	// Manager is a caller-owned catalog and driver for embedded operation.
	Manager *volumes.Manager `json:"-"`
	// Store and ObjectClient are caller-owned alternatives to node-local storage.
	Store        volumes.Store        `json:"-"`
	ObjectClient volumes.ObjectClient `json:"-"`
}

type volumeBinding struct {
	volumes.Attachment
	staged *volumes.StagedVolume
}

type sandboxVolumes struct {
	manager  *volumes.Manager // Keep the original lease authority across setter calls.
	bindings []volumeBinding
}

func (a *Agent) openVolumeManager(ctx context.Context, cfg VolumeNodeConfig) error {
	if cfg.Manager != nil {
		a.volumeMgr = cfg.Manager
		return nil
	}
	backend := cfg.Backend
	if backend == "" {
		backend = "local"
		if cfg.ObjectClient != nil {
			backend = "object"
		}
	}
	root := filepath.Join(a.cfg.StateDir, "volume-data")
	var driver volumes.Driver
	var err error
	switch backend {
	case "local":
		if cfg.ObjectClient != nil {
			return errors.New("local volume backend cannot use an object client")
		}
		if cfg.PostgresDSNFile != "" {
			return errors.New(`postgres volume catalog requires backend "object"`)
		}
		driver, err = volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: root, MaxTotalBytes: cfg.MaxTotalBytes})
	case "object":
		if err := protectedDir(root); err != nil {
			return err
		}
		client := cfg.ObjectClient
		if client == nil {
			st := a.checkpoints
			if st == nil && a.cfg.CheckpointStore != nil {
				st, err = checkpointstore.Open(*a.cfg.CheckpointStore)
				if err != nil {
					return err
				}
			}
			if st == nil {
				return errors.New("object volume backend requires checkpointStore")
			}
			rc, ok := st.RangeClient().(checkpointstore.MinIORangeObjectClient)
			if !ok {
				return errors.New("checkpointStore does not provide a MinIO client")
			}
			client, err = volumes.NewMinIOObjectClient(rc.Client, rc.Bucket)
			if err != nil {
				return err
			}
		}
		prefix := cfg.ObjectPrefix
		if prefix == "" && a.cfg.CheckpointStore != nil {
			prefix = path.Join(a.cfg.CheckpointStore.Prefix, "volume-store")
		}
		driver, err = volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{
			Client: client, Prefix: prefix, ScratchDir: root,
		})
	default:
		return fmt.Errorf("unknown volume backend %q", cfg.Backend)
	}
	if err != nil {
		return err
	}
	catalog := cfg.Store
	if catalog == nil {
		if cfg.PostgresDSNFile != "" {
			pg, err := store.ReadPostgresConfigWithPolicy(cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
			if err != nil {
				return err
			}
			schema, err := store.NormalizeSchemaName(cfg.PostgresSchema)
			if err != nil {
				return err
			}
			pg.RuntimeParams["search_path"] = `"` + schema + `"`
			db := stdlib.OpenDB(*pg)
			db.SetMaxOpenConns(8)
			db.SetMaxIdleConns(2)
			catalog, err = volumes.OpenPostgresStore(ctx, db)
			if err != nil {
				return err
			}
		} else {
			catalog, err = volumes.OpenSQLiteStore(ctx, filepath.Join(root, "volumes.sqlite"))
			if err != nil {
				return err
			}
		}
		a.volumeStore = catalog
	}
	a.volumeMgr, err = volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
	if err != nil && a.volumeStore != nil {
		a.volumeStore.Close()
		a.volumeStore = nil
	}
	return err
}

// SetVolumeManager installs a caller-owned manager for subsequent attachments.
func (a *Agent) SetVolumeManager(m *volumes.Manager) {
	a.mu.Lock()
	a.volumeMgr = m
	a.mu.Unlock()
}

func ValidateVolumeMounts(specs []VolumeAttachmentRequest) ([]volumes.VolumeMountSpec, error) {
	var mounts [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	if len(specs) > len(mounts) {
		return nil, volumes.ErrInvalidInput
	}
	for n, spec := range specs {
		mounts[n] = volumes.VolumeMountSpec{VolumeID: spec.VolumeID, MountPath: spec.MountPath, ReadOnly: spec.ReadOnly}
	}
	return volumes.ValidateVolumeMounts(mounts[:len(specs)])
}

const volumeStageDirectory = "staged-volumes"

func (a *Agent) volumeStageDir(id string) string {
	return filepath.Join(a.cfg.StateDir, volumeStageDirectory, id)
}

// recoverVolumes runs before serving or reconciling operations. The leases
// identify both the original drive order and the exact staged files.
func (a *Agent) recoverVolumes(ctx context.Context) error {
	manager := a.volumeMgr
	if manager == nil {
		return nil
	}
	leases, err := manager.ListNodeAttachments(ctx, a.cfg.ID)
	if err != nil {
		return err
	}
	for _, lease := range leases {
		if err := volumes.ValidateSandboxID(lease.SandboxID); err != nil {
			return err
		}
		b := volumeBinding{Attachment: lease}
		if lease.State != volumes.AttachmentStateSuspendedBound {
			b.staged, err = manager.RecoverStage(ctx, lease, a.volumeStageDir(lease.SandboxID))
			if err != nil {
				return fmt.Errorf("recover volume %s for sandbox %s: %w", lease.VolumeID, lease.SandboxID, err)
			}
		}
		shard := a.shard(lease.SandboxID)
		if shard.volumes == nil {
			shard.volumes = make(map[string]*sandboxVolumes)
		}
		set := shard.volumes[lease.SandboxID]
		if set == nil {
			set = &sandboxVolumes{manager: manager}
			shard.volumes[lease.SandboxID] = set
		}
		set.bindings = append(set.bindings, b)
	}

	// Renew now, not half a lease from now: time spent offline still counts.
	for idx := range a.sandboxShards {
		for id, set := range a.sandboxShards[idx].volumes {
			active, err := set.renew(ctx)
			if err != nil {
				return fmt.Errorf("renew recovered sandbox volumes for %s: %w", id, err)
			}
			if active {
				a.scheduleVolumeRenewal(id)
			}
		}
	}
	return volumes.DiscardOrphanStages(ctx, filepath.Join(a.cfg.StateDir, volumeStageDirectory), leases, a.proveVolumeSandboxStopped)
}

// Use the native liveness check rather than journal phase or absence of a
// resource charge. Old VM directories and network records may survive a reboot
// even though the VMM no longer has the staged image open.
func (a *Agent) proveVolumeSandboxStopped(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	alive, err := a.engine.IsRunning(ctx, core.Instance{ID: id})
	if err != nil {
		return err
	}
	if alive {
		return errors.New("native VM still running")
	}
	return ctx.Err()
}

// closeVolumeStages runs after all volume operations stop, or on startup
// failure. It relinquishes process-local ownership, not the durable leases.
func (a *Agent) closeVolumeStages() error {
	var result error
	for idx := range a.sandboxShards {
		for _, set := range a.sandboxShards[idx].volumes {
			for _, b := range set.bindings {
				if b.staged != nil {
					result = errors.Join(result, b.staged.Close())
				}
			}
		}
	}
	return result
}

// AttachSandboxVolumes prepares one ordered drive set before guest startup.
func (a *Agent) AttachSandboxVolumes(ctx context.Context, id string, specs []VolumeAttachmentRequest) ([]worker.FCVolumeDrive, error) {
	mounts, err := ValidateVolumeMounts(specs)
	if err != nil || len(mounts) == 0 {
		return nil, err
	}
	if err := volumes.ValidateSandboxID(id); err != nil {
		return nil, err
	}
	a.mu.Lock()
	manager := a.volumeMgr
	if a.closed || manager == nil {
		a.mu.Unlock()
		return nil, remoteError(refused("volumes_unavailable"))
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()
	defer a.sandboxLocks.Lock(id)()
	shard := a.shard(id)
	if shard.volumes[id] != nil {
		return nil, volumes.ErrVolumeBusy
	}
	dir := a.volumeStageDir(id)
	if err := protectedDir(dir); err != nil {
		return nil, err
	}
	set := &sandboxVolumes{manager: manager, bindings: make([]volumeBinding, 0, len(mounts))}
	if shard.volumes == nil {
		shard.volumes = make(map[string]*sandboxVolumes)
	}
	shard.volumes[id] = set
	for _, mount := range mounts {
		_, lease, err := manager.BeginAttach(ctx, volumes.AttachSpec{
			VolumeID: mount.VolumeID, SandboxID: id, NodeID: a.cfg.ID, MountPath: mount.MountPath,
			ReadOnly: mount.ReadOnly, LeaseTTL: volumes.MaxLeaseTTL,
		})
		if err == nil {
			// Track the reservation before either fallible step, including the
			// current volume when Stage or ConfirmAttach fails.
			set.bindings = append(set.bindings, volumeBinding{Attachment: lease})
			b := &set.bindings[len(set.bindings)-1]
			b.staged, err = manager.Stage(ctx, b.VolumeID, b.FenceToken, dir)
			if err == nil {
				lease, err = manager.ConfirmAttach(ctx, b.VolumeID, id, b.FenceToken)
				if err == nil {
					b.Attachment = lease
				}
			}
		}
		if err != nil {
			cleanup := set.release(context.WithoutCancel(ctx), false, true, nil)
			if cleanup == nil {
				delete(shard.volumes, id)
				_ = os.Remove(dir)
			}
			return nil, errors.Join(err, cleanup)
		}
	}
	a.scheduleVolumeRenewal(id)
	for _, b := range set.bindings {
		a.emitVolumeEvent(observability.EventVolumeAttached, id, b.VolumeID)
	}
	return set.drives(), nil
}

func (a *Agent) emitVolumeEvent(kind observability.EventType, id, volumeID string) {
	if sink := a.EventSink(); sink != nil {
		sink.Emit(observability.RuntimeEvent{Type: kind, Time: a.wallTime().UTC(), SandboxID: id, NodeID: a.cfg.ID, VolumeID: volumeID})
	}
}

func (a *Agent) hasWritableVolumesAttached(id string) bool {
	defer a.sandboxLocks.RLock(id)()
	if set := a.shard(id).volumes[id]; set != nil {
		for n := range set.bindings {
			if !set.bindings[n].ReadOnly {
				return true
			}
		}
	}
	return false
}

func (set *sandboxVolumes) drives() []worker.FCVolumeDrive {
	drives := make([]worker.FCVolumeDrive, 0, len(set.bindings))
	for _, b := range set.bindings {
		if b.staged == nil { // Hibernation retains the lease, not the working image.
			continue
		}
		drives = append(drives, worker.FCVolumeDrive{
			VolumeID: b.VolumeID, MountPath: b.MountPath, ReadOnly: b.ReadOnly,
			HostPath: b.staged.HostPath, SizeBytes: b.staged.SizeBytes, FenceToken: b.FenceToken,
		})
	}
	return drives
}

type guestVolumeQuiescer interface {
	SyncGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error
	UnmountGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error
}

// quiesceSandboxVolumes best-effort flushes (and, if unmount, unmounts) the
// guest's attached volumes before the guest is stopped.
func (a *Agent) quiesceSandboxVolumes(ctx context.Context, i core.Instance, unmount bool) {
	q, ok := a.engine.(guestVolumeQuiescer)
	if !ok {
		return
	}
	var drives []worker.FCVolumeDrive
	unlock := a.sandboxLocks.RLock(i.ID)
	if set := a.shard(i.ID).volumes[i.ID]; set != nil {
		drives = set.drives()
	}
	unlock()
	if len(drives) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var err error
	if unmount {
		err = q.UnmountGuestVolumeDrives(ctx, i, drives)
	} else {
		err = q.SyncGuestVolumeDrives(ctx, i, drives)
	}
	if err != nil {
		slog.WarnContext(ctx, "guest volume quiesce failed", "sandboxID", i.ID, "unmount", unmount, "error", err)
	}
}

// release runs only after I/O has stopped. A partially completed metadata
// transition is retryable without publishing a working copy twice.
func (set *sandboxVolumes) release(ctx context.Context, suspend, abort bool, detached func(string)) error {
	var result error
	for n := range set.bindings {
		b := &set.bindings[n]
		if b.FenceToken == 0 || suspend && b.State == volumes.AttachmentStateSuspendedBound {
			continue
		}
		var err error
		if b.staged != nil {
			if abort || b.ReadOnly || b.State == volumes.AttachmentStateAttaching {
				err = set.manager.AbortStage(ctx, b.staged)
			} else {
				err = set.manager.SyncAndRelease(ctx, b.staged)
				if !suspend && errors.Is(err, volumes.ErrStaleFenceToken) {
					// A fenced copy can no longer be committed; complete its
					// cleanup even if the lease was already evicted.
					err = set.manager.AbortStage(ctx, b.staged)
				}
			}
			if err != nil {
				result = errors.Join(result, err)
				continue
			}
			b.staged = nil
		}
		if suspend {
			_, _, err = set.manager.PrepareSuspend(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
			if err == nil {
				b.State = volumes.AttachmentStateSuspendedBound
			}
		} else {
			_, err = set.manager.Detach(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
			if err == nil || errors.Is(err, volumes.ErrStaleFenceToken) || errors.Is(err, volumes.ErrAttachmentNotFound) || errors.Is(err, volumes.ErrNotFound) {
				b.FenceToken = 0
				if detached != nil {
					detached(b.VolumeID)
				}
				err = nil
			}
		}
		result = errors.Join(result, err)
	}
	return result
}

func (a *Agent) releaseSandboxVolumes(ctx context.Context, id string, suspend, abort bool) error {
	defer a.sandboxLocks.Lock(id)()
	shard := a.shard(id)
	set := shard.volumes[id]
	if set == nil {
		return nil
	}
	detached := func(volumeID string) { a.emitVolumeEvent(observability.EventVolumeDetached, id, volumeID) }
	if err := set.release(context.WithoutCancel(ctx), suspend, abort, detached); err != nil {
		return err
	}
	a.expiryWheel.Cancel("volumes:" + id)
	if !suspend {
		delete(shard.volumes, id)
		_ = os.Remove(a.volumeStageDir(id))
	}
	return nil
}

// DetachSandboxVolumes commits stopped drives and returns their leases. The
// caller must have stopped the guest before releasing its working images.
func (a *Agent) DetachSandboxVolumes(ctx context.Context, id string) error {
	return a.releaseSandboxVolumes(ctx, id, false, false)
}

func (a *Agent) resumeVolumes(ctx context.Context, id string) (context.Context, error) {
	defer a.sandboxLocks.Lock(id)()
	set := a.shard(id).volumes[id]
	if set == nil {
		return ctx, nil
	}
	dir := a.volumeStageDir(id)
	if err := protectedDir(dir); err != nil {
		return ctx, err
	}
	for n := range set.bindings {
		b := &set.bindings[n]
		_, lease, err := set.manager.ReattachOnResume(ctx, volumes.ReattachSpec{
			VolumeID: b.VolumeID, SandboxID: id, NodeID: a.cfg.ID, MountPath: b.MountPath,
			PreserveFenceToken: true, FenceToken: b.FenceToken, LeaseTTL: volumes.MaxLeaseTTL,
		})
		if err == nil {
			b.Attachment = lease
			b.staged, err = set.manager.Stage(ctx, b.VolumeID, b.FenceToken, dir)
		}
		if err != nil {
			return ctx, errors.Join(err, set.release(context.WithoutCancel(ctx), true, true, nil))
		}
	}
	a.scheduleVolumeRenewal(id)
	return worker.WithVolumeDrives(ctx, set.drives()), nil
}

func (set *sandboxVolumes) renew(ctx context.Context) (active bool, result error) {
	for _, b := range set.bindings {
		if b.FenceToken == 0 || b.State != volumes.AttachmentStateAttached {
			continue
		}
		_, err := set.manager.RenewLease(ctx, b.VolumeID, b.SandboxID, b.FenceToken, volumes.MaxLeaseTTL)
		if errors.Is(err, volumes.ErrStaleFenceToken) || errors.Is(err, volumes.ErrAttachmentNotFound) || errors.Is(err, volumes.ErrNotFound) {
			continue
		}
		active = true
		result = errors.Join(result, err)
	}
	return active, result
}

// Lease extensions and resident pauses may outlive a single volume lease.
func (a *Agent) scheduleVolumeRenewal(id string) {
	a.expiryWheel.Schedule("volumes:"+id, a.wallTime().Add(volumes.MaxLeaseTTL/2), func() {
		defer a.sandboxLocks.Lock(id)()
		set := a.shard(id).volumes[id]
		if set == nil || a.lifeCtx.Err() != nil {
			return
		}
		if active, _ := set.renew(a.lifeCtx); active {
			a.scheduleVolumeRenewal(id)
		}
	})
}
