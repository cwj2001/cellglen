package nodeagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

type VolumeNodeConfig struct {
	MaxTotalBytes int64 `json:"maxTotalBytes,omitempty"`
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
	root := filepath.Join(a.cfg.StateDir, "volume-data")
	driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: root, MaxTotalBytes: cfg.MaxTotalBytes})
	if err != nil {
		return err
	}
	a.volumeStore, err = volumes.OpenSQLiteStore(ctx, filepath.Join(root, "volumes.sqlite"))
	if err != nil {
		return err
	}
	a.volumeMgr, err = volumes.NewManager(volumes.ManagerConfig{Store: a.volumeStore, Driver: driver})
	return err
}

// SetVolumeManager installs a caller-owned manager for subsequent attachments.
func (a *Agent) SetVolumeManager(m *volumes.Manager) {
	a.mu.Lock()
	a.volumeMgr = m
	a.mu.Unlock()
}

func volumeMounts(specs []VolumeAttachmentRequest) ([]volumes.VolumeMountSpec, error) {
	var mounts [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	if len(specs) > len(mounts) {
		return nil, volumes.ErrInvalidInput
	}
	for n, spec := range specs {
		mounts[n] = volumes.VolumeMountSpec{VolumeID: spec.VolumeID, MountPath: spec.MountPath, ReadOnly: spec.ReadOnly}
	}
	return volumes.ValidateVolumeMounts(mounts[:len(specs)])
}

func (a *Agent) volumeStageDir(id string) string {
	return filepath.Join(a.cfg.StateDir, "staged-volumes", id)
}

// AttachSandboxVolumes prepares one ordered drive set before guest startup.
func (a *Agent) AttachSandboxVolumes(ctx context.Context, id string, specs []VolumeAttachmentRequest) ([]worker.FCVolumeDrive, error) {
	mounts, err := volumeMounts(specs)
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
			cleanup := set.release(context.WithoutCancel(ctx), false, true)
			_ = os.Remove(dir)
			return nil, errors.Join(err, cleanup)
		}
	}
	if shard.volumes == nil {
		shard.volumes = make(map[string]*sandboxVolumes)
	}
	shard.volumes[id] = set
	a.scheduleVolumeRenewal(id)
	return set.drives(), nil
}

func (set *sandboxVolumes) drives() []worker.FCVolumeDrive {
	drives := make([]worker.FCVolumeDrive, len(set.bindings))
	for n, b := range set.bindings {
		drives[n] = worker.FCVolumeDrive{
			VolumeID: b.VolumeID, MountPath: b.MountPath, ReadOnly: b.ReadOnly,
			HostPath: b.staged.HostPath, SizeBytes: b.staged.SizeBytes, FenceToken: b.FenceToken,
		}
	}
	return drives
}

// release runs only after I/O has stopped. A partially completed metadata
// transition is retryable without publishing a working copy twice.
func (set *sandboxVolumes) release(ctx context.Context, suspend, abort bool) error {
	var result error
	for n := range set.bindings {
		b := &set.bindings[n]
		if b.FenceToken == 0 || suspend && b.State == volumes.AttachmentStateSuspendedBound {
			continue
		}
		var err error
		if b.staged != nil {
			if abort || b.ReadOnly {
				err = set.manager.AbortStage(ctx, b.staged)
			} else {
				err = set.manager.SyncAndRelease(ctx, b.staged)
			}
			if err != nil && !abort {
				result = errors.Join(result, err)
				continue
			}
			result = errors.Join(result, err)
			b.staged = nil
		}
		if suspend {
			_, _, err = set.manager.PrepareSuspend(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
			if err == nil {
				b.State = volumes.AttachmentStateSuspendedBound
			}
		} else {
			_, err = set.manager.Detach(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
			if err == nil {
				b.FenceToken = 0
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
	if err := set.release(context.WithoutCancel(ctx), suspend, abort); err != nil {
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
	for n := range set.bindings {
		b := &set.bindings[n]
		_, lease, err := set.manager.ReattachOnResume(ctx, volumes.ReattachSpec{
			VolumeID: b.VolumeID, SandboxID: id, NodeID: a.cfg.ID, MountPath: b.MountPath,
			PreserveFenceToken: true, FenceToken: b.FenceToken, LeaseTTL: volumes.MaxLeaseTTL,
		})
		if err == nil {
			b.Attachment = lease
			b.staged, err = set.manager.Stage(ctx, b.VolumeID, b.FenceToken, a.volumeStageDir(id))
		}
		if err != nil {
			return ctx, errors.Join(err, set.release(context.WithoutCancel(ctx), true, true))
		}
	}
	a.scheduleVolumeRenewal(id)
	return worker.WithVolumeDrives(ctx, set.drives()), nil
}

// Lease extensions and resident pauses may outlive a single volume lease.
func (a *Agent) scheduleVolumeRenewal(id string) {
	a.expiryWheel.Schedule("volumes:"+id, a.wallTime().Add(volumes.MaxLeaseTTL/2), func() {
		defer a.sandboxLocks.Lock(id)()
		set := a.shard(id).volumes[id]
		if set == nil || a.lifeCtx.Err() != nil {
			return
		}
		for _, b := range set.bindings {
			if b.staged != nil {
				_, _ = set.manager.RenewLease(a.lifeCtx, b.VolumeID, id, b.FenceToken, volumes.MaxLeaseTTL)
			}
		}
		a.scheduleVolumeRenewal(id)
	})
}
