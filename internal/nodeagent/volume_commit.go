package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/volumes"
)

func (b *volumeBinding) markDetached() {
	if !b.detached {
		// A resumed stage may still carry its source pin. Retire it on
		// entering teardown, not on retries of an already recorded commit.
		b.committed = volumes.ObjectManifestRef{}
		b.detached = true
	}
}

// The caller holds the sandbox volume lock and has stopped I/O to the stage.
// Do not discard the only working image until the exact commit is durable.
func (a *Agent) commitVolumeBinding(ctx context.Context, set *sandboxVolumes, b *volumeBinding) error {
	if a.selfFenced.Load() || b.abort || b.State != volumes.AttachmentStateAttached {
		return volumes.ErrStaleFenceToken
	}
	if b.committed.ManifestKey != "" {
		return discardVolumeStage(ctx, set.manager, b)
	}
	// Cancel object work on a fence, without cancelling the journal,
	// working-copy disposal or lease cleanup.
	publish := ctx
	if a.volumePublishCtx != nil {
		var cancel context.CancelFunc
		publish, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(a.volumePublishCtx, cancel)
		defer stop()
		if a.volumePublishCtx.Err() != nil {
			cancel()
		}
	}
	if b.pending.ManifestKey != "" {
		head, _, err := set.manager.ReadCommittedHead(publish, b.VolumeID, b.SandboxID, a.cfg.ID, b.FenceToken)
		if err != nil {
			return err
		}
		if head.ManifestKey == b.pending.ManifestKey {
			if head.ManifestSHA256 != b.pending.ManifestSHA256 {
				return volumes.ErrPreconditionFailed
			}
			return a.persistVolumeCommit(ctx, set, b, head)
		}
	}
	// Publication never took effect. Retry only from the original working
	// image; staging a fresh copy of HEAD would lose writes.
	if b.staged == nil {
		return errors.New("uncommitted volume has no working image")
	}
	ref, err := set.manager.CommitStage(publish, b.staged, func(pending volumes.ObjectManifestRef) error {
		if b.pending.ManifestKey != "" && (b.pending.ManifestKey != pending.ManifestKey || b.pending.ManifestSHA256 != pending.ManifestSHA256) {
			return volumes.ErrPreconditionFailed // Retry only the exact manifest already prepared.
		}
		b.pending = pending
		return a.saveVolumeSlots(ctx, b.SandboxID, set)
	})
	if err != nil {
		return err
	}
	return a.persistVolumeCommit(ctx, set, b, ref)
}

func (a *Agent) persistVolumeCommit(ctx context.Context, set *sandboxVolumes, b *volumeBinding, ref volumes.ObjectManifestRef) error {
	pending := b.pending
	b.committed, b.pending = ref, volumes.ObjectManifestRef{}
	if err := a.saveVolumeSlots(ctx, b.SandboxID, set); err != nil {
		b.committed, b.pending = volumes.ObjectManifestRef{}, pending
		return err
	}
	return discardVolumeStage(ctx, set.manager, b)
}

func discardVolumeStage(ctx context.Context, manager *volumes.Manager, b *volumeBinding) error {
	if b.staged == nil {
		return nil
	}
	if err := manager.DiscardStage(ctx, b.staged); err != nil {
		return err
	}
	b.staged = nil
	return nil
}

func (a *Agent) stageResumedVolume(ctx context.Context, manager *volumes.Manager, b *volumeBinding, ref volumes.ObjectManifestRef, dir string) error {
	if b.State == volumes.AttachmentStateSuspendedBound {
		_, lease, err := manager.ReattachOnResume(ctx, volumes.ReattachSpec{
			VolumeID: b.VolumeID, SandboxID: b.SandboxID, NodeID: a.cfg.ID, MountPath: b.MountPath,
			PreserveFenceToken: true, FenceToken: b.FenceToken, LeaseTTL: volumes.MaxLeaseTTL,
		})
		if err != nil {
			return err
		}
		if lease.VolumeID != b.VolumeID || lease.SandboxID != b.SandboxID || lease.FenceToken != b.FenceToken || lease.MountPath != b.MountPath || lease.ReadOnly != b.ReadOnly {
			return volumes.ErrStaleFenceToken
		}
		b.Attachment, b.renewal = lease, volumeRenewal{}
	}
	if b.State != volumes.AttachmentStateAttached || b.NodeID != a.cfg.ID || b.abort || b.detached {
		return volumes.ErrStaleFenceToken
	}
	if b.staged != nil {
		if ref.ManifestKey == "" {
			return volumes.ErrVolumeBusy
		}
		// Only a completed atomic rename is recoverable. Recheck authority
		// even if recovery opened the file before this restore request.
		head, _, err := manager.ReadCommittedHead(ctx, b.VolumeID, b.SandboxID, a.cfg.ID, b.FenceToken)
		if err != nil {
			return err
		}
		s := b.staged
		if s.FenceToken != b.FenceToken || s.ReadOnly != b.ReadOnly || s.ManifestKey != ref.ManifestKey || s.ManifestSHA256 != ref.ManifestSHA256 || s.ImageSHA256 != ref.ImageSHA256 || s.SizeBytes != ref.SizeBytes ||
			head.ManifestKey != ref.ManifestKey || head.ManifestSHA256 != ref.ManifestSHA256 || head.ImageSHA256 != ref.ImageSHA256 || head.SizeBytes != ref.SizeBytes {
			return volumes.ErrPreconditionFailed
		}
		return nil
	}
	var err error
	if ref.ManifestKey != "" {
		b.staged, err = manager.StagePinned(ctx, b.VolumeID, b.FenceToken, dir, volumes.PinnedObjectManifest{
			ManifestKey: ref.ManifestKey, ManifestSHA256: ref.ManifestSHA256, ImageSHA256: ref.ImageSHA256, SizeBytes: ref.SizeBytes,
		})
	} else {
		b.staged, err = manager.Stage(ctx, b.VolumeID, b.FenceToken, dir)
	}
	return err
}

// A deleted slot record or a missing lease must not turn a pinned memory
// restore into a mutable Stage (or into a continuation with no drives).
func (a *Agent) verifyResumeInventory(ctx context.Context, id string, set *sandboxVolumes) error {
	r, err := a.suspensionContext(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && r.SnapshotID == "" {
		return nil
	}
	if err != nil {
		return err
	}
	capture, err := a.capturedCheckpointContext(ctx, r.SnapshotID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Legacy local suspensions need not have a portable proof.
	}
	if err != nil {
		return err
	}
	if capture.VolumeState == captureVolumesPending || len(capture.ExpectedVolumes) != 0 && len(capture.ExpectedVolumes) != len(set.bindings) {
		return volumes.ErrPreconditionFailed
	}
	for n, expected := range capture.ExpectedVolumes {
		b := &set.bindings[n]
		if b.slot != expected.Slot || b.VolumeID != expected.VolumeID || b.ReadOnly != expected.ReadOnly || b.MountPath != expected.MountPath ||
			b.SandboxID != id || b.NodeID != a.cfg.ID || b.FenceToken != expected.FenceToken {
			return volumes.ErrStaleFenceToken
		}
		if len(capture.Spec.WorkspaceVolumes) > 0 {
			ref := b.committed
			ref.Generation = 0 // not part of the portable commitment
			if ref != workspaceManifest(capture.Spec.WorkspaceVolumes[n]) {
				return volumes.ErrPreconditionFailed
			}
		}
	}
	return nil
}

// The source generation remains pinned through a failed or ambiguous resume.
// Clear the pins together, only after the native continuation is proved ready.
func (a *Agent) clearResumedVolumePins(ctx context.Context, id string) error {
	set, unlock := a.lockVolumes(id)
	defer unlock()
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if !slices.ContainsFunc(set.bindings, func(b volumeBinding) bool { return b.committed.ManifestKey != "" }) {
		return nil
	}
	positions := volumePositions(set)
	for volume, p := range positions {
		p.setCommitted(volumes.ObjectManifestRef{})
		positions[volume] = p
	}
	if err := writeVolumePositions(ctx, a.journal.db, id, positions); err != nil {
		return err
	}
	for n := range set.bindings {
		set.bindings[n].committed = volumes.ObjectManifestRef{}
	}
	return nil
}

const volumeQuotaPrefix = "staging-volumes:"

func (a *Agent) reserveVolumeQuota(ctx context.Context, id string, size int64, count int) error {
	if !a.resources.DiskQuotaEnabled() {
		return nil
	}
	// Keep the whole promise charged: sparse image blocks can be dirtied
	// later by the guest. A restart reuses the same durable reservation.
	_, err := a.resources.EnsureStagingCache(ctx, volumeQuotaPrefix+id, a.cfg.Worker.Home, size, int64(count+1))
	return err
}

func (a *Agent) releaseVolumeQuota(id string) error {
	return a.resources.ConfirmCacheAbsent(volumeQuotaPrefix+id, a.cfg.Worker.Home)
}

func (a *Agent) recoverVolumeQuota(claims volumeStageClaims) error {
	keys, err := a.resources.ListCacheKeys(a.cfg.Worker.Home, volumeQuotaPrefix)
	if err != nil {
		return err
	}
	for _, key := range keys {
		id := strings.TrimPrefix(key, volumeQuotaPrefix)
		if volumes.ValidateSandboxID(id) != nil {
			return volumes.ErrInvalidInput
		}
		entries, err := os.ReadDir(a.volumeStageDir(id))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		occupied := len(entries) != 0
		for _, physical := range claims.byOwner[id] {
			if occupied {
				break
			}
			entries, err := os.ReadDir(a.volumeStageDir(physical))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			occupied = len(entries) != 0
		}
		if !occupied && !a.hasUnknownCustody(id) {
			if err := a.releaseVolumeQuota(id); err != nil {
				return err
			}
		}
	}
	return nil
}
