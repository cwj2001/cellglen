package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Caller holds Agent.mu or is constructing the initial info envelope.
func (a *Agent) relocatableVolumesEnabled() bool {
	return a.checkpoints != nil && a.volumeMgr != nil && a.volumeMgr.IsObjectStore()
}

// The reservation is private to an authenticated checkpointRestore. In
// particular the nested ordinary restore command cannot grant itself leases.
type volumeAdoptionReservation struct {
	manager *volumes.Manager
	id      string
}

type volumeAdoptionKey struct{}

func (a *Agent) reserveAdoption(ctx context.Context, id, template string, refs []checkpointstore.WorkspaceVolumeRef) (*volumeAdoptionReservation, func(), response) {
	driver, ok := a.engine.(interface{ SupportsVolumeDrives(string, int, bool) bool })
	if !ok || len(refs) == 0 || !driver.SupportsVolumeDrives(template, refs[len(refs)-1].Slot+1, false) {
		return nil, nil, refused("checkpoint_incompatible")
	}
	a.mu.Lock()
	if !a.relocatableVolumesEnabled() || a.selfFenced.Load() || a.closed {
		a.mu.Unlock()
		return nil, nil, refused("volumes_unavailable")
	}
	r := &volumeAdoptionReservation{manager: a.volumeMgr, id: id}
	var size int64
	mounts := make([]VolumeAttachmentRequest, len(refs))
	for i, ref := range refs {
		mounts[i] = VolumeAttachmentRequest{VolumeID: ref.VolumeID, MountPath: ref.MountPath, ReadOnly: ref.ReadOnly}
		size += ref.SizeBytes
	}
	if a.starts.volumesReserved(mounts) {
		a.mu.Unlock()
		return nil, nil, pendingCheckpointTarget(a, id)
	}
	for _, m := range mounts {
		a.starts.holdVolume(m)
	}
	a.mu.Unlock()
	release := func() {
		a.mu.Lock()
		a.starts.releaseVolumes(mounts)
		a.mu.Unlock()
	}
	if err := a.reserveVolumeQuota(ctx, id, size, len(refs)); err != nil {
		release()
		if errors.Is(err, worker.ErrResourceUnavailable) {
			return nil, nil, refused("node_capacity")
		}
		return nil, nil, pendingCheckpointTarget(a, id)
	}
	return r, func() {
		// A failed preflight did not create an image. After staging, only
		// proven cleanup or hibernation may release the quota promise.
		if a.resources.DiskQuotaEnabled() {
			set, unlock := a.lockVolumes(id)
			staged := false
			for i := range set.bindings {
				staged = staged || set.bindings[i].staged != nil
			}
			if !staged {
				_ = a.releaseVolumeQuota(id)
			}
			unlock()
		}
		release()
	}, response{}
}

func workspaceManifest(ref checkpointstore.WorkspaceVolumeRef) volumes.ObjectManifestRef {
	return volumes.ObjectManifestRef{ManifestKey: ref.ManifestKey, ManifestSHA256: ref.ManifestSHA256, ImageSHA256: ref.ImageSHA256, SizeBytes: ref.SizeBytes}
}

func adoptionPosition(ref checkpointstore.WorkspaceVolumeRef, token uint64, authorized bool) volumePosition {
	p := volumePosition{Slot: ref.Slot, FenceToken: token, MountPath: ref.MountPath, ReadOnly: ref.ReadOnly, Adopted: true, DispatchAuthorized: authorized}
	p.setCommitted(workspaceManifest(ref))
	return p
}

func matchesAdoption(positions map[string]volumePosition, refs []checkpointstore.WorkspaceVolumeRef, authorized bool) bool {
	if len(positions) != len(refs) || len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		p := positions[ref.VolumeID]
		if p.FenceToken == 0 || p != adoptionPosition(ref, p.FenceToken, authorized) {
			return false
		}
	}
	return true
}

// A dropped reattach or suspend reply is not an observation of lease state.
// Merge only an exact, authoritative node inventory; a controller-backed
// manager deliberately does not implement per-attachment lookups.
func (a *Agent) refreshAdoption(ctx context.Context, id string, set *sandboxVolumes, manager *volumes.Manager, refs []checkpointstore.WorkspaceVolumeRef, positions map[string]volumePosition) error {
	if manager == nil || !manager.IsObjectStore() || set.manager != nil && set.manager != manager || len(refs) == 0 || len(set.bindings) != 0 && len(set.bindings) != len(refs) {
		return volumes.ErrPreconditionFailed
	}
	leases, err := manager.ListNodeAttachments(ctx, a.cfg.ID)
	if err != nil {
		return err
	}
	byVolume := make(map[string]volumes.Attachment, len(refs))
	for _, lease := range leases {
		if lease.SandboxID != id {
			continue
		}
		if _, duplicate := byVolume[lease.VolumeID]; duplicate || lease.NodeID != a.cfg.ID || lease.FenceToken == 0 ||
			lease.State != volumes.AttachmentStateSuspendedBound && (positions == nil || lease.State != volumes.AttachmentStateAttached) {
			return volumes.ErrStaleFenceToken
		}
		byVolume[lease.VolumeID] = lease
	}
	if len(byVolume) != len(refs) {
		return volumes.ErrPreconditionFailed
	}
	bindings := make([]volumeBinding, len(refs))
	for n, ref := range refs {
		lease, ok := byVolume[ref.VolumeID]
		if !ok || lease.MountPath != ref.MountPath || lease.ReadOnly != ref.ReadOnly || positions != nil && positions[ref.VolumeID].FenceToken != lease.FenceToken {
			return volumes.ErrPreconditionFailed
		}
		if len(set.bindings) != 0 {
			var found bool
			for _, old := range set.bindings {
				if old.VolumeID != ref.VolumeID {
					continue
				}
				if old.SandboxID != id || old.NodeID != a.cfg.ID || old.FenceToken != lease.FenceToken || old.MountPath != ref.MountPath || old.ReadOnly != ref.ReadOnly || old.detached || positions != nil && old.slot != ref.Slot {
					return volumes.ErrStaleFenceToken
				}
				bindings[n], found = old, true
				break
			}
			if !found {
				return volumes.ErrPreconditionFailed
			}
		}
		bindings[n].Attachment, bindings[n].slot = lease, ref.Slot
	}
	set.manager, set.bindings = manager, bindings
	return nil
}

func (a *Agent) adoptRelocatedVolumes(ctx context.Context, record checkpointImport, manager *volumes.Manager) (context.Context, error) {
	id, refs := record.TargetSID, record.Spec.WorkspaceVolumes
	set, unlock := a.lockVolumes(id)
	defer unlock()
	positions, err := readVolumePositions(ctx, a.journal.db, id)
	if err != nil {
		return ctx, err
	}
	if positions != nil && !matchesAdoption(positions, refs, false) {
		return ctx, volumes.ErrPreconditionFailed
	}
	if err := a.refreshAdoption(ctx, id, set, manager, refs, positions); err != nil {
		return ctx, err
	}
	defer a.scheduleVolumeRenewal(id, set)
	if positions == nil {
		positions = make(map[string]volumePosition, len(refs))
		for n, ref := range refs {
			positions[ref.VolumeID] = adoptionPosition(ref, set.bindings[n].FenceToken, false)
		}
		if err := writeVolumePositions(ctx, a.journal.db, id, positions); err != nil {
			return ctx, err
		}
	}
	dir := a.volumeStageDir(id)
	if err := protectedDir(dir); err != nil {
		return ctx, err
	}
	for n, ref := range refs {
		if a.selfFenced.Load() {
			return ctx, volumes.ErrStaleFenceToken
		}
		if err := a.stageResumedVolume(ctx, manager, &set.bindings[n], workspaceManifest(ref), dir); err != nil {
			return ctx, err
		}
	}
	ctx = worker.WithVolumeDrives(ctx, set.drives())
	return worker.WithVolumeMountMode(ctx, worker.MountRequireExisting), nil
}

// After this transaction an interrupted operation is never dispatched again.
// Only a completion witness or teardown with proven absence can resolve it.
func (a *Agent) authorizeAdoption(ctx context.Context, record checkpointImport) error {
	id := record.TargetSID
	set, unlock := a.lockVolumes(id)
	defer unlock()
	if set.manager == nil || len(set.bindings) != len(record.Spec.WorkspaceVolumes) {
		return volumes.ErrStaleFenceToken
	}
	for n := range set.bindings {
		b := &set.bindings[n]
		if b.abort || b.staged == nil || b.State != volumes.AttachmentStateAttached || !b.LeaseExpiresAt.After(a.wallTime()) {
			return volumes.ErrStaleFenceToken
		}
	}
	_, phase, err := a.journal.instanceContext(ctx, id)
	if err != nil || phase != "starting" || ctx.Err() != nil || a.selfFenced.Load() {
		return errors.New("volume adoption cancelled")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	positions, err := readVolumePositions(ctx, tx, id)
	if err != nil || !matchesAdoption(positions, record.Spec.WorkspaceVolumes, false) {
		return errors.New("volume adoption intent changed")
	}
	for volume, position := range positions {
		position.DispatchAuthorized = true
		positions[volume] = position
	}
	if tx.QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&phase) != nil || phase != "starting" || a.selfFenced.Load() || ctx.Err() != nil {
		return errors.New("volume adoption cancelled")
	}
	if err := writeVolumePositions(ctx, tx, id, positions); err != nil {
		return err
	}
	return tx.Commit()
}

// Both normal completion and witness recovery use this same ready transaction.
// No path before this cut grants the receiver permission to delete the S3 pin.
func (a *Agent) commitReadyAdoption(tx *sql.Tx, record checkpointImport) error {
	id := record.TargetSID
	positions, err := readVolumePositions(context.Background(), tx, id)
	if err != nil || a.selfFenced.Load() || !matchesAdoption(positions, record.Spec.WorkspaceVolumes, true) {
		return errors.New("volume dispatch authority unavailable")
	}
	for volume, p := range positions {
		positions[volume] = volumePosition{Slot: p.Slot, FenceToken: p.FenceToken}
	}
	if err := writeVolumePositions(context.Background(), tx, id, positions); err != nil {
		return err
	}
	return retainCheckpointPin(tx, id, record.Receipt)
}

// A verified import reserves the SID before the first volume intent. Include
// this small crash window as well as an already-completed abort whose native
// removal is being retried. A ready (or once-ready) VM has a successful DONE
// restore operation and follows the ordinary detach lifecycle instead.
func (a *Agent) preReadyAdoption(ctx context.Context, id string) (checkpointImport, bool, error) {
	var record checkpointImport
	var raw []byte
	var aborted bool
	err := a.journal.reader().QueryRowContext(ctx, `SELECT i.payload, o.phase='done' FROM checkpoint_imports i
		JOIN operations o ON o.sid=i.target_sid AND o.key='restore:'||json_extract(CAST(i.payload AS TEXT),'$.restoreRequest.operationId')
		WHERE i.target_sid=? AND json_extract(CAST(i.payload AS TEXT),'$.restoreRequest.adoptVolumeLeases')=1
		AND (o.phase='pending' OR json_extract(CAST(o.result AS TEXT),'$.volumesAbortedSuspended')=1)`, id).Scan(&raw, &aborted)
	if errors.Is(err, sql.ErrNoRows) {
		// Neither a normal removal nor a fence may interpret a missing
		// import as permission to detach an unresolved adoption.
		if a.volumeSummary(id).bound {
			positions, err := readVolumePositions(ctx, a.journal.reader(), id)
			if err != nil {
				return record, false, err
			}
			for _, p := range positions {
				if p.Adopted {
					return record, false, errors.New("unresolved volume adoption")
				}
			}
		}
		return record, false, nil
	}
	if err != nil || json.Unmarshal(raw, &record) != nil || record.TargetSID != id || !record.RestoreRequest.AdoptVolumeLeases || len(record.Spec.WorkspaceVolumes) == 0 {
		return checkpointImport{}, false, errors.New("adopted volume custody unavailable")
	}
	return record, aborted, nil
}

// Called only with native absence proven, including from GC/cancellation via
// Remove. Never downgrade an uncertain abort into a detach or non-acceptance.
func (a *Agent) releaseStoppedVolumes(ctx context.Context, id string, mode volumeRelease) (bool, error) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	record, aborted, err := a.preReadyAdoption(cleanup, id)
	if err != nil || aborted {
		return aborted, err
	}
	if record.ID == "" {
		return false, a.releaseVolumeSet(ctx, id, mode)
	}
	return true, a.abortAdoptedVolumes(cleanup, record)
}

func (a *Agent) abortAdoptedVolumes(ctx context.Context, record checkpointImport) error {
	a.mu.Lock()
	manager := a.volumeMgr
	a.mu.Unlock()
	set, unlock := a.lockVolumes(record.TargetSID)
	defer unlock()
	return a.abortAdoptedVolumesLocked(ctx, record, set, manager)
}

// Fence settlement enters with a nonblocking volume lock and its own bounded
// context. Never relock the SID or extend that deadline during cleanup.
func (a *Agent) abortAdoptedVolumesLocked(ctx context.Context, record checkpointImport, set *sandboxVolumes, manager *volumes.Manager) error {
	id, refs := record.TargetSID, record.Spec.WorkspaceVolumes
	defer a.scheduleVolumeRenewal(id, set)
	positions, err := readVolumePositions(ctx, a.journal.db, id)
	if err != nil || positions != nil && !matchesAdoption(positions, refs, true) && !matchesAdoption(positions, refs, false) {
		return errors.New("volume adoption proof unavailable")
	}
	if err := a.refreshAdoption(ctx, id, set, manager, refs, positions); err != nil {
		return err
	}
	if err := a.releaseBindings(ctx, set, volumeRelease{suspend: true, abort: true}, nil); err != nil {
		return err
	}
	if err := a.refreshAdoption(ctx, id, set, manager, refs, positions); err != nil {
		return err
	}
	for _, b := range set.bindings {
		if b.State != volumes.AttachmentStateSuspendedBound || b.staged != nil {
			return volumes.ErrPreconditionFailed
		}
	}
	if err := a.releaseVolumeQuota(id); err != nil {
		return err
	}
	// Preserve the proof on the original restore, not on a transient Remove
	// request. A reboot or a lost cleanup ACK can then replay that proof.
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	proof := response{Code: "execution_failed", CleanupConfirmed: true, NativeStarted: true, VolumesAbortedSuspended: true}
	raw, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE operations SET result=?,phase='done' WHERE sid=? AND key=? AND phase='pending'`, raw, id, "restore:"+record.RestoreRequest.OperationID)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("volume adoption operation changed")
	}
	if err := writeVolumePositions(ctx, tx, id, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	set.bindings = nil
	_ = os.Remove(a.volumeStageDir(id))
	return nil
}
