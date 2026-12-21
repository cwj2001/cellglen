package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/core"
)

// StepRewindEngine captures a running sandbox and restores it without forking
// its guest identity or changing its lease.
type StepRewindEngine interface {
	CaptureStepInPlace(ctx context.Context, i core.Instance, snapshotID string) (ref string, sizeBytes int64, err error)
	RestoreStepInPlace(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) error
}

var _ StepRewindEngine = (*Firecracker)(nil)

func (f *Firecracker) CaptureStepInPlace(ctx context.Context, i core.Instance, snapshotID string) (ref string, sizeBytes int64, err error) {
	if err = f.validateInstance(i); err != nil {
		return
	}
	if !identifier.MatchString(snapshotID) {
		return "", 0, errors.New("invalid step snapshot ID")
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	claim, err := f.reserveHibernation(ctx, i, snapshotID)
	if err != nil {
		return "", 0, err
	}
	dir := filepath.Join(f.w.config.Home, "snapshots", snapshotID)
	if err = os.Mkdir(dir, 0700); err != nil {
		return "", 0, errors.Join(err, claim.Release())
	}
	defer func() {
		if err != nil {
			if e := f.removeSnapshotDir(snapshotID); e != nil {
				err = errors.Join(err, e, claim.MarkUnknown("step-capture-cleanup-pending"))
			} else {
				err = errors.Join(err, claim.Release())
			}
		}
	}()
	// Freeze and pause may each succeed without returning an acknowledgement.
	// Unwind in reverse order, independently of the caller's deadline.
	thawed := false
	defer func() {
		if !thawed {
			cleanup, stop := f.w.operation(context.Background())
			defer stop()
			err = errors.Join(err, f.Unfreeze(cleanup, i))
		}
	}()
	if err = f.w.freeze(ctx, i); err != nil {
		return
	}
	resumed := false
	defer func() {
		if !resumed {
			cleanup, stop := f.w.operation(context.Background())
			defer stop()
			err = errors.Join(err, f.driver.Resume(cleanup, i.ID))
		}
	}()
	if err = f.pauseVM(ctx, i.ID); err != nil {
		return
	}
	// Unlike hibernation this VM continues after capture. Snapshot creation
	// resets KVM's dirty log, so compare complete RAM to the immutable base
	// rather than losing older changes on the next step or hibernation.
	if err = f.markDirtyBitmapReset(i.ID); err != nil {
		return
	}
	if err = f.captureHibernation(ctx, i, dir, claim); err != nil {
		return
	}
	if err = f.driver.Resume(ctx, i.ID); err != nil {
		return
	}
	resumed = true
	if err = f.Unfreeze(ctx, i); err != nil {
		return
	}
	thawed = true
	return "platform-" + snapshotID + ":capture", max(0, fcNonSharedSnapshotBytes(dir)), nil
}

func (f *Firecracker) RestoreStepInPlace(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) error {
	if err := f.validateInstance(i); err != nil {
		return err
	}
	if err := validateInstanceStorage(i, s); err != nil {
		return err
	}
	if snap.SourceID != i.ID || snap.AccessToken != i.AccessToken || snap.StorageMode != i.StorageMode || snap.StorageBindingID != i.StorageBindingID || snap.Endpoint != s.Endpoint || snap.Bucket != s.Bucket || snap.Egress.Digest != i.Egress.Digest {
		return errors.New("step snapshot identity, storage or egress mismatch")
	}
	if err := f.ProveSnapshot(ctx, snap); err != nil {
		return err
	}
	d, _, err := readFCDescriptor(filepath.Join(f.w.config.Home, "snapshots", snap.ID))
	if err != nil {
		return err
	}
	if d.SourceID != i.ID || d.TemplateID != i.TemplateID || !d.matchesDisk(i.DiskSizeMB) {
		return errors.New("step snapshot does not belong to this sandbox and template")
	}
	if err := f.Remove(ctx, i); err != nil {
		return err
	}
	// start persists a running witness after thaw. Populate its cycle and
	// operation keys so a subsequent ordinary pause can read that witness.
	key := "step:" + snap.ID
	witness := &suspensionWitness{Version: 2, Identity: suspensionIdentity(i), Phase: "restore-intent", Cycle: 1, FreezeKey: key, OperationKey: key, SnapshotID: snap.ID}
	_, err = f.start(ctx, i, s, &snap, witness)
	return err
}
