package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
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
	if snap.SourceID != i.ID || snap.AccessToken != i.AccessToken || snap.StorageMode != i.StorageMode || snap.StorageBindingID != i.StorageBindingID || snap.Endpoint != s.Endpoint || snap.Bucket != s.Bucket {
		return errors.New("step snapshot identity or storage mismatch")
	}
	// Same-ID restores inherit a live ruleset, unlike forks which may strip
	// broker grants. The validated digest covers static routes and broker hosts.
	if snap.Egress.Digest != i.Egress.Digest || egress.ValidateCaptured(snap.Egress) != nil {
		return errors.New("step snapshot egress mismatch")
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
	// The capture descriptor records the actual NIC layout, not merely
	// whether the instance would have been eligible for a no-NIC template.
	retained, err := f.rewindNetwork(ctx, i, d.Vsock)
	if err != nil {
		return err
	}
	// start persists a running witness after thaw. Populate its cycle and
	// operation keys so a subsequent ordinary pause can read that witness.
	key := "step:" + snap.ID
	witness := &suspensionWitness{Version: 2, Identity: suspensionIdentity(i), Phase: "restore-intent", Cycle: 1, FreezeKey: key, OperationKey: key, SnapshotID: snap.ID}
	if retained != nil && (d.SharedFSGrant != sharedDirGrantDigest(retained.SharedDirs) ||
		d.SharedFSSlot != 0 && d.SharedFSSlot != retained.Index) {
		return errors.New("step snapshot shared directories do not match the sandbox")
	}
	if d.SharedFSSlot != 0 {
		if retained != nil {
			witness.SharedDirs, witness.SharedFSSlot = retained.SharedDirs, retained.Index
			witness.Run, err = f.fcSuspensionRun(i)
			if err != nil {
				return err
			}
			if err := f.validateSharedFS(witness.SharedDirs); err != nil {
				return err
			}
			if err := f.w.writeSuspension(i, witness); err != nil {
				return err
			}
		} else {
			// A failed replacement may have released the old slot. Only the
			// exact authenticated rewind intent can reacquire it with grants.
			witness, err = f.w.readSuspension(i)
			if err != nil {
				return err
			}
			if witness == nil || witness.Phase != "restore-intent" || witness.OperationKey != key ||
				witness.SnapshotID != snap.ID || len(witness.SharedDirs) == 0 {
				return errors.New("step snapshot has no retained shared directory grants")
			}
		}
	}
	_, err = f.startVM(ctx, i, s, &snap, witness, retained)
	return err
}

func (f *Firecracker) rewindNetwork(ctx context.Context, i core.Instance, airGapped bool) (*fcNetwork, error) {
	n, err := f.readNetwork(i.ID)
	if errors.Is(err, os.ErrNotExist) {
		// A retry after completed rollback has no slot left to inherit. A
		// missing record alone never authorizes replacing a live sandbox.
		if absent := f.ProveInstanceAbsent(ctx, i.ID); absent != nil {
			return nil, errors.Join(err, absent)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if n.Vsock != airGapped || f.maxSlots > 0 && n.Index > f.maxSlots {
		return nil, errors.New("step snapshot network mode or slot mismatch")
	}
	if airGapped {
		if !f.AirGappedEligible(i) || n.Namespace != "" || n.TapName != "" || n.GuestMAC != "" ||
			n.Receipt != (firecracker.NetworkReceipt{}) || n.Guest != (firecracker.GuestNetwork{}) {
			return nil, errors.New("invalid air-gapped rewind reservation")
		}
	} else if n.Namespace != "cgvm-"+strconv.Itoa(n.Index) || n.TapName != "tap0" || n.GuestMAC != "06:00:ac:1e:00:02" ||
		n.Receipt.Validate() != nil || validateGuestNetworkInputs(i, n) != nil {
		return nil, errors.New("invalid rewind network receipt")
	}
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if slot := f.netByID[i.ID]; slot != 0 && slot != n.Index {
		return nil, errors.New("rewind slot changed")
	}
	if owner := f.netUsed[n.Index]; owner != "" && owner != i.ID {
		return nil, errors.New("rewind slot belongs to another sandbox")
	}
	if n.Vsock {
		f.markVsockLocked(i.ID)
	}
	return &n, nil
}
