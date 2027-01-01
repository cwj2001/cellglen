package worker

import (
	"context"
	"errors"
	"os"
	"strconv"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcSlotStatusDriver interface {
	StatusSlot(context.Context, string, int) (firecracker.Status, error)
}

type fcDeadSlotCleaner interface {
	CleanDeadSlot(context.Context, string, int, firecracker.RunIdentity) error
}

type fcDeadNetworkCleaner interface {
	DownDeadNetwork(context.Context, string, int, firecracker.RunIdentity) error
}

// RemoveFenced never kills a VMM. The removal guard excludes claims and other
// removals until both native cleanup and resident settlement have succeeded.
func (f *Firecracker) RemoveFenced(ctx context.Context, i core.Instance) error {
	if !identifier.MatchString(i.ID) {
		return errors.New("invalid instance ID")
	}
	resources, home := f.w.resources, f.w.config.Home
	if resources == nil {
		return errIndeterminateCustody
	}
	if err := resources.beginResidentRemoval(i.ID, home, false); err != nil {
		return errors.Join(errIndeterminateCustody, err)
	}
	defer resources.endResidentRemoval(i.ID)

	nativeID := f.resolveRunBinding(i.ID).nativeID
	st, network, err := f.proveFencedRunEnded(ctx, i.ID, nativeID)
	if err != nil {
		return err
	}
	slot := st.Slot
	if slot == 0 {
		slot = network.Index
	}
	if err := f.reserveNetworkRetirement(nativeID, slot); err != nil {
		return err
	}
	if err := resources.beginNativeRetirement(ctx, i.ID, home); err != nil {
		return errors.Join(errIndeterminateCustody, err)
	}
	if st.Slot != 0 {
		if st.AirGapped {
			cleaner, ok := f.driver.(fcDeadSlotCleaner)
			if !ok {
				return errIndeterminateCustody
			}
			err = cleaner.CleanDeadSlot(ctx, nativeID, st.Slot, st.Run)
		} else {
			if f.auditDetach != nil && network.Receipt.Birth != "" {
				f.auditDetach(st.Slot, network.Receipt.Birth)
			}
			_, err = f.helper(ctx, "net-down", "--id", nativeID, "--slot", strconv.Itoa(st.Slot),
				"--pid", strconv.Itoa(st.Run.PID), "--start-ticks", strconv.FormatUint(st.Run.StartTicks, 10))
		}
		if err != nil {
			return errors.Join(errIndeterminateCustody, err)
		}
	}

	f.takeNetworkPlan(i.ID)
	// The handler and its supervisor are already finished. Close only returns
	// the historical pager failure, not an outstanding cleanup error.
	_ = f.closeUFFD(nativeID)
	if err := f.stopSharedFSForVM(i.ID); err != nil {
		return err
	}
	f.EvictVsock(i.ID)
	for _, path := range [...]string{f.vmDir(i.ID), f.materializedSnapshotDir(i.ID)} {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	if err := f.unpinSnapshotBase(network.BaseImageSHA256, "vm:"+nativeID); err != nil {
		return err
	}
	if err := os.Remove(f.netPath(i.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := resources.settleResidentRemoval(i.ID, home, true, false); err != nil {
		return err
	}
	f.releaseNetworkIndex(nativeID, slot)
	f.reapTemplateBackings()
	return nil
}

// proveFencedRunEnded gathers evidence only. In particular it never attempts
// orphan UFFD fencing or converts a missing plain-mode birth into a death proof.
func (f *Firecracker) proveFencedRunEnded(ctx context.Context, id, nativeID string) (firecracker.Status, fcNetwork, error) {
	if !f.uffdRemovalReady(nativeID) {
		return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
	}
	driver, ok := f.driver.(fcCustodyDriver)
	if !ok {
		return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
	}
	st, err := driver.Status(ctx, nativeID)
	if err != nil || st.Alive || st.Slot < 0 || st.Slot > 32767 ||
		(st.Slot == 0 && st != (firecracker.Status{})) ||
		(st.Run.PID == 0) != (st.Run.StartTicks == 0) || st.Run.PID < 0 || st.Run.PID == 1 {
		return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
	}
	network, networkErr := f.readNetwork(id)
	if networkErr != nil && !errors.Is(networkErr, os.ErrNotExist) {
		return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, networkErr)
	}
	resources := f.w.resources
	run, tracked, err := resources.residentIdentityContext(ctx, id, f.w.config.Home)
	if err != nil {
		return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
	}
	if (run.PID == 0) != (run.StartTicks == 0) {
		return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
	}
	needIntentProof := tracked && resources.runtimeCPU == nil
	needSlotProbe := st == (firecracker.Status{}) && networkErr == nil && !network.Vsock && network.Index != 0
	if run.PID != 0 {
		if acceptedRunState(run) != "run-ended" ||
			(st.Slot != 0 && st.Run != (firecracker.RunIdentity{PID: int(run.PID), StartTicks: run.StartTicks})) {
			return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
		}
	} else if needIntentProof || needSlotProbe {
		owner := resources.nativeFor(id)
		if needIntentProof {
			// Zero helper and resident births cannot rule out a lost spawn ACK.
			reason, err := f.fencedStandbyReason(ctx, id)
			if err != nil || reason != standbyNetworkOnlyReason || owner.State != nativeFilling && owner.State != nativeRetiring ||
				run != (RunIdentity{}) || network.Vsock || network.Receipt != (firecracker.NetworkReceipt{}) {
				return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
			}
		}
		if needSlotProbe {
			// An empty cgroup proves no VMM is running, not that net-up has
			// finished. Serialize with the slot before accepting an ID miss.
			probe, ok := driver.(fcSlotStatusDriver)
			if !ok {
				return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
			}
			st, err = probe.StatusSlot(ctx, nativeID, network.Index)
			if err != nil {
				return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
			}
		}
		// Ordinary runtimeCPU removals have no nativeRetiring marker when
		// net-down succeeds but its ACK is lost. Still require cgroup proof below.
		allowAbsent := owner.NativeID == "" || owner.State == nativeRetiring || network.Namespace == ""
		if network.Namespace != "" && network.Namespace != "cgvm-"+strconv.Itoa(network.Index) ||
			st != (firecracker.Status{Slot: network.Index}) && !(allowAbsent && st == (firecracker.Status{})) {
			return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
		}
	}
	if st.Slot != 0 {
		f.netMu.RLock()
		cachedSlot, slotOwner := f.netByID[nativeID], f.netUsed[st.Slot]
		f.netMu.RUnlock()
		if (networkErr == nil && (network.Index != st.Slot || network.Vsock != st.AirGapped)) ||
			(cachedSlot != 0 && cachedSlot != st.Slot) || (slotOwner != "" && slotOwner != nativeID) {
			return firecracker.Status{}, fcNetwork{}, errIndeterminateCustody
		}
	}
	if resources.runtimeCPU != nil {
		if err := resources.proveRuntimeCPUAbsentOrEmptyGuarded(ctx, id); err != nil {
			return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
		}
	}
	if !tracked {
		// Replay only a prior fenced settlement for this authority and
		// home; it never confers custody of a slot or leftover VM files.
		settled, err := resources.fencedRemovalSettled(ctx, id, f.w.config.Home)
		if err != nil || !settled || st.Slot != 0 {
			return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
		}
		if err := f.proveNoVMResidue(id); err != nil {
			return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return firecracker.Status{}, fcNetwork{}, errors.Join(errIndeterminateCustody, err)
	}
	return st, network, nil
}

func (f *Firecracker) proveFencedInstanceAbsent(ctx context.Context, id string) error {
	resources := f.w.resources
	if err := resources.beginResidentProof(id); err != nil {
		return errors.Join(errIndeterminateCustody, err)
	}
	defer resources.endResidentRemoval(id)
	if _, _, err := f.proveFencedRunEnded(ctx, id, f.resolveRunBinding(id).nativeID); err != nil {
		return err
	}
	if err := f.proveNoVMResidue(id); err != nil {
		return errors.Join(errIndeterminateCustody, err)
	}
	return ctx.Err()
}

func (f *Firecracker) proveNoVMResidue(id string) error {
	for _, path := range [...]string{f.vmDir(id), f.netPath(id), f.materializedSnapshotDir(id)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("Firecracker VM residue remains")
		}
	}
	return nil
}
