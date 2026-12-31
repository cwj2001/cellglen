package worker

import (
	"context"
	"errors"
	"os"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// The helper reports transport explicitly in status and by the presence of a
// network namespace in list. An empty slot is not an air-gapped slot.
func inventoryStatus(e firecracker.ListEntry) firecracker.Status {
	return firecracker.Status{Run: e.Run, Slot: e.Slot, Alive: e.Alive, AirGapped: e.Slot != 0 && e.Namespace == "", UFFD: e.UFFD, Pager: e.Pager}
}

func (f *Firecracker) matchesNativeSlot(o nativeOwner, st firecracker.Status) bool {
	network, err := f.readNetwork(o.sid())
	if err != nil || network.Index != st.Slot || network.Vsock != st.AirGapped {
		return false
	}
	f.netMu.RLock()
	cached, owner := f.netByID[o.NativeID], f.netUsed[st.Slot]
	f.netMu.RUnlock()
	return (cached == 0 || cached == st.Slot) && (owner == "" || owner == o.NativeID)
}

// Use the same proof for an inventory entry and a targeted status reply. The
// helper authenticates slot and process birth, while the resource reader checks
// UID, executable and (if enrolled) membership in the original pinned group.
func (f *Firecracker) verifiedLiveNative(ctx context.Context, o nativeOwner, r recoveryResident, st firecracker.Status) bool {
	n := f.w.resources
	if !st.Alive || !r.matches(st.Run) || r.phase == "reserved" || r.exe.inode == 0 ||
		n.NativeCustodyUnknown(o.sid()) || n.RebootRetiredUnknownCustody(o.sid()) || !f.matchesNativeSlot(o, st) {
		return false
	}
	var group *RuntimeCPURun
	if n.runtimeCPU != nil {
		n.mu.Lock()
		group = n.runtimeCPU.runs[o.sid()]
		n.mu.Unlock()
		record, err := n.readRuntimeCPURunContext(ctx, o.sid())
		if err != nil || group == nil || record.state != "configured" || group.Receipt() != record.receipt {
			return false
		}
	}
	exe, err := n.verifyNativeBirth(r.birth, f.w.config.Firecracker, group)
	return err == nil && exe == r.exe
}

// A stopped source can legitimately leave a dead slot across a rewind. It
// cannot explain a different registered birth or a still-live accepted PID.
func (f *Firecracker) verifiedStoppedAlias(o nativeOwner, r recoveryResident, st firecracker.Status) bool {
	if r.birth.PID != 0 && acceptedRunState(r.birth) != "run-ended" {
		return false
	}
	if st.Slot == 0 {
		return st == (firecracker.Status{})
	}
	if st.Slot < 1 || st.Slot > 32767 || st.Run.PID < 0 || st.Run.PID == 1 || (st.Run.PID == 0) != (st.Run.StartTicks == 0) ||
		r.birth.PID != 0 && !r.matches(st.Run) {
		return false
	}
	if f.matchesNativeSlot(o, st) {
		return true
	}
	// A previous removal can have unlinked the record before its final
	// barrier. A networked slot still needs its original net-down record.
	_, err := os.Lstat(f.netPathByNativeID(o.NativeID))
	return st.AirGapped && o.State == nativeRetiring && errors.Is(err, os.ErrNotExist)
}

func (f *Firecracker) verifiedAliasStatus(ctx context.Context, o nativeOwner, r recoveryResident, st firecracker.Status) bool {
	if st.Alive {
		return f.verifiedLiveNative(ctx, o, r, st)
	}
	return f.verifiedStoppedAlias(o, r, st)
}

var errNativeObservationChanged = errors.New("native observation changed during proof")

// Passive reads may straddle an entire removal or same-ID rewind. Only a
// contradiction reproduced under exclusion can fence the current resident.
// No ledger or helper I/O runs under the node mutex.
func (f *Firecracker) fenceObservedAlias(ctx context.Context, o nativeOwner, r recoveryResident, observed firecracker.Status) error {
	n, sid := f.w.resources, o.sid()
	if !r.found || n.beginResidentProof(sid) != nil {
		return errNativeObservationChanged
	}
	defer n.endResidentRemoval(sid)
	if n.nativeFor(sid) != o {
		return errNativeObservationChanged
	}
	current, err := n.recoveryResident(ctx, o)
	if err != nil {
		return err
	}
	if current != r {
		return errNativeObservationChanged
	}
	st, err := f.driver.(fcStatusDriver).Status(ctx, o.NativeID)
	if err != nil {
		return err
	}
	if st.Run != observed.Run || st.Slot != observed.Slot || st.Alive != observed.Alive || st.AirGapped != observed.AirGapped {
		return errNativeObservationChanged
	}
	if f.verifiedAliasStatus(ctx, o, current, st) {
		return errNativeObservationChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.Join(errIndeterminateCustody, n.markNativeCustodyUnknown(sid, errNativeBinding))
}

// A failed exact-run pager kill is also a passive inventory observation. It
// may refer to a retired run even when the SID now owns another resident.
func (f *Firecracker) fenceOrphanRun(ctx context.Context, b runBinding, entry firecracker.ListEntry, cause error) error {
	n := f.w.resources
	if err := n.beginResidentProof(b.resourceSID); err != nil {
		return errNativeObservationChanged
	}
	defer n.endResidentRemoval(b.resourceSID)
	if f.resolveRunBinding(b.resourceSID) != b {
		return errNativeObservationChanged
	}
	run, found, err := n.ResidentRunIdentity(ctx, b.resourceSID, f.w.config.Home)
	if err != nil {
		return err
	}
	if !found || run.PID <= 1 || run.StartTicks == 0 || entry.Run != (firecracker.RunIdentity{PID: int(run.PID), StartTicks: run.StartTicks}) {
		return errNativeObservationChanged
	}
	st, err := f.driver.(fcStatusDriver).Status(ctx, b.nativeID)
	if err != nil {
		return err
	}
	if st != inventoryStatus(entry) {
		return errNativeObservationChanged
	}
	// Persistence errors independently fence admission; the observed
	// occupant must still appear in the inventory.
	_ = n.markNativeCustodyUnknown(b.resourceSID, cause)
	return nil
}

// Only a replacement claim or removal guard can authorize an immediate fence.
// Failed observations before native intent are not evidence of a mutation.
func (f *Firecracker) aliasStatus(ctx context.Context, b runBinding, retained *fcNetwork, exclusive bool) (firecracker.Status, recoveryResident, error) {
	n := f.w.resources
	o := n.nativeFor(b.resourceSID)
	driver, ok := f.driver.(fcStatusDriver)
	if !ok || o.LogicalSID != b.resourceSID || o.NativeID != b.nativeID || o.Home != f.w.config.Home ||
		n.NativeCustodyUnknown(b.resourceSID) || n.RebootRetiredUnknownCustody(b.resourceSID) {
		return firecracker.Status{}, recoveryResident{}, errIndeterminateCustody
	}
	r, err := n.recoveryResident(ctx, o)
	if err != nil {
		return firecracker.Status{}, r, err
	}
	st, err := driver.Status(ctx, b.nativeID)
	if err != nil {
		return firecracker.Status{}, r, err
	}
	verified := f.verifiedAliasStatus(ctx, o, r, st)
	if err := ctx.Err(); err != nil {
		return firecracker.Status{}, r, err
	}
	if !verified || retained != nil && st.Slot != 0 && (retained.Index != st.Slot || retained.Vsock != st.AirGapped) {
		if !exclusive {
			return firecracker.Status{}, r, f.fenceObservedAlias(ctx, o, r, st)
		}
		return firecracker.Status{}, r, errors.Join(errIndeterminateCustody, n.markNativeCustodyUnknown(b.resourceSID, errNativeBinding))
	}
	return st, r, nil
}
