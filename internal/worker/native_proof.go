package worker

import (
	"context"
	"database/sql"
	"errors"
	"os"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// The helper reports transport explicitly in status and by the presence of a
// network namespace in list. An empty slot is not an air-gapped slot.
func inventoryStatus(e firecracker.ListEntry) firecracker.Status {
	return firecracker.Status{Run: e.Run, Slot: e.Slot, Alive: e.Alive, AirGapped: e.Slot != 0 && e.Namespace == "", UFFD: e.UFFD, Pager: e.Pager}
}

// A failed observation stops the operation, but only an observed mismatch
// (false, nil) can authorize a custody fence. Keep read errors retryable by
// default, including errors from nested process and receipt validators.
type nativeProofMismatch string

func (m nativeProofMismatch) Error() string { return string(m) }

func nativeObservationError(err error) error {
	if _, mismatch := errors.AsType[nativeProofMismatch](err); mismatch || errors.Is(err, errNativeProcessExited) {
		return nil
	}
	return err
}

func (f *Firecracker) matchesNativeSlot(o nativeOwner, st firecracker.Status) (bool, error) {
	network, err := f.readNetwork(o.sid())
	if errors.Is(err, os.ErrNotExist) {
		// A previous removal may have unlinked the record before its final
		// barrier. A networked slot still needs its original net-down record.
		return !st.Alive && st.AirGapped && o.State == nativeRetiring, nil
	}
	if err != nil {
		return false, nativeObservationError(err)
	}
	if network.Index != st.Slot || network.Vsock != st.AirGapped {
		return false, nil
	}
	f.netMu.RLock()
	cached, owner := f.netByID[o.NativeID], f.netUsed[st.Slot]
	f.netMu.RUnlock()
	return (cached == 0 || cached == st.Slot) && (owner == "" || owner == o.NativeID), nil
}

// Use the same proof for an inventory entry and a targeted status reply. The
// helper authenticates slot and process birth, while the resource reader checks
// UID, executable and (if enrolled) membership in the original pinned group.
func (f *Firecracker) verifiedLiveNative(ctx context.Context, o nativeOwner, r recoveryResident, st firecracker.Status) (bool, error) {
	n := f.w.resources
	if !st.Alive || !r.matches(st.Run) || r.phase == "reserved" || r.exe.inode == 0 ||
		n.NativeCustodyUnknown(o.sid()) || n.RebootRetiredUnknownCustody(o.sid()) {
		return false, nil
	}
	if ok, err := f.matchesNativeSlot(o, st); err != nil || !ok {
		return false, err
	}
	var group *RuntimeCPURun
	if n.runtimeCPU != nil {
		n.mu.Lock()
		group = n.runtimeCPU.runs[o.sid()]
		n.mu.Unlock()
		record, err := n.readRuntimeCPURunContext(ctx, o.sid())
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, nativeObservationError(err)
		}
		if group == nil || record.state != "configured" || group.Receipt() != record.receipt {
			return false, nil
		}
	}
	exe, err := n.verifyNativeBirth(r.birth, f.w.config.Firecracker, group)
	if err != nil {
		return false, nativeObservationError(err)
	}
	return exe == r.exe, nil
}

// A stopped source can legitimately leave a dead slot across a rewind. It
// cannot explain a different registered birth or a still-live accepted PID.
func (f *Firecracker) verifiedStoppedAlias(o nativeOwner, r recoveryResident, st firecracker.Status) (bool, error) {
	if r.birth.PID != 0 {
		if state, err := acceptedRunStateDetail(r.birth); state != "run-ended" {
			return false, err
		}
	}
	if st.Slot == 0 {
		return st == (firecracker.Status{}), nil
	}
	if st.Slot < 1 || st.Slot > 32767 || st.Run.PID < 0 || st.Run.PID == 1 || (st.Run.PID == 0) != (st.Run.StartTicks == 0) ||
		r.birth.PID != 0 && !r.matches(st.Run) {
		return false, nil
	}
	return f.matchesNativeSlot(o, st)
}

func (f *Firecracker) verifiedAliasStatus(ctx context.Context, o nativeOwner, r recoveryResident, st firecracker.Status) (bool, error) {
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
	verified, err := f.verifiedAliasStatus(ctx, o, current, st)
	if err != nil {
		return err
	}
	if verified {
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
	verified, err := f.verifiedAliasStatus(ctx, o, r, st)
	if err != nil {
		return firecracker.Status{}, r, err
	}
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
