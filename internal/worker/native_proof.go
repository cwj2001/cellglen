package worker

import (
	"context"
	"errors"
	"os"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// The network record names the physical slot; its inverse must not already
// name someone else. Neither a cached slot nor the helper's ID alone proves
// ownership of the monitor that currently occupies it.
func (f *Firecracker) matchesNativeSlot(o nativeOwner, slot int) bool {
	network, err := f.readNetwork(o.sid())
	if err != nil || network.Index != slot {
		return false
	}
	f.netMu.RLock()
	cached, owner := f.netByID[o.NativeID], f.netUsed[slot]
	f.netMu.RUnlock()
	return (cached == 0 || cached == slot) && (owner == "" || owner == o.NativeID)
}

// Use the same proof for an inventory entry and a targeted status reply. The
// helper authenticates slot and process birth, while the resource reader checks
// UID, executable and (if enrolled) membership in the original pinned group.
func (f *Firecracker) verifiedLiveNative(ctx context.Context, o nativeOwner, r recoveryResident, entry firecracker.ListEntry) bool {
	n := f.w.resources
	if !entry.Alive || entry.ID != o.NativeID || !r.matches(entry) || r.phase == "reserved" || r.exe.inode == 0 ||
		n.NativeCustodyUnknown(o.sid()) || n.RebootRetiredUnknownCustody(o.sid()) || !f.matchesNativeSlot(o, entry.Slot) {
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
		r.birth.PID != 0 && st.Run != (firecracker.RunIdentity{PID: int(r.birth.PID), StartTicks: r.birth.StartTicks}) {
		return false
	}
	if f.matchesNativeSlot(o, st.Slot) {
		return true
	}
	// A previous removal can have unlinked the record before its final
	// durability barrier. A vanished record never authenticates a live VM.
	_, err := os.Lstat(f.netPathByNativeID(o.NativeID))
	return o.State == nativeRetiring && errors.Is(err, os.ErrNotExist)
}

// Call with the removal exclusion for destructive dispatch. A refused proof
// must also prevent the deferred startup rollback from issuing a slot kill.
func (f *Firecracker) aliasStatus(ctx context.Context, b runBinding, retained *fcNetwork) (firecracker.Status, recoveryResident, error) {
	n := f.w.resources
	o := n.nativeFor(b.resourceSID)
	driver, ok := f.driver.(fcStatusDriver)
	if !ok || o.LogicalSID != b.resourceSID || o.NativeID != b.nativeID || o.Home != f.w.config.Home ||
		n.NativeCustodyUnknown(b.resourceSID) || n.RebootRetiredUnknownCustody(b.resourceSID) {
		return firecracker.Status{}, recoveryResident{}, errIndeterminateCustody
	}
	st, err := driver.Status(ctx, b.nativeID)
	if err != nil {
		return firecracker.Status{}, recoveryResident{}, errors.Join(errIndeterminateCustody, err)
	}
	r, err := n.recoveryResident(ctx, o)
	if err != nil {
		return firecracker.Status{}, r, errors.Join(errIndeterminateCustody, err)
	}
	var verified bool
	if st.Alive {
		verified = f.verifiedLiveNative(ctx, o, r, firecracker.ListEntry{ID: b.nativeID, Slot: st.Slot, Run: st.Run, Alive: true})
	} else {
		verified = f.verifiedStoppedAlias(o, r, st)
	}
	if err := ctx.Err(); err != nil {
		return firecracker.Status{}, r, errors.Join(errIndeterminateCustody, err)
	}
	if !verified || retained != nil && st.Slot != 0 && retained.Index != st.Slot {
		return firecracker.Status{}, r, errors.Join(errIndeterminateCustody, n.markNativeCustodyUnknown(b.resourceSID, errNativeBinding))
	}
	return st, r, nil
}
