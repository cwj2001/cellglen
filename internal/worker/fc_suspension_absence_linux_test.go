package worker

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestConfirmInstanceAbsentWithoutRetirementCache(t *testing.T) {
	for _, mode := range []string{"ordinary", "fenced"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, claim, i := fcFencedPlain(t)
			n, home := claim.node, f.Config().Home
			fcFencedRegister(t, claim, fcFencedBirth)
			fcMust(t, claim.Finish(true, true))
			fenced := mode == "fenced"
			if fenced {
				fcMust(t, n.RestoreCustodyFence(ctx, i.ID))
			}
			d := &exitCustodyDriver{status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}}
			f.driver = d
			fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
			if err := f.ConfirmInstanceAbsent(ctx, i.ID, home); err == nil || n.Status().CommittedMemoryBytes != 1<<30 {
				t.Fatalf("dead helper-owned slot released the resident: %v", err)
			}
			d.status = firecracker.Status{}
			fcMust(t, f.ConfirmInstanceAbsent(ctx, i.ID, home))
			settled, err := n.fencedRemovalSettled(ctx, i.ID, home)
			fcMust(t, err)
			if settled != fenced || n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != 0 {
				t.Fatalf("wrong confirmation settlement: receipt=%t fenced=%t", settled, fenced)
			}
			if fenced {
				fcMust(t, f.RemoveFenced(ctx, i)) // A later agent replay needs the receipt.
			}
		})
	}
}

func TestFirecrackerConfirmInstanceAbsentSettlesAliasedNetworkRetirement(t *testing.T) {
	ctx := t.Context()
	f, d, g := nativeStandbyFixture(t, Guaranteed)
	n, home := f.w.resources, f.Config().Home
	take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
	fcMust(t, err)
	fcMust(t, take.Finish(true, true))
	i := core.Instance{ID: testLogicalSID}
	const nextSID = "next-resident"
	const otherSlot = fcFencedSlot + 1
	fcMust(t, f.reserveNetworkRetirement("other-retirement", otherSlot))

	wantSlot := fcNetwork{Index: fcFencedSlot, Vsock: true}
	assertRetained := func() {
		t.Helper()
		assertNativeState(t, n, testLogicalSID, nativeRetiring)
		if n.Status().CommittedMemoryBytes != g.MemoryBytes {
			t.Fatal("absence proof or failed settlement refunded the resident")
		}
		if _, err := f.reserveSlot(nextSID, wantSlot); err == nil {
			t.Fatal("physical slot became reusable before durable settlement")
		}
	}
	failSync, syncs := true, 0
	n.nativeSync = func(file *os.File) error {
		if filepath.Base(file.Name()) == "networks" {
			syncs++
			if failSync {
				return unix.EIO
			}
		}
		return file.Sync()
	}
	if err := f.Remove(ctx, i); !errors.Is(err, unix.EIO) || d.kills != 1 || syncs != 1 {
		t.Fatalf("expected removal to unlink and fail its sync: %v", err)
	}
	fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
	assertRetained()
	if syncs != 1 {
		t.Fatal("observational proof attempted settlement")
	}
	if err := f.ConfirmInstanceAbsent(ctx, i.ID, home); !errors.Is(err, unix.EIO) || syncs != 2 {
		t.Fatalf("confirmation did not refuse a second durability failure: %v", err)
	}
	assertRetained()

	// Residue can reappear between a caller's observation and its confirmation.
	failSync = false
	vmDir := f.vmDir(i.ID)
	fcMust(t, os.Mkdir(vmDir, 0700))
	if err := f.ConfirmInstanceAbsent(ctx, i.ID, home); err == nil || syncs != 2 {
		t.Fatalf("confirmation accepted stale absence: %v", err)
	}
	assertRetained()
	fcMust(t, os.Remove(vmDir))

	// A dead process is not sufficient to release a helper-owned slot.
	d.status = firecracker.Status{Slot: fcFencedSlot, AirGapped: true}
	fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
	if err := f.ConfirmInstanceAbsent(ctx, i.ID, home); err == nil || syncs != 2 {
		t.Fatalf("confirmation accepted a retained helper slot: %v", err)
	}
	assertRetained()
	d.status = firecracker.Status{}
	fcMust(t, f.ConfirmInstanceAbsent(ctx, i.ID, home))
	fcMust(t, f.ConfirmInstanceAbsent(ctx, i.ID, home))
	assertNativeState(t, n, "", "")
	if n.Status().CommittedMemoryBytes != 0 || d.kills != 1 || syncs != 3 {
		t.Fatal("confirmation did not settle once without replaying native removal")
	}
	if _, err := f.reserveSlot(nextSID, fcNetwork{Index: otherSlot, Vsock: true}); err == nil {
		t.Fatal("confirmation released another physical owner's retirement")
	}
	slot, err := f.reserveSlot(nextSID, wantSlot)
	fcMust(t, err)
	if slot.Index != fcFencedSlot {
		t.Fatalf("settled physical slot was not reusable: %d", slot.Index)
	}
}
