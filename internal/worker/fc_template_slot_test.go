package worker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestTemplateBuilderAndWorkerShareNetworkSlotAuthority(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 3}
	live, err := f.reserveNetwork("live")
	fcMust(t, err)
	if lock, err := firecracker.ReserveBuildSlot(home, live.Index); err == nil {
		lock.Close()
		t.Fatal("builder stole an existing sandbox slot")
	}
	// The worker has already cached its network records. A concurrent builder
	// in a different process must still be visible to this next allocation.
	builder, err := firecracker.ReserveBuildSlot(home, 2)
	fcMust(t, err)
	defer builder.Close()
	if lock, err := firecracker.ReserveBuildSlot(home, 2); err == nil {
		lock.Close()
		t.Fatal("two builders obtained the same slot")
	}
	next, err := f.reserveNetwork("next")
	fcMust(t, err)
	if next.Index != 3 {
		t.Fatalf("live allocation used slot %d while builder held slot 2", next.Index)
	}
	if _, err := f.reserveNetwork("excess"); err == nil {
		t.Fatal("worker overcommitted all occupied slots")
	}
	fcMust(t, builder.Close())
	last, err := f.reserveNetwork("last")
	fcMust(t, err)
	if last.Index != 2 {
		t.Fatalf("released builder slot not reusable: %+v", last)
	}
}

func TestTemplateBuilderReservedRangeExcludedFromLiveRotation(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 4}
	if f.ReserveBuildSlots(3, 5) == nil {
		t.Fatal("out-of-jail slot accepted")
	}
	fcMust(t, f.ReserveBuildSlots(3, 4))
	for _, id := range []string{"one", "two"} {
		n, err := f.reserveNetwork(id)
		fcMust(t, err)
		if n.Index > 2 {
			t.Fatalf("worker used reserved index %d", n.Index)
		}
	}
	if _, err := f.reserveNetwork("three"); err == nil {
		t.Fatal("worker allocated a reserved slot at capacity")
	}
	fresh := &Firecracker{w: f.w, maxSlots: 4}
	if err := fresh.ReserveBuildSlots(2, 4); err == nil {
		t.Fatal("reserved a range containing a prior live assignment")
	}
}
