package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSlotsTmpfsIndependentOfState(t *testing.T) {
	// Use independently pinned descriptors; the process need not be root to
	// exercise a persistent state filesystem paired with a tmpfs slots mount.
	state, err := os.Open(".")
	uffdMust(t, err)
	defer state.Close()
	slots, err := os.Open("/dev/shm")
	if err != nil {
		t.Skipf("no separate tmpfs: %v", err)
	}
	var fs unix.Statfs_t
	uffdMust(t, unix.Fstatfs(int(slots.Fd()), &fs))
	if fs.Type != unix.TMPFS_MAGIC {
		slots.Close()
		t.Skip("/dev/shm is not tmpfs")
	}
	h := &authority{state: state, slots: slots}
	h.slotsTmpfs = slotsOnTmpfs(h.slots)
	uffdMust(t, slots.Close())
	if !h.slotsTmpfs || slotsOnTmpfs(slots) {
		t.Fatal("slot mount type was not independently and positively identified")
	}
	uffdMust(t, h.syncSlotDir())
	h.slotsTmpfs = false
	if err := h.syncSlotDir(); err == nil {
		t.Fatal("persistent directory sync error was lost")
	}
}

func TestSpawnUsesLockedRecordOnce(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	uffdMust(t, h.save(state{ID: "vm", Index: 1}))
	checks := 0
	h.slotFileCheck = func(f *os.File, directory bool) error {
		checks++
		return allowSlotFile(f, directory)
	}
	dispatch := func(id string) error {
		return h.dispatchVerb(t.Context(), h.gid, "spawn", []string{"--id", id, "--slot", "1", "--snapshot", "snap"},
			func() ([]byte, error) { return []byte(`{}`), nil }, io.Discard)
	}
	if err := dispatch("vm"); err == nil || !strings.Contains(err.Error(), "network policy receipt missing") || checks != 1 {
		t.Fatalf("spawn did not check one locked record before the policy gate: checks=%d err=%v", checks, err)
	}
	uffdMust(t, h.save(state{ID: "other", Index: 1}))
	if err := dispatch("vm"); err == nil || !strings.Contains(err.Error(), "slot belongs to another id") || checks != 2 {
		t.Fatalf("spawn reused a previous owner's record: checks=%d err=%v", checks, err)
	}
}

func TestConcurrentSlotPublication(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	var wg sync.WaitGroup
	for n := 1; n <= h.config.Slots; n++ {
		wg.Go(func() {
			s := state{ID: fmt.Sprintf("slot-%d", n), Index: n}
			unlock, err := h.lockSlot(n)
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			if err := h.reserveSlot(s); err != nil {
				t.Error(err)
				return
			}
			s.ExecutionStarted = true
			if err := h.save(s); err != nil {
				t.Error(err)
				return
			}
			got, err := h.recordFor(s.ID, n)
			if err != nil || !got.ExecutionStarted {
				t.Errorf("missing publication for %d: %v", n, err)
			}
		})
	}
	wg.Wait()
}
