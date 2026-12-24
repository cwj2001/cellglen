package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestPreparedSlotPreferencePreservesLeasesAndExactRequests(t *testing.T) {
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 20}
	fcMust(t, f.ReserveBuildSlots(6, 7))
	lease, err := firecracker.ReserveBuildSlot(home, 4)
	fcMust(t, err)
	defer lease.Close()
	f.prepared.current = decodePreparedSlots([]byte(`{"generation":1,"slots":[4,6,7,8,10,11]}`))
	f.prepared.current.expires = time.Now().Add(time.Hour)
	for _, tc := range []struct {
		id      string
		request fcNetwork
		want    int
	}{
		{"fixed", fcNetwork{Index: 2}, 2}, {"air", fcNetwork{Vsock: true}, 20},
		{"warm", fcNetwork{}, 8}, {"next", fcNetwork{}, 10}, {"cold", fcNetwork{}, 1},
	} {
		n, err := f.reserveSlot(tc.id, tc.request)
		if err != nil || n.Index != tc.want {
			t.Fatalf("%s got slot %d, %v, want %d", tc.id, n.Index, err, tc.want)
		}
		stored, err := f.readNetwork(tc.id)
		if err != nil || stored.Index != n.Index {
			t.Fatalf("hint bypassed publication: %+v %v", stored, err)
		}
	}
	if _, err := f.reserveSlot("held", fcNetwork{Index: 8}); err == nil {
		t.Fatal("hint overrode occupied fixed slot")
	}
	f.prepared.current = fcPreparedSnapshot{Generation: 2, Slots: []int{9}, expires: time.Now().Add(-time.Second)}
	n, err := f.reserveNetwork("expired")
	if err != nil || n.Index != 3 {
		t.Fatalf("expired generation affected rotation: %d %v", n.Index, err)
	}
}

func TestPreparedSlotConcurrentBurst(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 128}
	f.prepared.current = fcPreparedSnapshot{Generation: 1, expires: time.Now().Add(time.Hour)}
	for i := 1; i <= 32; i++ {
		f.prepared.current.Slots = append(f.prepared.current.Slots, 2*i)
	}
	var wg sync.WaitGroup
	results := make(chan int, 32)
	for i := range 32 {
		wg.Go(func() {
			n, err := f.reserveNetwork(fmt.Sprintf("tenant-%d", i))
			if err != nil {
				t.Error(err)
				return
			}
			results <- n.Index
		})
	}
	wg.Wait()
	close(results)
	seen := map[int]bool{}
	for n := range results {
		if n%2 != 0 || n < 2 || n > 64 || seen[n] {
			t.Fatalf("duplicate or cold slot %d", n)
		}
		seen[n] = true
	}
}

func TestMalformedPreparedHintsAreIgnored(t *testing.T) {
	for _, input := range []string{`{`, `{"slots":[1]}`, `{"generation":1,"slots":[3,2]}`, `{"generation":2,"slots":[2,2]}`, `{"generation":2,"slots":[-1]}`, `{"generation":2,"slots":[16384]}`} {
		if got := decodePreparedSlots([]byte(input)); len(got.Slots) != 0 {
			t.Fatalf("accepted %s", input)
		}
	}
}
