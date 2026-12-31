package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestForegroundReclaimsOnlyExhaustedGeneralSlots(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 1}
	victim, err := f.reserveSlot(testStandbyID, fcNetwork{Vsock: true})
	fcMust(t, err)
	var evictions int
	f.SetStandbySlotReclaimer(func(context.Context) bool {
		evictions++
		fcMust(t, os.Remove(f.netPath(testStandbyID)))
		f.releaseNetworkIndex(testStandbyID, victim.Index)
		return true
	})
	if _, err := f.reserveSlot("background", fcNetwork{Vsock: true}); !errors.Is(err, ErrFirecrackerSlotsExhausted) || evictions != 0 {
		t.Fatalf("fill displaced standby: %v, evictions %d", err, evictions)
	}
	if _, err := f.reserveLaunchSlot(t.Context(), "fixed", fcNetwork{Index: 1}); err == nil || errors.Is(err, ErrFirecrackerSlotsExhausted) || evictions != 0 {
		t.Fatalf("specific slot displaced standby: %v, evictions %d", err, evictions)
	}
	n, err := f.reserveLaunchSlot(t.Context(), "foreground", fcNetwork{})
	fcMust(t, err)
	if n.Index != victim.Index || evictions != 1 || f.netUsed[n.Index] != "foreground" {
		t.Fatalf("slot not reallocated after retirement: %+v evictions=%d", n, evictions)
	}
}
