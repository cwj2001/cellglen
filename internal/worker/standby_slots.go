package worker

import (
	"context"
	"errors"
)

// SetStandbySlotReclaimer installs the node's shared eviction coordinator.
func (f *Firecracker) SetStandbySlotReclaimer(reclaim func(context.Context) bool) {
	f.netMu.Lock()
	f.reclaimSlot = reclaim
	f.netMu.Unlock()
}

// Only a foreground launch can displace a standby. reserveSlot has released
// both the in-process index and the file lock before retirement can begin.
func (f *Firecracker) reserveLaunchSlot(ctx context.Context, sid string, initial fcNetwork) (fcNetwork, error) {
	for {
		n, err := f.reserveSlot(sid, initial)
		if !errors.Is(err, ErrFirecrackerSlotsExhausted) {
			return n, err
		}
		f.netMu.RLock()
		reclaim := f.reclaimSlot
		f.netMu.RUnlock()
		if reclaim == nil || !reclaim(ctx) {
			return n, err
		}
		if err := ctx.Err(); err != nil {
			return n, err
		}
		// A concurrent launch can win the released slot. Always re-enter the
		// allocator: completion of an eviction is not a slot reservation.
	}
}
