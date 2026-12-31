package worker

import (
	"context"
	"fmt"
	"time"
)

// These deficits can be relieved by releasing resident commitments or physical
// resources. An impossible demand or a broken resource scope does not use them.
var (
	ErrMemoryDeficit = fmt.Errorf("%w: insufficient startup memory headroom", ErrResourceUnavailable)
	ErrDiskDeficit   = fmt.Errorf("%w: insufficient physical disk headroom", ErrResourceUnavailable)
	ErrInodeDeficit  = fmt.Errorf("%w: insufficient physical host inode headroom", ErrResourceUnavailable)

	// ErrStandbyFillConflict calls for cancelling and joining a background fill
	// before considering ready victims, including when only CPU is blocked.
	ErrStandbyFillConflict = fmt.Errorf("%w: foreground startup blocked by standby fill", ErrResourceUnavailable)

	errStandbyStateDisk  = fmt.Errorf("%w: %s", ErrDiskDeficit, stateReserveReason)
	errStandbyStateInode = fmt.Errorf("%w: %s", ErrInodeDeficit, stateReserveReason)
	errStandbyQuotaDisk  = fmt.Errorf("%w: state filesystem below disk recovery reserve", ErrDiskDeficit)
	errStandbyQuotaInode = fmt.Errorf("%w: state filesystem below disk recovery reserve", ErrInodeDeficit)
)

type standbyCharge struct {
	memory, diskBytes, diskInodes int64
}

func (c *standbyCharge) add(other standbyCharge) {
	c.memory += other.memory
	c.diskBytes += other.diskBytes
	c.diskInodes += other.diskInodes
}

type evictableStandbyCharge struct {
	geometry StandbyGeometry
	charge   standbyCharge
}

// n.mu is held on entry and exit. Take startupMu only for the foreground
// exclusion check and the actual resource debit, not for publication or I/O.
func (n *NodeResources) tryStandbyReservationLocked(w *resourceWaiter, waitWriter bool) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if len(n.queue) != 0 || waitWriter {
		return ErrResourceUnavailable
	}
	if !n.nativeAdmissionLocked(w) || n.knownResidents[w.sid] || n.claims[w.sid] != nil || n.removingLocked(w.sid) {
		return errNativeBinding
	}
	s := n.capacityLocked()
	if err := n.hardLimitLocked(w); err != nil {
		return err
	}
	if !n.admissionWithDisk(&s, w.cpu, w.memory, w.diskBytes, w.diskInodes, &w.credit).Accepting {
		return ErrResourceUnavailable
	}
	n.startupMu.Lock()
	if len(n.startupQueue) != 0 || n.startupActive != 0 {
		n.startupMu.Unlock()
		return ErrResourceUnavailable
	}
	if err := n.beginWorkLocked(); err != nil {
		n.startupMu.Unlock()
		return err
	}
	n.reserveStartupLocked(w)
	n.startupMu.Unlock()
	if n.fillingStandbys == nil {
		n.fillingStandbys = make(map[string]standbyCharge)
	}
	charge := standbyCharge{memory: w.memory, diskBytes: w.diskBytes, diskInodes: w.diskInodes}
	n.fillingStandbys[w.sid] = charge
	n.standbyFillPending.add(charge)
	n.standbyFillCPU += w.cpu
	n.standbyFillClaims++
	n.publishCapacityLocked()
	return nil
}

// Finish records the actual steady charge, but cannot make a run evictable
// until the pool has authenticated it and can retire or consume it.
func (n *NodeResources) recordReadyStandbyLocked(c *StartupClaim, memory int64) {
	// Retry can repair durable custody, but cannot hand a ready result to
	// a filler that already returned with an error.
	if _, preparing := n.fillingStandbys[c.sid]; !preparing {
		return
	}
	delete(n.fillingStandbys, c.sid)
	if n.readyStandbys == nil {
		n.readyStandbys = make(map[string]evictableStandbyCharge)
	}
	charge := standbyCharge{memory: memory, diskBytes: c.diskBytes, diskInodes: c.diskInodes}
	n.readyStandbys[c.sid] = evictableStandbyCharge{
		geometry: StandbyGeometry{VCPUs: c.vcpus, MemoryBytes: c.declaredMemory, DiskBytes: c.diskBytes, DiskInodes: c.diskInodes, GuestInodes: c.guestInodes},
		charge:   charge,
	}
}

// PublishStandby exposes a successfully finished standby's pool commitments in
// the advisory view. Geometry must match the reservation that actually settled.
func (n *NodeResources) PublishStandby(sid string, g StandbyGeometry) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.stop:
		return false
	default:
	}
	if n.native[sid].State != nativeStandby || !n.knownResidents[sid] || n.claims[sid] != nil || n.removingLocked(sid) ||
		n.nativeCustodyFencedLocked(sid) || n.rebootRetiredUnknownCustody[sid] || n.fencedCPUMilli[sid] != 0 {
		return false
	}
	if registered, ok := n.evictableStandbys[sid]; ok {
		return registered.geometry == g
	}
	ready, ok := n.readyStandbys[sid]
	if !ok || ready.geometry != g {
		return false
	}
	delete(n.readyStandbys, sid)
	if n.evictableStandbys == nil {
		n.evictableStandbys = make(map[string]evictableStandbyCharge)
	}
	n.evictableStandbys[sid] = ready
	n.evictableCharge.add(ready.charge)
	n.publishCapacityLocked()
	if len(n.queue) != 0 {
		n.signalStandbyHeadLocked()
	}
	return true
}

// WithdrawStandby makes a popped standby immediately ineligible for advisory
// credit. Its raw commitments remain until custody and resources settle.
func (n *NodeResources) WithdrawStandby(sid string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.withdrawStandbyLocked(sid) {
		n.publishCapacityLocked()
	}
}

func (n *NodeResources) withdrawStandbyLocked(sid string) bool {
	charge, ok := n.removeEvictableStandbyLocked(sid)
	if ready, unpublished := n.readyStandbys[sid]; unpublished {
		delete(n.readyStandbys, sid)
		charge, ok = ready.charge, true
	}
	if fill, filling := n.fillingStandbys[sid]; filling {
		delete(n.fillingStandbys, sid)
		charge, ok = fill, true
	}
	if ok {
		if n.withdrawnStandbys == nil {
			n.withdrawnStandbys = make(map[string]standbyCharge)
		}
		n.withdrawnStandbys[sid] = charge
	}
	return ok
}

func (n *NodeResources) dropStandbyLocked(sid string) {
	delete(n.fillingStandbys, sid)
	delete(n.readyStandbys, sid)
	delete(n.withdrawnStandbys, sid)
	n.removeEvictableStandbyLocked(sid)
}

func (n *NodeResources) removeEvictableStandbyLocked(sid string) (standbyCharge, bool) {
	ready, ok := n.evictableStandbys[sid]
	if ok {
		delete(n.evictableStandbys, sid)
		n.evictableCharge.memory -= ready.charge.memory
		n.evictableCharge.diskBytes -= ready.charge.diskBytes
		n.evictableCharge.diskInodes -= ready.charge.diskInodes
	}
	return ready.charge, ok
}

// SetStandbyEvictionSignal installs an optional callback under the resource
// mutex. It must not block or call back into NodeResources.
func (n *NodeResources) SetStandbyEvictionSignal(signal func(error)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.standbyEvictionSignal = signal
	n.signalStandbyHeadLocked()
}

func (n *NodeResources) signalStandbyHeadLocked() {
	if n.standbyEvictionSignal == nil || len(n.queue) == 0 {
		return
	}
	s := n.capacityLocked()
	if err := n.standbyHeadDeficitLocked(&s); err != nil {
		n.queue[0].standbyWait = true
		n.standbyEvictionSignal(err)
	}
}

// StandbyHeadDeficit rechecks a coalesced signal against the current FIFO head.
// A conflicting fill is cancelled first. Ready eviction cannot help a CPU-only wait.
func (n *NodeResources) StandbyHeadDeficit() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue) == 0 {
		return nil
	}
	s := n.capacityLocked()
	return n.standbyHeadDeficitLocked(&s)
}

func (n *NodeResources) standbyHeadDeficitLocked(s *capacitySnapshot) error {
	hasFill := len(n.fillingStandbys) != 0 || len(n.readyStandbys) != 0
	if !hasFill && len(n.evictableStandbys) == 0 {
		return nil
	}
	select {
	case <-n.stop:
		return nil
	default:
	}
	w := n.queue[0]
	if w.err != nil || w.ctx.Err() != nil || !w.deadline.IsZero() && !time.Now().Before(w.deadline) ||
		w.probing || !w.existingChecked && (w.waitWriter || n.knownResidents[w.sid]) ||
		n.claims[w.sid] != nil || n.removingLocked(w.sid) || n.nativeCustodyFencedLocked(w.sid) ||
		n.rebootRetiredUnknownCustody[w.sid] || !n.nativeAdmissionLocked(w) {
		return nil
	}
	if hasFill {
		possible := n.evictableCharge
		for _, charge := range n.fillingStandbys {
			possible.add(charge)
		}
		for _, ready := range n.readyStandbys {
			possible.add(ready.charge)
		}
		for _, charge := range n.withdrawnStandbys {
			possible.add(charge)
		}
		if standbyCanReclaim(w, s, possible) {
			// Logical conflicts are known even when the physical sample is
			// stale. Use a fresh sample for any physical or CPU conflict.
			cpu := saturatingSub(saturatingSub(s.freeCPU, s.cpu), s.fencedCPU)
			if !standbyPoolFits(w, s, standbyCharge{}) || s.standbyPhysicalFresh() &&
				(s.standbyFillCPU > 0 && w.cpu > cpu || standbyPhysicalDeficit(w, s) != nil) {
				return ErrStandbyFillConflict
			}
		}
	}
	// Don't request another ready victim until teardown/claim completes
	// and any successful teardown has a new physical observation.
	if len(n.evictableStandbys) == 0 || len(n.withdrawnStandbys) != 0 || !n.standbySettledAt.IsZero() {
		return nil
	}
	return standbyDeficit(w, s, n.evictableCharge)
}

func (n *NodeResources) awaitStandbyEvictionLocked(w *resourceWaiter, s *capacitySnapshot) bool {
	if err := n.standbyHeadDeficitLocked(s); err != nil {
		w.standbyWait = true
		if n.standbyEvictionSignal != nil {
			n.standbyEvictionSignal(err)
		}
		return true
	}
	if !n.standbySettledAt.IsZero() && (w.standbyWait ||
		len(n.evictableStandbys) != 0 && standbyDeficit(w, s, n.evictableCharge) != nil) {
		w.standbyWait = true
		return true
	}
	if len(n.withdrawnStandbys) != 0 {
		if w.standbyWait {
			return true
		}
		potential := n.evictableCharge
		for _, charge := range n.withdrawnStandbys {
			potential.add(charge)
		}
		if standbyCanReclaim(w, s, potential) && (!standbyPoolFits(w, s, standbyCharge{}) ||
			s.standbyPhysicalFresh() && standbyPhysicalDeficit(w, s) != nil) {
			w.standbyWait = true
			return true
		}
	}
	return false
}

func standbyCanReclaim(w *resourceWaiter, s *capacitySnapshot, possible standbyCharge) bool {
	// These are feasibility checks for choosing whether to reclaim, not grants.
	return !s.ledgerUnavailable && w.cpu <= max(0, saturatingSub(s.capacity, s.fencedCPU)) &&
		s.pool <= s.effectivePoolLimit() && (!s.diskEnabled || !diskLimitShrank(&s.diskConfig, s.diskFrame)) &&
		standbyPoolFits(w, s, possible)
}

func standbyPoolFits(w *resourceWaiter, s *capacitySnapshot, possible standbyCharge) bool {
	r := w.credit
	return w.memory-r.charge <= s.pool-(s.committed-possible.memory) && (!s.diskEnabled ||
		w.diskBytes-r.diskBytes <= s.diskConfig.PoolBytes-(s.committedDiskBytes-possible.diskBytes) &&
			w.diskInodes-r.diskInodes <= s.diskConfig.InodePool-(s.committedDiskInodes-possible.diskInodes))
}

func standbyDeficit(w *resourceWaiter, s *capacitySnapshot, possible standbyCharge) error {
	if !s.standbyPhysicalFresh() || !standbyCanReclaim(w, s, possible) {
		return nil
	}
	return standbyPhysicalDeficit(w, s)
}

func standbyPhysicalDeficit(w *resourceWaiter, s *capacitySnapshot) error {
	r := w.credit
	if err := stateStandbyDeficit(s.stateObserved, s.stateAvailBytes, s.stateFreeInodes, s.stateTotalInodes); err != nil {
		return err
	}
	_, memory := s.prospectiveBudget(r.charge)
	if w.memory > memory {
		return ErrMemoryDeficit
	}
	if s.diskEnabled {
		if err := diskStateStandbyDeficit(&s.diskConfig, s.diskFrame); err != nil {
			return err
		}
		bytes, inodes := prospectiveDiskBudget(&s.diskConfig, s.diskFrame, s.committedDiskBytes, s.committedDiskInodes, s.unconsumedDiskBytes, s.unconsumedDiskInodes, r.diskBytes, r.diskBytes-r.allocatedBytes, r.diskInodes, r.diskInodes-r.allocatedInodes)
		if w.diskBytes > bytes {
			return ErrDiskDeficit
		}
		if w.diskInodes > inodes {
			return ErrInodeDeficit
		}
	}
	return nil
}

func stateStandbyDeficit(observed bool, bytes, inodes, totalInodes int64) error {
	if observed {
		if bytes < unconditionalStateReserveBytes {
			return errStandbyStateDisk
		}
		if totalInodes > 0 && inodes < unconditionalStateReserveInodes {
			return errStandbyStateInode
		}
	}
	return nil
}

func diskStateStandbyDeficit(cfg *DiskQuotaConfig, df diskFrame) error {
	if df.observed && !df.sameFS {
		if df.stateAvailBytes < cfg.RecoveryReserveBytes {
			return errStandbyQuotaDisk
		}
		if df.stateFreeInodes < cfg.RecoveryReserveInodes {
			return errStandbyQuotaInode
		}
	}
	return nil
}

func (s *capacitySnapshot) standbyPhysicalFresh() bool {
	if s == nil || s.frameReason != "" || s.at.IsZero() || s.memoryTotal <= 0 {
		return false
	}
	age := time.Since(s.at)
	return age >= 0 && age <= 3*s.cadence && (!s.diskEnabled || s.diskFrame.observed)
}

// StandbyProfilePressure checks whether physical headroom above the reserves
// can support a foreground profile after a proposed fill. Memory is declared
// geometry; disk bytes and host inodes are raw demands. A zero fill evaluates
// current pressure. An unavailable observation forbids a new fill but is not
// evidence to destroy a resident standby.
func (n *NodeResources) StandbyProfilePressure(ctx context.Context, foreground, fill StandbyGeometry) error {
	s := n.physicalSnapshot(ctx)
	if !s.standbyPhysicalFresh() {
		if fill != (StandbyGeometry{}) {
			return ErrResourceUnavailable
		}
		return nil
	}
	if err := stateStandbyDeficit(s.stateObserved, s.stateAvailBytes, s.stateFreeInodes, s.stateTotalInodes); err != nil {
		return err
	}
	// Pool limits identify useful foreground demands, but pool occupancy isn't
	// physical pressure: a ready standby could be claimed or evicted.
	memory := StartupMemoryDemand(foreground.MemoryBytes, n.cfg.StartupMemoryPercent)
	if memory > s.pool {
		memory = 0
	}
	fillMemory := StartupMemoryDemand(fill.MemoryBytes, n.cfg.StartupMemoryPercent)
	if memory > saturatingSub(saturatingSub(s.effectiveHeadroom(), s.pending), fillMemory) {
		return ErrMemoryDeficit
	}
	if s.diskEnabled {
		cfg, df := &s.diskConfig, s.diskFrame
		if err := diskStateStandbyDeficit(cfg, df); err != nil {
			return err
		}
		bytes, inodes := physicalDiskBudget(cfg, df, s.unconsumedDiskBytes, s.unconsumedDiskInodes)
		if foreground.DiskBytes > cfg.PoolBytes {
			foreground.DiskBytes = 0
		}
		if foreground.DiskInodes > cfg.InodePool {
			foreground.DiskInodes = 0
		}
		if foreground.DiskBytes > saturatingSub(bytes, fill.DiskBytes) {
			return ErrDiskDeficit
		}
		if foreground.DiskInodes > saturatingSub(inodes, fill.DiskInodes) {
			return ErrInodeDeficit
		}
	}
	return nil
}

// AwaitStandbySample waits for the regular sampler to publish a reliable frame
// whose physical readings started after settlement. Callers never sample or
// advance the sampler's CPU baseline themselves.
func (n *NodeResources) AwaitStandbySample(ctx context.Context, after time.Time) error {
	for {
		n.mu.Lock()
		if err := ctx.Err(); err != nil {
			n.mu.Unlock()
			return err
		}
		select {
		case <-n.stop:
			n.mu.Unlock()
			return errResourcesClosed
		default:
		}
		s := n.capacitySnapshot.Load()
		if s.standbyPhysicalFresh() && s.at.After(after) {
			n.mu.Unlock()
			return nil
		}
		if n.standbySampleChanged == nil {
			n.standbySampleChanged = make(chan struct{})
		}
		changed := n.standbySampleChanged
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-n.stop:
			return errResourcesClosed
		case <-changed:
		}
	}
}
