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

	errStandbyStateDisk  = fmt.Errorf("%w: %s", ErrDiskDeficit, stateReserveReason)
	errStandbyStateInode = fmt.Errorf("%w: %s", ErrInodeDeficit, stateReserveReason)
	errStandbyQuotaDisk  = fmt.Errorf("%w: state filesystem below disk recovery reserve", ErrDiskDeficit)
	errStandbyQuotaInode = fmt.Errorf("%w: state filesystem below disk recovery reserve", ErrInodeDeficit)
)

type standbyCharge struct {
	memory, diskBytes, diskInodes int64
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
	n.publishCapacityLocked()
	return nil
}

// Finish records the actual steady charge, but cannot make a run evictable
// until the pool has authenticated it and can retire or consume it.
func (n *NodeResources) recordReadyStandbyLocked(c *StartupClaim, memory int64) {
	if n.readyStandbys == nil {
		n.readyStandbys = make(map[string]evictableStandbyCharge)
	}
	n.readyStandbys[c.sid] = evictableStandbyCharge{
		geometry: StandbyGeometry{VCPUs: c.vcpus, MemoryBytes: c.declaredMemory, DiskBytes: c.diskBytes, DiskInodes: c.diskInodes, GuestInodes: c.guestInodes},
		charge:   standbyCharge{memory: memory, diskBytes: c.diskBytes, diskInodes: c.diskInodes},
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
	n.evictableCharge.memory += ready.charge.memory
	n.evictableCharge.diskBytes += ready.charge.diskBytes
	n.evictableCharge.diskInodes += ready.charge.diskInodes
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
	delete(n.readyStandbys, sid)
	charge, ok := n.removeEvictableStandbyLocked(sid)
	if ok {
		if n.withdrawnStandbys == nil {
			n.withdrawnStandbys = make(map[string]standbyCharge)
		}
		n.withdrawnStandbys[sid] = charge
	}
	return ok
}

func (n *NodeResources) dropStandbyLocked(sid string) {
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
// No eviction is requested for a CPU-only wait or an infeasible demand.
func (n *NodeResources) StandbyHeadDeficit() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue) == 0 || len(n.evictableStandbys) == 0 {
		return nil
	}
	s := n.capacityLocked()
	return n.standbyHeadDeficitLocked(&s)
}

func (n *NodeResources) standbyHeadDeficitLocked(s *capacitySnapshot) error {
	// A popped victim's outcome is not yet reflected in every raw counter.
	// Don't request another until teardown/claim completes and any successful
	// teardown has a new physical observation.
	if len(n.evictableStandbys) == 0 || len(n.withdrawnStandbys) != 0 || !n.standbySettledAt.IsZero() {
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
	return standbyDeficit(w, s, n.evictableCharge)
}

func (n *NodeResources) awaitStandbyEvictionLocked(w *resourceWaiter, s *capacitySnapshot) bool {
	if !n.standbySettledAt.IsZero() && (w.standbyWait ||
		len(n.evictableStandbys) != 0 && standbyDeficit(w, s, n.evictableCharge) != nil) {
		w.standbyWait = true
		return true
	}
	if len(n.withdrawnStandbys) != 0 {
		potential := n.evictableCharge
		for _, charge := range n.withdrawnStandbys {
			potential.memory += charge.memory
			potential.diskBytes += charge.diskBytes
			potential.diskInodes += charge.diskInodes
		}
		if standbyDeficit(w, s, potential) != nil {
			w.standbyWait = true
			return true
		}
	}
	if err := n.standbyHeadDeficitLocked(s); err != nil {
		w.standbyWait = true
		if n.standbyEvictionSignal != nil {
			n.standbyEvictionSignal(err)
		}
		return true
	}
	return false
}

func standbyDeficit(w *resourceWaiter, s *capacitySnapshot, possible standbyCharge) error {
	if s.ledgerUnavailable || !s.standbyPhysicalFresh() || w.cpu > max(0, saturatingSub(s.capacity, s.fencedCPU)) ||
		s.pool > s.effectivePoolLimit() || s.diskEnabled && diskLimitShrank(&s.diskConfig, s.diskFrame) {
		return nil
	}
	// These are feasibility checks for choosing whether to evict, not grants.
	// Don't tear down a standby if even releasing all eligible commitments
	// can't make this head fit the assigned pool.
	r := w.credit
	if w.memory-r.charge > s.pool-(s.committed-possible.memory) || s.diskEnabled &&
		(w.diskBytes-r.diskBytes > s.diskConfig.PoolBytes-(s.committedDiskBytes-possible.diskBytes) ||
			w.diskInodes-r.diskInodes > s.diskConfig.InodePool-(s.committedDiskInodes-possible.diskInodes)) {
		return nil
	}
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

// StandbyPressure reports reserve violations using raw physical observations,
// not startup forecasts, logical commitments, or predicted eviction proceeds.
// An unavailable observation is not evidence to destroy a standby.
func (n *NodeResources) StandbyPressure(ctx context.Context) error {
	s := n.physicalSnapshot(ctx)
	if !s.standbyPhysicalFresh() {
		return nil
	}
	if err := stateStandbyDeficit(s.stateObserved, s.stateAvailBytes, s.stateFreeInodes, s.stateTotalInodes); err != nil {
		return err
	}
	if s.effectiveHeadroom() < 0 {
		return ErrMemoryDeficit
	}
	if s.diskEnabled {
		cfg, df := &s.diskConfig, s.diskFrame
		if err := diskStateStandbyDeficit(cfg, df); err != nil {
			return err
		}
		if df.availBytes < saturatingAdd(cfg.HeadroomBytes, cfg.RecoveryReserveBytes) {
			return ErrDiskDeficit
		}
		if df.freeInodes < saturatingAdd(cfg.HeadroomInodes, cfg.RecoveryReserveInodes) {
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
