package worker

import (
	"context"
	"database/sql"
	"math"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

// capacitySnapshot contains only immutable scalar copies, never sampler maps or
// claims. The mutex-protected ledger/accounting remains the sole authority.
// Writers publish coherent mutations before doing further synchronous ledger IO;
// readers may see the previous mutation, but never wait for admission or SQL.
type capacitySnapshot struct {
	memoryEnvelope
	seq                              uint64
	at                               time.Time
	capacity, freeCPU, fencedCPU     int64
	committed, pending, cpu, claims  int64
	waiting                          int
	policy                           MemoryPolicy
	pool                             int64
	cadence                          time.Duration
	epoch                            string
	frameReason                      string
	stateAvailBytes, stateFreeInodes int64
	stateTotalInodes                 int64
	stateObserved                    bool
	ledgerUnavailable                bool
	diskEnabled                      bool
	diskConfig                       DiskQuotaConfig
	diskFrame                        diskFrame
	committedDiskBytes               int64
	committedDiskInodes              int64
	pendingDiskBytes                 int64
	pendingDiskInodes                int64
	committedCacheBytes              int64
	committedCacheInodes             int64
	unconsumedDiskBytes              int64
	unconsumedDiskInodes             int64
	evictable                        standbyCharge
	standbyFillPending               standbyCharge
	standbyFillCPU                   int64
	standbyFillClaims                int64
}

// Only pool commitments are advisory. Physical counters, unconsumed disk
// promises and pending forecasts still describe the node before any eviction.
func (s *capacitySnapshot) standbyAdvisory() capacitySnapshot {
	a := *s
	a.committed -= s.evictable.memory
	a.committedDiskBytes -= s.evictable.diskBytes
	a.committedDiskInodes -= s.evictable.diskInodes
	return a
}

// Pending RAM is already committed against the pool, but must also fit
// observed free memory. Reacquisition credits only the durable pool charge.
func (s *capacitySnapshot) prospectiveBudget(credited int64) (cpuMilli, memoryBytes int64) {
	pool := saturatingAdd(saturatingSub(s.pool, s.committed), credited)
	// After Finish the sample also sees any actual usage by the fenced VM.
	// Withhold its full ceiling anyway: this is a reserve, not usage credit.
	cpu := saturatingSub(saturatingSub(s.freeCPU, s.cpu), s.fencedCPU)
	return cpu, min(pool, saturatingSub(s.effectiveHeadroom(), s.pending))
}

// Derive every value from the admission authority in one cut under n.mu.
func (n *NodeResources) capacityLocked() capacitySnapshot {
	s := capacitySnapshot{
		at: n.frame.at, capacity: n.frame.capacity, freeCPU: n.frame.freeCPU, fencedCPU: n.fencedCPU,
		memoryEnvelope: n.frame.memoryEnvelope,
		committed:      n.committed, pending: n.pending, cpu: n.cpu,
		claims: n.activeClaims, waiting: len(n.queue),
		policy: n.cfg.MemoryPolicy, pool: n.cfg.MemoryPoolBytes,
		cadence: n.cadence, epoch: n.placementEpoch,
		frameReason:     n.frame.reason,
		stateAvailBytes: n.frame.stateAvailBytes, stateFreeInodes: n.frame.stateFreeInodes,
		stateTotalInodes: n.frame.stateTotalInodes, stateObserved: n.frame.stateObserved,
		ledgerUnavailable:  n.ledgerErr != nil || n.observeLedgerErr != nil,
		evictable:          n.evictableCharge,
		standbyFillPending: n.standbyFillPending,
		standbyFillCPU:     n.standbyFillCPU,
		standbyFillClaims:  n.standbyFillClaims,
	}
	if n.frame.err != nil {
		s.frameReason = "node resource observation unavailable"
	}
	if n.cfg.Disk != nil {
		s.diskEnabled = true
		s.diskConfig = *n.cfg.Disk
		s.diskFrame = n.frame.disk
		s.committedDiskBytes = n.committedDiskBytes
		s.committedDiskInodes = n.committedDiskInodes
		s.pendingDiskBytes = n.pendingDiskBytes
		s.pendingDiskInodes = n.pendingDiskInodes
		s.committedCacheBytes = n.committedCacheBytes
		s.committedCacheInodes = n.committedCacheInodes
		s.unconsumedDiskBytes = n.unconsumedDiskBytes
		s.unconsumedDiskInodes = n.unconsumedDiskInodes
	}
	return s
}

// Publish at accounting/frame/error mutation boundaries under n.mu or at open.
func (n *NodeResources) publishCapacityLocked() {
	s := n.capacityLocked()
	previous := n.capacitySnapshot.Load()
	if previous != nil {
		// Compare the accounting, not the publication sequence.
		s.seq = previous.seq
		if *previous == s {
			return
		}
	}
	next := s
	next.seq = n.capacitySeq.Add(1)
	n.capacitySnapshot.Store(&next)
	if previous != nil && previous.fencedCPU != s.fencedCPU {
		n.startupMu.Lock()
		n.drainStartupLocked()
		n.startupMu.Unlock()
	}
}

// The planning FIFO has its own lock. Publish its three counters together so
// neither completion nor a placement read ever joins the ledger mutex queue.
type startupPressure struct {
	cpu, active int64
	waiting     int
}

func (n *NodeResources) publishStartupLocked() {
	s := startupPressure{n.startupActiveCPU, n.startupActive, len(n.startupQueue)}
	// Returning to idle must also publish a distinct version (no nil ABA).
	if previous := n.startupSnapshot.Load(); previous == nil || *previous != s {
		next := s
		n.startupSnapshot.Store(&next)
	}
}

// PlacementCapacityObservation adds source-relative age and per-open ordering to
// the same cached accounting used by admission diagnostics. Metadata is present
// only when Capacity is available; it is not an admission grant.
type PlacementCapacityObservation struct {
	Capacity                diagnostics.Capacity
	StartupCPUCapacityMilli int64 // Physical capacity less retained custody fences, before active claims.
	ResourceEpoch           string
	ResourceSequence        uint64
	SampleAgeMillis         int64
	SourceMaxAgeMillis      int64
	ActiveStartupClaims     int64
	// Background fill pending amounts do not overlap agent-scheduled starts.
	StandbyFillPendingMemoryBytes int64
	StandbyFillPendingDiskBytes   int64
	StandbyFillPendingDiskInodes  int64
}

// StartupCPUCapacityMilli reads the published hard ceiling for one start, before
// active claims. The ceiling is unknown until a positive CPU sample exists.
func (n *NodeResources) StartupCPUCapacityMilli() (int64, bool) {
	s := n.capacitySnapshot.Load()
	if s.capacity <= 0 {
		return 0, false
	}
	return s.startupBudget(0), true
}

// ObservePlacementCapacity never samples or reads SQL. Only a valid metadata
// read advances the sequence; ordinary diagnostics do not renew its ordering.
func (n *NodeResources) ObservePlacementCapacity(parent context.Context) PlacementCapacityObservation {
	s, _ := n.cachedCapacity(parent, true)
	return s
}

// ObserveCapacity reads an immutable admission snapshot without locking, sampling,
// querying the ledger, or changing authority state. TrackedResidents is unknown;
// DiagnosticSnapshot separately observes that SQL-backed count. Available budgets
// are nonnegative diagnostic values, not an admission decision or a reservation.
func (n *NodeResources) ObserveCapacity(parent context.Context) diagnostics.Capacity {
	s, _ := n.observeCapacity(parent)
	return s
}

// PhysicalMemoryObservation excludes the system reserve and in-flight startup
// forecasts, but not static resident reservations already reflected in physical use.
type PhysicalMemoryObservation struct {
	TotalAllocatableBytes int64
	AvailableBytes        int64
	ObservedAt            time.Time
}

func (n *NodeResources) physicalSnapshot(ctx context.Context) *capacitySnapshot {
	if n == nil || ctx.Err() != nil {
		return nil
	}
	s := n.capacitySnapshot.Load()
	if s == nil || s.at.IsZero() || s.frameReason != "" || time.Since(s.at) > 3*s.cadence {
		return nil
	}
	select {
	case <-n.stop:
		return nil
	default:
		return s
	}
}

// ObservePhysicalMemory reads sampled host/cgroup memory without locking or doing I/O.
func (n *NodeResources) ObservePhysicalMemory(ctx context.Context) (PhysicalMemoryObservation, bool) {
	return n.physicalSnapshot(ctx).physicalMemory()
}

func (s *capacitySnapshot) physicalMemory() (PhysicalMemoryObservation, bool) {
	if s == nil {
		return PhysicalMemoryObservation{}, false
	}
	total := s.effectivePoolLimit()
	if total <= 0 {
		return PhysicalMemoryObservation{}, false
	}
	available := max(int64(0), min(total, saturatingSub(s.effectiveHeadroom(), s.pending)))
	return PhysicalMemoryObservation{TotalAllocatableBytes: total, AvailableBytes: available, ObservedAt: s.at}, true
}

// PhysicalDiskObservation reports the backing filesystem, not the reservation pool.
type PhysicalDiskObservation struct {
	TotalBytes, AvailableBytes int64
}

// ObservePhysicalDisk returns the same cached raw counters used by disk admission.
func (n *NodeResources) ObservePhysicalDisk(ctx context.Context) (PhysicalDiskObservation, bool) {
	return n.physicalSnapshot(ctx).physicalDisk()
}

func (s *capacitySnapshot) physicalDisk() (PhysicalDiskObservation, bool) {
	if s == nil || !s.diskEnabled || !s.diskFrame.observed {
		return PhysicalDiskObservation{}, false
	}
	d := &s.diskFrame
	if d.totalBytes <= 0 || d.availBytes < 0 || d.availBytes > d.totalBytes {
		return PhysicalDiskObservation{}, false
	}
	return PhysicalDiskObservation{TotalBytes: d.totalBytes, AvailableBytes: d.availBytes}, true
}

// ObservePhysicalUsage pairs both counters with the requested capacity frame.
// The sequence orders accounting changes within a sample, including pending RAM.
// A missing or superseded frame returns zero counters and sequence.
func (n *NodeResources) ObservePhysicalUsage(ctx context.Context, at time.Time) (PhysicalMemoryObservation, PhysicalDiskObservation, uint64) {
	s := n.physicalSnapshot(ctx)
	if s == nil || !s.at.Equal(at) {
		return PhysicalMemoryObservation{}, PhysicalDiskObservation{}, 0
	}
	memory, _ := s.physicalMemory()
	disk, _ := s.physicalDisk()
	return memory, disk, s.seq
}

// observeCapacity also returns the immutable, concurrency-safe diagnostic DB handle.
func (n *NodeResources) observeCapacity(parent context.Context) (diagnostics.Capacity, *sql.DB) {
	s, db := n.cachedCapacity(parent, false)
	return s.Capacity, db
}

// cachedCapacity owns the single cached-copy, arithmetic and availability path.
// Placement's extra metadata checks do not change legacy diagnostic results.
func (n *NodeResources) cachedCapacity(parent context.Context, placement bool) (PlacementCapacityObservation, *sql.DB) {
retry:
	observation := PlacementCapacityObservation{Capacity: diagnostics.Capacity{Availability: "unavailable", ReasonCode: "resource_missing", Unsupported: []string{"disk", "io", "processes", "file_descriptors", "network"}}}
	s := &observation.Capacity
	if n == nil {
		return observation, nil
	}
	if parent.Err() != nil {
		s.ReasonCode = "request_cancelled"
		return observation, nil
	}
	raw := n.capacitySnapshot.Load()
	if raw == nil {
		return observation, nil
	}
	cached := raw.standbyAdvisory()
	cpu, memory := cached.prospectiveBudget(0)
	s.MemoryPolicy = string(cached.policy)
	s.MemoryPoolBytes = cached.pool
	s.CommittedMemoryBytes = cached.committed
	s.PendingMemoryBytes = cached.pending
	s.ClaimedCPUMilli = cached.cpu
	s.Waiting = cached.waiting
	s.ObservedAt = cached.at // Keep the same monotonic reading as AwaitStandbySample.
	s.AvailableMemoryBytes = max(int64(0), memory)
	s.AvailableCPUMilli = max(int64(0), cpu)
	s.CapacityCPUMilli = cached.capacity
	if cached.diskEnabled {
		cfg := cached.diskConfig
		availDiskB, availDiskI := prospectiveDiskBudget(&cfg, cached.diskFrame, cached.committedDiskBytes, cached.committedDiskInodes, cached.unconsumedDiskBytes, cached.unconsumedDiskInodes, 0, 0, 0, 0)
		availCacheB, availCacheI := prospectiveCacheBudget(&cfg, cached.diskFrame, cached.committedCacheBytes, cached.committedCacheInodes, cached.unconsumedDiskBytes, cached.unconsumedDiskInodes)
		if diskStateReserveLow(&cfg, cached.diskFrame) {
			availDiskB, availDiskI, availCacheB, availCacheI = 0, 0, 0, 0
		}
		s.Unsupported = []string{"io", "processes", "file_descriptors", "network"}
		s.Disk = &diagnostics.DiskCapacity{
			PoolBytes:             cfg.PoolBytes,
			CommittedBytes:        cached.committedDiskBytes,
			PendingBytes:          cached.pendingDiskBytes,
			AvailableBytes:        max(int64(0), availDiskB),
			HeadroomBytes:         cfg.HeadroomBytes,
			RecoveryReserveBytes:  cfg.RecoveryReserveBytes,
			InodePool:             cfg.InodePool,
			CommittedInodes:       cached.committedDiskInodes,
			PendingInodes:         cached.pendingDiskInodes,
			AvailableInodes:       max(int64(0), availDiskI),
			HeadroomInodes:        cfg.HeadroomInodes,
			RecoveryReserveInodes: cfg.RecoveryReserveInodes,
			MaxSandboxDiskBytes:   cfg.MaxSandboxDiskBytes,
			MaxSandboxInodes:      cfg.MaxSandboxInodes,
			PerSandboxHostInodes:  cfg.PerSandboxHostInodes,
			CacheBudgetBytes:      cfg.CacheBudgetBytes,
			CacheCommittedBytes:   cached.committedCacheBytes,
			CacheAvailableBytes:   max(int64(0), availCacheB),
			CacheBudgetInodes:     cfg.CacheBudgetInodes,
			CacheCommittedInodes:  cached.committedCacheInodes,
			CacheAvailableInodes:  max(int64(0), availCacheI),
		}
	}
	age := time.Since(cached.at)
	s.Stale = cached.at.IsZero() || age > 3*cached.cadence
	s.Availability, s.ReasonCode = "available", ""
	switch {
	case cached.at.IsZero():
		s.Availability, s.ReasonCode = "partial", "resource_missing"
	case cached.frameReason != "":
		s.Availability, s.ReasonCode = "partial", "resource_unavailable"
	case s.Stale:
		s.Availability, s.ReasonCode = "partial", "resource_stale"
	case cached.pool > cached.effectivePoolLimit():
		s.Availability, s.ReasonCode = "partial", "memory_limit_shrank"
	case cached.stateObserved && stateReserveLow(cached.stateAvailBytes, cached.stateFreeInodes, cached.stateTotalInodes):
		s.Availability, s.ReasonCode = "partial", "disk_limit_shrank"
	case cached.diskEnabled && !cached.diskFrame.observed:
		s.Availability, s.ReasonCode = "partial", "resource_unavailable"
	case cached.diskEnabled && diskLimitShrank(&cached.diskConfig, cached.diskFrame):
		s.Availability, s.ReasonCode = "partial", "disk_limit_shrank"
	}
	if cached.ledgerUnavailable {
		s.Availability, s.ReasonCode = "partial", "ledger_unavailable"
	}
	select {
	case <-n.stop:
		s.Availability, s.ReasonCode = "partial", "resource_closed"
	default:
	}
	if !placement || s.Availability != "available" {
		return observation, n.db
	}
	// Real samplers already validate their frames. These scalar checks also
	// prevent an invalid clock/denominator or overflowing subtraction from
	// becoming positive placement evidence, without latching physical errors.
	claims := cached.claims
	if cached.epoch == "" ||
		cached.cadence <= 0 || cached.cadence > time.Duration(math.MaxInt64/3) ||
		age < 0 || age == time.Duration(math.MaxInt64) ||
		cached.capacity <= 0 || cached.pool <= 0 ||
		(cached.policy != Guaranteed && cached.policy != MeasuredHeadroom) ||
		cached.freeCPU > cached.capacity || cached.cpu < 0 || cached.fencedCPU < 0 ||
		cached.freeCPU < math.MinInt64+cached.cpu ||
		cached.memory < 0 || cached.memory > cached.memoryTotal ||
		(cached.dedicatedMemoryValid && (cached.dedicatedMemoryTotal <= 0 || cached.dedicatedMemoryAvail > cached.dedicatedMemoryTotal)) ||
		cached.committed < 0 || cached.pending < 0 || cached.pending > cached.committed ||
		claims < 0 || (claims == 0) != (cached.cpu == 0) || claims > cached.cpu {
		s.Availability, s.ReasonCode = "unavailable", "resource_unavailable"
		return observation, n.db
	}
	if cached.diskEnabled {
		df := cached.diskFrame
		cfg := cached.diskConfig
		if !df.observed || df.totalBytes <= 0 || df.availBytes < 0 || df.availBytes > df.totalBytes ||
			df.totalInodes <= 0 || df.freeInodes < 0 || df.freeInodes > df.totalInodes ||
			cfg.PoolBytes <= 0 || cfg.InodePool <= 0 || cfg.CacheBudgetBytes <= 0 || cfg.CacheBudgetInodes <= 0 ||
			cached.committedDiskBytes < 0 || cached.pendingDiskBytes < 0 || cached.pendingDiskBytes > cached.committedDiskBytes ||
			cached.committedDiskInodes < 0 || cached.pendingDiskInodes < 0 || cached.pendingDiskInodes > cached.committedDiskInodes ||
			cached.committedCacheBytes < 0 || cached.committedCacheInodes < 0 ||
			cached.unconsumedDiskBytes < 0 || cached.unconsumedDiskInodes < 0 {
			s.Availability, s.ReasonCode = "unavailable", "resource_unavailable"
			return observation, n.db
		}
	}
	maxAge := 3 * cached.cadence
	if maxAge > 24*time.Hour {
		s.Availability, s.ReasonCode = "unavailable", "resource_unavailable"
		return observation, n.db
	}
	// Foreground starts keep their planning slots through reservation and
	// native startup. Only those claims overlap planning; fills add separately.
	starts := n.startupSnapshot.Load()
	if starts != nil {
		s.Waiting += starts.waiting
		claims = max(claims, saturatingAdd(starts.active, cached.standbyFillClaims))
		if extraCPU := starts.cpu - (cached.cpu - cached.standbyFillCPU); extraCPU > 0 {
			s.ClaimedCPUMilli = saturatingAdd(cached.cpu, extraCPU)
			s.AvailableCPUMilli = max(0, s.AvailableCPUMilli-extraCPU)
		}
	}
	// Ordering belongs to observations, not accounting. Saturate rather than
	// wrap on exhaustion; concurrent readers must never reuse an epoch/sequence.
	for {
		sequence := n.placementSequence.Load()
		if sequence == math.MaxUint64 {
			s.Availability, s.ReasonCode = "unavailable", "resource_unavailable"
			return observation, n.db
		}
		if n.placementSequence.CompareAndSwap(sequence, sequence+1) {
			observation.ResourceSequence = sequence + 1
			break
		}
	}
	// Both immutable publications must still be current at the sequence
	// allocation. Discard a raced sequence rather than stamp older evidence.
	if raw != n.capacitySnapshot.Load() || starts != n.startupSnapshot.Load() {
		goto retry
	}
	observation.StartupCPUCapacityMilli = cached.startupBudget(0)
	observation.ResourceEpoch = cached.epoch
	observation.SampleAgeMillis = ceilCapacityMillis(age)
	observation.SourceMaxAgeMillis = ceilCapacityMillis(maxAge)
	observation.ActiveStartupClaims = claims
	observation.StandbyFillPendingMemoryBytes = cached.standbyFillPending.memory
	observation.StandbyFillPendingDiskBytes = cached.standbyFillPending.diskBytes
	observation.StandbyFillPendingDiskInodes = cached.standbyFillPending.diskInodes
	return observation, n.db
}

func ceilCapacityMillis(value time.Duration) int64 {
	millis := int64(value / time.Millisecond)
	if value%time.Millisecond != 0 {
		millis++
	}
	return millis
}
