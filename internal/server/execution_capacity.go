package server

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"math/bits"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/worker"
)

type placementObservation struct {
	info             *nodeagent.PlacementInfo
	gateMaxInstances int // Effective limit from Info; hints only carry available slots.
	hint             nodeagent.PlacementCapacityHint
	hintCPUCapacity  int64
	epoch            string
	sequence         uint64
	resourceDeadline time.Time
	diskDeadline     time.Time
	envelopeDeadline time.Time
}
type placementStorage struct {
	Mode      string
	BindingID string
}

type capacityRequest struct {
	requiresPlaceholderSubstitutions bool
	templateID                       string
	labels                           labelScores
	tolerations                      []Toleration
	p2c                              bool
	async                            bool
	asyncToken                       uint64
	profile                          imagespec.Profile
	syncProfile                      bool // use pinned build geometry before the node has a catalog entry
	storage                          placementStorage
	sampled                          bool
	refreshed                        bool
	nodes                            [placementCandidates]*executionNode
	count                            int
	tried                            [placementCandidates]*executionNode
	triedCount                       int
}

func (d *executionRouter) beginObservation(n *executionNode) (nodeObservationState, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	current := d.byID[n.config.ID]
	if current != nil && (current != n || n.fenced(d.nodeFailover)) || n.observationGeneration == ^uint64(0) {
		return nodeObservationState{}, false
	}
	n.observationGeneration++
	return nodeObservationState{seen: n.seen, capabilityObserved: n.capabilityObserved, generation: n.observationGeneration, started: time.Now()}, true
}
func (d *executionRouter) observationFailed(n *executionNode, start nodeObservationState) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byID[n.config.ID] == n && n.observationGeneration == start.generation {
		n.placement.info = nil
		n.templateCatchup.disconnected = true
	}
}

// A repeated resource sequence may update the independently bounded gate, but
// cannot renew the resource deadline. UTC timestamps never enter this arithmetic.
func (d *executionRouter) acceptPlacement(n *executionNode, info nodeagent.NodeInfo, start nodeObservationState, finished time.Time) {
	if start.generation != n.observationGeneration {
		return
	}
	p := info.Placement
	// Every ingest validates the complete typed Info before reaching this merge.
	if p == nil || info.PolicyVersion != n.policyVersion || info.PolicyVersion != n.info.PolicyVersion || n.policyUnknown || info.DurableMaxInstances() != n.config.MaxInstances || info.MaxSnapshots != n.maxSnapshots {
		n.placement.info = nil
		return
	}
	lifetime := min(10*time.Second, d.lease)
	n.placement.envelopeDeadline = start.started.Add(lifetime)
	if p.Capacity == nil || p.Capacity.Availability != "available" || p.Capacity.Values == nil {
		n.placement.info = nil
		return
	}
	if p.ResourceEpoch == n.placement.epoch && p.ResourceSequence <= n.placement.sequence {
		// Keep the original immutable resource values; only independent groups change.
		if n.placement.info != nil {
			combined := *p
			combined.Capacity = n.placement.info.Capacity
			combined.ResourceEpoch = n.placement.epoch
			combined.ResourceSequence = n.placement.sequence
			n.placement.info = &combined
			n.placement.gateMaxInstances = info.MaxInstances
		}
		return
	}
	n.placement.epoch = p.ResourceEpoch
	n.placement.sequence = p.ResourceSequence
	n.placement.info = p
	n.placement.gateMaxInstances = info.MaxInstances
	n.placement.hint = nodeagent.PlacementCapacityHint{}
	values := p.Capacity.Values
	n.observeWaiting(*values.Waiting)
	remaining := lifetime - time.Duration(*values.SampleAgeMillis)*time.Millisecond
	rtt := finished.Sub(start.started)
	if start.started.IsZero() || rtt < 0 || rtt >= remaining {
		remaining = 0
	} else {
		remaining -= rtt
	}
	n.placement.resourceDeadline = finished.Add(remaining)
	n.placement.diskDeadline = n.placement.resourceDeadline
	if remaining > 0 {
		n.clearCooldownOnCapacity()
	}
}

// A command can supersede volatile headroom, never renew the owner lease,
// catalog, storage, disk or policy envelope, or revive invalidated evidence.
func (d *executionRouter) acceptPlacementHint(n *executionNode, h *nodeagent.PlacementCapacityHint, rtt time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := &n.placement
	lifetime := min(10*time.Second, d.lease)
	if h == nil || d.byID[n.config.ID] != n || p.info == nil || n.policyUnknown ||
		h.PolicyVersion != n.policyVersion || h.PolicyVersion != n.info.PolicyVersion ||
		h.ResourceEpoch != p.epoch || h.ResourceSequence <= p.sequence || rtt < 0 || rtt >= lifetime {
		return
	}
	v := p.info.Capacity.Values
	cpuCapacity := *v.CapacityCPUMilli
	if h.CapacityCPUMilli != nil {
		cpuCapacity = *h.CapacityCPUMilli
	} else if p.hint.ResourceSequence != 0 {
		// An omitted ceiling cannot supersede the last explicit one.
		cpuCapacity = p.hintCPUCapacity
	}
	if h.AvailableSlots < 0 || h.AvailableSlots > n.config.MaxInstances || h.CreateGateOpen != (h.AvailableSlots > 0) ||
		cpuCapacity < 0 || h.AvailableCPUMilli < 0 || h.AvailableCPUMilli > cpuCapacity ||
		h.AvailableMemoryBytes < 0 || h.AvailableMemoryBytes > *v.MemoryPoolBytes ||
		h.ActiveStartupClaims < 0 || h.Waiting < 0 {
		return
	}
	p.sequence, p.hint = h.ResourceSequence, *h
	p.hintCPUCapacity, p.hint.CapacityCPUMilli = cpuCapacity, nil
	p.resourceDeadline = time.Now().Add(lifetime - rtt)
	n.observeWaiting(h.Waiting)
	n.clearCooldownOnCapacity()
}

// Only growth beyond the queue that predates this burst can reflect local RPCs.
func (n *executionNode) observeWaiting(waiting int64) {
	if n.asyncOutstanding == 0 || waiting < n.waitingBaseline {
		n.waitingBaseline = waiting
	}
}

type capacityHeadroom struct {
	open, hasSlots            bool
	slots                     int
	cpuCapacity               int64
	cpu, ram, active, waiting int64
}

// Keep the full Info immutable. Local outstanding demand is a ranking signal,
// not a second reservation against these node-authoritative values.
func (p *placementObservation) headroom() capacityHeadroom {
	if h := &p.hint; h.ResourceSequence != 0 {
		return capacityHeadroom{
			open: h.CreateGateOpen, hasSlots: true, slots: h.AvailableSlots, cpuCapacity: p.hintCPUCapacity,
			cpu: h.AvailableCPUMilli, ram: h.AvailableMemoryBytes, active: h.ActiveStartupClaims, waiting: h.Waiting,
		}
	}
	g, v := p.info.CreateGate, p.info.Capacity.Values
	h := capacityHeadroom{cpuCapacity: *v.CapacityCPUMilli, cpu: *v.AvailableCPUMilli, ram: *v.AvailableMemoryBytes, active: *v.ActiveStartupClaims, waiting: *v.Waiting}
	if g.AvailableSlots != nil {
		h.slots, h.hasSlots = *g.AvailableSlots, true
		h.open = g.State == "open" && h.slots > 0
	}
	return h
}

func (n *executionNode) clearCooldownOnCapacity() {
	if n.cooldownUntil.IsZero() {
		return
	}
	h := n.placement.headroom()
	v := n.placement.info.Capacity.Values
	if h.open && h.cpu >= v.StartupCPUMilliPerVCPU && h.ram > 0 && (v.StartupOverflowMode != "queue" || h.waiting < int64(*v.StartupOverflowMaxQueued)) {
		n.cooldownUntil = time.Time{}
	}
}

// Bound scoring and retries, not the search for a fit. Only when no fresh
// owner fits do we draw a separate, bounded sample for a demand refresh.
func (d *executionRouter) sampleCapacity(r *capacityRequest) {
	if r.sampled {
		return
	}
	r.sampled = true
	now := time.Now()
	for pass := 0; pass < 2 && r.count == 0; pass++ {
		onlyCooled := true
		var pair weightedP2CPair
		for i := range d.placementOwners {
			n := d.placementOwners[(d.placementNext+i)%len(d.placementOwners)]
			cooled := now.Before(n.cooldownUntil)
			if cooled && !onlyCooled {
				continue
			}
			weight := uint64(1) // A refresh draw has no trustworthy capacity to weight.
			if pass == 0 {
				demand, ok := d.capacityDemand(n, r, now)
				if !ok {
					continue
				}
				if r.p2c {
					weight = n.placement.headroom().startupSlots(demand.cpuMilli)
				}
			} else {
				if r.requiresPlaceholderSubstitutions && n.capabilityObserved && !n.info.DynamicPlaceholderSubstitutions ||
					!r.labels.allows(n) || !d.allowsScheduling(n, r.tolerations) {
					continue
				}
				if r.syncProfile {
					if _, ok := n.service.(nodeagent.TemplateSyncService); !ok {
						continue
					}
				} else if r.templateID != "" && n.capabilityObserved {
					if _, ok := n.templateFor(r.templateID); !ok {
						continue
					}
				}
			}
			if onlyCooled && !cooled {
				onlyCooled = false
				r.count = 0
				pair = weightedP2CPair{}
			}
			if r.p2c {
				pair.add(n, weight, d.p2cDraw)
				continue
			}
			// Keep the top four label preferences, rotating equal scores.
			pos := r.count
			if r.labels != nil {
				for pos > 0 && r.labels[n] > r.labels[r.nodes[pos-1]] {
					pos--
				}
			}
			if pos == placementCandidates {
				continue
			}
			r.count = min(r.count+1, placementCandidates)
			copy(r.nodes[pos+1:r.count], r.nodes[pos:r.count-1])
			r.nodes[pos] = n
			if !onlyCooled && r.count == placementCandidates && r.labels == nil {
				break
			}
		}
		if r.p2c {
			r.count = copy(r.nodes[:], pair.nodes[:pair.count])
		}
	}
	if r.count > 0 && !r.p2c {
		d.placementNext = r.nodes[r.count-1].placementOrdinal + 1
	}
}

func pressureBasisPoints(used, total int64) uint64 {
	if total <= 0 || used < 0 {
		return math.MaxUint64
	}
	return ratioBasisPoints(uint64(used), uint64(total))
}

func ratioBasisPoints(used, total uint64) uint64 {
	hi, lo := bits.Mul64(used, burstFullScaleBps)
	if hi >= total {
		return math.MaxUint64 - 1 // Preserve the invalid-usage sentinel.
	}
	q, remainder := bits.Div64(hi, lo, total)
	if remainder != 0 && q < math.MaxUint64-1 {
		q++
	}
	return min(q, math.MaxUint64-1)
}

func saturatingMulInt64(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

func saturatingAddInt64(a, b int64) int64 {
	// Preserve negative observed usage so pressureBasisPoints rejects it.
	if a < 0 || b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

type capacityRank struct {
	node                  *executionNode
	cooled                bool
	labelPreference       int
	softTaints            int
	demand                selectionDemand
	pressure              uint64
	projectedPressure     uint64
	burstPenalty          uint64
	startup               startupLoad
	preferred             bool
	immediateCPU          bool
	projectedSlotFit      bool
	projectedCapacityFit  bool
	projectedImmediateCPU bool
}

func (r capacityRank) rankPressure() uint64 {
	return ComposeBps(r.startup.pressure(r.projectedPressure), r.burstPenalty)
}

func (h capacityHeadroom) startupSlots(cpuMilli int64) uint64 {
	return uint64(h.cpuCapacity / cpuMilli)
}

func (d *executionRouter) capacityDemand(n *executionNode, r *capacityRequest, now time.Time) (selectionDemand, bool) {
	if d.byID[n.config.ID] != n || n.seen.IsZero() || now.Sub(n.seen) >= d.lease || slices.Contains(r.tried[:r.triedCount], n) {
		return selectionDemand{}, false
	}
	if r.requiresPlaceholderSubstitutions && !n.supportsPlaceholderSubstitutions() ||
		!r.labels.allows(n) || !d.allowsScheduling(n, r.tolerations) {
		return selectionDemand{}, false
	}
	p := n.placement.info
	if p == nil || !now.Before(n.placement.resourceDeadline) || !now.Before(n.placement.envelopeDeadline) || p.CreateGate == nil || p.CreateGate.PolicyVersion == nil || *p.CreateGate.PolicyVersion != n.policyVersion {
		return selectionDemand{}, false
	}
	h := n.placement.headroom()
	if !h.open {
		return selectionDemand{}, false
	}
	profile := r.profile
	if r.syncProfile {
		if _, ok := n.service.(nodeagent.TemplateSyncService); !ok {
			return selectionDemand{}, false
		}
	} else if r.templateID != "" {
		if n.info.TemplateCatalog != nil && (p.Catalog == nil || p.Catalog.Availability != "available") {
			return selectionDemand{}, false
		}
		tpl, ok := n.templateFor(r.templateID)
		if !ok || !tpl.Ready {
			return selectionDemand{}, false
		}
		profile = tpl.Profile
	} else if n.config.TemplateID == "" || profile != d.defaultProfile {
		return selectionDemand{}, false
	}
	if profile.CPUCount < 1 || profile.CPUCount > 255 || profile.MemoryMB < 128 || int64(profile.MemoryMB) > ((1<<63-1)>>20) || profile.DiskSizeMB < 1 {
		return selectionDemand{}, false
	}
	v := p.Capacity.Values
	// Until a hint arrives, resourceDeadline already bounds the full sample.
	if n.placement.hint.ResourceSequence != 0 && (v.Disk != nil || r.storage.Mode != "none") && !now.Before(n.placement.diskDeadline) {
		return selectionDemand{}, false
	}
	cpu := int64(profile.CPUCount) * v.StartupCPUMilliPerVCPU
	ram := worker.StartupMemoryDemand(int64(profile.MemoryMB)<<20, v.StartupMemoryPercent)
	cpuAccepting := cpu <= h.cpu
	if v.StartupOverflowMode == "queue" {
		cpuAccepting = cpu <= h.cpuCapacity && h.waiting < int64(*v.StartupOverflowMaxQueued)
	}
	if !cpuAccepting || ram > h.ram {
		return selectionDemand{}, false
	}
	var diskBytes, inodes int64
	if dk := v.Disk; dk != nil {
		diskBytes = worker.SandboxDiskDemand(profile.DiskSizeMB)
		inodes = *dk.PerSandboxHostInodes
		if diskBytes <= 0 || diskBytes > *dk.MaxSandboxDiskBytes || diskBytes > *dk.AvailableBytes || inodes > *dk.AvailableInodes {
			return selectionDemand{}, false
		}
	}
	if p.Storage == nil || (r.storage.Mode == "none" && !p.Storage.None) || (r.storage.Mode != "none" && !(r.syncProfile && r.storage.Mode == "") && (!p.Storage.Complete || !slices.Contains(p.Storage.Bindings, r.storage.BindingID))) {
		return selectionDemand{}, false
	}
	return selectionDemand{cpuMilli: cpu, memoryBytes: ram, diskBytes: diskBytes, inodes: inodes}, true
}

// With counts but no claim identities, use the average local demand for the
// unobserved fraction of a mixed-template burst. These are only ranking hints.
func unreflectedDemand(total, local, active int64) int64 {
	remaining := local - min(local, active)
	if remaining == local {
		return total
	}
	if remaining == 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(total), uint64(remaining))
	q, remainder := bits.Div64(hi, lo, uint64(local))
	if remainder != 0 {
		q++
	}
	return int64(q)
}

func (s *selectionDemandTotals) projectDemand(demand selectionDemand, local, reflected, diskActive int64) selectionDemand {
	if local == 0 {
		return selectionDemand{}
	}
	inFlight := s.saturated()
	if inFlight == (selectionDemand{}) {
		// Count-only selections have no recorded template geometry.
		return selectionDemand{
			cpuMilli:    saturatingMulInt64(local-reflected, demand.cpuMilli),
			memoryBytes: saturatingMulInt64(local-reflected, demand.memoryBytes),
			diskBytes:   saturatingMulInt64(local-min(local, diskActive), demand.diskBytes),
			inodes:      saturatingMulInt64(local-min(local, diskActive), demand.inodes),
		}
	}
	return selectionDemand{
		cpuMilli:    unreflectedDemand(inFlight.cpuMilli, local, reflected),
		memoryBytes: unreflectedDemand(inFlight.memoryBytes, local, reflected),
		diskBytes:   unreflectedDemand(inFlight.diskBytes, local, diskActive),
		inodes:      unreflectedDemand(inFlight.inodes, local, diskActive),
	}
}

func (d *executionRouter) rankCapacity(n *executionNode, r *capacityRequest, now time.Time) (capacityRank, bool) {
	// Recheck the sampled owner after a refresh or a previous attempt.
	demand, ok := d.capacityDemand(n, r, now)
	if !ok {
		return capacityRank{}, false
	}
	v := n.placement.info.Capacity.Values
	cpu, ram, diskBytes, inodes := demand.cpuMilli, demand.memoryBytes, demand.diskBytes, demand.inodes
	h := n.placement.headroom()
	cpuUsed, ramUsed := h.cpuCapacity-h.cpu, *v.MemoryPoolBytes-h.ram
	pressure := max(pressureBasisPoints(cpuUsed, h.cpuCapacity), pressureBasisPoints(ramUsed, *v.MemoryPoolBytes))
	if dk := v.Disk; dk != nil {
		pressure = max(pressure,
			pressureBasisPoints(*dk.PoolBytes-*dk.AvailableBytes, *dk.PoolBytes),
			pressureBasisPoints(*dk.InodePool-*dk.AvailableInodes, *dk.InodePool),
		)
	}
	// Like active claims, new waiters may include other controllers' work.
	// Bound each ranking hint by its local class; neither is a shared reservation.
	syncOutstanding := int64(max(0, n.outstanding-n.asyncOutstanding))
	asyncOutstanding := int64(n.asyncOutstanding)
	reflectedSync := min(syncOutstanding, h.active)
	newlyReflectedWaiting := min(asyncOutstanding, max(int64(0), h.waiting-n.waitingBaseline))
	// Only sync demand can overlap the full Info's disk and inode claims.
	inFlight := n.outstandingDemand.projectDemand(demand, syncOutstanding, reflectedSync, *v.ActiveStartupClaims)
	if asyncOutstanding != 0 {
		async := n.asyncOutstandingDemand.projectDemand(demand, asyncOutstanding, newlyReflectedWaiting, 0)
		inFlight.cpuMilli = saturatingAddInt64(inFlight.cpuMilli, async.cpuMilli)
		inFlight.memoryBytes = saturatingAddInt64(inFlight.memoryBytes, async.memoryBytes)
		inFlight.diskBytes = saturatingAddInt64(inFlight.diskBytes, async.diskBytes)
		inFlight.inodes = saturatingAddInt64(inFlight.inodes, async.inodes)
	}
	projectedPressure := pressure
	if inFlight != (selectionDemand{}) {
		cpuUsed = saturatingAddInt64(cpuUsed, inFlight.cpuMilli)
		ramUsed = saturatingAddInt64(ramUsed, inFlight.memoryBytes)
		projectedPressure = max(pressure, pressureBasisPoints(cpuUsed, h.cpuCapacity), pressureBasisPoints(ramUsed, *v.MemoryPoolBytes))
		if dk := v.Disk; dk != nil {
			diskUsed := saturatingAddInt64(*dk.PoolBytes-*dk.AvailableBytes, inFlight.diskBytes)
			inodesUsed := saturatingAddInt64(*dk.InodePool-*dk.AvailableInodes, inFlight.inodes)
			projectedPressure = max(projectedPressure, pressureBasisPoints(diskUsed, *dk.PoolBytes), pressureBasisPoints(inodesUsed, *dk.InodePool))
		}
	}
	unreflectedSync := max(int64(0), syncOutstanding-reflectedSync)
	unreflectedAsync := max(int64(0), asyncOutstanding-newlyReflectedWaiting)
	unreflectedSlots := saturatingAddInt64(unreflectedSync, unreflectedAsync)
	projectedQueueFit := true
	if v.StartupOverflowMode == "queue" && v.StartupOverflowMaxQueued != nil {
		// Async admission always queues; sync starts use idle CPU first.
		immSlots := max(int64(0), h.cpu/cpu)
		remainingQueue := max(int64(0), int64(*v.StartupOverflowMaxQueued)-h.waiting)
		syncQueued := max(int64(0), unreflectedSync-immSlots)
		projectedQueued := saturatingAddInt64(unreflectedAsync, syncQueued)
		projectedQueueFit = projectedQueued < remainingQueue || !r.async && unreflectedSync < immSlots
	}
	projectedSlotFit := (!h.hasSlots || unreflectedSlots < int64(h.slots)) && projectedQueueFit
	immediateCPU := cpu <= h.cpu
	projectedCapacityFit := inFlight.memoryBytes <= h.ram-ram
	if dk := v.Disk; dk != nil {
		projectedCapacityFit = projectedCapacityFit &&
			inFlight.diskBytes <= *dk.AvailableBytes-diskBytes &&
			inFlight.inodes <= *dk.AvailableInodes-inodes
	}
	syncAndActive := max(h.active, syncOutstanding)
	active := saturatingAddInt64(syncAndActive, unreflectedAsync)
	startupInFlight := saturatingAddInt64(active, saturatingAddInt64(1, h.waiting))
	var burstPenalty uint64
	if tracker := d.nodeBurst(n); tracker != nil {
		burstPenalty = tracker.BurstPenaltyBps(n.config.ID, now)
	}
	return capacityRank{
		node:                  n,
		cooled:                now.Before(n.cooldownUntil),
		demand:                demand,
		pressure:              pressure,
		projectedPressure:     projectedPressure,
		burstPenalty:          burstPenalty,
		labelPreference:       r.labels[n],
		softTaints:            d.softTaints(n, r.tolerations),
		startup:               startupLoad{inFlight: uint64(startupInFlight), slots: h.startupSlots(cpu)},
		preferred:             pressure <= 8000 && h.waiting == 0 && active == 0,
		immediateCPU:          immediateCPU,
		projectedSlotFit:      projectedSlotFit,
		projectedCapacityFit:  projectedCapacityFit,
		projectedImmediateCPU: immediateCPU && inFlight.cpuMilli <= h.cpu-cpu,
	}, true
}

func betterCapacity(a, b capacityRank) bool {
	better, tied := compareCapacity(a, b)
	return better || tied && a.node.config.ID < b.node.config.ID
}

func compareCapacityFit(a, b capacityRank) (better bool, branch string) {
	if a.cooled != b.cooled {
		return !a.cooled, "cooldown"
	}
	if a.labelPreference != b.labelPreference {
		return a.labelPreference > b.labelPreference, "labelPreference"
	}
	// Local projections order eligible owners; only the node can refuse a create.
	if a.projectedSlotFit != b.projectedSlotFit {
		return a.projectedSlotFit, "projectedSlotFit"
	}
	if a.projectedCapacityFit != b.projectedCapacityFit {
		return a.projectedCapacityFit, "projectedCapacityFit"
	}
	// Prefer a whole remaining startup slot over lower fractional pressure.
	if a.projectedImmediateCPU != b.projectedImmediateCPU {
		return a.projectedImmediateCPU, "projectedImmediateCPU"
	}
	if a.preferred != b.preferred {
		return a.preferred, "preferred"
	}
	return false, ""
}

func compareCapacity(a, b capacityRank) (better, tied bool) {
	if better, branch := compareCapacityFit(a, b); branch != "" {
		return better, false
	}
	if ap, bp := a.rankPressure(), b.rankPressure(); ap != bp {
		return ap < bp, false
	}
	if order := a.startup.compare(b.startup); order != 0 {
		return order < 0, false
	}
	if a.startup.inFlight != b.startup.inFlight {
		return a.startup.inFlight < b.startup.inFlight, false
	}
	return a.softTaints < b.softTaints, a.softTaints == b.softTaints
}

// Snapshot the comparison before tracking the winner. Never retain a node
// pointer or run a log handler while holding the placement lock.
type p2cEvidence struct {
	node                                                     string
	slots                                                    uint64
	availableCPU, active, waiting                            int64
	syncOutstanding, asyncOutstanding                        int
	projectedPressure, startupBps, burstPenalty, gateSlotBps uint64
	hasGateSlotBps                                           bool
}

type p2cTrace struct {
	winner, runnerUp p2cEvidence
	branch           string
}

func (r capacityRank) evidence() p2cEvidence {
	n := r.node
	h := n.placement.headroom()
	e := p2cEvidence{
		node: n.config.ID, slots: r.startup.slots, availableCPU: h.cpu, active: h.active, waiting: h.waiting,
		syncOutstanding: max(0, n.outstanding-n.asyncOutstanding), asyncOutstanding: n.asyncOutstanding,
		projectedPressure: r.projectedPressure, startupBps: r.startup.pressure(0), burstPenalty: r.burstPenalty,
	}
	// A newer hint can outpace the effective limit in the last full observation.
	if maxInst := n.placement.gateMaxInstances; h.slots <= maxInst {
		e.gateSlotBps = pressureBasisPoints(int64(maxInst-h.slots), int64(maxInst))
		e.hasGateSlotBps = true
	}
	return e
}

func (e p2cEvidence) group(name string) slog.Attr {
	var gate slog.Attr
	if e.hasGateSlotBps {
		gate = slog.Uint64("gateSlotBps", e.gateSlotBps)
	}
	return slog.Group(name, "node", e.node, "slots", e.slots, "availableCPU", e.availableCPU,
		"active", e.active, "waiting", e.waiting, "syncOutstanding", e.syncOutstanding, "asyncOutstanding", e.asyncOutstanding,
		"projectedPressure", e.projectedPressure, "startupBps", e.startupBps, "burstPenalty", e.burstPenalty, gate)
}

func (d *executionRouter) chooseCapacity(ctx context.Context, r *capacityRequest) (*executionNode, func(), error) {
	trace := r.p2c && phasetrace.FromContext(ctx).RetainsBreakdown() && slog.Default().Enabled(ctx, slog.LevelInfo)
	d.mu.Lock()
	d.sampleCapacity(r)
	now := time.Now()
	d.expireSelections(now)
	var best capacityRank
	var sample *p2cTrace
	if r.p2c {
		best, sample = d.chooseCapacityP2C(r, now, trace)
	} else {
		for _, n := range r.nodes[:r.count] {
			rank, ok := d.rankCapacity(n, r, now)
			if ok && (best.node == nil || betterCapacity(rank, best)) {
				best = rank
			}
		}
	}
	if best.node == nil {
		d.mu.Unlock()
		return nil, nil, errors.New("no fresh compatible capacity-v1 execution node")
	}
	complete, err := d.trackSelectionDemand(best.node, best.demand, r)
	d.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	r.tried[r.triedCount] = best.node
	r.triedCount++
	if sample != nil {
		slog.InfoContext(ctx, "P2C placement", "winningBranch", sample.branch, sample.winner.group("winner"), sample.runnerUp.group("runnerUp"))
	}
	return best.node, complete, nil
}

func (d *executionRouter) refreshNode(ctx context.Context, n *executionNode, cluster string, admission bool) (nodeagent.NodeInfo, bool, error) {
	if ctx.Err() != nil {
		return nodeagent.NodeInfo{}, false, ctx.Err()
	}
	d.mu.Lock()
	if d.closed || (d.byID[n.config.ID] != nil && d.byID[n.config.ID] != n) {
		d.mu.Unlock()
		return nodeagent.NodeInfo{}, false, errors.New("owner observation unavailable")
	}
	if flight := n.refreshFlight; flight != nil && flight.admission == admission {
		d.mu.Unlock()
		select {
		case <-flight.done:
			return flight.info, flight.recorded, flight.err
		case <-ctx.Done():
			return nodeagent.NodeInfo{}, false, ctx.Err()
		}
	}
	if n.observationGeneration == ^uint64(0) {
		d.mu.Unlock()
		return nodeagent.NodeInfo{}, false, errors.New("owner observation unavailable")
	}
	n.observationGeneration++
	start := nodeObservationState{seen: n.seen, capabilityObserved: n.capabilityObserved, generation: n.observationGeneration, started: time.Now()}
	flight := &nodeRefreshFlight{done: make(chan struct{}), admission: admission}
	n.refreshFlight = flight
	service := n.service
	closeCh := d.closeCh
	if cluster == "" {
		cluster = d.cluster
	}
	d.mu.Unlock()

	go func() {
		flightCtx, cancel := context.WithTimeout(context.Background(), observationTimeout)
		defer cancel()
		if closeCh != nil {
			go func() {
				select {
				case <-closeCh:
					cancel()
				case <-flightCtx.Done():
				}
			}()
		}
		type infoResult struct {
			info nodeagent.NodeInfo
			err  error
		}
		resCh := make(chan infoResult, 1)
		go func() {
			info, err := service.Info(flightCtx)
			resCh <- infoResult{info: info, err: err}
		}()
		var info nodeagent.NodeInfo
		var err error
		select {
		case r := <-resCh:
			info, err = r.info, r.err
		case <-flightCtx.Done():
			err = flightCtx.Err()
		}
		recorded := false
		if err != nil {
			d.observationFailed(n, start)
		} else if admission {
			recorded = d.refreshAdmissionObserved(n, info, start)
		} else {
			recorded = d.recordObservation(n, info, cluster, start)
		}
		flight.info, flight.recorded, flight.err = info, recorded, err
		d.mu.Lock()
		if n.refreshFlight == flight {
			n.refreshFlight = nil
		}
		d.mu.Unlock()
		close(flight.done)
	}()

	select {
	case <-flight.done:
		return flight.info, flight.recorded, flight.err
	case <-ctx.Done():
		return nodeagent.NodeInfo{}, false, ctx.Err()
	}
}

func (d *executionRouter) capacityCandidate(ctx context.Context, r *capacityRequest) (*executionNode, func(), error) {
	node, complete, err := d.chooseCapacity(ctx, r)
	if err == nil {
		return node, complete, nil
	}
	if r.triedCount >= r.count || r.refreshed || ctx.Err() != nil {
		return nil, nil, err
	}
	r.refreshed = true
	// Refresh only the existing bounded sample, never select a new owner. Each
	// owner has at most one coalesced in-flight observation so concurrent creates
	// share the fresh snapshot instead of invalidating each other's generations.
	probeCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	done := make(chan struct{}, placementCandidates)
	count := 0
	for _, n := range r.nodes[:r.count] {
		if slices.Contains(r.tried[:r.triedCount], n) {
			continue
		}
		count++
		go func(n *executionNode) {
			_, _, _ = d.refreshNode(probeCtx, n, d.cluster, false)
			done <- struct{}{}
		}(n)
	}
	for range count {
		select {
		case <-done:
		case <-probeCtx.Done():
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return d.chooseCapacity(ctx, r)
		}
	}
	return d.chooseCapacity(ctx, r)
}
