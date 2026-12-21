package server

import (
	"context"
	"errors"
	"math"
	"math/bits"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

type placementObservation struct {
	info             *nodeagent.PlacementInfo
	hint             nodeagent.PlacementCapacityHint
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
	templateID  string
	labels      labelScores
	tolerations []Toleration
	p2c         bool
	profile     imagespec.Profile
	storage     placementStorage
	sampled     bool
	refreshed   bool
	nodes       [placementCandidates]*executionNode
	count       int
	tried       [placementCandidates]*executionNode
	triedCount  int
}

func (d *executionRouter) beginObservation(n *executionNode) (nodeObservationState, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if (d.byID[n.config.ID] != nil && d.byID[n.config.ID] != n) || n.observationGeneration == ^uint64(0) {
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
	if p == nil || info.PolicyVersion != n.policyVersion || info.PolicyVersion != n.info.PolicyVersion || n.policyUnknown || info.MaxInstances != n.config.MaxInstances || info.MaxSnapshots != n.maxSnapshots {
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
		}
		return
	}
	n.placement.epoch = p.ResourceEpoch
	n.placement.sequence = p.ResourceSequence
	n.placement.info = p
	n.placement.hint = nodeagent.PlacementCapacityHint{}
	values := p.Capacity.Values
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
	if h.AvailableSlots < 0 || h.AvailableSlots > n.config.MaxInstances || h.CreateGateOpen != (h.AvailableSlots > 0) ||
		h.AvailableCPUMilli < 0 || h.AvailableCPUMilli > *v.CapacityCPUMilli ||
		h.AvailableMemoryBytes < 0 || h.AvailableMemoryBytes > *v.MemoryPoolBytes ||
		h.ActiveStartupClaims < 0 || h.Waiting < 0 {
		return
	}
	p.sequence, p.hint = h.ResourceSequence, *h
	p.resourceDeadline = time.Now().Add(lifetime - rtt)
	n.clearCooldownOnCapacity()
}

// Keep the full Info immutable. Local outstanding demand is a ranking signal,
// not a second reservation against these node-authoritative values.
func (p *placementObservation) headroom() (open bool, cpu, ram, waiting int64) {
	if h := &p.hint; h.ResourceSequence != 0 {
		return h.CreateGateOpen, h.AvailableCPUMilli, h.AvailableMemoryBytes, h.Waiting
	}
	g, v := p.info.CreateGate, p.info.Capacity.Values
	return g.State == "open" && g.AvailableSlots != nil && *g.AvailableSlots > 0, *v.AvailableCPUMilli, *v.AvailableMemoryBytes, *v.Waiting
}

func (n *executionNode) clearCooldownOnCapacity() {
	if n.cooldownUntil.IsZero() {
		return
	}
	open, cpu, ram, waiting := n.placement.headroom()
	v := n.placement.info.Capacity.Values
	if open && cpu >= v.StartupCPUMilliPerVCPU && ram > 0 && (v.StartupOverflowMode != "queue" || waiting < int64(*v.StartupOverflowMaxQueued)) {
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
		eligible := 0
		for i := range d.placementOwners {
			n := d.placementOwners[(d.placementNext+i)%len(d.placementOwners)]
			cooled := now.Before(n.cooldownUntil)
			if cooled && !onlyCooled {
				continue
			}
			if pass == 0 {
				if _, ok := d.capacityDemand(n, r, now); !ok {
					continue
				}
			} else {
				if !r.labels.allows(n) || !d.allowsScheduling(n, r.tolerations) {
					continue
				}
				if r.templateID != "" && n.capabilityObserved {
					if _, ok := n.templateFor(r.templateID); !ok {
						continue
					}
				}
			}
			if onlyCooled && !cooled {
				onlyCooled = false
				r.count, eligible = 0, 0
			}
			if r.p2c {
				// Reservoir sampling without replacement over every eligible
				// owner. Only the two draws need ranking or affinity lookups.
				eligible++
				if r.count < 2 {
					r.nodes[r.count] = n
					r.count++
				} else if j := p2cDraw(d.p2cDraw, eligible); j < 2 {
					r.nodes[j] = n
				}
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
	}
	if r.count > 0 && !r.p2c {
		d.placementNext = r.nodes[r.count-1].placementOrdinal + 1
	}
}

func pressureBasisPoints(used, total int64) uint64 {
	if total <= 0 || used < 0 {
		return ^uint64(0)
	}
	hi, lo := bits.Mul64(uint64(used), 10000)
	if hi >= uint64(total) {
		return ^uint64(0)
	}
	q, remainder := bits.Div64(hi, lo, uint64(total))
	if remainder != 0 {
		q++
	}
	return q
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
	effectivePressure     uint64
	startupSlots          uint64
	preferred             bool
	immediateCPU          bool
	projectedCapacityFit  bool
	projectedImmediateCPU bool
}

func (r capacityRank) rankPressure() uint64 {
	return max(r.pressure, r.effectivePressure)
}

func (d *executionRouter) capacityDemand(n *executionNode, r *capacityRequest, now time.Time) (selectionDemand, bool) {
	if d.byID[n.config.ID] != n || n.seen.IsZero() || now.Sub(n.seen) >= d.lease || slices.Contains(r.tried[:r.triedCount], n) {
		return selectionDemand{}, false
	}
	if !r.labels.allows(n) || !d.allowsScheduling(n, r.tolerations) {
		return selectionDemand{}, false
	}
	p := n.placement.info
	if p == nil || !now.Before(n.placement.resourceDeadline) || !now.Before(n.placement.envelopeDeadline) || p.CreateGate == nil || p.CreateGate.PolicyVersion == nil || *p.CreateGate.PolicyVersion != n.policyVersion {
		return selectionDemand{}, false
	}
	open, availableCPU, availableRAM, waiting := n.placement.headroom()
	if !open {
		return selectionDemand{}, false
	}
	profile := r.profile
	if r.templateID != "" {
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
	cpuAccepting := cpu <= availableCPU
	if v.StartupOverflowMode == "queue" {
		cpuAccepting = cpu <= *v.CapacityCPUMilli && waiting < int64(*v.StartupOverflowMaxQueued)
	}
	if !cpuAccepting || ram > availableRAM {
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
	if p.Storage == nil || (r.storage.Mode == "none" && !p.Storage.None) || (r.storage.Mode != "none" && (!p.Storage.Complete || !slices.Contains(p.Storage.Bindings, r.storage.BindingID))) {
		return selectionDemand{}, false
	}
	return selectionDemand{cpuMilli: cpu, memoryBytes: ram, diskBytes: diskBytes, inodes: inodes}, true
}

func (d *executionRouter) rankCapacity(n *executionNode, r *capacityRequest, now time.Time) (capacityRank, bool) {
	// Recheck the sampled owner after a refresh or a previous attempt.
	demand, ok := d.capacityDemand(n, r, now)
	if !ok {
		return capacityRank{}, false
	}
	v := n.placement.info.Capacity.Values
	cpu, ram, diskBytes, inodes := demand.cpuMilli, demand.memoryBytes, demand.diskBytes, demand.inodes
	_, availableCPU, availableRAM, waiting := n.placement.headroom()
	pressure := max(pressureBasisPoints(*v.CapacityCPUMilli-availableCPU, *v.CapacityCPUMilli), pressureBasisPoints(*v.MemoryPoolBytes-availableRAM, *v.MemoryPoolBytes))
	if dk := v.Disk; dk != nil {
		pressure = max(pressure,
			pressureBasisPoints(*dk.PoolBytes-*dk.AvailableBytes, *dk.PoolBytes),
			pressureBasisPoints(*dk.InodePool-*dk.AvailableInodes, *dk.InodePool),
		)
	}
	// Project local starts for ranking only: the observation may already
	// include their claims, so never debit them from admission budgets.
	effectivePressure := pressure
	var inFlight selectionDemand
	if n.outstanding > 0 {
		inFlight = n.outstandingDemand.saturated()
		if inFlight == (selectionDemand{}) {
			// Count-only selections have no recorded template geometry.
			count := int64(n.outstanding)
			inFlight = selectionDemand{
				cpuMilli:    saturatingMulInt64(count, cpu),
				memoryBytes: saturatingMulInt64(count, ram),
				diskBytes:   saturatingMulInt64(count, diskBytes),
				inodes:      saturatingMulInt64(count, inodes),
			}
		}
		cpuUsed := saturatingAddInt64(*v.CapacityCPUMilli-availableCPU, inFlight.cpuMilli)
		ramUsed := saturatingAddInt64(*v.MemoryPoolBytes-availableRAM, inFlight.memoryBytes)
		effectivePressure = max(pressure, pressureBasisPoints(cpuUsed, *v.CapacityCPUMilli), pressureBasisPoints(ramUsed, *v.MemoryPoolBytes))
		if dk := v.Disk; dk != nil {
			diskUsed := saturatingAddInt64(*dk.PoolBytes-*dk.AvailableBytes, inFlight.diskBytes)
			inodesUsed := saturatingAddInt64(*dk.InodePool-*dk.AvailableInodes, inFlight.inodes)
			effectivePressure = max(effectivePressure, pressureBasisPoints(diskUsed, *dk.PoolBytes), pressureBasisPoints(inodesUsed, *dk.InodePool))
		}
	}
	immediateCPU := cpu <= availableCPU
	projectedCapacityFit := inFlight.memoryBytes <= availableRAM-ram
	if dk := v.Disk; dk != nil {
		projectedCapacityFit = projectedCapacityFit &&
			inFlight.diskBytes <= *dk.AvailableBytes-diskBytes &&
			inFlight.inodes <= *dk.AvailableInodes-inodes
	}
	return capacityRank{
		node:                  n,
		cooled:                now.Before(n.cooldownUntil),
		demand:                demand,
		pressure:              pressure,
		effectivePressure:     d.nodePressure(n, effectivePressure, now),
		labelPreference:       r.labels[n],
		softTaints:            d.softTaints(n, r.tolerations),
		startupSlots:          uint64(max(1, *v.CapacityCPUMilli/max(1, cpu))),
		preferred:             pressure <= 8000 && waiting == 0 && n.outstanding < preferredLocalOutstanding,
		immediateCPU:          immediateCPU,
		projectedCapacityFit:  projectedCapacityFit,
		projectedImmediateCPU: immediateCPU && inFlight.cpuMilli <= availableCPU-cpu,
	}, true
}

func betterCapacity(a, b capacityRank) bool {
	better, tied := compareCapacity(a, b)
	return better || tied && a.node.config.ID < b.node.config.ID
}

func compareCapacityFit(a, b capacityRank) (better, tied bool) {
	if a.cooled != b.cooled {
		return !a.cooled, false
	}
	if a.labelPreference != b.labelPreference {
		return a.labelPreference > b.labelPreference, false
	}
	// Avoid queue latency first: a node that can start now beats any node that
	// would only queue, regardless of its pressure tier.
	if a.immediateCPU != b.immediateCPU {
		return a.immediateCPU, false
	}
	if a.preferred != b.preferred {
		return a.preferred, false
	}
	// Prefer nodes with projected room for non-queueable RAM/disk/inodes before
	// comparing projected CPU slots.
	if a.projectedCapacityFit != b.projectedCapacityFit {
		return a.projectedCapacityFit, false
	}
	// Prefer a whole remaining startup slot over lower fractional pressure.
	if a.projectedImmediateCPU != b.projectedImmediateCPU {
		return a.projectedImmediateCPU, false
	}
	return false, true
}

func compareCapacity(a, b capacityRank) (better, tied bool) {
	if better, tied := compareCapacityFit(a, b); !tied {
		return better, false
	}
	if ap, bp := a.rankPressure(), b.rankPressure(); ap != bp {
		return ap < bp, false
	}
	// Compare outstanding starts per slot without rounding or overflowing.
	if a.startupSlots != b.startupSlots {
		aHi, aLo := bits.Mul64(uint64(a.node.outstanding), b.startupSlots)
		bHi, bLo := bits.Mul64(uint64(b.node.outstanding), a.startupSlots)
		if aHi != bHi {
			return aHi < bHi, false
		}
		if aLo != bLo {
			return aLo < bLo, false
		}
	}
	if a.node.outstanding != b.node.outstanding {
		return a.node.outstanding < b.node.outstanding, false
	}
	return a.softTaints < b.softTaints, a.softTaints == b.softTaints
}

func (d *executionRouter) chooseCapacity(r *capacityRequest) (*executionNode, func(), error) {
	now := time.Now()
	d.expireSelections(now)
	var best capacityRank
	if r.p2c {
		best = d.chooseCapacityP2C(r, now)
	} else {
		for _, n := range r.nodes[:r.count] {
			rank, ok := d.rankCapacity(n, r, now)
			if ok && (best.node == nil || betterCapacity(rank, best)) {
				best = rank
			}
		}
	}
	if best.node == nil {
		return nil, nil, errors.New("no fresh compatible capacity-v1 execution node")
	}
	complete, err := d.trackSelectionDemand(best.node, best.demand)
	if err != nil {
		return nil, nil, err
	}
	r.tried[r.triedCount] = best.node
	r.triedCount++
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
	d.mu.Lock()
	d.sampleCapacity(r)
	node, complete, err := d.chooseCapacity(r)
	d.mu.Unlock()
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
			d.mu.Lock()
			defer d.mu.Unlock()
			return d.chooseCapacity(r)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.chooseCapacity(r)
}
