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

// These are derived, bounded views of the configured owner directory, not a new
// authority. Removal from a fit view never removes an owner from recovery.
type placementView struct {
	next uint64
	mask uint64
}

func (v *placementView) set(n *executionNode, present bool) {
	bit := uint64(1) << n.placementOrdinal
	if present {
		v.mask |= bit
	} else {
		v.mask &^= bit
	}
}

type placementObservation struct {
	info             *nodeagent.PlacementInfo
	epoch            string
	sequence         uint64
	resourceDeadline time.Time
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
	ownerMask   uint64
	nodes       [placementCandidates]*executionNode
	count       int
	tried       [placementCandidates]*executionNode
	triedCount  int
}

func (d *executionRouter) removePlacementIndexes(n *executionNode) {
	d.placementDefault.set(n, false)
	d.placementRecovery.set(n, false)
	for id, view := range d.placementTemplates {
		view.set(n, false)
		if view.mask == 0 {
			delete(d.placementTemplates, id)
		}
	}
}

func (d *executionRouter) updatePlacementIndexes(n *executionNode) {
	if d.placementProfile != "capacity-v1" {
		return
	}
	healthy := conditionsAllowScheduling(n)
	policyEligible := healthy && !n.draining && !n.policyUnknown && n.policyCustodyMatches(&n.info) && n.info.PolicyVersion == n.policyVersion
	d.placementRecovery.set(n, healthy)
	d.placementDefault.set(n, n.config.TemplateID != "" && policyEligible)
	for id, view := range d.placementTemplates {
		view.set(n, false)
		if view.mask == 0 {
			delete(d.placementTemplates, id)
		}
	}
	if !policyEligible {
		return
	}
	if d.placementTemplates == nil {
		d.placementTemplates = make(map[string]*placementView)
	}
	for _, entry := range n.templates() {
		view := d.placementTemplates[entry.TemplateID]
		if view == nil {
			view = &placementView{}
			d.placementTemplates[entry.TemplateID] = view
		}
		view.set(n, true)
	}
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
		d.updatePlacementIndexes(n)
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
	values := p.Capacity.Values
	remaining := lifetime - time.Duration(*values.SampleAgeMillis)*time.Millisecond
	rtt := finished.Sub(start.started)
	if start.started.IsZero() || rtt < 0 || rtt >= remaining {
		remaining = 0
	} else {
		remaining -= rtt
	}
	n.placement.resourceDeadline = finished.Add(remaining)
}

// The finite profile assigns one stable bit to each configured owner. Draws
// operate on set differences so repeated directory entries never consume
// another opportunity in the bounded configured-owner sample.
func (d *executionRouter) drawCapacity(r *capacityRequest, view *placementView, mask uint64, limit int) {
	mask &^= r.ownerMask
	for mask != 0 && limit > 0 && r.count < placementCandidates {
		draw := mask
		if r.labels != nil {
			// Filter before the four-owner bound. Rotate ties within the
			// highest remaining preference tier, including during recovery.
			draw = 0
			best := -1
			for left := mask; left != 0; left &= left - 1 {
				i := bits.TrailingZeros64(left)
				score, ok := r.labels[d.placementOwners[i]]
				if !ok || score < best {
					continue
				}
				if score > best {
					best, draw = score, 0
				}
				draw |= 1 << i
			}
			if draw == 0 {
				return
			}
		}
		offset := int(view.next & 63)
		ordinal := (bits.TrailingZeros64(bits.RotateLeft64(draw, -offset)) + offset) & 63
		bit := uint64(1) << ordinal
		view.next = uint64((ordinal + 1) & 63)
		mask &^= bit
		n := d.placementOwners[ordinal]
		if !d.allowsScheduling(n, r.tolerations) {
			continue
		}
		r.nodes[r.count] = n
		r.count++
		r.ownerMask |= bit
		limit--
	}
}
func (d *executionRouter) sampleCapacity(r *capacityRequest) {
	if r.sampled {
		return
	}
	r.sampled = true
	if r.templateID != "" {
		if view := d.placementTemplates[r.templateID]; view != nil && view.mask != 0 {
			d.drawCapacity(r, view, view.mask, placementCandidates)
		}
		if r.count < placementCandidates {
			recoveryMask := uint64(0)
			for mask := d.placementRecovery.mask; mask != 0; {
				ordinal := bits.TrailingZeros64(mask)
				bit := uint64(1) << ordinal
				mask &^= bit
				n := d.placementOwners[ordinal]
				if n == nil {
					continue
				}
				if !n.capabilityObserved {
					recoveryMask |= bit
				} else if _, ok := n.templateFor(r.templateID); ok {
					recoveryMask |= bit
				}
			}
			d.drawCapacity(r, &d.placementRecovery, recoveryMask, placementCandidates-r.count)
		}
		return
	}
	d.drawCapacity(r, &d.placementDefault, d.placementDefault.mask, placementCandidates)
	d.drawCapacity(r, &d.placementRecovery, d.placementRecovery.mask, placementCandidates-r.count)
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

func (d *executionRouter) rankCapacity(n *executionNode, r *capacityRequest, now time.Time) (capacityRank, bool) {
	if d.byID[n.config.ID] != n || n.draining || n.policyUnknown || !n.policyCustodyMatches(&n.info) || n.info.PolicyVersion != n.policyVersion || n.seen.IsZero() || now.Sub(n.seen) >= d.lease || slices.Contains(r.tried[:r.triedCount], n) {
		return capacityRank{}, false
	}
	// A refresh can change the owner's conditions or taints after sampling.
	if !d.allowsScheduling(n, r.tolerations) {
		return capacityRank{}, false
	}
	p := n.placement.info
	if p == nil || !now.Before(n.placement.resourceDeadline) || !now.Before(n.placement.envelopeDeadline) || p.CreateGate == nil || p.CreateGate.State != "open" || p.CreateGate.AvailableSlots == nil || *p.CreateGate.AvailableSlots <= 0 || p.CreateGate.PolicyVersion == nil || *p.CreateGate.PolicyVersion != n.policyVersion {
		return capacityRank{}, false
	}
	profile := r.profile
	if r.templateID != "" {
		if n.info.TemplateCatalog != nil && (p.Catalog == nil || p.Catalog.Availability != "available") {
			return capacityRank{}, false
		}
		tpl, ok := n.templateFor(r.templateID)
		if !ok || !tpl.Ready {
			return capacityRank{}, false
		}
		profile = tpl.Profile
	} else if n.config.TemplateID == "" || profile != d.defaultProfile {
		return capacityRank{}, false
	}
	if profile.CPUCount < 1 || profile.CPUCount > 255 || profile.MemoryMB < 128 || int64(profile.MemoryMB) > ((1<<63-1)>>20) || profile.DiskSizeMB < 1 {
		return capacityRank{}, false
	}
	v := p.Capacity.Values
	cpu := int64(profile.CPUCount) * v.StartupCPUMilliPerVCPU
	ram := worker.StartupMemoryDemand(int64(profile.MemoryMB)<<20, v.StartupMemoryPercent)
	cpuAccepting := cpu <= *v.AvailableCPUMilli
	if v.StartupOverflowMode == "queue" {
		cpuAccepting = cpu <= *v.CapacityCPUMilli && *v.Waiting < int64(*v.StartupOverflowMaxQueued)
	}
	if !cpuAccepting || ram > *v.AvailableMemoryBytes {
		return capacityRank{}, false
	}
	var diskBytes, inodes int64
	if dk := v.Disk; dk != nil {
		diskBytes = worker.SandboxDiskDemand(profile.DiskSizeMB)
		inodes = *dk.PerSandboxHostInodes
		if diskBytes <= 0 || diskBytes > *dk.MaxSandboxDiskBytes || diskBytes > *dk.AvailableBytes || inodes > *dk.AvailableInodes {
			return capacityRank{}, false
		}
	}
	if p.Storage == nil || (r.storage.Mode == "none" && !p.Storage.None) || (r.storage.Mode != "none" && (!p.Storage.Complete || !slices.Contains(p.Storage.Bindings, r.storage.BindingID))) {
		return capacityRank{}, false
	}
	pressure := max(pressureBasisPoints(*v.CapacityCPUMilli-*v.AvailableCPUMilli, *v.CapacityCPUMilli), pressureBasisPoints(*v.MemoryPoolBytes-*v.AvailableMemoryBytes, *v.MemoryPoolBytes))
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
		cpuUsed := saturatingAddInt64(*v.CapacityCPUMilli-*v.AvailableCPUMilli, inFlight.cpuMilli)
		ramUsed := saturatingAddInt64(*v.MemoryPoolBytes-*v.AvailableMemoryBytes, inFlight.memoryBytes)
		effectivePressure = max(pressure, pressureBasisPoints(cpuUsed, *v.CapacityCPUMilli), pressureBasisPoints(ramUsed, *v.MemoryPoolBytes))
		if dk := v.Disk; dk != nil {
			diskUsed := saturatingAddInt64(*dk.PoolBytes-*dk.AvailableBytes, inFlight.diskBytes)
			inodesUsed := saturatingAddInt64(*dk.InodePool-*dk.AvailableInodes, inFlight.inodes)
			effectivePressure = max(effectivePressure, pressureBasisPoints(diskUsed, *dk.PoolBytes), pressureBasisPoints(inodesUsed, *dk.InodePool))
		}
	}
	immediateCPU := cpu <= *v.AvailableCPUMilli
	projectedCapacityFit := inFlight.memoryBytes <= *v.AvailableMemoryBytes-ram
	if dk := v.Disk; dk != nil {
		projectedCapacityFit = projectedCapacityFit &&
			inFlight.diskBytes <= *dk.AvailableBytes-diskBytes &&
			inFlight.inodes <= *dk.AvailableInodes-inodes
	}
	return capacityRank{
		node:                  n,
		demand:                selectionDemand{cpuMilli: cpu, memoryBytes: ram, diskBytes: diskBytes, inodes: inodes},
		pressure:              pressure,
		effectivePressure:     d.nodePressure(n, effectivePressure, now),
		labelPreference:       r.labels[n],
		softTaints:            d.softTaints(n, r.tolerations),
		startupSlots:          uint64(max(1, *v.CapacityCPUMilli/max(1, cpu))),
		preferred:             pressure <= 8000 && *v.Waiting == 0 && n.outstanding < preferredLocalOutstanding,
		immediateCPU:          immediateCPU,
		projectedCapacityFit:  projectedCapacityFit,
		projectedImmediateCPU: immediateCPU && inFlight.cpuMilli <= *v.AvailableCPUMilli-cpu,
	}, true
}

func betterCapacity(a, b capacityRank) bool {
	better, tied := compareCapacity(a, b)
	return better || tied && a.node.config.ID < b.node.config.ID
}

// Compare all placement criteria before the final node-ID or P2C tie-break.
func compareCapacity(a, b capacityRank) (better, tied bool) {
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
	// Refresh only the existing four-owner sample, never select a new owner. Each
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
