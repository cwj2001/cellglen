package server

import (
	"context"
	"errors"
	"math"
	"math/bits"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const (
	selectionHintLifetime = 2 * time.Minute
	maxSelectionHints     = 4096
	selectionExpiryBatch  = 32
)

// A nil map leaves placement untouched. Compute scores once per request,
// before either placement profile samples owners or retries a refusal.
type labelScores map[*executionNode]int

func (s *sandboxGateway) placementLabels(templateID string, selector *LabelSelector, ports []int, tcp []uint16, async bool, sharedDirs []firecracker.SharedDirMountSpec) (labelScores, error) {
	if selector == nil && len(ports) == 0 && len(tcp) == 0 && len(sharedDirs) == 0 {
		return nil, nil
	}
	// Both inputs are canonical, distinct lists. A port declared for both
	// protocols consumes only one guest mapping on a host-pool node.
	legacyCount := len(ports)
	for _, port := range tcp {
		if legacyCount > nodeagent.PlacementMaxHTTPPorts {
			break
		}
		if _, found := slices.BinarySearch(ports, int(port)); !found {
			legacyCount++
		}
	}
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	scores := make(labelScores)
	candidates := 0
nodes:
	for _, n := range s.router.byID {
		if _, ok := n.templateFor(templateID); templateID != "" && !ok && n.capabilityObserved {
			continue
		}
		if !n.info.DynamicHTTPPorts && legacyCount > nodeagent.PlacementMaxHTTPPorts {
			continue
		}
		for _, port := range ports {
			if !n.info.AllowsHTTPPort(port) {
				continue nodes
			}
		}
		for _, port := range tcp {
			if port == core.EnvdPort || (async || n.info.DynamicHTTPPorts) && !n.info.AllowsHTTPPort(int(port)) {
				continue nodes
			}
		}
		if !n.info.AllowsSharedDirs(sharedDirs) {
			continue
		}
		candidates++
		if selector == nil {
			scores[n] = 0
		} else if labels := s.router.effectiveNodeLabels(n, s.cfg.NodeLabels[n.config.ID]); selector.Matches(labels) {
			scores[n] = selector.PreferenceScore(labels)
		}
	}
	if len(scores) == 0 && selector != nil {
		return nil, &PlacementLabelRefusalError{Reason: LabelPlacementRefusalReason, CandidateCount: candidates, Selector: *selector}
	}
	return scores, nil
}

func (scores labelScores) allows(n *executionNode) bool {
	_, ok := scores[n]
	return scores == nil || ok
}

func (d *executionRouter) nodePressure(n *executionNode, base uint64, now time.Time) uint64 {
	if tracker := d.nodeBurst(n); tracker != nil {
		return ComposeBps(base, tracker.BurstPenaltyBps(n.config.ID, now))
	}
	return base
}

func (d *executionRouter) betterSelection(n, best *executionNode, labels labelScores, tolerations []Toleration, now time.Time) bool {
	if best == nil {
		return true
	}
	if now.Before(n.cooldownUntil) != now.Before(best.cooldownUntil) {
		return !now.Before(n.cooldownUntil)
	}
	if labels[n] != labels[best] {
		return labels[n] > labels[best]
	}
	if d.nodeBurst(n) != nil || d.nodeBurst(best) != nil {
		pressure := func(node *executionNode) uint64 {
			base := pressureBasisPoints(int64(node.outstanding), int64(max(1, node.config.MaxInstances)))
			return d.nodePressure(node, base, now)
		}
		if a, b := pressure(n), pressure(best); a != b {
			return a < b
		}
	}
	if n.outstanding != best.outstanding {
		return n.outstanding < best.outstanding
	}
	return len(d.nodeTaints) != 0 && d.softTaints(n, tolerations) < d.softTaints(best, tolerations)
}

func (d *executionRouter) createOnNode(ctx context.Context, id string, service nodeagent.Service, command nodeagent.CreateRequest) (core.Instance, error) {
	if tracker := d.burstTracker(id); tracker != nil {
		defer tracker.Acquire(id, time.Now())()
	}
	if len(command.DynamicCredentials) != 0 {
		// The embedded node may scrub its input. Keep this dispatch isolated
		// from the controller's copy, which may be needed for spillover.
		command.DynamicCredentials = egressbroker.CloneDynamicRoutes(command.DynamicCredentials)
		defer egressbroker.ClearDynamicRoutes(command.DynamicCredentials)
	}
	return service.Create(ctx, command)
}

type selectionDemand struct {
	cpuMilli, memoryBytes, diskBytes, inodes int64
}

// At most maxSelectionHints nonnegative int64 demands can be live. Keep the
// full sum until ranking so removing a hint always undoes its exact demand.
type u128 struct{ hi, lo uint64 }

func (u *u128) add(v int64) {
	var carry uint64
	u.lo, carry = bits.Add64(u.lo, uint64(v), 0)
	u.hi += carry
}

func (u *u128) sub(v int64) {
	var borrow uint64
	u.lo, borrow = bits.Sub64(u.lo, uint64(v), 0)
	u.hi -= borrow
}

func (u u128) saturateInt64() int64 {
	if u.hi != 0 || u.lo > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(u.lo)
}

type selectionDemandTotals struct {
	cpuMilli, memoryBytes, diskBytes, inodes u128
}

func (s *selectionDemandTotals) add(d selectionDemand) {
	s.cpuMilli.add(d.cpuMilli)
	s.memoryBytes.add(d.memoryBytes)
	s.diskBytes.add(d.diskBytes)
	s.inodes.add(d.inodes)
}

func (s *selectionDemandTotals) sub(d selectionDemand) {
	s.cpuMilli.sub(d.cpuMilli)
	s.memoryBytes.sub(d.memoryBytes)
	s.diskBytes.sub(d.diskBytes)
	s.inodes.sub(d.inodes)
}

func (s *selectionDemandTotals) saturated() selectionDemand {
	return selectionDemand{
		cpuMilli:    s.cpuMilli.saturateInt64(),
		memoryBytes: s.memoryBytes.saturateInt64(),
		diskBytes:   s.diskBytes.saturateInt64(),
		inodes:      s.inodes.saturateInt64(),
	}
}

// Hints describe controller-local work, never execution custody. The heap and
// exact token index share router.mu with selection and per-owner counts. Values
// live in the bounded heap; only the returned completion closure allocates per
// selection. There are no per-hint goroutines, timers, or all-hint scans.
type selectionHint struct {
	token   uint64
	node    *executionNode
	expires time.Time
	demand  selectionDemand
	async   bool
}

func (d *executionRouter) trackSelection(node *executionNode) (func(), error) {
	return d.trackSelectionDemand(node, selectionDemand{}, nil)
}

// Both tracking paths require router.mu, including across the owner choice.
// Token exhaustion refuses rather than reusing the identity of a late callback.
func (d *executionRouter) trackSelectionDemand(node *executionNode, demand selectionDemand, r *capacityRequest) (func(), error) {
	if len(d.selections) >= maxSelectionHints || d.nextSelection == ^uint64(0) {
		return nil, errors.New("automatic selection work limit reached")
	}
	if d.selectionIndex == nil {
		d.selectionIndex = make(map[uint64]int)
	}
	d.nextSelection++
	token := d.nextSelection
	async := r != nil && r.async
	if async {
		r.asyncToken = token
		if node.asyncOutstanding == 0 {
			node.waitingBaseline = node.placement.headroom().waiting
		}
		node.asyncOutstanding++
		node.asyncOutstandingDemand.add(demand)
	} else {
		node.outstandingDemand.add(demand)
	}
	d.selectionIndex[token] = len(d.selections)
	d.selections = append(d.selections, selectionHint{token: token, node: node, expires: time.Now().Add(selectionHintLifetime), demand: demand, async: async})
	node.outstanding++
	d.selectionUp(len(d.selections) - 1)
	return func() { d.completeSelection(token, false) }, nil
}

func (d *executionRouter) completeSelection(token uint64, acceptedAsync bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if index, ok := d.selectionIndex[token]; ok {
		// A 202 retires the RPC, not its place in the node's queue. Advance
		// and retire together, and ignore late replies for expired tokens.
		if acceptedAsync && d.selections[index].async {
			d.selections[index].node.advanceWaitingBaseline()
		}
		d.removeSelection(index)
	}
}

// Pinned intents join the same queue without an automatic selection token.
func (d *executionRouter) noteAsyncAccepted(n *executionNode) {
	d.mu.Lock()
	n.advanceWaitingBaseline()
	d.mu.Unlock()
}

func (n *executionNode) advanceWaitingBaseline() {
	if n.waitingBaseline < math.MaxInt64 {
		n.waitingBaseline++
	}
}

// Lazy expiry has a fixed work bound. An expired backlog may conservatively
// refuse one selection at the cap; future selections continue draining it.
func (d *executionRouter) expireSelections(now time.Time) {
	for range selectionExpiryBatch {
		if len(d.selections) == 0 || d.selections[0].expires.After(now) {
			return
		}
		d.removeSelection(0)
	}
}

func (d *executionRouter) swapSelections(a, b int) {
	d.selections[a], d.selections[b] = d.selections[b], d.selections[a]
	d.selectionIndex[d.selections[a].token] = a
	d.selectionIndex[d.selections[b].token] = b
}

func (d *executionRouter) selectionUp(index int) {
	for index > 0 {
		parent := (index - 1) / 2
		if !d.selections[index].expires.Before(d.selections[parent].expires) {
			return
		}
		d.swapSelections(index, parent)
		index = parent
	}
}

func (d *executionRouter) selectionDown(index int) {
	for {
		child := index*2 + 1
		if child >= len(d.selections) {
			return
		}
		if right := child + 1; right < len(d.selections) && d.selections[right].expires.Before(d.selections[child].expires) {
			child = right
		}
		if !d.selections[child].expires.Before(d.selections[index].expires) {
			return
		}
		d.swapSelections(index, child)
		index = child
	}
}

func (d *executionRouter) removeSelection(index int) {
	last := len(d.selections) - 1
	hint := d.selections[index]
	if index != last {
		d.swapSelections(index, last)
	}
	d.selections[last] = selectionHint{}
	d.selections = d.selections[:last]
	delete(d.selectionIndex, hint.token)
	hint.node.outstanding--
	if hint.async {
		hint.node.asyncOutstanding--
		hint.node.asyncOutstandingDemand.sub(hint.demand)
	} else {
		hint.node.outstandingDemand.sub(hint.demand)
	}
	if index < last {
		if index > 0 && d.selections[index].expires.Before(d.selections[(index-1)/2].expires) {
			d.selectionUp(index)
		} else {
			d.selectionDown(index)
		}
	}
}
