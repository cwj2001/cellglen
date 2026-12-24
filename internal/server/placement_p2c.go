package server

import (
	"cmp"
	"math"
	"math/bits"
	"math/rand/v2"
)

// Startup load is prospective: starts per sustainable slot, including this
// request. With no slot data, P2CCandidate keeps its count-based legacy score.
type startupLoad struct {
	inFlight, slots uint64
}

func (s startupLoad) pressure(resourceBps uint64) uint64 {
	if s.slots == 0 {
		return resourceBps
	}
	// Observed resource pressure can already reflect these starts; don't sum
	// it with startup pressure. Keep either signal when it is the bottleneck.
	return max(resourceBps, ratioBasisPoints(s.inFlight, s.slots))
}

func (s startupLoad) compare(other startupLoad) int {
	hi, lo := bits.Mul64(s.inFlight, other.slots)
	otherHi, otherLo := bits.Mul64(other.inFlight, s.slots)
	if hi != otherHi {
		return cmp.Compare(hi, otherHi)
	}
	return cmp.Compare(lo, otherLo)
}

// P2CCandidate describes one node at selection time. A zero MaxInFlight is uncapped.
type P2CCandidate struct {
	NodeID          string
	LoadBps         uint64
	InFlight        int
	MaxInFlight     int
	BurstPenaltyBps uint64
	CachedTemplates map[string]struct{}
	HasTemplate     func(string) bool
	Draining        bool
	startup         startupLoad
}

func (c *P2CCandidate) eligible() bool {
	return c.NodeID != "" && !c.Draining && c.LoadBps <= burstFullScaleBps &&
		c.InFlight >= 0 && (c.MaxInFlight <= 0 || c.InFlight < c.MaxInFlight)
}

func (c *P2CCandidate) cost(templateID string) int64 {
	const affinityBonusBps, inFlightWeightBps = 1500, 250
	load := ComposeBps(c.startup.pressure(c.LoadBps), c.BurstPenaltyBps)
	if load > math.MaxInt64 {
		return math.MaxInt64
	}
	cost := int64(load)
	if c.startup.slots == 0 {
		// Count-based callers have no sustainable capacity to normalize against.
		if uint64(c.InFlight) > uint64(math.MaxInt64-cost)/inFlightWeightBps {
			return math.MaxInt64
		}
		cost += int64(c.InFlight) * inFlightWeightBps
	}
	if templateID != "" {
		_, warm := c.CachedTemplates[templateID]
		if warm || c.HasTemplate != nil && c.HasTemplate(templateID) {
			cost -= affinityBonusBps // Keep negative scores distinct on lightly loaded warm nodes.
		}
	}
	return cost
}

func p2cDraw(rng func(int) int, n int) int {
	if rng != nil {
		if i := rng(n); i >= 0 && i < n {
			return i
		}
	}
	return rand.IntN(n)
}

// An exponential race picks successive owners in proportion to remaining
// weight, without repeats, extra traversals or a pool-sized allocation.
type weightedP2CPair struct {
	nodes   [2]*executionNode
	weights [2]uint64
	keys    [2]float64
	count   int
	raced   bool
}

func (p *weightedP2CPair) add(n *executionNode, weight uint64, rng func(int) int) {
	if p.count < 2 {
		p.nodes[p.count], p.weights[p.count] = n, weight
		p.count++
		return
	}
	key := func(weight uint64) float64 {
		// A half-step keeps the uniform variate strictly inside (0, 1).
		const resolution = 1 << min(52, bits.UintSize-2)
		u := (float64(p2cDraw(rng, resolution)) + 0.5) / resolution
		return -math.Log(u) / float64(weight)
	}
	if !p.raced {
		// At most two owners need no random sampling.
		p.keys[0], p.keys[1] = key(p.weights[0]), key(p.weights[1])
		if p.keys[0] > p.keys[1] {
			p.keys[0], p.keys[1] = p.keys[1], p.keys[0]
			p.nodes[0], p.nodes[1] = p.nodes[1], p.nodes[0]
		}
		p.raced = true
	}
	if candidate := key(weight); candidate < p.keys[0] {
		p.keys[1], p.nodes[1] = p.keys[0], p.nodes[0]
		p.keys[0], p.nodes[0] = candidate, n
	} else if candidate < p.keys[1] {
		p.keys[1], p.nodes[1] = candidate, n
	}
}

// SelectP2C compares two distinct eligible nodes. Only those two nodes need a
// template lookup, and the uniform first draw wins ties without an index bias.
func SelectP2C(candidates []P2CCandidate, templateID string, rng func(int) int) (P2CCandidate, bool) {
	n, only := 0, 0
	for i := range candidates {
		if candidates[i].eligible() {
			n++
			only = i
		}
	}
	switch n {
	case 0:
		return P2CCandidate{}, false
	case 1:
		return candidates[only], true
	}
	i := p2cDraw(rng, n)
	j := p2cDraw(rng, n-1)
	if j >= i {
		j++
	}
	if n != len(candidates) {
		// Translate both eligible ranks in place: each gap shifts only the
		// draws at or beyond it. No filtered slice or caller mutation.
		for k := 0; k <= max(i, j); k++ {
			if candidates[k].eligible() {
				continue
			}
			if k <= i {
				i++
			}
			if k <= j {
				j++
			}
		}
	}
	if candidates[j].cost(templateID) < candidates[i].cost(templateID) {
		return candidates[j], true
	}
	return candidates[i], true
}
