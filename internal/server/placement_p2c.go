package server

import (
	"cmp"
	"math"
	"math/bits"
	"math/rand/v2"
)

// Startup load is prospective: starts per sustainable slot, including this request.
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

func (r capacityRank) p2cCost(templateID string) int64 {
	const affinityBonusBps = 1500
	load := r.rankPressure()
	if load > math.MaxInt64 {
		return math.MaxInt64
	}
	cost := int64(load)
	if templateID != "" && r.node.hasCachedTemplate(templateID) {
		cost -= affinityBonusBps // Keep negative scores distinct on lightly loaded warm nodes.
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
