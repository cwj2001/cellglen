package server

import (
	"math"
	"math/rand/v2"
)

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
}

func (c *P2CCandidate) eligible() bool {
	return c.NodeID != "" && !c.Draining && c.LoadBps <= burstFullScaleBps &&
		c.InFlight >= 0 && (c.MaxInFlight <= 0 || c.InFlight < c.MaxInFlight)
}

func (c *P2CCandidate) cost(templateID string) int64 {
	const affinityBonusBps, inFlightWeightBps = 1500, 250
	// An extreme penalty or outstanding count must not wrap into a preference.
	if c.BurstPenaltyBps > math.MaxInt64-c.LoadBps || uint64(c.InFlight) > (math.MaxInt64-c.LoadBps-c.BurstPenaltyBps)/inFlightWeightBps {
		return math.MaxInt64
	}
	cost := int64(c.LoadBps+c.BurstPenaltyBps) + int64(c.InFlight)*inFlightWeightBps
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
