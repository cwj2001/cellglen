package server

import (
	"cmp"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
)

const burstFullScaleBps = 10000

// BurstPressureConfig sets independent thresholds for outstanding and recent creates.
type BurstPressureConfig struct {
	SoftInFlight   int           `json:"softInFlight,omitempty"`
	HardInFlight   int           `json:"hardInFlight,omitempty"`
	MaxPenaltyBps  uint64        `json:"maxPenaltyBps,omitempty"`
	RateHalfLife   time.Duration `json:"rateHalfLife,omitempty"`
	SoftRatePerSec float64       `json:"softRatePerSec,omitempty"`
	HardRatePerSec float64       `json:"hardRatePerSec,omitempty"`
	IdleEvictAfter time.Duration `json:"idleEvictAfter,omitempty"`
}

// UnmarshalJSON accepts duration strings as well as legacy nanosecond integers.
func (c *BurstPressureConfig) UnmarshalJSON(data []byte) error {
	next := *c
	if err := configjson.DecodeFields(data, map[string]any{
		"softInFlight":   &next.SoftInFlight,
		"hardInFlight":   &next.HardInFlight,
		"maxPenaltyBps":  &next.MaxPenaltyBps,
		"rateHalfLife":   &next.RateHalfLife,
		"softRatePerSec": &next.SoftRatePerSec,
		"hardRatePerSec": &next.HardRatePerSec,
		"idleEvictAfter": &next.IdleEvictAfter,
	}); err != nil {
		return err
	}
	*c = next
	return nil
}

func DefaultBurstPressureConfig() BurstPressureConfig {
	return BurstPressureConfig{
		SoftInFlight:   4,
		HardInFlight:   16,
		MaxPenaltyBps:  5000,
		RateHalfLife:   10 * time.Second,
		SoftRatePerSec: 2,
		HardRatePerSec: 10,
		IdleEvictAfter: 10 * time.Minute,
	}
}

func (c BurstPressureConfig) normalized() BurstPressureConfig {
	d := DefaultBurstPressureConfig()
	if c.SoftInFlight <= 0 {
		c.SoftInFlight = d.SoftInFlight
	}
	if c.HardInFlight == 0 {
		c.HardInFlight = d.HardInFlight
	}
	c.SoftInFlight = min(c.SoftInFlight, math.MaxInt-1)
	c.HardInFlight = max(c.HardInFlight, c.SoftInFlight+1)
	if c.MaxPenaltyBps == 0 {
		c.MaxPenaltyBps = d.MaxPenaltyBps
	}
	c.MaxPenaltyBps = min(c.MaxPenaltyBps, burstFullScaleBps)
	if c.RateHalfLife <= 0 {
		c.RateHalfLife = d.RateHalfLife
	}
	if c.SoftRatePerSec <= 0 || math.IsNaN(c.SoftRatePerSec) || math.IsInf(c.SoftRatePerSec, 0) {
		c.SoftRatePerSec = d.SoftRatePerSec
	}
	if c.HardRatePerSec == 0 || math.IsNaN(c.HardRatePerSec) || math.IsInf(c.HardRatePerSec, 0) {
		c.HardRatePerSec = d.HardRatePerSec
	}
	if c.HardRatePerSec <= c.SoftRatePerSec {
		// Leave a finite interval even where adding one rounds back to soft.
		c.SoftRatePerSec = min(c.SoftRatePerSec, math.Nextafter(math.MaxFloat64, 0))
		c.HardRatePerSec = max(c.SoftRatePerSec+1, math.Nextafter(c.SoftRatePerSec, math.MaxFloat64))
	}
	if c.IdleEvictAfter <= 0 {
		c.IdleEvictAfter = d.IdleEvictAfter
	}
	return c
}

type burstPressureNode struct {
	inFlight   int
	rate       float64
	lastUpdate time.Time
}

// BurstPressureTracker keeps controller-local ranking hints, not admission limits.
type BurstPressureTracker struct {
	mu        sync.Mutex
	nodes     map[string]*burstPressureNode
	cfg       BurstPressureConfig
	eventRate float64
}

func NewBurstPressureTracker(cfg BurstPressureConfig) *BurstPressureTracker {
	cfg = cfg.normalized()
	return &BurstPressureTracker{
		nodes: make(map[string]*burstPressureNode),
		cfg:   cfg,
		// Each event's exponentially decaying contribution integrates to one create.
		eventRate: math.Ln2 / cfg.RateHalfLife.Seconds(),
	}
}

func (t *BurstPressureTracker) decay(rate float64, elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return rate
	}
	return rate * math.Exp2(-float64(elapsed)/float64(t.cfg.RateHalfLife))
}

// Acquire records one create. Completion releases only its in-flight count.
func (t *BurstPressureTracker) Acquire(nodeID string, now time.Time) (release func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.nodes[nodeID]
	if n == nil {
		n = &burstPressureNode{lastUpdate: now}
		t.nodes[nodeID] = n
	} else if elapsed := now.Sub(n.lastUpdate); elapsed > 0 {
		n.rate = t.decay(n.rate, elapsed)
		n.lastUpdate = now
	}
	n.rate += t.eventRate
	if n.inFlight == math.MaxInt {
		return func() {} // An uncounted create cannot release another's count.
	}
	n.inFlight++
	return sync.OnceFunc(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		// The node pointer is its generation. Rejoining always allocates a new one.
		if t.nodes[nodeID] == n {
			n.inFlight--
		}
	})
}

func (t *BurstPressureTracker) InFlight(nodeID string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := t.nodes[nodeID]; n != nil {
		return n.inFlight
	}
	return 0
}

func (t *BurstPressureTracker) Rate(nodeID string, now time.Time) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := t.nodes[nodeID]; n != nil {
		return t.decay(n.rate, now.Sub(n.lastUpdate))
	}
	return 0
}

func (c *BurstPressureConfig) penalty(inFlight int, rate float64) uint64 {
	if inFlight >= c.HardInFlight || rate >= c.HardRatePerSec {
		return c.MaxPenaltyBps
	}
	// Take the larger fraction before squaring. Subtract integer thresholds
	// before conversion so adjacent large counts remain distinguishable.
	var fraction float64
	if inFlight > c.SoftInFlight {
		fraction = float64(inFlight-c.SoftInFlight) / float64(c.HardInFlight-c.SoftInFlight)
	}
	if rate > c.SoftRatePerSec {
		fraction = max(fraction, (rate-c.SoftRatePerSec)/(c.HardRatePerSec-c.SoftRatePerSec))
	}
	return uint64(math.Round(fraction * fraction * float64(c.MaxPenaltyBps)))
}

// BurstPenaltyBps leaves steady creates unpenalized and never adds the two ramps.
func (t *BurstPressureTracker) BurstPenaltyBps(nodeID string, now time.Time) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.nodes[nodeID]
	if n == nil {
		return 0
	}
	rate := n.rate
	if rate > t.cfg.SoftRatePerSec && n.inFlight < t.cfg.HardInFlight {
		rate = t.decay(rate, now.Sub(n.lastUpdate))
	}
	return t.cfg.penalty(n.inFlight, rate)
}

// ComposeBps saturates a score without turning a rejected placement into a fit.
func ComposeBps(baseBps, penaltyBps uint64) uint64 {
	if baseBps == ^uint64(0) {
		return baseBps
	}
	if baseBps >= burstFullScaleBps || penaltyBps >= burstFullScaleBps-baseBps {
		return burstFullScaleBps
	}
	return baseBps + penaltyBps
}

func (t *BurstPressureTracker) Remove(nodeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.nodes, nodeID)
}

func (t *BurstPressureTracker) RetainNodes(live map[string]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.nodes {
		if _, ok := live[id]; !ok {
			delete(t.nodes, id)
		}
	}
}

// EvictIdle drops only negligible rates that cannot contribute a penalty.
func (t *BurstPressureTracker) EvictIdle(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	before := len(t.nodes)
	cutoff := min(1e-6, t.cfg.SoftRatePerSec)
	for id, n := range t.nodes {
		if n.inFlight != 0 {
			continue
		}
		age := now.Sub(n.lastUpdate)
		if age > t.cfg.IdleEvictAfter && t.decay(n.rate, age) <= cutoff {
			delete(t.nodes, id)
		}
	}
	return before - len(t.nodes)
}

func (t *BurstPressureTracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.nodes)
}

type BurstPressureSample struct {
	NodeID     string
	InFlight   int
	RatePerSec float64
	PenaltyBps uint64
}

// Snapshot scores all nodes at the same instant without advancing their clocks.
func (t *BurstPressureTracker) Snapshot(now time.Time) []BurstPressureSample {
	t.mu.Lock()
	samples := make([]BurstPressureSample, 0, len(t.nodes))
	for id, n := range t.nodes {
		rate := t.decay(n.rate, now.Sub(n.lastUpdate))
		samples = append(samples, BurstPressureSample{
			NodeID:     id,
			InFlight:   n.inFlight,
			RatePerSec: rate,
			PenaltyBps: t.cfg.penalty(n.inFlight, rate),
		})
	}
	t.mu.Unlock()
	slices.SortFunc(samples, func(a, b BurstPressureSample) int { return cmp.Compare(a.NodeID, b.NodeID) })
	return samples
}
