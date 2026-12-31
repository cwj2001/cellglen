package nodeagent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
)

// DemotionTier is a stable suspension phase, not a pending transition.
type DemotionTier string

const (
	DemotionTierPaused           DemotionTier = "paused"            // Resident, no disk I/O, ~30 ms wake.
	DemotionTierHibernated       DemotionTier = "hibernated"        // Local diff, no RAM or KVM slot, ~250 ms wake.
	DemotionTierRemoteHibernated DemotionTier = "remote-hibernated" // S3 manifest v2.
)

// PressureState describes the most recent sample, including hysteresis.
type PressureState string

const (
	PressureStateNormal          PressureState = "normal"
	PressureStateTier1Active     PressureState = "tier1_active"
	PressureStateTier2Active     PressureState = "tier2_active"
	PressureStateTier1And2Active PressureState = "tier1_and_tier2_active"
	PressureStateEmergency       PressureState = "emergency"
)

// DefaultTier1MaxIdleDuration is an opt-in cap for resident autoPause leases.
const DefaultTier1MaxIdleDuration = 15 * time.Minute

// TieredDemoterConfig uses percentages in [0, 100]. Zero selects the default,
// except that a zero MaxIdleDuration disables dwell-only demotion for that tier.
type TieredDemoterConfig struct {
	SweepInterval          time.Duration    `json:"sweepInterval,omitempty"`
	Tier1HighRAMPercent    float64          `json:"tier1HighRAMPercent,omitempty"`
	Tier1LowRAMPercent     float64          `json:"tier1LowRAMPercent,omitempty"`
	Tier1HighSlotPercent   float64          `json:"tier1HighSlotPercent,omitempty"`
	Tier1LowSlotPercent    float64          `json:"tier1LowSlotPercent,omitempty"`
	Tier1MaxIdleDuration   time.Duration    `json:"tier1MaxIdleDuration,omitempty"`
	Tier2HighCachePercent  float64          `json:"tier2HighCachePercent,omitempty"`
	Tier2LowCachePercent   float64          `json:"tier2LowCachePercent,omitempty"`
	Tier2MaxIdleDuration   time.Duration    `json:"tier2MaxIdleDuration,omitempty"`
	EmergencyRAMPercent    float64          `json:"emergencyRAMPercent,omitempty"`
	EmergencySlotPercent   float64          `json:"emergencySlotPercent,omitempty"`
	EmergencyCachePercent  float64          `json:"emergencyCachePercent,omitempty"`
	MinIdleBeforeDemote    time.Duration    `json:"minIdleBeforeDemote,omitempty"`
	MaxConcurrentDemotions int              `json:"maxConcurrentDemotions,omitempty"`
	FailureCooldown        time.Duration    `json:"failureCooldown,omitempty"`
	DemotionTimeout        time.Duration    `json:"demotionTimeout,omitempty"`
	Now                    func() time.Time `json:"-"`
}

// UnmarshalJSON accepts duration strings as well as legacy nanosecond integers.
func (c *TieredDemoterConfig) UnmarshalJSON(data []byte) error {
	next := *c
	if err := configjson.DecodeFields(data, map[string]any{
		"sweepInterval":          &next.SweepInterval,
		"tier1HighRAMPercent":    &next.Tier1HighRAMPercent,
		"tier1LowRAMPercent":     &next.Tier1LowRAMPercent,
		"tier1HighSlotPercent":   &next.Tier1HighSlotPercent,
		"tier1LowSlotPercent":    &next.Tier1LowSlotPercent,
		"tier1MaxIdleDuration":   &next.Tier1MaxIdleDuration,
		"tier2HighCachePercent":  &next.Tier2HighCachePercent,
		"tier2LowCachePercent":   &next.Tier2LowCachePercent,
		"tier2MaxIdleDuration":   &next.Tier2MaxIdleDuration,
		"emergencyRAMPercent":    &next.EmergencyRAMPercent,
		"emergencySlotPercent":   &next.EmergencySlotPercent,
		"emergencyCachePercent":  &next.EmergencyCachePercent,
		"minIdleBeforeDemote":    &next.MinIdleBeforeDemote,
		"maxConcurrentDemotions": &next.MaxConcurrentDemotions,
		"failureCooldown":        &next.FailureCooldown,
		"demotionTimeout":        &next.DemotionTimeout,
	}); err != nil {
		return err
	}
	*c = next
	return nil
}

func (c *TieredDemoterConfig) normalize() error {
	if c.SweepInterval < 0 || c.Tier1MaxIdleDuration < 0 || c.Tier2MaxIdleDuration < 0 ||
		c.MinIdleBeforeDemote < 0 || c.FailureCooldown < 0 || c.DemotionTimeout < 0 {
		return errors.New("tiered demoter: durations cannot be negative")
	}
	if c.MaxConcurrentDemotions < 0 {
		return errors.New("tiered demoter: MaxConcurrentDemotions cannot be negative")
	}
	c.SweepInterval = cmp.Or(c.SweepInterval, 5*time.Second)
	c.MinIdleBeforeDemote = cmp.Or(c.MinIdleBeforeDemote, 10*time.Second)
	c.MaxConcurrentDemotions = min(cmp.Or(c.MaxConcurrentDemotions, 2), 4)
	c.FailureCooldown = cmp.Or(c.FailureCooldown, time.Minute)
	c.DemotionTimeout = cmp.Or(c.DemotionTimeout, 2*time.Minute)
	if c.Now == nil {
		c.Now = time.Now
	}

	c.Tier1LowRAMPercent = cmp.Or(c.Tier1LowRAMPercent, 60)
	c.Tier1HighRAMPercent = cmp.Or(c.Tier1HighRAMPercent, 70)
	c.Tier1LowSlotPercent = cmp.Or(c.Tier1LowSlotPercent, 60)
	c.Tier1HighSlotPercent = cmp.Or(c.Tier1HighSlotPercent, 70)
	c.Tier2LowCachePercent = cmp.Or(c.Tier2LowCachePercent, 65)
	c.Tier2HighCachePercent = cmp.Or(c.Tier2HighCachePercent, 75)
	for _, w := range []struct {
		resource  string
		low, high float64
		emergency *float64
	}{
		{"RAM", c.Tier1LowRAMPercent, c.Tier1HighRAMPercent, &c.EmergencyRAMPercent},
		{"VM slots", c.Tier1LowSlotPercent, c.Tier1HighSlotPercent, &c.EmergencySlotPercent},
		{"local cache", c.Tier2LowCachePercent, c.Tier2HighCachePercent, &c.EmergencyCachePercent},
	} {
		// Positive comparisons also reject NaN. Only the computed default can
		// coincide with a high watermark of 100%.
		if !(0 <= w.low && w.low < w.high && w.high <= 100) {
			return fmt.Errorf("tiered demoter: %s requires 0 <= low < high <= 100", w.resource)
		}
		if *w.emergency == 0 {
			*w.emergency = min(100, max(92, w.high+5))
		} else if !(w.high < *w.emergency && *w.emergency <= 100) {
			return fmt.Errorf("tiered demoter: %s requires high < emergency <= 100", w.resource)
		}
	}
	return nil
}

// NodePressureSnapshot reports utilization as percentages, not fractions.
type NodePressureSnapshot struct {
	RAMUtilization            float64
	ActiveVMSlotsUtilization  float64
	LocalCacheUtilization     float64
	RemoteStoreAvailable      bool
	ForegroundCreatesInFlight int
	PSI                       PSIDecision

	pressureInvalid bool // Cached resource pressure is not authoritative.
	observedAt      time.Time
}

// DemotionCandidate describes a paused or locally hibernated sandbox. A zero
// IdleDuration falls back to time since LastActiveAt when available.
type DemotionCandidate struct {
	SandboxID          string
	Tier               DemotionTier
	IdleDuration       time.Duration
	LastActiveAt       time.Time
	RSSMiB             int64
	LocalDiskMiB       int64
	Waking             bool
	ForegroundTargeted bool
}

// DemotionExecutor owns the node's authoritative transition lock and native
// suspension operations. ListCandidates returns one entry per sandbox. A list
// is advisory: TryBeginTransition must refuse a busy or waking sandbox. The
// executor must support concurrent calls and honor context cancellation.
type DemotionExecutor interface {
	// Return the independent foreground, store, and PSI I/O gates even if
	// observing resource pressure fails; dwell demotions still need them.
	PressureSnapshot(ctx context.Context) (NodePressureSnapshot, error)
	ListCandidates(ctx context.Context) ([]DemotionCandidate, error)
	TryBeginTransition(sandboxID string) (release func(), ok bool)
	DemoteToTier2(ctx context.Context, sandboxID string) error
	DemoteToTier3(ctx context.Context, sandboxID string) error
}

// DemoterMetrics is a point-in-time snapshot. Counters are cumulative.
type DemoterMetrics struct {
	Tier1ToTier2Success  uint64
	Tier1ToTier2Failed   uint64
	Tier2ToTier3Success  uint64
	Tier2ToTier3Failed   uint64
	YieldedToForeground  uint64
	SkippedWaking        uint64
	CurrentPressureState PressureState
	LastSweepAt          time.Time
}

var (
	errDemoterStopped = errors.New("tiered demoter stopped")
	errDemotionWake   = errors.New("demotion preempted by traffic wake")
)

// TieredDemoter moves idle sandboxes one tier at a time. It can be swept
// manually without starting the periodic loop. Stop is terminal.
type TieredDemoter struct {
	cfg            TieredDemoterConfig
	executor       DemotionExecutor
	reclaimStandby standbyReclaimer

	// Only the sweep holding the gate updates policy, cooldowns and metrics.
	// Workers return their outcomes to it; scrapes read immutable snapshots.
	gate          chan struct{}
	pressure      demotionPressure
	cooldownUntil map[string]time.Time
	metrics       atomic.Pointer[DemoterMetrics]

	mu          sync.Mutex // lifecycle and per-sandbox admission, never held across executor calls
	wg          sync.WaitGroup
	stopped     bool
	cancelLoop  context.CancelFunc
	cancelSweep context.CancelFunc
	flights     map[string]*demotionFlight
	wakeWaiters map[string]int
}

// NewTieredDemoter validates and copies cfg without starting any goroutines.
func NewTieredDemoter(cfg TieredDemoterConfig, executor DemotionExecutor) (*TieredDemoter, error) {
	return newTieredDemoter(cfg, executor, nil)
}

func newTieredDemoter(cfg TieredDemoterConfig, executor DemotionExecutor, reclaimStandby standbyReclaimer) (*TieredDemoter, error) {
	if executor == nil {
		return nil, errors.New("tiered demoter requires an executor")
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	d := &TieredDemoter{
		cfg:            cfg,
		executor:       executor,
		reclaimStandby: reclaimStandby,
		gate:           make(chan struct{}, 1),
		cooldownUntil:  make(map[string]time.Time),
		flights:        make(map[string]*demotionFlight),
		wakeWaiters:    make(map[string]int),
	}
	d.metrics.Store(&DemoterMetrics{CurrentPressureState: PressureStateNormal})
	return d, nil
}

// Metrics returns a consistent snapshot without taking the admission lock.
func (d *TieredDemoter) Metrics() DemoterMetrics { return *d.metrics.Load() }

func (d *TieredDemoter) publish(m *DemoterMetrics) {
	if *m != d.Metrics() {
		snapshot := *m
		d.metrics.Store(&snapshot)
	}
}

// Start runs a sweep on each tick until ctx is canceled or Stop is called.
// Repeated calls while running leave the original loop and context in place.
func (d *TieredDemoter) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("tiered demoter: nil start context")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return errDemoterStopped
	}
	if d.cancelLoop != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	d.cancelLoop = cancel
	d.wg.Go(func() {
		defer func() {
			cancel()
			d.mu.Lock()
			d.cancelLoop = nil
			d.mu.Unlock()
		}()
		ticker := time.NewTicker(d.cfg.SweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = d.Sweep(ctx)
			}
		}
	})
	return nil
}

// Stop cancels and joins the periodic loop and any manual sweep, including
// workers still unwinding their executor locks. Concurrent callers all wait.
func (d *TieredDemoter) Stop() {
	d.retire()
	d.wg.Wait()
}

func (d *TieredDemoter) retire() {
	d.mu.Lock()
	d.stopped = true
	loop, sweep := d.cancelLoop, d.cancelSweep
	d.mu.Unlock()
	if loop != nil {
		loop()
	}
	if sweep != nil {
		sweep()
	}
}

// Sweep runs one serialized pass. Observation errors are returned to the
// caller; individual demotion failures are counted and backed off instead.
func (d *TieredDemoter) Sweep(ctx context.Context) error {
	if ctx == nil {
		return errors.New("tiered demoter: nil sweep context")
	}
	select {
	case d.gate <- struct{}{}:
		defer func() { <-d.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return errDemoterStopped
	}
	ctx, cancel := context.WithCancel(ctx)
	d.cancelSweep = cancel
	d.wg.Add(1)
	d.mu.Unlock()
	defer func() {
		cancel()
		d.mu.Lock()
		d.cancelSweep = nil
		d.mu.Unlock()
		d.wg.Done()
	}()

	now := d.cfg.Now()
	for id, until := range d.cooldownUntil {
		if !now.Before(until) {
			delete(d.cooldownUntil, id)
		}
	}
	m := d.Metrics()
	m.LastSweepAt = now
	defer d.publish(&m)
	sampleErr := d.sample(ctx, &m)
	if err := ctx.Err(); err != nil {
		return err
	}
	p := &d.pressure
	tier1 := !p.ioGated && (d.cfg.Tier1MaxIdleDuration > 0 || !p.invalid && p.tier1Active)
	tier2 := p.remote && (d.cfg.Tier2MaxIdleDuration > 0 || !p.invalid && p.tier2Active)
	if !tier1 && !tier2 {
		return sampleErr
	}
	candidates, err := d.executor.ListCandidates(ctx)
	if err != nil {
		if sampleErr != nil {
			return errors.Join(sampleErr, err)
		}
		return err
	}
	queue := d.rank(candidates, now, &m)
	if len(queue) > 0 {
		sampleErr = d.dispatch(ctx, queue, &m, sampleErr)
	}
	// Cancellation can arrive while dispatch joins its last worker.
	return cmp.Or(sampleErr, ctx.Err())
}

type demotionPressure struct {
	observedAt                     time.Time
	tier1Active, tier2Active       bool
	tier1Emergency, tier2Emergency bool
	remote, foreground, ioGated    bool
	invalid                        bool
}

func (d *TieredDemoter) sample(ctx context.Context, m *DemoterMetrics) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s, err := d.executor.PressureSnapshot(ctx)
	p, c := &d.pressure, &d.cfg
	p.observedAt = s.observedAt
	p.remote = s.RemoteStoreAvailable
	p.foreground = s.ForegroundCreatesInFlight > 0
	p.ioGated = s.PSI.Supported && s.PSI.IOLevel == PressureLevelHigh
	p.invalid = err != nil || s.pressureInvalid
	if p.invalid {
		// Keep hysteresis until a reliable sample returns, but don't use
		// either latch or emergency override to authorize work now.
		return err
	}
	// PSI can enter the same latch before the static thresholds are crossed.
	if s.PSI.Supported && s.PSI.HibernateTier2 || s.RAMUtilization >= c.Tier1HighRAMPercent || s.ActiveVMSlotsUtilization >= c.Tier1HighSlotPercent {
		p.tier1Active = true
	} else if s.RAMUtilization <= c.Tier1LowRAMPercent && s.ActiveVMSlotsUtilization <= c.Tier1LowSlotPercent {
		p.tier1Active = false
	}
	if !p.remote || s.LocalCacheUtilization <= c.Tier2LowCachePercent {
		p.tier2Active = false
	} else if s.LocalCacheUtilization >= c.Tier2HighCachePercent {
		p.tier2Active = true
	}
	p.tier1Emergency = s.RAMUtilization >= c.EmergencyRAMPercent || s.ActiveVMSlotsUtilization >= c.EmergencySlotPercent
	p.tier2Emergency = p.remote && s.LocalCacheUtilization >= c.EmergencyCachePercent
	switch {
	case p.tier1Emergency || p.tier2Emergency:
		m.CurrentPressureState = PressureStateEmergency
	case p.tier1Active && p.tier2Active:
		m.CurrentPressureState = PressureStateTier1And2Active
	case p.tier1Active:
		m.CurrentPressureState = PressureStateTier1Active
	case p.tier2Active:
		m.CurrentPressureState = PressureStateTier2Active
	default:
		m.CurrentPressureState = PressureStateNormal
	}
	d.publish(m)
	return ctx.Err()
}

type scoredDemotion struct {
	id    string
	tier  DemotionTier
	idle  time.Duration
	score float64
	dwell bool
}

func (d *TieredDemoter) rank(candidates []DemotionCandidate, now time.Time, m *DemoterMetrics) []scoredDemotion {
	var queue []scoredDemotion
	reclaimBeforePressure := false
	for _, c := range candidates {
		if c.SandboxID == "" {
			continue
		}
		if c.Waking || c.ForegroundTargeted {
			m.SkippedWaking++
			continue
		}
		idle := c.IdleDuration
		if idle == 0 && !c.LastActiveAt.IsZero() {
			idle = now.Sub(c.LastActiveAt)
		}
		if idle < d.cfg.MinIdleBeforeDemote || now.Before(d.cooldownUntil[c.SandboxID]) {
			continue
		}
		var weight int64
		var limit time.Duration
		var active bool
		switch c.Tier {
		case DemotionTierPaused:
			if d.pressure.ioGated {
				continue
			}
			weight, limit, active = max(c.RSSMiB, 16), d.cfg.Tier1MaxIdleDuration, d.pressure.tier1Active
		case DemotionTierHibernated:
			if !d.pressure.remote {
				continue
			}
			weight, limit, active = max(c.LocalDiskMiB, 1), d.cfg.Tier2MaxIdleDuration, d.pressure.tier2Active
		default:
			continue
		}
		dwell := limit > 0 && idle >= limit
		if dwell || active && !d.pressure.invalid {
			queue = append(queue, scoredDemotion{c.SandboxID, c.Tier, idle, idle.Seconds() * float64(weight), dwell})
			reclaimBeforePressure = reclaimBeforePressure || (d.reclaimStandby != nil && c.Tier == DemotionTierPaused && !dwell)
		}
	}
	slices.SortFunc(queue, func(a, b scoredDemotion) int {
		// Work already due by age must not wait behind a standby eviction.
		if reclaimBeforePressure && a.dwell != b.dwell {
			if a.dwell {
				return -1
			}
			return 1
		}
		if a.tier != b.tier {
			if a.tier == DemotionTierPaused {
				return -1
			}
			return 1
		}
		if n := cmp.Compare(b.score, a.score); n != 0 {
			return n
		}
		if n := cmp.Compare(b.idle, a.idle); n != 0 {
			return n
		}
		return cmp.Compare(a.id, b.id)
	})
	return queue
}

// Wait for capacity *before* sampling again. A slot freed by a demotion is
// not permission to start another one using the old pressure reading.
func (d *TieredDemoter) dispatch(ctx context.Context, queue []scoredDemotion, m *DemoterMetrics, sampleErr error) error {
	finished := make(chan demotionResult, d.cfg.MaxConcurrentDemotions)
	running := 0
	collect := func() {
		r := <-finished
		running--
		d.account(m, r)
		d.publish(m)
	}
	defer func() {
		for running > 0 {
			collect()
		}
	}()

	var reclaimErr error
	var yieldedTier1, yieldedTier2 bool
	resample := false
	for _, job := range queue {
		yielded := &yieldedTier1
		if job.tier == DemotionTierHibernated {
			yielded = &yieldedTier2
		}
		if *yielded || job.tier == DemotionTierPaused && !job.dwell && reclaimErr != nil {
			continue
		}
		if running == cap(finished) {
			collect()
		}
		if resample {
			sampleErr = cmp.Or(sampleErr, d.sample(ctx, m))
			resample = false
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		p := &d.pressure
		if job.tier == DemotionTierPaused && !job.dwell && d.reclaimStandby != nil && sampleErr == nil {
			// Only genuine exhaustion permits escalating to a tenant.
			// A retired standby needs a fresh, reliable pressure sample.
			for !p.invalid && p.tier1Active && !p.ioGated && (!p.foreground || p.tier1Emergency) && ctx.Err() == nil {
				reclaimed, err := d.reclaimStandby(ctx, p.observedAt)
				if err != nil {
					reclaimErr = err
					resample = true
					break
				}
				if !reclaimed {
					break
				}
				if sampleErr = d.sample(ctx, m); sampleErr != nil {
					break
				}
			}
			if reclaimErr != nil {
				continue
			}
		}
		if job.tier == DemotionTierPaused && p.ioGated {
			continue
		}
		active, emergency := p.tier1Active, p.tier1Emergency
		if job.tier == DemotionTierHibernated {
			if !p.remote {
				continue
			}
			active, emergency = p.tier2Active, p.tier2Emergency
		}
		pressureValid := !p.invalid && sampleErr == nil
		if !job.dwell && (!pressureValid || !active) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		d.mu.Lock()
		flight := d.flights[job.id]
		switch {
		case d.wakeWaiters[job.id] > 0 || (flight != nil && flight.cancel == nil):
			d.mu.Unlock()
			m.SkippedWaking++
			continue
		case flight != nil:
			d.mu.Unlock()
			continue
		case p.foreground && (!pressureValid || !emergency):
			d.mu.Unlock()
			*yielded = true
			m.YieldedToForeground++
			continue
		}
		wakeCtx, cancel := context.WithCancelCause(ctx)
		flight = &demotionFlight{done: make(chan struct{}), cancel: cancel}
		d.flights[job.id] = flight
		d.mu.Unlock()

		d.publish(m)
		running++
		call := context.WithValue(wakeCtx, demotionFlightKey{}, flight)
		go func() { finished <- d.demote(call, job) }()
		resample = true
	}
	if sampleErr != nil && reclaimErr != nil {
		return errors.Join(sampleErr, reclaimErr)
	}
	return cmp.Or(sampleErr, reclaimErr, ctx.Err())
}

type demotionOutcome uint8

const (
	demotionCanceled demotionOutcome = iota
	demotionSkipped
	demotionSucceeded
	demotionFailed
)

type demotionResult struct {
	id      string
	tier    DemotionTier
	outcome demotionOutcome
	retryAt time.Time
}

func (d *TieredDemoter) demote(ctx context.Context, job scoredDemotion) demotionResult {
	defer d.endTransition(job.id)
	r := demotionResult{id: job.id, tier: job.tier}
	release, ok := d.executor.TryBeginTransition(job.id)
	if !ok {
		r.outcome = demotionSkipped
		return r
	}
	defer release()
	// The wake canceler was registered before executor admission. Check it
	// again here so a wake during admission never reaches native suspension.
	call, cancel := context.WithTimeout(ctx, d.cfg.DemotionTimeout)
	defer cancel()
	err := call.Err()
	if err == nil {
		if job.tier == DemotionTierPaused {
			err = d.executor.DemoteToTier2(call, job.id)
		} else {
			err = d.executor.DemoteToTier3(call, job.id)
		}
	}
	switch {
	case err == nil:
		r.outcome = demotionSucceeded
	case context.Cause(ctx) == errDemotionWake:
		r.outcome = demotionSkipped
	case ctx.Err() != nil:
		r.outcome = demotionCanceled
	default:
		// A timeout of the call itself is a failure, unlike cancellation
		// of the enclosing sweep or a wake preemption.
		r.outcome = demotionFailed
		r.retryAt = d.cfg.Now().Add(d.cfg.FailureCooldown)
	}
	return r
}

func (d *TieredDemoter) account(m *DemoterMetrics, r demotionResult) {
	switch r.outcome {
	case demotionSucceeded:
		delete(d.cooldownUntil, r.id)
		if r.tier == DemotionTierPaused {
			m.Tier1ToTier2Success++
		} else {
			m.Tier2ToTier3Success++
		}
	case demotionSkipped:
		m.SkippedWaking++
	case demotionFailed:
		d.cooldownUntil[r.id] = r.retryAt
		if r.tier == DemotionTierPaused {
			m.Tier1ToTier2Failed++
		} else {
			m.Tier2ToTier3Failed++
		}
	}
}

type demotionFlightKey struct{}

type demotionFlight struct {
	done   chan struct{}
	cancel context.CancelCauseFunc // nil for an external transition or wake guard

	mu        sync.Mutex
	committed bool
}

// commitDemotion is the cutoff between wake cancellation and waiting for the
// irreversible transition. Serialize it with cancellation of this exact flight.
func commitDemotion(ctx context.Context) bool {
	if f, _ := ctx.Value(demotionFlightKey{}).(*demotionFlight); f != nil {
		f.mu.Lock()
		defer f.mu.Unlock()
		if ctx.Err() != nil {
			return false
		}
		f.committed = true
		return true
	}
	return ctx.Err() == nil
}

func (f *demotionFlight) preempt() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.committed && f.cancel != nil {
		f.cancel(errDemotionWake)
	}
}

// TryBeginTransition reserves a sandbox for an external transition without
// waiting. On success the caller owns the guard until the idempotent release.
func (d *TieredDemoter) TryBeginTransition(sandboxID string) (release func(), ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.flights[sandboxID] != nil || d.wakeWaiters[sandboxID] > 0 {
		return nil, false
	}
	return d.guardLocked(sandboxID), true
}

func (d *TieredDemoter) guardLocked(id string) func() {
	d.flights[id] = &demotionFlight{done: make(chan struct{})}
	return sync.OnceFunc(func() { d.endTransition(id) })
}

func (d *TieredDemoter) endTransition(id string) {
	d.mu.Lock()
	f := d.flights[id]
	delete(d.flights, id)
	close(f.done)
	d.mu.Unlock()
	if f.cancel != nil {
		f.cancel(nil)
	}
}

// NotifyWake signals authenticated traffic without waiting for a demotion to
// unwind. Use PreemptForWake to also exclude demotions throughout the wake.
func (d *TieredDemoter) NotifyWake(sandboxID string) {
	d.mu.Lock()
	f := d.flights[sandboxID]
	d.mu.Unlock()
	if f != nil {
		f.preempt()
	}
}

// PreemptForWake cancels a demotion before commitment and waits for both
// transition locks to be released. Waiters reserve priority across the handoff:
// a new demotion cannot slip in before the wake guard starts.
func (d *TieredDemoter) PreemptForWake(ctx context.Context, sandboxID string) (release func(), err error) {
	if ctx == nil {
		return nil, errors.New("tiered demoter: nil wake context")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for ctx.Err() == nil {
		f := d.flights[sandboxID]
		if f == nil {
			return d.guardLocked(sandboxID), nil
		}
		d.wakeWaiters[sandboxID]++
		d.mu.Unlock()
		f.preempt()
		select {
		case <-f.done:
		case <-ctx.Done():
		}
		d.mu.Lock()
		d.wakeWaiters[sandboxID]--
		if d.wakeWaiters[sandboxID] == 0 {
			delete(d.wakeWaiters, sandboxID)
		}
	}
	return nil, ctx.Err()
}
