package nodeagent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
	"github.com/cwj2001/cellglen/internal/worker"
)

type BalloonDriver interface {
	ConfigureBalloon(ctx context.Context, sandboxID string, cfg worker.FCBalloonConfig) (worker.FCBalloonConfigureResult, error)
	SetBalloonTarget(ctx context.Context, sandboxID string, amountMiB int64) error
	GetBalloonStats(ctx context.Context, sandboxID string) (worker.FCBalloonStats, error)
}

var _ BalloonDriver = (*worker.Firecracker)(nil)

type BalloonReclaimConfig struct {
	MinGuestHeadroomMiB   int64            `json:"minGuestHeadroomMiB,omitempty"`
	MaxReclaimRatio       float64          `json:"maxReclaimRatio,omitempty"`
	MinStepMiB            int64            `json:"minStepMiB,omitempty"`
	IdleDwellTime         time.Duration    `json:"idleDwellTime,omitempty"`
	Cooldown              time.Duration    `json:"cooldown,omitempty"`
	PressureHighWatermark float64          `json:"pressureHighWatermark,omitempty"`
	PressureLowWatermark  float64          `json:"pressureLowWatermark,omitempty"`
	StatsPollingIntervalS int              `json:"statsPollingIntervalS,omitempty"`
	SweepIntervalSeconds  int              `json:"sweepIntervalSeconds,omitempty"`
	MaxConcurrency        int              `json:"maxConcurrency,omitempty"`
	PerVMTimeout          time.Duration    `json:"perVMTimeout,omitempty"`
	Now                   func() time.Time `json:"-"`
}

// UnmarshalJSON accepts duration strings as well as legacy nanosecond integers.
func (c *BalloonReclaimConfig) UnmarshalJSON(data []byte) error {
	next := *c
	if err := configjson.DecodeFields(data, map[string]any{
		"minGuestHeadroomMiB":   &next.MinGuestHeadroomMiB,
		"maxReclaimRatio":       &next.MaxReclaimRatio,
		"minStepMiB":            &next.MinStepMiB,
		"idleDwellTime":         &next.IdleDwellTime,
		"cooldown":              &next.Cooldown,
		"pressureHighWatermark": &next.PressureHighWatermark,
		"pressureLowWatermark":  &next.PressureLowWatermark,
		"statsPollingIntervalS": &next.StatsPollingIntervalS,
		"sweepIntervalSeconds":  &next.SweepIntervalSeconds,
		"maxConcurrency":        &next.MaxConcurrency,
		"perVMTimeout":          &next.PerVMTimeout,
	}); err != nil {
		return err
	}
	*c = next
	return nil
}

var errBalloonHostMemoryTotal = errors.New("host memory total must be positive")

type HostMemoryPressure struct {
	TotalBytes      int64
	AvailableBytes  int64
	TargetFreeBytes int64 // Nonpositive selects the free memory implied by the high watermark.
	PSI             PSIDecision
	psiStale        bool
	observedAt      time.Time
}

func HostMemoryPressureFromResources(ctx context.Context, res *worker.NodeResources) (HostMemoryPressure, bool) {
	obs, ok := res.ObservePhysicalMemory(ctx)
	if !ok {
		return HostMemoryPressure{}, false
	}
	return HostMemoryPressure{TotalBytes: obs.TotalAllocatableBytes, AvailableBytes: obs.AvailableBytes, observedAt: obs.ObservedAt}, true
}

type SandboxBalloonCandidate struct {
	SandboxID         string
	State             string
	AssignedMemoryMiB int64
	ActivelyExecuting bool
	LastActiveAt      time.Time
}

type BalloonReconcileDecision struct {
	SandboxID         string
	Action            string
	PreviousTargetMiB int64
	NewTargetMiB      int64
	Err               error
}

type BalloonReconcileReport struct {
	Decisions []BalloonReconcileDecision // In candidate order, independent of allocation order.
	Inflated  int
	Deflated  int
	Unchanged int
	Skipped   int
	Errors    int
}

type BalloonReclaimMetrics struct {
	Inflations            uint64
	Deflations            uint64
	BytesReclaimed        uint64
	BytesReturned         uint64
	CurrentReclaimedBytes int64
	Errors                uint64
}

type BalloonReclaimController struct {
	driver       BalloonDriver
	policyMu     sync.RWMutex
	cfg          BalloonReclaimConfig
	disabled     bool
	policyCtx    context.Context
	cancelPolicy context.CancelFunc

	// mu protects membership and entry fields. Never wait for opMu or a
	// driver call with mu held. Metrics readers need neither lock.
	mu                sync.Mutex
	entries           map[string]*balloonEntry
	hasUnknownCustody func(string) bool
	psi               *PSIPressureController
	psiRoot           string

	inflations, deflations        atomic.Uint64
	bytesReclaimed, bytesReturned atomic.Uint64
	currentReclaimedBytes         atomic.Int64
	errors                        atomic.Uint64
}

type balloonEntry struct {
	id   string
	opMu sync.Mutex // Serializes mutations, including retirement of this ID.

	initialized    bool
	patchUncertain bool
	targetMiB      int64
	lastActiveAt   time.Time
	lastAdjustedAt time.Time
	wakeSeq        uint64 // Activity fences a poll even before a wake obtains opMu.
	revision       uint64 // A newer observation or target mutation invalidates older plans.

	hasPressureSample bool
	lastOOMKill       int64
	lastAllocStall    int64
	lastDirectReclaim int64
	lastMajorFaults   int64
	lastSwapIn        int64
}

func NewBalloonReclaimController(driver BalloonDriver, cfg BalloonReclaimConfig) (*BalloonReclaimController, error) {
	if driver == nil {
		return nil, errors.New("balloon reclaim requires a driver")
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	policyCtx, cancelPolicy := context.WithCancel(context.Background())
	return &BalloonReclaimController{
		driver: driver, cfg: cfg, entries: make(map[string]*balloonEntry),
		policyCtx: policyCtx, cancelPolicy: cancelPolicy,
	}, nil
}

func (cfg *BalloonReclaimConfig) normalize() error {
	cfg.MinGuestHeadroomMiB = cmp.Or(cfg.MinGuestHeadroomMiB, 128)
	cfg.MaxReclaimRatio = cmp.Or(cfg.MaxReclaimRatio, 0.50)
	cfg.MinStepMiB = cmp.Or(cfg.MinStepMiB, 16)
	cfg.IdleDwellTime = cmp.Or(cfg.IdleDwellTime, 10*time.Second)
	cfg.Cooldown = cmp.Or(cfg.Cooldown, 5*time.Second)
	cfg.PressureHighWatermark = cmp.Or(cfg.PressureHighWatermark, 0.80)
	cfg.PressureLowWatermark = cmp.Or(cfg.PressureLowWatermark, 0.60)
	cfg.StatsPollingIntervalS = cmp.Or(cfg.StatsPollingIntervalS, 1)
	const maxWorkers = 16
	cfg.MaxConcurrency = min(cmp.Or(cfg.MaxConcurrency, maxWorkers), maxWorkers)
	cfg.PerVMTimeout = cmp.Or(cfg.PerVMTimeout, 250*time.Millisecond)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MinGuestHeadroomMiB < 0 || cfg.MinStepMiB < 0 || cfg.MinStepMiB > math.MaxInt64/2 || cfg.IdleDwellTime < 0 || cfg.Cooldown < 0 ||
		cfg.StatsPollingIntervalS < 0 || cfg.MaxConcurrency < 0 || cfg.PerVMTimeout < 0 ||
		cfg.SweepIntervalSeconds < 0 || int64(cfg.SweepIntervalSeconds) > math.MaxInt64/int64(time.Second) {
		return errors.New("invalid balloon reclaim limit or interval")
	}
	if !(0 < cfg.MaxReclaimRatio && cfg.MaxReclaimRatio < 1) {
		return errors.New("balloon reclaim ratio must be between zero and one")
	}
	if !(0 < cfg.PressureLowWatermark && cfg.PressureLowWatermark < cfg.PressureHighWatermark && cfg.PressureHighWatermark < 1) {
		return errors.New("balloon pressure watermarks must satisfy 0 < low < high < 1")
	}
	return nil
}

// Retain live target and wake state across changes. A disabled controller
// still returns memory already reclaimed, including uncertain PATCHes.
func (c *BalloonReclaimController) applyPolicy(cfg *BalloonReclaimConfig) {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	c.cancelPolicy()
	c.policyCtx, c.cancelPolicy = context.WithCancel(context.Background())
	c.disabled = cfg == nil
	if cfg != nil {
		c.cfg = *cfg
	}
}

// SetPSI supplies pressure for standalone sweeps without an agent sample.
func (c *BalloonReclaimController) SetPSI(ctrl *PSIPressureController, cgroupRoot string) {
	c.mu.Lock()
	c.psi, c.psiRoot = ctrl, cgroupRoot
	c.mu.Unlock()
}

func (c *BalloonReclaimController) Metrics() BalloonReclaimMetrics {
	return BalloonReclaimMetrics{
		Inflations:            c.inflations.Load(),
		Deflations:            c.deflations.Load(),
		BytesReclaimed:        c.bytesReclaimed.Load(),
		BytesReturned:         c.bytesReturned.Load(),
		CurrentReclaimedBytes: c.currentReclaimedBytes.Load(),
		Errors:                c.errors.Load(),
	}
}

func (c *BalloonReclaimController) entryLocked(id string) *balloonEntry {
	e := c.entries[id]
	if e == nil {
		e = &balloonEntry{id: id}
		c.entries[id] = e
	}
	return e
}

func (c *BalloonReclaimController) hardMaxMiB(assigned int64) int64 {
	byRatio := int64(math.Floor(float64(assigned) * c.cfg.MaxReclaimRatio))
	return min(byRatio, max(0, assigned-c.cfg.MinGuestHeadroomMiB))
}

func (c *BalloonReclaimController) ConfigureSandboxDefault(ctx context.Context, sandboxID string, assignedMemoryMiB int64) (worker.FCBalloonConfigureResult, error) {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	if c.disabled {
		return worker.FCBalloonConfigureResult{}, nil
	}
	return c.configureSandbox(ctx, sandboxID, assignedMemoryMiB, worker.FCBalloonConfig{
		DeflateOnOOM:          true,
		StatsPollingIntervalS: c.cfg.StatsPollingIntervalS,
	})
}

func (c *BalloonReclaimController) ConfigureSandbox(ctx context.Context, sandboxID string, assignedMemoryMiB int64, cfg worker.FCBalloonConfig) (worker.FCBalloonConfigureResult, error) {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	if c.disabled {
		return worker.FCBalloonConfigureResult{}, nil
	}
	return c.configureSandbox(ctx, sandboxID, assignedMemoryMiB, cfg)
}

func (c *BalloonReclaimController) configureSandbox(ctx context.Context, sandboxID string, assignedMemoryMiB int64, cfg worker.FCBalloonConfig) (worker.FCBalloonConfigureResult, error) {
	if !identifier.MatchString(sandboxID) || assignedMemoryMiB <= 0 || cfg.AmountMiB < 0 || cfg.AmountMiB > c.hardMaxMiB(assignedMemoryMiB) || cfg.StatsPollingIntervalS < 0 {
		c.errors.Add(1)
		return worker.FCBalloonConfigureResult{}, errors.New("invalid sandbox or unsafe initial balloon configuration")
	}
	// Configuration can start a new lifetime if a concurrent ForgetSandbox
	// retired the old entry while we were waiting for its last mutation.
	var e *balloonEntry
	for {
		c.mu.Lock()
		e = c.entryLocked(sandboxID)
		c.mu.Unlock()
		e.opMu.Lock()
		c.mu.Lock()
		current := c.entries[sandboxID] == e
		c.mu.Unlock()
		if current {
			break
		}
		e.opMu.Unlock()
	}
	defer e.opMu.Unlock()
	cfg.DeflateOnOOM = true
	res, err := c.driver.ConfigureBalloon(ctx, sandboxID, cfg)
	if err != nil {
		c.errors.Add(1)
		return worker.FCBalloonConfigureResult{}, err
	}
	c.mu.Lock()
	c.recordTargetLocked(e, cfg.AmountMiB)
	e.lastAdjustedAt = time.Time{} // Initial configuration is not a reconcile step.
	e.hasPressureSample = false
	c.mu.Unlock()
	return res, nil
}

// recordTargetLocked accounts for a confirmed mutation, not an observation of
// a balloon that was already present when the controller first saw the VM.
func (c *BalloonReclaimController) recordTargetLocked(e *balloonEntry, target int64) {
	delta := target - e.targetMiB
	if delta > 0 {
		c.inflations.Add(1)
		c.bytesReclaimed.Add(uint64(delta) << 20)
	} else if delta < 0 {
		c.deflations.Add(1)
		c.bytesReturned.Add(uint64(-delta) << 20)
	}
	c.currentReclaimedBytes.Add(delta << 20)
	e.initialized = true
	e.patchUncertain = false
	e.targetMiB = target
	e.revision++
}

// Caller holds e.opMu, but not c.mu. A failed PATCH may have been applied;
// keep accounting at the last confirmed target until a fresh poll or mutation.
func (c *BalloonReclaimController) setTarget(ctx context.Context, e *balloonEntry, target int64) error {
	if err := c.driver.SetBalloonTarget(ctx, e.id, target); err != nil {
		c.mu.Lock()
		e.initialized = false
		e.patchUncertain = true
		e.revision++ // A poll started before the PATCH cannot resolve it.
		c.mu.Unlock()
		c.errors.Add(1)
		return fmt.Errorf("set balloon target for %s: %w", e.id, err)
	}
	now := c.cfg.Now()
	c.mu.Lock()
	if !e.initialized && e.targetMiB == 0 && target == 0 {
		c.deflations.Add(1) // An untracked wake confirmed zero, with unknown bytes returned.
	}
	c.recordTargetLocked(e, target)
	e.lastAdjustedAt = now
	c.mu.Unlock()
	return nil
}

func (e *balloonEntry) markActiveLocked(at time.Time) {
	if at.After(e.lastActiveAt) {
		e.lastActiveAt = at
	}
	e.wakeSeq++
}

func (c *BalloonReclaimController) MarkSandboxActive(sandboxID string, at time.Time) {
	if !identifier.MatchString(sandboxID) {
		return
	}
	c.mu.Lock()
	c.entryLocked(sandboxID).markActiveLocked(at)
	c.mu.Unlock()
}

func (c *BalloonReclaimController) DeflateForWake(ctx context.Context, sandboxID string) error {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	if !identifier.MatchString(sandboxID) {
		c.errors.Add(1)
		return errors.New("invalid sandbox ID for balloon wake")
	}
	now := c.cfg.Now()
	c.mu.Lock()
	e := c.entries[sandboxID]
	if c.disabled && (e == nil || e.targetMiB == 0 && !e.patchUncertain) {
		c.mu.Unlock()
		return nil
	}
	e = c.entryLocked(sandboxID)
	e.markActiveLocked(now)
	c.mu.Unlock()
	return c.deflate(ctx, e)
}

func (c *BalloonReclaimController) deflate(ctx context.Context, e *balloonEntry) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	c.mu.Lock()
	skip := c.entries[e.id] != e || (e.initialized && e.targetMiB == 0)
	fenced := c.hasUnknownCustody
	c.mu.Unlock()
	// Disabled policy drains controller entries, not the live candidate list.
	if skip || fenced != nil && fenced(e.id) {
		return nil
	}
	return c.setTarget(ctx, e, 0)
}

func (c *BalloonReclaimController) DeflateOnPressureDrop(ctx context.Context) error {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	return c.deflateAll(ctx)
}

func (c *BalloonReclaimController) deflateIfDisabled(ctx context.Context) (bool, error) {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	if !c.disabled {
		return false, nil
	}
	return true, c.deflateAll(ctx)
}

func (c *BalloonReclaimController) deflateAll(ctx context.Context) error {
	c.mu.Lock()
	var inflated []*balloonEntry
	for _, e := range c.entries {
		if e.targetMiB > 0 || e.patchUncertain {
			inflated = append(inflated, e)
		}
	}
	c.mu.Unlock()
	var errs []error
	for _, e := range inflated {
		attempt, cancel := context.WithTimeout(ctx, c.cfg.PerVMTimeout)
		err := c.deflate(attempt, e)
		cancel()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *BalloonReclaimController) ForgetSandbox(sandboxID string) {
	c.mu.Lock()
	e := c.entries[sandboxID]
	c.mu.Unlock()
	if e == nil {
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	c.mu.Lock()
	if c.entries[sandboxID] == e {
		delete(c.entries, sandboxID)
		c.currentReclaimedBytes.Add(-e.targetMiB << 20)
	}
	c.mu.Unlock()
}

// A plan holds no locks between sampling and allocation. Entry identity
// fences removal/reuse; wakeSeq and revision fence activity and target changes.
type balloonPlan struct {
	entry          *balloonEntry
	decision       *BalloonReconcileDecision
	wakeSeq        uint64
	revision       uint64
	hardMax        int64
	safeMax        int64
	desired        int64
	hasStats       bool
	lastActiveAt   time.Time
	lastAdjustedAt time.Time
}

func (c *BalloonReclaimController) staleLocked(p *balloonPlan) bool {
	e := p.entry
	switch {
	case c.entries[e.id] != e:
		p.decision.Action = "skipped_state"
	case e.wakeSeq != p.wakeSeq:
		p.decision.Action = "skipped_active"
	case e.revision != p.revision:
		p.decision.Action = "unchanged"
	default:
		return false
	}
	return true
}

func (c *BalloonReclaimController) prepare(candidate SandboxBalloonCandidate, d *BalloonReconcileDecision, now time.Time, idleDwell time.Duration) balloonPlan {
	id := candidate.SandboxID
	d.SandboxID = id
	if !identifier.MatchString(id) || candidate.AssignedMemoryMiB <= 0 || (candidate.State != "running" && candidate.State != "ready") {
		d.Action = "skipped_state"
		return balloonPlan{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entryLocked(id)
	d.PreviousTargetMiB, d.NewTargetMiB = e.targetMiB, e.targetMiB
	if candidate.ActivelyExecuting {
		e.markActiveLocked(now)
		d.Action = "skipped_active"
		return balloonPlan{}
	}
	if candidate.LastActiveAt.After(e.lastActiveAt) {
		e.markActiveLocked(candidate.LastActiveAt)
	}
	// A recently active guest cannot inflate, but an existing or uncertain
	// target still needs to be checked for a mandatory safety deflation.
	if e.targetMiB == 0 && !e.patchUncertain && !e.lastActiveAt.IsZero() && now.Sub(e.lastActiveAt) < idleDwell {
		d.Action = "skipped_idle_dwell"
		return balloonPlan{}
	}
	return balloonPlan{
		entry: e, decision: d, wakeSeq: e.wakeSeq, revision: e.revision,
		hardMax: c.hardMaxMiB(candidate.AssignedMemoryMiB), lastActiveAt: e.lastActiveAt,
	}
}

// These counters are cumulative. The first sample of a guest lifetime only
// establishes a baseline; a stable or reset counter is not fresh pressure.
func (e *balloonEntry) recordPressureLocked(s *worker.FCBalloonStats) bool {
	increased := e.hasPressureSample && (s.OOMKill > e.lastOOMKill || s.AllocStall > e.lastAllocStall ||
		s.DirectReclaim > e.lastDirectReclaim || s.MajorFaults > e.lastMajorFaults || s.SwapIn > e.lastSwapIn)
	e.lastOOMKill, e.lastAllocStall, e.lastDirectReclaim = s.OOMKill, s.AllocStall, s.DirectReclaim
	e.lastMajorFaults, e.lastSwapIn = s.MajorFaults, s.SwapIn
	e.hasPressureSample = true
	return increased
}

func (c *BalloonReclaimController) observe(ctx context.Context, p *balloonPlan) {
	e, d := p.entry, p.decision
	// A slow read must not delay a wake or retirement. Accept its result only
	// under opMu, after checking that no mutation overtook the read.
	pollCtx, cancel := context.WithTimeout(ctx, c.cfg.PerVMTimeout)
	stats, err := c.driver.GetBalloonStats(pollCtx, e.id)
	cancel()
	if err != nil {
		c.errors.Add(1)
		d.Action, d.Err = "error", fmt.Errorf("get balloon statistics for %s: %w", e.id, err)
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.staleLocked(p) {
		return
	}
	e.revision++
	p.revision = e.revision
	p.safeMax = p.hardMax
	if !e.initialized {
		observed := max(0, stats.TargetMiB, stats.ActualMiB)
		c.currentReclaimedBytes.Add((observed - e.targetMiB) << 20)
		e.targetMiB = observed
		e.initialized = true
		e.patchUncertain = false
	} else if stats.TargetMiB >= 0 && e.targetMiB != stats.TargetMiB {
		c.currentReclaimedBytes.Add((stats.TargetMiB - e.targetMiB) << 20)
		e.targetMiB = stats.TargetMiB
	}
	current := e.targetMiB
	d.PreviousTargetMiB, d.NewTargetMiB = current, current
	if e.recordPressureLocked(&stats) {
		if current == 0 {
			d.Action = "skipped_guest_pressure"
			return
		}
		// A safety ceiling bypasses cooldown and makes the allocator cover
		// the returned memory with spare capacity on healthy siblings.
		step := max(1, c.cfg.MinStepMiB, current/4)
		p.safeMax = min(p.safeMax, max(0, current-step))
	}
	p.lastAdjustedAt = e.lastAdjustedAt
	p.hasStats = stats.HasGuestMemoryStats()
	if p.hasStats {
		avail := stats.EffectiveAvailableBytes() >> 20
		actual := min(max(0, stats.ActualMiB), math.MaxInt64-avail)
		p.safeMax = min(p.safeMax, max(0, actual+avail-c.cfg.MinGuestHeadroomMiB))
	}
}

func (p *balloonPlan) skipTarget(now time.Time, policy balloonSweepPolicy) string {
	current := p.decision.PreviousTargetMiB
	switch {
	case p.safeMax < current:
		return ""
	case !p.lastActiveAt.IsZero() && now.Sub(p.lastActiveAt) < policy.idleDwell:
		return "skipped_idle_dwell"
	case !p.hasStats && !(policy.low && current > 0):
		return "skipped_no_stats"
	case !p.lastAdjustedAt.IsZero() && now.Sub(p.lastAdjustedAt) < policy.cooldown:
		return "skipped_cooldown"
	default:
		return ""
	}
}

func canInflateBalloon(plans []balloonPlan, now time.Time, policy balloonSweepPolicy) bool {
	for i := range plans {
		p := &plans[i]
		if p.decision.Action == "" && p.safeMax > p.decision.PreviousTargetMiB && p.skipTarget(now, policy) == "" {
			return true
		}
	}
	return false
}

type balloonSweepPolicy struct {
	observedAt          time.Time
	high, low           bool
	deficitMiB, minStep int64
	idleDwell, cooldown time.Duration
}

func (c *BalloonReclaimConfig) sweepPolicy(p HostMemoryPressure) balloonSweepPolicy {
	s := balloonSweepPolicy{observedAt: p.observedAt, idleDwell: c.IdleDwellTime, cooldown: c.Cooldown, minStep: c.MinStepMiB}
	if p.psiStale {
		// A failed read authorizes no pressure-driven adjustments, but
		// the sweep must still apply mandatory guest safety deflations.
		return s
	}
	available := min(p.TotalBytes, max(0, p.AvailableBytes))
	used := float64(p.TotalBytes-available) / float64(p.TotalBytes)
	required := min(p.TotalBytes, p.TargetFreeBytes)
	if required <= 0 {
		required = int64(math.Ceil(float64(p.TotalBytes) * (1 - c.PressureHighWatermark)))
	}
	explicitDeficit := p.TargetFreeBytes > 0 && available < required
	s.high = used >= c.PressureHighWatermark || explicitDeficit
	s.low = used <= c.PressureLowWatermark && !explicitDeficit
	if required > available {
		s.deficitMiB = 1 + (required-available-1)>>20 // Ceiling without overflowing at MaxInt64.
	}
	if psi := p.PSI; psi.Supported {
		s.low = s.low && psi.DeflateBalloon
		switch psi.MemoryLevel {
		case PressureLevelElevated:
			s.high, s.low = true, false
			s.idleDwell /= 2
			s.cooldown /= 2
			s.deficitMiB = max(s.deficitMiB, s.minStep, (p.TotalBytes>>20)/20)
		case PressureLevelHigh:
			s.high, s.low = true, false
			s.idleDwell /= 4
			s.cooldown = 0
			s.deficitMiB = max(s.deficitMiB, s.minStep*2, (p.TotalBytes>>20)/10)
			s.minStep = max(1, s.minStep/2)
		}
	}
	return s
}

// Allocate whole MiB proportionally, then give the remaining single MiB to
// sandboxes in ID order. No floating-point rounding or overflowing product.
func distributeBalloonReclaim(plans []balloonPlan, deficit int64) {
	var total int64
	for i := range plans {
		p := &plans[i]
		if p.decision.Action != "" {
			continue
		}
		current := p.decision.PreviousTargetMiB
		if current > p.safeMax {
			deficit += current - p.safeMax
		} else {
			total += p.safeMax - current
		}
	}
	if total == 0 || deficit == 0 {
		return
	}
	budget := min(deficit, total)
	left := budget
	for i := range plans {
		p := &plans[i]
		room := p.safeMax - p.decision.PreviousTargetMiB
		if p.decision.Action != "" || room <= 0 {
			continue
		}
		hi, lo := bits.Mul64(uint64(budget), uint64(room))
		share, _ := bits.Div64(hi, lo, uint64(total))
		p.desired += int64(share)
		left -= int64(share)
	}
	if left > 0 {
		slices.SortFunc(plans, func(a, b balloonPlan) int { return cmp.Compare(a.entry.id, b.entry.id) })
		for i := range plans {
			p := &plans[i]
			if p.decision.Action == "" && p.desired < p.safeMax {
				p.desired++
				left--
				if left == 0 {
					break
				}
			}
		}
	}
}

func (c *BalloonReclaimController) apply(ctx context.Context, p *balloonPlan, minStep int64) {
	e, d := p.entry, p.decision
	current := d.PreviousTargetMiB
	delta := max(current, p.desired) - min(current, p.desired)
	if delta == 0 {
		d.Action = "unchanged"
		return
	}
	if current <= p.safeMax && delta < minStep && p.desired != 0 {
		d.Action = "skipped_hysteresis"
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	c.mu.Lock()
	stale := c.staleLocked(p)
	c.mu.Unlock()
	if stale {
		return
	}
	// A compensating wake PATCH needs its own deadline, even if the first
	// PATCH consumed nearly all of its timeout.
	setTarget := func(target int64) error {
		patchCtx, cancel := context.WithTimeout(ctx, c.cfg.PerVMTimeout)
		defer cancel()
		return c.setTarget(patchCtx, e, target)
	}
	if err := setTarget(p.desired); err != nil {
		d.Action, d.Err = "error", err
		return
	}
	d.NewTargetMiB = p.desired
	if p.desired < current {
		d.Action = "deflated"
		return
	}
	d.Action = "inflated"
	// If activity arrived after dispatch, the PATCH cannot be unsent. Undo
	// it before releasing opMu; a waiting wake then sees a confirmed zero.
	c.mu.Lock()
	woken := e.wakeSeq != p.wakeSeq
	c.mu.Unlock()
	if woken {
		if err := setTarget(0); err != nil {
			d.Action, d.Err = "error", err
			return
		}
		d.NewTargetMiB, d.Action = 0, "skipped_active"
	}
}

// Each worker owns one plan and its candidate's decision at a time. Join
// before sorting plans for allocation or reading decisions for the report.
func (c *BalloonReclaimController) runPlans(plans []balloonPlan, run func(*balloonPlan)) {
	workers := min(c.cfg.MaxConcurrency, len(plans))
	if workers < 2 {
		for i := range plans {
			run(&plans[i])
		}
		return
	}
	jobs := make(chan *balloonPlan)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for p := range jobs {
				run(p)
			}
		})
	}
	for i := range plans {
		jobs <- &plans[i]
	}
	close(jobs)
	wg.Wait()
}

// Reconcile samples eligible guests, shares one host deficit, then applies
// still-current plans. A failed guest does not prevent work on its siblings.
func (c *BalloonReclaimController) Reconcile(ctx context.Context, pressure HostMemoryPressure, candidates []SandboxBalloonCandidate) (BalloonReconcileReport, error) {
	return c.reconcile(ctx, pressure, candidates, nil, nil)
}

func (c *BalloonReclaimController) reconcile(ctx context.Context, pressure HostMemoryPressure, candidates []SandboxBalloonCandidate,
	reclaim standbyReclaimer, sample func(context.Context) (HostMemoryPressure, error),
) (BalloonReconcileReport, error) {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	if c.disabled {
		return BalloonReconcileReport{}, c.deflateAll(ctx)
	}
	if pressure.TotalBytes <= 0 {
		c.errors.Add(1)
		return BalloonReconcileReport{Errors: 1}, errBalloonHostMemoryTotal
	}
	if !pressure.PSI.Supported {
		c.mu.Lock()
		ctrl, root := c.psi, c.psiRoot
		c.mu.Unlock()
		if ctrl != nil {
			dec, err := ctrl.Sample(root)
			if err != nil {
				dec = ctrl.Snapshot()
				pressure.psiStale = dec.Supported
			}
			pressure.PSI = dec
		}
	}
	policy := c.cfg.sweepPolicy(pressure)
	now := c.cfg.Now()
	report := BalloonReconcileReport{Decisions: make([]BalloonReconcileDecision, len(candidates))}
	plans := make([]balloonPlan, 0, len(candidates))
	for i, candidate := range candidates {
		p := c.prepare(candidate, &report.Decisions[i], now, policy.idleDwell)
		if p.entry != nil {
			plans = append(plans, p)
		}
	}
	c.runPlans(plans, func(p *balloonPlan) { c.observe(ctx, p) })
	if policy.high && reclaim != nil && canInflateBalloon(plans, now, policy) {
		deflateUnsafe := func() {
			c.runPlans(plans, func(p *balloonPlan) {
				if p.decision.Action == "" && p.safeMax < p.decision.PreviousTargetMiB {
					p.desired = p.safeMax
					c.apply(ctx, p, policy.minStep)
				}
			})
		}
		// Return unsafe guest targets before waiting for a standby.
		deflateUnsafe()
		generation := c.policyCtx
		var fresh bool
		var err error
		policy, fresh, err = c.reclaimStandbys(ctx, policy, reclaim, sample)
		switch {
		case c.disabled:
			return report.finish(c.deflateAll(ctx))
		case ctx.Err() != nil:
			return report.finish(ctx.Err())
		case generation.Err() != nil:
			return report.finish(nil) // A policy change invalidated the pending plans.
		}
		now = c.cfg.Now()
		if fresh || err != nil {
			// Even when host pressure drops or eviction fails, the wait can
			// outlast the previous headroom sample. Refresh pending guests.
			c.runPlans(plans, func(p *balloonPlan) {
				if p.decision.Action == "" {
					c.observe(ctx, p)
				}
			})
		}
		if err != nil {
			deflateUnsafe()
			if err == errBalloonHostMemoryTotal {
				c.errors.Add(1)
				report.Errors++
			}
			return report.finish(err)
		}
		if !fresh {
			// The initial sample predates these confirmed deflations.
			for _, p := range plans {
				if p.decision.Action == "deflated" {
					policy.deficitMiB += p.decision.PreviousTargetMiB - p.decision.NewTargetMiB
				}
			}
		}
	}
	for i := range plans {
		p := &plans[i]
		if p.decision.Action == "" {
			p.decision.Action = p.skipTarget(now, policy)
			if !policy.low {
				p.desired = min(p.decision.PreviousTargetMiB, p.safeMax)
			} else {
				p.desired = 0
			}
		}
	}
	if policy.high {
		distributeBalloonReclaim(plans, policy.deficitMiB)
	}
	c.runPlans(plans, func(p *balloonPlan) {
		if p.decision.Action == "" {
			c.apply(ctx, p, policy.minStep)
		}
	})
	return report.finish(nil)
}

// Called with the policy read lock; release it for both retirement and sampling
// so a policy update or wake never waits for standby work.
func (c *BalloonReclaimController) reclaimStandbys(ctx context.Context, policy balloonSweepPolicy,
	reclaim standbyReclaimer, sample func(context.Context) (HostMemoryPressure, error),
) (balloonSweepPolicy, bool, error) {
	cfg := c.cfg
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.policyCtx, cancel)
	defer cancel()
	defer stop()
	c.policyMu.RUnlock()
	defer c.policyMu.RLock()
	fresh := false
	for policy.high && ctx.Err() == nil {
		evicted, err := reclaim(ctx, policy.observedAt)
		if err != nil {
			return policy, fresh, err
		}
		if !evicted {
			break
		}
		pressure, err := sample(ctx)
		if err != nil {
			return policy, fresh, err
		}
		if pressure.TotalBytes <= 0 {
			return policy, fresh, errBalloonHostMemoryTotal
		}
		policy, fresh = cfg.sweepPolicy(pressure), true
	}
	return policy, fresh, nil
}

func (report BalloonReconcileReport) finish(err error) (BalloonReconcileReport, error) {
	var errs []error
	if err != nil {
		errs = append(errs, err)
	}
	for i := range report.Decisions {
		d := &report.Decisions[i]
		switch d.Action {
		case "inflated":
			report.Inflated++
		case "deflated":
			report.Deflated++
		case "unchanged", "":
			d.Action = "unchanged"
			report.Unchanged++
		case "error":
			report.Errors++
			errs = append(errs, d.Err)
		default:
			report.Skipped++
		}
	}
	return report, errors.Join(errs...)
}
