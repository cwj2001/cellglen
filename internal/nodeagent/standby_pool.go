package nodeagent

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// A standby is never an agent binding. Only the worker can turn a registered
// anonymous birth into a tenant execution, or prove that it has been retired.
type standbyEngine interface {
	worker.FencedRemover
	StandbyTemplate(id, identity string) (worker.TemplateMetadata, bool)
	PrepareStandby(context.Context, string, string, string) (*worker.Standby, error)
	ProvisionStandby(context.Context, core.Instance, core.Storage, *worker.Standby, *worker.StandbyReservation) (core.LifecycleResult, error)
	AirGappedEligible(core.Instance) bool
	RetireStandby(context.Context, *worker.Standby) error
	SetStandbySlotReclaimer(func(context.Context) bool)
}

const standbyQuietPeriod = 5 * time.Second

var errStandbyRetirementPending = errors.New("standby retirement pending")

type standbyEntry struct {
	vm        *worker.Standby
	state     standbyState
	readyAt   time.Time
	networked bool
	retry     bool // excluded from claims; no irreversible retirement effect yet
}

type standbyFlight struct {
	done      chan struct{}
	err       error
	preempted bool // guarded by pool.mu; eviction owns the outcome metrics
}

type standbyPool struct {
	agent     *Agent
	engine    standbyEngine
	resources *worker.NodeResources
	cfg       *StandbyPoolConfig
	wake      chan struct{}

	// Only transitions and charge publication take mu. The resource callback
	// never takes this lock. No helper, sample wait or cleanup runs under it.
	mu                     sync.Mutex
	entries                []*standbyEntry // oldest first; only ready entries can be popped
	counts                 map[string]int
	memory                 int64
	next                   int
	paused                 chan struct{}
	quietUntil             time.Time
	cancelFill             context.CancelFunc
	filling                *standbyFlight
	recovered              []string // retained anonymous births without a reusable descriptor
	flight                 *standbyFlight
	lastSettledAt          time.Time
	probing                bool
	probeCursor            int
	probeMisses            int
	probeNextStart         int
	nextProbe, nextWarning time.Time
	probeDelay             time.Duration
	metrics                standbyMetrics
}

func newStandbyPool(a *Agent, engine standbyEngine) *standbyPool {
	return &standbyPool{agent: a, engine: engine, resources: a.resources, cfg: a.cfg.StandbyPool,
		wake: make(chan struct{}, 1), counts: make(map[string]int)}
}

func (p *standbyPool) start() {
	p.resources.SetStandbyEvictionSignal(func(error) {
		// Called under the resource mutex, even during a retirement. A wakeup
		// is only a hint: re-read the current head before choosing a victim.
		select {
		case p.wake <- struct{}{}:
		default:
		}
	})
	p.engine.SetStandbySlotReclaimer(func(ctx context.Context) bool {
		reclaimed, err := p.EvictFor(ctx, evictSlots, time.Time{})
		return reclaimed && err == nil
	})
	p.agent.wg.Go(p.replenish)
	p.agent.wg.Go(p.monitor)
}

func (p *standbyPool) blockedLocked() bool {
	return p.paused != nil || p.agent.selfFenced.Load() || p.agent.lifeCtx.Err() != nil
}

// networkStandbyAllowedLocked requires Agent.mu, taken before pool.mu.
func (p *standbyPool) networkStandbyAllowedLocked() bool {
	return p.agent.directPeer != nil && p.agent.egressAdmissionFence == ""
}

func (p *standbyPool) replenish() {
	ctx := p.agent.lifeCtx
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil && !p.agent.selfFenced.Load() {
		p.mu.Lock()
		paused := p.paused
		p.mu.Unlock()
		if paused != nil {
			select {
			case <-ctx.Done():
				return
			case <-p.agent.fenceCtx.Done():
				return
			case <-paused:
				continue
			}
		}
		// Fill serially while there is room. Every attempt rechecks foreground
		// work and physical pressure; a refusal waits for the next tick.
		if p.fill(ctx) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Recovery never republishes an anonymous birth. Without the original target
// and geometry, suppress fills until every retained owner has settled.
func (p *standbyPool) retainedLocked() bool {
	p.recovered = slices.DeleteFunc(p.recovered, func(id string) bool {
		return !p.resources.OwnsAnonymousStandby(id)
	})
	return len(p.recovered) != 0
}

// Fenced births can settle outside the pool. Check them on the periodic
// sweep, not on every iteration of the hot refill loop.
func (p *standbyPool) reapSettledLocked() int {
	p.retainedLocked()
	eligible := len(p.recovered)
	p.entries = slices.DeleteFunc(p.entries, func(e *standbyEntry) bool {
		if e.state != standbyFenced {
			return false
		}
		if p.resources.OwnsAnonymousStandby(e.vm.NativeID) {
			eligible++
			return false
		}
		p.memory -= e.vm.Geometry.MemoryBytes
		p.counts[e.vm.TemplateID]--
		return true
	})
	return eligible
}

// Fenced and recovered owners never go through ordinary retirement. Rotate a
// bounded set of dead-only proofs so one live birth cannot block its siblings.
// The worker holds removal exclusion and rechecks the ledger and helper.
func (p *standbyPool) reconcileFences(ctx context.Context) (attempted int, progress bool) {
	var batch [4]struct {
		id   string
		next int
	}
	p.mu.Lock()
	eligible := p.reapSettledLocked()
	if p.probing || ctx.Err() != nil || p.agent.wallTime().Before(p.nextProbe) {
		p.mu.Unlock()
		return 0, false
	}
	if p.probeMisses >= eligible {
		p.probeMisses = 0
	}
	count := len(p.recovered) + len(p.entries)
	limit := min(len(batch), eligible-p.probeMisses)
	cursor, n := p.probeCursor, 0
	for scanned := 0; scanned < count && n < limit; scanned++ {
		index := (cursor + scanned) % count
		if index < len(p.recovered) {
			batch[n].id = p.recovered[index]
		} else {
			e := p.entries[index-len(p.recovered)]
			if e.state != standbyFenced {
				continue
			}
			batch[n].id = e.vm.NativeID
		}
		batch[n].next = index + 1
		n++
	}
	if n == 0 {
		p.mu.Unlock()
		return 0, false
	}
	if p.probeMisses == 0 {
		p.probeNextStart = batch[0].next
	}
	p.probing = true
	p.mu.Unlock()

	// Divide the remaining sweep budget among untried births. Advance only
	// past an actual probe, even when the outer deadline cuts the batch short.
	sweep, cancel := context.WithTimeout(ctx, time.Second)
	deadline, _ := sweep.Deadline()
	for i, target := range batch[:n] {
		if !p.resources.OwnsAnonymousStandby(target.id) {
			continue
		}
		budget := time.Until(deadline) / time.Duration(n-i)
		if sweep.Err() != nil || budget <= 0 {
			break
		}
		probe, stop := context.WithTimeout(sweep, budget)
		err := p.engine.RemoveFenced(probe, core.Instance{ID: target.id})
		stop()
		cursor = target.next
		attempted++
		progress = progress || err == nil
	}
	cancel()

	p.mu.Lock()
	p.probeCursor = cursor
	p.probing = false
	if progress {
		p.probeMisses = 0
		p.reapSettledLocked()
		p.lastSettledAt = time.Now()
		p.probeDelay = 0
	} else {
		// Rotate past the first eligible owner after a full traversal,
		// not just one batch. Count only probes actually attempted.
		p.probeMisses += attempted
		if p.probeMisses == eligible {
			p.probeCursor = p.probeNextStart % count
			p.probeMisses = 0
		}
		p.probeDelay = min(30*time.Second, max(time.Second, 2*p.probeDelay))
	}
	p.nextProbe = p.agent.wallTime().Add(p.probeDelay)
	p.mu.Unlock()
	return attempted, progress
}

// Protect each ready foreground profile, not just those selected for warming.
// The resource authority applies physical reserves and startup forecasts.
func (p *standbyPool) foregroundDemand() worker.StandbyGeometry {
	var g worker.StandbyGeometry
	quota, disk := p.resources.DiskQuota()
	limit := p.resources.MemoryPoolBytes()
	for _, t := range p.agent.templateCatalogList() {
		if !t.Ready {
			continue
		}
		mb := int64(t.Profile.MemoryMB) << 20
		if worker.StartupMemoryDemand(mb, p.resources.StartupMemoryPercent()) > limit {
			continue
		}
		if disk {
			bytes := worker.SandboxDiskDemand(t.Profile.DiskSizeMB)
			if bytes > quota.MaxSandboxDiskBytes || bytes > quota.PoolBytes {
				continue
			}
			g.DiskBytes = max(g.DiskBytes, bytes)
			g.DiskInodes = quota.PerSandboxHostInodes
		}
		g.MemoryBytes = max(g.MemoryBytes, mb)
	}
	return g
}

// Reserve space before preparing. Even failed retirements count against both
// hard bounds until custody is settled, not just against the resource ledger.
func (p *standbyPool) reserveFill() *standbyEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.blockedLocked(), p.filling != nil, p.retainedLocked(), len(p.entries) >= p.cfg.MaxTotalStandbys:
		return nil
	case p.flight != nil || p.agent.wallTime().Before(p.quietUntil):
		p.metrics.suppressed[suppressQuiet]++
		return nil
	case p.agent.foregroundCreates.Load() != 0:
		p.metrics.suppressed[suppressForeground]++
		return nil
	}
	for range p.cfg.Templates {
		t := p.cfg.Templates[p.next]
		p.next = (p.next + 1) % len(p.cfg.Templates)
		if p.counts[t.TemplateID] >= t.TargetCount {
			continue
		}
		// Never use ensureTemplateResidentAndPin: it can initiate a pull.
		info, found := p.agent.templateInfo(t.TemplateID)
		if !found || !info.Ready || info.ManifestSHA256 == "" {
			p.metrics.suppressed[suppressTemplate]++
			continue
		}
		memory := int64(info.Profile.MemoryMB) << 20
		if memory > p.cfg.MaxMemoryBytes-p.memory {
			p.metrics.suppressed[suppressCapacity]++
			continue
		}
		g := worker.StandbyGeometry{MemoryBytes: memory, VCPUs: info.Profile.CPUCount}
		if p.resources.DiskQuotaEnabled() {
			g.DiskBytes = worker.SandboxDiskDemand(info.Profile.DiskSizeMB)
			g.DiskInodes = p.resources.SandboxHostInodeDemand()
		}
		e := &standbyEntry{state: standbyFilling, vm: &worker.Standby{
			NativeID: "sb-" + randomID()[:32], TemplateID: t.TemplateID, TemplateIdentity: info.ManifestSHA256, Geometry: g,
		}}
		p.entries = append(p.entries, e)
		p.memory += memory
		p.counts[t.TemplateID]++
		p.filling = &standbyFlight{done: make(chan struct{})}
		return e
	}
	return nil
}

func (p *standbyPool) fill(ctx context.Context) bool {
	e := p.reserveFill()
	if e == nil {
		return false
	}
	// Preparation is cancellable through dispatch. The worker detaches only
	// the bounded wait for an already-dispatched spawn receipt.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.agent.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	p.mu.Lock()
	p.cancelFill = cancel
	if p.blockedLocked() || p.flight != nil || p.agent.wallTime().Before(p.quietUntil) {
		cancel()
	}
	p.mu.Unlock()

	v := e.vm
	if err := p.resources.StandbyProfilePressure(ctx, p.foregroundDemand(), v.Geometry); err != nil {
		p.mu.Lock()
		p.metrics.suppressed[suppressPressure]++
		p.endFillLocked(e, nil)
		p.mu.Unlock()
		return false
	}
	meta, ok := p.engine.StandbyTemplate(v.TemplateID, v.TemplateIdentity)
	networked := !meta.Manifest.Vsock
	allowed := true
	if ok && networked {
		p.agent.mu.Lock()
		allowed = p.networkStandbyAllowedLocked()
		p.agent.mu.Unlock()
	}
	if !ok || !allowed || int64(meta.Manifest.MemMiB)<<20 != v.Geometry.MemoryBytes || ctx.Err() != nil {
		p.mu.Lock()
		p.metrics.suppressed[suppressTemplate]++
		p.endFillLocked(e, nil)
		p.mu.Unlock()
		return false
	}
	vm, err := p.engine.PrepareStandby(ctx, v.NativeID, v.TemplateID, v.TemplateIdentity)
	if err != nil {
		p.mu.Lock()
		if errors.Is(err, worker.ErrResourceUnavailable) || errors.Is(err, worker.ErrFirecrackerSlotsExhausted) {
			p.metrics.suppressed[suppressCapacity]++
		} else {
			p.metrics.suppressed[suppressPrepare]++
		}
		if vm != nil {
			e.vm = vm
		}
		p.endFillLocked(e, err)
		p.mu.Unlock()
		return false
	}
	// Publish under the same lock order as a networked claim. A fence
	// arriving during preparation must not expose the unfinished fill.
	p.agent.mu.Lock()
	p.mu.Lock()
	e.vm = vm
	if ctx.Err() == nil && e.state == standbyFilling && !p.blockedLocked() && (!networked || p.networkStandbyAllowedLocked()) &&
		p.current(vm) && p.resources.PublishStandby(vm.NativeID, vm.Geometry) {
		e.state, e.readyAt, e.networked = standbyReady, p.agent.wallTime(), networked
		p.endFillLocked(e, nil)
		p.mu.Unlock()
		p.agent.mu.Unlock()
		return true
	}
	// A fill may cross cancellation, a catalog change or a custody fence.
	// This birth was never published, so rollback belongs to the filler.
	e.state = standbyRetiring
	p.mu.Unlock()
	p.agent.mu.Unlock()
	started := time.Now()
	cleanup, cancelCleanup := p.drainContext()
	err = p.engine.RetireStandby(cleanup, vm)
	cancelCleanup()
	p.mu.Lock()
	if !p.filling.preempted {
		p.recordEvictionLocked(evictDrain, started, err != nil)
	}
	p.endFillLocked(e, err)
	p.mu.Unlock()
	return false
}

// Publication and completion of the filling flight are one cut. A concurrent
// evictor must see either the cancellable fill or the published birth.
func (p *standbyPool) endFillLocked(e *standbyEntry, err error) {
	if e.state != standbyReady && p.finishLocked(e, err) {
		p.filling.err = err
	}
	if p.paused != nil {
		p.lastSettledAt = time.Now()
	}
	close(p.filling.done)
	p.filling, p.cancelFill = nil, nil
}

func (p *standbyPool) current(vm *worker.Standby) bool {
	t, ok := p.agent.templateInfo(vm.TemplateID)
	return ok && t.Ready && t.ManifestSHA256 == vm.TemplateIdentity
}

// Only unresolved anonymous custody occupies the pool. A transferred birth
// belongs to the tenant ledger even when its execution has to be fenced.
func (p *standbyPool) finishLocked(e *standbyEntry, err error) bool {
	idx := slices.Index(p.entries, e)
	if err != nil && p.resources.OwnsAnonymousStandby(e.vm.NativeID) {
		if !p.resources.NativeCustodyUnknown(e.vm.NativeID) && !worker.IsIndeterminateCustody(err) && (errors.Is(err, worker.ErrStandbyRetirementRetry) ||
			errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
			e.state, e.retry = standbyRetiring, true
			// A transient failure must not starve later victims in a drain.
			copy(p.entries[idx:], p.entries[idx+1:])
			p.entries[len(p.entries)-1] = e
		} else {
			e.state = standbyFenced
		}
		return true
	}
	p.entries = slices.Delete(p.entries, idx, idx+1)
	p.memory -= e.vm.Geometry.MemoryBytes
	p.counts[e.vm.TemplateID]--
	return false
}

func (p *standbyPool) findLocked(id string) *standbyEntry {
	for _, e := range p.entries {
		if e.vm.NativeID == id {
			return e
		}
	}
	return nil
}

func (p *standbyPool) anonymous(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.findLocked(id) != nil || slices.Contains(p.recovered, id)
}

// An asynchronous resource fence revokes claimability independently of the
// filler and the eviction coordinator. Anonymous custody has no agent binding.
func (p *standbyPool) fenceAnonymous(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.findLocked(id)
	if e == nil {
		return slices.Contains(p.recovered, id)
	}
	if e.state == standbyReady || e.retry {
		e.state, e.retry = standbyFenced, false
	}
	return true
}

func (p *standbyPool) expired(e *standbyEntry, now time.Time) bool {
	return now.Sub(e.readyAt) >= time.Duration(p.cfg.IdleTTLSeconds)*time.Second
}

func (p *standbyPool) monitor() {
	ctx := p.agent.lifeCtx
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.agent.fenceCtx.Done():
			return
		case <-p.wake:
			p.reclaimDeficit(ctx, p.resources.StandbyHeadDeficit)
		case <-ticker.C:
			p.mu.Lock()
			paused := p.paused != nil
			p.mu.Unlock()
			if paused {
				if !p.agent.selfFenced.Load() && ctx.Err() == nil {
					_ = p.agent.drainStandbys()
				}
				continue
			}
			p.reconcileFences(ctx)
			p.mu.Lock()
			occupied := len(p.entries) != 0
			p.mu.Unlock()
			if !occupied {
				continue
			}
			g := p.foregroundDemand()
			p.reclaimDeficit(ctx, func() error { return p.resources.StandbyProfilePressure(ctx, g, worker.StandbyGeometry{}) })
			for {
				if ok, err := p.EvictFor(ctx, evictTTL, time.Time{}); !ok || err != nil {
					break
				}
			}
		}
	}
}

func (p *standbyPool) reclaimDeficit(ctx context.Context, observe func() error) {
	for ctx.Err() == nil {
		deficit := observe()
		var why standbyReason
		switch {
		case errors.Is(deficit, worker.ErrStandbyFillConflict):
			why = evictFill
		case errors.Is(deficit, worker.ErrMemoryDeficit):
			why = evictMemory
		case errors.Is(deficit, worker.ErrDiskDeficit):
			why = evictDisk
		case errors.Is(deficit, worker.ErrInodeDeficit):
			why = evictInodes
		default:
			return
		}
		if ok, err := p.EvictFor(ctx, why, time.Time{}); !ok || err != nil {
			return
		}
	}
}

func (p *standbyPool) hasFill() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.filling != nil || p.flight != nil && p.flight.preempted
}

type standbyReclaimer func(context.Context, time.Time) (bool, error)

func (p *standbyPool) pressureReclaimer(why standbyReason) standbyReclaimer {
	if p == nil {
		return nil
	}
	return func(ctx context.Context, observedAt time.Time) (bool, error) {
		return p.EvictFor(ctx, why, observedAt)
	}
}

// EvictFor coalesces concurrent requests into one complete retirement.
// Pressure callers supply the frame behind their decision. A true result
// requires that caller to resample before escalating to a tenant.
func (p *standbyPool) EvictFor(ctx context.Context, why standbyReason, observedAt time.Time) (bool, error) {
	p.mu.Lock()
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return false, err
	}
	pressure := why == evictBalloon || why == evictDemotion
	if f := p.flight; f != nil {
		p.mu.Unlock()
		ok, err := f.wait(ctx)
		if pressure && err == nil {
			p.mu.Lock()
			after := p.lastSettledAt
			p.mu.Unlock()
			err = p.awaitSettlementSample(ctx, after)
		}
		return ok, err
	}
	if after := p.lastSettledAt; pressure && !after.IsZero() && !observedAt.After(after) {
		p.mu.Unlock()
		return true, p.awaitSettlementSample(ctx, after)
	}
	if pressure && p.probing {
		p.mu.Unlock()
		return false, errStandbyRetirementPending
	}
	if why != evictDrain && p.blockedLocked() {
		pending := pressure && (p.filling != nil || slices.ContainsFunc(p.entries, func(e *standbyEntry) bool {
			return e.state == standbyReady || e.state == standbyRetiring
		}))
		p.mu.Unlock()
		if pending {
			return false, errStandbyRetirementPending
		}
		return false, nil
	}
	// Foreground work can arrive after background admission but before
	// publication. Cancel that fill first, even if it holds the only slot.
	fill := p.filling
	var victim *standbyEntry
	if fill != nil && why != evictTTL && why != evictDrain {
		fill.preempted = true
		if p.cancelFill != nil {
			p.cancelFill()
		}
	} else {
		if why != evictFill {
			victim, why = p.victimLocked(why)
		}
		if victim == nil {
			p.mu.Unlock()
			return false, nil
		}
		if victim.state == standbyReady {
			p.resources.WithdrawStandby(victim.vm.NativeID)
		}
		victim.state, victim.retry = standbyRetiring, false
	}
	started := time.Now()
	f := &standbyFlight{done: make(chan struct{}), preempted: victim == nil}
	p.flight = f
	if why != evictDrain {
		p.agent.wg.Add(1)
	}
	p.mu.Unlock()

	finish := func(cleanup context.Context) {
		var retireErr error
		if victim != nil {
			retireErr = p.engine.RetireStandby(cleanup, victim.vm)
		} else {
			_, retireErr = fill.wait(cleanup)
		}
		f.err = retireErr
		settledAt := time.Now()
		if why != evictDrain && retireErr == nil {
			f.err = p.resources.AwaitStandbySample(cleanup, settledAt)
		}
		p.mu.Lock()
		lost := retireErr != nil
		if victim != nil {
			lost = p.finishLocked(victim, retireErr)
		}
		if retireErr == nil && settledAt.After(p.lastSettledAt) {
			p.lastSettledAt = settledAt
		}
		p.recordEvictionLocked(why, started, lost)
		p.quietUntil = p.agent.wallTime().Add(standbyQuietPeriod)
		p.flight = nil
		close(f.done)
		p.mu.Unlock()
	}
	if why == evictDrain {
		finish(ctx)
		return true, f.err
	}
	// A cancelled caller (e.g. a disabled balloon policy) must be free to
	// leave immediately without interrupting native retirement.
	go func() {
		defer p.agent.wg.Done()
		cleanup, stop := p.drainContext()
		defer stop()
		finish(cleanup)
	}()
	return f.wait(ctx)
}

func (p *standbyPool) victimLocked(why standbyReason) (*standbyEntry, standbyReason) {
	now := p.agent.wallTime()
	for _, e := range p.entries {
		if e.retry {
			if why != evictDrain {
				why = evictRetry
			}
			return e, why
		}
		if e.state != standbyReady {
			continue
		}
		if why == evictTTL && !p.expired(e, now) {
			if p.current(e.vm) {
				continue
			}
			return e, evictStale
		}
		return e, why
	}
	return nil, why
}

func (f *standbyFlight) wait(ctx context.Context) (bool, error) {
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-f.done:
		return true, f.err
	}
}

func (p *standbyPool) recordEvictionLocked(why standbyReason, started time.Time, lost bool) {
	p.metrics.evictions[why]++
	p.metrics.duration[why] += time.Since(started)
	if lost {
		p.metrics.unrecovered[why]++
	}
}

// A bulk drain need not wait for a physical sample per birth. Waiting for
// one consumer never clears the barrier for another consumer's older frame.
func (p *standbyPool) awaitSettlementSample(ctx context.Context, after time.Time) error {
	wait, cancel := context.WithTimeout(ctx, agentHTTPDrainTimeout(p.agent.cfg.Worker.OperationTimeoutSeconds))
	defer cancel()
	return p.resources.AwaitStandbySample(wait, after)
}

func (p *standbyPool) pause() {
	p.mu.Lock()
	if p.paused == nil {
		p.paused = make(chan struct{})
		p.resources.WithdrawStandbyPool(p.agent.cfg.Worker.Home)
		for _, e := range p.entries {
			if e.state == standbyReady {
				e.state, e.retry = standbyRetiring, true
			}
		}
	}
	if p.cancelFill != nil {
		p.cancelFill()
	}
	p.mu.Unlock()
}

func (p *standbyPool) resume() {
	p.mu.Lock()
	if p.paused != nil {
		close(p.paused)
		p.paused = nil
	}
	p.mu.Unlock()
}

func (p *standbyPool) drainContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), agentHTTPDrainTimeout(p.agent.cfg.Worker.OperationTimeoutSeconds))
}

func (p *standbyPool) drain(ctx context.Context) error {
	p.mu.Lock()
	fill := p.filling
	limit := len(p.entries)
	if p.agent.lifeCtx.Err() != nil {
		p.probeMisses = 0 // Shutdown starts a fresh pass after the monitor stops.
	}
	p.mu.Unlock()
	if fill != nil {
		if _, err := fill.wait(ctx); err != nil && ctx.Err() != nil {
			return err
		}
	}
	var result error
	for range limit {
		ok, err := p.EvictFor(ctx, evictDrain, time.Time{})
		result = errors.Join(result, err)
		if !ok {
			break
		}
	}
	// With the monitor stopped, give every owner a chance before declaring
	// a stall. A successful settlement starts a new bounded pass.
	for {
		attempted, progress := p.reconcileFences(ctx)
		p.mu.Lock()
		if p.agent.lifeCtx.Err() == nil || ctx.Err() != nil || attempted == 0 || !progress && p.probeMisses == 0 {
			break
		}
		p.nextProbe = time.Time{}
		p.mu.Unlock()
	}
	defer p.mu.Unlock()
	if p.retainedLocked() || len(p.entries) != 0 {
		return errors.Join(result, errStandbyRetirementPending)
	}
	return result
}

func (a *Agent) drainStandbys() error {
	p := a.standbyPool
	if p == nil {
		return nil
	}
	drainCtx, cancel := p.drainContext()
	defer cancel()
	err := p.drain(drainCtx)
	if err != nil {
		p.mu.Lock()
		now := a.wallTime()
		warn := !now.Before(p.nextWarning)
		if warn {
			p.nextWarning = now.Add(time.Minute)
		}
		p.mu.Unlock()
		if warn {
			slog.Warn("standby drain incomplete", "error", err)
		}
		return err
	}
	// A newer policy may have committed while retirement ran. A failed
	// drain stays paused and the monitor retries it before refilling.
	a.mu.Lock()
	if !a.policy.Draining && !a.closed && !a.selfFenced.Load() {
		p.resume()
	}
	a.mu.Unlock()
	return nil
}
