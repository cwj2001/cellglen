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
	StandbyTemplate(id, identity string) (worker.TemplateMetadata, bool)
	PrepareStandby(context.Context, string, string, string) (*worker.Standby, error)
	ProvisionStandby(context.Context, core.Instance, core.Storage, *worker.Standby) (core.LifecycleResult, error)
	AirGappedEligible(core.Instance) bool
	RetireStandby(context.Context, *worker.Standby) error
	SetStandbySlotReclaimer(func(context.Context) bool)
}

const standbyQuietPeriod = 5 * time.Second

type standbyEntry struct {
	vm      *worker.Standby
	state   standbyState
	readyAt time.Time
}

type standbyFlight struct {
	done chan struct{}
	err  error
}

type standbyPool struct {
	agent     *Agent
	engine    standbyEngine
	resources *worker.NodeResources
	cfg       *StandbyPoolConfig
	wake      chan struct{}

	// Only transitions and charge publication take mu. The resource callback
	// never takes this lock. No helper, sample wait or cleanup runs under it.
	mu         sync.Mutex
	entries    []*standbyEntry // oldest first; only ready entries can be popped
	counts     map[string]int
	memory     int64
	next       int
	paused     chan struct{}
	quietUntil time.Time
	cancelFill context.CancelFunc
	fillDone   chan struct{}
	flight     *standbyFlight
	metrics    standbyMetrics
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
	p.engine.SetStandbySlotReclaimer(func(ctx context.Context) bool { return p.reclaim(ctx, evictSlots) })
	p.agent.wg.Go(p.replenish)
	p.agent.wg.Go(p.monitor)
}

func (p *standbyPool) blockedLocked() bool {
	return p.paused != nil || p.agent.selfFenced.Load() || p.agent.lifeCtx.Err() != nil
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

// Reserve space before preparing. Even failed retirements count against both
// hard bounds until custody is settled, not just against the resource ledger.
func (p *standbyPool) reserveFill() *standbyEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.blockedLocked(), p.fillDone != nil, len(p.entries) >= p.cfg.MaxTotalStandbys:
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
		e := &standbyEntry{state: standbyFilling, vm: &worker.Standby{
			NativeID: "sb-" + randomID()[:32], TemplateID: t.TemplateID, TemplateIdentity: info.ManifestSHA256,
			Geometry: worker.StandbyGeometry{MemoryBytes: memory},
		}}
		p.entries = append(p.entries, e)
		p.memory += memory
		p.counts[t.TemplateID]++
		p.fillDone = make(chan struct{})
		return e
	}
	return nil
}

func (p *standbyPool) fill(ctx context.Context) bool {
	if p.resources.StandbyPressure(ctx) != nil {
		p.mu.Lock()
		p.metrics.suppressed[suppressPressure]++
		p.mu.Unlock()
		return false
	}
	e := p.reserveFill()
	if e == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.agent.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	p.mu.Lock()
	p.cancelFill = cancel
	if p.blockedLocked() || p.flight != nil || p.agent.wallTime().Before(p.quietUntil) {
		cancel()
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		close(p.fillDone)
		p.fillDone, p.cancelFill = nil, nil
		p.mu.Unlock()
	}()

	v := e.vm
	meta, ok := p.engine.StandbyTemplate(v.TemplateID, v.TemplateIdentity)
	if !ok || int64(meta.Manifest.MemMiB)<<20 != v.Geometry.MemoryBytes || ctx.Err() != nil {
		p.mu.Lock()
		p.metrics.suppressed[suppressTemplate]++
		p.finishLocked(e, false)
		p.mu.Unlock()
		return false
	}
	vm, err := p.engine.PrepareStandby(ctx, v.NativeID, v.TemplateID, v.TemplateIdentity)
	p.mu.Lock()
	if err != nil {
		if errors.Is(err, worker.ErrResourceUnavailable) || errors.Is(err, worker.ErrFirecrackerSlotsExhausted) {
			p.metrics.suppressed[suppressCapacity]++
		} else {
			p.metrics.suppressed[suppressPrepare]++
		}
		p.finishLocked(e, worker.IsIndeterminateCustody(err))
		p.mu.Unlock()
		return false
	}
	e.vm = vm
	if ctx.Err() == nil && e.state == standbyFilling && !p.blockedLocked() && p.current(vm) && p.resources.PublishStandby(vm.NativeID, vm.Geometry) {
		e.state, e.readyAt = standbyReady, p.agent.wallTime()
		p.mu.Unlock()
		return true
	}
	// A fill may cross cancellation, a catalog change or a custody fence.
	// This birth was never published, so rollback belongs to the filler.
	e.state = standbyRetiring
	p.mu.Unlock()
	cleanup, stop := p.drainContext()
	defer stop()
	p.retire(cleanup, e, evictDrain)
	return false
}

func (p *standbyPool) current(vm *worker.Standby) bool {
	t, ok := p.agent.templateInfo(vm.TemplateID)
	return ok && t.Ready && t.ManifestSHA256 == vm.TemplateIdentity
}

func (p *standbyPool) finishLocked(e *standbyEntry, fenced bool) {
	if fenced {
		e.state = standbyFenced
		return
	}
	idx := slices.Index(p.entries, e)
	p.entries = slices.Delete(p.entries, idx, idx+1)
	p.memory -= e.vm.Geometry.MemoryBytes
	p.counts[e.vm.TemplateID]--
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
	return p.findLocked(id) != nil
}

// An asynchronous resource fence revokes claimability independently of the
// filler and the eviction coordinator. Anonymous custody has no agent binding.
func (p *standbyPool) fenceAnonymous(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.findLocked(id)
	if e == nil {
		return false
	}
	e.state = standbyFenced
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
			p.reclaimDeficit(ctx, func() error { return p.resources.StandbyPressure(ctx) })
			for {
				if ok, _ := p.EvictFor(ctx, evictTTL); !ok {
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
		case errors.Is(deficit, worker.ErrMemoryDeficit):
			why = evictMemory
		case errors.Is(deficit, worker.ErrDiskDeficit):
			why = evictDisk
		case errors.Is(deficit, worker.ErrInodeDeficit):
			why = evictInodes
		default:
			return
		}
		if ok, _ := p.EvictFor(ctx, why); !ok {
			return
		}
	}
}

func (p *standbyPool) reclaim(ctx context.Context, why standbyReason) bool {
	ok, _ := p.EvictFor(ctx, why)
	return ok
}

// EvictFor coalesces concurrent requests into one complete retirement. Each
// requester must re-evaluate its own deficit after joining the same sample.
func (p *standbyPool) EvictFor(ctx context.Context, why standbyReason) (bool, error) {
	p.mu.Lock()
	if ctx.Err() != nil || why != evictDrain && p.blockedLocked() {
		p.mu.Unlock()
		return false, ctx.Err()
	}
	if f := p.flight; f != nil {
		p.mu.Unlock()
		return f.wait(ctx)
	}
	now := p.agent.wallTime()
	var victim *standbyEntry
	for _, e := range p.entries {
		if e.state != standbyReady {
			continue
		}
		if why == evictTTL && !p.expired(e, now) {
			if p.current(e.vm) {
				continue
			}
			why = evictStale
		}
		victim = e
		break
	}
	if victim == nil {
		p.mu.Unlock()
		return false, nil
	}
	f := &standbyFlight{done: make(chan struct{})}
	p.flight = f
	p.resources.WithdrawStandby(victim.vm.NativeID)
	victim.state = standbyRetiring
	if p.cancelFill != nil {
		p.cancelFill()
	}
	if why != evictDrain {
		p.agent.wg.Add(1)
	}
	p.mu.Unlock()

	finish := func(cleanup context.Context) {
		f.err = p.retire(cleanup, victim, why)
		p.mu.Lock()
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

func (f *standbyFlight) wait(ctx context.Context) (bool, error) {
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-f.done:
		return true, f.err
	}
}

func (p *standbyPool) retire(ctx context.Context, e *standbyEntry, why standbyReason) error {
	start := time.Now()
	err := p.engine.RetireStandby(ctx, e.vm)
	lost := err != nil
	if why != evictDrain {
		err = errors.Join(err, p.resources.AwaitStandbySample(ctx, time.Now()))
	}
	p.mu.Lock()
	p.metrics.evictions[why]++
	p.metrics.duration[why] += time.Since(start)
	if lost {
		p.metrics.unrecovered[why]++
	}
	p.finishLocked(e, lost)
	p.mu.Unlock()
	return err
}

func (p *standbyPool) pause() {
	p.mu.Lock()
	if p.paused == nil {
		p.paused = make(chan struct{})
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
	fill := p.fillDone
	p.mu.Unlock()
	if fill != nil {
		select {
		case <-fill:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var result error
	for {
		ok, err := p.EvictFor(ctx, evictDrain)
		result = errors.Join(result, err)
		if !ok {
			return result
		}
	}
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
		slog.Warn("standby drain incomplete", "error", err)
	}
	return err
}
