package nodeagent

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

func TestStandbyEvictionObservationRetry(t *testing.T) {
	h, e, _ := standbyHarness(t)
	var allow atomic.Bool
	e.onRetire = func(context.Context) error {
		if !allow.Load() {
			return worker.ErrStandbyRetirementRetry
		}
		return nil
	}
	vm := openStandby(t, h, e)
	p := h.agent.standbyPool
	ok, err := p.EvictFor(t.Context(), evictDemotion)
	if !ok || !errors.Is(err, worker.ErrStandbyRetirementRetry) || p.hasCandidate(vm.TemplateID, vm.TemplateIdentity) ||
		h.resources.Admission(1000, vm.Geometry.MemoryBytes).Accepting {
		t.Fatalf("unproven retirement must remain charged and unclaimable: %v, %v", ok, err)
	}
	var b strings.Builder
	mustOK(t, p.writeMetrics(&b))
	if !strings.Contains(b.String(), `cellglen_standby_pool{state="retiring"} 1`) {
		t.Fatal("pre-effect observation failure was permanently fenced")
	}
	allow.Store(true)
	select {
	case id := <-e.retired:
		if id != vm.NativeID || h.resources.OwnsAnonymousStandby(id) {
			t.Fatal("retry settled a different birth")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("monitor did not retry the same retirement")
	}
}

func manualStandbyPool(t *testing.T, h *harness, e *standbyTestEngine) *standbyPool {
	t.Helper()
	a := &Agent{cfg: h.cfg, engine: e, resources: h.resources, lifeCtx: t.Context()}
	var err error
	a.templates, a.templateList, a.hasCatalog, err = buildAgentTemplateCatalog(h.cfg, e)
	mustOK(t, err)
	a.publishTemplateCatalog()
	return newStandbyPool(a, e)
}

func TestStandbyPartialDrainWithdrawsAllCredit(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 128<<20)
	h.cfg.StandbyPool.MaxTotalStandbys = 2
	h.cfg.StandbyPool.Templates[0].TargetCount = 2
	p := manualStandbyPool(t, h, e)
	if !p.fill(t.Context()) || !p.fill(t.Context()) {
		t.Fatal("could not prepare two idle standbys")
	}
	first, second := <-e.prepared, <-e.prepared
	if !h.resources.Admission(1000, 128<<20).Accepting {
		t.Fatal("expected advisory credit for both standbys")
	}
	p.pause()
	if h.resources.Admission(1000, 64<<20).Accepting || h.resources.ObserveCapacity(t.Context()).CommittedMemoryBytes != 128<<20 {
		t.Fatal("drain did not revoke both credits before native teardown")
	}
	calls := 0
	e.onRetire = func(ctx context.Context) error {
		calls++
		if calls == 2 {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := p.drain(ctx); !errors.Is(err, context.DeadlineExceeded) || len(e.retired) != 1 || <-e.retired != first.NativeID {
		t.Fatalf("expected one completed retirement and an unresolved timeout, got %v", err)
	}
	if !p.anonymous(second.NativeID) || h.resources.Admission(1000, 128<<20).Accepting {
		t.Fatal("timed-out victim released or republished")
	}
	mustOK(t, p.drain(t.Context()))
	if len(e.retired) != 1 || <-e.retired != second.NativeID || h.resources.Status().CommittedMemoryBytes != 0 {
		t.Fatal("second drain did not settle the outstanding victim")
	}
}

func TestStandbyPressureJoinsDrainAndAwaitsFreshSample(t *testing.T) {
	h, e, _ := standbyHarness(t)
	p := manualStandbyPool(t, h, e)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if !p.fill(ctx) {
		t.Fatal("could not prepare standby")
	}
	p.pause()
	if ok, err := p.EvictFor(ctx, evictDemotion); ok || !errors.Is(err, errStandbyRetirementPending) {
		t.Fatalf("unstarted drain looked exhausted: %v %v", ok, err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	e.onRetire = func(ctx context.Context) error {
		close(started)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	}
	drained := make(chan error, 1)
	go func() { drained <- p.drain(ctx) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("drain not dispatched")
	}
	results := make(chan error, 2)
	for _, reason := range []standbyReason{evictBalloon, evictDemotion} {
		waiting := make(chan struct{}, 1)
		go func() {
			ok, err := p.EvictFor(standbyJoinContext{ctx, waiting}, reason)
			if !ok && err == nil {
				err = errors.New("active drain reported exhaustion")
			}
			results <- err
		}()
		select {
		case <-waiting:
		case err := <-results:
			t.Fatalf("pressure caller did not join drain: %v", err)
		case <-ctx.Done():
			t.Fatal("pressure join timed out")
		}
	}
	before := time.Now()
	close(release)
	mustOK(t, <-drained)
	for range 2 {
		mustOK(t, <-results)
		if !h.resources.ObserveCapacity(ctx).ObservedAt.After(before) {
			t.Fatal("pressure escalation allowed without a post-retirement observation")
		}
	}
	if ok, err := p.EvictFor(ctx, evictBalloon); ok || err != nil {
		t.Fatalf("settled drain did not report genuine exhaustion: %v %v", ok, err)
	}
}

func TestStandbyIncompleteDrainRemainsArmed(t *testing.T) {
	for _, transition := range []string{"policy", "fence", "close"} {
		t.Run(transition, func(t *testing.T) {
			h, e, _ := standbyHarness(t)
			var calls atomic.Int32
			var allow atomic.Bool
			e.onRetire = func(context.Context) error {
				if calls.Add(1) == 1 || transition != "close" && !allow.Load() {
					return worker.ErrStandbyRetirementRetry
				}
				return nil
			}
			vm := openStandby(t, h, e)
			a := h.agent
			switch transition {
			case "policy":
				policy := NodePolicy{Version: 1, MaxInstances: 10, MaxSnapshots: 10, Draining: true}
				requirePending(t, a.ApplyPolicy(t.Context(), policy))
				allow.Store(true)
				mustOK(t, a.ApplyPolicy(t.Context(), policy))
			case "fence":
				a.selfFence()
				a.mu.Lock()
				armed := a.fenceStandbyPending
				a.mu.Unlock()
				if !armed {
					t.Fatal("fence forgot incomplete standby teardown")
				}
				allow.Store(true)
				a.retryFencedTeardown(t.Context())
				a.mu.Lock()
				armed = a.fenceStandbyPending
				a.mu.Unlock()
				if armed {
					t.Fatal("successful standby drain did not settle the fence")
				}
			case "close":
				mustOK(t, a.Close())
			}
			if calls.Load() < 2 || len(e.retired) != 1 || <-e.retired != vm.NativeID || a.standbyPool.anonymous(vm.NativeID) {
				t.Fatal("drain declared completion without retrying the original victim")
			}
		})
	}
}

func TestStandbyForegroundCancelsLastFillingBirth(t *testing.T) {
	for _, demand := range []string{"slot", "memory", "async"} {
		t.Run(demand, func(t *testing.T) {
			h, e, _ := standbyHarness(t)
			e.afterPrepare = func(ctx context.Context) { <-ctx.Done() }
			s, err := NewLocal(h.cfg, e, h.resources)
			mustOK(t, err)
			h.agent = s.(*Agent)
			var vm *worker.Standby
			select {
			case vm = <-e.prepared:
			case <-time.After(2 * time.Second):
				t.Fatal("no in-flight fill")
			}
			// No ready standby exists and preparation has not returned yet.
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			switch demand {
			case "slot":
				if !e.reclaim(ctx) {
					t.Fatal("slot reclaim did not join fill cancellation")
				}
			case "async":
				q := h.request()
				q.Async, q.StorageMode, q.StorageBindingID = true, "none", ""
				i, err := s.Create(ctx, q)
				mustOK(t, err)
				waitIdlePhase(t, h.agent, i.ID, "ready", time.Now().Add(3*time.Second))
				if e.cold.Load() != 1 || len(e.claimed) != 0 {
					t.Fatal("async handoff did not follow proven fill retirement")
				}
				var metrics strings.Builder
				mustOK(t, h.agent.standbyPool.writeMetrics(&metrics))
				for _, series := range []string{`evictions_total{reason="fill"} 1`, `evictions_total{reason="drain"} 0`, `unrecovered_victims_total{reason="fill"} 0`} {
					if !strings.Contains(metrics.String(), "cellglen_standby_"+series) {
						t.Errorf("missing coordinated metric %s", series)
					}
				}
			case "memory":
				claim, err := h.resources.Acquire(ctx, "foreground", e.cfg.Home, 1000, vm.Geometry.MemoryBytes)
				mustOK(t, err)
				mustOK(t, claim.Finish(false, false))
			}
			select {
			case id := <-e.retired:
				if id != vm.NativeID || h.resources.OwnsAnonymousStandby(id) {
					t.Fatal("fill did not settle")
				}
			case <-ctx.Done():
				t.Fatal("foreground left fill in custody")
			}
		})
	}
}

func TestStandbyFillEvictionCountsUnrecoveredOnce(t *testing.T) {
	h, e, _ := standbyHarness(t)
	p := manualStandbyPool(t, h, e)
	e.afterPrepare = func(ctx context.Context) { <-ctx.Done() }
	e.onRetire = func(context.Context) error { return worker.ErrStandbyRetirementRetry }
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	finished := make(chan bool, 1)
	go func() { finished <- p.fill(ctx) }()
	select {
	case <-e.prepared:
	case <-ctx.Done():
		t.Fatal("no in-flight birth")
	}
	ok, err := p.EvictFor(ctx, evictFill)
	if !ok || !errors.Is(err, worker.ErrStandbyRetirementRetry) || <-finished {
		t.Fatalf("preemption lost its retirement failure: %v %v", ok, err)
	}
	p.mu.Lock()
	m := p.metrics
	p.mu.Unlock()
	if m.evictions[evictFill] != 1 || m.duration[evictFill] <= 0 || m.unrecovered[evictFill] != 1 || m.evictions[evictDrain] != 0 {
		t.Fatalf("fill preemption reported as a drain or lost its outcome: %+v", m)
	}
	e.onRetire = nil
	p.pause()
	mustOK(t, p.drain(ctx))
}

func TestStandbySelfFenceRetriesDeadOnlyProofWithBackoff(t *testing.T) {
	h, e, _ := standbyHarness(t)
	e.onRetire = func(context.Context) error { return errors.New("unproven retirement") }
	vm := openStandby(t, h, e)
	a := h.agent
	now := time.Now()
	setWallTime(a, now)
	a.selfFence()
	before := e.proofs.Load()
	a.retryFencedTeardown(t.Context())
	if before == 0 || e.proofs.Load() != before || !h.resources.OwnsAnonymousStandby(vm.NativeID) {
		t.Fatal("live owner released or guarded proof retried during backoff")
	}
	e.observeExit(vm.NativeID)
	setWallTime(a, now.Add(time.Minute))
	a.retryFencedTeardown(t.Context())
	a.mu.Lock()
	pending := a.fenceStandbyPending
	a.mu.Unlock()
	if pending || h.resources.OwnsAnonymousStandby(vm.NativeID) || len(e.retired) != 0 {
		t.Fatal("self-fence did not settle the dead owner exclusively through fenced removal")
	}
}

func TestStandbyProtectsPhysicalProfileAboveReserve(t *testing.T) {
	h, e, src := standbyHarness(t)
	h.cfg.NodeResources.MemoryPoolBytes = 0
	vm := openStandby(t, h, e)
	// Auto sizing: the larger profile cannot fit the persisted pool and
	// must not hide the smaller, viable profile from proactive reclamation.
	snap := *h.agent.catalogSnap.Load()
	large := snap.list[0]
	large.TemplateID = "large"
	large.Profile.MemoryMB *= 2
	snap.list = []TemplateInfo{snap.list[0], large}
	h.agent.catalogSnap.Store(&snap)
	physical, ok := h.resources.ObservePhysicalMemory(t.Context())
	if !ok {
		t.Fatal("physical sample unavailable")
	}
	src.mu.Lock()
	reserve := src.obs.MemoryAvailableBytes - physical.AvailableBytes
	src.obs.MemoryAvailableBytes = reserve + vm.Geometry.MemoryBytes/2
	src.mu.Unlock()
	select {
	case id := <-e.retired:
		if id != vm.NativeID {
			t.Fatal("wrong reclaim target")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("available RAM above reserve but below one foreground profile did not trigger reclaim")
	}
	if h.resources.Admission(1000, vm.Geometry.MemoryBytes).Accepting {
		t.Fatal("retirement credited unobserved physical RAM")
	}
}
