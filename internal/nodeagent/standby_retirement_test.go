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
	ok, err := p.EvictFor(t.Context(), evictDemotion, h.resources.ObserveCapacity(t.Context()).ObservedAt)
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

func retainedStandbyIDs(t *testing.T, e *standbyTestEngine, count int) []string {
	t.Helper()
	m := e.catalog[0]
	ids := make([]string, count)
	for i := range ids {
		vm, err := e.PrepareStandby(t.Context(), "sb-"+randomID()[:32], m.ID, m.ManifestSHA256)
		mustOK(t, err)
		<-e.prepared
		mustOK(t, e.resources.RestoreCustodyFence(t.Context(), vm.NativeID))
		ids[i] = vm.NativeID
	}
	return ids
}

func TestStandbyFenceProbeFairness(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "slow first probe", true: "interrupted sweep"}[interrupt], func(t *testing.T) {
			h, e, _ := standbyHarnessWithRAM(t, 256<<20)
			p := manualStandbyPool(t, h, e)
			p.recovered = retainedStandbyIDs(t, e, 2)
			first, second := p.recovered[0], p.recovered[1]
			e.observeExit(second)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var attempts []string
			e.onProof = func(probe context.Context, id string) {
				attempts = append(attempts, id)
				if id == first {
					if interrupt {
						cancel()
					}
					<-probe.Done()
				}
			}
			p.reconcileFences(ctx)
			if interrupt {
				if len(attempts) != 1 {
					t.Fatalf("cancelled sweep attempted %v", attempts)
				}
				setWallTime(p.agent, time.Now().Add(time.Minute))
				e.onProof = func(_ context.Context, id string) { attempts = append(attempts, id) }
				p.reconcileFences(t.Context())
			}
			if len(attempts) < 2 || attempts[0] != first || attempts[1] != second ||
				!h.resources.OwnsAnonymousStandby(first) || h.resources.OwnsAnonymousStandby(second) {
				t.Fatalf("slow probe starved its dead sibling or released a live owner: %v", attempts)
			}
		})
	}
}

func TestStandbyFenceProbeRotatesAfterUnsuccessfulSweep(t *testing.T) {
	t.Run("single batch", func(t *testing.T) { checkFenceProbeRotation(t, 2, 1) })
	t.Run("multiple batches", func(t *testing.T) { checkFenceProbeRotation(t, 8, 2) })
}

func checkFenceProbeRotation(t *testing.T, owners, batches int) {
	t.Helper()
	h, e, _ := standbyHarnessWithRAM(t, 512<<20)
	p := manualStandbyPool(t, h, e)
	p.recovered = retainedStandbyIDs(t, e, owners)
	slow, live := p.recovered[0], p.recovered[1]
	e.observeExit(slow)
	e.onProof = func(ctx context.Context, id string) {
		if id == slow {
			select {
			case <-ctx.Done():
			case <-time.After(600 * time.Millisecond):
			}
		}
	}
	now := time.Now()
	sweep := func() {
		for range batches {
			setWallTime(p.agent, now)
			p.reconcileFences(t.Context())
			now = now.Add(time.Minute)
		}
	}
	sweep()
	if int(e.proofs.Load()) != owners || !h.resources.OwnsAnonymousStandby(slow) {
		t.Fatal("expected the first probe to exhaust its share of the sweep")
	}
	sweep()
	if h.resources.OwnsAnonymousStandby(slow) || !h.resources.OwnsAnonymousStandby(live) {
		t.Fatal("slow dead owner did not get the fast live owner's unused budget")
	}
}

func TestStandbyShutdownProbeBoundExcludesRetryableRetirements(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 256<<20)
	h.cfg.StandbyPool.MaxTotalStandbys = 3
	h.cfg.StandbyPool.Templates[0].TargetCount = 3
	p := manualStandbyPool(t, h, e)
	for range 3 {
		if !p.fill(t.Context()) {
			t.Fatal("failed to prepare shutdown cohort")
		}
	}
	p.pause()
	var calls int
	e.onRetire = func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("unproven retirement")
		}
		return worker.ErrStandbyRetirementRetry
	}
	life, cancel := context.WithCancel(t.Context())
	p.agent.lifeCtx = life
	cancel()
	if err := p.drain(t.Context()); !errors.Is(err, worker.ErrStandbyRetirementRetry) || !errors.Is(err, errStandbyRetirementPending) {
		t.Fatalf("shutdown lost outstanding custody: %v", err)
	}
	if calls != 3 || e.proofs.Load() != 1 {
		t.Fatalf("retirement attempts=%d, live fenced probes=%d; want 3 and 1", calls, e.proofs.Load())
	}
}

func TestStandbyCloseProbesPastLiveFenceBatch(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 512<<20)
	retainedStandbyIDs(t, e, 5)
	s, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	// Recovery order comes from a map. Select the fifth actual probe target.
	p := h.agent.standbyPool
	p.mu.Lock()
	dead := p.recovered[(p.probeCursor+4)%len(p.recovered)]
	e.observeExit(dead)
	p.mu.Unlock()
	if err := s.Close(); !errors.Is(err, errStandbyRetirementPending) {
		t.Fatalf("shutdown must retain the four live owners: %v", err)
	}
	if h.resources.OwnsAnonymousStandby(dead) || len(h.resources.AnonymousStandbys(e.cfg.Home)) != 4 {
		t.Fatal("shutdown stopped after the first four live owners")
	}
}

func TestStandbyCloseDrainsMultipleDeadFenceBatches(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 512<<20)
	ids := retainedStandbyIDs(t, e, 5)
	s, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	for _, id := range ids {
		e.observeExit(id)
	}
	mustOK(t, s.Close())
	if owners := h.resources.AnonymousStandbys(e.cfg.Home); len(owners) != 0 || h.resources.Status().CommittedMemoryBytes != 0 {
		t.Fatalf("shutdown left dead anonymous owners behind: %v", owners)
	}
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
	observedAt := h.resources.ObserveCapacity(ctx).ObservedAt
	if ok, err := p.EvictFor(ctx, evictDemotion, observedAt); ok || !errors.Is(err, errStandbyRetirementPending) {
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
			ok, err := p.EvictFor(standbyJoinContext{ctx, waiting}, reason, observedAt)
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
	if ok, err := p.EvictFor(ctx, evictBalloon, h.resources.ObserveCapacity(ctx).ObservedAt); ok || err != nil {
		t.Fatalf("settled drain did not report genuine exhaustion: %v %v", ok, err)
	}
}

func TestStandbyPressureConsumersRefreshIndependently(t *testing.T) {
	h, e, source := standbyHarness(t)
	p := manualStandbyPool(t, h, e)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if !p.fill(ctx) {
		t.Fatal("could not prepare standby")
	}
	// Hold a high-pressure frame in both consumers. Delay the demoter
	// until the balloon has already refreshed after the drain.
	source.mu.Lock()
	free := source.obs.MemoryAvailableBytes
	source.obs.MemoryAvailableBytes = 4<<30 + 1<<20
	source.mu.Unlock()
	mustOK(t, h.resources.AwaitStandbySample(ctx, time.Now()))
	high, err := p.agent.balloonPressure(ctx)
	mustOK(t, err)
	captured, resume := make(chan struct{}), make(chan struct{})
	samples := 0
	executor := &demoterTestExecutor{candidates: []DemotionCandidate{pausedForDemotion("tenant")}}
	executor.snapshot = func() (NodePressureSnapshot, error) {
		frame := h.resources.ObserveCapacity(ctx)
		samples++
		if samples == 1 {
			close(captured)
			select {
			case <-resume:
			case <-ctx.Done():
				return NodePressureSnapshot{}, ctx.Err()
			}
		}
		return NodePressureSnapshot{observedAt: frame.ObservedAt,
			RAMUtilization: utilization(frame.MemoryPoolBytes-frame.AvailableMemoryBytes, frame.MemoryPoolBytes)}, nil
	}
	d, err := newTieredDemoter(TieredDemoterConfig{}, executor, p.pressureReclaimer(evictDemotion))
	mustOK(t, err)
	defer d.Stop()
	done := sweepDemoterAsync(ctx, d)
	select {
	case <-captured:
	case <-ctx.Done():
		t.Fatal("demoter never captured pressure")
	}
	p.pause()
	source.mu.Lock()
	source.obs.MemoryAvailableBytes = free
	source.mu.Unlock()
	mustOK(t, p.drain(ctx))
	lab := newBalloonLab(t, BalloonReclaimConfig{}, "guest")
	refreshed := false
	report, err := lab.BalloonReclaimController.reconcile(ctx, high, []SandboxBalloonCandidate{balloonCandidate("guest")},
		p.pressureReclaimer(evictBalloon), func(ctx context.Context) (HostMemoryPressure, error) {
			refreshed = true
			return p.agent.balloonPressure(ctx)
		})
	close(resume)
	mustOK(t, err)
	mustOK(t, <-done)
	if !refreshed || report.Inflated != 0 || samples != 2 {
		t.Fatalf("pressure not refreshed independently: balloon=%t inflated=%d demoter samples=%d", refreshed, report.Inflated, samples)
	}
	executor.checkCalls(t)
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
	ok, err := p.EvictFor(ctx, evictFill, time.Time{})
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
