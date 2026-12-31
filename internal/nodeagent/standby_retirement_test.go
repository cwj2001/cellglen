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
	if !ok || !errors.Is(err, worker.ErrStandbyRetirementRetry) || p.candidate(vm.TemplateID, vm.TemplateIdentity) != nil ||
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

func TestStandbyPartialDrainWithdrawsAllCredit(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 128<<20)
	h.cfg.StandbyPool.MaxTotalStandbys = 2
	h.cfg.StandbyPool.Templates[0].TargetCount = 2
	a := &Agent{cfg: h.cfg, engine: e, resources: h.resources, lifeCtx: t.Context()}
	var err error
	a.templates, a.templateList, a.hasCatalog, err = buildAgentTemplateCatalog(h.cfg, e)
	mustOK(t, err)
	a.publishTemplateCatalog()
	p := newStandbyPool(a, e)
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
	for _, demand := range []string{"slot", "memory"} {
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
			if demand == "slot" {
				if !e.reclaim(ctx) {
					t.Fatal("slot reclaim did not join fill cancellation")
				}
			} else {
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

func TestStandbyProtectsPhysicalProfileAboveReserve(t *testing.T) {
	h, e, src := standbyHarness(t)
	vm := openStandby(t, h, e)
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
