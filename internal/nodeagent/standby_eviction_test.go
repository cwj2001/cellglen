package nodeagent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

// Done is requested when a caller actually joins the single-flight wait.
type standbyJoinContext struct {
	context.Context
	waiting chan struct{}
}

func (c standbyJoinContext) Done() <-chan struct{} {
	select {
	case c.waiting <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

func TestStandbyFIFOAndCoalescedSlotReclaim(t *testing.T) {
	h, e, _ := standbyHarness(t)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	e.onRetire = func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	vm := openStandby(t, h, e)
	p, r := h.agent.standbyPool, h.resources
	info, err := h.agent.Info(t.Context())
	mustOK(t, err)
	mustOK(t, ValidatePlacementInfo(info))
	if values := info.Placement.Capacity.Values; values == nil || *values.AvailableMemoryBytes != vm.Geometry.MemoryBytes || *values.CommittedMemoryBytes != 0 {
		t.Fatalf("invalid advisory placement: %+v", values)
	}
	if a := r.Admission(1000, vm.Geometry.MemoryBytes); !a.Accepting || r.Status().CommittedMemoryBytes != vm.Geometry.MemoryBytes {
		t.Fatalf("ready advisory vs raw: %+v / %+v", a, r.Status())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	granted := make(chan error, 1)
	go func() {
		claim, err := r.Acquire(ctx, "foreground", h.cfg.Worker.Home, 1000, vm.Geometry.MemoryBytes)
		if err == nil {
			err = claim.Finish(false, false)
		}
		granted <- err
	}()
	select {
	case <-entered:
	case err := <-granted:
		t.Fatalf("foreground completed before retirement: %v", err)
	case <-ctx.Done():
		t.Fatal("blocked FIFO head did not wake eviction")
	}
	if r.Admission(1000, vm.Geometry.MemoryBytes).Accepting || r.Status().Waiting != 1 || p.candidate(vm.TemplateID, vm.TemplateIdentity) != nil {
		t.Fatal("retiring victim was still advisory, granted, or claimable")
	}
	// A second eviction request must join the in-flight retirement, even
	// when that victim was the last ready entry. A cancelled joiner can leave.
	joined, stop := context.WithCancel(ctx)
	defer stop()
	waiting := make(chan struct{}, 1)
	joinedResult := make(chan bool, 1)
	go func() { joinedResult <- e.reclaim(standbyJoinContext{joined, waiting}) }()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("slot pressure did not join the in-flight FIFO eviction")
	}
	stop()
	if <-joinedResult {
		t.Fatal("cancelled slot claimant was given a reservation")
	}
	p.mu.Lock()
	flight := p.flight
	p.mu.Unlock()
	if flight == nil {
		t.Fatal("joiner cancelled the eviction")
	}
	before := time.Now()
	unblock()
	mustOK(t, <-granted)
	ok, err := flight.wait(ctx)
	mustOK(t, err)
	if !ok || !r.ObserveCapacity(ctx).ObservedAt.After(before) || len(e.retired) != 1 {
		t.Fatal("eviction did not wait for a fresh physical observation")
	}
	p.fill(ctx)
	if len(e.prepared) != 0 {
		t.Fatal("replenished before quiet period")
	}
	var metrics strings.Builder
	mustOK(t, p.writeMetrics(&metrics))
	if strings.Contains(metrics.String(), `cellglen_standby_refill_suppressed_total{reason="quiet"} 0`) {
		t.Fatal("quiet period did not suppress refill")
	}
	for _, want := range []string{`cellglen_standby_evictions_total{reason="memory"} 1`, `cellglen_standby_eviction_duration_seconds_total{reason="memory"}`, `cellglen_standby_refill_suppressed_total{reason="quiet"}`} {
		if !strings.Contains(metrics.String(), want) {
			t.Errorf("missing %q in %s", want, metrics.String())
		}
	}
}

func TestStandbyProactiveReserveReclaim(t *testing.T) {
	h, e, source := standbyHarness(t)
	vm := openStandby(t, h, e)
	source.mu.Lock()
	source.obs.MemoryAvailableBytes = 1
	source.mu.Unlock()
	select {
	case id := <-e.retired:
		if id != vm.NativeID || h.resources.Status().Waiting != 0 {
			t.Fatal("wrong pressure victim or foreground waiter")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("raw physical reserve violation did not trigger proactive retirement")
	}
}

func TestStandbyTTLAndRefillBounds(t *testing.T) {
	h, e, _ := standbyHarness(t)
	// A second target fits the slot cap but not the declared RAM cap. The
	// missing target is local configuration, not permission to fetch a bundle.
	h.cfg.StandbyPool.MaxTotalStandbys = 3
	h.cfg.StandbyPool.Templates[0].TargetCount = 2
	h.cfg.StandbyPool.Templates = append(h.cfg.StandbyPool.Templates, StandbyTemplateConfig{TemplateID: "absent", TargetCount: 1})
	vm := openStandby(t, h, e)
	p := h.agent.standbyPool
	p.fill(t.Context())
	p.mu.Lock()
	at := p.entries[0].readyAt
	capacity, template := p.metrics.suppressed[suppressCapacity], p.metrics.suppressed[suppressTemplate]
	p.mu.Unlock()
	if capacity == 0 || template == 0 || len(e.prepared) != 0 {
		t.Fatal("ignored memory or residency bounds")
	}
	expires := at.Add(30 * time.Second)
	setWallTime(h.agent, expires.Add(-time.Nanosecond))
	if ok, _ := p.EvictFor(t.Context(), evictTTL); ok {
		t.Fatal("standby expired too early")
	}
	setWallTime(h.agent, expires)
	if p.candidate(vm.TemplateID, vm.TemplateIdentity) != nil {
		t.Fatal("expired standby was consumed")
	}
	_, err := p.EvictFor(t.Context(), evictTTL)
	mustOK(t, err)
	if len(e.retired) != 1 || p.anonymous(vm.NativeID) {
		t.Fatal("idle TTL did not retire the standby")
	}
	setWallTime(h.agent, expires.Add(standbyQuietPeriod))
	p.fill(t.Context())
	select {
	case fresh := <-e.prepared:
		if fresh.NativeID == vm.NativeID {
			t.Fatal("recycled expired birth")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("replenishment did not resume after quiet period")
	}
}

func TestStandbyFailedVictimNeverReentersPool(t *testing.T) {
	h, e, _ := standbyHarness(t)
	lost := errors.New("retirement unproven")
	e.onRetire = func(context.Context) error { return lost }
	vm := openStandby(t, h, e)
	p := h.agent.standbyPool
	ok, err := p.EvictFor(t.Context(), evictSlots)
	if !ok || !errors.Is(err, lost) {
		t.Fatalf("missing retirement error: %v %v", ok, err)
	}
	setWallTime(h.agent, time.Now().Add(time.Hour))
	p.fill(t.Context())
	if p.candidate(vm.TemplateID, vm.TemplateIdentity) != nil || len(e.prepared) != 0 || h.resources.Admission(1000, vm.Geometry.MemoryBytes).Accepting {
		t.Fatal("released capacity or reused a victim of unproven retirement")
	}
	var metrics strings.Builder
	mustOK(t, p.writeMetrics(&metrics))
	for _, want := range []string{`cellglen_standby_pool{state="fenced"} 1`, `cellglen_standby_unrecovered_victims_total{reason="slots"} 1`} {
		if !strings.Contains(metrics.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	mustOK(t, e.consume(vm))
}

func TestStandbyOnlyOneClaimCanPop(t *testing.T) {
	h, e, _ := standbyHarness(t)
	vm := openStandby(t, h, e)
	p := h.agent.standbyPool
	var group sync.WaitGroup
	popped := make(chan *standbyEntry, 16)
	for range cap(popped) {
		group.Go(func() {
			if entry := p.candidate(vm.TemplateID, vm.TemplateIdentity); entry != nil && p.TryClaim(entry) {
				popped <- entry
			}
		})
	}
	group.Wait()
	if len(popped) != 1 || h.resources.Admission(1000, vm.Geometry.MemoryBytes).Accepting {
		t.Fatalf("claims=%d; raw charge %+v", len(popped), h.resources.Status())
	}
	entry := <-popped
	mustOK(t, e.consume(vm))
	p.mu.Lock()
	p.finishLocked(entry, nil)
	p.mu.Unlock()
}

func TestStandbyOnlyActionableDeficitsEvict(t *testing.T) {
	h, e, _ := standbyHarness(t)
	vm := openStandby(t, h, e)
	p := h.agent.standbyPool
	for _, cause := range []error{worker.ErrStartupCPUCapacity, worker.ErrResourceUnavailable} {
		p.reclaimDeficit(t.Context(), func() error { return cause })
	}
	if !p.anonymous(vm.NativeID) || len(e.retired) != 0 {
		t.Fatal("evicted for non-actionable demand")
	}
	if !e.reclaim(t.Context()) || len(e.retired) != 1 {
		t.Fatal("slot exhaustion did not await standby retirement")
	}
}
