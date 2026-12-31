package nodeagent

import (
	"context"
	"errors"
	"fmt"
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
	if r.Admission(1000, vm.Geometry.MemoryBytes).Accepting || r.Status().Waiting != 1 || p.hasCandidate(vm.TemplateID, vm.TemplateIdentity) {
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
	if ok, _ := p.EvictFor(t.Context(), evictTTL, time.Time{}); ok {
		t.Fatal("standby expired too early")
	}
	setWallTime(h.agent, expires)
	if p.hasCandidate(vm.TemplateID, vm.TemplateIdentity) {
		t.Fatal("expired standby was consumed")
	}
	_, err := p.EvictFor(t.Context(), evictTTL, time.Time{})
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
	ok, err := p.EvictFor(t.Context(), evictSlots, time.Time{})
	if !ok || !errors.Is(err, lost) {
		t.Fatalf("missing retirement error: %v %v", ok, err)
	}
	setWallTime(h.agent, time.Now().Add(time.Hour))
	p.fill(t.Context())
	if p.hasCandidate(vm.TemplateID, vm.TemplateIdentity) || len(e.prepared) != 0 || h.resources.Admission(1000, vm.Geometry.MemoryBytes).Accepting {
		t.Fatal("released capacity or reused a victim of unproven retirement")
	}
	var metrics strings.Builder
	mustOK(t, p.writeMetrics(&metrics))
	for _, want := range []string{`cellglen_standby_pool{state="fenced"} 1`, `cellglen_standby_unrecovered_victims_total{reason="slots"} 1`} {
		if !strings.Contains(metrics.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	p.pause()
	e.observeExit(vm.NativeID)
	setWallTime(h.agent, time.Now().Add(2*time.Hour))
	mustOK(t, p.drain(t.Context()))
	if e.proofs.Load() == 0 || h.resources.OwnsAnonymousStandby(vm.NativeID) {
		t.Fatal("failed victim did not converge after independent exit proof")
	}
}

func TestStandbyOnlyOneClaimCanPop(t *testing.T) {
	h, e, _ := standbyHarness(t)
	vm := openStandby(t, h, e)
	p := h.agent.standbyPool
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	type claim struct {
		entry       *standbyEntry
		reservation *worker.StandbyReservation
	}
	const attempts = 16
	popped := make(chan claim, attempts)
	for i := range attempts {
		go func() {
			entry, reservation := p.TryClaim(ctx, vm.TemplateID, vm.TemplateIdentity, fmt.Sprintf("claim-%d", i))
			popped <- claim{entry, reservation}
		}()
	}
	var winner claim
	defer func() {
		if winner.reservation != nil {
			winner.reservation.Release()
		}
	}()
	for range attempts {
		select {
		case got := <-popped:
			if (got.entry == nil) != (got.reservation == nil) {
				t.Error("entry and reservation must be returned together")
			}
			if got.reservation != nil {
				if winner.reservation != nil {
					got.reservation.Release()
					t.Error("more than one reservation for a single birth")
				} else {
					winner = got
				}
			}
		case <-ctx.Done():
			t.Fatal("claims did not complete")
		}
	}
	if state := h.resources.Status(); winner.entry == nil || winner.entry.vm.NativeID != vm.NativeID ||
		state.ClaimedCPU != 1000 || h.resources.Admission(1000, vm.Geometry.MemoryBytes).Accepting {
		t.Fatalf("did not exclusively reserve the prepared birth: %+v", state)
	}
	if p.hasCandidate(vm.TemplateID, vm.TemplateIdentity) {
		t.Fatal("popped birth remained available")
	}
	p.mu.Lock()
	misses := p.metrics.claims[claimMiss]
	p.mu.Unlock()
	if misses != attempts-1 {
		t.Fatalf("claim miss count included a candidate probe: %d", misses)
	}
	winner.reservation.Release()
	winner.reservation = nil
	mustOK(t, e.consume(vm))
	p.mu.Lock()
	p.finishLocked(winner.entry, nil)
	p.mu.Unlock()
}

func holdStandbyEligibility(ctx context.Context, e *standbyTestEngine, count int) (<-chan struct{}, chan<- struct{}) {
	entered, release := make(chan struct{}, count), make(chan struct{})
	// All creates must pass the candidate hint before any can try to pop.
	e.onEligible = func() {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	return entered, release
}

func startStandbyCreates(t *testing.T, ctx context.Context, h *harness, count int, entered <-chan struct{}) <-chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	var group sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		joined := make(chan struct{})
		go func() {
			group.Wait()
			close(joined)
		}()
		select {
		case <-joined:
		case <-time.After(3 * time.Second):
			t.Error("standby creates did not exit after cancellation")
		}
	})
	done := make(chan error, count)
	a := h.agent
	for range count {
		q := h.request()
		q.StorageMode, q.StorageBindingID = "none", ""
		group.Go(func() {
			_, err := a.Create(ctx, q)
			done <- err
		})
	}
	for range count {
		select {
		case <-entered:
		case err := <-done:
			t.Fatalf("create bypassed standby eligibility: %v", err)
		case <-ctx.Done():
			t.Fatal("concurrent creates did not reach the eligibility barrier")
		}
	}
	return done
}

func awaitStandbyCreates(t *testing.T, ctx context.Context, done <-chan error, count int) {
	t.Helper()
	for finished := range count {
		select {
		case err := <-done:
			mustOK(t, err)
		case <-ctx.Done():
			t.Fatalf("completed %d/%d creates: %v", finished, count, ctx.Err())
		}
	}
}

func TestStandbyConcurrentEligibleCreatesConsumeDistinctBirths(t *testing.T) {
	const n = 3
	h, e, _ := standbyHarnessWithRAM(t, n*64<<20)
	h.cfg.StandbyPool.MaxTotalStandbys = n
	h.cfg.StandbyPool.Templates[0].TargetCount = n
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, release := holdStandbyEligibility(ctx, e, n)
	births := make(map[string]bool, n)
	for _, vm := range openStandbys(t, h, e, n) {
		births[vm.NativeID] = true
	}
	done := startStandbyCreates(t, ctx, h, n, entered)
	close(release)
	awaitStandbyCreates(t, ctx, done, n)
	p := h.agent.standbyPool
	p.mu.Lock()
	misses := p.metrics.claims[claimMiss]
	p.mu.Unlock()
	if e.cold.Load() != 0 || len(e.claimed) != n || misses != 0 {
		t.Fatalf("burst produced %d cold launches, %d claims, %d misses", e.cold.Load(), len(e.claimed), misses)
	}
	for range n {
		id := <-e.claimed
		if !births[id] {
			t.Fatal("claimed a duplicate or unexpected birth")
		}
		delete(births, id)
	}
}

func TestStandbyBurstReservesBeforePopAndQueuesColdCreates(t *testing.T) {
	const ready, creates, warm = 16, 12, 4
	const cold = creates - warm
	const memory = 64 << 20
	h, e, _ := standbyHarnessWithCapacity(t, creates, 2<<30)
	h.cfg.PortMax = h.cfg.PortMin + 32
	h.cfg.StandbyPool.MaxTotalStandbys = ready
	h.cfg.StandbyPool.Templates[0].TargetCount = ready
	e.prepared = make(chan *worker.Standby, ready+creates)
	e.retired = make(chan string, ready+creates)
	e.claimed = make(chan string, creates)
	e.acquireCold = true
	transfer := make(chan struct{})
	e.onClaim = func(ctx context.Context) {
		select {
		case <-transfer:
		case <-ctx.Done():
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	entered, release := holdStandbyEligibility(ctx, e, creates)
	births := make(map[string]bool, ready)
	for _, vm := range openStandbys(t, h, e, ready) {
		births[vm.NativeID] = true
	}
	r := h.resources
	if state := r.Status(); state.CommittedMemoryBytes != ready*memory || state.AvailableCPU != 12000 {
		t.Fatalf("wrong initial standby charges: %+v", state)
	}
	// Keep twelve planning slots, but leave CPU for just four native starts.
	busy, err := r.Acquire(ctx, "busy", h.cfg.Worker.Home, 8000, memory)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, busy.Finish(false, false)) })
	done := startStandbyCreates(t, ctx, h, creates, entered)
	close(release)

	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		state := r.ObserveCapacity(ctx)
		if len(e.claimed) == warm && state.Waiting == cold {
			// Only the twelve untouched births remain advisory. The four
			// popped ones and the competing claim are fully charged.
			if state.ClaimedCPUMilli != 12000 || state.AvailableCPUMilli != 0 || state.CommittedMemoryBytes != (warm+1)*memory ||
				e.cold.Load() != cold || len(e.retired) != 0 {
				t.Fatalf("warm reservations or cold FIFO did not hold: %+v, cold=%d retired=%d", state, e.cold.Load(), len(e.retired))
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("create finished before handoff: %v; warm=%d, resources=%+v", err, len(e.claimed), state)
		case <-ctx.Done():
			t.Fatalf("did not reach warm=%d and queued=%d: warm=%d, resources=%+v", warm, cold, len(e.claimed), state)
		case <-tick.C:
		}
	}
	close(transfer)
	awaitStandbyCreates(t, ctx, done, creates)

	if state := r.Status(); state.Waiting != 0 {
		t.Fatalf("cold FIFO did not drain: %+v", state)
	}
	if len(e.claimed) != warm || e.cold.Load() != cold || len(e.retired) != 0 {
		t.Fatalf("warm=%d, cold=%d, retired=%d", len(e.claimed), e.cold.Load(), len(e.retired))
	}
	for range warm {
		id := <-e.claimed
		if !births[id] {
			t.Fatalf("claimed duplicate or unexpected standby %q", id)
		}
		births[id] = false
	}
	p := h.agent.standbyPool
	p.mu.Lock()
	metrics := p.metrics
	retained := make(map[string]bool, ready-warm)
	for _, entry := range p.entries {
		if entry.state == standbyReady {
			retained[entry.vm.NativeID] = true
		}
	}
	p.mu.Unlock()
	for id, miss := range births {
		if retained[id] != miss || r.OwnsAnonymousStandby(id) != miss {
			t.Fatalf("wrong custody for standby %q: expected ready=%t", id, miss)
		}
	}
	if want := [len(standbyStages)]uint64{claimMiss: cold, claimSuccess: warm}; metrics.claims != want ||
		metrics.fallbacks != 0 || metrics.evictions != ([len(standbyReasons)]uint64{}) {
		t.Fatalf("unexpected standby outcomes: claims=%v fallbacks=%d evictions=%v", metrics.claims, metrics.fallbacks, metrics.evictions)
	}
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
