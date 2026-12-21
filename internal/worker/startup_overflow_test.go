package worker

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestStartupOverflowQueueBoundsAndAdmission(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(map[bool]string{false: "claim-release", true: "wait-expiry"}[timeout], func(t *testing.T) {
			n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 8 << 30, StartupOverflow: &StartupOverflowConfig{Mode: "queue", MaxQueued: 1, MaxWaitSeconds: 1}}, numericReader(), 100*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "" })
			first := acquireResource(t, n, "first", 4000, 1<<30)
			a := n.Admission(1000, 1<<30)
			if !a.Accepting {
				t.Fatalf("CPU exhaustion closed queue admission: %+v", a)
			}
			type result struct {
				claim *StartupClaim
				err   error
			}
			done := make(chan result, 1)
			go func() {
				c, e := n.Acquire(context.Background(), "waiting", "/owned/home", 1000, 1<<30)
				done <- result{c, e}
			}()
			waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
			if n.Admission(1000, 1<<30).Accepting {
				t.Fatal("full queue advertised accepting")
			}
			if c, e := n.Acquire(context.Background(), "overflow", "/owned/home", 1000, 1<<30); c != nil || !errors.Is(e, ErrResourceUnavailable) {
				t.Fatalf("full queue: claim=%v err=%v", c, e)
			}
			if !timeout {
				finishResource(t, first, false, false)
			}
			select {
			case r := <-done:
				if timeout {
					if r.claim != nil || !errors.Is(r.err, ErrResourceUnavailable) {
						t.Fatalf("expiry: %+v", r)
					}
					finishResource(t, first, false, false)
				} else {
					if r.err != nil || r.claim == nil {
						t.Fatalf("release: %+v", r)
					}
					finishResource(t, r.claim, false, false)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("waiter did not complete")
			}
			var rows int
			if err := n.db.QueryRow("SELECT COUNT(*) FROM resident WHERE sid IN ('waiting','overflow')").Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if rows != 0 || len(n.claims) != 0 || n.Status().Waiting != 0 {
				t.Fatalf("refusal leaked resources: rows=%d status=%+v", rows, n.Status())
			}
		})
	}
}

func TestStartupOverflowRejectKeepsCPUHeadroomGate(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, numericReader())
	n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "reject", MaxWaitSeconds: 30}
	c := acquireResource(t, n, "first", 4000, 1<<30)
	defer finishResource(t, c, false, false)
	if n.Admission(1000, 1<<30).Accepting {
		t.Fatal("reject accepted exhausted CPU")
	}
}

func TestStartupOverflowConfigValidation(t *testing.T) {
	for _, p := range []StartupOverflowConfig{{Mode: "other", MaxQueued: 1}, {Mode: "queue"}, {Mode: "queue", MaxQueued: -1}, {Mode: "queue", MaxQueued: 10001}, {Mode: "queue", MaxQueued: 1, MaxWaitSeconds: -1}, {Mode: "queue", MaxQueued: 1, MaxWaitSeconds: 301}} {
		if _, err := NormalizeResourceConfigFields(NodeResourceConfig{StateDir: "/node", StartupOverflow: &p}); err == nil {
			t.Fatalf("accepted invalid policy: %+v", p)
		}
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, numericReader())
	p := n.StartupOverflow()
	if p.Mode != "queue" || p.MaxWaitSeconds != 0 || p.MaxSojourn() != 6*time.Second || p.MaxQueued != 8*n.MaxConcurrentStarts() {
		t.Fatalf("defaults: %+v", p)
	}
}

func TestStartupOverflowAutomaticQueueCap(t *testing.T) {
	// At 1 milliCPU per start the 4000 milliCPU fixture exceeds the cap in eight waves.
	n, err := openNodeResources(NodeResourceConfig{
		StateDir:               filepath.Join(t.TempDir(), "node"),
		MemoryPoolBytes:        8 << 30,
		StartupCPUMilliPerVCPU: 1,
	}, numericReader(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if got := n.StartupOverflow().MaxQueued; got != 10000 {
		t.Fatalf("automatic queue capacity = %d, want 10000", got)
	}
}

func TestStartupSlotSojournAndOperatorOverride(t *testing.T) {
	for _, custom := range []bool{false, true} {
		n, _ := diagnosticResourcePool(t)
		if custom {
			n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "queue", MaxQueued: 2, MaxWaitSeconds: 3}
		}
		synctest.Test(t, func(t *testing.T) {
			release, err := n.AcquireStartupSlot(t.Context(), 4000)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			done := make(chan error, 2)
			wait := func() {
				_, err := n.AcquireStartupSlot(t.Context(), 1000)
				done <- err
			}
			go wait()
			synctest.Wait()
			// The automatic queue admits until the target; an explicit queue
			// still admits at the target and rejects only when full.
			const target = 2 * time.Second
			secondArrival, deadline := target-time.Nanosecond, 6*time.Second
			if custom {
				secondArrival, deadline = target, 3*time.Second
			}
			time.Sleep(secondArrival)
			go wait()
			synctest.Wait()
			if len(done) != 0 {
				t.Fatalf("second arrival refused early (custom=%t)", custom)
			}
			time.Sleep(target - secondArrival)
			now := time.Now()
			if _, err := n.AcquireStartupSlot(t.Context(), 1000); !errors.Is(err, ErrResourceUnavailable) || time.Now() != now {
				t.Fatalf("expected immediate refusal at 2s (custom=%t): %v", custom, err)
			}
			time.Sleep(deadline - target - time.Nanosecond)
			synctest.Wait()
			if len(done) != 0 {
				t.Fatalf("waiter expired before %v", deadline)
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			if len(done) != 1 {
				t.Fatalf("unexpected completions at first deadline: %d", len(done))
			}
			if !errors.Is(<-done, ErrResourceUnavailable) || !errors.Is(<-done, ErrResourceUnavailable) {
				t.Fatal("waiter did not expire with a capacity refusal")
			}
		})
	}
}

func TestStartupAdmissionCancelledBeforeClaimObservation(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	ctx, cancel := context.WithCancel(context.Background())
	w := &resourceWaiter{ctx: ctx, sid: "cancelled-admission", owner: "/owned/home", cpu: 1000, memory: 1 << 20, declaredMemory: 1 << 20, done: make(chan struct{})}
	n.mu.Lock()
	n.queue = append(n.queue, w)
	n.drainLocked()
	n.mu.Unlock()
	<-w.done // Admission is complete, but the caller has not observed its claim.
	cancel()
	claim, err := w.result() // Shared completion path for both done and timeout races.
	if claim != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller received admitted claim: claim=%v err=%v", claim, err)
	}
	if s := n.Status(); s.ClaimedCPU != 0 || s.PendingMemoryBytes != 0 || s.CommittedMemoryBytes != 0 {
		t.Fatalf("cancelled admission leaked a reservation: %+v", s)
	}
}

func TestExpiredStartupWaiterPublishesBeforeBlockedNextLedgerQuery(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	conn, err := n.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expired := &resourceWaiter{ctx: context.Background(), sid: "expired", owner: "/owned/home", cpu: 1000, memory: 1 << 20, declaredMemory: 1 << 20, done: make(chan struct{}), deadline: time.Now().Add(-time.Second)}
	next := &resourceWaiter{ctx: context.Background(), sid: "next", owner: "/owned/home", cpu: 1000, memory: 1 << 20, declaredMemory: 1 << 20, done: make(chan struct{})}
	n.mu.Lock()
	n.queue = append(n.queue, expired, next)
	n.publishCapacityLocked()
	n.mu.Unlock()
	drained := make(chan struct{})
	go func() { n.mu.Lock(); n.drainLocked(); n.mu.Unlock(); close(drained) }()
	defer func() {
		conn.Close()
		<-drained
		if next.lease != nil {
			finishResource(t, next.lease, false, false)
		}
	}()
	select {
	case <-expired.done:
	case <-time.After(time.Second):
		t.Fatal("expired waiter was not removed")
	}
	observation := n.ObservePlacementCapacity(context.Background())
	if observation.Capacity.Waiting != 1 || observation.ActiveStartupClaims != 0 {
		t.Fatalf("expired waiter remained published while next ledger query blocked: %+v", observation)
	}
	if !errors.Is(expired.err, ErrResourceUnavailable) {
		t.Fatalf("expiry disposition: %v", expired.err)
	}
}
