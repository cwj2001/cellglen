//go:build linux

package worker

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestStandbyAdvisoryUsesOnlyPublishedSettledCharges(t *testing.T) {
	for _, policy := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(policy), func(t *testing.T) {
			f, _, g := nativeStandbyFixture(t, policy)
			n, ctx := f.w.resources, t.Context()
			var steady int64
			if policy == Guaranteed {
				steady = g.MemoryBytes
			}
			before := n.ObserveCapacity(ctx)
			if before.CommittedMemoryBytes != steady || before.Disk.CommittedBytes != g.DiskBytes || before.Disk.CommittedInodes != g.DiskInodes {
				t.Fatalf("Finish exposed unpublished credit: %+v, disk %+v", before, before.Disk)
			}
			wrong := g
			wrong.GuestInodes++
			if n.PublishStandby(testStandbyID, wrong) || !n.PublishStandby(testStandbyID, g) || !n.PublishStandby(testStandbyID, g) {
				t.Fatal("ready publication did not authenticate exact geometry or was not idempotent")
			}
			physical, _ := n.ObservePhysicalDisk(ctx)
			projected := n.ObservePlacementCapacity(ctx).Capacity
			raw := n.Status()
			if raw.CommittedMemoryBytes != steady || raw.CommittedDiskBytes != g.DiskBytes || raw.CommittedDiskInodes != g.DiskInodes ||
				projected.Availability != "available" || projected.CommittedMemoryBytes != 0 || projected.AvailableMemoryBytes != projected.MemoryPoolBytes ||
				projected.Disk.CommittedBytes != 0 || projected.Disk.CommittedInodes != 0 || projected.Disk.AvailableBytes != projected.Disk.PoolBytes ||
				projected.Disk.AvailableInodes != projected.Disk.InodePool {
				t.Fatalf("expected one projected refund and no raw refund: raw %+v, projection %+v, disk %+v", raw, projected, projected.Disk)
			}

			// Moving physical headroom below the pool makes commitments irrelevant
			// to the decision, but still debits all unconsumed disk promises.
			n.mu.Lock()
			n.frame.memory = systemReserveBytes + (256 << 20)
			n.frame.disk.availBytes = n.cfg.Disk.HeadroomBytes + n.cfg.Disk.RecoveryReserveBytes + g.DiskBytes + (128 << 20)
			n.frame.disk.freeInodes = n.cfg.Disk.HeadroomInodes + n.cfg.Disk.RecoveryReserveInodes + g.DiskInodes + 32
			n.publishCapacityLocked()
			n.mu.Unlock()
			memory, ok := n.ObservePhysicalMemory(ctx)
			if got, valid := n.ObservePhysicalDisk(ctx); !valid || got.TotalBytes != physical.TotalBytes || got.AvailableBytes != (3<<30)+(128<<20) ||
				!ok || memory.AvailableBytes != 256<<20 {
				t.Fatalf("physical observation credited an evictable standby: %+v, %+v", got, memory)
			}
			admission := n.AdmissionWithDisk(1000, 64<<20, 129<<20, 32)
			projected = n.ObservePlacementCapacity(ctx).Capacity
			if admission.Accepting || admission.AvailableMemoryBytes != 256<<20 || admission.AvailableDiskBytes != 128<<20 || admission.AvailableDiskInodes != 32 ||
				projected.Disk.AvailableBytes != admission.AvailableDiskBytes || projected.Disk.AvailableInodes != admission.AvailableDiskInodes {
				t.Fatalf("advisory cap ignored physical or unconsumed budgets: %+v, disk %+v", admission, projected.Disk)
			}

			// Restore physical headroom to exercise transfer while the source
			// still has registered advisory credit (without explicit withdrawal).
			n.mu.Lock()
			n.frame.memory, n.frame.disk = 16<<30, testDiskFrame()
			n.publishCapacityLocked()
			n.mu.Unlock()
			claim, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			projected = n.ObservePlacementCapacity(ctx).Capacity
			if projected.Disk.CommittedBytes != g.DiskBytes || projected.Disk.CommittedInodes != g.DiskInodes ||
				projected.CommittedMemoryBytes != steady+projected.PendingMemoryBytes || n.PublishStandby(testStandbyID, g) {
				t.Fatalf("claiming standby retained advisory credit: %+v, disk %+v", projected, projected.Disk)
			}
			fcMust(t, claim.Finish(true, true))
		})
	}
}

func TestStandbyPublicationWithdrawFenceAndRetire(t *testing.T) {
	for _, action := range []string{"withdraw", "fence", "retire"} {
		t.Run(action, func(t *testing.T) {
			f, _, g := nativeStandbyFixture(t, Guaranteed)
			n, ctx := f.w.resources, t.Context()
			if !n.PublishStandby(testStandbyID, g) {
				t.Fatal("ready standby not published")
			}
			assertUnpublished := func() {
				t.Helper()
				capacity := n.ObserveCapacity(ctx)
				if capacity.CommittedMemoryBytes != g.MemoryBytes || capacity.Disk.CommittedBytes != g.DiskBytes ||
					capacity.Disk.CommittedInodes != g.DiskInodes || n.PublishStandby(testStandbyID, g) {
					t.Fatalf("standby remained evictable after %s: %+v, disk %+v", action, capacity, capacity.Disk)
				}
			}
			switch action {
			case "withdraw":
				n.WithdrawStandby(testStandbyID)
				n.WithdrawStandby(testStandbyID)
				assertUnpublished()
			case "fence":
				_ = n.markNativeCustodyUnknown(testStandbyID, errors.New("custody lost"))
				if !n.NativeCustodyUnknown(testStandbyID) {
					t.Fatal("lost standby custody was not fenced")
				}
				assertUnpublished()
			case "retire":
				home := f.w.config.Home
				fcMust(t, n.beginResidentRemoval(testStandbyID, home, true))
				defer n.endResidentRemoval(testStandbyID)
				assertUnpublished()
				fcMust(t, n.beginNativeRetirement(ctx, testStandbyID, home))
				fcMust(t, n.settleResidentRemoval(testStandbyID, home, false, false))
				if raw := n.Status(); raw.CommittedMemoryBytes != 0 || raw.CommittedDiskBytes != 0 || raw.CommittedDiskInodes != 0 {
					t.Fatalf("retirement did not release raw charges: %+v", raw)
				}
			}
		})
	}
}

type standbyAdmissionResult struct {
	claim *StartupClaim
	err   error
}

func queueStandbyTestForeground(t *testing.T, n *NodeResources, home, sid string, cpu, memory, bytes, inodes int64) (<-chan standbyAdmissionResult, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	result := make(chan standbyAdmissionResult, 1)
	go func() {
		claim, err := n.AcquireWithDisk(ctx, sid, home, cpu, memory, bytes, inodes)
		result <- standbyAdmissionResult{claim, err}
		close(result)
	}()
	t.Cleanup(func() {
		cancel()
		for r := range result {
			if r.claim != nil {
				_ = r.claim.Finish(false, false)
			}
		}
	})
	return result, cancel
}

func standbyTestSignal(n *NodeResources) <-chan error {
	signals := make(chan error, 1)
	n.SetStandbyEvictionSignal(func(err error) {
		select {
		case signals <- err:
		default:
		}
	})
	return signals
}

func requireStandbySignal(t *testing.T, n *NodeResources, signals <-chan error, want error) {
	t.Helper()
	select {
	case err := <-signals:
		if !errors.Is(err, want) || !errors.Is(err, ErrResourceUnavailable) || !errors.Is(n.StandbyHeadDeficit(), want) {
			t.Fatalf("standby eviction signal %v and current head %v, want %v", err, n.StandbyHeadDeficit(), want)
		}
	case <-time.After(time.Second):
		t.Fatalf("no eviction signal for %v", want)
	}
}

func requireStandbyWaiting(t *testing.T, r <-chan standbyAdmissionResult) {
	t.Helper()
	select {
	case result := <-r:
		if result.claim != nil {
			_ = result.claim.Finish(false, false)
		}
		t.Fatalf("foreground left FIFO before admissible settlement: %v", result.err)
	default:
	}
}

func requireStandbyGranted(t *testing.T, r <-chan standbyAdmissionResult) *StartupClaim {
	t.Helper()
	select {
	case result := <-r:
		fcMust(t, result.err)
		return result.claim
	case <-time.After(time.Second):
		t.Fatal("foreground remained blocked despite settled headroom")
		return nil
	}
}

func TestStandbyFIFOHardLimitWaitsForActualRetirement(t *testing.T) {
	f, _, g := nativeStandbyFixture(t, Guaranteed)
	n, ctx, home := f.w.resources, t.Context(), f.w.config.Home
	fixed, err := n.AcquireWithDisk(ctx, "fixed", home, 1000, (7<<30)-(128<<20), 64<<20, 4)
	fcMust(t, err)
	fcMust(t, fixed.Finish(true, true))
	if !n.PublishStandby(testStandbyID, g) || !n.AdmissionWithDisk(1000, 1<<30, 64<<20, 4).Accepting {
		t.Fatal("placed work should fit after standby release")
	}
	signals := standbyTestSignal(n)
	head, _ := queueStandbyTestForeground(t, n, home, "head", 1000, 1<<30, 64<<20, 4)
	requireStandbySignal(t, n, signals, ErrMemoryDeficit)
	tail, _ := queueStandbyTestForeground(t, n, home, "tail", 1000, 64<<20, 64<<20, 4)
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 2 })
	requireStandbyWaiting(t, head)
	requireStandbyWaiting(t, tail)
	n.WithdrawStandby(testStandbyID)
	n.mu.Lock()
	n.drainLocked()
	n.mu.Unlock()
	if n.StandbyHeadDeficit() != nil || n.Status().Waiting != 2 {
		t.Fatal("pop signaled another victim or removed the blocked foreground head")
	}
	requireStandbyWaiting(t, head)
	requireStandbyWaiting(t, tail)
	fcMust(t, f.Remove(ctx, core.Instance{ID: testStandbyID}))
	h := requireStandbyGranted(t, head)
	l := requireStandbyGranted(t, tail)
	fcMust(t, h.Finish(false, false))
	fcMust(t, l.Finish(false, false))
}

func TestStandbyFIFOFailedRetirementDropsDeficitSignal(t *testing.T) {
	f, _, g := nativeStandbyFixture(t, Guaranteed)
	n, ctx, home := f.w.resources, t.Context(), f.w.config.Home
	fixed, err := n.AcquireWithDisk(ctx, "fixed", home, 1000, 7<<30, 64<<20, 4)
	fcMust(t, err)
	fcMust(t, fixed.Finish(true, true))
	if !n.PublishStandby(testStandbyID, g) {
		t.Fatal("ready standby not published")
	}
	head, _ := queueStandbyTestForeground(t, n, home, "head", 1000, 128<<20, 64<<20, 4)
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	signals := standbyTestSignal(n)
	requireStandbySignal(t, n, signals, ErrMemoryDeficit)
	fcMust(t, n.beginResidentRemoval(testStandbyID, home, true))
	// Teardown did not prove death. Ending the attempt releases the waiter
	// with a typed deficit, not the failed victim's durable charge.
	n.endResidentRemoval(testStandbyID)
	select {
	case result := <-head:
		if result.claim != nil {
			_ = result.claim.Finish(false, false)
		}
		if !errors.Is(result.err, ErrMemoryDeficit) || n.Status().CommittedMemoryBytes != 8<<30 || n.StandbyHeadDeficit() != nil {
			t.Fatalf("failed removal granted or stranded the FIFO head: %v", result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("failed removal left an unactionable FIFO head blocked")
	}
}

func TestStandbyFIFOActionableDiskInodeAndMeasuredMemory(t *testing.T) {
	for _, want := range []error{ErrDiskDeficit, ErrInodeDeficit, ErrMemoryDeficit} {
		t.Run(want.Error(), func(t *testing.T) {
			home := t.TempDir()
			cfg, df := testDiskConfig(home), testDiskFrame()
			n, reader := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), cfg, df, MeasuredHeadroom)
			g := StandbyGeometry{VCPUs: 1, MemoryBytes: 1 << 30, DiskBytes: 1 << 30, DiskInodes: 64}
			c, err := n.AcquireStandby(t.Context(), testStandbyID, home, g)
			fcMust(t, err)
			fcMust(t, c.BeginNative())
			fcMust(t, c.Register(testStandbyBirth, "/pinned/native"))
			fcMust(t, c.Finish(true, true))
			if !n.PublishStandby(testStandbyID, g) || n.Status().CommittedMemoryBytes != 0 {
				t.Fatal("expected a standby with zero steady RAM commitment")
			}
			f, _ := nativeTestEngine(t, n, home)
			blocked := df
			switch want {
			case ErrDiskDeficit:
				blocked.availBytes = cfg.HeadroomBytes + cfg.RecoveryReserveBytes + g.DiskBytes - 1
			case ErrInodeDeficit:
				blocked.freeInodes = cfg.HeadroomInodes + cfg.RecoveryReserveInodes + g.DiskInodes - 1
			case ErrMemoryDeficit:
				reader.mu.Lock()
				reader.available = systemReserveBytes + g.MemoryBytes - 1
				reader.mu.Unlock()
			}
			reader.diskMu.Lock()
			reader.disk = blocked
			reader.diskMu.Unlock()
			n.observeSample()
			signals := standbyTestSignal(n)
			head, _ := queueStandbyTestForeground(t, n, home, "head", 1000, g.MemoryBytes, g.DiskBytes, g.DiskInodes)
			requireStandbySignal(t, n, signals, want)
			fcMust(t, f.Remove(t.Context(), core.Instance{ID: testStandbyID}))
			if n.Status().Waiting != 1 || n.StandbyHeadDeficit() != nil {
				t.Fatal("retirement imputed physical headroom before a fresh sample")
			}
			requireStandbyWaiting(t, head)
			reader.diskMu.Lock()
			reader.disk = df
			reader.diskMu.Unlock()
			reader.mu.Lock()
			reader.available = 16 << 30
			reader.mu.Unlock()
			n.observeSample()
			fcMust(t, requireStandbyGranted(t, head).Finish(false, false))
		})
	}
}

func TestStandbyFIFODoesNotEvictForCPUOrImpossibleDemand(t *testing.T) {
	f, _, g := nativeStandbyFixture(t, Guaranteed)
	n, ctx, home := f.w.resources, t.Context(), f.w.config.Home
	if !n.PublishStandby(testStandbyID, g) {
		t.Fatal("ready standby not published")
	}
	signals := standbyTestSignal(n)
	busy, err := n.AcquireWithDisk(ctx, "busy", home, 4000, 128<<20, 64<<20, 4)
	fcMust(t, err)
	head, _ := queueStandbyTestForeground(t, n, home, "cpu-only", 1000, 64<<20, 64<<20, 4)
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	if n.StandbyHeadDeficit() != nil {
		t.Fatal("CPU-only wait requested eviction")
	}
	select {
	case err := <-signals:
		if err != nil {
			t.Fatalf("CPU-only wait signalled an actionable deficit: %v", err)
		}
	default:
		t.Fatal("blocked FIFO head did not signal")
	}
	fcMust(t, busy.Finish(false, false))
	fcMust(t, requireStandbyGranted(t, head).Finish(false, false))
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for _, demand := range []struct {
		cpu, memory, bytes, inodes int64
		want                       error
	}{
		{4001, 64 << 20, 64 << 20, 4, ErrStartupCPUCapacity},
		{1000, 9 << 30, 64 << 20, 4, ErrResourceUnavailable},
		{1000, 64 << 20, g.DiskBytes + 1, 4, ErrResourceUnavailable},
		{1000, 64 << 20, 64 << 20, n.cfg.Disk.InodePool + 1, ErrResourceUnavailable},
	} {
		_, err := n.AcquireWithDisk(ctx, "impossible", home, demand.cpu, demand.memory, demand.bytes, demand.inodes)
		if !errors.Is(err, demand.want) || errors.Is(err, ErrMemoryDeficit) || errors.Is(err, ErrDiskDeficit) || errors.Is(err, ErrInodeDeficit) {
			t.Fatalf("impossible demand got actionable or wrong error %v", err)
		}
	}
	select {
	case err := <-signals:
		t.Fatalf("impossible demand sent eviction signal: %v", err)
	default:
	}
}

func TestStandbyAdmissionSkipsQueuesAndYieldsToForeground(t *testing.T) {
	home := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(home), testDiskFrame(), Guaranteed)
	g := StandbyGeometry{VCPUs: 1, MemoryBytes: 128 << 20, DiskBytes: 64 << 20, DiskInodes: 8}
	refused := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		claim, err := n.AcquireStandby(ctx, testStandbyID, home, g)
		if claim != nil {
			_ = claim.Finish(false, false)
		}
		if !errors.Is(err, ErrResourceUnavailable) || errors.Is(err, context.DeadlineExceeded) || n.nativeFor(testStandbyID).NativeID != "" {
			t.Fatalf("background queued or admitted ahead of foreground: %v", err)
		}
	}
	release, err := n.AcquireStartupSlot(t.Context(), 1000)
	fcMust(t, err)
	defer release()
	refused() // even while both queues are empty and CPU remains available
	release()

	// The authoritative FIFO is blocked only by sampled RAM. The standby's
	// smaller forecast would fit the raw node, but must not pass the head.
	n.mu.Lock()
	n.frame.memory = systemReserveBytes + 2*g.MemoryBytes
	n.publishCapacityLocked()
	n.mu.Unlock()
	foreground, cancel := queueStandbyTestForeground(t, n, home, "foreground", 1000, 3*g.MemoryBytes, g.DiskBytes, g.DiskInodes)
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	refused()
	if n.Status().Waiting != 1 {
		t.Fatal("background changed resource queue length")
	}
	cancel()
	if r := <-foreground; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("unexpected foreground outcome: %v", r.err)
	}
	claim, err := n.AcquireStandby(t.Context(), testStandbyID, home, g)
	fcMust(t, err)
	if s, p := n.Status(), n.startupSnapshot.Load(); s.Waiting != 0 || p.waiting != 0 || p.active != 0 || n.PublishStandby(testStandbyID, g) {
		t.Fatalf("background took a planning slot or exposed an unfinished debit: %+v, planning %+v", s, p)
	}
	fcMust(t, claim.Finish(false, false))
	if n.PublishStandby(testStandbyID, g) {
		t.Fatal("failed background start was published")
	}
}

func TestStandbyPressureUsesRawReserves(t *testing.T) {
	home := t.TempDir()
	cfg, good := testDiskConfig(home), testDiskFrame()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), cfg, good, Guaranteed)
	for _, test := range []struct {
		name   string
		change func(*resourceFrame)
		want   error
	}{
		{"healthy", func(f *resourceFrame) {
			f.memory = systemReserveBytes
			f.disk.availBytes = cfg.HeadroomBytes + cfg.RecoveryReserveBytes
			f.disk.freeInodes = cfg.HeadroomInodes + cfg.RecoveryReserveInodes
		}, nil},
		{"host RAM", func(f *resourceFrame) { f.memory = systemReserveBytes - 1 }, ErrMemoryDeficit},
		{"dedicated RAM", func(f *resourceFrame) { f.applyLimit(16<<30, 16<<30+1, true) }, ErrMemoryDeficit},
		{"disk bytes", func(f *resourceFrame) { f.disk.availBytes = cfg.HeadroomBytes + cfg.RecoveryReserveBytes - 1 }, ErrDiskDeficit},
		{"disk inodes", func(f *resourceFrame) { f.disk.freeInodes = cfg.HeadroomInodes + cfg.RecoveryReserveInodes - 1 }, ErrInodeDeficit},
		{"state bytes", func(f *resourceFrame) { f.stateObserved, f.stateAvailBytes = true, unconditionalStateReserveBytes-1 }, ErrDiskDeficit},
		{"state inodes", func(f *resourceFrame) {
			f.stateObserved, f.stateAvailBytes, f.stateTotalInodes, f.stateFreeInodes = true, unconditionalStateReserveBytes, 100000, unconditionalStateReserveInodes-1
		}, ErrInodeDeficit},
		{"separate state bytes", func(f *resourceFrame) { f.disk.sameFS, f.disk.stateAvailBytes = false, cfg.RecoveryReserveBytes-1 }, ErrDiskDeficit},
		{"separate state inodes", func(f *resourceFrame) { f.disk.sameFS, f.disk.stateFreeInodes = false, cfg.RecoveryReserveInodes-1 }, ErrInodeDeficit},
		{"unavailable", func(f *resourceFrame) { f.err, f.memory = errors.New("observation lost"), 0 }, nil},
		{"stale", func(f *resourceFrame) { f.at, f.memory = time.Now().Add(-4*time.Hour), 0 }, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			n.mu.Lock()
			n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}, disk: good}
			n.committed, n.pending = 1<<30, 1<<30
			n.unconsumedDiskBytes, n.unconsumedDiskInodes = 1<<30, 100
			test.change(&n.frame)
			n.publishCapacityLocked()
			n.mu.Unlock()
			if err := n.StandbyPressure(t.Context()); !errors.Is(err, test.want) || err != nil && !errors.Is(err, ErrResourceUnavailable) {
				t.Fatalf("pressure = %v, want %v", err, test.want)
			}
		})
	}
}

func TestAwaitStandbySampleRejectsOldAndUnreliableSamples(t *testing.T) {
	home := t.TempDir()
	n, reader := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(home), testDiskFrame(), Guaranteed)
	after := time.Now()
	waitOut := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
		defer cancel()
		if err := n.AwaitStandbySample(ctx, after); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("await returned without a newer reliable sample: %v", err)
		}
	}
	waitOut()
	reader.diskMu.Lock()
	reader.diskErr = errors.New("disk observation failed")
	reader.diskMu.Unlock()
	n.observeSample()
	waitOut()
	reader.diskMu.Lock()
	reader.diskErr = nil
	reader.diskMu.Unlock()

	const waiters = 3
	results := make(chan error, waiters)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for range waiters {
		go func() { results <- n.AwaitStandbySample(ctx, after) }()
	}
	n.observeSample()
	for range waiters {
		fcMust(t, <-results)
	}
	fcMust(t, n.Close())
	if err := n.AwaitStandbySample(t.Context(), time.Now()); !errors.Is(err, errResourcesClosed) {
		t.Fatalf("shutdown left sample waiter blocked: %v", err)
	}
}

func TestStandbyRuntimeCPUDurableIntentNeverBoosts(t *testing.T) {
	for _, standby := range []bool{true, false} {
		name, want := "foreground", uint64(400)
		if standby {
			name, want = "standby", 0
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
				root := n.runtimeCPU.root
				root.limit = n.runtimeCPU.receipt.ParentLimit
				n.cfg.RuntimeCPU.StartupWeight = 400
				n.cfg.StartupMemoryPercent, n.cfg.StartupCPUMilliPerVCPU = 100, 1000
				runtimeCPUEnrollSQL(t, n)
				n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}
				root.createSlots = make(chan struct{}, 1)
				root.createSlots <- struct{}{}
				var claim *StartupClaim
				var err error
				if standby {
					claim, err = n.AcquireStandby(t.Context(), testStandbyID, t.TempDir(), StandbyGeometry{VCPUs: 1, MemoryBytes: 128 << 20})
				} else {
					claim, err = n.Acquire(t.Context(), "foreground", t.TempDir(), 1000, 128<<20)
				}
				fcMust(t, err)
				done := make(chan error, 1)
				go func() { done <- claim.BeginNative() }()
				defer func() {
					fcMust(t, root.Close())
					<-root.createSlots
					if err := <-done; err == nil || !strings.Contains(err.Error(), "root closed") {
						t.Errorf("cgroup creation should be blocked until deliberately closed: %v", err)
					}
					fcMust(t, claim.Finish(false, false))
				}()
				synctest.Wait()
				record, err := n.readRuntimeCPURun(claim.sid)
				fcMust(t, err)
				if record.state != "intent" || record.receipt.Spec.Weight != 100 || record.receipt.Spec.StartupWeight != want {
					t.Fatalf("runtime CPU launch policy did not survive durable preparation: %+v", record)
				}
			})
		})
	}
}
