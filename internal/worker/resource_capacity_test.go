package worker

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

func TestStandbyPressureFreshnessAfterWallClockRollback(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	sample := time.Now()
	settled := sample.Add(-time.Second)
	// Go exposes no wall-only clock adjustment. Copy just the packed wall
	// word of this local time.Time, leaving its monotonic reading intact.
	earlier := sample.Add(-time.Minute)
	*(*uint64)(unsafe.Pointer(&sample)) = *(*uint64)(unsafe.Pointer(&earlier))
	if !sample.After(settled) || !sample.UTC().Before(settled) {
		t.Fatal("test clock did not step back independently of monotonic time")
	}
	n.mu.Lock()
	n.frame.at = sample
	n.publishCapacityLocked()
	n.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := n.AwaitStandbySample(ctx, settled); err != nil {
		t.Fatal(err)
	}
	ram, ok := n.ObservePhysicalMemory(ctx)
	capacity := n.ObserveCapacity(ctx)
	if !ok || !ram.ObservedAt.After(settled) || !capacity.ObservedAt.After(settled) {
		t.Fatalf("consumers disagreed with the sample waiter: balloon=%v demoter=%v", ram.ObservedAt, capacity.ObservedAt)
	}
}

func TestPlacementTracksStartupPipelineWithoutDoubleChargingClaims(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	check := func(active, cpu int64, waiting int) {
		t.Helper()
		p := n.ObservePlacementCapacity(t.Context())
		if p.Capacity.Availability != "available" || p.ActiveStartupClaims != active ||
			p.Capacity.ClaimedCPUMilli != cpu || p.Capacity.AvailableCPUMilli != 4000-cpu || p.Capacity.Waiting != waiting {
			t.Fatalf("want %d starts, %dm CPU, %d waiting: %+v", active, cpu, waiting, p)
		}
	}
	release, err := n.AcquireStartupSlot(t.Context(), 3000)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	check(1, 3000, 0)
	claim := acquireResource(t, n, "overlap", 3000, 1<<20)
	check(1, 3000, 0)
	other, err := n.AcquireStartupSlot(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer other()
	check(2, 4000, 0)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := n.AcquireStartupSlot(ctx, 1000)
		done <- err
	}()
	waitBatchCondition(t, func() bool { return n.ObservePlacementCapacity(ctx).Capacity.Waiting == 1 })
	check(2, 4000, 1)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	check(2, 4000, 0)
	finishResource(t, claim, false, false)
	check(2, 4000, 0)
	release()
	check(1, 1000, 0)
	other()
	check(0, 0, 0)
}

func TestPlacementStartupCPUCeilingWithFencedCustody(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	ctx := t.Context()
	release, err := n.AcquireStartupSlot(ctx, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	for _, tc := range []struct {
		fenced, ceiling, available int64
	}{
		{1000, 3000, 1500},
		{4000, 0, 0},
		{math.MaxInt64, 0, 0},
		{0, 4000, 2500},
	} {
		n.mu.Lock()
		n.fencedCPU = tc.fenced
		n.publishCapacityLocked()
		n.mu.Unlock()

		p := n.ObservePlacementCapacity(ctx)
		if p.ResourceSequence == 0 || p.StartupCPUCapacityMilli != tc.ceiling ||
			p.Capacity.AvailableCPUMilli != tc.available || p.Capacity.ClaimedCPUMilli != 1500 {
			t.Fatalf("fenced=%d: incorrect placement capacity %+v", tc.fenced, p)
		}
		if diagnostic := n.ObserveCapacity(ctx); diagnostic.CapacityCPUMilli != 4000 {
			t.Fatalf("fenced=%d: physical capacity changed: %+v", tc.fenced, diagnostic)
		}
	}
}

func TestPlacementSequenceOrdersConcurrentCapacityChanges(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	ctx := t.Context()
	const steps = 128
	// Each publication consumes more of both budgets. Any observation
	// ordered after its hint must report at least those charges.
	reads := make(chan PlacementCapacityObservation, steps)
	go func() {
		defer close(reads)
		for range steps {
			reads <- n.ObservePlacementCapacity(ctx)
		}
	}()
	var hints [steps + 1]uint64
	for i := 1; i <= steps; i++ {
		n.mu.Lock()
		n.committed = int64(i)
		n.publishCapacityLocked()
		n.mu.Unlock()
		n.startupMu.Lock()
		n.startupActive, n.startupActiveCPU = 1, int64(i)
		n.publishStartupLocked()
		n.startupMu.Unlock()
		hints[i] = n.ObservePlacementCapacity(ctx).ResourceSequence
	}
	for obs := range reads {
		c := obs.Capacity
		charge := min(c.CommittedMemoryBytes, c.ClaimedCPUMilli)
		if obs.ResourceSequence == 0 || charge < steps && obs.ResourceSequence >= hints[charge+1] {
			t.Fatalf("out-of-order observation: sequence=%d memory=%d cpu=%d", obs.ResourceSequence, c.CommittedMemoryBytes, c.ClaimedCPUMilli)
		}
	}
}

func TestOvercommittedMemoryBudgetDoesNotOverflow(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	n.mu.Lock()
	n.committed = math.MaxInt64
	pool := n.cfg.MemoryPoolBytes
	n.publishCapacityLocked()
	n.mu.Unlock()
	s := n.capacitySnapshot.Load()
	_, uncredited := s.prospectiveBudget(0)
	_, credited := s.prospectiveBudget(math.MaxInt64)
	if uncredited != pool-math.MaxInt64 || uncredited >= 0 || credited != pool {
		t.Fatalf("overcommitment wrapped headroom: uncredited=%d credited=%d pool=%d", uncredited, credited, pool)
	}
	if a := n.Admission(1, 1<<20); a.Accepting || a.AvailableMemoryBytes != uncredited {
		t.Fatalf("extreme overcommitment admitted new work: %+v", a)
	}
	for _, observe := range []func(context.Context) diagnostics.Capacity{n.ObserveCapacity, n.DiagnosticSnapshot} {
		capacity := observe(context.Background())
		if capacity.Availability != "available" || capacity.AvailableMemoryBytes != 0 || capacity.CommittedMemoryBytes != math.MaxInt64 {
			t.Fatalf("overcommitment became invalid instead of full: %+v", capacity)
		}
	}
}

func TestMemoryDeficitsSaturateWithoutMintingPlacementHeadroom(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	n.mu.Lock()
	n.committed, n.pending = math.MaxInt64, math.MaxInt64
	n.frame.applyLimit(2<<30, math.MaxInt64, true)
	n.publishCapacityLocked()
	n.mu.Unlock()
	if a := n.Admission(1, 1); a.Accepting || a.AvailableMemoryBytes != math.MinInt64 {
		t.Fatalf("pending forecast wrapped the workload deficit: %+v", a)
	}
	if c := n.ObservePlacementCapacity(t.Context()); c.Capacity.Availability != "available" || c.Capacity.AvailableMemoryBytes != 0 {
		t.Fatalf("saturated workload deficit became unusable evidence: %+v", c)
	}
	if physical, ok := n.ObservePhysicalMemory(t.Context()); !ok || physical.AvailableBytes != 0 {
		t.Fatalf("saturated physical deficit = %+v, ok=%t", physical, ok)
	}
	n.mu.Lock()
	n.frame.dedicatedMemoryAvail = n.frame.dedicatedMemoryTotal + 1
	n.publishCapacityLocked()
	n.mu.Unlock()
	if c := n.ObservePlacementCapacity(t.Context()); c.Capacity.Availability != "unavailable" || c.ResourceSequence != 0 {
		t.Fatalf("impossible workload counter supplied placement evidence: %+v", c)
	}
}

func TestPhysicalDiskObservationReportsBackingNotPool(t *testing.T) {
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "node"), testDiskConfig(t.TempDir()), testDiskFrame(), Guaranteed)
	if d, ok := n.ObservePhysicalDisk(t.Context()); !ok || d.TotalBytes != 20<<30 || d.AvailableBytes != 12<<30 {
		t.Fatalf("physical disk replaced with pool-bounded headroom: %+v, ok=%t", d, ok)
	}
	n.mu.Lock()
	original := n.frame.disk
	for _, counters := range [][2]int64{{0, 0}, {-1, 0}, {100, -1}, {100, 101}} {
		n.frame.disk.totalBytes, n.frame.disk.availBytes = counters[0], counters[1]
		n.publishCapacityLocked()
		if d, ok := n.ObservePhysicalDisk(t.Context()); ok || d != (PhysicalDiskObservation{}) {
			t.Errorf("invalid counters %v provided pressure evidence: %+v, ok=%t", counters, d, ok)
		}
	}
	n.frame.disk = original
	n.frame.at = time.Now().Add(-4 * n.cadence)
	n.publishCapacityLocked()
	n.mu.Unlock()
	if _, ok := n.ObservePhysicalDisk(t.Context()); ok {
		t.Fatal("stale backing counters reported as fresh")
	}
}

func TestCachedCapacityRemainsUsableWhileResidentSQLIsBusy(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	n.db.SetMaxOpenConns(1)
	conn, err := n.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	observed := make(chan diagnostics.Capacity, 1)
	go func() { observed <- n.ObserveCapacity(ctx) }()
	select {
	case snapshot := <-observed:
		if snapshot.Availability != "available" || snapshot.Stale || snapshot.AvailableCPUMilli != 4000 || snapshot.AvailableMemoryBytes != 2<<30 || snapshot.TrackedResidents != nil {
			t.Fatalf("busy resident SQL changed independent cached headroom: %+v", snapshot)
		}
	case <-ctx.Done():
		t.Fatal("cached resource observation waited for a resident SQL connection")
	}
}

func TestCachedCapacityClampsDeficitsWithoutChangingSignedAdmission(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	claim := acquireResource(t, n, "pending", 1000, 1<<30)
	n.mu.Lock()
	n.frame.freeCPU = 999
	n.frame.memory = systemReserveBytes + (1 << 30) - 1
	n.publishCapacityLocked()
	n.mu.Unlock()
	before := n.Admission(1, 1)
	if before.Accepting || before.AvailableCPU != -1 || before.AvailableMemoryBytes != -1 {
		t.Fatalf("admission lost signed startup deficits: %+v", before)
	}
	for _, observe := range []func(context.Context) diagnostics.Capacity{n.ObserveCapacity, n.DiagnosticSnapshot} {
		cached := observe(context.Background())
		assertResourceDiagnosticSafe(t, cached)
		if cached.Availability != "available" || cached.AvailableCPUMilli != 0 || cached.AvailableMemoryBytes != 0 || cached.CommittedMemoryBytes != 1<<30 || cached.PendingMemoryBytes != 1<<30 || cached.ClaimedCPUMilli != 1000 {
			t.Fatalf("diagnostic projection exposed negative headroom or lost pending accounting: %+v", cached)
		}
	}
	if after := n.Admission(1, 1); after != before {
		t.Fatalf("nonnegative diagnostics changed signed admission: before=%+v after=%+v", before, after)
	}
	finishResource(t, claim, false, false)
}

func TestCachedCapacityRemainsAvailableWhileAdmissionMutexIsHeld(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	claim := acquireResource(t, n, "starting", 1000, 512<<20)
	defer finishResource(t, claim, false, false)
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		n.mu.Lock()
		close(held)
		<-release
		n.mu.Unlock()
		close(done)
	}()
	<-held
	defer func() { close(release); <-done }()
	observed := make(chan PlacementCapacityObservation, 1)
	go func() { observed <- n.ObservePlacementCapacity(context.Background()) }()
	select {
	case observation := <-observed:
		c := observation.Capacity
		if c.Availability != "available" || c.Stale || c.CommittedMemoryBytes != 512<<20 || c.PendingMemoryBytes != 512<<20 || c.ClaimedCPUMilli != 1000 || c.AvailableCPUMilli != 3000 || c.AvailableMemoryBytes != 1536<<20 || c.Waiting != 0 || observation.ActiveStartupClaims != 1 || observation.ResourceEpoch == "" || observation.ResourceSequence == 0 {
			t.Fatalf("contended admission hid consistent usable capacity: %+v", observation)
		}
	case <-time.After(time.Second):
		t.Fatal("capacity observation joined the admission mutex queue")
	}
}

func TestContendedCapacityStillRejectsInvalidPublishedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, availability, reason string
		mutate                     func(*NodeResources)
	}{
		{"stale", "partial", "resource_stale", func(n *NodeResources) { n.frame.at = time.Now().Add(-4 * n.cadence) }},
		{"ledger", "partial", "ledger_unavailable", func(n *NodeResources) { n.ledgerErr = errors.New("ledger unavailable") }},
		{"future-clock", "unavailable", "resource_unavailable", func(n *NodeResources) { n.frame.at = time.Now().Add(time.Hour) }},
		{"invalid-pending", "unavailable", "resource_unavailable", func(n *NodeResources) { n.pending = 1 }},
		{"invalid-claims", "unavailable", "resource_unavailable", func(n *NodeResources) { n.cpu = 1000 }},
		{"negative-claims", "unavailable", "resource_unavailable", func(n *NodeResources) { n.cpu, n.activeClaims = 1, -1 }},
		{"invalid-denominator", "unavailable", "resource_unavailable", func(n *NodeResources) { n.frame.capacity = 0 }},
		{"sequence-exhausted", "unavailable", "resource_unavailable", func(n *NodeResources) { n.placementSequence.Store(math.MaxUint64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _ := diagnosticResourcePool(t)
			n.mu.Lock()
			defer n.mu.Unlock()
			tc.mutate(n)
			n.publishCapacityLocked()
			observed := make(chan PlacementCapacityObservation, 1)
			go func() { observed <- n.ObservePlacementCapacity(context.Background()) }()
			select {
			case observation := <-observed:
				c := observation.Capacity
				if c.Availability != tc.availability || c.ReasonCode != tc.reason || observation.ResourceEpoch != "" || observation.ResourceSequence != 0 || observation.ActiveStartupClaims != 0 {
					t.Fatalf("contended read advertised invalid placement evidence: %+v", observation)
				}
				if (tc.name == "stale" || tc.name == "ledger") && n.ObserveCapacity(context.Background()).ReasonCode != tc.reason {
					t.Fatal("cached diagnostics lost the published authority failure")
				}
			case <-time.After(time.Second):
				t.Fatal("invalid capacity read joined the admission mutex queue")
			}
		})
	}
}

func TestPlacementCapacityWhileSettling(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active int64
	}{
		{"alone", 0},
		{"with-active-1m-claim", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _ := openStateReserveResourcesWithConfig(t, NodeResourceConfig{MemoryPolicy: MeasuredHeadroom, StartupMemoryPercent: 100})
			const ram = 64 << 20
			claim := acquireResource(t, n, "settling", 1000, ram)
			if tc.active != 0 {
				other := acquireResource(t, n, "active", 1, ram)
				defer finishResource(t, other, false, false)
			}

			writer, err := n.db.Conn(t.Context())
			fcMust(t, err)
			defer writer.Close()
			waits := n.db.Stats().WaitCount
			done := make(chan error, 1)
			go func() { done <- claim.Finish(true, true) }()
			waitBatchCondition(t, func() bool { return n.db.Stats().WaitCount > waits })

			n.mu.Lock()
			held := n.claims[claim.sid] == claim
			n.mu.Unlock()
			p := n.ObservePlacementCapacity(t.Context())
			if !held || p.Capacity.Availability != "available" || p.ResourceSequence == 0 ||
				p.ActiveStartupClaims != tc.active || p.Capacity.ClaimedCPUMilli != tc.active ||
				p.Capacity.CommittedMemoryBytes != (1+tc.active)*ram || p.Capacity.PendingMemoryBytes != tc.active*ram {
				t.Fatalf("settling SID held=%t, placement=%+v", held, p)
			}
			requireLedgerResident(t, n, claim.sid, "reserved", ram, "")
			fcMust(t, writer.Close())
			fcMust(t, <-done)
			requireLedgerResident(t, n, claim.sid, "resident", 0, "")
			n.mu.Lock()
			defer n.mu.Unlock()
			if n.claims[claim.sid] != nil || n.committed != tc.active*ram || n.activeClaims != tc.active {
				t.Fatalf("after settlement: claims=%d active=%d committed=%d", len(n.claims), n.activeClaims, n.committed)
			}
		})
	}
}

func TestActiveClaimsRollbackOnFailedPersistence(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	_, err := n.db.Exec("CREATE TRIGGER fail_reservation AFTER INSERT ON resident BEGIN SELECT RAISE(ABORT,'reservation failed'); END")
	fcMust(t, err)
	if c, err := n.Acquire(t.Context(), "failed", "/owned/home", 1, 1<<20); c != nil || err == nil || err.Error() != "reservation failed" {
		t.Fatalf("expected failed persistence: claim=%v err=%v", c, err)
	}
	requireLedgerResident(t, n, "failed", "", 0, "")
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.activeClaims != 0 || n.cpu != 0 || len(n.claims) != 0 || n.pending != 0 || n.committed != 0 || n.capacitySnapshot.Load().claims != 0 {
		t.Fatalf("failed reservation left claims=%d active=%d cpu=%d pending=%d committed=%d", len(n.claims), n.activeClaims, n.cpu, n.pending, n.committed)
	}
}

func TestCapacityTracksAcquireBlockedOnLedgerAndFinish(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := n.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	type acquired struct {
		claim *StartupClaim
		err   error
	}
	result := make(chan acquired, 1)
	go func() {
		claim, err := n.Acquire(ctx, "ledger-waiter", "/owned/home", 1000, 512<<20)
		result <- acquired{claim, err}
	}()
	for {
		observation := n.ObservePlacementCapacity(ctx)
		c := observation.Capacity
		if c.Waiting == 1 {
			if c.Availability != "available" || c.CommittedMemoryBytes != 0 || c.PendingMemoryBytes != 0 || c.ClaimedCPUMilli != 0 || c.AvailableCPUMilli != 4000 || c.AvailableMemoryBytes != 2<<30 || observation.ActiveStartupClaims != 0 {
				t.Fatalf("ledger wait hid queued but unreserved capacity: %+v", observation)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("queued Acquire never published its usable capacity")
		case <-time.After(time.Millisecond):
		}
	}
	conn.Close()
	var claim *StartupClaim
	select {
	case acquired := <-result:
		if acquired.err != nil {
			t.Fatal(acquired.err)
		}
		claim = acquired.claim
	case <-ctx.Done():
		t.Fatal("Acquire did not finish after releasing the ledger")
	}
	c := n.ObservePlacementCapacity(ctx)
	if c.Capacity.Waiting != 0 || c.Capacity.CommittedMemoryBytes != 512<<20 || c.Capacity.PendingMemoryBytes != 512<<20 || c.Capacity.ClaimedCPUMilli != 1000 || c.ActiveStartupClaims != 1 {
		t.Fatalf("durable Acquire did not publish its reservation: %+v", c)
	}
	finishResource(t, claim, false, false)
	c = n.ObservePlacementCapacity(ctx)
	if c.Capacity.Availability != "available" || c.Capacity.CommittedMemoryBytes != 0 || c.Capacity.PendingMemoryBytes != 0 || c.Capacity.ClaimedCPUMilli != 0 || c.Capacity.AvailableCPUMilli != 4000 || c.Capacity.AvailableMemoryBytes != 2<<30 || c.ActiveStartupClaims != 0 {
		t.Fatalf("Finish retained phantom reservations: %+v", c)
	}
}
