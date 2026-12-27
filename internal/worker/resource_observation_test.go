package worker

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// observationModel supplies RAW model counters, not physical/native qualification.
// Each observation advances its own counter clock independently of publication.
type observationModel struct {
	mu          sync.Mutex
	value       ResourceObservation
	busyDelta   uint64
	usageDelta  uint64
	clockDelta  time.Duration
	reuseSlices bool
	err         error
}

func newObservationModel() *observationModel {
	return &observationModel{clockDelta: 100 * time.Millisecond, value: ResourceObservation{
		CPUTime: time.Unix(1, 0), CPUCount: 8,
		CPUQuotas:            []CPUQuotaObservation{{ID: "model-node", QuotaMicroseconds: 400000, PeriodMicroseconds: 100000}},
		MemoryAvailableBytes: 16 << 30, MemoryTotalBytes: 32 << 30,
	}}
}

func (m *observationModel) Observe(time.Time) (ResourceObservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.value.CPUTime = m.value.CPUTime.Add(m.clockDelta)
	m.value.BusyTicks += m.busyDelta
	for i := range m.value.CPUQuotas {
		m.value.CPUQuotas[i].UsageMicroseconds += m.usageDelta
	}
	v := m.value
	if !m.reuseSlices {
		v.CPUQuotas = append([]CPUQuotaObservation(nil), v.CPUQuotas...)
		v.MemoryLimits = append([]MemoryLimitObservation(nil), v.MemoryLimits...)
	}
	return v, m.err
}

func TestObservationConstructorChargesFiniteCPUQuota(t *testing.T) {
	model := newObservationModel()
	// A 4-CPU quota consumes 350ms per 100ms: exactly 500m remains.
	// Host busy is zero to distinguish quota accounting from physical accounting.
	model.usageDelta = 350000
	n, err := NewNodeResourcesWithObservationSource(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 2 << 30,
		StartupOverflow: &StartupOverflowConfig{Mode: "reject"},
	}, model)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	// Drive one complete observation without relying on scheduler timing. Only
	// raw inputs change; the public admission projection is the asserted seam.
	n.mu.Lock()
	n.frame = n.reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	denied := n.Admission(1000, 1<<30)
	boundary := n.Admission(500, 1<<30)
	if denied.Accepting || denied.CapacityCPU != 4000 || denied.AvailableCPU != 500 || !boundary.Accepting {
		t.Fatalf("finite raw quota not charged at exact boundary: denied=%+v boundary=%+v", denied, boundary)
	}
}

func openObservationModel(t *testing.T, model *observationModel, mode MemoryPolicy, pool int64) *NodeResources {
	t.Helper()
	n, err := NewNodeResourcesWithObservationSource(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: mode, MemoryPoolBytes: pool,
		StartupOverflow: &StartupOverflowConfig{Mode: "reject"},
	}, model)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	observeModel(n, model, nil)
	return n
}

// Serialize raw input changes with the real sampler and drive its ordinary
// queue drain. Assertions remain at Admission, Acquire, Register and Status.
func observeModel(n *NodeResources, model *observationModel, change func(*observationModel)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if change != nil {
		model.mu.Lock()
		change(model)
		model.mu.Unlock()
	}
	n.frame = n.reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.drainLocked()
}

func TestObservationPhysicalBusyAndAncestorQuotaBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		busy     uint64
		usage    uint64
		ancestor bool
		want     int64
	}{
		{name: "physical-busy", busy: 75, want: 500},
		{name: "finite-quota", usage: 350000, want: 500},
		{name: "finite-ancestor", usage: 50000, ancestor: true, want: 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := newObservationModel()
			model.busyDelta, model.usageDelta = tc.busy, tc.usage
			if tc.ancestor {
				model.value.CPUQuotas = append(model.value.CPUQuotas, CPUQuotaObservation{
					ID: "model-parent", QuotaMicroseconds: 100000, PeriodMicroseconds: 100000,
				})
			}
			n := openObservationModel(t, model, Guaranteed, 2<<30)
			at := n.Admission(tc.want, 1<<30)
			above := n.Admission(tc.want+1, 1<<30)
			if !at.Accepting || at.AvailableCPU != tc.want || above.Accepting {
				t.Fatalf("raw busy/quota boundary differs: at=%+v above=%+v", at, above)
			}
		})
	}
}

func TestObservationMemoryLimitsReserveAndPendingForecast(t *testing.T) {
	for _, mode := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(mode), func(t *testing.T) {
			model := newObservationModel()
			model.value.MemoryLimits = []MemoryLimitObservation{
				{ID: "model-child", LimitBytes: 12 << 30, CurrentBytes: 1 << 30},
				{ID: "model-parent", LimitBytes: 10 << 30, CurrentBytes: 4 << 30},
			}
			n := openObservationModel(t, model, mode, 4<<30)
			at := n.Admission(1000, 2<<30)
			if !at.Accepting || at.AvailableMemoryBytes != 2<<30 || n.Admission(1000, (2<<30)+1).Accepting {
				t.Fatalf("finite ancestor or 4GiB reserve not charged: %+v", at)
			}
			first := acquireResource(t, n, "memory-first", 1000, 1<<30)
			second := acquireResource(t, n, "memory-second", 1000, 1<<30)
			if a := n.Admission(1000, 1); a.Accepting || a.AvailableMemoryBytes != 0 {
				t.Fatalf("pending memory forecast lost or double charged: %+v", a)
			}
			finishResource(t, first, true, true)
			finishResource(t, second, true, true)
			observeModel(n, model, func(m *observationModel) { m.value.MemoryLimits[1].CurrentBytes = 0 })
			a := n.Admission(1000, 3<<30)
			if a.Accepting != (mode == MeasuredHeadroom) {
				t.Fatalf("durable pool policy changed by raw source: mode=%s admission=%+v", mode, a)
			}
			// Lower total below the persisted pool plus reserve: existing rows
			// stay charged/retained, and no new claim may enter.
			observeModel(n, model, func(m *observationModel) { m.value.MemoryLimits[1].LimitBytes = 7 << 30 })
			if a := n.Admission(1000, 1); a.Accepting || !strings.Contains(a.Reason, "limit shrank") {
				t.Fatalf("pool shrink bypassed: %+v", a)
			}
			if s := n.Status(); s.TrackedResidents != 2 || s.MemoryPoolBytes != 4<<30 {
				t.Fatalf("limit shrink erased promises: %+v", s)
			}
		})
	}
}

func TestObservationInvalidCountersFailClosedAndRequireNewBaseline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*observationModel)
	}{
		{"zero-time", func(m *observationModel) { m.value.CPUTime = time.Time{}; m.clockDelta = 0 }},
		{"zero-count", func(m *observationModel) { m.value.CPUCount = 0 }},
		{"negative-count", func(m *observationModel) { m.value.CPUCount = -1 }},
		{"count-overflow", func(m *observationModel) { m.value.CPUCount = int(^uint(0) >> 1) }},
		{"count-domain-change", func(m *observationModel) { m.value.CPUCount = 7 }},
		{"same-time", func(m *observationModel) { m.clockDelta = 0 }},
		{"backward-time", func(m *observationModel) { m.clockDelta = -time.Millisecond }},
		{"stale-counter-gap", func(m *observationModel) { m.clockDelta = 2 * time.Second }},
		{"busy-reset", func(m *observationModel) { m.value.BusyTicks = 0 }},
		{"busy-overflow", func(m *observationModel) { m.value.BusyTicks = ^uint64(0) }},
		{"usage-reset", func(m *observationModel) { m.value.CPUQuotas[0].UsageMicroseconds = 0 }},
		{"usage-overflow", func(m *observationModel) { m.value.CPUQuotas[0].UsageMicroseconds = ^uint64(0) }},
		{"quota-zero", func(m *observationModel) { m.value.CPUQuotas[0].QuotaMicroseconds = 0 }},
		{"quota-sub-milli-zero", func(m *observationModel) { m.value.CPUQuotas[0].QuotaMicroseconds = 1 }},
		{"period-zero", func(m *observationModel) { m.value.CPUQuotas[0].PeriodMicroseconds = 0 }},
		{"quota-overflow", func(m *observationModel) { m.value.CPUQuotas[0].QuotaMicroseconds = ^uint64(0) }},
		{"quota-domain-gap", func(m *observationModel) { m.value.CPUQuotas = nil }},
		{"quota-id-change", func(m *observationModel) { m.value.CPUQuotas[0].ID = "different-domain" }},
		{"quota-id-empty", func(m *observationModel) { m.value.CPUQuotas[0].ID = "" }},
		{"quota-id-duplicate", func(m *observationModel) { m.value.CPUQuotas = append(m.value.CPUQuotas, m.value.CPUQuotas[0]) }},
		{"quota-rounded-change", func(m *observationModel) { m.value.CPUQuotas[0].QuotaMicroseconds++ }},
		{"period-rounded-change", func(m *observationModel) { m.value.CPUQuotas[0].PeriodMicroseconds-- }},
		{"memory-total-zero", func(m *observationModel) { m.value.MemoryTotalBytes = 0 }},
		{"memory-total-negative", func(m *observationModel) { m.value.MemoryTotalBytes = -1 }},
		{"memory-negative", func(m *observationModel) { m.value.MemoryAvailableBytes = -1 }},
		{"memory-inconsistent", func(m *observationModel) { m.value.MemoryAvailableBytes = m.value.MemoryTotalBytes + 1 }},
		{"memory-limit-zero", func(m *observationModel) { m.value.MemoryLimits = []MemoryLimitObservation{{ID: "memory"}} }},
		{"memory-current-negative", func(m *observationModel) {
			m.value.MemoryLimits = []MemoryLimitObservation{{ID: "memory", LimitBytes: 8 << 30, CurrentBytes: -1}}
		}},
		{"memory-id-empty", func(m *observationModel) { m.value.MemoryLimits = []MemoryLimitObservation{{LimitBytes: 8 << 30}} }},
		{"memory-id-duplicate", func(m *observationModel) {
			m.value.MemoryLimits = []MemoryLimitObservation{{ID: "memory", LimitBytes: 8 << 30}, {ID: "memory", LimitBytes: 8 << 30}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := newObservationModel()
			model.value.BusyTicks = 100
			model.value.CPUQuotas[0].UsageMicroseconds = 100
			n := openObservationModel(t, model, Guaranteed, 2<<30)
			if !n.Admission(1000, 1<<30).Accepting {
				t.Fatal("healthy baseline refused")
			}
			observeModel(n, model, tc.change)
			if a := n.Admission(1000, 1<<30); a.Accepting || a.Reason == "" {
				t.Fatalf("invalid raw measurement admitted: %+v", a)
			}
			observeModel(n, model, func(m *observationModel) {
				healthy := newObservationModel()
				m.value, m.clockDelta = healthy.value, healthy.clockDelta
			})
			if a := n.Admission(1000, 1<<30); a.Accepting {
				t.Fatalf("error reused old counter state without new baseline: %+v", a)
			}
			observeModel(n, model, nil)
			if a := n.Admission(1000, 1<<30); !a.Accepting {
				t.Fatalf("new complete raw pair did not recover: %+v", a)
			}
		})
	}
}

func TestObservationProviderErrorsAreSanitizedAndClearCounters(t *testing.T) {
	model := newObservationModel()
	n := openObservationModel(t, model, Guaranteed, 2<<30)
	observeModel(n, model, func(m *observationModel) { m.err = errors.New("PRIVATE-provider-path-and-token") })
	if s := n.Status(); s.Reason != "resource observation source unavailable" || strings.Contains(s.Reason, "PRIVATE") {
		t.Fatalf("provider details escaped: %+v", s)
	}
	if n.Admission(1000, 1<<30).Accepting {
		t.Fatal("provider error admitted")
	}
	observeModel(n, model, func(m *observationModel) { m.err = nil })
	if n.Admission(1000, 1<<30).Accepting {
		t.Fatal("provider error retained previous CPU pair")
	}
	observeModel(n, model, nil)
	if a := n.Admission(1000, 1<<30); !a.Accepting {
		t.Fatalf("provider recovery failed: %+v", a)
	}
}

func TestObservationOwnsRetainedDomainsAndUsesSamplerFreshness(t *testing.T) {
	model := newObservationModel()
	model.reuseSlices = true
	n := openObservationModel(t, model, Guaranteed, 2<<30)
	// The source reuses and changes the same backing array. Equal ratio must
	// not conceal a change to the original quota/period counter domain.
	observeModel(n, model, func(m *observationModel) {
		m.value.CPUQuotas[0].QuotaMicroseconds *= 2
		m.value.CPUQuotas[0].PeriodMicroseconds *= 2
	})
	if a := n.Admission(1000, 1<<30); a.Accepting {
		t.Fatalf("provider backing-array mutation changed retained snapshot: %+v", a)
	}
	observeModel(n, model, nil)
	observeModel(n, model, nil)
	// CPUTime remains in 1970, but publication is current and thus fresh.
	if a := n.Admission(1000, 1<<30); !a.Accepting {
		t.Fatalf("raw CPU clock became publication freshness: %+v", a)
	}
	n.mu.Lock()
	n.frame = n.reader.sample(time.Now().Add(-time.Second), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	if a := n.Admission(1000, 1<<30); a.Accepting || a.Reason != "CPU observation stale" {
		t.Fatalf("actual sampler publication freshness bypassed: %+v", a)
	}
}

func TestObservationConstructorRejectsNilAndUnsafeLedgerPaths(t *testing.T) {
	var typedNil *observationModel
	for _, source := range []ResourceObservationSource{nil, typedNil} {
		if n, err := NewNodeResourcesWithObservationSource(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node")}, source); err == nil {
			n.Close()
			t.Fatal("nil raw source accepted")
		}
	}
	for _, kind := range []string{"relative", "symlink-ledger", "corrupt-ledger"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "relative":
				dir = "relative-node-state"
			case "symlink-ledger":
				target := filepath.Join(t.TempDir(), "target")
				if err := os.WriteFile(target, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(dir, "resources.sqlite")); err != nil {
					t.Fatal(err)
				}
			case "corrupt-ledger":
				if err := os.WriteFile(filepath.Join(dir, "resources.sqlite"), []byte("not a SQLite ledger"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := NewNodeResourcesWithObservationSource(NodeResourceConfig{StateDir: dir, MemoryPoolBytes: 2 << 30}, newObservationModel()); err == nil {
				n.Close()
				t.Fatal("unsafe/corrupt authority accepted with raw source")
			}
		})
	}
}

func TestObservationRealLedgerFailureRemainsLatched(t *testing.T) {
	model := newObservationModel()
	n := openObservationModel(t, model, Guaranteed, 2<<30)
	if _, err := n.db.Exec("DROP TABLE resident"); err != nil {
		t.Fatal(err)
	}
	if claim, err := n.Acquire(context.Background(), "broken-ledger", "/owned/home", 1000, 1<<30); err == nil {
		claim.Finish(false, false)
		t.Fatal("broken real ledger granted raw-source claim")
	}
	if a := n.Admission(1000, 1<<30); a.Accepting || a.Reason != "node resource ledger unavailable" {
		t.Fatalf("raw source bypassed latched ledger failure: %+v", a)
	}
}

func TestObservationFirstPairAndMemoryExhaustionNeverAdmit(t *testing.T) {
	model := newObservationModel()
	model.clockDelta = 0
	n, err := NewNodeResourcesWithObservationSource(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 2 << 30,
	}, model)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if a := n.Admission(1000, 1<<30); a.Accepting || a.Reason == "" {
		t.Fatalf("first/incomplete raw counters admitted: %+v", a)
	}
	observeModel(n, model, func(m *observationModel) { m.clockDelta = 100 * time.Millisecond })
	observeModel(n, model, nil)
	if a := n.Admission(1000, 1<<30); !a.Accepting {
		t.Fatalf("complete pair refused: %+v", a)
	}
	for _, current := range []int64{8 << 30, (8 << 30) + 1, (1 << 63) - 1} {
		observeModel(n, model, func(m *observationModel) {
			m.value.MemoryLimits = []MemoryLimitObservation{{ID: "memory", LimitBytes: 8 << 30, CurrentBytes: current}}
		})
		if a := n.Admission(1000, 1); a.Accepting {
			t.Fatalf("exhausted/over-limit memory minted headroom: current=%d admission=%+v", current, a)
		}
	}
}

func TestObservationCPUQueueFIFOAndRawRelief(t *testing.T) {
	for _, pressure := range []string{"quota", "physical"} {
		t.Run(pressure, func(t *testing.T) {
			model := newObservationModel()
			if pressure == "quota" {
				model.usageDelta = 350000
			} else {
				model.busyDelta = 75
			}
			n := openObservationModel(t, model, Guaranteed, 4<<30)
			if n.Admission(1000, 1<<30).Accepting {
				t.Fatal("pressure admitted 1000m")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			head := make(chan error, 1)
			go func() {
				claim, err := n.Acquire(ctx, "queue-head", "/owned/home", 1000, 1<<30)
				if claim != nil {
					claim.Finish(false, false)
				}
				head <- err
			}()
			waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
			type result struct {
				claim *StartupClaim
				err   error
			}
			tail := make(chan result, 1)
			tailCtx, cancelTail := context.WithCancel(context.Background())
			defer cancelTail()
			go func() {
				claim, err := n.Acquire(tailCtx, "queue-tail", "/owned/home", 500, 1<<30)
				tail <- result{claim, err}
			}()
			waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 2 })
			select {
			case <-tail:
				t.Fatal("500m demand barged past 1000m FIFO head")
			default:
			}
			cancel()
			select {
			case err := <-head:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("head cancellation: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("cancelled head stranded")
			}
			select {
			case got := <-tail:
				if got.err != nil {
					t.Fatal(got.err)
				}
				finishResource(t, got.claim, false, false)
			case <-time.After(time.Second):
				t.Fatal("exact 500m boundary not granted")
			}
			relieved := make(chan result, 1)
			reliefCtx, cancelRelief := context.WithCancel(context.Background())
			defer cancelRelief()
			go func() {
				claim, err := n.Acquire(reliefCtx, "raw-relief", "/owned/home", 1000, 1<<30)
				relieved <- result{claim, err}
			}()
			waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
			// Only cumulative raw work changes; no direct frame/headroom edit.
			observeModel(n, model, func(m *observationModel) { m.busyDelta, m.usageDelta = 0, 0 })
			select {
			case got := <-relieved:
				if got.err != nil {
					t.Fatal(got.err)
				}
				finishResource(t, got.claim, false, false)
			case <-time.After(time.Second):
				t.Fatal("raw pressure relief did not release queue")
			}
			if s := n.Status(); s.Waiting != 0 || s.ClaimedCPU != 0 || s.PendingMemoryBytes != 0 || s.CommittedMemoryBytes != 0 {
				t.Fatalf("raw-source queue leaked ledger/forecast: %+v", s)
			}
			if claim, err := n.Acquire(context.Background(), "over-capacity", "/owned/home", 4001, 1<<30); !errors.Is(err, ErrResourceUnavailable) {
				if claim != nil {
					claim.Finish(false, false)
				}
				t.Fatalf("above-quota demand not rejected: %v", err)
			}
		})
	}
}

func TestObservationRawSourceCannotAuthorizeInvalidNativeIdentity(t *testing.T) {
	model := newObservationModel()
	n := openObservationModel(t, model, Guaranteed, 2<<30)
	self := uint32(os.Getpid())
	counters, err := readProcessCounters(self)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		id         RunIdentity
		executable string
	}{
		{"invalid-pid", RunIdentity{PID: 1, StartTicks: counters.start, UID: uint32(os.Getuid())}, executable},
		{"wrong-birth", RunIdentity{PID: self, StartTicks: counters.start + 1, UID: uint32(os.Getuid())}, executable},
		{"foreign-uid", RunIdentity{PID: self, StartTicks: counters.start, UID: uint32(os.Getuid()) + 1}, executable},
		{"wrong-executable", RunIdentity{PID: self, StartTicks: counters.start, UID: uint32(os.Getuid())}, filepath.Join(t.TempDir(), "not-native")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim := acquireResource(t, n, tc.name, 1000, 1<<30)
			fcMust(t, claim.BeginNative())
			if err := claim.Register(tc.id, tc.executable); err == nil || !n.NativeCustodyUnknown(tc.name) {
				t.Fatalf("invalid native identity did not fence the claim: %v", err)
			}
			finishResource(t, claim, true, false)
			fcMust(t, n.ConfirmAbsent(tc.name, "/owned/home"))
		})
	}
	// A real owned process can pass only with its actual birth/UID/executable;
	// subsequent starting-counter reads still come from Linux, not the model.
	claim := acquireResource(t, n, "real-validator", 1000, 1<<30)
	fcMust(t, claim.BeginNative())
	if err := claim.Register(RunIdentity{PID: self, StartTicks: counters.start, UID: uint32(os.Getuid())}, executable); err != nil {
		t.Fatal(err)
	}
	observeModel(n, model, nil)
	observeModel(n, model, nil)
	if a := n.Admission(1000, 1<<30); !a.Accepting || a.AvailableCPU != 3000 {
		t.Fatalf("real starting run lost forecast or received invented credit: %+v", a)
	}
	finishResource(t, claim, true, false)
	if s := n.Status(); s.CommittedMemoryBytes != 1<<30 || s.ClaimedCPU != 0 || s.TrackedResidents != 1 {
		t.Fatalf("native-intent failure lost durable promise: %+v", s)
	}
}

func TestDuplicateRegistrationCannotBeClearedByExitedRetry(t *testing.T) {
	const declared = 1 << 30
	model := newObservationModel()
	n, err := NewNodeResourcesWithObservationSource(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: MeasuredHeadroom,
		MemoryPoolBytes: 2 << 30, StartupMemoryPercent: 25,
	}, model)
	fcMust(t, err)
	defer n.Close()
	observeModel(n, model, nil)
	exe, err := os.Executable()
	fcMust(t, err)
	live := RunIdentity{PID: uint32(os.Getpid()), UID: uint32(os.Getuid())}
	live.StartTicks, err = readProcessStartTicks(live.PID)
	fcMust(t, err)
	exited := RunIdentity{PID: math.MaxInt32, StartTicks: 1, UID: live.UID}
	holder := acquireResource(t, n, "holder", 500, declared)
	rejected := acquireResource(t, n, "rejected", 500, declared)
	fcMust(t, holder.BeginNative())
	fcMust(t, rejected.BeginNative())
	// A fresh claim really reaches the clean early-exit path for this input.
	if err := holder.Register(exited, exe); err != errRunExitedBeforeRegister {
		t.Fatalf("unexpected control disposition for exited birth: %v", err)
	}
	fcMust(t, holder.Register(live, exe))
	if err := rejected.Register(live, exe); err == nil || !n.NativeCustodyUnknown(rejected.sid) ||
		n.ObserveCapacity(t.Context()).CommittedMemoryBytes != declared+holder.memory {
		t.Fatalf("duplicate did not immediately fence full RAM: %v %+v", err, n.Status())
	}
	fcMust(t, holder.Finish(true, true))
	if err := rejected.Register(exited, exe); !errors.Is(err, errIndeterminateCustody) || !rejected.custodyUnknown {
		t.Fatalf("exited retry erased prior rejection: %v", err)
	}
	fcMust(t, rejected.Finish(true, false))
	var reason string
	var charged int64
	fcMust(t, n.db.QueryRow("SELECT reason,charged FROM resident WHERE sid=?", rejected.sid).Scan(&reason, &charged))
	if reason != startupCustodyUnknownReason || charged != declared || n.Status().CommittedMemoryBytes != declared || !n.NativeCustodyUnknown(rejected.sid) {
		t.Fatalf("Finish lost full custody: reason=%q charged=%d status=%+v", reason, charged, n.Status())
	}
}

func TestObservationRestartRetainsRealPoolIdentityAndPromises(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	cfg := NodeResourceConfig{StateDir: dir, MemoryPoolBytes: 2 << 30}
	model := newObservationModel()
	n, err := NewNodeResourcesWithObservationSource(cfg, model)
	if err != nil {
		t.Fatal(err)
	}
	observeModel(n, model, nil)
	claim := acquireResource(t, n, "retained-unknown", 1000, 1<<30)
	finishResource(t, claim, true, false)
	identity := n.Identity()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	model = newObservationModel()
	reopened, err := NewNodeResourcesWithObservationSource(cfg, model)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	observeModel(reopened, model, nil)
	if s := reopened.Status(); reopened.Identity() != identity || identity == "" || s.CommittedMemoryBytes != 1<<30 || s.TrackedResidents != 1 || s.PendingReasons["retained-unknown"] != "startup-cleanup-pending" {
		t.Fatalf("raw-source reopen changed real persistent authority: %+v", s)
	}
	if a := reopened.Admission(1000, 2<<30); a.Accepting || a.AvailableMemoryBytes != 1<<30 {
		t.Fatalf("reopen forgot committed promise: %+v", a)
	}
	next := acquireResource(t, reopened, "remaining-pool", 1000, 1<<30)
	finishResource(t, next, false, false)
}

func TestObservationSourceErrorSuspendsRatherThanRejectsQueuedDemand(t *testing.T) {
	model := newObservationModel()
	model.usageDelta = 350000
	n := openObservationModel(t, model, Guaranteed, 2<<30)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		claim *StartupClaim
		err   error
	}
	done := make(chan result, 1)
	go func() {
		claim, err := n.Acquire(ctx, "source-error-waiter", "/owned/home", 1000, 1<<30)
		done <- result{claim, err}
	}()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	observeModel(n, model, func(m *observationModel) { m.err = errors.New("private source failure") })
	if s := n.Status(); s.Waiting != 1 || s.CapacityCPU != 4000 {
		t.Fatalf("source error discarded FIFO demand/capacity: %+v", s)
	}
	select {
	case got := <-done:
		if got.claim != nil {
			got.claim.Finish(false, false)
		}
		t.Fatalf("unknown counters completed queued demand: %v", got.err)
	default:
	}
	observeModel(n, model, func(m *observationModel) { m.err = nil; m.usageDelta = 0 })
	select {
	case got := <-done:
		if got.claim != nil {
			got.claim.Finish(false, false)
		}
		t.Fatalf("incomplete recovery pair completed demand: %v", got.err)
	default:
	}
	observeModel(n, model, nil)
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		finishResource(t, got.claim, false, false)
	case <-time.After(time.Second):
		t.Fatal("complete recovery pair did not release retained waiter")
	}
}

func TestObservationSignedCPURateOverflowCannotReserve(t *testing.T) {
	for _, tc := range []struct {
		name      string
		busyTicks uint64
		usageUS   uint64
	}{
		{name: "host-rate", busyTicks: 1_000_000_000},
		{name: "quota-rate", usageUS: 10_000_000_000_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := newObservationModel()
			model.clockDelta = time.Nanosecond
			model.busyDelta, model.usageDelta = tc.busyTicks, tc.usageUS
			// The numerator fits uint64, but the resulting 10^19 milliCPU
			// rate does not fit int64. Neither domain may wrap into idle.
			n := openObservationModel(t, model, Guaranteed, 2<<30)
			if a := n.Admission(1000, 1<<30); a.Accepting || a.Reason == "" {
				t.Errorf("unrepresentable raw CPU rate admitted: %+v", a)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			claim, err := n.Acquire(ctx, "rate-overflow", "/owned/home", 1000, 1<<30)
			if claim != nil {
				defer claim.Finish(false, false)
			}
			if claim != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("unrepresentable raw CPU rate granted claim: claim=%t error=%v", claim != nil, err)
			}
			if s := n.Status(); s.TrackedResidents != 0 || s.CommittedMemoryBytes != 0 || s.PendingMemoryBytes != 0 || s.ClaimedCPU != 0 || s.Waiting != 0 {
				t.Errorf("unrepresentable raw CPU rate created ledger/forecast reservation: %+v", s)
			}
		})
	}
}
