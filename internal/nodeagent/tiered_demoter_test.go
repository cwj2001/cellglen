package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestTieredDemoterConfigDurationJSON(t *testing.T) {
	cfg, err := decodeNodeConfig(strings.NewReader(`{"tieredDemotion":{
		"sweepInterval":"1s","tier1MaxIdleDuration":"15m","tier2MaxIdleDuration":"45m",
		"minIdleBeforeDemote":"250ms","failureCooldown":"1m","demotionTimeout":"2m",
		"tier1HighRAMPercent":75,"maxConcurrentDemotions":3
	}}`))
	want := &TieredDemoterConfig{
		SweepInterval: time.Second, Tier1MaxIdleDuration: 15 * time.Minute, Tier2MaxIdleDuration: 45 * time.Minute,
		MinIdleBeforeDemote: 250 * time.Millisecond, FailureCooldown: time.Minute, DemotionTimeout: 2 * time.Minute,
		Tier1HighRAMPercent: 75, MaxConcurrentDemotions: 3,
	}
	if err != nil || !reflect.DeepEqual(cfg.TieredDemotion, want) {
		t.Fatalf("tiered demotion config: %+v, %v; want %+v", cfg.TieredDemotion, err, want)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := decodeNodeConfig(strings.NewReader(string(encoded)))
	if err != nil || !reflect.DeepEqual(roundTrip.TieredDemotion, want) {
		t.Fatalf("legacy integer-nanosecond round trip: %+v, %v", roundTrip.TieredDemotion, err)
	}
	for _, fields := range []string{
		`"sweepInterval":"5s","unknown":true`, `"SweepInterval":"5s"`, `"sweepInterval":"5s","sweepInterval":"9s"`,
		`"sweepInterval":null`, `"sweepInterval":"2562048h"`, `"sweepInterval":9223372036854775808`, `"now":null`,
	} {
		if _, err := decodeNodeConfig(strings.NewReader(`{"tieredDemotion":{` + fields + `}}`)); err == nil {
			t.Errorf("accepted invalid tiered demotion configuration: %s", fields)
		}
	}
}

// Test inputs change only between sweeps or at a barrier. Calls from different
// workers are recorded separately from executor admission and lock release.
type demoterTestExecutor struct {
	pressure   NodePressureSnapshot
	candidates []DemotionCandidate
	snapshot   func() (NodePressureSnapshot, error)
	listErr    error
	begin      func(string) (func(), bool)
	demote     func(context.Context, string) error

	mu    sync.Mutex
	calls []string
}

func (e *demoterTestExecutor) PressureSnapshot(context.Context) (NodePressureSnapshot, error) {
	if e.snapshot != nil {
		return e.snapshot()
	}
	return e.pressure, nil
}

func (e *demoterTestExecutor) ListCandidates(context.Context) ([]DemotionCandidate, error) {
	return e.candidates, e.listErr
}

func (e *demoterTestExecutor) TryBeginTransition(id string) (func(), bool) {
	if e.begin != nil {
		return e.begin(id)
	}
	return func() {}, true
}

func (e *demoterTestExecutor) DemoteToTier2(ctx context.Context, id string) error {
	return e.run(ctx, "local:", id)
}

func (e *demoterTestExecutor) DemoteToTier3(ctx context.Context, id string) error {
	return e.run(ctx, "remote:", id)
}

func (e *demoterTestExecutor) run(ctx context.Context, target, id string) error {
	e.mu.Lock()
	e.calls = append(e.calls, target+id)
	e.mu.Unlock()
	if e.demote != nil {
		return e.demote(ctx, id)
	}
	return nil
}

func (e *demoterTestExecutor) checkCalls(t *testing.T, want ...string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.Equal(e.calls, want) {
		t.Fatalf("demotions = %v, want %v", e.calls, want)
	}
	e.calls = nil
}

func (e *demoterTestExecutor) sweep(t *testing.T, d *TieredDemoter, state PressureState, want ...string) DemoterMetrics {
	t.Helper()
	mustOK(t, d.Sweep(t.Context()))
	e.checkCalls(t, want...)
	m := d.Metrics()
	if m.CurrentPressureState != state {
		t.Fatalf("pressure = %q, want %q for %+v", m.CurrentPressureState, state, e.pressure)
	}
	return m
}

func newTestTieredDemoter(t *testing.T, cfg TieredDemoterConfig, e *demoterTestExecutor) *TieredDemoter {
	t.Helper()
	d, err := NewTieredDemoter(cfg, e)
	mustOK(t, err)
	t.Cleanup(d.Stop)
	return d
}

func sweepDemoterAsync(ctx context.Context, d *TieredDemoter) <-chan error {
	done := make(chan error, 1)
	go func() { done <- d.Sweep(ctx) }()
	return done
}

func pausedForDemotion(id string) DemotionCandidate {
	return DemotionCandidate{SandboxID: id, Tier: DemotionTierPaused, IdleDuration: time.Minute}
}

func hibernatedForDemotion(id string) DemotionCandidate {
	return DemotionCandidate{SandboxID: id, Tier: DemotionTierHibernated, IdleDuration: time.Minute}
}

func TestTieredDemoterConfigValidation(t *testing.T) {
	e := &demoterTestExecutor{}
	if _, err := NewTieredDemoter(TieredDemoterConfig{}, nil); err == nil {
		t.Fatal("accepted nil executor")
	}
	d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
	c := d.cfg
	if c.SweepInterval != 5*time.Second || c.Tier1HighRAMPercent != 70 || c.Tier1LowRAMPercent != 60 ||
		c.Tier1HighSlotPercent != 70 || c.Tier1LowSlotPercent != 60 || c.Tier2HighCachePercent != 75 || c.Tier2LowCachePercent != 65 ||
		c.Tier1MaxIdleDuration != 0 || c.Tier2MaxIdleDuration != 0 || DefaultTier1MaxIdleDuration != 15*time.Minute ||
		c.EmergencyRAMPercent != 92 || c.EmergencySlotPercent != 92 || c.EmergencyCachePercent != 92 ||
		c.MinIdleBeforeDemote != 10*time.Second || c.MaxConcurrentDemotions != 2 || c.FailureCooldown != time.Minute ||
		c.DemotionTimeout != 2*time.Minute || c.Now == nil {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	c = newTestTieredDemoter(t, TieredDemoterConfig{
		Tier1HighRAMPercent: 89, Tier1HighSlotPercent: 98, Tier2HighCachePercent: 100, MaxConcurrentDemotions: 100,
	}, e).cfg
	if c.EmergencyRAMPercent != 94 || c.EmergencySlotPercent != 100 || c.EmergencyCachePercent != 100 || c.MaxConcurrentDemotions != 4 {
		t.Fatalf("unexpected derived limits: %+v", c)
	}
	for _, cfg := range []TieredDemoterConfig{
		{SweepInterval: -1}, {Tier1MaxIdleDuration: -1}, {Tier2MaxIdleDuration: -1}, {MinIdleBeforeDemote: -1},
		{FailureCooldown: -1}, {DemotionTimeout: -1}, {MaxConcurrentDemotions: -1},
		{Tier1LowRAMPercent: -1}, {Tier1HighRAMPercent: 101}, {Tier1LowSlotPercent: math.NaN()},
		{Tier1HighSlotPercent: math.Inf(1)}, {Tier2LowCachePercent: -1}, {Tier2HighCachePercent: math.NaN()},
		{Tier1LowRAMPercent: 70}, {Tier1LowSlotPercent: 71}, {Tier2LowCachePercent: 75},
		{EmergencyRAMPercent: 70}, {EmergencySlotPercent: 69}, {EmergencyCachePercent: 75},
		{EmergencyRAMPercent: math.NaN()}, {EmergencySlotPercent: 101}, {EmergencyCachePercent: -1},
		{Tier1HighRAMPercent: 100, EmergencyRAMPercent: 100},
	} {
		if _, err := NewTieredDemoter(cfg, e); err == nil {
			t.Errorf("accepted invalid config: %+v", cfg)
		}
	}
}

type demoterTier1Reading struct {
	ram, slots float64
	active     bool
}

func checkDemoterTier1Readings(t *testing.T, readings []demoterTier1Reading) {
	t.Helper()
	e := &demoterTestExecutor{candidates: []DemotionCandidate{pausedForDemotion("vm")}}
	d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
	for _, r := range readings {
		e.pressure = NodePressureSnapshot{RAMUtilization: r.ram, ActiveVMSlotsUtilization: r.slots}
		if r.active {
			e.sweep(t, d, PressureStateTier1Active, "local:vm")
		} else {
			e.sweep(t, d, PressureStateNormal)
		}
	}
}

func TestTieredDemoterTier1RAMHysteresis(t *testing.T) {
	checkDemoterTier1Readings(t, []demoterTier1Reading{
		{70, 0, true}, {65, 0, true}, {60, 0, false}, {65, 0, false}, {70, 0, true},
	})
}

func TestTieredDemoterTier1SlotPressureLowRAM(t *testing.T) {
	checkDemoterTier1Readings(t, []demoterTier1Reading{
		{15, 70, true}, {15, 65, true}, {15, 60, false}, {15, 65, false},
	})
}

func TestTieredDemoterTier1DualWatermarkExitRequiresBothLow(t *testing.T) {
	checkDemoterTier1Readings(t, []demoterTier1Reading{
		{70, 65, true}, {55, 65, true}, {60, 60, false}, {65, 70, true}, {65, 55, true}, {60, 55, false},
	})
}

func TestTieredDemoterTier2CacheHysteresisAndRemoteStoreGate(t *testing.T) {
	e := &demoterTestExecutor{candidates: []DemotionCandidate{hibernatedForDemotion("diff")}}
	d := newTestTieredDemoter(t, TieredDemoterConfig{Tier2MaxIdleDuration: time.Hour}, e)
	e.candidates[0].IdleDuration = 2 * time.Hour
	e.pressure.LocalCacheUtilization = 95
	e.sweep(t, d, PressureStateNormal)
	e.candidates[0].IdleDuration = time.Minute
	e.pressure.RemoteStoreAvailable = true
	for _, r := range []struct {
		cache  float64
		active bool
	}{{75, true}, {70, true}, {65, false}, {70, false}, {75, true}} {
		e.pressure.LocalCacheUtilization = r.cache
		if r.active {
			e.sweep(t, d, PressureStateTier2Active, "remote:diff")
		} else {
			e.sweep(t, d, PressureStateNormal)
		}
	}
	// Losing the store must also reset the latch on reconnection.
	e.pressure.RemoteStoreAvailable = false
	e.sweep(t, d, PressureStateNormal)
	e.pressure = NodePressureSnapshot{RemoteStoreAvailable: true, LocalCacheUtilization: 70}
	e.sweep(t, d, PressureStateNormal)
}

func TestTieredDemoterColdestScoreOrdering(t *testing.T) {
	now := time.Unix(12345, 0)
	e := &demoterTestExecutor{
		pressure: NodePressureSnapshot{RAMUtilization: 70, RemoteStoreAvailable: true, LocalCacheUtilization: 75},
		candidates: []DemotionCandidate{
			{SandboxID: "large-diff", Tier: DemotionTierHibernated, IdleDuration: 12 * time.Second, LocalDiskMiB: 1000},
			{SandboxID: "half-idle", Tier: DemotionTierPaused, IdleDuration: 30 * time.Second, RSSMiB: 32},
			{SandboxID: "floor-b", Tier: DemotionTierPaused, IdleDuration: time.Minute, RSSMiB: 1},
			{SandboxID: "floor-a", Tier: DemotionTierPaused, LastActiveAt: now.Add(-time.Minute)},
			{SandboxID: "large-vm", Tier: DemotionTierPaused, IdleDuration: 15 * time.Second, RSSMiB: 80},
			{SandboxID: "minimum", Tier: DemotionTierPaused, IdleDuration: 10 * time.Second},
			{SandboxID: "recent", Tier: DemotionTierPaused, IdleDuration: 10*time.Second - 1, LastActiveAt: now.Add(-time.Hour), RSSMiB: 4096},
			{SandboxID: "recent-diff", Tier: DemotionTierHibernated, LastActiveAt: now.Add(-9 * time.Second), LocalDiskMiB: 4096},
			{SandboxID: "two-mib", Tier: DemotionTierHibernated, IdleDuration: 30 * time.Second, LocalDiskMiB: 2},
			hibernatedForDemotion("disk-b"), hibernatedForDemotion("disk-a"), pausedForDemotion(""),
			{SandboxID: "remote", Tier: DemotionTierRemoteHibernated, IdleDuration: time.Hour},
		},
	}
	d := newTestTieredDemoter(t, TieredDemoterConfig{MaxConcurrentDemotions: 1, Now: func() time.Time { return now }}, e)
	// The two floors tie the half-idle entries on score. Idle then ID must
	// break the ties, and even the largest diff must follow every paused VM.
	m := e.sweep(t, d, PressureStateTier1And2Active, "local:large-vm", "local:floor-a", "local:floor-b",
		"local:half-idle", "local:minimum", "remote:large-diff", "remote:disk-a", "remote:disk-b", "remote:two-mib")
	if m.LastSweepAt != now || m.Tier1ToTier2Success != 5 || m.Tier2ToTier3Success != 4 {
		t.Fatalf("ranked sweep: %+v", m)
	}
}

func TestTieredDemoterDwellCapWithoutPressure(t *testing.T) {
	e := &demoterTestExecutor{
		pressure: NodePressureSnapshot{RAMUtilization: 65, LocalCacheUtilization: 70},
		candidates: []DemotionCandidate{
			{SandboxID: "vm", Tier: DemotionTierPaused, IdleDuration: DefaultTier1MaxIdleDuration},
			{SandboxID: "diff", Tier: DemotionTierHibernated, IdleDuration: 2 * time.Hour},
			pausedForDemotion("young-vm"), hibernatedForDemotion("young-diff"),
		},
	}
	d := newTestTieredDemoter(t, TieredDemoterConfig{
		Tier1MaxIdleDuration: DefaultTier1MaxIdleDuration, Tier2MaxIdleDuration: time.Hour, MaxConcurrentDemotions: 1,
	}, e)
	e.sweep(t, d, PressureStateNormal, "local:vm")
	e.pressure.RemoteStoreAvailable = true
	e.sweep(t, d, PressureStateNormal, "local:vm", "remote:diff")
	e.pressure.ForegroundCreatesInFlight = 1
	if m := e.sweep(t, d, PressureStateNormal); m.YieldedToForeground != 2 {
		t.Fatalf("dwell work did not yield per tier: %+v", m)
	}
	disabled := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
	if m := e.sweep(t, disabled, PressureStateNormal); m.YieldedToForeground != 0 {
		t.Fatalf("idle sweep reported a yield: %+v", m)
	}
}

func TestTieredDemoterBoundedConcurrency(t *testing.T) {
	for _, tc := range []struct {
		name        string
		limit, want int
	}{{"default", 0, 2}, {"capped", 9, 4}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				permits := make(chan struct{})
				e := &demoterTestExecutor{
					pressure: NodePressureSnapshot{RAMUtilization: 75, LocalCacheUtilization: 80, RemoteStoreAvailable: true},
					candidates: []DemotionCandidate{
						hibernatedForDemotion("a"), hibernatedForDemotion("b"), hibernatedForDemotion("c"),
						hibernatedForDemotion("d"), hibernatedForDemotion("e"), pausedForDemotion("vm"),
					},
					demote: func(ctx context.Context, _ string) error {
						select {
						case <-permits:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					},
				}
				d := newTestTieredDemoter(t, TieredDemoterConfig{MaxConcurrentDemotions: tc.limit}, e)
				done := sweepDemoterAsync(t.Context(), d)
				// No call can finish without a permit. Each freed slot should be
				// refilled immediately, never by a whole new batch.
				for released := 0; ; released++ {
					synctest.Wait()
					if active := len(e.calls) - released; active != tc.want || !slices.Contains(e.calls, "local:vm") {
						t.Fatalf("released %d: %d active, want %d including VM in first wave; calls %v", released, active, tc.want, e.calls)
					}
					if len(e.calls) == len(e.candidates) {
						break
					}
					permits <- struct{}{}
				}
				close(permits)
				mustOK(t, <-done)
				if m := d.Metrics(); m.Tier1ToTier2Success != 1 || m.Tier2ToTier3Success != 5 {
					t.Fatalf("incomplete mixed-tier sweep: %+v", m)
				}
			})
		})
	}
}

func TestTieredDemoterForegroundCreateYield(t *testing.T) {
	e := &demoterTestExecutor{
		pressure:   NodePressureSnapshot{RAMUtilization: 75, ForegroundCreatesInFlight: 1},
		candidates: []DemotionCandidate{pausedForDemotion("a"), pausedForDemotion("b")},
	}
	d := newTestTieredDemoter(t, TieredDemoterConfig{MaxConcurrentDemotions: 1}, e)
	if m := e.sweep(t, d, PressureStateTier1Active); m.YieldedToForeground != 1 {
		t.Fatalf("expected one yield, not one per candidate: %+v", m)
	}
	e.pressure.ForegroundCreatesInFlight = 0
	e.sweep(t, d, PressureStateTier1Active, "local:a", "local:b")
	e.candidates = []DemotionCandidate{pausedForDemotion("vm"), hibernatedForDemotion("diff")}
	e.pressure = NodePressureSnapshot{RAMUtilization: 92, LocalCacheUtilization: 75, RemoteStoreAvailable: true, ForegroundCreatesInFlight: 1}
	if m := e.sweep(t, d, PressureStateEmergency, "local:vm"); m.YieldedToForeground != 2 {
		t.Fatalf("RAM emergency incorrectly exempted cache work: %+v", m)
	}
	e.pressure.RAMUtilization, e.pressure.LocalCacheUtilization = 75, 92
	if m := e.sweep(t, d, PressureStateEmergency, "remote:diff"); m.YieldedToForeground != 3 {
		t.Fatalf("cache emergency incorrectly exempted RAM work: %+v", m)
	}
	e.pressure = NodePressureSnapshot{ActiveVMSlotsUtilization: 92, ForegroundCreatesInFlight: 1}
	e.sweep(t, d, PressureStateEmergency, "local:vm")
	e.pressure = NodePressureSnapshot{ForegroundCreatesInFlight: 1}
	if m := e.sweep(t, d, PressureStateNormal); m.YieldedToForeground != 3 {
		t.Fatalf("yielded without work: %+v", m)
	}
}

func TestTieredDemoterIntraSweepReevaluation(t *testing.T) {
	t.Run("resample before filling second slot", func(t *testing.T) {
		e := &demoterTestExecutor{candidates: []DemotionCandidate{pausedForDemotion("a"), pausedForDemotion("b")}}
		samples := 0
		e.snapshot = func() (NodePressureSnapshot, error) {
			samples++
			return NodePressureSnapshot{RAMUtilization: 75, ForegroundCreatesInFlight: samples - 1}, nil
		}
		d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
		if m := e.sweep(t, d, PressureStateTier1Active, "local:a"); m.YieldedToForeground != 1 {
			t.Fatalf("missed foreground create: %+v", m)
		}
	})
	for _, tc := range []struct {
		name   string
		next   NodePressureSnapshot
		state  PressureState
		yields uint64
	}{
		{"pressure clears while full", NodePressureSnapshot{RAMUtilization: 60}, PressureStateNormal, 0},
		{"create arrives while full", NodePressureSnapshot{RAMUtilization: 75, ForegroundCreatesInFlight: 1}, PressureStateTier1Active, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				permits := make(chan struct{})
				e := &demoterTestExecutor{
					pressure:   NodePressureSnapshot{RAMUtilization: 75},
					candidates: []DemotionCandidate{pausedForDemotion("a"), pausedForDemotion("b"), pausedForDemotion("c")},
					demote: func(context.Context, string) error {
						<-permits
						return nil
					},
				}
				d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
				done := sweepDemoterAsync(t.Context(), d)
				synctest.Wait()
				e.pressure = tc.next
				close(permits)
				mustOK(t, <-done)
				slices.Sort(e.calls)
				e.checkCalls(t, "local:a", "local:b")
				if m := d.Metrics(); m.CurrentPressureState != tc.state || m.YieldedToForeground != tc.yields {
					t.Fatalf("stale pressure after waiting for a worker: %+v", m)
				}
			})
		})
	}
	t.Run("dwell survives pressure relief but not loss of store", func(t *testing.T) {
		e := &demoterTestExecutor{
			pressure: NodePressureSnapshot{RemoteStoreAvailable: true, LocalCacheUtilization: 80},
			candidates: []DemotionCandidate{
				{SandboxID: "big", Tier: DemotionTierHibernated, IdleDuration: time.Minute, LocalDiskMiB: 1000},
				{SandboxID: "old", Tier: DemotionTierHibernated, IdleDuration: time.Hour},
				hibernatedForDemotion("recent"),
			},
		}
		d := newTestTieredDemoter(t, TieredDemoterConfig{Tier2MaxIdleDuration: time.Hour, MaxConcurrentDemotions: 1}, e)
		e.demote = func(context.Context, string) error { e.pressure.LocalCacheUtilization = 65; return nil }
		e.sweep(t, d, PressureStateNormal, "remote:big", "remote:old")
		e.pressure.LocalCacheUtilization = 80
		e.demote = func(context.Context, string) error { e.pressure.RemoteStoreAvailable = false; return nil }
		e.sweep(t, d, PressureStateNormal, "remote:big")
	})
}

func TestTieredDemoterStandbyFirstResamplesPressure(t *testing.T) {
	high := NodePressureSnapshot{RAMUtilization: 80}
	low := NodePressureSnapshot{RAMUtilization: 50}
	unavailable := errors.New("pressure sample unavailable")
	evictionFailed := errors.New("standby eviction failed")
	lostSample := errors.New("standby eviction sample wait failed")
	for _, tc := range []struct {
		name           string
		samples        []NodePressureSnapshot
		sampleErr      error
		reclaimErr     error
		reclaimedOnErr bool
		want           []string
	}{
		{name: "relief after two victims", samples: []NodePressureSnapshot{high, high, low}, want: []string{"sample", "evict", "sample", "evict", "sample"}},
		{name: "exhaustion under pressure", samples: []NodePressureSnapshot{high, high}, want: []string{"sample", "evict", "sample", "empty", "hibernate"}},
		{name: "refresh failure prevents hibernation", samples: []NodePressureSnapshot{high, {}}, sampleErr: unavailable, want: []string{"sample", "evict", "sample"}},
		{name: "stale refresh cannot reuse high watermark", samples: []NodePressureSnapshot{high, {RAMUtilization: 80, pressureInvalid: true}}, want: []string{"sample", "evict", "sample"}},
		{name: "failed eviction is not exhaustion", samples: []NodePressureSnapshot{high}, reclaimErr: evictionFailed, want: []string{"sample", "evict"}},
		{name: "failed sample wait is not settlement", samples: []NodePressureSnapshot{high}, reclaimErr: lostSample, reclaimedOnErr: true, want: []string{"sample", "evict"}},
		{name: "foreground recomputed after eviction", samples: []NodePressureSnapshot{high, {RAMUtilization: 80, ForegroundCreatesInFlight: 1}}, want: []string{"sample", "evict", "sample"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			sampled := 0
			e := &demoterTestExecutor{
				candidates: []DemotionCandidate{pausedForDemotion("vm")},
				snapshot: func() (NodePressureSnapshot, error) {
					events = append(events, "sample")
					sampled++
					if sampled > 1 && tc.sampleErr != nil {
						return NodePressureSnapshot{}, tc.sampleErr
					}
					return tc.samples[sampled-1], nil
				},
				demote: func(context.Context, string) error {
					events = append(events, "hibernate")
					return nil
				},
			}
			d, err := newTieredDemoter(TieredDemoterConfig{}, e, func(context.Context, time.Time) (bool, error) {
				if tc.reclaimErr != nil {
					events = append(events, "evict")
					return tc.reclaimedOnErr, tc.reclaimErr
				}
				if sampled >= len(tc.samples) {
					events = append(events, "empty")
					return false, nil
				}
				events = append(events, "evict")
				return true, nil
			})
			mustOK(t, err)
			defer d.Stop()
			wantErr := tc.sampleErr
			if tc.reclaimErr != nil {
				wantErr = tc.reclaimErr
			}
			if err := d.Sweep(t.Context()); !errors.Is(err, wantErr) || !slices.Equal(events, tc.want) {
				t.Fatalf("sweep returned %v, want %v; events %v, want %v", err, wantErr, events, tc.want)
			}
		})
	}
}

func TestTieredDemoterAgeNotBlockedByStandbyReclaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "success"},
		{name: "failed settlement", err: errors.New("standby did not settle")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				inReclaim, release := make(chan struct{}), make(chan struct{})
				e := &demoterTestExecutor{
					pressure: NodePressureSnapshot{RAMUtilization: 80, RemoteStoreAvailable: true},
					candidates: []DemotionCandidate{
						// The pressure-only VM would outrank the old one by RSS.
						{SandboxID: "large", Tier: DemotionTierPaused, IdleDuration: time.Minute, RSSMiB: 10000},
						{SandboxID: "old-vm", Tier: DemotionTierPaused, IdleDuration: time.Hour},
						{SandboxID: "old-snapshot", Tier: DemotionTierHibernated, IdleDuration: time.Hour},
					},
				}
				d, err := newTieredDemoter(TieredDemoterConfig{
					Tier1MaxIdleDuration: time.Hour, Tier2MaxIdleDuration: time.Hour, MaxConcurrentDemotions: 1,
				}, e, func(ctx context.Context, _ time.Time) (bool, error) {
					close(inReclaim)
					select {
					case <-release:
						return true, tc.err
					case <-ctx.Done():
						return false, ctx.Err()
					}
				})
				mustOK(t, err)
				defer d.Stop()

				done := sweepDemoterAsync(t.Context(), d)
				synctest.Wait()
				select {
				case <-inReclaim:
				default:
					t.Fatal("pressure work did not attempt standby reclaim")
				}
				e.checkCalls(t, "local:old-vm", "remote:old-snapshot")
				e.pressure.RAMUtilization = 50
				close(release)
				if err := <-done; !errors.Is(err, tc.err) {
					t.Fatalf("sweep error = %v, want %v", err, tc.err)
				}
				e.checkCalls(t)
			})
		})
	}
}

func TestTieredDemoterDwellWithInvalidPressure(t *testing.T) {
	broken := errors.New("pressure observation failed")
	for _, tc := range []struct {
		name string
		edit func(*NodePressureSnapshot)
		err  error
		want []string
	}{
		{name: "stale", edit: func(s *NodePressureSnapshot) { s.pressureInvalid = true }, want: []string{"local:old-vm", "remote:old-snapshot"}},
		{name: "failed", err: broken, want: []string{"local:old-vm", "remote:old-snapshot"}},
		{name: "failed sample cannot override foreground", edit: func(s *NodePressureSnapshot) { s.ForegroundCreatesInFlight = 1 }, err: broken},
		{name: "stale sample does not bypass I/O or store gates", edit: func(s *NodePressureSnapshot) {
			s.pressureInvalid = true
			s.RemoteStoreAvailable = false
			s.PSI = PSIDecision{Supported: true, IOLevel: PressureLevelHigh}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Latch emergency on a trusted sample, then lose the observation.
			s := NodePressureSnapshot{RAMUtilization: 99, LocalCacheUtilization: 99, RemoteStoreAvailable: true}
			e := &demoterTestExecutor{pressure: s}
			d := newTestTieredDemoter(t, TieredDemoterConfig{
				Tier1MaxIdleDuration: time.Hour, Tier2MaxIdleDuration: time.Hour, MaxConcurrentDemotions: 1,
			}, e)
			e.sweep(t, d, PressureStateEmergency)
			if tc.edit != nil {
				tc.edit(&s)
			}
			e.snapshot = func() (NodePressureSnapshot, error) { return s, tc.err }
			e.candidates = []DemotionCandidate{
				pausedForDemotion("recent-vm"),
				hibernatedForDemotion("recent-snapshot"),
				{SandboxID: "old-vm", Tier: DemotionTierPaused, IdleDuration: time.Hour},
				{SandboxID: "old-snapshot", Tier: DemotionTierHibernated, IdleDuration: time.Hour},
			}
			if err := d.Sweep(t.Context()); !errors.Is(err, tc.err) {
				t.Fatalf("sweep error = %v, want %v", err, tc.err)
			}
			e.checkCalls(t, tc.want...)
		})
	}
}

func TestTieredDemoterWakeUpRaceCancellation(t *testing.T) {
	t.Run("admission", func(t *testing.T) {
		e := &demoterTestExecutor{
			pressure: NodePressureSnapshot{RAMUtilization: 80},
			candidates: []DemotionCandidate{
				{SandboxID: "wake", Tier: DemotionTierPaused, IdleDuration: time.Minute, Waking: true},
				{SandboxID: "target", Tier: DemotionTierPaused, IdleDuration: time.Minute, ForegroundTargeted: true},
				pausedForDemotion("busy"), pausedForDemotion("held"), pausedForDemotion("free"),
			},
			begin: func(id string) (func(), bool) {
				if id == "busy" {
					return nil, false
				}
				return func() {}, true
			},
		}
		d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
		release, ok := d.TryBeginTransition("held")
		if !ok {
			t.Fatal("initial guard refused")
		}
		if other, ok := d.TryBeginTransition("held"); other != nil || ok {
			t.Fatal("guard was not exclusive")
		}
		if m := e.sweep(t, d, PressureStateTier1Active, "local:free"); m.SkippedWaking != 4 || m.Tier1ToTier2Failed != 0 {
			t.Fatalf("admission metrics: %+v", m)
		}
		release()
		next, ok := d.TryBeginTransition("held")
		if !ok {
			t.Fatal("released guard still busy")
		}
		release() // Must not release the next owner.
		if _, ok := d.TryBeginTransition("held"); ok {
			t.Fatal("stale release unlocked next owner")
		}
		next()
	})
	t.Run("wake during executor admission", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			entered, proceed := make(chan struct{}), make(chan struct{})
			released := false
			e := &demoterTestExecutor{
				pressure: NodePressureSnapshot{RAMUtilization: 80}, candidates: []DemotionCandidate{pausedForDemotion("vm")},
				begin: func(string) (func(), bool) {
					close(entered)
					<-proceed
					return func() { released = true }, true
				},
			}
			d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
			done := sweepDemoterAsync(t.Context(), d)
			<-entered
			d.NotifyWake("vm")
			close(proceed)
			mustOK(t, <-done)
			e.checkCalls(t)
			if m := d.Metrics(); !released || m.SkippedWaking != 1 || m.Tier1ToTier2Failed != 0 {
				t.Fatalf("released=%t, metrics=%+v", released, m)
			}
		})
	})
	for _, method := range []string{"PreemptForWake", "NotifyWake"} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan context.Context, 1)
				unlock, released := make(chan struct{}), make(chan struct{})
				e := &demoterTestExecutor{
					pressure: NodePressureSnapshot{RAMUtilization: 75}, candidates: []DemotionCandidate{pausedForDemotion("vm")},
					begin: func(string) (func(), bool) {
						return func() { <-unlock; close(released) }, true
					},
					demote: func(ctx context.Context, _ string) error {
						started <- ctx
						<-ctx.Done()
						return ctx.Err()
					},
				}
				d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
				done := sweepDemoterAsync(t.Context(), d)
				call := <-started
				if method == "NotifyWake" {
					d.NotifyWake("vm")
					if call.Err() != context.Canceled {
						t.Fatal("NotifyWake returned before canceling the call")
					}
				}
				guard := make(chan func(), 1)
				go func() {
					release, err := d.PreemptForWake(t.Context(), "vm")
					if err != nil {
						t.Errorf("preempt: %v", err)
					}
					guard <- release
				}()
				synctest.Wait()
				if call.Err() != context.Canceled || len(guard) != 0 {
					t.Fatal("wake did not cancel and wait for executor unlock")
				}
				close(unlock)
				release := <-guard
				select {
				case <-released:
				default:
					t.Fatal("wake overlapped executor transition")
				}
				mustOK(t, <-done)
				e.checkCalls(t, "local:vm")
				if m := d.Metrics(); m.SkippedWaking != 1 || m.Tier1ToTier2Failed != 0 || m.Tier1ToTier2Success != 0 {
					t.Fatalf("wake counted as a completed demotion: %+v", m)
				}
				e.begin, e.demote = nil, nil
				if m := e.sweep(t, d, PressureStateTier1Active); m.SkippedWaking != 2 {
					t.Fatalf("wake guard ignored: %+v", m)
				}
				release()
				release()
				e.sweep(t, d, PressureStateTier1Active, "local:vm") // No cooldown.
			})
		})
	}
	t.Run("canceled waiter leaves no guard", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := newTestTieredDemoter(t, TieredDemoterConfig{}, &demoterTestExecutor{})
			release, err := d.PreemptForWake(t.Context(), "vm")
			mustOK(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if guard, err := d.PreemptForWake(ctx, "vm"); guard != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("blocked wake returned guard=%t, err=%v", guard != nil, err)
			}
			release()
			next, ok := d.TryBeginTransition("vm")
			if !ok {
				t.Fatal("canceled waiter retained its reservation")
			}
			next()
		})
	})
}

func TestTieredDemoterWakeWaitsForCommittedDemotion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		committed, finish := make(chan context.Context), make(chan struct{})
		e := &demoterTestExecutor{
			pressure: NodePressureSnapshot{RAMUtilization: 75}, candidates: []DemotionCandidate{pausedForDemotion("vm")},
			demote: func(ctx context.Context, _ string) error {
				commitDemotion(ctx)
				committed <- ctx
				<-finish
				return ctx.Err()
			},
		}
		d := newTestTieredDemoter(t, TieredDemoterConfig{}, e)
		done := sweepDemoterAsync(t.Context(), d)
		call := <-committed
		guard := make(chan func(), 1)
		go func() {
			release, err := d.PreemptForWake(t.Context(), "vm")
			if err != nil {
				t.Errorf("wake: %v", err)
			}
			guard <- release
		}()
		synctest.Wait()
		if call.Err() != nil || len(guard) != 0 {
			t.Errorf("wake interrupted or overlapped the committed demotion: %v", call.Err())
		}
		close(finish)
		if release := <-guard; release != nil {
			release()
		}
		mustOK(t, <-done)
		if m := d.Metrics(); m.Tier1ToTier2Success != 1 || m.SkippedWaking != 0 {
			t.Fatalf("committed demotion counted as preempted: %+v", m)
		}
	})
}

func TestTieredDemoterFailureCooldownBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	e := &demoterTestExecutor{
		pressure: NodePressureSnapshot{RAMUtilization: 75, RemoteStoreAvailable: true, LocalCacheUtilization: 80},
		candidates: []DemotionCandidate{
			pausedForDemotion("bad-vm"), pausedForDemotion("good-vm"),
			hibernatedForDemotion("bad-diff"), hibernatedForDemotion("good-diff"),
		},
		demote: func(_ context.Context, id string) error {
			if id == "bad-vm" || id == "bad-diff" {
				return errors.New("snapshot unavailable")
			}
			return nil
		},
	}
	d := newTestTieredDemoter(t, TieredDemoterConfig{
		MaxConcurrentDemotions: 1, FailureCooldown: time.Minute, Now: func() time.Time { return now },
	}, e)
	all := []string{"local:bad-vm", "local:good-vm", "remote:bad-diff", "remote:good-diff"}
	m := e.sweep(t, d, PressureStateTier1And2Active, all...)
	if m.Tier1ToTier2Failed != 1 || m.Tier2ToTier3Failed != 1 || m.Tier1ToTier2Success != 1 || m.Tier2ToTier3Success != 1 {
		t.Fatalf("first outcomes: %+v", m)
	}
	e.demote = nil
	now = now.Add(time.Minute - 1)
	e.sweep(t, d, PressureStateTier1And2Active, "local:good-vm", "remote:good-diff")
	now = now.Add(time.Nanosecond)
	m = e.sweep(t, d, PressureStateTier1And2Active, all...)
	if m.Tier1ToTier2Failed != 1 || m.Tier2ToTier3Failed != 1 || m.Tier1ToTier2Success != 4 || m.Tier2ToTier3Success != 4 {
		t.Fatalf("retry at cooldown boundary: %+v", m)
	}
}

func TestTieredDemoterMetricsAndStartStopRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		stopping, unwind := make(chan struct{}), make(chan struct{})
		e := &demoterTestExecutor{
			pressure:   NodePressureSnapshot{RAMUtilization: 75, LocalCacheUtilization: 80, RemoteStoreAvailable: true},
			candidates: []DemotionCandidate{pausedForDemotion("wake"), hibernatedForDemotion("stop")},
			demote: func(ctx context.Context, id string) error {
				select {
				case <-block:
					<-ctx.Done()
					if id == "stop" {
						close(stopping)
						<-unwind
					}
					return ctx.Err()
				default:
					return nil
				}
			},
		}
		d := newTestTieredDemoter(t, TieredDemoterConfig{SweepInterval: time.Second}, e)
		if err := d.Start(nil); err == nil {
			t.Fatal("accepted nil start context")
		}
		mustOK(t, d.Start(t.Context()))
		mustOK(t, d.Start(t.Context()))
		<-time.After(time.Second)
		synctest.Wait()
		slices.Sort(e.calls)
		e.checkCalls(t, "local:wake", "remote:stop")
		if m := d.Metrics(); m.LastSweepAt != time.Now() || m.CurrentPressureState != PressureStateTier1And2Active ||
			m.Tier1ToTier2Success != 1 || m.Tier2ToTier3Success != 1 {
			t.Fatalf("first periodic sweep: %+v", m)
		}

		// Change phases through a channel, not by editing a live executor.
		close(block)
		<-time.After(time.Second)
		synctest.Wait()
		if len(e.calls) != 2 {
			t.Fatalf("expected both workers in flight: %v", e.calls)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			wg.Go(func() {
				<-start
				for range 100 {
					m := d.Metrics()
					if m.LastSweepAt != time.Now() || m.Tier1ToTier2Success != 1 || m.SkippedWaking > 1 {
						t.Errorf("inconsistent live scrape: %+v", m)
						return
					}
				}
			})
		}
		wg.Go(func() {
			<-start
			d.NotifyWake("wake")
		})
		wg.Go(func() {
			<-start
			release, err := d.PreemptForWake(t.Context(), "wake")
			if err != nil {
				t.Errorf("preempt: %v", err)
				return
			}
			release()
		})
		close(start)
		wg.Wait()
		stopped := make(chan struct{}, 2)
		for range 2 {
			go func() { d.Stop(); stopped <- struct{}{} }()
		}
		synctest.Wait()
		select {
		case <-stopping:
		default:
			t.Fatal("Stop did not cancel the remote demotion")
		}
		if len(stopped) != 0 {
			t.Fatal("Stop returned before worker unwind")
		}
		close(unwind)
		<-stopped
		<-stopped
		d.Stop()
		if m := d.Metrics(); m.SkippedWaking != 1 || m.Tier1ToTier2Failed != 0 || m.Tier2ToTier3Failed != 0 ||
			m.Tier1ToTier2Success != 1 || m.Tier2ToTier3Success != 1 {
			t.Fatalf("shutdown counted as a demotion outcome: %+v", m)
		}
		if d.Start(t.Context()) == nil || d.Sweep(t.Context()) == nil {
			t.Fatal("stopped demoter accepted new work")
		}
	})
}

func TestTieredDemoterCancellationAndTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &demoterTestExecutor{
			pressure: NodePressureSnapshot{RAMUtilization: 75}, candidates: []DemotionCandidate{pausedForDemotion("vm")},
			demote: func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() },
		}
		d := newTestTieredDemoter(t, TieredDemoterConfig{DemotionTimeout: time.Second, FailureCooldown: time.Minute}, e)
		ctx, cancel := context.WithCancel(t.Context())
		first := sweepDemoterAsync(ctx, d)
		synctest.Wait()
		queued, cancelQueued := context.WithCancel(t.Context())
		second := sweepDemoterAsync(queued, d)
		synctest.Wait()
		cancelQueued()
		if err := <-second; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiting sweep ignored cancellation: %v", err)
		}
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("parent cancellation: %v", err)
		}
		e.checkCalls(t, "local:vm")
		if m := d.Metrics(); m.Tier1ToTier2Failed != 0 || m.SkippedWaking != 0 {
			t.Fatalf("parent cancellation misclassified: %+v", m)
		}
		start := time.Now()
		m := e.sweep(t, d, PressureStateTier1Active, "local:vm")
		if time.Since(start) != time.Second || m.Tier1ToTier2Failed != 1 {
			t.Fatalf("call timeout after %s: %+v", time.Since(start), m)
		}
		e.sweep(t, d, PressureStateTier1Active)
		<-time.After(time.Minute)
		e.pressure.RAMUtilization = 10
		e.sweep(t, d, PressureStateNormal)
		if len(d.cooldownUntil) != 0 {
			t.Fatal("idle sweep retained expired cooldown")
		}
		e.pressure.RAMUtilization = 75
		manual := sweepDemoterAsync(t.Context(), d)
		synctest.Wait()
		d.Stop()
		if err := <-manual; !errors.Is(err, context.Canceled) || d.Metrics().Tier1ToTier2Failed != 1 {
			t.Fatalf("manual sweep shutdown: %v, %+v", err, d.Metrics())
		}
	})
}

func TestTieredDemoterObservationErrors(t *testing.T) {
	broken := errors.New("observation unavailable")
	e := &demoterTestExecutor{
		pressure:   NodePressureSnapshot{RAMUtilization: 80},
		candidates: []DemotionCandidate{pausedForDemotion("a"), pausedForDemotion("b")},
		listErr:    broken,
	}
	d := newTestTieredDemoter(t, TieredDemoterConfig{MaxConcurrentDemotions: 1}, e)
	if err := d.Sweep(t.Context()); !errors.Is(err, broken) {
		t.Fatalf("list error: %v", err)
	}
	e.listErr = nil
	samples := 0
	e.snapshot = func() (NodePressureSnapshot, error) {
		samples++
		if samples > 1 {
			return NodePressureSnapshot{}, broken
		}
		return e.pressure, nil
	}
	for range 2 { // First a mid-sweep error, then an initial observation error.
		if err := d.Sweep(t.Context()); !errors.Is(err, broken) {
			t.Fatalf("snapshot error: %v", err)
		}
	}
	e.checkCalls(t, "local:a")
	if m := d.Metrics(); m.Tier1ToTier2Success != 1 || m.Tier1ToTier2Failed != 0 {
		t.Fatalf("partial sweep lost a completed call: %+v", m)
	}
}
