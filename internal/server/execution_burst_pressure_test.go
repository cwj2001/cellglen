package server

import (
	"math"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestBurstPressureConfig(t *testing.T) {
	defaults := BurstPressureConfig{
		SoftInFlight: 4, HardInFlight: 16, MaxPenaltyBps: 5000,
		RateHalfLife: 10 * time.Second, SoftRatePerSec: 2, HardRatePerSec: 10,
		IdleEvictAfter: 10 * time.Minute,
	}
	if got := DefaultBurstPressureConfig(); got != defaults {
		t.Fatalf("defaults = %+v, want %+v", got, defaults)
	}
	narrow := defaults
	narrow.HardInFlight, narrow.HardRatePerSec, narrow.MaxPenaltyBps = 5, 3, 10000
	large := defaults
	large.SoftInFlight, large.HardInFlight = math.MaxInt-1, math.MaxInt
	large.SoftRatePerSec, large.HardRatePerSec = math.Nextafter(math.MaxFloat64, 0), math.MaxFloat64
	for _, tc := range []struct {
		name      string
		cfg, want BurstPressureConfig
	}{
		{"zero", BurstPressureConfig{}, defaults},
		{"invalid", BurstPressureConfig{SoftInFlight: -1, RateHalfLife: -1, IdleEvictAfter: -1, SoftRatePerSec: math.NaN(), HardRatePerSec: math.Inf(1)}, defaults},
		{"thresholds", BurstPressureConfig{HardInFlight: 3, HardRatePerSec: 2, MaxPenaltyBps: ^uint64(0)}, narrow},
		{"limits", BurstPressureConfig{SoftInFlight: math.MaxInt, SoftRatePerSec: math.MaxFloat64}, large},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := NewBurstPressureTracker(tc.cfg).cfg; got != tc.want {
				t.Fatalf("config = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestBurstPressureSteady(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{})
	now := time.Unix(100, 0)
	if p.InFlight("n") != 0 || p.Rate("n", now) != 0 || p.BurstPenaltyBps("n", now) != 0 || p.Len() != 0 {
		t.Fatal("reads of an unknown node should return zero without inserting it")
	}
	for range 4 {
		p.Acquire("n", now)
	}
	for i := range 60 {
		if got := p.BurstPenaltyBps("n", now); got != 0 {
			t.Fatalf("steady penalty at second %d = %d", i, got)
		}
		now = now.Add(time.Second)
		p.Acquire("n", now)()
	}
}

func TestBurstPressureRamp(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{
		SoftInFlight: 2, HardInFlight: 6, MaxPenaltyBps: 4000,
		RateHalfLife: time.Second, SoftRatePerSec: 2 * math.Ln2, HardRatePerSec: 6 * math.Ln2,
	})
	now := time.Unix(100, 0)
	for count, want := range []uint64{0, 0, 0, 250, 1000, 2250, 4000, 4000} {
		if count > 0 {
			p.Acquire("flight", now.Add(-time.Minute))
			p.Acquire("rate", now)()
			p.Acquire("both", now)
		}
		for _, id := range []string{"flight", "rate", "both"} {
			if got := p.BurstPenaltyBps(id, now); got != want {
				t.Fatalf("%s at %d creates = %d bps, want %d", id, count, got, want)
			}
		}
	}
	if got := p.BurstPenaltyBps("rate", now.Add(2*time.Second)); got != 0 {
		t.Fatalf("penalty after rate fell below soft = %d", got)
	}
}

func TestBurstPressureRateDecay(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{RateHalfLife: 2 * time.Second})
	now := time.Time{}
	p.Acquire("n", now)()
	for _, tc := range []struct {
		age  time.Duration
		want float64
	}{
		{0, math.Ln2 / 2},
		{time.Second, math.Ln2 / (2 * math.Sqrt2)},
		{2 * time.Second, math.Ln2 / 4},
		{4 * time.Second, math.Ln2 / 8},
		{math.MaxInt64, 0},
	} {
		if got := p.Rate("n", now.Add(tc.age)); math.IsNaN(got) || math.Abs(got-tc.want) > 1e-14 {
			t.Fatalf("rate after %s = %g, want %g", tc.age, got, tc.want)
		}
	}
	next := now.Add(2 * time.Second)
	p.Acquire("n", next)()
	if got := p.Rate("n", next); math.Abs(got-3*math.Ln2/4) > 1e-14 {
		t.Fatalf("rate after second create = %g, want one new and one half-decayed event", got)
	}
}

func TestBurstPressureRelease(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{})
	now := time.Unix(100, 0)
	first, second := p.Acquire("n", now), p.Acquire("n", now)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(first)
	}
	wg.Wait()
	if got := p.InFlight("n"); got != 1 {
		t.Fatalf("concurrent release left %d creates, want 1", got)
	}
	second()
	first()
	second()
	if got := p.InFlight("n"); got != 0 {
		t.Fatalf("repeated releases left %d creates", got)
	}
}

func TestBurstPressureRemove(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(*BurstPressureTracker)
	}{
		{"remove", func(p *BurstPressureTracker) { p.Remove("n") }},
		{"retain", func(p *BurstPressureTracker) { p.RetainNodes(map[string]struct{}{"live": {}}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewBurstPressureTracker(BurstPressureConfig{})
			now := time.Unix(100, 0)
			p.Acquire("live", now)
			first, late := p.Acquire("n", now), p.Acquire("n", now)
			tc.drop(p)
			first()
			if p.Len() != 1 || p.InFlight("live") != 1 || p.InFlight("n") != 0 || p.Rate("n", now) != 0 {
				t.Fatalf("after removal and release: %+v", p.Snapshot(now))
			}
			current := p.Acquire("n", now)
			late()
			if got := p.InFlight("n"); got != 1 {
				t.Fatalf("late release changed replacement count to %d", got)
			}
			current()
			if got := p.InFlight("n"); got != 0 {
				t.Fatalf("replacement count = %d after release", got)
			}
		})
	}
}

func TestBurstPressureEvictIdle(t *testing.T) {
	for _, tc := range []struct {
		name          string
		halfLife, age time.Duration
		want          int
	}{
		{"boundary", time.Second, time.Minute, 0},
		{"still hot", time.Minute, 2 * time.Minute, 0},
		{"idle", time.Second, time.Minute + time.Nanosecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewBurstPressureTracker(BurstPressureConfig{RateHalfLife: tc.halfLife, IdleEvictAfter: time.Minute})
			now := time.Unix(100, 0)
			p.Acquire("busy", now)
			p.Acquire("idle", now)()
			at := now.Add(tc.age)
			if got := p.EvictIdle(at); got != tc.want || p.Len() != 2-tc.want || p.InFlight("busy") != 1 {
				t.Fatalf("evicted %d, want %d; remaining %+v", got, tc.want, p.Snapshot(at))
			}
		})
	}
}

func TestBurstPressureSnapshot(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{SoftInFlight: 1, HardInFlight: 3, RateHalfLife: time.Second})
	now := time.Unix(100, 0)
	p.Acquire("z", now)
	p.Acquire("z", now)
	at := now.Add(time.Second)
	p.Acquire("a", at)()
	want := []BurstPressureSample{
		{NodeID: "a", RatePerSec: math.Ln2},
		{NodeID: "z", InFlight: 2, RatePerSec: math.Ln2, PenaltyBps: 1250},
	}
	if got := p.Snapshot(at); !slices.Equal(got, want) {
		t.Fatalf("snapshot = %+v, want %+v", got, want)
	}
}

func TestBurstPressureComposeBps(t *testing.T) {
	const reject = ^uint64(0)
	for _, tc := range []struct{ base, penalty, want uint64 }{
		{0, 0, 0}, {3000, 250, 3250}, {9500, 500, 10000}, {9500, 501, 10000},
		{10001, 0, 10000}, {1, reject, 10000}, {reject - 1, 3, 10000}, {reject, 0, reject}, {reject, reject, reject},
	} {
		if got := ComposeBps(tc.base, tc.penalty); got != tc.want {
			t.Fatalf("ComposeBps(%d, %d) = %d, want %d", tc.base, tc.penalty, got, tc.want)
		}
	}
}

func TestBurstPressureClockSkew(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{RateHalfLife: time.Second, SoftRatePerSec: 0.25, HardRatePerSec: 1})
	now := time.Unix(100, 0)
	past := now.Add(-time.Hour)
	p.Acquire("n", now)()
	if p.Rate("n", past) != math.Ln2 || p.BurstPenaltyBps("n", past) != p.BurstPenaltyBps("n", now) {
		t.Fatal("backwards read amplified the rate or penalty")
	}
	p.Acquire("n", past)()
	if p.Rate("n", now) != 2*math.Ln2 || p.Rate("n", now.Add(time.Second)) != math.Ln2 {
		t.Fatal("backwards acquire moved the decay origin")
	}
}

func TestBurstPressureConcurrent(t *testing.T) {
	p := NewBurstPressureTracker(BurstPressureConfig{})
	now := time.Unix(100, 0)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := range 32 {
		wg.Go(func() {
			<-start
			for i := range 128 {
				at := now.Add(time.Duration(i) * time.Millisecond)
				release := p.Acquire("n", at)
				if got := p.BurstPenaltyBps("n", at); got > 5000 {
					t.Errorf("penalty = %d, above cap", got)
				}
				if (worker+i)%7 == 0 {
					p.Remove("n")
				}
				release()
				release()
			}
		})
	}
	close(start)
	wg.Wait()
	if got := p.InFlight("n"); got != 0 {
		t.Fatalf("in flight after all releases = %d", got)
	}
}

func burstPressureLoad() (*BurstPressureTracker, time.Time) {
	p := NewBurstPressureTracker(BurstPressureConfig{RateHalfLife: time.Second})
	now := time.Unix(100, 0)
	for range 8 {
		p.Acquire("n", now)
	}
	return p, now.Add(250 * time.Millisecond)
}

func TestBurstPressurePenaltyAllocs(t *testing.T) {
	p, now := burstPressureLoad()
	if got := testing.AllocsPerRun(1000, func() { p.BurstPenaltyBps("n", now) }); got != 0 {
		t.Fatalf("BurstPenaltyBps allocated %g times per call", got)
	}
}

func BenchmarkBurstPressurePenaltyBps(b *testing.B) {
	p, now := burstPressureLoad()
	b.ReportAllocs()
	for b.Loop() {
		p.BurstPenaltyBps("n", now)
	}
}
