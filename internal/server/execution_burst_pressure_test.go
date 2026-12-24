package server

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBurstPressureConfigJSON(t *testing.T) {
	want := BurstPressureConfig{
		SoftInFlight: 2, HardInFlight: 8, MaxPenaltyBps: 1200,
		RateHalfLife: 1500 * time.Millisecond, SoftRatePerSec: 2.5, HardRatePerSec: 6.5,
		IdleEvictAfter: 2 * time.Minute,
	}
	prefix := `{"softInFlight":2,"hardInFlight":8,"maxPenaltyBps":1200,"softRatePerSec":2.5,"hardRatePerSec":6.5,`
	for _, test := range []struct{ name, durations string }{
		{"strings", `"rateHalfLife":"1.5s","idleEvictAfter":"2m"`},
		{"integers", `"rateHalfLife":1500000000,"idleEvictAfter":120000000000`},
		{"mixed", `"rateHalfLife":1500000000,"idleEvictAfter":"2m"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := prefix + test.durations + `}`
			var direct BurstPressureConfig
			if err := json.Unmarshal([]byte(body), &direct); err != nil || direct != want {
				t.Fatalf("direct burst pressure = %+v, err = %v", direct, err)
			}
			var cfg Config
			d := json.NewDecoder(strings.NewReader(`{"burstPressure":` + body + `}`))
			d.DisallowUnknownFields()
			if err := d.Decode(&cfg); err != nil || cfg.BurstPressure == nil || *cfg.BurstPressure != want {
				t.Fatalf("nested burst pressure = %+v, err = %v", cfg.BurstPressure, err)
			}

			encoded, err := json.Marshal(cfg.BurstPressure)
			if err != nil {
				t.Fatal(err)
			}
			type legacyBurstPressureConfig BurstPressureConfig
			var legacy legacyBurstPressureConfig
			if err := json.Unmarshal(encoded, &legacy); err != nil || BurstPressureConfig(legacy) != want {
				t.Fatalf("legacy decoder could not read %s: %+v, %v", encoded, legacy, err)
			}
		})
	}

	cfg := BurstPressureConfig{SoftInFlight: 3}
	if err := json.Unmarshal([]byte(`{"rateHalfLife":"9223372036854775807ns","idleEvictAfter":-9223372036854775808}`), &cfg); err != nil ||
		cfg.RateHalfLife != time.Duration(math.MaxInt64) || cfg.IdleEvictAfter != time.Duration(math.MinInt64) || cfg.SoftInFlight != 3 {
		t.Fatalf("duration limits or preconfigured fields changed: %+v, %v", cfg, err)
	}
}

func TestBurstPressureConfigJSONRejectsInvalidFields(t *testing.T) {
	for _, field := range []string{"rateHalfLife", "idleEvictAfter"} {
		for _, value := range []string{
			`""`, `"2minutes"`, `"-9223372036854775809ns"`, `9223372036854775808`,
			`-9223372036854775809`, `1.5`, `1e3`, `false`, `null`, `[]`,
		} {
			t.Run(field+"/"+value, func(t *testing.T) {
				var cfg BurstPressureConfig
				if err := json.Unmarshal([]byte(`{"`+field+`":`+value+`}`), &cfg); err == nil {
					t.Fatal("accepted malformed or out-of-range duration")
				}
			})
		}
	}
	for _, test := range []struct{ name, data string }{
		{"unknown", `{"rateHalflifeTypo":"500ms"}`},
		{"wrong case", `{"RateHalfLife":"500ms"}`},
		{"duplicate duration", `{"idleEvictAfter":"2m","idleEvictAfter":120000000000}`},
		{"escaped duplicate", `{"softInFlight":2,"soft\u0049nFlight":3}`},
		{"null scalar", `{"softInFlight":null}`},
		{"wrong scalar", `{"maxPenaltyBps":true}`},
		{"integer overflow", `{"maxPenaltyBps":18446744073709551616}`},
		{"invalid nested duration", `{"rateHalfLife":"one second"}`},
		{"wrong object type", `"500ms"`},
		{"invalid syntax", `{"rateHalfLife":}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cfg Config
			d := json.NewDecoder(strings.NewReader(`{"burstPressure":` + test.data + `}`))
			d.DisallowUnknownFields()
			if err := d.Decode(&cfg); err == nil {
				t.Fatalf("strict nested decoding accepted %s", test.data)
			}
		})
	}
}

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
		{0, 0, 0}, {3000, 250, 3250}, {9500, 500, 10000}, {9500, 501, 10001},
		{10001, 0, 10001}, {1, reject, reject - 1}, {reject - 1, 3, reject - 1},
		{reject, 0, reject}, {reject, reject, reject},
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
