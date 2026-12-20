package nodeagent

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const (
	psiTestSome = "some avg10=6.00 avg60=1.50 avg300=100 total=18446744073709551615\n"
	psiTestFull = "full avg10=0.25 avg60=0 avg300=0.75 total=0\n"
)

func TestPSIParsePressure(t *testing.T) {
	want := PSIResource{
		Some: PSILine{Avg10: 6, Avg60: 1.5, Avg300: 100, Total: math.MaxUint64},
		Full: PSILine{Avg10: 0.25, Avg300: 0.75},
	}
	const valid = psiTestSome + psiTestFull
	for _, raw := range []string{
		valid,
		"\n  full\ttotal=0  avg300=0.75 avg60=0 avg10=0.25\r\n\n\tsome  total=18446744073709551615 avg60=1.5 avg10=6 avg300=100  ",
	} {
		if got, err := ParsePSIPressure(raw); err != nil || got != want {
			t.Fatalf("parse %q = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	for _, change := range []struct{ old, replacement string }{
		{valid, ""}, {psiTestSome, ""}, {psiTestFull, ""},
		{psiTestSome, psiTestSome + psiTestSome}, {psiTestFull, psiTestFull + psiTestFull},
		{"full", "other"}, {"avg10=6.00", ""}, {"avg60=0", ""}, {"avg300=100", ""}, {"total=0", ""},
		{"avg60=0", "avg10=0"}, {"total=0", "total=0 total=0"}, {"total=0", "total=0 extra=1"},
		{"avg10=6.00", "avg10"}, {"avg60=0", "avg60=xyz"}, {"avg300=100", "avg300="},
		{"avg10=6.00", "avg10=NaN"}, {"avg60=0", "avg60=+Inf"}, {"avg300=100", "avg300=-Inf"},
		{"avg300=100", "avg300=100.01"}, {"avg10=0.25", "avg10=-0.01"},
		{"total=0", "total=-1"}, {"total=0", "total=1.5"}, {"total=0", "total=18446744073709551616"},
	} {
		raw := strings.Replace(valid, change.old, change.replacement, 1)
		if _, err := ParsePSIPressure(raw); err == nil {
			t.Errorf("accepted invalid pressure %q", raw)
		}
	}
}

func newTestPSIController(t *testing.T, cfg PSIPressureConfig) *PSIPressureController {
	t.Helper()
	c, err := NewPSIPressureController(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func psiTestSnapshot(memory, io float64) PSISnapshot {
	return PSISnapshot{
		Supported: true,
		Memory:    PSIResource{Some: PSILine{Avg10: memory}},
		IO:        PSIResource{Some: PSILine{Avg10: io}},
	}
}

func TestPSIReadCgroupAndUnsupportedFallback(t *testing.T) {
	c := newTestPSIController(t, PSIPressureConfig{})
	unsupported := func(root string) {
		t.Helper()
		if got, err := ReadCgroupPSI(root); !errors.Is(err, ErrPSIUnsupported) || got != (PSISnapshot{}) {
			t.Fatalf("read unsupported cgroup = %+v, %v", got, err)
		}
		c.Evaluate(psiTestSnapshot(7, 0))
		if got, err := c.Sample(root); err != nil || got != (PSIDecision{}) || c.Snapshot() != got {
			t.Fatalf("unsupported sample = %+v, %v; last = %+v", got, err, c.Snapshot())
		}
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	memory := filepath.Join(root, "memory.pressure")
	io := filepath.Join(root, "io.pressure")
	unsupported(root)
	write(memory, psiTestSome+psiTestFull)
	unsupported(root)   // Missing I/O must not publish a partial memory sample.
	unsupported(memory) // Not a directory.
	const ioData = "some avg10=5 avg60=0 avg300=0 total=123\n" + psiTestFull
	write(io, ioData)
	if runtime.GOOS != "linux" {
		unsupported(root)
		return
	}
	snap, err := ReadCgroupPSI(root)
	if err != nil || !snap.Supported || snap.SampledAt.IsZero() || snap.Memory.Some.Avg10 != 6 || snap.IO.Some.Total != 123 || snap.IO.Full.Avg10 != 0.25 {
		t.Fatalf("unexpected cgroup reading: %+v, %v", snap, err)
	}
	good, err := c.Sample(root)
	if err != nil || !good.Supported || good.MemoryLevel != PressureLevelHigh || good.IOLevel != PressureLevelElevated || !good.HibernateTier2 {
		t.Fatalf("unexpected sample: %+v, %v", good, err)
	}
	checkError := func() {
		t.Helper()
		if _, err := c.Sample(root); err == nil || errors.Is(err, ErrPSIUnsupported) || c.Snapshot() != good {
			t.Fatalf("failed sample: err = %v, last = %+v; want error and %+v", err, c.Snapshot(), good)
		}
	}
	write(io, "corrupt")
	checkError()
	padded := ioData + strings.Repeat(" ", 4096-len(ioData))
	write(io, padded)
	if got, err := c.Sample(root); err != nil || got != good {
		t.Fatalf("4 KiB sample = %+v, %v", got, err)
	}
	write(io, padded+"x")
	checkError()
	if err := os.Remove(io); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(io, 0700); err != nil {
		t.Fatal(err)
	}
	checkError() // A read error is not lack of PSI support.
}

func TestPSIPressureControllerConfig(t *testing.T) {
	for _, cfg := range []PSIPressureConfig{
		{MemoryElevatedExit: -1}, {MemoryElevatedEnter: 0.5}, {MemoryHighExit: 6}, {MemoryHighEnter: 101},
		{IOElevatedEnter: 20}, {IOHighExit: 1}, {IOElevatedExit: math.NaN()},
		{MemoryFullHighEnter: math.Inf(1)}, {IOFullHighEnter: -1},
		{FastFallRatio: -0.1}, {FastFallRatio: 1.01}, {FastFallRatio: math.NaN()},
	} {
		if _, err := NewPSIPressureController(cfg); err == nil {
			t.Errorf("accepted invalid config: %+v", cfg)
		}
	}
	c := newTestPSIController(t, PSIPressureConfig{MemoryHighEnter: 9, IOFullHighEnter: 4})
	s := psiTestSnapshot(6, 4)
	s.IO.Full.Avg10 = 4
	if got := c.Evaluate(s); got.MemoryLevel != PressureLevelElevated || got.IOLevel != PressureLevelHigh {
		t.Fatalf("custom watermarks: %+v", got)
	}
}

func TestPSIPressureControllerHysteresis(t *testing.T) {
	c := newTestPSIController(t, PSIPressureConfig{})
	for _, step := range []struct {
		memory, io float64
		want       PressureLevel
	}{
		{1.49, 4.99, PressureLevelNone},
		{1.5, 5, PressureLevelElevated},
		{0.51, 2.01, PressureLevelElevated},
		{0.5, 2, PressureLevelNone},
		{5.99, 19.99, PressureLevelElevated},
		{6, 20, PressureLevelHigh},
		{2.51, 8.01, PressureLevelHigh},
		{2.5, 8, PressureLevelElevated},
		{0, 0, PressureLevelNone},
	} {
		got := c.Evaluate(psiTestSnapshot(step.memory, step.io))
		if got.MemoryLevel != step.want || got.IOLevel != step.want || got.Level != step.want {
			t.Fatalf("memory=%g io=%g: %+v, want both %s", step.memory, step.io, got, step.want)
		}
	}
	s := psiTestSnapshot(2, 10)
	s.Memory.Full.Avg10, s.IO.Full.Avg10 = 2, 10
	if got := c.Evaluate(s); got.MemoryLevel != PressureLevelHigh || got.IOLevel != PressureLevelHigh {
		t.Fatalf("full stalls did not escalate immediately: %+v", got)
	}
	c.Reset()
	if got := c.Evaluate(psiTestSnapshot(1, 3)); got.Level != PressureLevelNone {
		t.Fatalf("hysteresis survived reset: %+v", got)
	}
}

func TestPSIPressureControllerFastFallSmoothing(t *testing.T) {
	for _, tc := range []struct {
		ratio, initial, avg10, avg60 float64
		want                         PressureLevel
	}{
		{0, 0, 6, 1, PressureLevelHigh}, // Fast attack.
		{0, 6, 0.25, 30, PressureLevelNone},
		{0, 6, 2, 4, PressureLevelElevated}, // Exactly half: drop the debt.
		{0, 6, 2.1, 4, PressureLevelHigh},   // Blends to 3.05, above the high exit.
		{1, 6, 2.1, 4, PressureLevelElevated},
		{0.25, 0, 2.25, 8, PressureLevelHigh}, // Blends to 6.5625, above the high enter.
	} {
		c := newTestPSIController(t, PSIPressureConfig{FastFallRatio: tc.ratio})
		c.Evaluate(psiTestSnapshot(tc.initial, 0))
		s := psiTestSnapshot(tc.avg10, 0)
		s.Memory.Some.Avg60 = tc.avg60
		if got := c.Evaluate(s); got.MemoryLevel != tc.want {
			t.Errorf("%+v: got %s", tc, got.MemoryLevel)
		}
	}
}

func TestPSIPressureControllerSwapSafeGates(t *testing.T) {
	c := newTestPSIController(t, PSIPressureConfig{})
	for _, tc := range []struct {
		memory, io                  float64
		level                       PressureLevel
		inflate, deflate, hibernate bool
	}{
		{0, 0, PressureLevelNone, false, true, false},
		{0, 5, PressureLevelElevated, false, true, false},
		{0, 20, PressureLevelHigh, false, true, false},
		{2, 0, PressureLevelElevated, true, false, false},
		{2, 5, PressureLevelElevated, true, false, false},
		{2, 20, PressureLevelHigh, true, false, false},
		{6, 0, PressureLevelHigh, true, false, true},
		{6, 5, PressureLevelHigh, true, false, true},
		{6, 20, PressureLevelHigh, true, false, false},
	} {
		c.Reset()
		got := c.Evaluate(psiTestSnapshot(tc.memory, tc.io))
		if !got.Supported || got.Level != tc.level || got.InflateBalloon != tc.inflate || got.DeflateBalloon != tc.deflate || got.HibernateTier2 != tc.hibernate || c.Snapshot() != got {
			t.Errorf("%+v: got %+v, last %+v", tc, got, c.Snapshot())
		}
	}
	if got := c.Evaluate(PSISnapshot{}); got != (PSIDecision{}) || c.Snapshot() != got {
		t.Fatalf("unsupported PSI left gates active: %+v", got)
	}
}

func TestPSIPressureControllerConcurrent(t *testing.T) {
	c := newTestPSIController(t, PSIPressureConfig{})
	idle := PSIDecision{Supported: true, DeflateBalloon: true}
	high := PSIDecision{Supported: true, MemoryLevel: PressureLevelHigh, Level: PressureLevelHigh, InflateBalloon: true, HibernateTier2: true}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 100 {
				switch i % 3 {
				case 0:
					c.Evaluate(psiTestSnapshot(0, 0))
				case 1:
					c.Evaluate(psiTestSnapshot(6, 0))
				case 2:
					c.Reset()
				}
				if got := c.Snapshot(); got != idle && got != high && got != (PSIDecision{}) {
					t.Errorf("inconsistent decision: %+v", got)
					return
				}
			}
		})
	}
	wg.Wait()
}
