//go:build linux

package nodeagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

func writeWiringPSI(t *testing.T, root string, memory, io int) {
	t.Helper()
	for name, level := range map[string]int{"memory": memory, "io": io} {
		data := fmt.Sprintf("some avg10=%d avg60=0 avg300=0 total=0\n", level) + psiTestFull
		mustOK(t, os.WriteFile(filepath.Join(root, name+".pressure"), []byte(data), 0600))
	}
}

func TestPSIAgentSamplingAndFallback(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12003)
	for _, cfg := range []PSIConfig{
		{CgroupRoot: "relative"}, {CgroupRoot: "/some/../group"}, {CgroupRoot: "/group/"}, {CgroupRoot: "/group\x00"},
		{PSIPressureConfig: PSIPressureConfig{MemoryHighEnter: 1}},
	} {
		h.cfg.PSI = &cfg
		if _, err := NormalizeConfigFields(h.cfg, true); err == nil {
			t.Fatalf("accepted invalid disabled PSI config: %+v", cfg)
		}
	}
	root := t.TempDir()
	writeWiringPSI(t, root, 8, 25)
	h.cfg.PSI = &PSIConfig{Enabled: true, CgroupRoot: root}
	s := startSuspensionHarness(t, h, e, true)
	a, ctx := h.agent, t.Context()
	ctrl := a.PSIController()
	p, err := a.PressureSnapshot(ctx)
	mustOK(t, err)
	if ctrl == nil || !p.PSI.InflateBalloon || p.PSI.HibernateTier2 || p.PSI.IOLevel != PressureLevelHigh {
		t.Fatalf("missing I/O gate in agent pressure: %+v", p.PSI)
	}
	last := a.psiObservation.Load()
	if last == nil || last.decision != p.PSI || last.snapshot.Memory.Some.Avg10 != 8 || last.snapshot.SampledAt.IsZero() {
		t.Fatal("agent did not publish the complete observation")
	}
	mustOK(t, os.WriteFile(filepath.Join(root, "memory.pressure"), []byte("malformed"), 0600))
	if d, snap := a.samplePSI(); d != p.PSI || snap != (PSISnapshot{}) || a.psiObservation.Load() != last {
		t.Fatal("transient sample failure erased the last good reading")
	}
	writeWiringPSI(t, root, 4, 0) // Below high enter but still above high exit.
	q := h.request()
	lab := newBalloonLab(t, BalloonReclaimConfig{MinGuestHeadroomMiB: 8, MinStepMiB: 4, IdleDwellTime: 8 * time.Second}, q.ID)
	a.SetBalloonController(lab.BalloonReclaimController)
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	lab.advance(a.wallTime().Add(3 * time.Second).Sub(lab.now()))
	waitBalloonCapacity(t, a)
	report, err := a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if report.Inflated != 1 || !ctrl.Snapshot().HibernateTier2 || a.psiObservation.Load().snapshot.Memory.Some.Avg10 != 4 {
		t.Fatalf("balloon sweep missed high-memory hysteresis: %+v", report)
	}
	mustOK(t, os.Remove(filepath.Join(root, "io.pressure")))
	if d, snap := a.samplePSI(); d != (PSIDecision{}) || snap != (PSISnapshot{}) || ctrl.Snapshot() != d || *a.psiObservation.Load() != (psiObservation{}) {
		t.Fatal("unsupported cgroup retained stale PSI")
	}
	a.SetPSIController(nil, "")
	if d, snap := a.samplePSI(); d.Supported || snap.Supported || a.PSIController() != nil || a.psiObservation.Load() != nil {
		t.Fatal("disabled sampler retained pressure")
	}
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestPSIConcurrentSamplerReplacement(t *testing.T) {
	var a Agent
	root := t.TempDir()
	writeWiringPSI(t, root, 7, 0)
	ctrl := newTestPSIController(t, PSIPressureConfig{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 32 {
				a.SetPSIController(ctrl, root)
				a.samplePSI()
				if last := a.psiObservation.Load(); last != nil && (last.snapshot.Memory.Some.Avg10 != 7 || !last.decision.HibernateTier2) {
					t.Error("torn PSI observation")
				}
				a.SetPSIController(nil, "")
				if c := a.PSIController(); c != nil && c != ctrl {
					t.Error("unexpected controller")
				}
			}
		})
	}
	wg.Wait()
}

func TestPSIBalloonReclaimBoostAndSafety(t *testing.T) {
	root := t.TempDir()
	writeWiringPSI(t, root, 2, 0)
	ctrl := newTestPSIController(t, PSIPressureConfig{})
	lab := newBalloonLab(t, BalloonReclaimConfig{IdleDwellTime: 8 * time.Second, Cooldown: 8 * time.Second, MinStepMiB: 16}, "vm", "busy")
	lab.SetPSI(ctrl, root)
	p := HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 900 << 20}
	vm, busy := balloonCandidate("vm"), balloonCandidate("busy")
	vm.LastActiveAt, busy.ActivelyExecuting = lab.now(), true
	check := func(action string, from, to int64) {
		t.Helper()
		r := lab.reconcile(t, p, vm, busy)
		checkBalloonDecision(t, r.Decisions[0], action, from, to)
		checkBalloonDecision(t, r.Decisions[1], "skipped_active", 0, 0)
	}
	lab.advance(3 * time.Second)
	check("skipped_idle_dwell", 0, 0)
	lab.advance(time.Second)
	check("inflated", 0, 50)
	lab.advance(3 * time.Second)
	check("skipped_cooldown", 50, 50)
	lab.advance(time.Second)
	check("inflated", 50, 100)

	// An agent decision takes precedence over the standalone elevated sample.
	p.PSI = ctrl.Evaluate(psiTestSnapshot(7, 25))
	vm.LastActiveAt = lab.now().Add(-2 * time.Second)
	check("inflated", 100, 200)
	lab.vms["vm"].sample(200, 200, 138) // Only 10 MiB above guest headroom.
	check("inflated", 200, 210)
	lab.vms["vm"].mu.Lock()
	lab.vms["vm"].stats.OOMKill++
	lab.vms["vm"].mu.Unlock()
	check("deflated", 210, 158) // Guest pressure still forces backoff.
	lab.vms["vm"].sample(158, 158, 768)
	p.TotalBytes, p.AvailableBytes = 10000<<20, 9000<<20
	check("inflated", 158, 512) // Hard maximum, even under high pressure.
	lab.advance(8 * time.Second)
	p.PSI = PSIDecision{Supported: true}
	check("unchanged", 512, 512) // Deflation must be explicitly permitted.
	p.PSI = PSIDecision{}
	mustOK(t, os.Remove(filepath.Join(root, "memory.pressure")))
	check("deflated", 512, 0) // Unsupported PSI falls back to static low water.
	checkBalloonPatches(t, lab.vms["busy"])
}

func TestPSIBalloonStalePressureStillDeflatesUnsafeGuest(t *testing.T) {
	for _, stage := range []string{"initial", "after eviction"} {
		t.Run(stage, func(t *testing.T) {
			const pool, reserve = 10 << 30, 4 << 30
			physical := &balloonMemoryObservation{}
			physical.free.Store(reserve + pool/10)
			resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: pool,
			}, physical)
			mustOK(t, err)
			t.Cleanup(func() { mustOK(t, resources.Close()) })

			root := t.TempDir()
			writeWiringPSI(t, root, 8, 0)
			a := Agent{resources: resources}
			a.SetPSIController(newTestPSIController(t, PSIPressureConfig{}), root)
			lab := newBalloonLab(t, BalloonReclaimConfig{}, "unsafe", "healthy")
			unsafe, healthy := balloonCandidate("unsafe"), balloonCandidate("healthy")
			lab.reconcile(t, balloonDeficit(128), unsafe)
			vm := lab.vms["unsafe"]

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			mustOK(t, resources.AwaitStandbySample(ctx, time.Time{}))
			pressure, err := a.balloonPressure(ctx)
			mustOK(t, err)
			if !pressure.PSI.InflateBalloon {
				t.Fatalf("failed to establish high PSI: %+v", pressure)
			}
			failPSI := func() {
				mustOK(t, os.WriteFile(filepath.Join(root, "memory.pressure"), []byte("malformed"), 0600))
				vm.mu.Lock()
				vm.stats.OOMKill++
				vm.mu.Unlock()
			}
			wantEvictions := 1
			if stage == "initial" {
				failPSI()
				pressure, err = a.balloonPressure(ctx)
				mustOK(t, err)
				wantEvictions = 0
			}

			evictions := 0
			report, err := lab.BalloonReclaimController.reconcile(ctx, pressure, []SandboxBalloonCandidate{unsafe, healthy},
				func(ctx context.Context, _ time.Time) (bool, error) {
					evictions++
					if evictions > wantEvictions {
						return false, nil
					}
					failPSI()
					physical.free.Store(reserve + pool)
					return true, resources.AwaitStandbySample(ctx, time.Now())
				}, a.balloonPressure)
			mustOK(t, err)
			if evictions != wantEvictions || report.Inflated != 0 || report.Deflated != 1 {
				t.Fatalf("reconcile with stale PSI: %+v, eviction calls = %d, want %d", report, evictions, wantEvictions)
			}
			checkBalloonPatches(t, vm, 128, 96)
			checkBalloonPatches(t, lab.vms["healthy"])
		})
	}
}

func TestPSIBalloonMinimumDeficits(t *testing.T) {
	c := newTestPSIController(t, PSIPressureConfig{})
	lab := newBalloonLab(t, BalloonReclaimConfig{MinStepMiB: 16}, "vm")
	p := HostMemoryPressure{TotalBytes: 100 << 20, AvailableBytes: 90 << 20, PSI: c.Evaluate(psiTestSnapshot(2, 0))}
	vm := balloonCandidate("vm")
	checkBalloonDecision(t, lab.reconcile(t, p, vm).Decisions[0], "inflated", 0, 16)
	p.PSI = c.Evaluate(psiTestSnapshot(7, 0))
	checkBalloonDecision(t, lab.reconcile(t, p, vm).Decisions[0], "inflated", 16, 48)
	p.TargetFreeBytes, p.AvailableBytes = 80<<20, 0
	checkBalloonDecision(t, lab.reconcile(t, p, vm).Decisions[0], "inflated", 48, 128)
}

func TestPSITieredDemotionIOGate(t *testing.T) {
	ctrl := newTestPSIController(t, PSIPressureConfig{})
	fresh := pausedForDemotion("fresh")
	fresh.IdleDuration = 20 * time.Second
	e := &demoterTestExecutor{candidates: []DemotionCandidate{fresh, pausedForDemotion("old"), hibernatedForDemotion("cold")}}
	d := newTestTieredDemoter(t, TieredDemoterConfig{MaxConcurrentDemotions: 1, Tier1MaxIdleDuration: time.Minute}, e)
	e.pressure.PSI = ctrl.Evaluate(psiTestSnapshot(7, 0))
	e.sweep(t, d, PressureStateTier1Active, "local:old", "local:fresh")
	e.pressure.PSI = ctrl.Evaluate(psiTestSnapshot(7, 25))
	e.sweep(t, d, PressureStateNormal) // Dwell alone cannot bypass the gate.
	e.pressure.RAMUtilization = 96
	e.pressure.LocalCacheUtilization, e.pressure.RemoteStoreAvailable = 80, true
	e.sweep(t, d, PressureStateEmergency, "remote:cold")
	e.pressure.PSI = ctrl.Evaluate(psiTestSnapshot(7, 5))
	e.sweep(t, d, PressureStateEmergency, "local:old", "local:fresh", "remote:cold")

	// A gate appearing after ranking must stop the next queued local job.
	e.candidates[0] = pausedForDemotion("older")
	e.candidates[0].IdleDuration = 2 * time.Minute
	e.snapshot = func() (NodePressureSnapshot, error) {
		s := e.pressure
		e.pressure.PSI = ctrl.Evaluate(psiTestSnapshot(7, 25))
		return s, nil
	}
	e.sweep(t, d, PressureStateEmergency, "local:older", "remote:cold")
}
