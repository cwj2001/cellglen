package nodeagent

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type balloonEngine struct {
	*suspensionStateEngine
	BalloonDriver
}

func waitBalloonCapacity(t *testing.T, a *Agent) {
	t.Helper()
	// The first sample establishes a CPU baseline; the resource authority
	// does not publish usable memory pressure until its second sample.
	deadline := time.Now().Add(3 * time.Second)
	for {
		capacity := a.resources.ObserveCapacity(t.Context())
		if capacity.Availability == "available" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("resource sampler unavailable: %s", capacity.ReasonCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAgentBalloonReadyTrafficWakeAndForget(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12003)
	startSuspensionHarness(t, h, base, true)
	q := h.request()
	h.stop()
	lab := newBalloonLab(t, BalloonReclaimConfig{}, q.ID)
	h.cfg.BalloonReclaim = &BalloonReclaimConfig{MinGuestHeadroomMiB: 8, MinStepMiB: 1, SweepIntervalSeconds: 60, StatsPollingIntervalS: 3}
	s := startRemoteSuspensionHarness(t, h, &balloonEngine{base, lab.driver}, true)
	ctx, a, vm := t.Context(), h.agent, lab.vms[q.ID]
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	if got := vm.snapshot().intervalPatches; !slices.Equal(got, []int{3}) {
		t.Fatalf("ready balloon polling interval PATCHes: %v", got)
	}
	setWallTime(a, i.CreatedAt.Add(time.Minute))
	_, _, err = s.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort)
	mustOK(t, err)
	waitBalloonCapacity(t, a)
	report, err := a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if len(report.Decisions) != 1 || report.Decisions[0].Action != "skipped_idle_dwell" {
		t.Fatalf("recently accessed VM not protected: %+v", report)
	}
	a.fenceCustody(i.ID)
	report, err = a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if len(report.Decisions) != 0 {
		t.Fatal("balloon polled a custody-fenced guest")
	}
	a.mu.Lock()
	delete(a.custodyUnknown, i.ID)
	a.mu.Unlock()
	setWallTime(a, i.CreatedAt.Add(2*time.Minute))
	c := a.balloonController()
	report, err = c.Reconcile(ctx, balloonDeficit(16), []SandboxBalloonCandidate{{SandboxID: i.ID, State: "running", AssignedMemoryMiB: int64(i.MemoryMB)}})
	mustOK(t, err)
	if report.Inflated != 1 {
		t.Fatalf("idle guest not reclaimed: %+v", report)
	}
	_, err = a.Suspend(ctx, i.ID, "resident", "pause")
	mustOK(t, err)
	report, err = a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if len(report.Decisions) != 0 {
		t.Fatal("paused guest polled")
	}
	_, err = a.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	checkBalloonPatches(t, vm, 16, 0)
	_, err = a.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	_, err = a.Resume(ctx, i.ID, "restore")
	mustOK(t, err)
	checkBalloonPatches(t, vm, 16, 0, 0)
	mustOK(t, s.Remove(ctx, i.ID))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[i.ID] != nil || c.Metrics().CurrentReclaimedBytes != 0 {
		t.Fatal("removed guest still consumes a balloon entry")
	}
}

type balloonMemoryObservation struct {
	free atomic.Int64
}

func (s *balloonMemoryObservation) Observe(now time.Time) (worker.ResourceObservation, error) {
	return worker.ResourceObservation{CPUTime: now, CPUCount: 4, MemoryAvailableBytes: s.free.Load(), MemoryTotalBytes: 14 << 30}, nil
}

func TestGuaranteedPolicyBalloonFeedbackClosesLoopOnPhysicalReclaim(t *testing.T) {
	const pool = int64(10 << 30)
	const reserve = int64(4 << 30)
	physical := &balloonMemoryObservation{}
	physical.free.Store(reserve + pool)
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: pool,
	}, physical)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	h := newHarnessConfig(t, r, 12000, 12003)
	h.cfg.Worker.MemoryMB = 2048
	h.engine.cfg = h.cfg.Worker
	h.start()
	a, ctx := h.agent, t.Context()
	waitBalloonCapacity(t, a)

	req := h.request()
	lab := newBalloonLab(t, BalloonReclaimConfig{}, req.ID)
	a.SetBalloonController(lab.BalloonReclaimController)
	a.SetPSIController(nil, "")
	i, err := a.Create(ctx, req)
	mustOK(t, err)
	claim, err := r.Acquire(ctx, "other-residents", h.cfg.Worker.Home, 1000, pool*9/10)
	mustOK(t, err)
	mustOK(t, claim.Finish(true, true))

	vm := lab.vms[i.ID]
	waitPressure := func(free int64) {
		t.Helper()
		physical.free.Store(reserve + free)
		deadline := time.Now().Add(3 * time.Second)
		for {
			observation, ok := r.ObservePhysicalMemory(ctx)
			if ok && observation.TotalAllocatableBytes == pool && observation.AvailableBytes == free {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("did not publish physical free=%d: %+v, valid=%t", free, observation, ok)
			}
			time.Sleep(time.Millisecond)
		}
		if c := r.ObserveCapacity(ctx); c.AvailableMemoryBytes != pool/10 || c.CommittedMemoryBytes != pool*9/10 {
			t.Fatalf("physical reclaim changed durable commitments: %+v", c)
		}
	}

	lab.advance(i.CreatedAt.Sub(lab.now()) + time.Minute)
	setWallTime(a, lab.now())
	waitPressure(pool * 3 / 20) // 85% physical usage
	report, err := a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if report.Inflated != 1 || len(report.Decisions) != 1 {
		t.Fatalf("idle resident not inflated under physical pressure: %+v", report)
	}
	initial := report.Decisions[0].NewTargetMiB
	if initial <= 0 || initial >= lab.hardMaxMiB(int64(i.MemoryMB)) {
		t.Fatalf("first sweep did not leave scope for further inflation: %+v", report)
	}

	lab.advance(time.Minute)
	setWallTime(a, lab.now())
	waitPressure(pool / 4) // 75%: stay between the watermarks
	report, err = a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if report.Inflated != 0 || report.Deflated != 0 {
		t.Fatalf("balloon moved between the physical watermarks: %+v", report)
	}
	checkBalloonPatches(t, vm, initial)

	lab.advance(time.Minute)
	setWallTime(a, lab.now())
	waitPressure(pool * 9 / 20) // 55%: release the balloon
	report, err = a.ReconcileBalloon(ctx)
	mustOK(t, err)
	if report.Deflated != 1 {
		t.Fatalf("balloon did not release after physical reclaim: %+v", report)
	}
	checkBalloonPatches(t, vm, initial, 0)
}

func TestDisabledBalloonSkipsUnknownCustody(t *testing.T) {
	lab := newBalloonLab(t, BalloonReclaimConfig{}, "lost", "stale", "live")
	lab.reconcile(t, balloonDeficit(96), balloonCandidate("lost"), balloonCandidate("stale"), balloonCandidate("live"))
	a := new(Agent)
	a.fenceCustody("stale") // A controller installed later can retain a stale target.
	a.SetBalloonController(lab.BalloonReclaimController)
	a.fenceCustody("lost")
	if got := lab.Metrics().CurrentReclaimedBytes; got != 64<<20 {
		t.Fatalf("custody loss did not forget the old target: %d bytes", got)
	}
	lab.applyPolicy(nil)
	_, err := a.ReconcileBalloon(t.Context())
	mustOK(t, err)
	checkBalloonPatches(t, lab.vms["lost"], 32)
	checkBalloonPatches(t, lab.vms["stale"], 32)
	checkBalloonPatches(t, lab.vms["live"], 32, 0)
}

func TestRuntimePolicyDisablesBalloonWithoutLosingReclaimedTargets(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12003)
	startSuspensionHarness(t, h, base, true)
	q := h.request()
	h.stop()
	lab := newBalloonLab(t, BalloonReclaimConfig{}, q.ID)
	h.cfg.BalloonReclaim = &BalloonReclaimConfig{MinGuestHeadroomMiB: 8, MinStepMiB: 1, SweepIntervalSeconds: 60}
	service := startRemoteSuspensionHarness(t, h, &balloonEngine{base, lab.driver}, true)
	a, ctx := h.agent, t.Context()
	i, err := service.Create(ctx, q)
	mustOK(t, err)
	setWallTime(a, i.CreatedAt.Add(time.Minute))
	controller := a.balloonController()
	candidates := []SandboxBalloonCandidate{{SandboxID: i.ID, State: "running", AssignedMemoryMiB: int64(i.MemoryMB)}}
	if report, err := controller.Reconcile(ctx, balloonDeficit(16), candidates); err != nil || report.Inflated != 1 {
		t.Fatalf("baseline did not reclaim memory: %+v %v", report, err)
	}

	p := runtimeRevision(a, 1)
	p.Governance = &controlstreams.GovernancePolicy{
		BalloonReclaim: json.RawMessage(`null`), PSI: json.RawMessage(`{"enabled":true}`),
		TieredDemotion: json.RawMessage(`{"sweepInterval":"1h"}`),
	}
	mustOK(t, a.applyStreamPolicy(p))
	d := a.TieredDemoter()
	if a.PSIController() == nil || d == nil {
		t.Fatal("did not activate PSI and demotion from a disabled startup")
	}
	_, err = a.ReconcileBalloon(ctx)
	mustOK(t, err)
	checkBalloonPatches(t, lab.vms[i.ID], 16, 0)

	p.Revision++
	p.Governance = nil
	mustOK(t, a.applyStreamPolicy(p))
	if a.PSIController() != nil || a.TieredDemoter() != nil || !errors.Is(d.Sweep(ctx), errDemoterStopped) {
		t.Fatal("demotion generation or PSI controller survived policy rollback")
	}
	setWallTime(a, i.CreatedAt.Add(2*time.Minute))
	report, err := a.balloonController().Reconcile(ctx, balloonDeficit(16), candidates)
	mustOK(t, err)
	if report.Inflated != 1 {
		t.Fatalf("rollback did not restore startup balloon settings: %+v", report)
	}
}

func TestAgentActivityCoversLocalAndRelayedResponseBodies(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer guest.Close()
	h, i, remote := newBudgetAgent(t, guest.URL, 2, false)
	a := h.agent
	lab := newBalloonLab(t, BalloonReclaimConfig{}, i.ID)
	a.SetBalloonController(lab.BalloonReclaimController)
	local, err := budgetDataRequest(t, t.Context(), a, i, "/files")
	mustOK(t, err)
	defer local.Body.Close()
	relay, err := budgetDataRequest(t, t.Context(), remote, i, "/files")
	mustOK(t, err)
	defer relay.Body.Close()
	activity := func() sandboxActivity { return a.sandboxActivity(i.ID) }
	if got := activity(); got.inflight != 2 || got.lastActiveAt.Before(i.CreatedAt) {
		t.Fatalf("incomplete live traffic sample: %+v", got)
	}
	waitBalloonCapacity(t, a)
	report, err := a.ReconcileBalloon(t.Context())
	mustOK(t, err)
	if len(report.Decisions) != 1 || report.Decisions[0].Action != "skipped_active" {
		t.Fatalf("active guest not protected: %+v", report)
	}
	local.Body.Close()
	if got := activity(); got.inflight != 1 {
		t.Fatalf("local response release: %+v", got)
	}
	relay.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for activity().inflight != 0 {
		if time.Now().After(deadline) {
			t.Fatal("relayed stream never released")
		}
		time.Sleep(time.Millisecond)
	}
	mustOK(t, a.Remove(t.Context(), i.ID))
	if !activity().lastActiveAt.IsZero() {
		t.Fatal("stale activity after removal")
	}
}
