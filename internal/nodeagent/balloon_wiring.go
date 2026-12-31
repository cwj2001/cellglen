package nodeagent

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
)

type psiObservation struct {
	decision PSIDecision
	snapshot PSISnapshot
}

func (a *Agent) SetPSIController(ctrl *PSIPressureController, cgroupRoot string) {
	a.psiMu.Lock()
	defer a.psiMu.Unlock()
	a.psi, a.psiRoot = ctrl, cgroupRoot
	a.psiObservation.Store(nil)
	if m := a.redMetrics.Load(); m != nil {
		m.SetPSIMemoryAvg10(0)
	}
}

func (a *Agent) PSIController() *PSIPressureController {
	a.psiMu.Lock()
	defer a.psiMu.Unlock()
	return a.psi
}

func (a *Agent) samplePSI() (PSIDecision, PSISnapshot) {
	a.psiMu.Lock()
	defer a.psiMu.Unlock()
	if a.psi == nil {
		return PSIDecision{}, PSISnapshot{}
	}
	snap, err := ReadCgroupPSI(a.psiRoot)
	if err != nil && !errors.Is(err, ErrPSIUnsupported) {
		// A failed read is not evidence that pressure has subsided.
		return a.psi.Snapshot(), PSISnapshot{}
	}
	// Unsupported readers return a zero sample, clearing both latches.
	dec := a.psi.Evaluate(snap)
	a.psiObservation.Store(&psiObservation{decision: dec, snapshot: snap})
	if m := a.redMetrics.Load(); m != nil {
		m.SetPSIMemoryAvg10(snap.Memory.Some.Avg10)
	}
	return dec, snap
}

func syncBalloonGauge(m *observability.REDMetrics, b *BalloonReclaimController) {
	if m == nil {
		return
	}
	var reclaimed int64
	if b != nil {
		reclaimed = b.Metrics().CurrentReclaimedBytes
	}
	m.SetBalloonReclaimedBytes(uint64(max(0, reclaimed)))
}

func (a *Agent) SetBalloonController(controller *BalloonReclaimController) {
	if controller != nil {
		controller.mu.Lock()
		controller.hasUnknownCustody = a.hasUnknownCustody
		controller.mu.Unlock()
	}
	a.mu.Lock()
	a.balloon = controller
	syncBalloonGauge(a.redMetrics.Load(), controller)
	a.mu.Unlock()
}

func (a *Agent) balloonController() *BalloonReclaimController {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.balloon
}

func (a *Agent) balloonLoop() {
	interval := func() time.Duration {
		cfg := a.cfg.BalloonReclaim
		if p := a.runtimePolicy.current.Load(); p != nil {
			cfg = p.limits.BalloonReclaim
		}
		if cfg != nil {
			return time.Duration(cmp.Or(cfg.SweepIntervalSeconds, 5)) * time.Second
		}
		return 5 * time.Second
	}
	timer := time.NewTimer(interval())
	defer timer.Stop()
	for {
		select {
		case <-a.lifeCtx.Done():
			return
		case <-a.runtimePolicy.balloonNotify:
			timer.Reset(interval())
		case <-timer.C:
			_, _ = a.ReconcileBalloon(a.lifeCtx)
			timer.Reset(interval())
		}
	}
}

func (a *Agent) ReconcileBalloon(ctx context.Context) (BalloonReconcileReport, error) {
	controller := a.balloonController()
	if controller == nil {
		return BalloonReconcileReport{}, nil
	}
	if disabled, err := controller.deflateIfDisabled(ctx); disabled {
		syncBalloonGauge(a.redMetrics.Load(), controller)
		return BalloonReconcileReport{}, err
	}
	pressure, err := a.balloonPressure(ctx)
	if err != nil {
		return BalloonReconcileReport{}, err
	}
	var candidates []SandboxBalloonCandidate
	err = a.visitResourceCandidates(ctx, true, func(i instanceDTO, _ string, activity sandboxActivity) {
		candidates = append(candidates, SandboxBalloonCandidate{
			SandboxID: i.ID, State: "running", AssignedMemoryMiB: int64(i.MemoryMB),
			ActivelyExecuting: activity.inflight > 0, LastActiveAt: activity.lastActiveAt,
		})
	})
	if err != nil {
		return BalloonReconcileReport{}, err
	}
	// Check the memory fence after releasing the WAL cursor.
	a.mu.Lock()
	if len(a.custodyUnknown) != 0 {
		candidates = slices.DeleteFunc(candidates, func(c SandboxBalloonCandidate) bool { return a.custodyUnknown[c.SandboxID] })
	}
	a.mu.Unlock()
	var reclaim func(context.Context) (bool, error)
	if a.standbyPool != nil {
		reclaim = func(ctx context.Context) (bool, error) { return a.standbyPool.EvictFor(ctx, evictBalloon) }
	}
	report, err := controller.reconcile(ctx, pressure, candidates, reclaim, a.balloonPressure)
	syncBalloonGauge(a.redMetrics.Load(), controller)
	return report, err
}

func (a *Agent) balloonPressure(ctx context.Context) (HostMemoryPressure, error) {
	pressure, ok := HostMemoryPressureFromResources(ctx, a.resources)
	if !ok {
		return HostMemoryPressure{}, errors.New("host memory pressure unavailable")
	}
	var psi PSISnapshot
	pressure.PSI, psi = a.samplePSI()
	pressure.psiStale = pressure.PSI.Supported && !psi.Supported
	return pressure, nil
}

func (a *Agent) configureBalloon(ctx context.Context, i core.Instance) {
	if b := a.balloonController(); b != nil {
		_, _ = b.ConfigureSandboxDefault(ctx, i.ID, int64(i.MemoryMB))
		b.MarkSandboxActive(i.ID, a.wallTime())
		syncBalloonGauge(a.redMetrics.Load(), b)
	}
}

func (a *Agent) deflateForWake(ctx context.Context, id string) {
	a.recordActivity(id, 0)
	if b := a.balloonController(); b != nil {
		_ = b.DeflateForWake(ctx, id)
		syncBalloonGauge(a.redMetrics.Load(), b)
	}
}

func (a *Agent) forgetBalloon(id string) {
	if b := a.balloonController(); b != nil {
		b.ForgetSandbox(id)
		syncBalloonGauge(a.redMetrics.Load(), b)
	}
}
