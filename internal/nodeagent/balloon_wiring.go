package nodeagent

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func (a *Agent) SetBalloonController(controller *BalloonReclaimController) {
	a.mu.Lock()
	a.balloon = controller
	a.mu.Unlock()
}

func (a *Agent) balloonController() *BalloonReclaimController {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.balloon
}

func (a *Agent) balloonLoop() {
	interval := cmp.Or(a.cfg.BalloonReclaim.SweepIntervalSeconds, 5)
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.lifeCtx.Done():
			return
		case <-ticker.C:
			_, _ = a.ReconcileBalloon(a.lifeCtx)
		}
	}
}

func (a *Agent) ReconcileBalloon(ctx context.Context) (BalloonReconcileReport, error) {
	controller := a.balloonController()
	if controller == nil {
		return BalloonReconcileReport{}, nil
	}
	pressure, ok := HostMemoryPressureFromResources(ctx, a.resources)
	if !ok {
		return BalloonReconcileReport{}, errors.New("host memory pressure unavailable")
	}
	var candidates []SandboxBalloonCandidate
	err := a.visitResourceCandidates(ctx, true, func(i instanceDTO, _ string, activity sandboxActivity) {
		candidates = append(candidates, SandboxBalloonCandidate{
			SandboxID: i.ID, State: "running", AssignedMemoryMiB: int64(i.MemoryMB),
			ActivelyExecuting: activity.inflight > 0, LastActiveAt: activity.lastActiveAt,
		})
	})
	if err != nil {
		return BalloonReconcileReport{}, err
	}
	return controller.Reconcile(ctx, pressure, candidates)
}

func (a *Agent) configureBalloon(ctx context.Context, i core.Instance) {
	if b := a.balloonController(); b != nil {
		_, _ = b.ConfigureSandboxDefault(ctx, i.ID, int64(i.MemoryMB))
		b.MarkSandboxActive(i.ID, a.wallTime())
	}
}

func (a *Agent) deflateForWake(ctx context.Context, id string) {
	a.recordActivity(id, 0)
	if b := a.balloonController(); b != nil {
		_ = b.DeflateForWake(ctx, id)
	}
}

func (a *Agent) forgetBalloon(id string) {
	if b := a.balloonController(); b != nil {
		b.ForgetSandbox(id)
	}
}
