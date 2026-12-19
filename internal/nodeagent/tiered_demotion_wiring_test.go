package nodeagent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestAgentTieredDemotionPolicyAndTrafficWake(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx, a := t.Context(), h.agent
		p := NodePolicy{Version: 1, MaxInstances: 4, MaxSnapshots: 4, TieredDemotion: &TieredDemoterConfig{
			SweepInterval: time.Hour, Tier1MaxIdleDuration: time.Second, Tier2MaxIdleDuration: time.Second,
		}}
		mustOK(t, s.ApplyPolicy(ctx, p))
		mustOK(t, s.ApplyPolicy(ctx, p))
		d := a.TieredDemoter()
		q := h.request()
		q.AutoPause = true
		i, err := s.Create(ctx, q)
		mustOK(t, err)
		pressure, err := a.PressureSnapshot(ctx)
		mustOK(t, err)
		if !pressure.RemoteStoreAvailable || pressure.ActiveVMSlotsUtilization != 25 || pressure.ForegroundCreatesInFlight != 0 || pressure.RAMUtilization < 0 || pressure.RAMUtilization > 100 {
			t.Fatalf("pressure: %+v", pressure)
		}
		lastActive := i.CreatedAt.Add(time.Minute)
		setWallTime(a, lastActive)
		_, _, err = a.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort)
		mustOK(t, err)
		setWallTime(a, i.ExpiresAt)
		a.expiryWheel.Advance(i.ExpiresAt)
		waitAutoPausePhase(t, a, i.ID, "paused")
		candidates, err := a.ListCandidates(ctx)
		mustOK(t, err)
		if len(candidates) != 1 || candidates[0].Tier != DemotionTierPaused || candidates[0].RSSMiB != int64(i.MemoryMB) || candidates[0].LocalDiskMiB != int64(i.DiskSizeMB) || !candidates[0].LastActiveAt.Equal(lastActive) {
			t.Fatalf("resident candidates: %+v", candidates)
		}
		mustOK(t, d.Sweep(ctx))
		candidates, err = a.ListCandidates(ctx)
		mustOK(t, err)
		if len(candidates) != 1 || candidates[0].Tier != DemotionTierHibernated || d.Metrics().Tier1ToTier2Success != 1 {
			t.Fatalf("local demotion: %+v %+v", candidates, d.Metrics())
		}
		mustOK(t, d.Sweep(ctx))
		if d.Metrics().Tier2ToTier3Success != 1 {
			t.Fatalf("remote demotion: %+v", d.Metrics())
		}
		waitAutoPausePhase(t, a, i.ID, "remote-hibernated")
		woke, problem := a.MaybeWakeForTraffic(ctx, guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner)
		if !woke || problem != nil {
			t.Fatalf("remote wake: %v, %v", woke, problem)
		}
		if err := a.DemoteToTier2(ctx, i.ID); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale demotion changed a running VM: %v", err)
		}
		p.Version++
		p.TieredDemotion = &TieredDemoterConfig{Tier1LowRAMPercent: 95, Tier1HighRAMPercent: 80}
		if err := s.ApplyPolicy(ctx, p); err == nil || a.TieredDemoter() != d {
			t.Fatal("invalid policy replaced live demoter")
		}
		p.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Minute}
		mustOK(t, s.ApplyPolicy(ctx, p))
		if !errors.Is(d.Sweep(ctx), errDemoterStopped) || a.TieredDemoter() == d {
			t.Fatal("old demoter still active")
		}
		p.Version++
		p.TieredDemotion = nil
		mustOK(t, s.ApplyPolicy(ctx, p))
		if a.TieredDemoter() != nil {
			t.Fatal("policy did not disable demotion")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestAgentTieredConfigAndRecoveredExpiry(t *testing.T) {
	h, e := autoPauseHarness(t, 14000, 14002)
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: -time.Second}
	if _, err := NormalizeConfigFields(h.cfg, true); err == nil {
		t.Fatal("negative sweep interval accepted")
	}
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour}
	s := startSuspensionHarness(t, h, e, true)
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(t.Context(), q)
	mustOK(t, err)
	extended, err := s.SetTimeout(t.Context(), TimeoutRequest{ID: i.ID, OperationID: "extend", TimeoutSeconds: 7200})
	mustOK(t, err)
	setWallTime(h.agent, i.ExpiresAt)
	h.agent.triggerSandboxExpiry(i.ID)
	if h.agent.expiryWheel.Advance(i.ExpiresAt) != 0 || e.pauseCalls != 0 {
		t.Fatal("stale deadline survived extension")
	}
	h.stop()
	s = startSuspensionHarness(t, h, e, true)
	setWallTime(h.agent, extended.ExpiresAt)
	h.agent.expiryWheel.Advance(extended.ExpiresAt)
	paused := waitAutoPausePhase(t, h.agent, i.ID, "paused")
	if !paused.ExpiresAt.After(extended.ExpiresAt) || h.agent.expiryWheel.Len() != 1 {
		t.Fatal("suspended retention deadline was not rearmed")
	}
	mustOK(t, s.Remove(t.Context(), i.ID))
	if h.agent.expiryWheel.Len() != 0 {
		t.Fatal("terminal deadline retained")
	}
}

func TestAgentPressureCountsBlockedCreates(t *testing.T) {
	h, e := autoPauseHarness(t, 14000, 14002)
	e.entered, e.release = make(chan struct{}, 1), make(chan struct{})
	s := startSuspensionHarness(t, h, e, true)
	q := h.request()
	finished := make(chan error, 1)
	go func() { _, err := s.Create(t.Context(), q); finished <- err }()
	select {
	case <-e.entered:
	case err := <-finished:
		t.Fatalf("create exited early: %v", err)
	}
	pressure, err := h.agent.PressureSnapshot(t.Context())
	_, ok := h.agent.TryBeginTransition(q.ID)
	close(e.release)
	mustOK(t, <-finished)
	mustOK(t, err)
	if pressure.ForegroundCreatesInFlight != 1 || ok {
		t.Fatalf("busy admission ignored: %+v", pressure)
	}
	mustOK(t, s.Remove(t.Context(), q.ID))
}

type preemptibleCapture struct {
	*suspensionStateEngine
	started chan struct{}
}

func (e *preemptibleCapture) CaptureSuspended(ctx context.Context, _ core.Instance, _ string, _ worker.SuspensionIntent) (string, error) {
	close(e.started)
	<-ctx.Done()
	return "", startupDisposition{clean: true}
}

func TestAgentTrafficPreemptsActiveDemotion(t *testing.T) {
	h, base := autoPauseHarness(t, 14000, 14002)
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour, Tier1MaxIdleDuration: time.Second}
	e := &preemptibleCapture{base, make(chan struct{})}
	s := startRemoteSuspensionHarness(t, h, e, true)
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(t.Context(), q)
	mustOK(t, err)
	setWallTime(h.agent, i.ExpiresAt)
	h.agent.expiryWheel.Advance(i.ExpiresAt)
	waitAutoPausePhase(t, h.agent, i.ID, "paused")
	d := h.agent.TieredDemoter()
	done := sweepDemoterAsync(t.Context(), d)
	select {
	case <-e.started:
	case err := <-done:
		t.Fatalf("demotion did not start: %v", err)
	}
	woke, problem := h.agent.MaybeWakeForTraffic(t.Context(), guestproxy.Request{ID: i.ID, GuestPort: core.EnvdPort, Token: i.AccessToken}, i.Owner)
	mustOK(t, <-done)
	if !woke || problem != nil || d.Metrics().SkippedWaking != 1 || e.resumes != 1 || e.restores != 0 {
		t.Fatalf("wake failed to preempt resident capture: %v, %v, %+v", woke, problem, d.Metrics())
	}
	mustOK(t, s.Remove(t.Context(), i.ID))
}
