package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestTieredDemotionPolicyAndTrafficWake(t *testing.T) {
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
		replacement := a.TieredDemoter()
		p.Version++
		p.TieredDemotion = nil
		mustOK(t, s.ApplyPolicy(ctx, p))
		mustOK(t, s.ApplyPolicy(ctx, p))
		if a.TieredDemoter() != replacement {
			t.Fatal("policy omitted demotion but replaced the active loop")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestTieredDemotionOverrideWarningAndClear(t *testing.T) {
	h, engine := autoPauseHarness(t, 14000, 14002)
	ctx := t.Context()
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Minute}
	start := func() Service { return startSuspensionHarness(t, h, engine, false) }
	check := func(s Service, source string, interval time.Duration) {
		t.Helper()
		info, err := s.Info(ctx)
		mustOK(t, err)
		if info.TieredDemotionSource != source {
			t.Fatalf("got source %q, want %q", info.TieredDemotionSource, source)
		}
		d := h.agent.TieredDemoter()
		if interval == 0 {
			if d != nil {
				t.Fatal("clearing an override with no file config left the demoter running")
			}
		} else if d == nil || d.cfg.SweepInterval != interval {
			t.Fatalf("wrong effective demoter, want %v", interval)
		}
	}
	s := start()
	p := NodePolicy{Version: 1, MaxInstances: 2, MaxSnapshots: 3}
	mustOK(t, s.ApplyPolicy(ctx, p))
	h.stop()
	h.cfg.TieredDemotion.SweepInterval = 2 * time.Minute
	s = start()
	check(s, "config_file", 2*time.Minute) // A limits-only write must not pin file defaults.
	p.Version++
	p.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour}
	mustOK(t, s.ApplyPolicy(ctx, p))
	h.stop()

	var logs bytes.Buffer
	previous := slog.Default()
	func() {
		defer slog.SetDefault(previous)
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		s = start()
	}()
	var warning map[string]any
	if err := json.Unmarshal(logs.Bytes(), &warning); err != nil || warning["level"] != "WARN" ||
		warning["tieredDemotionSource"] != "persisted_policy" || warning["nodeID"] != h.cfg.ID ||
		!strings.Contains(logs.String(), "shadows node-agent.json tieredDemotion") {
		t.Fatalf("missing structured override warning: %s", &logs)
	}
	check(s, "persisted_policy", time.Hour)
	old := h.agent.TieredDemoter()
	p.Version++
	p.ClearTieredDemotion = true
	if err := s.ApplyPolicy(ctx, p); !NotAccepted(err) {
		t.Fatalf("conflicting set and clear accepted: %v", err)
	}
	p.TieredDemotion = nil
	mustOK(t, s.ApplyPolicy(ctx, p))
	mustOK(t, s.ApplyPolicy(ctx, p))
	check(s, "config_file", 2*time.Minute)
	if !errors.Is(old.Sweep(ctx), errDemoterStopped) {
		t.Fatal("shadowing demoter survived clear")
	}
	h.stop()
	h.cfg.TieredDemotion = nil
	s = start()
	check(s, "config_file", 0)
	p.Version++
	p.ClearTieredDemotion, p.TieredDemotion = false, &TieredDemoterConfig{}
	mustOK(t, s.ApplyPolicy(ctx, p))
	check(s, "persisted_policy", 5*time.Second)
	p.Version++
	p.ClearTieredDemotion, p.TieredDemotion = true, nil
	mustOK(t, s.ApplyPolicy(ctx, p))
	check(s, "config_file", 0)
}

func TestTieredDemotionNodeConfigSurvivesPolicyAndRestart(t *testing.T) {
	h, e := autoPauseHarness(t, 14000, 14002)
	ctx := t.Context()
	s := startSuspensionHarness(t, h, e, true)
	p := NodePolicy{Version: 1, MaxInstances: 4, MaxSnapshots: 4}
	mustOK(t, s.ApplyPolicy(ctx, p))
	h.stop() // Existing controller policy predates the node-local config.

	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: -time.Second}
	if _, err := NormalizeConfigFields(h.cfg, true); err == nil {
		t.Fatal("negative sweep interval accepted")
	}
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour, Tier1MaxIdleDuration: time.Second}
	s = startSuspensionHarness(t, h, e, true)
	d := h.agent.TieredDemoter()
	if d == nil {
		t.Fatal("persisted controller policy masked the node-local demoter")
	}
	mustOK(t, s.ApplyPolicy(ctx, p))
	p.Version++
	p.MaxInstances++
	mustOK(t, s.ApplyPolicy(ctx, p))
	mustOK(t, s.ApplyPolicy(ctx, p))
	if h.agent.TieredDemoter() != d {
		t.Fatal("controller policy update or replay replaced the node-local demoter")
	}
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
	mustOK(t, s.ApplyPolicy(ctx, p))
	setWallTime(h.agent, extended.ExpiresAt)
	h.agent.expiryWheel.Advance(extended.ExpiresAt)
	paused := waitAutoPausePhase(t, h.agent, i.ID, "paused")
	if !paused.ExpiresAt.After(extended.ExpiresAt) || h.agent.expiryWheel.Len() != 1 {
		t.Fatal("suspended retention deadline was not rearmed")
	}
	mustOK(t, h.agent.TieredDemoter().Sweep(ctx))
	waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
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

func TestTieredDemotionDoesNotEscalatePartialCapacity(t *testing.T) {
	h, e := autoPauseHarness(t, 14000, 14002)
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour}
	s := startSuspensionHarness(t, h, e, true)
	ctx, a := t.Context(), h.agent
	mustOK(t, s.ApplyPolicy(ctx, NodePolicy{Version: 1, MaxInstances: 1, MaxSnapshots: 1}))
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	setWallTime(a, i.ExpiresAt)
	a.expiryWheel.Advance(i.ExpiresAt)
	waitAutoPausePhase(t, a, i.ID, "paused")

	// Closing the resource authority leaves its cached counters visible,
	// alongside a valid SQL count indicating full resident VM capacity.
	mustOK(t, h.resources.Close())
	pressure, err := a.PressureSnapshot(ctx)
	mustOK(t, err)
	if pressure.ActiveVMSlotsUtilization != 100 {
		t.Fatalf("resident pressure is not at the slot ceiling: %+v", pressure)
	}
	d := a.TieredDemoter()
	candidates, err := a.ListCandidates(ctx)
	mustOK(t, err)
	if len(candidates) != 1 || candidates[0].Tier != DemotionTierPaused ||
		a.wallTime().Sub(candidates[0].LastActiveAt) < d.cfg.MinIdleBeforeDemote {
		t.Fatalf("expected a paused tenant eligible for pressure demotion: %+v", candidates)
	}
	mustOK(t, d.Sweep(ctx))
	if m := d.Metrics(); m.Tier1ToTier2Success != 0 || m.Tier1ToTier2Failed != 0 {
		t.Fatalf("partial capacity admitted a pressure demotion: %+v", m)
	}
}

type aliasedDemotionEngine struct {
	worker.Engine
	home, sid, nativeID string
}

func (e aliasedDemotionEngine) SandboxLocalBytes(sid, snapshotID string) (int64, bool) {
	if sid == e.sid {
		sid = e.nativeID
	}
	return worker.SandboxLocalBytes(e.home, sid, snapshotID)
}

func TestDemotionMeasuresPhysicalDiskOfLogicalCandidate(t *testing.T) {
	const sid, nativeID = "logical-sandbox", "sb-77777777777777777777777777777777"
	home := t.TempDir()
	dir := filepath.Join(home, "vms", nativeID)
	mustOK(t, os.MkdirAll(dir, 0700))
	mustOK(t, os.WriteFile(filepath.Join(dir, "rootfs.ext4"), bytes.Repeat([]byte("nonzero data"), 1<<18), 0600))
	usage, ok := worker.SandboxLocalBytes(home, nativeID, "")
	if !ok || usage == 0 {
		t.Fatalf("fixture has no measurable disk: %d", usage)
	}
	a := Agent{engine: aliasedDemotionEngine{home: home, sid: sid, nativeID: nativeID}}
	a.cfg.Worker.Home = home
	c := DemotionCandidate{SandboxID: sid, Tier: DemotionTierPaused, LocalDiskMiB: 128}
	a.measureSandboxCgroupUsage(t.Context(), &c)
	if c.SandboxID != sid || c.LocalDiskMiB != usage>>20 {
		t.Fatalf("candidate lost logical identity or fell back to configured disk size: %+v", c)
	}
}

type demotionBarrierEngine struct {
	*suspensionStateEngine
	at      string
	armed   atomic.Bool
	started chan context.Context
	release chan struct{}
}

func (e *demotionBarrierEngine) block(ctx context.Context, at string) error {
	if e.at == at && e.armed.Swap(false) {
		e.started <- ctx
		select {
		case <-ctx.Done():
		case <-e.release:
		}
		return ctx.Err()
	}
	return nil
}

func (e *demotionBarrierEngine) ProveResidentPaused(ctx context.Context, i core.Instance) error {
	if err := e.block(ctx, "before capture"); err != nil {
		return err
	}
	return e.suspensionStateEngine.ProveResidentPaused(ctx, i)
}

func (e *demotionBarrierEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, intent worker.SuspensionIntent) (string, error) {
	if err := e.block(ctx, "during capture"); err != nil {
		return "", err
	}
	return e.suspensionStateEngine.CaptureSuspended(ctx, i, id, intent)
}

func (e *demotionBarrierEngine) Remove(ctx context.Context, i core.Instance) error {
	if err := e.block(ctx, "after capture"); err != nil {
		return err
	}
	return e.suspensionStateEngine.Remove(ctx, i)
}

func TestTieredDemotionTrafficWakeCaptureBoundary(t *testing.T) {
	for _, at := range []string{"before capture", "during capture", "after capture"} {
		t.Run(at, func(t *testing.T) {
			h, base := autoPauseHarness(t, 14000, 14002)
			h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour, Tier1MaxIdleDuration: time.Second}
			e := &demotionBarrierEngine{suspensionStateEngine: base, at: at, started: make(chan context.Context, 1), release: make(chan struct{})}
			s := startRemoteSuspensionHarness(t, h, e, true)
			q := h.request()
			q.AutoPause = true
			i, err := s.Create(t.Context(), q)
			mustOK(t, err)
			setWallTime(h.agent, i.ExpiresAt)
			h.agent.expiryWheel.Advance(i.ExpiresAt)
			waitAutoPausePhase(t, h.agent, i.ID, "paused")

			e.armed.Store(true)
			d := h.agent.TieredDemoter()
			sweep, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := sweepDemoterAsync(sweep, d)
			var native context.Context
			select {
			case native = <-e.started:
			case err := <-done:
				t.Fatalf("demotion did not reach %s: %v", at, err)
			}
			d.NotifyWake(i.ID)
			if at != "before capture" {
				// Canceling the sweep itself must not interrupt the accepted
				// native work either; its own deadline still bounds it.
				cancel()
				if _, bounded := native.Deadline(); !bounded || native.Err() != nil {
					t.Errorf("committed context was canceled or unbounded: %v", native.Err())
				}
				close(e.release)
			}
			if err := <-done; at == "before capture" || !errors.Is(err, context.Canceled) {
				mustOK(t, err)
			}
			m := d.Metrics()
			if at == "before capture" {
				if m.SkippedWaking != 1 || m.Tier1ToTier2Success != 0 || e.captures != 0 {
					t.Fatalf("wake did not prevent capture: %d captures, %+v", e.captures, m)
				}
				waitAutoPausePhase(t, h.agent, i.ID, "paused")
			} else if m.Tier1ToTier2Success != 1 || m.SkippedWaking != 0 || e.captures != 1 {
				t.Fatalf("wake interrupted capture settlement: %d captures, %+v", e.captures, m)
			}

			woke, problem := h.agent.MaybeWakeForTraffic(t.Context(), guestproxy.Request{ID: i.ID, GuestPort: core.EnvdPort, Token: i.AccessToken}, i.Owner)
			if !woke || problem != nil || (at == "before capture" && (e.resumes != 1 || e.restores != 0)) || (at != "before capture" && (e.resumes != 0 || e.restores != 1)) {
				t.Fatalf("wake failed: woke=%t problem=%v resumes=%d restores=%d", woke, problem, e.resumes, e.restores)
			}
			mustOK(t, s.Remove(t.Context(), i.ID))
		})
	}
}
