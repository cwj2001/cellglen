package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

func autoPauseHarness(t *testing.T, minPort, maxPort int) (*harness, *suspensionStateEngine) {
	t.Helper()
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, minPort, maxPort)
	h.engine.version, h.engine.restoreVersion = "0.10.0-source", "0.11.0-destination"
	return h, &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
}

func waitAutoPausePhase(t *testing.T, a *Agent, id, want string) core.Instance {
	t.Helper()
	return waitIdlePhase(t, a, id, want, time.Now().Add(6*time.Second))
}

func requireAutoPauseDeadline(t *testing.T, a *Agent, i core.Instance, want time.Time) {
	t.Helper()
	var expires int64
	mustOK(t, a.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", i.ID).Scan(&expires))
	if !i.ExpiresAt.Equal(want) || expires != want.UnixNano() {
		t.Fatalf("binding deadline %s, reaper deadline %s, want %s", i.ExpiresAt, time.Unix(0, expires), want)
	}
}

func requireAutoPauseReclaimed(t *testing.T, h *harness, id string) {
	t.Helper()
	waitAutoPausePhase(t, h.agent, id, "removed")
	if _, err := h.agent.Instance(t.Context(), id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed instance still addressable: %v", err)
	}
	requireReclaimedResources(t, h)
}

func requireReclaimedResources(t *testing.T, h *harness) {
	t.Helper()
	h.agent.mu.Lock()
	instances, snapshots := h.agent.instanceCount, h.agent.snapshotCount
	h.agent.mu.Unlock()
	h.engine.mu.Lock()
	defer h.engine.mu.Unlock()
	if len(h.engine.live) != 0 || len(h.engine.artifacts) != 0 || instances != 0 || snapshots != 0 {
		t.Fatalf("reclamation left live=%d artifacts=%d instances=%d snapshots=%d", len(h.engine.live), len(h.engine.artifacts), instances, snapshots)
	}
}

func TestAutoPauseExpiryRevokesBusyStreamAndCyclesAcrossReopen(t *testing.T) {
	t.Parallel()
	guest := newLifetimeStreamGuest(t)
	f := newStreamLifecycleFixture(t, guest.server.URL, 2)
	h, e := f.harness, f.engine
	e.version, e.restoreVersion = "0.10.0-source", "0.11.0-destination"
	ctx := t.Context()
	q := suspensionEnvdRequest(t, h)
	q.AutoPause, q.TimeoutSeconds = true, 30
	i, err := f.service.Create(ctx, q)
	mustOK(t, err)
	if !i.AutoPause || i.AutoPauseTimeoutSeconds != 30 {
		t.Fatal("create lost the original auto-pause window over the wire")
	}
	extended, err := f.service.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "extend", TimeoutSeconds: 120})
	mustOK(t, err)
	if !extended.ExpiresAt.After(i.ExpiresAt) || extended.AutoPauseTimeoutSeconds != 30 {
		t.Fatal("SetTimeout must extend only the current deadline")
	}
	stream := openLifetimeStream(t, ctx, h.agent, extended)
	h.agent.mu.Lock()
	h.agent.active[i.ID] = true
	h.agent.mu.Unlock()
	setWallTime(h.agent, extended.ExpiresAt)
	select {
	case <-guest.canceled:
	case <-time.After(4 * time.Second):
		t.Fatal("busy execution kept an active stream after expiry")
	}
	if cause := context.Cause(stream.Request.Context()); cause != errDataStreamRevoked {
		t.Fatalf("unexpected termination cause: %v", cause)
	}
	stream.Body.Close()
	h.agent.mu.Lock()
	_, phase, err := h.agent.journal.instance(i.ID)
	delete(h.agent.active, i.ID)
	h.agent.mu.Unlock()
	mustOK(t, err)
	if phase != "ready" {
		t.Fatalf("expiry raced the existing mutation: %s", phase)
	}
	first := waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
	requireAutoPauseDeadline(t, h.agent, first, extended.ExpiresAt.Add(30*24*time.Hour))
	r, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	var raw []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", r.SnapshotID).Scan(&raw))
	var fork forkDTO
	mustOK(t, json.Unmarshal(raw, &fork))
	if !r.AutoPaused || !fork.ExpiresAt.After(extended.ExpiresAt) || !fork.ExpiresAt.Before(first.ExpiresAt) || fork.AutoPauseTimeoutSeconds != 30 {
		t.Fatal("capture did not preserve the bounded admission lease")
	}
	e.mu.Lock()
	live, artifacts := len(e.live), len(e.artifacts)
	e.mu.Unlock()
	h.agent.mu.Lock()
	instances := h.agent.instanceCount
	h.agent.mu.Unlock()
	if live != 0 || artifacts != 1 || instances != 1 {
		t.Fatalf("unexpected hibernation custody: live=%d artifacts=%d instances=%d", live, artifacts, instances)
	}

	h.stop()
	h.cfg.AutoPauseRetentionSeconds = 60 // future admissions only, not journal identity
	s := startSuspensionHarness(t, h, e, true)
	retained, err := s.Instance(ctx, i.ID)
	mustOK(t, err)
	if retained.State != "hibernated" || !retained.AutoPause || retained.AutoPauseTimeoutSeconds != 30 || !retained.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatal("reopen changed the retained lease or auto-pause settings")
	}
	now := extended.ExpiresAt.Add(time.Minute)
	setWallTime(h.agent, now)
	resumed, err := h.agent.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	if !resumed.ExpiresAt.Equal(now.Add(30*time.Second)) || resumed.AccessToken != i.AccessToken || !resumed.CreatedAt.Equal(i.CreatedAt) {
		t.Fatal("resume did not restore the original window on the same instance")
	}
	requireSuspensionEnvdReady(t, s, q, resumed, e.restoreVersion)
	setWallTime(h.agent, resumed.ExpiresAt)
	second := waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
	next, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	if !second.ExpiresAt.Equal(resumed.ExpiresAt.Add(time.Minute)) || next.Key == r.Key || next.SnapshotID == r.SnapshotID {
		t.Fatal("second expiry reused the first cycle or its retention policy")
	}
	raw, err = json.Marshal(next)
	mustOK(t, err)
	if bytes.Contains(raw, []byte(`"retainUntil"`)) {
		t.Fatal("new suspension carried the previous resume's retention deadline")
	}
	mustOK(t, s.Remove(ctx, i.ID))
	requireAutoPauseReclaimed(t, h, i.ID)
}

func TestAutoPauseWithoutTrafficWakeSurvivesReopen(t *testing.T) {
	h, engine := autoPauseHarness(t, 12000, 12001)
	s := startSuspensionHarness(t, h, engine, true)
	q := h.request()
	q.AutoPause, q.DisableAutoResume = true, true
	i, err := s.Create(t.Context(), q)
	mustOK(t, err)
	h.stop()
	startSuspensionHarness(t, h, engine, true)
	setWallTime(h.agent, i.ExpiresAt)
	hib := waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
	if !hib.AutoPause || hib.TrafficAutoResume() {
		t.Fatal("expiry or reopen lost the explicit auto-resume opt-out")
	}
	woke, problem := h.agent.MaybeWakeForTraffic(t.Context(), guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner)
	if woke || problem != nil {
		t.Fatalf("unexpected automatic wake: %v, %v", woke, problem)
	}
	waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
}

func TestAutoPauseBoundedRetentionAndLegacyExpiry(t *testing.T) {
	t.Parallel()
	h, e := autoPauseHarness(t, 12000, 12001)
	h.cfg.AutoPauseRetentionSeconds = 2
	s := startSuspensionHarness(t, h, e, true)
	ctx := t.Context()
	legacy, err := s.Create(ctx, h.request())
	mustOK(t, err)
	payload, _, err := h.agent.journal.binding(ctx, legacy.ID, "instance")
	mustOK(t, err)
	if bytes.Contains(payload, []byte(`"autoPause`)) {
		t.Fatal("disabled auto-pause changed legacy binding bytes")
	}
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	h.stop()
	s = startSuspensionHarness(t, h, e, true)
	for _, original := range []core.Instance{legacy, i} {
		current, err := s.Instance(ctx, original.ID)
		mustOK(t, err)
		if current.AutoPause != original.AutoPause || current.AutoPauseTimeoutSeconds != original.AutoPauseTimeoutSeconds {
			t.Fatal("reopen changed a running instance's lease policy")
		}
	}
	setWallTime(h.agent, i.ExpiresAt)
	waitAutoPausePhase(t, h.agent, legacy.ID, "removed")
	hib := waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
	if !hib.ExpiresAt.Equal(i.ExpiresAt.Add(2 * time.Second)) {
		t.Fatal("configured retention not applied")
	}
	setWallTime(h.agent, hib.ExpiresAt.Add(-time.Nanosecond))
	current, err := s.Instance(ctx, i.ID)
	mustOK(t, err)
	if current.State != "hibernated" {
		t.Fatal("lost hibernation before the end of retention")
	}
	setWallTime(h.agent, hib.ExpiresAt)
	if woke, _ := h.agent.MaybeWakeForTraffic(ctx, guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner); woke {
		t.Fatal("traffic revived a sandbox after retention expired")
	}
	requireAutoPauseReclaimed(t, h, i.ID)
}

type failedAutoPauseEngine struct{ *suspensionStateEngine }

func (e *failedAutoPauseEngine) PauseResident(ctx context.Context, _ core.Instance, _ worker.SuspensionIntent) error {
	e.mu.Lock()
	e.pauseCalls++
	e.mu.Unlock()
	close(e.enteredPause)
	select {
	case <-e.releasePause:
		return errors.New("freeze failed before pausing the VM")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestAutoPauseFailedFreezeExpiresPendingAdmission(t *testing.T) {
	t.Parallel()
	h, e := autoPauseHarness(t, 12000, 12000)
	e.enteredPause, e.releasePause = make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(e.releasePause) })
	defer release()
	s, err := NewLocal(h.cfg, &failedAutoPauseEngine{e}, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	ctx := t.Context()
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	setWallTime(h.agent, i.ExpiresAt)
	select {
	case <-e.enteredPause:
	case <-time.After(4 * time.Second):
		t.Fatal("expiry did not attempt to freeze the VM")
	}
	admitted, phase, err := h.agent.journal.instance(i.ID)
	mustOK(t, err)
	r, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	if phase != "suspension-pending" || r.Stage != "pause-intent" || !r.AutoPaused || r.SnapshotID == "" {
		t.Fatalf("missing auto-pause admission: phase=%s stage=%s", phase, r.Stage)
	}
	settlement := i.ExpiresAt.Add(2 * time.Duration(h.cfg.Worker.OperationTimeoutSeconds) * time.Second)
	requireAutoPauseDeadline(t, h.agent, admitted, settlement)
	release()
	pending := waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending")
	requireAutoPauseDeadline(t, h.agent, pending, settlement)
	report, err := s.Reconcile(ctx, r.Key)
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || e.paused[i.ID] || len(e.live) != 1 {
		t.Fatal("unproven freeze was treated as a suspended VM")
	}
	setWallTime(h.agent, settlement)
	requireAutoPauseReclaimed(t, h, i.ID)
	var remaining int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT (SELECT count(*) FROM deadlines) + (SELECT count(*) FROM binding_ports)").Scan(&remaining))
	_, snapshotPhase, err := h.agent.journal.snapshot(r.SnapshotID)
	mustOK(t, err)
	if remaining != 0 || snapshotPhase != "removed" || e.pauseCalls != 1 || e.captures != 0 || e.resumes != 0 || e.restores != 0 {
		t.Fatal("expiry retained resources or replayed an uncertain suspension")
	}
}

func TestAutoPauseResumeSettlement(t *testing.T) {
	for _, scenario := range []string{"clean-failure", "clean-failure-recovery", "unknown-failure"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			h, e := autoPauseHarness(t, 12000, 12001)
			s := startSuspensionHarness(t, h, e, true)
			ctx := t.Context()
			q := h.request()
			q.AutoPause, q.TimeoutSeconds = true, 30
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			setWallTime(h.agent, i.ExpiresAt)
			hib := waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
			retainedUntil := hib.ExpiresAt
			requireAutoPauseDeadline(t, h.agent, hib, i.ExpiresAt.Add(30*24*time.Hour))

			// A rollback must not start a new 30-day window either.
			resumeAt := i.ExpiresAt.Add(time.Hour)
			setWallTime(h.agent, resumeAt)
			settleBy := resumeAt.Add(h.agent.autoPauseSettlementWindow())
			if scenario == "unknown-failure" {
				e.failRestoreUnknown = true
				_, err = h.agent.Resume(ctx, i.ID, "wake")
				requirePending(t, err)
				requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending"), settleBy)
				setWallTime(h.agent, settleBy)
				requireAutoPauseReclaimed(t, h, i.ID)
				return
			}

			e.failRestoreClean = true
			if scenario == "clean-failure-recovery" {
				// Commit the hibernated stage, but roll back the final projection.
				faultCompletion(t, h)
				_, err = h.agent.Resume(ctx, i.ID, "wake")
				requirePending(t, err)
				clearCompletionFault(t, h)
				requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending"), settleBy)
				h.stop()
				s = startSuspensionHarness(t, h, e, true)
				setWallTime(h.agent, resumeAt)
				requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "hibernated"), retainedUntil)
			}
			failed, err := h.agent.Resume(ctx, i.ID, "wake")
			var failure *Error
			if !errors.As(err, &failure) || failure.Code != "execution_failed" || failure.Pending || !failure.CleanupComplete() {
				t.Fatalf("expected confirmed restore failure, got %v", err)
			}
			if failed.State != "hibernated" || !failed.ExpiresAt.Equal(retainedUntil) || e.restores != 1 {
				t.Fatalf("rollback result: %s until %s, restores=%d", failed.State, failed.ExpiresAt, e.restores)
			}
			requireRetained := func() {
				t.Helper()
				current, err := s.Instance(ctx, i.ID)
				mustOK(t, err)
				if current.State != "hibernated" {
					t.Fatalf("expected hibernated after rollback, got %s", current.State)
				}
				requireAutoPauseDeadline(t, h.agent, current, retainedUntil)
			}
			requireRetained()
			r, err := h.agent.suspension(i.ID)
			mustOK(t, err)
			witness, err := h.agent.readSuspensionStage(r.Key, "hibernated")
			mustOK(t, err)
			if r.RetainUntil != retainedUntil.UTC() || !sameRecoveredSuspensionAuthority(r, witness, "hibernated") {
				t.Fatal("rollback witness lost the original retention deadline")
			}

			now := settleBy.Add(time.Second)
			setWallTime(h.agent, now)
			h.stop()
			s = startSuspensionHarness(t, h, e, true)
			// Wait for a real expiry scan, not a sleep or an immediate read.
			probe := h.request()
			probe.TimeoutSeconds = 1
			other, err := s.Create(ctx, probe)
			mustOK(t, err)
			setWallTime(h.agent, now)
			waitAutoPausePhase(t, h.agent, other.ID, "removed")
			requireRetained()

			resumed, err := h.agent.Resume(ctx, i.ID, "retry")
			mustOK(t, err)
			if resumed.State != "running" || e.restores != 2 {
				t.Fatalf("fresh resume: %s, restores=%d", resumed.State, e.restores)
			}
			requireAutoPauseDeadline(t, h.agent, resumed, now.Add(time.Duration(i.AutoPauseTimeoutSeconds)*time.Second))
		})
	}
	for _, phase := range []string{"paused", "hibernated"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			h, e := autoPauseHarness(t, 12000, 12000)
			var backend worker.Engine = e
			if phase == "paused" {
				refusal := &preCaptureRefuseEngine{suspensionStateEngine: e}
				refusal.refuseOnce.Store(true)
				backend = refusal
				e.runningProofFault = func(core.Instance) error { return errors.New("running proof unavailable") }
			} else {
				e.loseRestore = true
			}
			s, err := NewLocal(h.cfg, backend, h.resources)
			mustOK(t, err)
			h.agent = s.(*Agent)
			ctx := t.Context()
			q := h.request()
			q.AutoPause = true
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			setWallTime(h.agent, i.ExpiresAt)
			waitAutoPausePhase(t, h.agent, i.ID, phase)

			_, err = h.agent.Resume(ctx, i.ID, "wake")
			requirePending(t, err)
			settleBy := i.ExpiresAt.Add(h.agent.autoPauseSettlementWindow())
			requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending"), settleBy)

			now := i.ExpiresAt.Add(time.Second)
			setWallTime(h.agent, now)
			if phase == "paused" {
				_, err := s.Reconcile(ctx, "resume:"+i.ID+":wake")
				mustOK(t, err)
				requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending"), settleBy)
				setWallTime(h.agent, settleBy)
				requireAutoPauseReclaimed(t, h, i.ID)
				return
			}
			resumed, err := h.agent.Resume(ctx, i.ID, "wake")
			mustOK(t, err)
			if resumed.State != "running" || e.restores != 1 {
				t.Fatal("lost restore ACK was not recovered without replay")
			}
			requireAutoPauseDeadline(t, h.agent, resumed, now.Add(time.Duration(q.TimeoutSeconds)*time.Second))
		})
	}
}

func TestAutoPauseRemoteResumeSettlement(t *testing.T) {
	t.Parallel()
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, _ *remoteSuspensionStore, s Service, local bool) {
		ctx := t.Context()
		q := h.request()
		q.AutoPause = true
		i, err := s.Create(ctx, q)
		mustOK(t, err)
		setWallTime(h.agent, i.ExpiresAt)
		hib := waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
		ext := s.(SuspensionService)
		_, err = ext.Suspend(ctx, i.ID, "remote", "publish")
		mustOK(t, err)
		requireAutoPauseDeadline(t, h.agent, hib, i.ExpiresAt.Add(30*24*time.Hour))
		resumeAt := i.ExpiresAt.Add(time.Hour)
		setWallTime(h.agent, resumeAt)
		e.mu.Lock()
		e.failRestoreClean = true
		e.mu.Unlock()
		if local {
			// Lose the final binding transaction after persisting the rollback.
			faultCompletion(t, h)
			_, err = ext.Resume(ctx, i.ID, "wake")
			requirePending(t, err)
			clearCompletionFault(t, h)
			r, err := h.agent.suspension(i.ID)
			mustOK(t, err)
			if r.Stage != "remote-hibernated" || !r.RetainUntil.Equal(hib.ExpiresAt) {
				t.Fatalf("rollback stage %q, retain until %s", r.Stage, r.RetainUntil)
			}
			requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending"), resumeAt.Add(h.agent.autoPauseSettlementWindow()))
			h.stop()
			s = startRemoteSuspensionHarness(t, h, e, local)
			ext = s.(SuspensionService)
			setWallTime(h.agent, resumeAt)
			requireAutoPauseDeadline(t, h.agent, waitAutoPausePhase(t, h.agent, i.ID, "remote-hibernated"), hib.ExpiresAt)
		}
		_, err = ext.Resume(ctx, i.ID, "wake")
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != "execution_failed" || failure.Pending || !failure.CleanupComplete() {
			t.Fatalf("expected confirmed remote restore failure, got %v", err)
		}
		current, err := s.Instance(ctx, i.ID)
		mustOK(t, err)
		if current.State != "remote-hibernated" {
			t.Fatalf("remote rollback left state %s", current.State)
		}
		requireAutoPauseDeadline(t, h.agent, current, hib.ExpiresAt)
		if e.restoreCalls != 1 {
			t.Fatalf("remote restores = %d, want 1", e.restoreCalls)
		}
	})
}

func TestAutoPauseSnapshotCapacityAndPreCaptureRefusal(t *testing.T) {
	for _, scenario := range []string{"full", "fills-after-scan", "capture-refused", "reconcile-pause"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			h, e := autoPauseHarness(t, 12000, 12000)
			h.cfg.MaxSnapshots = 1
			backend := &preCaptureRefuseEngine{suspensionStateEngine: e}
			s, err := NewLocal(h.cfg, backend, h.resources)
			mustOK(t, err)
			h.agent = s.(*Agent)
			ctx := t.Context()
			q := h.request()
			q.AutoPause = true
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			if scenario == "capture-refused" {
				backend.refuseOnce.Store(true)
			} else {
				_, err = s.Capture(ctx, i.ID, "fills-capacity")
				mustOK(t, err)
			}
			e.losePause = scenario == "reconcile-pause"
			now := i.ExpiresAt
			setWallTime(h.agent, now)
			if scenario == "fills-after-scan" {
				// Deliver the task selected before another capture took the slot.
				out := h.agent.executeExpiryTask(ctx, command{Operation: "hibernate", ID: i.ID, Key: "hibernate:" + i.ID + ":" + apOpID(i.ExpiresAt), expiry: true})
				if out.Code != "" || out.Pending || out.Instance == nil || out.Instance.State != "paused" {
					t.Fatalf("clean capacity refusal did not immediately pause: %s", out.Code)
				}
			}
			if scenario == "reconcile-pause" {
				waitAutoPausePhase(t, h.agent, i.ID, "suspension-pending")
				// The original pause took effect. Make its ACK provable only
				// after delivery, then recover from the persisted intent.
				e.mu.Lock()
				e.pauseACK[i.ID] = true
				e.mu.Unlock()
				now = now.Add(time.Second)
				setWallTime(h.agent, now)
				report, err := s.Reconcile(ctx, residentExpiryCommand(i.ID, apOpID(i.ExpiresAt)).Key)
				mustOK(t, err)
				if report.Recovered != 1 {
					t.Fatal("reconcile did not recover the original pause")
				}
			}
			paused := waitAutoPausePhase(t, h.agent, i.ID, "paused")
			requireAutoPauseDeadline(t, h.agent, paused, now.Add(defaultAutoPauseRetention))
			r, err := h.agent.suspension(i.ID)
			mustOK(t, err)
			if !r.AutoPaused || r.SnapshotID != "" || e.resumes != 0 || e.pauseCalls != 1 || e.ProveResidentPaused(ctx, i) != nil {
				t.Fatal("expired VM was thawed or a snapshot reservation survived fallback")
			}
			if scenario == "capture-refused" {
				var bindings, forks int
				mustOK(t, h.agent.journal.db.QueryRow("SELECT (SELECT count(*) FROM bindings WHERE kind='snapshot'), (SELECT count(*) FROM forks)").Scan(&bindings, &forks))
				if bindings != 0 || forks != 0 || h.agent.snapshotCount != 0 || len(h.agent.reservedSnapshots) != 0 {
					t.Fatal("clean capture refusal leaked an artifact or snapshot slot")
				}
			} else if !strings.HasPrefix(r.Key, "pause:"+i.ID+":ap-p-") {
				t.Fatal("resident fallback did not have an independent operation ID")
			}
			resumed, err := h.agent.Resume(ctx, i.ID, "resume-fallback")
			mustOK(t, err)
			if !resumed.ExpiresAt.Equal(now.Add(time.Hour)) || e.resumes != 1 {
				t.Fatal("resident wake did not replace retention with the active lease")
			}
		})
	}
}

func TestAutoPauseAdmissionAndStaleExpiry(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12001)
	if _, err := decodeNodeConfig(strings.NewReader(`{"autoPauseRetentionSeconds":-1}`)); err == nil {
		t.Fatal("negative retention decoded")
	}
	bad := h.cfg
	bad.AutoPauseRetentionSeconds = -1
	if _, err := NormalizeConfigFields(bad, true); err == nil {
		t.Fatal("negative retention normalized")
	}
	h.start()
	ctx := t.Context()
	q := h.request()
	q.AutoPause = true
	_, err := h.client.Create(ctx, q)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code != "suspension_unsupported" || !NotAccepted(err) || e.starts != 0 {
		t.Fatalf("unsupported create was not refused before provision: %v", err)
	}
	h.stop()
	s := startSuspensionHarness(t, h, e, true)
	original, err := s.Create(ctx, h.request())
	mustOK(t, err)
	snap, err := s.Capture(ctx, original.ID, "source")
	mustOK(t, err)
	restored, err := s.RestoreSandbox(ctx, snap.ID, q)
	mustOK(t, err)
	if !restored.AutoPause || restored.AutoPauseTimeoutSeconds != q.TimeoutSeconds {
		t.Fatal("restore lost the requested lease policy")
	}
	extended, err := s.SetTimeout(ctx, TimeoutRequest{ID: restored.ID, OperationID: "extend", TimeoutSeconds: 7200})
	mustOK(t, err)
	setWallTime(h.agent, restored.ExpiresAt)
	stale := command{Operation: "hibernate", ID: restored.ID, Key: "hibernate:" + restored.ID + ":" + apOpID(restored.ExpiresAt), expiry: true}
	if out := h.agent.execute(ctx, stale); out.Code != "" || out.Pending || out.Instance != nil || e.pauseCalls != 0 {
		t.Fatal("queued expiry overrode a newer active deadline")
	}
	_, err = h.agent.Suspend(ctx, restored.ID, "resident", "manual")
	mustOK(t, err)
	running, err := h.agent.Resume(ctx, restored.ID, "manual-resume")
	mustOK(t, err)
	if !running.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatal("manual pause shortened an explicitly extended lease")
	}
}

func TestAutoPauseTrafficExtendsExpiredReadyLease(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12000)
	s := startSuspensionHarness(t, h, e, true)
	q := h.request()
	q.AutoPause, q.TimeoutSeconds = true, 30
	i, err := s.Create(t.Context(), q)
	mustOK(t, err)
	a := h.agent
	_, _, err = a.journal.cachedInstance(t.Context(), i.ID)
	mustOK(t, err)
	// Hold the wheel's old delivery until after traffic has committed.
	a.expiryWheel.Cancel(i.ID)
	setWallTime(a, i.ExpiresAt)
	selected := guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}
	if woke, problem := a.MaybeWakeForTraffic(t.Context(), selected, i.Owner); !woke || problem != nil {
		t.Fatalf("expired ready lease: woke=%v, problem=%v", woke, problem)
	}
	a.triggerSandboxExpiry(i.ID)
	current, phase, err := a.journal.cachedInstance(t.Context(), i.ID)
	mustOK(t, err)
	requireAutoPauseDeadline(t, a, current, i.ExpiresAt.Add(30*time.Second))
	if phase != "ready" || !sameInstanceIdentity(i, current) || a.expiryWheel.Len() != 1 {
		t.Fatalf("lost lease or identity: phase=%s, timers=%d", phase, a.expiryWheel.Len())
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pauseCalls != 0 || e.restores != 0 || e.resumes != 0 {
		t.Fatalf("ready lease caused native transitions: pause=%d restore=%d resume=%d", e.pauseCalls, e.restores, e.resumes)
	}
}

func TestAutoPauseTrafficAtExpirySurvivesCallerCancellation(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12000)
	e.enteredPause, e.releasePause = make(chan struct{}), make(chan struct{})
	s := startSuspensionHarness(t, h, e, true)
	release := sync.OnceFunc(func() { close(e.releasePause) })
	defer release()
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(t.Context(), q)
	mustOK(t, err)
	// Force the reaper to win admission before traffic. A racing wake must
	// join this pause and never extend the pending settlement lease.
	setWallTime(h.agent, i.ExpiresAt)
	go h.agent.triggerSandboxExpiry(i.ID)
	select {
	case <-e.enteredPause:
	case <-time.After(4 * time.Second):
		t.Fatal("reaper did not enter suspension")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan bool, 1)
	go func() {
		woke, _ := h.agent.MaybeWakeForTraffic(ctx, guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner)
		first <- woke
	}()
	cancel()
	if <-first {
		t.Fatal("cancelled request forwarded while suspension was pending")
	}
	if woke, problem := h.agent.MaybeWakeForTraffic(t.Context(), guestproxy.Request{ID: i.ID, Token: "wrong", GuestPort: core.EnvdPort}, i.Owner); woke || problem == nil || problem.Status != 401 {
		t.Fatal("invalid caller joined pending wake")
	}
	release()
	if woke, problem := h.agent.MaybeWakeForTraffic(t.Context(), guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner); !woke || problem != nil {
		t.Fatalf("second caller did not obtain the detached wake: %v", problem)
	}
	current, err := s.Instance(t.Context(), i.ID)
	mustOK(t, err)
	if current.State != "running" || e.pauseCalls != 1 || e.restores != 1 || !current.ExpiresAt.Equal(i.ExpiresAt.Add(time.Hour)) {
		t.Fatal("traffic at expiry bypassed suspension or repeated the transition")
	}
}

type closingWakeEngine struct {
	*suspensionStateEngine
	entered chan struct{}
	stopped chan struct{}
}

func (e *closingWakeEngine) RestoreSuspended(ctx context.Context, _ core.Instance, _ core.Storage, _ core.Snapshot, _ worker.SuspensionIntent) error {
	close(e.entered)
	<-ctx.Done()
	close(e.stopped)
	return ctx.Err()
}

func TestAutoPauseCloseCancelsAndJoinsDetachedWake(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12000)
	engine := &closingWakeEngine{suspensionStateEngine: e, entered: make(chan struct{}), stopped: make(chan struct{})}
	s, err := NewLocal(h.cfg, engine, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(t.Context(), q)
	mustOK(t, err)
	_, err = h.agent.Suspend(t.Context(), i.ID, "hibernate", "sleep")
	mustOK(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.agent.MaybeWakeForTraffic(ctx, guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner)
	}()
	select {
	case <-engine.entered:
	case <-time.After(4 * time.Second):
		t.Fatal("wake did not enter restore")
	}
	cancel()
	<-done
	mustOK(t, s.Close())
	select {
	case <-engine.stopped:
	default:
		t.Fatal("Close returned with detached restore still running")
	}
}

func TestAutoPauseRelayAuthenticatesAndCoalesces(t *testing.T) {
	t.Parallel()
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "awake")
	}))
	t.Cleanup(guest.Close)
	port := guest.Listener.Addr().(*net.TCPAddr).Port
	h, e := autoPauseHarness(t, port, port)
	h.cfg.DataGatewayIdentities = []string{"data-gateway"}
	s := startSuspensionHarness(t, h, e, false)
	d, err := NewDataClient(DataClientConfig{NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ClusterID: h.cfg.ClusterID, NodeIdentity: h.cfg.ID, GatewayIdentity: "data-gateway", URL: h.server.URL, Generation: 1, TLS: h.ca.identity(t, "data-gateway")})
	mustOK(t, err)
	t.Cleanup(func() { d.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	manual, err := s.Create(ctx, h.request())
	mustOK(t, err)
	_, err = h.agent.Suspend(ctx, manual.ID, "resident", "manual")
	mustOK(t, err)
	resp, err := budgetDataRequest(t, ctx, d, manual, "/files")
	mustOK(t, err)
	resp.Body.Close()
	if resp.StatusCode != 409 || e.resumes != 0 {
		t.Fatalf("manual pause woke on traffic: status=%d", resp.StatusCode)
	}
	mustOK(t, s.Remove(ctx, manual.ID))
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	setWallTime(h.agent, i.ExpiresAt)
	waitAutoPausePhase(t, h.agent, i.ID, "hibernated")
	for _, tc := range []struct {
		token      string
		generation uint64
	}{{"", 1}, {strings.Repeat("z", len(i.AccessToken)), 1}, {i.AccessToken, 2}} {
		req, err := http.NewRequestWithContext(ctx, "GET", h.server.URL+"/v1/executions/"+i.ID+"/files", nil)
		mustOK(t, err)
		headers(req, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, tc.generation)
		req.Header.Set("E2b-Sandbox-Id", i.ID)
		req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
		if tc.token != "" {
			req.Header.Set("X-Access-Token", tc.token)
		}
		resp, err := d.transport.RoundTrip(req)
		mustOK(t, err)
		resp.Body.Close()
		if resp.StatusCode != 401 || e.restores != 0 {
			t.Fatalf("invalid credentials reached wake: status=%d restores=%d", resp.StatusCode, e.restores)
		}
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for n := range 16 {
		wg.Go(func() {
			<-start
			var resp *http.Response
			var err error
			if n%2 == 0 {
				resp, err = budgetDataRequest(t, ctx, d, i, "/files")
			} else {
				resp, err = budgetDataRequest(t, ctx, h.client, i, "/files")
			}
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 || string(data) != "awake" {
				t.Errorf("relay wake status=%d data=%q err=%v", resp.StatusCode, data, err)
			}
		})
	}
	close(start)
	wg.Wait()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.restores != 1 {
		t.Fatalf("16 relay requests caused %d restores", e.restores)
	}
}
