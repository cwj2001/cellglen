package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The native call is already dispatched when DELETE arrives. A replacement can
// be visible even though its registration/custody result cannot be established.
type restoreCustodyGate struct {
	entered  chan struct{}
	finish   chan struct{}
	restores atomic.Int32
	removes  atomic.Int32
}

func (g *restoreCustodyGate) restore(e *stateEngine, i core.Instance) error {
	if g.restores.Add(1) == 1 {
		close(g.entered)
		<-g.finish
		e.mu.Lock()
		e.live[i.ID] = i
		e.mu.Unlock()
	}
	return fmt.Errorf("restored run registration: %w", indeterminateStartError{startupDisposition{started: true}})
}

func (g *restoreCustodyGate) remove(ctx context.Context, e *stateEngine, i core.Instance) error {
	g.removes.Add(1)
	return e.Remove(ctx, i)
}

type rewindCustodyEngine struct {
	*stateEngine
	gate *restoreCustodyGate
}

func (e *rewindCustodyEngine) Remove(ctx context.Context, i core.Instance) error {
	return e.gate.remove(ctx, e.stateEngine, i)
}

type fallbackRewindCustodyEngine struct {
	*rewindCustodyEngine
	provisioned atomic.Bool
}

func (e *fallbackRewindCustodyEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if !e.provisioned.Swap(true) {
		return e.stateEngine.Provision(ctx, i, storage)
	}
	return core.LifecycleResult{}, e.gate.restore(e.stateEngine, i)
}

type nativeRewindCustodyEngine struct{ *rewindCustodyEngine }

func (e *nativeRewindCustodyEngine) CaptureStepInPlace(ctx context.Context, i core.Instance, id string) (string, int64, error) {
	ref, err := e.Capture(ctx, i, id)
	return ref, 4096, err
}

func (e *nativeRewindCustodyEngine) RestoreStepInPlace(_ context.Context, i core.Instance, _ core.Storage, _ core.Snapshot) error {
	return e.gate.restore(e.stateEngine, i)
}

type localSuspensionCustodyEngine struct {
	*suspensionStateEngine
	gate *restoreCustodyGate
}

func (e *localSuspensionCustodyEngine) RestoreSuspended(_ context.Context, i core.Instance, _ core.Storage, _ core.Snapshot, _ worker.SuspensionIntent) error {
	return e.gate.restore(e.stateEngine, i)
}

func (e *localSuspensionCustodyEngine) Remove(ctx context.Context, i core.Instance) error {
	return e.gate.remove(ctx, e.stateEngine, i)
}

type remoteSuspensionCustodyEngine struct {
	*remoteSuspensionEngine
	gate *restoreCustodyGate
}

func (e *remoteSuspensionCustodyEngine) RestoreSuspendedCheckpoint(_ context.Context, i core.Instance, _ core.Storage, _ core.Snapshot, _ checkpointstore.RuntimeIdentity, _ worker.SuspensionIntent) error {
	return e.gate.restore(e.stateEngine, i)
}

func (e *remoteSuspensionCustodyEngine) Remove(ctx context.Context, i core.Instance) error {
	return e.gate.remove(ctx, e.stateEngine, i)
}

type indeterminateRemoveEngine struct{ *stateEngine }

func (e *indeterminateRemoveEngine) Remove(context.Context, core.Instance) error {
	return indeterminateStartError{startupDisposition{started: true}}
}

func blockCustodyMarkers(t *testing.T, a *Agent) func() {
	t.Helper()
	dir := filepath.Join(a.cfg.StateDir, custodyMarkerDir)
	info, err := os.Stat(dir)
	mustOK(t, err)
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatalf("startup did not prepare private custody directory: %v", info.Mode())
	}
	// Fail the private-directory check even when tests run as root. Keep
	// background GC from winning the race with the selected retry cut.
	a.mu.Lock()
	a.lastPruneAt = a.wallTime().Add(time.Hour)
	a.mu.Unlock()
	mustOK(t, os.Chmod(dir, 0500))
	return func() { mustOK(t, os.Chmod(dir, 0700)) }
}

func checkCustodyRetry(t *testing.T, a *Agent, id string, want bool) {
	t.Helper()
	a.mu.Lock()
	_, pending := a.pendingCustodyPersist[id]
	fenced := a.custodyUnknown[id]
	a.mu.Unlock()
	if pending != want || !fenced {
		t.Fatalf("custody retry pending=%t want=%t fenced=%t", pending, want, fenced)
	}
}

func TestCustodyFenceBlocksLiveVolumeAndTrafficRenewal(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 12000, 12003)
	e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 1}
	s := startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	installTestVolumes(t, a, "work")
	q := h.request()
	q.AutoPause = true
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	a.fenceCustody(i.ID) // SQLite still says ready.
	_, err = a.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "renew", TimeoutSeconds: 7200})
	requirePending(t, err)
	for _, drain := range []bool{false, true} {
		page, err := a.Instances(ctx, CatalogRequest{Drain: drain})
		mustOK(t, err)
		if len(page.Items) != 1 || page.Items[0].State != "unknown" || page.Running != 0 {
			t.Fatalf("drain=%t reported fenced binding as running", drain)
		}
	}
	_, err = a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"})
	if !errors.Is(err, ErrConflict) || len(e.attached) != 0 {
		t.Fatalf("live attach passed the custody fence: %v", err)
	}
	selected := guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}
	if err := a.wakeForTraffic(ctx, selected, i.Owner); !errors.Is(err, ErrConflict) {
		t.Fatalf("wake passed the custody fence: %v", err)
	}
	a.expiryWheel.Cancel(i.ID)
	setWallTime(a, i.ExpiresAt)
	extend := command{Operation: "autoPauseExtend", ID: i.ID, Key: "ap-extend:" + i.ID + ":" + apOpID(i.ExpiresAt)}
	if renewed, err := a.autoPauseExtend(ctx, extend, i); renewed || !errors.Is(err, ErrConflict) {
		t.Fatalf("renewed fenced lease: extended=%t err=%v", renewed, err)
	}
	requireAutoPauseDeadline(t, a, i, i.ExpiresAt)
}

func TestIndeterminateRemovalRetainsCustodyOnFailedSettlement(t *testing.T) {
	for _, bothFail := range []bool{false, true} {
		t.Run(fmt.Sprintf("marker-blocked=%t", bothFail), func(t *testing.T) {
			h, _ := autoPauseHarness(t, 12000, 12015)
			e := &indeterminateRemoveEngine{stateEngine: h.engine}
			startRemoteSuspensionHarness(t, h, e, true)
			ctx, a := t.Context(), h.agent
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			_, err = a.journal.db.ExecContext(ctx, `CREATE TEMP TRIGGER reject_remove_custody BEFORE UPDATE OF phase ON bindings
				WHEN NEW.phase='unknown' BEGIN SELECT RAISE(ABORT, 'cannot project unknown binding'); END`)
			mustOK(t, err)
			var unblock func()
			if bothFail {
				unblock = blockCustodyMarkers(t, a)
			}
			requireCustodyPending(t, a.Remove(ctx, i.ID))
			checkCustodyProjection(t, a, i.ID, "removing", false, false)
			checkCustodyMarker(t, a, i.ID, !bothFail)
			checkCustodyRetry(t, a, i.ID, true)
			if bothFail {
				unblock() // SQLite still rejects settlement through Close.
				mustOK(t, a.Close())
				checkCustodyMarker(t, a, i.ID, true)
			} else {
				path := filepath.Join(a.cfg.StateDir, custodyMarkerDir, i.ID)
				before, err := os.Stat(path)
				mustOK(t, err)
				mustOK(t, a.retryPendingCustody(ctx))
				checkCustodyRetry(t, a, i.ID, true)
				after, err := os.Stat(path)
				mustOK(t, err)
				if !os.SameFile(before, after) {
					t.Fatal("failed SQLite retry rewrote an already durable marker")
				}
				_, err = a.journal.db.Exec("DROP TRIGGER reject_remove_custody")
				mustOK(t, err)
				mustOK(t, a.retryPendingCustody(ctx))
				checkCustodyRetry(t, a, i.ID, false)
				checkCustodyMarker(t, a, i.ID, false)
				checkIndeterminateStart(t, a, i.ID)
			}

			h.stop()
			startRemoteSuspensionHarness(t, h, h.engine, true)
			requireCustodyPending(t, h.agent.Remove(ctx, i.ID))
			live, err := h.engine.IsRunning(ctx, i)
			mustOK(t, err)
			if !live {
				t.Fatal("replacement was removed after an indeterminate DELETE")
			}
		})
	}
}

func TestRestoreIndeterminateCustodyOutlivesConcurrentDelete(t *testing.T) {
	for _, tc := range []struct {
		name, suspension string
		native, failSQL  bool
		retry            string
	}{
		{name: "native-rewind", native: true},
		{name: "fallback-rewind"},
		{name: "local-resume", suspension: "hibernate"},
		{name: "remote-resume", suspension: "remote"},
		{name: "native-rewind-projection-failure", native: true, failSQL: true},
		{name: "fallback-rewind-projection-failure", failSQL: true},
		{name: "rewind-double-failure-reconcile", native: true, failSQL: true, retry: "reconcile"},
		{name: "rewind-double-failure-gc", native: true, failSQL: true, retry: "gc"},
		{name: "rewind-double-failure-close", native: true, failSQL: true, retry: "close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, base := autoPauseHarness(t, 12000, 12015)
			gate := &restoreCustodyGate{entered: make(chan struct{}), finish: make(chan struct{})}
			finish := sync.OnceFunc(func() { close(gate.finish) })
			defer finish()
			var engine worker.Engine
			switch tc.suspension {
			case "hibernate":
				engine = &localSuspensionCustodyEngine{suspensionStateEngine: base, gate: gate}
			case "remote":
				store := remoteSuspensionS3(t)
				h.cfg.CheckpointStore = &store.config
				h.cfg.HTTPPorts = []int{8080, 3000}
				model := newCheckpointModel(h.engine)
				model.poolUUID = h.resources.Identity()
				engine = &remoteSuspensionCustodyEngine{remoteSuspensionEngine: &remoteSuspensionEngine{
					suspensionStateEngine: base, checkpointBackend: model, model: model,
					portable: map[string]string{}, restoreIntents: map[string]worker.SuspensionIntent{},
				}, gate: gate}
			default:
				base := &rewindCustodyEngine{stateEngine: h.engine, gate: gate}
				if tc.native {
					engine = &nativeRewindCustodyEngine{rewindCustodyEngine: base}
				} else {
					engine = &fallbackRewindCustodyEngine{rewindCustodyEngine: base}
				}
			}
			startRemoteSuspensionHarness(t, h, engine, true)
			a := h.agent
			i, err := a.Create(t.Context(), h.request())
			mustOK(t, err)
			var restore func(context.Context, *Agent) error
			if tc.suspension == "" {
				id := rewindIdentity(i)
				step := rewindTestCapture(t, a.rewind, id, "target")
				rewindTestCapture(t, a.rewind, id, "current")
				req := RewindRequest{Identity: id, Step: step.Name}
				restore = func(ctx context.Context, a *Agent) error {
					_, err := a.rewind.Rewind(ctx, req)
					return err
				}
			} else {
				_, err := a.Suspend(t.Context(), i.ID, tc.suspension, "park")
				mustOK(t, err)
				restore = func(ctx context.Context, a *Agent) error {
					_, err := a.Resume(ctx, i.ID, "continue")
					return err
				}
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result := make(chan error, 1)
			a.wg.Go(func() { result <- restore(ctx, a) })
			select {
			case <-gate.entered:
			case err := <-result:
				t.Fatalf("restore returned before dispatch: %v", err)
			case <-ctx.Done():
				t.Fatal("restore did not dispatch")
			}
			before := gate.removes.Load()
			requirePending(t, a.Remove(ctx, i.ID))
			var phase string
			var queued bool
			mustOK(t, a.journal.reader().QueryRowContext(ctx, `SELECT phase, EXISTS(
				SELECT 1 FROM cancellations WHERE id=? AND kind='instance') FROM bindings WHERE id=?`, i.ID, i.ID).Scan(&phase, &queued))
			if phase != "cancelling" || !queued {
				t.Fatalf("DELETE did not commit before native restore returned: phase=%q queued=%t", phase, queued)
			}
			const rejectProjection = `TRIGGER reject_restore_custody_projection BEFORE UPDATE OF phase ON bindings
				WHEN NEW.phase='unknown' BEGIN SELECT RAISE(ABORT, 'cannot project unknown binding'); END`
			if tc.failSQL {
				_, err := a.journal.db.ExecContext(ctx, "CREATE TEMP "+rejectProjection)
				mustOK(t, err)
			}
			var unblock func()
			if tc.retry != "" {
				unblock = blockCustodyMarkers(t, a)
			}
			finish()
			select {
			case err := <-result:
				requireCustodyPending(t, err)
			case <-ctx.Done():
				t.Fatal("restore did not settle")
			}
			if h.resources.NativeCustodyUnknown(i.ID) {
				t.Fatal("in-place restore regression depends on a worker fence")
			}

			checkBlocked := func(a *Agent, projected bool) {
				t.Helper()
				ctx := t.Context()
				if projected {
					checkIndeterminateStart(t, a, i.ID)
				} else {
					checkCustodyProjection(t, a, i.ID, "cancelling", true, false)
				}
				checkCustodyMarker(t, a, i.ID, !projected)
				requireCustodyPending(t, restore(ctx, a))
				requireCustodyPending(t, a.Remove(ctx, i.ID))
				a.mu.Lock()
				tasks, _ := a.appendCancellationsLocked(nil, "")
				a.mu.Unlock()
				for _, task := range tasks {
					if task.ID == i.ID {
						t.Fatal("reaper selected a committed cancellation for an unproven replacement")
					}
				}
				// Also exercise a removal already selected by the cancellation
				// reaper before the native return withdrew its queued work.
				out := a.executeExpiryTask(ctx, command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID})
				requireCustodyPending(t, remoteError(out))
				if removes, restores := gate.removes.Load(), gate.restores.Load(); removes != before || restores != 1 {
					t.Fatalf("mutated replacement after unproven restore: removes=%d (before %d), restores=%d", removes, before, restores)
				}
				live, err := h.engine.IsRunning(ctx, i)
				mustOK(t, err)
				if !live {
					t.Fatal("replacement was removed without proven custody")
				}
			}
			if tc.retry != "" {
				checkCustodyProjection(t, a, i.ID, "cancelling", true, false)
				checkCustodyMarker(t, a, i.ID, false)
				requireCustodyPending(t, a.Remove(ctx, i.ID))
				_, err := a.Reconcile(ctx, "")
				mustOK(t, err)
				checkCustodyRetry(t, a, i.ID, true)

				unblock()
				if tc.retry != "gc" {
					_, err = a.journal.db.Exec("DROP TRIGGER reject_restore_custody_projection")
					mustOK(t, err)
				}
				switch tc.retry {
				case "reconcile":
					_, err = a.Reconcile(ctx, "")
					mustOK(t, err)
					checkBlocked(a, true)
				case "gc":
					a.mu.Lock()
					a.lastPruneAt = time.Time{}
					a.mu.Unlock()
					a.maybePruneTerminalEntities(ctx)
					checkBlocked(a, false) // Marker alone protects the committed cancellation.
				case "close":
					mustOK(t, a.Close())
					checkCustodyMarker(t, a, i.ID, false)
				}
				checkCustodyRetry(t, a, i.ID, tc.retry == "gc")
				h.stop()
				startRemoteSuspensionHarness(t, h, engine, true)
				checkBlocked(h.agent, true)
				return
			}
			checkBlocked(a, !tc.failSQL)
			h.stop()
			bootID := a.bootID
			if tc.failSQL {
				// An injected trigger cannot survive journal schema validation.
				// Reinstall the fault after that check, before admission reload.
				// Exercise both a same-boot restart and a changed boot ID.
				if tc.native {
					bootID = "abcdef00-1234-4123-8123-123456789abc"
				}
				h.cfg.BootIDReader = func() (string, error) {
					db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
					if err != nil {
						return "", err
					}
					defer db.Close()
					_, err = db.Exec("CREATE " + rejectProjection)
					return bootID, err
				}
			}
			startRemoteSuspensionHarness(t, h, engine, true)
			checkBlocked(h.agent, !tc.failSQL)
			if tc.failSQL {
				_, err := h.agent.journal.db.Exec("DROP TRIGGER reject_restore_custody_projection")
				mustOK(t, err)
				h.stop()
				h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
				startRemoteSuspensionHarness(t, h, engine, true)
				checkBlocked(h.agent, true)
			}
		})
	}
}
