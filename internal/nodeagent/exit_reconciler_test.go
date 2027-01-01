package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
)

type indeterminateStartError struct{ startupDisposition }

func (indeterminateStartError) IndeterminateCustody() bool { return true }

type indeterminateStartEngine struct {
	*stateEngine
	cancelled chan struct{}
	removes   atomic.Int32
}

func (e *indeterminateStartEngine) Provision(ctx context.Context, i core.Instance, _ core.Storage) (core.LifecycleResult, error) {
	e.entered <- struct{}{}
	if e.cancelled != nil {
		<-ctx.Done()
		close(e.cancelled)
	}
	<-e.release
	e.mu.Lock()
	e.live[i.ID] = i
	e.mu.Unlock()
	return core.LifecycleResult{}, fmt.Errorf("registration: %w", indeterminateStartError{startupDisposition{started: true}})
}

func (e *indeterminateStartEngine) Remove(ctx context.Context, i core.Instance) error {
	e.removes.Add(1)
	return e.stateEngine.Remove(ctx, i)
}

func checkIndeterminateStart(t *testing.T, a *Agent, id string) {
	t.Helper()
	checkCustodyProjection(t, a, id, "unknown", false, true)
}

func checkCustodyProjection(t *testing.T, a *Agent, id, wantPhase string, wantQueued, wantAuthority bool) {
	t.Helper()
	var phase string
	var queued, authority bool
	mustOK(t, a.journal.reader().QueryRow(`SELECT phase,
		EXISTS(SELECT 1 FROM cancellations WHERE id=bindings.id AND kind='instance'),
		EXISTS(SELECT 1 FROM authority WHERE key=?||bindings.id)
		FROM bindings WHERE id=?`, custodyUnknownKey, id).Scan(&phase, &queued, &authority))
	if phase != wantPhase || queued != wantQueued || authority != wantAuthority {
		t.Fatalf("custody projection: phase=%q cancellation=%t authority=%t; want %q/%t/%t",
			phase, queued, authority, wantPhase, wantQueued, wantAuthority)
	}
}

func checkCustodyMarker(t *testing.T, a *Agent, id string, want bool) {
	t.Helper()
	info, err := os.Stat(filepath.Join(a.cfg.StateDir, "custody-unknown", id))
	if want {
		mustOK(t, err)
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("custody marker is not a private regular file: %v", info.Mode())
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("expected projected custody marker to be absent, got %v", err)
	}
}

func requireCustodyPending(t *testing.T, err error) {
	t.Helper()
	var out *Error
	if !errors.As(err, &out) || out.Code != "operation_pending" || !out.Pending || !out.Started || out.Cleaned || !out.IndeterminateCustody() {
		t.Fatalf("indeterminate custody was not retained: %+v", err)
	}
}

func TestIndeterminateStartPreventsAutomaticRemoval(t *testing.T) {
	for _, mode := range []string{"sync", "bounded", "async", "concurrent-cancel", "sync-finalize-failed", "cancel-finalize-failed"} {
		t.Run(mode, func(t *testing.T) {
			h := asyncHarness(t, 13100, 13103)
			a := h.agent
			e := &indeterminateStartEngine{stateEngine: h.engine}
			release := sync.OnceFunc(func() { close(e.release) })
			defer release()
			if mode == "concurrent-cancel" || mode == "cancel-finalize-failed" {
				e.cancelled = make(chan struct{})
			}
			failFinalize := mode == "sync-finalize-failed" || mode == "cancel-finalize-failed"
			if failFinalize {
				_, err := a.journal.db.Exec(`CREATE TEMP TRIGGER fail_custody_settlement BEFORE UPDATE OF phase ON bindings
					WHEN NEW.phase='unknown' BEGIN SELECT RAISE(FAIL,'custody settlement failed'); END`)
				mustOK(t, err)
			}
			a.mu.Lock()
			a.engine = e
			a.mu.Unlock()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			q := h.request()
			if mode == "sync" || mode == "bounded" || mode == "sync-finalize-failed" {
				release()
				if mode == "bounded" {
					q.StorageBindingID, q.StorageMode = "", "none"
					q.ExpiresNoLaterThan = time.Now().Add(time.Minute).UTC()
					q.SpawnNetworkCeiling = &egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}
				}
				i, err := h.client.Create(ctx, q)
				requireCustodyPending(t, err)
				if i.ID != q.ID {
					t.Fatal("pending create lost its sandbox ID")
				}
			} else {
				q.Async = true
				_, err := a.Create(ctx, q)
				mustOK(t, err)
				awaitAsyncStart(t, h)
				a.mu.Lock()
				start := a.starts.byID[q.ID]
				a.mu.Unlock()
				if e.cancelled != nil {
					removed := make(chan error, 1)
					go func() { removed <- a.Remove(ctx, q.ID) }()
					select {
					case <-e.cancelled:
					case <-ctx.Done():
						t.Fatal("DELETE did not reach the starting engine")
					}
					a.mu.Lock()
					tasks, cursor := a.appendCancellationsLocked(nil, "")
					a.mu.Unlock()
					if len(tasks) != 0 || cursor != q.ID {
						t.Fatal("reaper must pass over the outstanding cancellation until startup settles")
					}
					if failFinalize {
						// The worker ledger is independent of the broken agent
						// transaction. Record a rejected native identity there.
						claim, err := h.resources.Acquire(ctx, q.ID, h.cfg.Worker.Home, 1000, 64<<20)
						mustOK(t, err)
						mustOK(t, claim.BeginNative())
						if err := claim.Register(worker.RunIdentity{}, h.cfg.Worker.Firecracker); err == nil {
							t.Fatal("worker accepted an invalid birth")
						}
						mustOK(t, claim.Finish(true, false))
					}
					release()
					requirePending(t, <-removed)
				} else {
					release()
				}
				select {
				case <-start.readyCh: // runAsync has finished its rollback decision.
				case <-ctx.Done():
					t.Fatal("async startup did not settle")
				}
			}
			unsettledPhase := "starting"
			if e.cancelled != nil {
				unsettledPhase = "cancelling"
			}
			if failFinalize {
				checkCustodyProjection(t, a, q.ID, unsettledPhase, e.cancelled != nil, false)
				checkCustodyMarker(t, a, q.ID, true)
				if mode == "sync-finalize-failed" && h.resources.NativeCustodyUnknown(q.ID) {
					t.Fatal("executor restart regression depends on a worker fence")
				}
			} else {
				checkIndeterminateStart(t, a, q.ID)
			}
			// A cancellation writer that lost the race to finalization must
			// not re-arm removal. A stale committed row must still advance
			// the cursor without dispatching work.
			a.queueCancellation(q.ID, "instance")
			a.mu.Lock()
			tasks, cursor := a.appendCancellationsLocked(nil, "")
			a.mu.Unlock()
			if len(tasks) != 0 || mode == "cancel-finalize-failed" && cursor != q.ID {
				t.Fatalf("reaper after failed registration: tasks=%v cursor=%q", tasks, cursor)
			}
			requireCustodyPending(t, h.client.Remove(ctx, q.ID))
			observed, err := h.client.Instance(ctx, q.ID)
			requireCustodyPending(t, err)
			if observed.State != "unknown" {
				t.Fatalf("unproven instance state: %q", observed.State)
			}
			_, err = h.client.Create(ctx, q)
			requireCustodyPending(t, err)
			if got := e.removes.Load(); got != 0 {
				t.Fatalf("removal of an unproven birth: %d calls", got)
			}
			if !failFinalize {
				checkIndeterminateStart(t, a, q.ID)
			}
			switch mode {
			case "sync", "sync-finalize-failed", "cancel-finalize-failed":
				h.stop()
				if mode == "sync" {
					h.cfg.BootIDReader = func() (string, error) { return "abcdef00-1234-4123-8123-123456789abc", nil }
				}
				h.start()
				requireCustodyPending(t, h.client.Remove(t.Context(), q.ID))
				checkCustodyMarker(t, h.agent, q.ID, false)
				checkIndeterminateStart(t, h.agent, q.ID)
				live, err := h.engine.IsRunning(t.Context(), core.Instance{ID: q.ID})
				mustOK(t, err)
				if !live {
					t.Fatal("startup removed an unproven birth")
				}
			case "bounded":
				a.selfFence()
				if e.removes.Load() != 0 {
					t.Fatal("node fence removed an unproven birth")
				}
			}
		})
	}
}

func TestOrdinaryUnknownInstanceRemainsRemovable(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	// A readiness demotion alone does not invalidate the native birth.
	_, err = h.agent.journal.db.Exec("UPDATE bindings SET phase='unknown' WHERE id=?", i.ID)
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, i.ID))
	live, err := h.engine.IsRunning(ctx, i)
	mustOK(t, err)
	if live {
		t.Fatal("ordinary unknown instance was not removed")
	}
}

func TestIndeterminateAdoptedRestoreRetainsLeases(t *testing.T) {
	f := newAdoptionFixture(t, false)
	f.backend.restoreErr = indeterminateStartError{startupDisposition{started: true}}
	_, err := f.client.RestoreCheckpoint(t.Context(), f.receipt, f.req)
	requireCustodyPending(t, err)
	requireCustodyPending(t, f.client.Remove(t.Context(), f.req.ID))
	checkIndeterminateStart(t, f.agent, f.req.ID)
	positions, err := readVolumePositions(t.Context(), f.agent.journal.reader(), f.req.ID)
	mustOK(t, err)
	if !matchesAdoption(positions, f.refs, true) {
		t.Fatal("unproven restore lost its adopted volume dispatch fence")
	}
}

type exitProbe struct {
	live    map[string]bool
	listErr error
	lists   atomic.Int32
	inspect func(context.Context, core.Instance) (worker.UnexpectedExitObservation, error)
}

func (p *exitProbe) ListLiveSandboxIDs(context.Context) (map[string]bool, error) {
	p.lists.Add(1)
	return p.live, p.listErr
}

func (p *exitProbe) InspectUnexpectedExit(ctx context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
	return p.inspect(ctx, i)
}

func observedOOM(context.Context, core.Instance) (worker.UnexpectedExitObservation, error) {
	return worker.UnexpectedExitObservation{Exited: true, Reason: "oom_killed", OOMKilled: true, ObservedAt: time.Now().UTC(), Run: worker.RunIdentity{PID: 321, StartTicks: 123}}, nil
}

func requireTerminalOOM(t *testing.T, s Service, id string) core.Instance {
	t.Helper()
	i, err := s.Instance(t.Context(), id)
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "oom_killed" || i.ID != id ||
		i.State != "failed" || i.ErrorCode != "oom_killed" || i.AccessToken != "" ||
		i.Exit == nil || !i.Exit.Valid() || !i.Exit.OOMKilled {
		t.Fatalf("terminal lookup: state=%q code=%q exit=%+v err=%v", i.State, i.ErrorCode, i.Exit, err)
	}
	return i
}

func requireFailureDismissed(t *testing.T, s Service, id string) {
	t.Helper()
	if _, err := s.Instance(t.Context(), id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dismissed failure still discoverable: %v", err)
	}
}

func requireOOMReclaimed(t *testing.T, h *harness, id string) {
	t.Helper()
	waitAutoPausePhase(t, h.agent, id, "removed")
	requireTerminalOOM(t, h.agent, id)
	requireReclaimedResources(t, h)
}

func TestUnexpectedExitRecheckDoesNotAdmitOrRevoke(t *testing.T) {
	for _, tc := range []string{"live", "probe-error", "rewound", "new-birth", "changed-phase", "paused", "custody", "worker-custody", "fenced", "cancelled"} {
		t.Run(tc, func(t *testing.T) {
			var h *harness
			var e *suspensionStateEngine
			if tc == "worker-custody" {
				var engine *volumeEngine
				h, engine = fenceTestHarness(t)
				e = engine.suspensionStateEngine
			} else {
				h, e = autoPauseHarness(t, 13000, 13003)
			}
			s := startSuspensionHarness(t, h, e, true)
			a := h.agent
			if tc == "worker-custody" {
				waitBalloonCapacity(t, a)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			i, err := s.Create(ctx, h.request())
			mustOK(t, err)
			a.mu.Lock()
			stream, finish, err := a.registerDataStreamLocked(t.Context(), i)
			a.mu.Unlock()
			mustOK(t, err)
			defer finish()
			var before, after int
			mustOK(t, a.journal.db.QueryRow("SELECT total_changes()").Scan(&before))
			probed := false
			p := &exitProbe{inspect: func(ctx context.Context, got core.Instance) (worker.UnexpectedExitObservation, error) {
				probed = true
				a.mu.Lock()
				reserved := a.active[i.ID]
				a.mu.Unlock()
				if !reserved || got.ID != i.ID || got.Owner != i.Owner || !got.CreatedAt.Equal(i.CreatedAt) || stream.Err() != nil {
					t.Fatal("inspection did not hold a read-only reservation on the original binding")
				}
				for _, level := range []string{"resident", "hibernate", "remote"} {
					_, err := a.Suspend(ctx, i.ID, level, "suspend")
					requirePending(t, err)
				}
				if _, err := a.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"}); !errors.Is(err, ErrConflict) {
					t.Fatalf("live attachment did not respect inspection: %v", err)
				}
				mustOK(t, a.journal.db.QueryRow("SELECT total_changes()").Scan(&after))
				if after != before {
					t.Fatal("journal modified before exit proof")
				}
				switch tc {
				case "live":
					return worker.UnexpectedExitObservation{}, nil
				case "probe-error":
					return worker.UnexpectedExitObservation{Exited: true}, context.DeadlineExceeded
				case "rewound", "new-birth":
					if tc == "rewound" {
						got.Owner.Generation++
					} else {
						got.CreatedAt = got.CreatedAt.Add(time.Second)
					}
					raw, err := json.Marshal(instanceWire(got))
					mustOK(t, err)
					_, err = a.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", raw, i.ID)
					mustOK(t, err)
					before++
				case "changed-phase", "paused":
					phase := "rewind-pending"
					if tc == "paused" {
						phase = "paused"
					}
					_, err := a.journal.db.Exec("UPDATE bindings SET phase=? WHERE id=?", phase, i.ID)
					mustOK(t, err)
					before++
				case "custody":
					a.fenceCustody(i.ID)
				case "worker-custody":
					reserveGuardedResident(t, h, i.ID)
					mustOK(t, h.resources.RestoreCustodyFence(ctx, i.ID))
					a.mu.Lock()
					agentFence := a.custodyUnknown[i.ID]
					a.mu.Unlock()
					if agentFence || !h.resources.NativeCustodyUnknown(i.ID) {
						t.Fatal("fixture did not isolate the worker fence during exit inspection")
					}
				case "fenced":
					a.selfFenced.Store(true)
				case "cancelled":
					cancel()
				}
				return observedOOM(ctx, got)
			}}
			q := command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID}
			out := a.executeWithOptions(ctx, q, executionOptions{exitInspector: p})
			mustOK(t, a.journal.db.QueryRow("SELECT total_changes()").Scan(&after))
			a.mu.Lock()
			defer a.mu.Unlock()
			if !probed || before != after || out.CleanupConfirmed || a.active[i.ID] || a.instanceCount != 1 || a.dataStreams[i.ID] == nil || stream.Err() != nil || len(a.removals) != 0 || len(a.journal.admittingKeys) != 0 {
				t.Fatalf("aborted proof changed custody: probed=%v writes=%d response=%+v", probed, after-before, out)
			}
		})
	}
}

func TestUnexpectedExitJoinsDeleteAndExpiry(t *testing.T) {
	for _, full := range []bool{false, true} {
		t.Run(fmt.Sprintf("enospc=%v", full), func(t *testing.T) {
			h := batchHarness(t, 2, 4)
			a := h.agent
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			gate, inspection := newStampedeStage(), newStampedeStage()
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			path := filepath.Join(t.TempDir(), "events.jsonl")
			backend, err := observability.NewJSONLFileBackend(path, 0, 0)
			mustOK(t, err)
			sink := observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{})
			defer sink.Close(ctx)
			a.SetEventSink(sink)
			a.mu.Lock()
			a.engine = &gatedRemovalEngine{h.engine, gate}
			if full {
				a.journal.commitAdmission = func(tx *sql.Tx) error {
					if err := tx.Rollback(); err != nil {
						return err
					}
					return sqlite3.Error{Code: sqlite3.ErrFull}
				}
			}
			_, finish, err := a.registerDataStreamLocked(ctx, i)
			a.mu.Unlock()
			mustOK(t, err)
			defer finish()
			p := &exitProbe{inspect: func(ctx context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
				if err := inspection.enter(ctx, i.ID); err != nil {
					return worker.UnexpectedExitObservation{}, err
				}
				return observedOOM(ctx, i)
			}}
			done := make(chan struct{})
			go func() { a.sweepUnexpectedExits(ctx, p, ""); close(done) }()
			await := func(ch <-chan struct{}) {
				t.Helper()
				select {
				case <-ch:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			await(inspection.entered)
			q := command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID}
			join := func(q command) <-chan error {
				wait := &commandWaitContext{Context: ctx, waiting: make(chan struct{})}
				result := make(chan error, 1)
				go func() { result <- remoteError(a.execute(wait, q)) }()
				await(wait.waiting)
				return result
			}
			cleanup := join(q)
			close(inspection.resume)
			await(gate.entered)
			expiry := q
			expiry.expiry = true
			other := join(expiry)
			a.mu.Lock()
			_, joined := a.removals[q.Key]
			reserved := a.active[i.ID] && a.dataStreams[i.ID] == nil
			a.mu.Unlock()
			if !joined || !reserved {
				t.Fatal("exit did not transfer exclusive custody to canonical removal")
			}
			var admitted int
			mustOK(t, a.journal.reader().QueryRow("SELECT count(*) FROM operations WHERE key=?", q.Key).Scan(&admitted))
			if (admitted == 0) != full {
				t.Fatalf("wrong emergency removal admission: %d", admitted)
			}
			close(gate.resume)
			await(done)
			mustOK(t, <-cleanup)
			mustOK(t, <-other)
			requireTerminalOOM(t, a, i.ID)
			mustOK(t, a.Remove(ctx, i.ID))
			requireFailureDismissed(t, a, i.ID)
			var phase, dg string
			var cancellations int
			mustOK(t, a.journal.reader().QueryRow(`SELECT b.phase, o.digest, (SELECT count(*) FROM cancellations)
				FROM bindings b JOIN operations o ON o.sid=b.id WHERE o.key=? AND o.phase='done'`, q.Key).Scan(&phase, &dg, &cancellations))
			gate.mu.Lock()
			calls := gate.calls[i.ID]
			gate.mu.Unlock()
			a.mu.Lock()
			remaining := a.instanceCount
			a.mu.Unlock()
			if phase != "cancelled" || dg != digest(q) || remaining != 0 || calls != 1 || cancellations != 0 {
				t.Fatalf("settlement: phase=%s digest=%s remaining=%d calls=%d retries=%d", phase, dg, remaining, calls, cancellations)
			}
			checkAgentMetrics(t, a.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 1`)
			if len(a.heartbeatWake) != 1 {
				t.Fatal("terminal commit did not wake the controller heartbeat")
			}
			mustOK(t, sink.Close(ctx))
			data, err := os.ReadFile(path)
			mustOK(t, err)
			var event observability.RuntimeEvent
			mustOK(t, json.Unmarshal(data, &event)) // Also rejects a second event on replay.
			if event.Type != observability.EventSandboxTerminated || !event.OOMKilled || event.Reason != "oom_killed" || event.SandboxID != i.ID || event.TemplateID != i.TemplateID || event.Resources.MemoryMB != i.MemoryMB {
				t.Fatalf("incorrect terminal event: %+v", event)
			}
		})
	}
}

func TestUnexpectedExitPendingSurvivesRestart(t *testing.T) {
	for _, native := range []bool{true, false} {
		t.Run(fmt.Sprintf("nativeFailure=%v", native), func(t *testing.T) {
			h := batchHarness(t, 2, 4)
			i, err := h.agent.Create(t.Context(), h.request())
			mustOK(t, err)
			if native {
				h.engine.mu.Lock()
				h.engine.removeErr = true
				h.engine.mu.Unlock()
			} else {
				faultCompletion(t, h)
			}
			h.agent.sweepUnexpectedExits(t.Context(), &exitProbe{inspect: observedOOM}, "")
			var pending bool
			mustOK(t, h.agent.journal.reader().QueryRow(`SELECT EXISTS(SELECT 1 FROM cancellations c JOIN bindings b ON b.id=c.id WHERE c.id=? AND b.phase='cancelling' AND c.kind='instance')`, i.ID).Scan(&pending))
			if !pending {
				t.Fatal("interrupted removal stranded the binding")
			}
			checkAgentMetrics(t, h.agent.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 0`)
			// Restore the production schema before the startup schema check.
			if !native {
				clearCompletionFault(t, h)
			}
			restartBatchWAL(t, h)
			if native {
				h.engine.mu.Lock()
				h.engine.removeErr = false
				h.engine.mu.Unlock()
			}
			waitAutoPausePhase(t, h.agent, i.ID, "removed")
			requireTerminalOOM(t, h.client, i.ID)
			select {
			case <-h.agent.heartbeatWake:
			case <-time.After(2 * time.Second):
				t.Fatal("retry did not publish terminal attribution")
			}
			checkAgentMetrics(t, h.agent.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 1`)
			obs, err := h.agent.pendingUnexpectedExit(t.Context(), i.ID)
			if err != nil || obs != nil {
				t.Fatalf("terminal retry retained stale attribution: %+v %v", obs, err)
			}
		})
	}
}

// Fail after Remove has already consumed the native run. A second helper
// inspection could no longer provide the original exit attribution.
type partialExitEngine struct {
	*stateEngine
	witness *stampedeStage
	fail    atomic.Bool
}

func (e *partialExitEngine) ForgetSuspension(ctx context.Context, i core.Instance) error {
	if err := e.witness.enter(ctx, i.ID); err != nil {
		return err
	}
	if e.fail.Load() {
		return errors.New("suspension cleanup interrupted")
	}
	return nil
}

func TestUnexpectedExitEmergencyRetryOffLock(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	e := &partialExitEngine{stateEngine: h.engine, witness: newStampedeStage()}
	e.fail.Store(true)
	a.mu.Lock()
	a.engine = e
	a.lastPruneAt = a.wallTime()
	a.journal.commitAdmission = func(tx *sql.Tx) error {
		if err := tx.Rollback(); err != nil {
			return err
		}
		return sqlite3.Error{Code: sqlite3.ErrFull}
	}
	a.mu.Unlock()
	// An old marker must not prevent the current observation from replacing it.
	_, err = a.journal.db.Exec("INSERT INTO authority(key,value) VALUES(?,?)", unexpectedExitKey+i.ID, `{"Reason":"signaled"}`)
	mustOK(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
	}()
	select {
	case <-e.witness.entered:
	case <-ctx.Done():
		t.Fatal("native removal never reached witness cleanup")
	}
	writer, err := a.journal.db.Conn(ctx)
	mustOK(t, err)
	defer writer.Close()
	waits := a.journal.db.Stats().WaitCount
	close(e.witness.resume)
	for a.journal.db.Stats().WaitCount == waits {
		select {
		case <-ctx.Done():
			t.Fatal("partial removal never attempted to persist its retry")
		case <-time.After(time.Millisecond):
		}
	}
	if !a.mu.TryLock() {
		t.Fatal("emergency retry held the admission lock while waiting for SQLite")
	}
	_, joining := a.removals["remove:"+i.ID]
	active := a.active[i.ID]
	a.mu.Unlock()
	if !active || !joining {
		t.Fatal("lost exclusive removal ownership before the retry committed")
	}
	mustOK(t, writer.Close())
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("retry did not finish after releasing SQLite")
	}
	var queued bool
	mustOK(t, a.journal.reader().QueryRow(`SELECT EXISTS(SELECT 1 FROM cancellations c
		JOIN bindings b ON b.id=c.id WHERE c.id=? AND c.kind='instance' AND b.phase='cancelling')`, i.ID).Scan(&queued))
	obs, err := a.pendingUnexpectedExit(ctx, i.ID)
	mustOK(t, err)
	if !queued || obs == nil || !obs.OOMKilled || obs.Run.StartTicks != 123 {
		t.Fatalf("lost emergency cancellation or attribution: queued=%v observation=%+v", queued, obs)
	}
	checkAgentMetrics(t, a.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 0`)
	a.mu.Lock()
	a.journal.commitAdmission = nil
	a.mu.Unlock()
	e.fail.Store(false)
	mustOK(t, a.Remove(ctx, i.ID))
	checkAgentMetrics(t, a.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 1`)
}

func TestUnexpectedExitEmergencyRetryPreservesUnknownCustody(t *testing.T) {
	ctx := t.Context()
	h, e := guardedRemovalHarness(t)
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	reserveGuardedResident(t, h, i.ID)
	endGuardedRun(h, i.ID)
	_, err = a.journal.db.Exec(`CREATE TRIGGER interrupt_exit_terminal BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='removed' BEGIN SELECT RAISE(ABORT,'agent terminal write lost'); END`)
	mustOK(t, err)
	a.mu.Lock()
	a.journal.commitAdmission = func(tx *sql.Tx) error {
		if err := tx.Rollback(); err != nil {
			return err
		}
		// Custody is lost after passive inspection and while admission is
		// off-lock. Leave the worker and agent fence durable before cleanup.
		if err := h.resources.RestoreCustodyFence(ctx, i.ID); err != nil {
			return err
		}
		if err := a.persistUnknownCustody(ctx, i.ID); err != nil {
			return err
		}
		return sqlite3.Error{Code: sqlite3.ErrFull}
	}
	a.mu.Unlock()

	q := command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID}
	out := a.executeWithOptions(ctx, q, executionOptions{exitInspector: &exitProbe{inspect: observedOOM}})
	requireCustodyPending(t, remoteError(out))
	checkCustodyProjection(t, a, i.ID, "unknown", false, true)
	obs, err := a.pendingUnexpectedExit(ctx, i.ID)
	mustOK(t, err)
	if obs == nil || !obs.OOMKilled || obs.Run.StartTicks != 123 {
		t.Fatalf("fenced emergency retry lost its durable observation: %+v", obs)
	}
	a.mu.Lock()
	reserved := a.active[i.ID] || a.pendingExits[i.ID] != nil
	a.journal.commitAdmission = nil
	a.mu.Unlock()
	if reserved || e.guarded.Load() != 1 || e.ordinary.Load() != 0 {
		t.Fatalf("incorrect emergency retry custody: reserved=%v guarded=%d ordinary=%d", reserved, e.guarded.Load(), e.ordinary.Load())
	}
	_, err = a.journal.db.Exec("DROP TRIGGER interrupt_exit_terminal")
	mustOK(t, err)
	mustOK(t, a.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "cancelled", false, false)
	requireFailureDismissed(t, a, i.ID)
	obs, err = a.pendingUnexpectedExit(ctx, i.ID)
	mustOK(t, err)
	if obs != nil || e.guarded.Load() != 2 || e.ordinary.Load() != 0 {
		t.Fatalf("guarded replay retained retry evidence or used ordinary removal: observation=%+v guarded=%d ordinary=%d", obs, e.guarded.Load(), e.ordinary.Load())
	}
}

func TestUnexpectedExitRetriesWithoutNativeReceiptsWhileSQLiteFull(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, a := t.Context(), h.agent
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	e := &partialExitEngine{stateEngine: h.engine, witness: newStampedeStage()}
	e.fail.Store(true)
	close(e.witness.resume)
	a.mu.Lock()
	a.engine = e
	a.mu.Unlock()
	// Force real SQLITE_FULL on both admission and the retry transaction,
	// after markCancelling has already written the cancellation row.
	_, err = a.journal.db.Exec(`CREATE TABLE pressure(b BLOB);
		CREATE TRIGGER full_exit BEFORE INSERT ON authority WHEN NEW.key GLOB 'unexpectedExit:*'
		BEGIN INSERT INTO pressure VALUES(zeroblob(1048576)); END`)
	mustOK(t, err)
	var pages int
	mustOK(t, a.journal.db.QueryRow("PRAGMA page_count").Scan(&pages))
	mustOK(t, a.journal.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&pages))
	p := &exitProbe{inspect: observedOOM}
	a.sweepUnexpectedExits(ctx, p, "")
	live, err := e.IsRunning(ctx, i)
	mustOK(t, err)
	var durable bool
	mustOK(t, a.journal.reader().QueryRow(`SELECT EXISTS(SELECT 1 FROM cancellations WHERE id=?)
		OR EXISTS(SELECT 1 FROM authority WHERE key=?)`, i.ID, unexpectedExitKey+i.ID).Scan(&durable))
	if live || durable {
		t.Fatalf("expected native absence with no durable retry: live=%t durable=%t", live, durable)
	}
	e.fail.Store(false)
	p.listErr = errors.New("no inventory after unlink")
	// Cleanup can now finish but the settlement transaction still cannot.
	a.sweepUnexpectedExits(ctx, p, "")
	a.mu.Lock()
	retained := a.active[i.ID] && a.pendingExits[i.ID] != nil && a.instanceCount == 1
	a.mu.Unlock()
	if !retained || e.witness.calls[i.ID] != 2 {
		t.Fatalf("cleanup not retried under exclusive custody: retained=%v attempts=%d", retained, e.witness.calls[i.ID])
	}
	checkAgentMetrics(t, a.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 0`)
	_, err = a.journal.db.Exec("PRAGMA max_page_count=1073741823; DROP TRIGGER full_exit; DROP TABLE pressure")
	mustOK(t, err)
	a.sweepUnexpectedExits(ctx, p, "")
	_, phase, err := a.journal.instance(i.ID)
	mustOK(t, err)
	a.mu.Lock()
	released := !a.active[i.ID] && len(a.pendingExits) == 0 && a.instanceCount == 0
	a.mu.Unlock()
	if phase != "removed" || !released {
		t.Fatalf("recovery stranded the reservation: phase=%s released=%t", phase, released)
	}
	mustOK(t, a.Remove(ctx, i.ID))
	checkAgentMetrics(t, a.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 1`)
}

func fillUnexpectedExitJournal(t *testing.T, a *Agent) func() {
	t.Helper()
	_, err := a.journal.db.Exec(`CREATE TEMP TRIGGER full_exit BEFORE INSERT ON authority
		WHEN NEW.key GLOB 'unexpectedExit:*' BEGIN INSERT INTO authority VALUES('pressure',zeroblob(1048576)); END`)
	mustOK(t, err)
	var pages int
	mustOK(t, a.journal.db.QueryRow("PRAGMA page_count").Scan(&pages))
	mustOK(t, a.journal.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages+4)).Scan(&pages))
	return func() {
		_, err := a.journal.db.Exec("PRAGMA max_page_count=1073741823; DROP TRIGGER full_exit")
		mustOK(t, err)
	}
}

func TestIndeterminateEmergencyExitReleasesRetryReservation(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a, ctx := h.agent, t.Context()
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	restoreSpace := fillUnexpectedExitJournal(t, a)
	h.engine.mu.Lock()
	h.engine.removeErr = true
	h.engine.mu.Unlock()
	a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
	a.mu.Lock()
	retrying := a.pendingExits[i.ID] != nil && a.active[i.ID]
	a.engine = &indeterminateRemoveEngine{h.engine}
	a.mu.Unlock()
	if !retrying || a.retryUnexpectedExits(ctx) != 1 {
		t.Fatal("expected one unjournaled native retry")
	}
	a.mu.Lock()
	stuck := a.active[i.ID] || a.pendingExits[i.ID] != nil
	a.mu.Unlock()
	if stuck || a.retryUnexpectedExits(ctx) != 0 {
		t.Fatal("indeterminate custody stranded the exit reservation")
	}
	requireCustodyPending(t, a.Remove(ctx, i.ID))
	restoreSpace()
	mustOK(t, a.retryPendingCustody(ctx))
	checkIndeterminateStart(t, a, i.ID)
	checkCustodyMarker(t, a, i.ID, false)
}

func TestUnexpectedExitLocalPlacementHintAfterRelease(t *testing.T) {
	h := placementHintHarness(t)
	h.stop()
	service, err := NewLocal(h.cfg, h.engine, h.resources)
	mustOK(t, err)
	a := service.(*Agent)
	h.agent = a
	i, err := service.Create(t.Context(), h.request())
	mustOK(t, err)
	var got *PlacementCapacityHint
	a.SetPlacementHintObserver(func(hint *PlacementCapacityHint, _ time.Duration) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.active[i.ID] || a.instanceCount != 0 || got != nil {
			t.Error("placement hint arrived before release or more than once")
		}
		got = hint
	})
	a.sweepUnexpectedExits(t.Context(), &exitProbe{inspect: observedOOM}, "")
	if got == nil || !got.CreateGateOpen || got.AvailableSlots != 1 {
		t.Fatalf("local placement did not regain the released slot: %+v", got)
	}
}

func TestUnexpectedExitReleasesWritableStageWithoutGuestQuiesce(t *testing.T) {
	h, base := autoPauseHarness(t, 13000, 13003)
	e := &quiesceVolumeEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}}
	s := startRemoteSuspensionHarness(t, h, e, true)
	store := installTestVolumes(t, h.agent, "work")
	create := func() core.Instance {
		q := h.request()
		q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
		i, err := s.Create(t.Context(), q)
		mustOK(t, err)
		return i
	}
	first := create()
	writeVolumeMarker(t, e.drives[0].HostPath, "last clean generation")
	mustOK(t, s.Remove(t.Context(), first.ID))
	if !slices.Equal(e.calls, []string{"unmount", "remove"}) {
		t.Fatalf("ordinary delete lost unmount: %v", e.calls)
	}
	for _, reason := range []string{"unexpected", "ENOSPC"} {
		i := create()
		stage := e.drives[0].HostPath
		checkVolumeMarker(t, stage, "last clean generation")
		writeVolumeMarker(t, stage, "dirty guest filesystem")
		e.calls = nil
		if reason == "unexpected" {
			h.agent.sweepUnexpectedExits(t.Context(), &exitProbe{inspect: observedOOM}, "")
		} else {
			h.agent.journal.commitAdmission = func(*sql.Tx) error { return sqlite3.Error{Code: sqlite3.ErrFull} }
			mustOK(t, s.Remove(t.Context(), i.ID))
			h.agent.journal.commitAdmission = nil
		}
		v, err := store.GetVolume(t.Context(), "work")
		mustOK(t, err)
		if _, err := os.Stat(stage); !os.IsNotExist(err) || !slices.Equal(e.calls, []string{"remove"}) || v.State != volumes.VolumeStateAvailable {
			t.Fatalf("%s: calls=%v stage=%v state=%s", reason, e.calls, err, v.State)
		}
	}
	for _, restart := range []bool{false, true} {
		killed := create()
		stage := e.drives[0].HostPath
		checkVolumeMarker(t, stage, "last clean generation")
		writeVolumeMarker(t, stage, "dirty after emergency kill")
		e.afterKillErr = errors.New("network cleanup failed")
		h.agent.journal.commitAdmission = func(*sql.Tx) error { return sqlite3.Error{Code: sqlite3.ErrFull} }
		requirePending(t, s.Remove(t.Context(), killed.ID))
		h.agent.journal.commitAdmission, e.afterKillErr = nil, nil
		if live, err := e.IsRunning(t.Context(), killed); err != nil || live || !h.agent.volumeSummary(killed.ID).bound {
			t.Fatalf("expected a stopped VM with an unreleased stage: live=%t err=%v", live, err)
		}
		if restart {
			// Admission rolled back. Reopen the actual stage without the
			// in-memory abort latch or a native receipt proving the exit.
			h.cfg.Volumes = &VolumeNodeConfig{Manager: h.agent.volumeMgr}
			h.stop()
			s = startRemoteSuspensionHarness(t, h, e, true)
			checkCustodyProjection(t, h.agent, killed.ID, "unknown", false, false)
			checkVolumeMarker(t, stage, "dirty after emergency kill")
		}
		mustOK(t, s.Remove(t.Context(), killed.ID))
	}
	last := create()
	checkVolumeMarker(t, e.drives[0].HostPath, "last clean generation")
	mustOK(t, s.Remove(t.Context(), last.ID))
}

func TestUnexpectedExitPausedSweepAndSameBootRecovery(t *testing.T) {
	for _, mode := range []string{"paused-sweep", "ready-restart", "paused-restart", "unproved-ready", "unproved-paused"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13003)
			h.cfg.UnexpectedExitSweepSeconds = -1 // recovery must not rely on the periodic sweep
			var inspections int
			unproved := mode == "unproved-ready" || mode == "unproved-paused"
			probe := &exitProbe{inspect: func(ctx context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
				inspections++
				if unproved {
					return worker.UnexpectedExitObservation{}, errors.New("run identity unavailable")
				}
				return observedOOM(ctx, i)
			}}
			e := &struct {
				*suspensionStateEngine
				*exitProbe
			}{base, probe}
			s := startRemoteSuspensionHarness(t, h, e, true)
			q := h.request()
			q.AutoPause = true
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			paused := mode != "ready-restart" && mode != "unproved-ready"
			if paused {
				_, err = h.agent.Suspend(ctx, i.ID, "resident", "idle")
				mustOK(t, err)
			}
			if mode != "paused-sweep" {
				h.stop()
			}
			base.mu.Lock()
			delete(base.live, i.ID)
			base.mu.Unlock()
			if mode == "paused-sweep" {
				h.agent.sweepUnexpectedExits(ctx, probe, "")
			} else {
				startRemoteSuspensionHarness(t, h, e, true)
			}
			if inspections != 1 {
				t.Fatalf("expected one exact-run inspection, got %d", inspections)
			}
			if unproved {
				want := "unknown"
				if paused {
					want = "suspension-unknown"
				}
				checkCustodyProjection(t, h.agent, i.ID, want, false, false)
				return
			}
			requireOOMReclaimed(t, h, i.ID)
			h.stop()
			startRemoteSuspensionHarness(t, h, e, true)
			n, err := h.agent.Diagnostics(ctx, diagnostics.Query{Kind: "logs", SandboxID: i.ID})
			mustOK(t, err)
			if exit := n.Logs.Exit; exit == nil || !exit.OOMKilled || exit.Reason != "oom_killed" || exit.Signal != 0 || exit.ExitCode != nil {
				t.Fatalf("lost durable OOM: %+v", exit)
			}
			mustOK(t, h.agent.Remove(ctx, i.ID))
			requireFailureDismissed(t, h.agent, i.ID)
			if inspections != 1 {
				t.Fatal("replayed removal re-inspected a retired run")
			}
		})
	}
}

func TestRecoverUnexpectedExitAdmissionFailure(t *testing.T) {
	for _, phase := range []string{"ready", "paused"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 13000, 13003)
			h.cfg.UnexpectedExitSweepSeconds = -1
			e := &struct {
				*suspensionStateEngine
				*exitProbe
			}{base, &exitProbe{inspect: observedOOM}}
			s := startRemoteSuspensionHarness(t, h, e, true)
			i, err := s.Create(ctx, h.request())
			mustOK(t, err)
			if phase == "paused" {
				_, err = h.agent.Suspend(ctx, i.ID, "resident", "idle")
				mustOK(t, err)
			}
			mustOK(t, base.Remove(ctx, i))
			h.agent.journal.commitAdmission = func(*sql.Tx) error { return sqlite3.Error{Code: sqlite3.ErrBusy} }
			if err := h.agent.recoverAuthority(ctx); err == nil {
				t.Fatal("startup silently lost a proved exit after failed admission")
			}
			checkCustodyProjection(t, h.agent, i.ID, phase, false, false)
			h.stop()
			startRemoteSuspensionHarness(t, h, e, true)
			requireOOMReclaimed(t, h, i.ID)
		})
	}
}

func TestRecoveredEmergencyExitRetriesWithDiscoveryDisabled(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 13000, 13003)
	h.cfg.UnexpectedExitSweepSeconds = -1
	s := startSuspensionHarness(t, h, base, true)
	a := h.agent
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, base.Remove(ctx, i))
	probe := &exitProbe{inspect: observedOOM}
	a.mu.Lock()
	a.engine = &inspectingStateEngine{h.engine, probe}
	a.mu.Unlock()
	restoreSpace := fillUnexpectedExitJournal(t, a)
	mustOK(t, a.recoverAuthority(ctx))
	a.mu.Lock()
	owned := a.pendingExits[i.ID] != nil && a.active[i.ID]
	a.mu.Unlock()
	if !owned {
		t.Fatal("full journal did not retain the exclusive emergency retry")
	}
	restoreSpace()
	a.startExitReconciler()
	requireOOMReclaimed(t, h, i.ID)
	if probe.lists.Load() != 0 {
		t.Fatal("retry re-enabled discovery")
	}
	h.stop()
	startSuspensionHarness(t, h, base, true)
	n, err := h.agent.Diagnostics(ctx, diagnostics.Query{Kind: "logs", SandboxID: i.ID})
	mustOK(t, err)
	if n.Logs.Exit == nil || !n.Logs.Exit.OOMKilled {
		t.Fatal("owned retry lost the original OOM")
	}
}

func TestUnexpectedExitSweepPaginationAndBoundedWork(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	seed, err := a.Create(ctx, h.request())
	mustOK(t, err)
	live := map[string]bool{seed.ID: true}
	tx, err := a.journal.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	for idx := range 175 {
		i := seed
		i.ID = fmt.Sprintf("candidate-%03d", idx)
		phase := "ready"
		if idx < 128 {
			live[i.ID] = true
		} else if idx >= 170 {
			phase = []string{"unknown", "suspension-pending", "rewind-pending", "checkpoint-owned", "removing"}[idx-170]
		}
		raw, err := json.Marshal(instanceWire(i))
		mustOK(t, err)
		_, err = tx.Exec("INSERT INTO bindings(id,kind,payload,phase) VALUES(?,'instance',?,?)", i.ID, raw, phase)
		mustOK(t, err)
	}
	mustOK(t, tx.Commit())
	stage := newStampedeStage()
	p := &exitProbe{live: live, listErr: context.DeadlineExceeded, inspect: func(ctx context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			t.Error("missing cycle deadline")
		}
		return worker.UnexpectedExitObservation{}, stage.enter(ctx, i.ID)
	}}
	if cursor := a.sweepUnexpectedExits(ctx, p, ""); cursor != "" || len(stage.calls) != 0 {
		t.Fatal("inventory failure became absence")
	}
	p.listErr = nil
	first := make(chan string, 1)
	go func() { first <- a.sweepUnexpectedExits(ctx, p, "") }()
	for range 8 {
		select {
		case <-stage.entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(stage.resume)
	cursor := <-first
	if cursor != "candidate-159" || len(stage.calls) != 32 || stage.peak != 8 {
		t.Fatalf("first sweep cursor=%q calls=%d peak=%d", cursor, len(stage.calls), stage.peak)
	}
	if next := a.sweepUnexpectedExits(ctx, p, cursor); next != "" || len(stage.calls) != 42 || p.lists.Load() != 3 {
		t.Fatalf("second sweep cursor=%q calls=%d inventory=%d", next, len(stage.calls), p.lists.Load())
	}
	for idx := 128; idx < 170; idx++ {
		if stage.calls[fmt.Sprintf("candidate-%03d", idx)] != 1 {
			t.Fatalf("skipped or repeated candidate %d", idx)
		}
	}
}

func TestUnexpectedExitSweepTruncatedLastPage(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var ids []string
	for range 9 {
		i, err := a.Create(ctx, h.request())
		mustOK(t, err)
		ids = append(ids, i.ID)
	}
	slices.Sort(ids)
	stage := newStampedeStage()
	p := &exitProbe{inspect: func(ctx context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
		return worker.UnexpectedExitObservation{}, stage.enter(ctx, i.ID)
	}}
	// Exhaust the entire worker pool until the sweep is cancelled. Candidate
	// nine was discovered on the same final page, but never dispatched.
	first, expire := context.WithCancel(ctx)
	defer expire()
	done := make(chan string, 1)
	go func() { done <- a.sweepUnexpectedExits(first, p, "") }()
	for range 8 {
		select {
		case <-stage.entered:
		case <-ctx.Done():
			t.Fatal("first wave did not fill the sweep pool")
		}
	}
	expire()
	cursor := <-done
	if cursor != ids[7] || stage.calls[ids[8]] != 0 {
		t.Fatalf("truncated sweep skipped the tail: cursor=%q calls=%v", cursor, stage.calls)
	}
	close(stage.resume)
	if next := a.sweepUnexpectedExits(ctx, p, cursor); next != "" || stage.calls[ids[8]] != 1 || len(stage.calls) != 9 {
		t.Fatalf("last candidate starved: cursor=%q calls=%v", next, stage.calls)
	}
	for _, id := range ids {
		if stage.calls[id] != 1 {
			t.Fatalf("candidate %s inspected %d times", id, stage.calls[id])
		}
	}
}

func TestWorkloadOOMWakeCoalescesAndRebases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		trigger := make(chan struct{}, 1)
		type sample struct {
			count uint64
			ok    bool
		}
		samples := make(chan sample, 1)
		samples <- sample{7, true}
		go watchWorkloadOOM(ctx, func() (uint64, bool) {
			s := <-samples
			return s.count, s.ok
		}, trigger)
		synctest.Wait()
		step := func(count uint64, ok bool, want int) {
			samples <- sample{count, ok}
			time.Sleep(time.Second)
			synctest.Wait()
			if len(trigger) != want {
				t.Fatalf("sample (%d,%v): pending triggers=%d, want %d", count, ok, len(trigger), want)
			}
		}
		step(7, true, 0)
		step(0, false, 0)
		step(8, true, 1)
		step(12, true, 1)
		<-trigger
		step(1, true, 0)
		step(2, true, 1)
	})
}

type inspectingStateEngine struct {
	*stateEngine
	*exitProbe
}

func TestUnexpectedExitSweepDefaultsToFiveSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		p := &exitProbe{listErr: context.DeadlineExceeded}
		a := &Agent{engine: &inspectingStateEngine{exitProbe: p}, lifeCtx: ctx}
		a.startExitReconciler()
		defer func() { cancel(); a.wg.Wait() }()
		time.Sleep(5*time.Second - time.Nanosecond)
		synctest.Wait()
		if p.lists.Load() != 0 {
			t.Fatal("zero interval swept before the default period")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if p.lists.Load() != 1 {
			t.Fatal("zero interval did not sweep after five seconds")
		}
	})
}

func TestUnexpectedExitSweepDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		p := &exitProbe{listErr: context.DeadlineExceeded}
		a := &Agent{cfg: Config{UnexpectedExitSweepSeconds: -1}, engine: &inspectingStateEngine{exitProbe: p}, lifeCtx: ctx}
		a.startExitReconciler()
		time.Sleep(10 * time.Minute)
		cancel()
		a.wg.Wait()
		if p.lists.Load() != 0 {
			t.Fatal("disabled reconciler queried helper inventory")
		}
	})
}

func TestUnexpectedExitAgentLifetime(t *testing.T) {
	for _, local := range []bool{true, false} {
		t.Run(fmt.Sprintf("local=%v", local), func(t *testing.T) {
			t.Parallel()
			h, _ := autoPauseHarness(t, 13000, 13003)
			h.cfg.UnexpectedExitSweepSeconds = 1
			entered := make(chan struct{})
			var once sync.Once
			p := &exitProbe{inspect: func(ctx context.Context, i core.Instance) (worker.UnexpectedExitObservation, error) {
				once.Do(func() { close(entered) })
				<-ctx.Done()
				return observedOOM(ctx, i)
			}}
			e := &inspectingStateEngine{stateEngine: h.engine, exitProbe: p}
			startRemoteSuspensionHarness(t, h, e, local)
			i, err := h.agent.Create(t.Context(), h.request())
			mustOK(t, err)
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("newAgent did not start periodic inspections")
			}
			mustOK(t, h.agent.Close())
			e.mu.Lock()
			defer e.mu.Unlock()
			if _, exists := e.stateEngine.live[i.ID]; !exists || h.agent.active[i.ID] {
				t.Fatal("shutdown admitted death or leaked the reservation")
			}
		})
	}
}
