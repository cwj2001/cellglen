package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The worker tests exercise actual native disposition transitions. This adapter
// places the real agent journal and serving startup around those two hooks.
type nativeStartupEngine struct {
	*nativeStepEngine
	orphan    string
	fenced    string
	fenceErr  error
	aliases   []string
	evidence  map[string]worker.NativeOperationEvidence
	reaped    bool
	recovered bool
}

func (e *nativeStartupEngine) ReapOrphanedBuildVMs(ctx context.Context) error {
	if e.orphan == "" {
		return nil
	}
	if e.reaped {
		return errors.New("builder reaped twice")
	}
	e.reaped = true
	return e.stateEngine.Remove(ctx, core.Instance{ID: e.orphan})
}

func (e *nativeStartupEngine) RecoverNativeRuns(ctx context.Context, lookup func(context.Context, string) (worker.NativeOperationEvidence, error)) (map[string]bool, error) {
	if e.orphan != "" {
		if alive, err := e.IsRunning(ctx, core.Instance{ID: e.orphan}); err != nil || alive || !e.reaped {
			return nil, errors.New("native recovery preceded builder cleanup")
		}
	}
	e.evidence = make(map[string]worker.NativeOperationEvidence, len(e.aliases))
	protected := make(map[string]bool, len(e.aliases))
	for _, sid := range e.aliases {
		evidence, err := lookup(ctx, sid)
		if err != nil {
			return nil, err
		}
		e.evidence[sid] = evidence
		protected[sid] = evidence.Pending || evidence.RewindPending
	}
	e.recovered = true
	return protected, nil
}

func (e *nativeStartupEngine) RunningIDs(ctx context.Context) (map[string]bool, error) {
	if !e.recovered {
		return nil, errors.New("inventory preceded native recovery")
	}
	return e.stateEngine.RunningIDs(ctx)
}

func (e *nativeStartupEngine) Remove(ctx context.Context, i core.Instance) error {
	if !e.recovered {
		return errors.New("removal preceded native recovery")
	}
	return e.stateEngine.Remove(ctx, i)
}

func (e *nativeStartupEngine) HasNativeBinding(id string) bool {
	_, found := e.evidence[id]
	return found
}

func (e *nativeStartupEngine) FencedStandby(_ context.Context, id string) (bool, error) {
	return id == e.fenced, e.fenceErr
}

func (e *nativeStartupEngine) RestoreStepInPlace(ctx context.Context, i core.Instance, storage core.Storage, snap core.Snapshot) error {
	if err := e.nativeStepEngine.RestoreStepInPlace(ctx, i, storage, snap); err != nil {
		return err
	}
	e.mu.Lock()
	e.live[i.ID] = i
	e.mu.Unlock()
	return nil
}

func nativeStartupHarness(t *testing.T) (*harness, *nativeStartupEngine, *string) {
	t.Helper()
	resources := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30}
	r, err := worker.NewNodeResources(resources)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	h := newHarnessConfig(t, r, 43000, 43010)
	h.cfg.NodeResources = resources
	boot := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return boot, nil }
	e := &nativeStartupEngine{nativeStepEngine: &nativeStepEngine{stateEngine: h.engine}}
	return h, e, &boot
}

func TestNativeAliasStartupPreservesPendingOperations(t *testing.T) {
	for _, reboot := range []bool{false, true} {
		t.Run(fmt.Sprintf("reboot=%t", reboot), func(t *testing.T) {
			ctx := t.Context()
			h, e, boot := nativeStartupHarness(t)
			s := startRemoteSuspensionHarness(t, h, e, true)
			ordinary, err := s.Create(ctx, h.request())
			mustOK(t, err)
			snapshot, err := s.Capture(ctx, ordinary.ID, "restore-source")
			mustOK(t, err)

			faultCompletion(t, h)
			restore := h.request()
			_, err = s.RestoreSandbox(ctx, snapshot.ID, restore)
			requirePending(t, err)
			valid, err := h.agent.readCompletion("restore:" + restore.ID)
			mustOK(t, err)
			e.aliases = append(e.aliases, restore.ID)

			bad := make(map[string]string, 3)
			for _, kind := range []string{"missing", "wrong-command", "wrong-result"} {
				q := h.request()
				_, err := s.Create(ctx, q)
				requirePending(t, err)
				key := "create:" + q.ID
				w, err := h.agent.readCompletion(key)
				mustOK(t, err)
				path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
				reason := "completion_witness_missing_or_invalid"
				if kind == "missing" {
					mustOK(t, os.Remove(path))
					// Crash before completion publication: even the abandoned-start
					// grace period cannot turn missing evidence into cancellation.
					_, err = h.agent.journal.db.Exec(`UPDATE bindings SET phase='starting' WHERE id=?`, q.ID)
					mustOK(t, err)
				} else {
					if kind == "wrong-command" {
						w.CommandSHA256 = digestPayload([]byte("different accepted command"))
					} else {
						w.Result.Instance.AccessToken += "-different"
						reason = "accepted_identity_mismatch"
					}
					payload, err := json.Marshal(w)
					mustOK(t, err)
					data, err := json.Marshal(witnessEnvelope{SHA256: digestPayload(payload), Payload: payload})
					mustOK(t, err)
					mustOK(t, os.WriteFile(path, data, 0600))
				}
				bad[q.ID] = reason
				e.aliases = append(e.aliases, q.ID)
			}
			clearCompletionFault(t, h)
			h.stop()

			if reboot {
				*boot = "abcdef01-1234-4123-8123-123456789abc"
				clear(e.live)
			}
			e.orphan = "template-builder-orphan"
			e.live[e.orphan] = core.Instance{ID: e.orphan}
			e.recovered = false
			s = startRemoteSuspensionHarness(t, h, e, true)
			if got := e.evidence[restore.ID]; got != (worker.NativeOperationEvidence{Pending: true, Witnessed: true}) {
				t.Fatalf("native recovery did not authenticate the exact pending restore: %+v", got)
			}
			h.agent.mu.Lock()
			h.agent.abandonedStartingGrace = time.Minute
			h.agent.startingAbandonedSeen = make(map[string]time.Time)
			for id := range bad {
				h.agent.startingAbandonedSeen[id] = h.agent.wallTime().Add(-time.Hour)
			}
			h.agent.mu.Unlock()
			if reaped := h.agent.reapAbandonedStarting(ctx); reaped != 0 {
				t.Fatalf("GC settled %d pending native starts without evidence", reaped)
			}
			for id, reason := range bad {
				if got := e.evidence[id]; got != (worker.NativeOperationEvidence{Pending: true}) {
					t.Fatalf("native recovery trusted an invalid witness or treated pending as absent: %+v", got)
				}
				report, err := s.Reconcile(ctx, "create:"+id)
				mustOK(t, err)
				if report.Completed != 0 || report.Recovered != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != reason {
					t.Fatalf("unwitnessed execution did not remain unknown: %+v", report)
				}
			}
			if reboot {
				if _, err := s.Instance(ctx, ordinary.ID); !errors.Is(err, ErrNotFound) {
					t.Fatalf("boot protection leaked to an ordinary execution: %v", err)
				}
				report, err := s.Reconcile(ctx, valid.Key)
				mustOK(t, err)
				if report.Completed != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "native_or_business_proof_unavailable" {
					t.Fatalf("valid witness alone activated or settled an absent run: %+v", report)
				}
				e.mu.Lock()
				e.live[restore.ID] = valid.Result.Instance.core()
				e.mu.Unlock()
				report, err = s.Reconcile(ctx, valid.Key)
				mustOK(t, err)
				if report.Recovered != 1 {
					t.Fatalf("successful native proof did not recover the preserved witness: %+v", report)
				}
			}
			got, err := s.Instance(ctx, restore.ID)
			mustOK(t, err)
			if got.Owner != valid.Owner || got.AccessToken != valid.Result.Instance.AccessToken || !got.CreatedAt.Equal(valid.ReadyAt) || !got.ExpiresAt.Equal(valid.ExpiresAt) {
				t.Fatal("startup failed to recover the original accepted identity and lease")
			}
		})
	}
}

func TestNativeAliasStartupPreservesRewindTarget(t *testing.T) {
	for _, fenced := range []bool{false, true} {
		t.Run(fmt.Sprintf("fenced=%t", fenced), func(t *testing.T) {
			ctx := t.Context()
			h, e, boot := nativeStartupHarness(t)
			s := startRemoteSuspensionHarness(t, h, e, true)
			i, err := s.Create(ctx, h.request())
			mustOK(t, err)
			identity := rewindIdentity(i)
			target := rewindTestCapture(t, h.agent.rewind, identity, "target")
			rewindTestCapture(t, h.agent.rewind, identity, "current")
			req := RewindRequest{Identity: identity, Step: target.Name}
			_, err = h.agent.journal.db.Exec(`CREATE TRIGGER fail_rewind_completion BEFORE UPDATE OF generation ON step_catalogs
				WHEN NEW.generation>OLD.generation BEGIN SELECT RAISE(ABORT,'private rewind publication fault'); END`)
			mustOK(t, err)
			if _, err := h.agent.rewind.Rewind(ctx, req); err == nil || e.restored != target.Artifact.Meta["snapshotID"] {
				t.Fatalf("did not leave a native replacement pending: %v", err)
			}
			_, err = h.agent.journal.db.Exec("DROP TRIGGER fail_rewind_completion")
			mustOK(t, err)
			if fenced {
				h.agent.notifyUnknownCustody(i.ID)
			}
			h.stop()
			*boot = "abcdef01-1234-4123-8123-123456789abc"
			clear(e.live)
			e.recovered = false
			e.aliases = []string{i.ID}
			s = startRemoteSuspensionHarness(t, h, e, true)
			if got := e.evidence[i.ID]; got != (worker.NativeOperationEvidence{RewindPending: true}) {
				t.Fatalf("rewind pending was conflated with a launch operation or ignored: %+v", got)
			}
			_, phase, err := h.agent.journal.instance(i.ID)
			mustOK(t, err)
			if phase != "rewind-pending" {
				t.Fatalf("reboot changed pending rewind disposition to %q", phase)
			}
			pending, err := s.Instance(ctx, i.ID)
			requirePending(t, err)
			if fenced {
				if !h.agent.hasUnknownCustody(i.ID) || pending.State != "unknown" {
					t.Fatal("preserving the rewind phase cleared the native custody fence")
				}
				return
			}
			if pending.State != "rewind-pending" {
				t.Fatalf("reboot made the pending rewind read as %q", pending.State)
			}
			result, err := h.agent.rewind.Rewind(ctx, req)
			mustOK(t, err)
			if result.Generation != 1 || e.restored != target.Artifact.Meta["snapshotID"] {
				t.Fatal("retry lost the exact pending target or published an extra generation")
			}
		})
	}
}

func TestStartupOwnershipRecognizesFencedAnonymousCustody(t *testing.T) {
	ctx := t.Context()
	resourceDir := filepath.Join(t.TempDir(), "resources")
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: resourceDir, MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	h := newHarnessConfig(t, r, 43000, 43010)
	e := &nativeStartupEngine{nativeStepEngine: &nativeStepEngine{stateEngine: h.engine}}
	const id = "sb-0123456789abcdef0123456789abcdef"
	e.live[id] = core.Instance{ID: id}
	reject := func(want string) {
		t.Helper()
		s, err := NewLocal(h.cfg, e, r)
		if err == nil {
			_ = s.Close()
			t.Fatalf("startup accepted unproven custody; expected %q", want)
		}
		if err.Error() != want {
			t.Fatalf("startup rejection = %v, want %q", err, want)
		}
	}
	reject("untracked native execution requires controlled import")
	e.fenced, e.fenceErr = id, errors.New("unavailable ownership evidence")
	reject("native startup ownership unavailable")
	e.fenceErr = nil
	s := startRemoteSuspensionHarness(t, h, e, true)
	if _, _, err := h.agent.journal.instance(id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("startup fabricated a logical binding for an anonymous run: %v", err)
	}
	assertQuiescent := func(want bool) {
		t.Helper()
		info, err := ProveQuiescent(ctx, s)
		mustOK(t, err)
		if info.Heartbeat.ActiveInstances != 0 || info.Quiescent != want {
			t.Fatalf("instances=%d, quiescent=%t, want 0/%t", info.Heartbeat.ActiveInstances, info.Quiescent, want)
		}
	}
	assertQuiescent(false)

	// A retained native owner by itself is enough to block quiescence even
	// with no process in inventory and no corresponding agent binding.
	db, err := sql.Open("sqlite3", filepath.Join(resourceDir, "resources.sqlite")+"?_busy_timeout=1000")
	mustOK(t, err)
	defer db.Close()
	owner := fmt.Sprintf(`{"nativeID":%q,"logicalSID":"","home":%q,"poolUUID":%q,"vcpus":1,"state":"retiring"}`, id, h.cfg.Worker.Home, r.Identity())
	_, err = db.ExecContext(ctx, "INSERT INTO metadata(key,value) VALUES(?,?)", "native_owner:"+id, owner)
	mustOK(t, err)
	e.mu.Lock()
	delete(e.live, id)
	e.mu.Unlock()
	assertQuiescent(false)
	_, err = db.ExecContext(ctx, "DELETE FROM metadata WHERE key=?", "native_owner:"+id)
	mustOK(t, err)
	assertQuiescent(true)
}
