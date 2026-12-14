package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type privateReadinessFailure struct {
	cause  error
	stage  string
	status int
}

func (e privateReadinessFailure) Error() string               { return e.cause.Error() }
func (e privateReadinessFailure) Unwrap() error               { return e.cause }
func (e privateReadinessFailure) ReadinessProofStage() string { return e.stage }
func (e privateReadinessFailure) ReadinessProofStatus() int   { return e.status }

// Only the external proof outcome is faulted. Existing stateful native identity
// checks, SQLite authority, captured fork, result transport and reproof are real.
type recoveryProofEngine struct {
	*stateEngine
	subject            string
	failure            error
	applicationFailure error
	mutations          int
}

func (e *recoveryProofEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	if err := e.stateEngine.ProveInstance(ctx, i, storage); err != nil {
		return err
	}
	if i.ID == e.subject {
		return e.failure
	}
	return nil
}
func (e *recoveryProofEngine) ProveApplication(_ context.Context, i core.Instance) error {
	if i.ID == e.subject {
		return e.applicationFailure
	}
	return nil
}
func (e *recoveryProofEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	e.mutations++
	return e.stateEngine.Provision(ctx, i, storage)
}
func (e *recoveryProofEngine) Restore(ctx context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot) (core.LifecycleResult, error) {
	e.mutations++
	return e.stateEngine.Restore(ctx, i, storage, snapshot)
}
func (e *recoveryProofEngine) Remove(ctx context.Context, i core.Instance) error {
	e.mutations++
	return e.stateEngine.Remove(ctx, i)
}

type gatedRecoveryEngine struct {
	*stateEngine
	gate         func(context.Context, string) error
	applications chan string
}

func (e *gatedRecoveryEngine) ProveApplication(ctx context.Context, i core.Instance) error {
	if e.applications != nil {
		e.applications <- i.ID
	}
	return ctx.Err()
}

func (e *gatedRecoveryEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	if err := e.stateEngine.ProveInstance(ctx, i, storage); err != nil {
		return err
	}
	return e.gate(ctx, i.ID)
}

func (e *gatedRecoveryEngine) ProveSnapshot(ctx context.Context, s core.Snapshot) error {
	if err := e.stateEngine.ProveSnapshot(ctx, s); err != nil {
		return err
	}
	return e.gate(ctx, s.ID)
}

func TestRecoverReadyParallelProofs(t *testing.T) {
	for _, mode := range []string{"reverse-completion", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			h := recoveryHarness(t)
			var ids []string
			for range 3 {
				i, err := h.client.Create(t.Context(), h.request())
				mustOK(t, err)
				ids = append(ids, i.ID)
			}
			slices.Sort(ids)
			snapshot, err := h.client.Capture(t.Context(), ids[2], "parallel-proof")
			mustOK(t, err)
			ids = append(ids, snapshot.ID)
			db := h.agent.journal.db
			_, err = db.Exec(`CREATE TABLE demotions(id TEXT);
				CREATE TRIGGER record_demotion AFTER UPDATE OF phase ON bindings
				WHEN NEW.phase='unknown' BEGIN INSERT INTO demotions VALUES(NEW.id); END`)
			mustOK(t, err)

			type call struct {
				id      string
				ctx     context.Context
				release chan struct{}
			}
			started := make(chan call, len(ids))
			h.agent.engine = &gatedRecoveryEngine{stateEngine: h.engine, gate: func(ctx context.Context, id string) error {
				c := call{id, ctx, make(chan struct{})}
				started <- c
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-c.release:
					if id == ids[0] || id == ids[1] {
						return errors.New("readiness unavailable")
					}
					return nil
				}
			}}
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- h.agent.recoverReady(parent) }()
			// No proof can complete until every instance and snapshot is in flight.
			calls := make(map[string]call)
			deadline := time.After(2 * time.Second)
			for len(calls) < len(ids) {
				select {
				case c := <-started:
					if _, ok := c.ctx.Deadline(); !ok {
						t.Errorf("missing proof deadline for %s", c.id)
					}
					calls[c.id] = c
				case err := <-done:
					t.Fatalf("recovery returned with only %d proofs started: %v", len(calls), err)
				case <-deadline:
					cancel()
					t.Fatalf("only %d proofs in flight: %v", len(calls), <-done)
				}
			}
			want := ""
			if mode == "cancel" {
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled recovery returned %v", err)
				}
			} else {
				for _, id := range slices.Backward(ids) {
					c := calls[id]
					close(c.release)
					<-c.ctx.Done()
					if c.ctx.Err() != context.Canceled {
						t.Errorf("proof for %s did not cancel on completion: %v", id, c.ctx.Err())
					}
				}
				mustOK(t, <-done)
				want = strings.Join(ids[:2], ",")
			}
			var got string
			mustOK(t, db.QueryRow(`SELECT coalesce(group_concat(id, ','), '') FROM (SELECT id FROM demotions ORDER BY rowid)`).Scan(&got))
			if got != want {
				t.Fatalf("demotions = %q, want %q", got, want)
			}
		})
	}
}

func TestRecoverReadySkipsLateIntegrityFences(t *testing.T) {
	h := recoveryHarness(t)
	const workers = 16
	ids := make([]string, workers+1)
	for i := range ids {
		instance, err := h.client.Create(t.Context(), h.request())
		mustOK(t, err)
		ids[i] = instance.ID
	}
	slices.Sort(ids)
	// Leave the binding ready on disk. A failed durable fence must still
	// prevent a proof result from taking precedence over the memory fence.
	_, err := h.agent.journal.db.Exec(`CREATE TRIGGER fail_fence BEFORE INSERT ON integrity_fences
		BEGIN SELECT RAISE(FAIL,'fence persistence unavailable'); END`)
	mustOK(t, err)
	started := make(chan string, len(ids))
	applications := make(chan string, len(ids))
	release := make(chan struct{})
	h.agent.engine = &gatedRecoveryEngine{stateEngine: h.engine, applications: applications, gate: func(ctx context.Context, id string) error {
		started <- id
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			if id == ids[0] {
				return errors.New("late proof failure")
			}
			return nil
		}
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.agent.recoverReady(ctx) }()
	for range workers {
		select {
		case <-started:
		case err := <-done:
			t.Fatalf("recovery ended before the queue filled: %v", err)
		}
	}
	// Fence a failing proof, a successful native proof awaiting application
	// verification, and the final instance still queued behind the workers.
	fenced := []string{ids[0], ids[1], ids[workers]}
	for i, id := range fenced {
		h.agent.recordAuditAttachmentFailure(id, i+1, id, firecracker.ErrNetworkIntegrity)
	}
	close(release)
	mustOK(t, <-done)
	if len(started) != 0 {
		t.Fatalf("proved a queued fenced instance: %s", <-started)
	}
	close(applications)
	for id := range applications {
		if slices.Contains(fenced, id) {
			t.Errorf("ran application proof after fence for %s", id)
		}
	}
	for _, id := range fenced {
		_, phase, err := h.agent.journal.instance(id)
		mustOK(t, err)
		if !h.agent.egressIntegrityFenced(id) || phase != "ready" {
			t.Fatalf("lost memory fence or demoted %s: phase=%s", id, phase)
		}
	}
}

func TestColdReadinessWarningIsBoundedAndPreservesRestoredOutcome(t *testing.T) {
	const privateCanary = "private-proof-token-env-body-must-never-be-logged"
	for _, tc := range []struct {
		name        string
		stage       string
		status      int
		bare        bool
		application bool
		wantStage   string
		wantStatus  int
	}{
		{name: "actual-http-shaped-failure", stage: "storage-marker", status: 401, wantStage: "storage-marker", wantStatus: 401},
		{name: "untrusted-stage", stage: privateCanary, status: 401, wantStage: "unavailable"},
		{name: "untrusted-status", stage: "envd-health", status: 999, wantStage: "envd-health"},
		{name: "non-http-stage-cannot-claim-http", stage: "native-state", status: 200, wantStage: "native-state"},
		{name: "untyped-error", bare: true, wantStage: "unavailable"},
		{name: "application-error", application: true, wantStage: "application"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := recoveryHarness(t)
			h.engine.version = "0.10.0-source-and-peer"
			h.engine.restoreVersion = "0.10.0-restored"
			ctx := context.Background()
			peer, err := h.client.Create(ctx, h.request())
			mustOK(t, err)
			source, err := h.client.Create(ctx, h.request())
			mustOK(t, err)
			snapshot, err := h.client.Capture(ctx, source.ID, "proof-diagnostic-cut")
			mustOK(t, err)
			request := h.request()
			restored, err := h.client.RestoreSandbox(ctx, snapshot.ID, request)
			mustOK(t, err)
			mustOK(t, h.client.Remove(ctx, source.ID))
			key := "restore:" + request.ID
			var binding, intent, result []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", restored.ID).Scan(&binding))
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&intent))
			mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&result))
			witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
			witness, err := os.ReadFile(witnessPath)
			mustOK(t, err)
			beforeCount, beforePorts := h.agent.instanceCount, len(h.agent.freePorts)
			cause := errors.New(privateCanary + " token=" + restored.AccessToken + " env=" + restored.EnvVars["PRIVATE_VALUE"])
			probe := &recoveryProofEngine{stateEngine: h.engine, subject: restored.ID}
			if tc.application {
				probe.applicationFailure = cause
			} else if tc.bare {
				probe.failure = cause
			} else {
				probe.failure = privateReadinessFailure{cause: cause, stage: tc.stage, status: tc.status}
			}
			h.agent.engine = probe
			var logs bytes.Buffer
			previousLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previousLogger) })
			mustOK(t, h.agent.recoverReady(ctx))
			_, phase, err := h.agent.journal.instance(restored.ID)
			mustOK(t, err)
			if phase != "unknown" {
				t.Fatal("diagnostic attributes weakened a failed current-readiness proof")
			}
			_, err = h.client.Instance(ctx, restored.ID)
			requirePending(t, err)
			currentPeer, err := h.client.Instance(ctx, peer.ID)
			mustOK(t, err)
			requireEnvdVersion(t, currentPeer, "0.10.0-source-and-peer")
			logged := logs.String()
			for _, private := range []string{privateCanary, restored.AccessToken, restored.EnvVars["PRIVATE_VALUE"]} {
				if strings.Contains(logged, private) {
					t.Fatal("private proof error, token or environment escaped warning")
				}
			}
			var event map[string]any
			mustOK(t, json.Unmarshal([]byte(logged), &event))
			if len(event) != 6 || event["level"] != "WARN" || event["sandboxID"] != restored.ID || event["stage"] != tc.wantStage || event["httpStatus"] != float64(tc.wantStatus) {
				t.Fatal("warning lost bounded stage/status or exact original subject")
			}
			mustOK(t, h.agent.recoverReady(ctx))
			if logs.String() != logged {
				t.Fatal("an existing UNKNOWN binding generated another transition warning")
			}
			probe.failure, probe.applicationFailure = nil, nil
			report, err := h.client.Reconcile(ctx, key)
			mustOK(t, err)
			if report.Completed != 1 || report.Reproved != 1 {
				t.Fatal("current proof could not recover the original DONE restore")
			}
			recovered, err := h.client.Instance(ctx, restored.ID)
			mustOK(t, err)
			requireEnvdVersion(t, recovered, "0.10.0-restored")
			var afterBinding, afterIntent, afterResult []byte
			var operationPhase string
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", restored.ID).Scan(&afterBinding))
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&afterIntent))
			mustOK(t, h.agent.journal.db.QueryRow("SELECT phase,result FROM operations WHERE key=?", key).Scan(&operationPhase, &afterResult))
			afterWitness, err := os.ReadFile(witnessPath)
			mustOK(t, err)
			if beforeCount != 2 || h.agent.instanceCount != beforeCount || len(h.agent.freePorts) != beforePorts || probe.mutations != 0 || operationPhase != "done" || !bytes.Equal(binding, afterBinding) || !bytes.Equal(intent, afterIntent) || !bytes.Equal(result, afterResult) || !bytes.Equal(witness, afterWitness) || recovered.Owner != restored.Owner || recovered.AccessToken != restored.AccessToken || !recovered.ExpiresAt.Equal(restored.ExpiresAt) {
				t.Fatal("diagnosis/reproof changed native outcome, custody, original evidence, owner, token or TTL")
			}
			mustOK(t, h.client.Remove(ctx, restored.ID))
			mustOK(t, h.client.Remove(ctx, peer.ID))
			mustOK(t, h.client.RemoveSnapshot(ctx, snapshot.ID))
		})
	}
}
