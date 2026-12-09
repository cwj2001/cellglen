package nodeagent

import (
	"context"
	"github.com/cwj2001/cellglen/internal/worker"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func recoveryHarness(t *testing.T) *harness {
	t.Helper()
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	return newHarness(t, r)
}
func faultCompletion(t *testing.T, h *harness) {
	t.Helper()
	h.agent.mu.Lock()
	defer h.agent.mu.Unlock()
	_, err := h.agent.journal.db.Exec("CREATE TRIGGER recovery_completion_fault BEFORE UPDATE ON operations WHEN NEW.phase='done' BEGIN SELECT RAISE(FAIL,'private completion failure'); END")
	mustOK(t, err)
}
func clearCompletionFault(t *testing.T, h *harness) {
	t.Helper()
	h.agent.mu.Lock()
	defer h.agent.mu.Unlock()
	_, err := h.agent.journal.db.Exec("DROP TRIGGER recovery_completion_fault")
	mustOK(t, err)
}

func TestCompletionWitnessRecoversCanonicalLeaseAcrossRestart(t *testing.T) {
	h := recoveryHarness(t)
	h.engine.version = "v0.10.0-witness+Original"
	q := h.request()
	faultCompletion(t, h)
	accepted, err := h.client.Create(context.Background(), q)
	if err == nil || accepted.ID != q.ID {
		t.Fatal("unpublished backend completion reported success")
	}
	w, err := h.agent.readCompletion("create:" + q.ID)
	mustOK(t, err)
	if w.ReadyAt.IsZero() || w.ExpiresAt.IsZero() || w.Result.Instance == nil {
		t.Fatal("canonical lifetime witness missing")
	}
	clearCompletionFault(t, h)
	h.stop()
	h.start()
	actual, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	requireEnvdVersion(t, actual, "v0.10.0-witness+Original")
	if actual.EnvdObservation != w.Result.Instance.EnvdObservation {
		t.Fatal("canonical recovery replaced or lost witness-bound process metadata")
	}
	if actual.ID != q.ID || !actual.CreatedAt.Equal(w.ReadyAt) || !actual.ExpiresAt.Equal(w.ExpiresAt) || actual.AccessToken != w.Result.Instance.AccessToken {
		t.Fatal("recovery changed accepted identity or granted a new lease")
	}
	h.engine.mu.Lock()
	starts := h.engine.starts
	h.engine.mu.Unlock()
	if starts != 1 {
		t.Fatal("recovery reexecuted native provision")
	}
	_, phase, err := h.agent.journal.instance(q.ID)
	mustOK(t, err)
	if phase != "ready" {
		t.Fatal("operation recovered without ready binding")
	}
	mustOK(t, h.client.Remove(context.Background(), q.ID))
}

func TestMissingCanonicalWitnessRetainsOldPendingWithoutRegrant(t *testing.T) {
	h := recoveryHarness(t)
	q := h.request()
	faultCompletion(t, h)
	_, err := h.client.Create(context.Background(), q)
	if err == nil {
		t.Fatal("completion fault hidden")
	}
	clearCompletionFault(t, h)
	mustOK(t, os.Remove(filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte("create:"+q.ID))+".json")))
	h.stop()
	h.start()
	report, err := h.client.Reconcile(context.Background(), "create:"+q.ID)
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "completion_witness_missing_or_invalid" {
		t.Fatal("missing proof treated as successful recovery")
	}
	_, err = h.client.Create(context.Background(), q)
	if err == nil {
		t.Fatal("old pending got fresh lifetime")
	}
	h.engine.mu.Lock()
	starts := h.engine.starts
	h.engine.mu.Unlock()
	if starts != 1 {
		t.Fatal("unwitnessed pending was replayed")
	}
	mustOK(t, h.client.Remove(context.Background(), q.ID))
}

func TestTemporaryReadinessFailureCanReproveWithoutNewLease(t *testing.T) {
	h := recoveryHarness(t)
	q := h.request()
	before, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	h.stop()
	h.engine.mu.Lock()
	saved := h.engine.storage.CredentialsFile
	h.engine.storage.CredentialsFile = "unavailable-current-binding"
	h.engine.mu.Unlock()
	h.start()
	_, phase, err := h.agent.journal.instance(before.ID)
	mustOK(t, err)
	if phase == "ready" {
		t.Fatal("failed business readiness retained ready")
	}
	h.engine.mu.Lock()
	h.engine.storage.CredentialsFile = saved
	h.engine.mu.Unlock()
	report, err := h.client.Reconcile(context.Background(), "")
	mustOK(t, err)
	if report.Reproved != 1 {
		t.Fatal("temporary proof failure never recovered")
	}
	after, err := h.client.Instance(context.Background(), before.ID)
	mustOK(t, err)
	if after.AccessToken != before.AccessToken || !after.ExpiresAt.Equal(before.ExpiresAt) || !after.CreatedAt.Equal(before.CreatedAt) {
		t.Fatal("reproof rotated identity or lifetime")
	}
	mustOK(t, h.client.Remove(context.Background(), before.ID))
}

func TestCancellationWinsSavedLateCompletionWitness(t *testing.T) {
	h := recoveryHarness(t)
	h.engine.version = "0.10.0-cancelled-completion"
	q := h.request()
	faultCompletion(t, h)
	_, err := h.client.Create(context.Background(), q)
	if err == nil {
		t.Fatal("completion fault hidden")
	}
	clearCompletionFault(t, h)
	h.agent.mu.Lock()
	h.agent.queueCancellation(q.ID, "instance")
	h.agent.mu.Unlock()
	report, err := h.client.Reconcile(context.Background(), "create:"+q.ID)
	mustOK(t, err)
	if report.Recovered != 0 {
		t.Fatal("late completion defeated durable cancellation")
	}
	_, phase, err := h.agent.journal.instance(q.ID)
	mustOK(t, err)
	if phase == "ready" {
		t.Fatal("cancelled execution republished ready")
	}
	mustOK(t, h.client.Remove(context.Background(), q.ID))
}

func TestCaptureWitnessRecoversArtifactAndSourceReadinessSeparately(t *testing.T) {
	h := recoveryHarness(t)
	source, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	faultCompletion(t, h)
	snapshot, err := h.client.Capture(context.Background(), source.ID, "lost-capture")
	if err == nil || snapshot.ID == "" {
		t.Fatal("capture completion fault lost durable accepted artifact identity")
	}
	clearCompletionFault(t, h)
	h.engine.mu.Lock()
	saved := h.engine.storage.CredentialsFile
	h.engine.storage.CredentialsFile = "temporary-readiness-outage"
	h.engine.mu.Unlock()
	report, err := h.client.Reconcile(context.Background(), "capture:lost-capture")
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "artifact_proven_source_readiness_unproven" {
		t.Fatal("source health uncertainty erased artifact proof or falsely completed capture")
	}
	artifact, err := h.client.Snapshot(context.Background(), snapshot.ID)
	mustOK(t, err)
	if artifact.EngineRef != "platform-"+snapshot.ID+":capture" {
		t.Fatal("exact retained artifact not recovered")
	}
	_, phase, err := h.agent.journal.instance(source.ID)
	mustOK(t, err)
	if phase != "capture-unknown" {
		t.Fatal("unproven thaw/readiness reported ready")
	}
	h.engine.mu.Lock()
	h.engine.storage.CredentialsFile = saved
	h.engine.mu.Unlock()
	report, err = h.client.Reconcile(context.Background(), "capture:lost-capture")
	mustOK(t, err)
	if report.Recovered != 1 {
		t.Fatal("same capture never completed after full source proof")
	}
	replayed, err := h.client.Capture(context.Background(), source.ID, "lost-capture")
	mustOK(t, err)
	if replayed.EngineRef != artifact.EngineRef || !replayed.CreatedAt.Equal(artifact.CreatedAt) {
		t.Fatal("capture replay changed canonical artifact completion")
	}
	h.engine.mu.Lock()
	captures := h.engine.captures
	h.engine.mu.Unlock()
	if captures != 1 {
		t.Fatal("capture reconciliation reran native capture")
	}
	mustOK(t, h.client.RemoveSnapshot(context.Background(), snapshot.ID))
	mustOK(t, h.client.Remove(context.Background(), source.ID))
}

func TestReconcileUnacceptedIdentityIsExplicitUnknown(t *testing.T) {
	h := recoveryHarness(t)
	report, err := h.client.Reconcile(context.Background(), "create:never-accepted")
	mustOK(t, err)
	if report.Recovered != 0 || report.Completed != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "operation_not_accepted" {
		t.Fatal("unavailable acceptance evidence became success")
	}
}

func TestCorruptCompletionWitnessCannotPublishOrReexecute(t *testing.T) {
	h := recoveryHarness(t)
	q := h.request()
	faultCompletion(t, h)
	_, err := h.client.Create(context.Background(), q)
	if err == nil {
		t.Fatal("completion fault hidden")
	}
	clearCompletionFault(t, h)
	path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte("create:"+q.ID))+".json")
	bytes, err := os.ReadFile(path)
	mustOK(t, err)
	bytes[len(bytes)/2] ^= 1
	mustOK(t, os.WriteFile(path, bytes, 0600))
	report, err := h.client.Reconcile(context.Background(), "create:"+q.ID)
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "completion_witness_missing_or_invalid" {
		t.Fatal("corrupt witness became successful completion")
	}
	h.engine.mu.Lock()
	starts := h.engine.starts
	h.engine.mu.Unlock()
	if starts != 1 {
		t.Fatal("corrupt witness triggered native replay")
	}
	mustOK(t, h.client.Remove(context.Background(), q.ID))
}

func TestExpiredCanonicalWitnessNeverRegrantsTTL(t *testing.T) {
	h := recoveryHarness(t)
	q := h.request()
	q.TimeoutSeconds = 1
	faultCompletion(t, h)
	_, err := h.client.Create(context.Background(), q)
	if err == nil {
		t.Fatal("completion fault hidden")
	}
	clearCompletionFault(t, h)
	w, err := h.agent.readCompletion("create:" + q.ID)
	mustOK(t, err)
	if remaining := time.Until(w.ExpiresAt); remaining > 0 {
		time.Sleep(remaining + time.Millisecond)
	}
	report, err := h.client.Reconcile(context.Background(), "create:"+q.ID)
	mustOK(t, err)
	if report.Recovered != 0 {
		t.Fatal("expired canonical outcome received a new lease")
	}
	_, phase, err := h.agent.journal.instance(q.ID)
	mustOK(t, err)
	if phase == "ready" {
		t.Fatal("expired pending execution published ready")
	}
	h.engine.mu.Lock()
	starts := h.engine.starts
	h.engine.mu.Unlock()
	if starts != 1 {
		t.Fatal("expired recovery replayed native startup")
	}
	mustOK(t, h.client.Remove(context.Background(), q.ID))
}
