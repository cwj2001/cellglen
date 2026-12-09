package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
)

func checkpointCleanupState(t *testing.T, h *harness, targetID string) (checkpointImport, string, string) {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite")+"?mode=ro&_query_only=1&_busy_timeout=1000")
	mustOK(t, err)
	defer db.Close()
	var record checkpointImport
	var encoded []byte
	var phase, binding string
	mustOK(t, db.QueryRow("SELECT i.payload,i.phase,b.phase FROM checkpoint_imports i JOIN bindings b ON b.id=i.id WHERE i.target_sid=?", targetID).Scan(&encoded, &phase, &binding))
	mustOK(t, json.Unmarshal(encoded, &record))
	return record, phase, binding
}

func checkpointCleanupFixture(t *testing.T, mode string) (*harness, *checkpointModel, CreateRequest, checkpointImport, checkpointstore.Receipt) {
	t.Helper()
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "cleanup-source")
	target, receiver := checkpointHarness(t, store, "cleanup-target")
	_, _, receipt := capturePublished(t, source)
	if mode == "accepted" || mode == "cancelled" {
		_, err := target.agent.journal.db.Exec("CREATE TRIGGER cleanup_effect_fault BEFORE UPDATE ON checkpoint_imports WHEN NEW.phase='effect' BEGIN SELECT RAISE(FAIL,'effect not invoked'); END")
		mustOK(t, err)
	} else if mode == "partial" {
		receiver.partialImport = true
	} else {
		receiver.importFence = func(string) error { return errors.New("native import returned unknown before publication") }
	}
	request := target.request()
	if _, err := target.client.RestoreCheckpoint(context.Background(), receipt, request); err == nil {
		t.Fatal("uncompleted import reported a ready VM")
	}
	if mode == "accepted" || mode == "cancelled" {
		_, err := target.agent.journal.db.Exec("DROP TRIGGER cleanup_effect_fault")
		mustOK(t, err)
	}
	record, phase, binding := checkpointCleanupState(t, target, request.ID)
	if record.Fence.Version != 1 || binding != "starting" || phase != "accepted" && phase != "effect" {
		t.Fatal("fixture lost accepted graph ownership or its pre-effect lease binding")
	}
	mustOK(t, receiver.ProveCheckpointImportSettled(context.Background(), record.Fence, record.Graph))
	mustOK(t, receiver.ProveCheckpointGraphSubset(context.Background(), record.ID, record.Graph))
	if mode == "cancelled" {
		_, err := target.agent.journal.db.Exec("UPDATE checkpoint_imports SET phase='cancelled' WHERE id=?", record.ID)
		mustOK(t, err)
	}
	return target, receiver, request, record, receipt
}

func assertCheckpointCleanupRetained(t *testing.T, target *harness, receiver *checkpointModel, request CreateRequest, attempts int) {
	t.Helper()
	_, phase, binding := checkpointCleanupState(t, target, request.ID)
	if phase == "cancelled" && binding == "removed" {
		t.Fatal("unproven native producer or graph was retired")
	}
	target.agent.mu.Lock()
	slots := target.agent.snapshotCount
	target.agent.mu.Unlock()
	receiver.graphMu.Lock()
	actualAttempts, restores := receiver.importAttempts, receiver.restores
	receiver.graphMu.Unlock()
	if slots != 1 || actualAttempts != attempts || restores != 0 {
		t.Fatal("unknown cleanup freed its slot or replayed import/VM effects")
	}
}

func waitCheckpointCleanupRemoved(t *testing.T, target *harness, request CreateRequest) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, phase, binding := checkpointCleanupState(t, target, request.ID)
		if phase == "cancelled" && binding == "removed" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("durable cancellation worker did not converge after positive producer/whole-graph absence proof")
}

func TestNormalSnapshotRemovalCleansEveryOwnedUnfinishedImportPhase(t *testing.T) {
	for _, mode := range []string{"accepted", "empty-effect", "partial", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			target, receiver, request, record, receipt := checkpointCleanupFixture(t, mode)
			page, err := target.client.Snapshots(context.Background(), CatalogRequest{})
			mustOK(t, err)
			if len(page.Items) != 1 || page.Items[0].ID != record.ID || page.Items[0].State == "ready" || page.Items[0].AccessToken != "" {
				t.Fatal("pending graph custody was hidden or exposed as a ready/private-token snapshot")
			}
			proof, err := ProveQuiescent(context.Background(), target.client)
			mustOK(t, err)
			if proof.Quiescent {
				t.Fatal("unfinished import custody was reported quiescent before cleanup")
			}
			mustOK(t, target.client.Remove(context.Background(), request.ID))
			mustOK(t, target.client.RemoveSnapshot(context.Background(), record.ID))
			_, phase, binding := checkpointCleanupState(t, target, request.ID)
			if phase != "cancelled" || binding != "removed" {
				t.Fatal("normal deletion did not atomically retire proven-absent import custody")
			}
			target.agent.mu.Lock()
			slots := target.agent.snapshotCount
			target.agent.mu.Unlock()
			receiver.graphMu.Lock()
			attempts, restores := receiver.importAttempts, receiver.restores
			receiver.graphMu.Unlock()
			if slots != 0 || restores != 0 || attempts > 1 {
				t.Fatal("normal cancellation replayed a VM/import or retained a released snapshot slot")
			}
			if _, err = target.client.RestoreCheckpoint(context.Background(), receipt, request); err == nil {
				t.Fatal("terminal artifact cancellation revived its original target")
			}
			proof, err = ProveQuiescent(context.Background(), target.client)
			mustOK(t, err)
			if !proof.Quiescent {
				t.Fatalf("proven zero import/VM responsibility remained administratively active; resources: %+v", target.resources.Status())
			}
		})
	}
}

func TestArtifactDeleteFencesPendingTargetAndAutomaticallyCleansDelayedPublisher(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "late-source")
	target, receiver := checkpointHarness(t, store, "late-target")
	_, _, receipt := capturePublished(t, source)
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	receiver.lostImportACK = true
	receiver.importFence = func(string) error { close(entered); <-release; return nil }
	request := target.request()
	done := make(chan error, 1)
	go func() { _, err := target.client.RestoreCheckpoint(context.Background(), receipt, request); done <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("native import did not reach its durable effect barrier")
	}
	record, _, _ := checkpointCleanupState(t, target, request.ID)
	if err := target.client.RemoveSnapshot(context.Background(), record.ID); err == nil {
		t.Fatal("active import was falsely declared absent")
	}
	_, targetPhase, err := target.agent.journal.instance(request.ID)
	mustOK(t, err)
	if !bindingTerminal(targetPhase) {
		t.Fatal("artifact delete did not fence its still-unbound target before activation")
	}
	assertCheckpointCleanupRetained(t, target, receiver, request, 1)
	unblock()
	if err = <-done; err == nil {
		t.Fatal("late unknown publication activated a cancelled target")
	}
	// No second POST/reentry is sent. The existing durable cancellation worker
	// queries and cleans the same late graph after its publisher has ended.
	waitCheckpointCleanupRemoved(t, target, request)
	receiver.graphMu.Lock()
	defer receiver.graphMu.Unlock()
	if receiver.importAttempts != 1 || receiver.restores != 0 || len(receiver.groups[record.ID]) != 0 {
		t.Fatal("late cancellation replayed effects or lost graph custody")
	}
}

func TestUnknownImportCleanupRetainsSlotForProducerStagesAbsenceAndForeignGraph(t *testing.T) {
	for _, kind := range []string{"publisher-running", "staging-present", "absence-failed", "foreign-member"} {
		t.Run(kind, func(t *testing.T) {
			target, receiver, request, record, _ := checkpointCleanupFixture(t, "partial")
			receiver.graphMu.Lock()
			switch kind {
			case "publisher-running":
				receiver.publisherRunning = true
			case "staging-present":
				receiver.stagingPresent = true
			case "absence-failed":
				receiver.absenceFail = true
			case "foreign-member":
				receiver.groups[record.ID]["foreign"] = worker.CheckpointMember{ID: "snap_foreign", Digest: "sha256:foreign", Name: "foreign", Scope: "full"}
			}
			receiver.graphMu.Unlock()
			mustOK(t, target.client.Remove(context.Background(), request.ID))
			if err := target.client.RemoveSnapshot(context.Background(), record.ID); err == nil {
				t.Fatal("unknown or foreign native state was released")
			}
			assertCheckpointCleanupRetained(t, target, receiver, request, 1)
			receiver.graphMu.Lock()
			if receiver.graphRemoves != 0 {
				receiver.graphMu.Unlock()
				t.Fatal("cleanup mutated a graph before its producer/ownership proof")
			}
			receiver.graphMu.Unlock()
		})
	}
}

func TestFailedCheckpointRestoreWithConfirmedCleanupRetiresPrivateImportAndRestoresQuiescence(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "restore-fail-source")
	target, receiver := checkpointHarness(t, store, "restore-fail-target")
	_, _, receipt := capturePublished(t, source)

	// Simulate cross-CPU Firecracker vmm_restore failure where native cleanup completed cleanly.
	receiver.graphMu.Lock()
	receiver.restoreErr = startupDisposition{started: true, clean: true, stage: "vmm restore"}
	receiver.graphMu.Unlock()

	request := target.request()
	_, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	if err == nil {
		t.Fatal("failed RestoreCheckpoint unexpectedly succeeded")
	}
	var opErr *Error
	if !errors.As(err, &opErr) || !opErr.CleanupComplete() || opErr.Pending {
		t.Fatalf("expected terminal CleanupComplete error, got %v", err)
	}

	record, phase, binding := checkpointCleanupState(t, target, request.ID)
	if phase != "cancelled" || binding != "removed" {
		t.Fatalf("private imported checkpoint was not auto-cleaned after clean restore failure: phase=%s binding=%s", phase, binding)
	}
	target.agent.mu.Lock()
	instSlots, snapSlots := target.agent.instanceCount, target.agent.snapshotCount
	var pendingCancels int
	mustOK(t, target.agent.journal.db.QueryRow("SELECT COUNT(*) FROM cancellations").Scan(&pendingCancels))
	target.agent.mu.Unlock()
	if instSlots != 0 || snapSlots != 0 || pendingCancels != 0 {
		t.Fatalf("expected zero retained slots/cancellations, got inst=%d snap=%d cancels=%d", instSlots, snapSlots, pendingCancels)
	}
	receiver.graphMu.Lock()
	graphRemoves := receiver.graphRemoves
	_, stillPresent := receiver.groups[record.ID]
	receiver.graphMu.Unlock()
	if graphRemoves != 1 || stillPresent {
		t.Fatalf("imported native graph was not removed: removes=%d present=%t", graphRemoves, stillPresent)
	}
	proof, err := ProveQuiescent(context.Background(), target.client)
	mustOK(t, err)
	if !proof.Quiescent {
		t.Fatalf("node not quiescent after auto-cleaned failed checkpoint restore: %+v", proof)
	}
	// Replaying the failed restore must fail closed without re-importing.
	if _, err = target.client.RestoreCheckpoint(context.Background(), receipt, request); err == nil {
		t.Fatal("replay after failed checkpoint restore succeeded")
	}
	receiver.graphMu.Lock()
	imports := receiver.importAttempts
	receiver.graphMu.Unlock()
	if imports != 1 {
		t.Fatalf("replay re-imported checkpoint: imports=%d", imports)
	}
}

func TestFailedCheckpointRestoreWithUnknownCleanupRetainsPrivateImport(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "restore-unknown-source")
	target, receiver := checkpointHarness(t, store, "restore-unknown-target")
	_, _, receipt := capturePublished(t, source)

	// Unknown restore outcome (cleanup NOT confirmed) must retain the imported artifact fail-closed.
	receiver.graphMu.Lock()
	receiver.restoreErr = startupDisposition{started: true, clean: false, stage: "vmm restore"}
	receiver.graphMu.Unlock()

	request := target.request()
	if _, err := target.client.RestoreCheckpoint(context.Background(), receipt, request); err == nil {
		t.Fatal("unknown restore unexpectedly succeeded")
	}
	_, phase, binding := checkpointCleanupState(t, target, request.ID)
	if phase != "verified" || binding != "ready" {
		t.Fatalf("unknown restore unexpectedly retired imported checkpoint: phase=%s binding=%s", phase, binding)
	}
	proof, err := ProveQuiescent(context.Background(), target.client)
	mustOK(t, err)
	if proof.Quiescent {
		t.Fatal("unknown restore outcome falsely reported quiescent")
	}
}

func TestPreFreezeCaptureRefusalPreservesReadySourceAndReleasesSnapshotSlot(t *testing.T) {
	store := checkpointS3(t)
	source, producer := checkpointHarness(t, store, "capture-refuse-source")
	ctx := context.Background()

	inst, err := source.client.Create(ctx, source.request())
	mustOK(t, err)

	// Simulate pre-freeze ReserveCache refusal (CleanupComplete=true, NativeStarted=false).
	producer.graphMu.Lock()
	producer.captureErr = startupDisposition{started: false, clean: true, stage: "node resources"}
	producer.graphMu.Unlock()

	if _, err = source.client.Capture(ctx, inst.ID, "refused-capture"); !NotAccepted(err) {
		t.Fatalf("expected NotAccepted pre-freeze refusal, got %v", err)
	}
	// Source sandbox must remain running (NOT capture-unknown) and snapshot slot must be freed.
	got, err := source.client.Instance(ctx, inst.ID)
	mustOK(t, err)
	if got.State != "running" {
		t.Fatalf("pre-freeze capture refusal bricked source sandbox: state=%s", got.State)
	}
	source.agent.mu.Lock()
	snapSlots := source.agent.snapshotCount
	source.agent.mu.Unlock()
	if snapSlots != 0 {
		t.Fatalf("pre-freeze capture refusal leaked snapshot slot: %d", snapSlots)
	}
	// Once cache space is available, capturing the same running sandbox succeeds.
	producer.graphMu.Lock()
	producer.captureErr = nil
	producer.graphMu.Unlock()
	snap, err := source.client.Capture(ctx, inst.ID, "retry-capture-ok")
	mustOK(t, err)
	mustOK(t, source.client.RemoveSnapshot(ctx, snap.ID))
	mustOK(t, source.client.Remove(ctx, inst.ID))
	proof, err := ProveQuiescent(ctx, source.client)
	mustOK(t, err)
	if !proof.Quiescent {
		t.Fatalf("node not quiescent after pre-freeze capture refusal and cleanup: %+v", proof)
	}
}

func TestSecondaryRestoreFailureDoesNotCancelLiveCheckpointImport(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "sec-restore-source")
	target, receiver := checkpointHarness(t, store, "sec-restore-target")
	_, _, receipt := capturePublished(t, source)
	ctx := context.Background()

	req1 := target.request()
	live, err := target.client.RestoreCheckpoint(ctx, receipt, req1)
	mustOK(t, err)
	record, phase, binding := checkpointCleanupState(t, target, req1.ID)
	if phase != "verified" || binding != "ready" {
		t.Fatalf("expected verified/ready imported snapshot, got %s/%s", phase, binding)
	}

	// A secondary restore of the same snapshot for a different target fails cleanly:
	// it must NOT cancel the imported artifact backing the live VM or break replay for req1.
	receiver.graphMu.Lock()
	receiver.restoreErr = startupDisposition{started: true, clean: true, stage: "vmm restore"}
	receiver.graphMu.Unlock()

	req2 := target.request()
	if _, err := target.client.RestoreSandbox(ctx, record.ID, req2); err == nil {
		t.Fatal("secondary restore unexpectedly succeeded")
	}
	_, phase, binding = checkpointCleanupState(t, target, req1.ID)
	if phase != "verified" || binding != "ready" {
		t.Fatalf("secondary restore failure cancelled imported snapshot backing live VM: %s/%s", phase, binding)
	}
	// Idempotent replay of req1 must still return the live sandbox cleanly.
	receiver.graphMu.Lock()
	receiver.restoreErr = nil
	receiver.graphMu.Unlock()
	replayed, err := target.client.RestoreCheckpoint(ctx, receipt, req1)
	mustOK(t, err)
	if replayed.ID != live.ID {
		t.Fatalf("replay lost live sandbox identity: got %s want %s", replayed.ID, live.ID)
	}
}

func TestCheckpointRestorePreAdmissionRefusalPreservesRetryability(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "preadmit-source")
	target, receiver := checkpointHarness(t, store, "preadmit-target")
	_, _, receipt := capturePublished(t, source)
	ctx := context.Background()

	// Drain target right as import completes so restore hits pre-admission node_draining refusal.
	receiver.graphMu.Lock()
	receiver.importFence = func(string) error {
		target.agent.mu.Lock()
		target.agent.policy.Draining = true
		target.agent.mu.Unlock()
		return nil
	}
	receiver.graphMu.Unlock()

	request := target.request()
	_, err := target.client.RestoreCheckpoint(ctx, receipt, request)
	if !NotAccepted(err) {
		t.Fatalf("expected NotAccepted pre-admission refusal, got %v", err)
	}
	_, phase, binding := checkpointCleanupState(t, target, request.ID)
	if phase != "verified" || binding != "ready" {
		t.Fatalf("pre-admission refusal prematurely cancelled verified import: %s/%s", phase, binding)
	}
	// Clearing drain allows retrying the exact same RestoreCheckpoint operation to succeed.
	target.agent.mu.Lock()
	target.agent.policy.Draining = false
	target.agent.mu.Unlock()
	restored, err := target.client.RestoreCheckpoint(ctx, receipt, request)
	mustOK(t, err)
	if restored.ID != request.ID {
		t.Fatalf("retry returned unexpected sandbox ID: got %s want %s", restored.ID, request.ID)
	}
}
