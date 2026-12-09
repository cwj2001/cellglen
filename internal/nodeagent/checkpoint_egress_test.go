package nodeagent

import (
	"context"
	"errors"
	"testing"
)

func TestCheckpointRestoreCeilingFencePrecedesImportAdmission(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	ctx := context.Background()
	original, err := source.client.Create(ctx, source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(ctx, original.ID, "ceiling-cut")
	mustOK(t, err)
	receipt, err := source.client.PublishCheckpoint(ctx, snapshot.ID, "ceiling-publish")
	mustOK(t, err)
	target.agent.mu.Lock()
	target.agent.egressAdmissionFence = "egress_ceiling_changed_requires_drain"
	target.agent.mu.Unlock()
	request := target.request()
	request.OperationID = "fenced-import"
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	if !NotAccepted(err) {
		t.Fatalf("checkpoint request was not refused before acceptance: %v", err)
	}
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code != "egress_ceiling_changed_requires_drain" {
		t.Fatalf("private import lost definite ceiling admission cause: %v", err)
	}
	receiver.graphMu.Lock()
	imports := receiver.importAttempts
	receiver.graphMu.Unlock()
	target.agent.mu.Lock()
	snapshots := target.agent.snapshotCount
	target.agent.mu.Unlock()
	if imports != 0 || snapshots != 0 {
		t.Fatalf("ceiling-fenced restore reserved or imported resources: imports=%d snapshots=%d", imports, snapshots)
	}
	var retained int
	mustOK(t, target.agent.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_imports").Scan(&retained))
	if retained != 0 {
		t.Fatal("ceiling-fenced restore left an accepted import")
	}
}

func TestUnavailableAuditPersistenceRefusesCheckpointBeforeImport(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	ctx := context.Background()
	original, err := source.client.Create(ctx, source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(ctx, original.ID, "audit-cut")
	mustOK(t, err)
	receipt, err := source.client.PublishCheckpoint(ctx, snapshot.ID, "audit-publish")
	mustOK(t, err)
	mustOK(t, target.agent.egressAudit.store.Close())
	request := target.request()
	request.OperationID = "audit-fenced-import"
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	if !NotAccepted(err) {
		t.Fatalf("unavailable audit persistence accepted a checkpoint: %v", err)
	}
	receiver.graphMu.Lock()
	imports := receiver.importAttempts
	receiver.graphMu.Unlock()
	target.agent.mu.Lock()
	snapshots := target.agent.snapshotCount
	target.agent.mu.Unlock()
	if imports != 0 || snapshots != 0 {
		t.Fatalf("audit-unavailable checkpoint acquired native/capture custody: imports=%d snapshots=%d", imports, snapshots)
	}
}
