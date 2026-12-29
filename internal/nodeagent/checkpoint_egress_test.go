package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/worker"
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

type stagedEgressImport struct {
	*checkpointModel
	stage *stampedeStage
}

func (e stagedEgressImport) InspectCheckpointArchive(ctx context.Context, file checkpointstore.ArchiveReader, identity checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	graph, err := e.checkpointModel.InspectCheckpointArchive(ctx, file, identity)
	if err == nil {
		err = e.stage.enter(ctx, "download")
	}
	return graph, err
}

func TestCheckpointConcurrentSameCeilingAdmissions(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	_, _, receipt := capturePublished(t, source)
	target, receiver := checkpointHarness(t, store, "target-node")
	stage := newStampedeStage()
	release := sync.OnceFunc(func() { close(stage.resume) })
	defer release()
	restartCheckpointHarness(t, target, stagedEgressImport{receiver, stage})

	// Hold the Create acknowledgement across the first reload. Its admission
	// key is live, but its unrelated reservation cannot change the ceiling.
	ctx := t.Context()
	commit := newStampedeStage()
	ack := sync.OnceFunc(func() { close(commit.resume) })
	defer ack()
	target.agent.mu.Lock()
	target.agent.journal.commitAdmission = func(tx *sql.Tx) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		return commit.enter(ctx, "admit")
	}
	target.agent.mu.Unlock()
	created := make(chan error, 1)
	create := target.request()
	go func() {
		_, err := target.client.Create(ctx, create)
		created <- err
	}()
	awaitFenceEvent(t, commit.entered, "Create admission")

	restored := make(chan error, 2)
	for _, op := range []string{"first-import", "second-import"} {
		req := target.request()
		req.OperationID = op
		go func() {
			_, err := target.client.RestoreCheckpoint(ctx, receipt, req)
			restored <- err
		}()
		awaitFenceEvent(t, stage.entered, op)
		if op == "first-import" {
			ack()
			mustOK(t, <-created)
			target.agent.mu.Lock()
			target.agent.journal.commitAdmission = nil
			target.agent.mu.Unlock()
		}
	}
	// An ordinary local restore also crosses admission during both downloads.
	local, err := target.client.Capture(ctx, create.ID, "local-cut")
	mustOK(t, err)
	_, err = target.client.RestoreSandbox(ctx, local.ID, target.request())
	mustOK(t, err)
	release()
	for range 2 {
		mustOK(t, <-restored)
	}
	receiver.graphMu.Lock()
	defer receiver.graphMu.Unlock()
	if receiver.imports != 2 || receiver.restores != 2 {
		t.Fatalf("imports=%d restores=%d", receiver.imports, receiver.restores)
	}
}

type stagedPolicyImport struct {
	stagedEgressImport
	egressPlanner
}

func TestCheckpointStagingRejectsExternalPolicyReplacement(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	_, _, receipt := capturePublished(t, source)
	target, receiver := checkpointHarness(t, store, "target-node")
	stage := newStampedeStage()
	release := sync.OnceFunc(func() { close(stage.resume) })
	defer release()
	engine, policy, publish := testPolicyFile(t, target)
	publish()
	restartCheckpointHarness(t, target, stagedPolicyImport{stagedEgressImport{receiver, stage}, engine})
	req := target.request()
	done := make(chan error, 1)
	go func() {
		_, err := target.client.RestoreCheckpoint(t.Context(), receipt, req)
		done <- err
	}()
	awaitFenceEvent(t, stage.entered, "checkpoint staging")
	// No in-process admission observes this atomic replacement. The captured
	// deny policy remains compatible, so compatibility alone is insufficient.
	policy.Egress.Rules[0].CIDR = netip.MustParsePrefix("203.0.113.0/24")
	publish()
	release()
	if err := <-done; !NotAccepted(err) {
		t.Fatalf("expected pre-admission refusal after helper policy replacement, got %v", err)
	}
	var imports int
	mustOK(t, target.agent.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_imports").Scan(&imports))
	target.agent.mu.Lock()
	snapshots := target.agent.snapshotCount
	target.agent.mu.Unlock()
	receiver.graphMu.Lock()
	defer receiver.graphMu.Unlock()
	if receiver.importAttempts != 0 || imports != 0 || snapshots != 0 {
		t.Fatalf("stale checkpoint acquired custody: attempts=%d imports=%d snapshots=%d", receiver.importAttempts, imports, snapshots)
	}
}

func TestCheckpointStagingAndDelayedProbeCannotCrossCeilingChange(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	ctx := t.Context()
	original, err := source.client.Create(ctx, source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(ctx, original.ID, "staged-cut")
	mustOK(t, err)
	receipt, err := source.client.PublishCheckpoint(ctx, snapshot.ID, "staged-publish")
	mustOK(t, err)
	stage := newStampedeStage()
	release := sync.OnceFunc(func() { close(stage.resume) })
	defer release()
	restartCheckpointHarness(t, target, stagedEgressImport{receiver, stage})
	a := target.agent
	outage := func() {
		a.mu.Lock()
		a.egressAdmissionFence = "egress_ceiling_unavailable"
		a.publishPlacementGateLocked()
		a.mu.Unlock()
	}
	outage()
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	mustOK(t, err)
	finishProbe := delayCustodyProbe(t, a, policy)
	// Fresh evidence opens the gate while the older probe is still in flight.
	a.mu.Lock()
	err = a.loadEgressCustody(ctx)
	a.mu.Unlock()
	mustOK(t, err)
	request := target.request()
	request.OperationID = "staged-import"
	done := make(chan error, 1)
	go func() {
		_, err := target.client.RestoreCheckpoint(ctx, receipt, request)
		done <- err
	}()
	awaitFenceEvent(t, stage.entered, "checkpoint staging")
	// The replacement is valid for an empty target. The gate stays open,
	// so merely rechecking the reason at acceptance would miss this change.
	replacement := strings.Repeat("e", 64)
	a.mu.Lock()
	err = a.acceptEgressCeilingWithEvidenceLocked(ctx, replacement, nil)
	reason := a.effectiveAdmissionFenceLocked()
	a.mu.Unlock()
	mustOK(t, err)
	if reason != "" {
		t.Fatalf("unexpected fence during staging: %q", reason)
	}
	release()
	requirePending(t, <-done)
	outage()
	finishProbe()
	var raw []byte
	var saved egressCustody
	var imports int
	mustOK(t, a.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressCustody'").Scan(&raw))
	mustOK(t, strictPersisted(raw, &saved))
	mustOK(t, a.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_imports").Scan(&imports))
	receiver.graphMu.Lock()
	attempts := receiver.importAttempts
	receiver.graphMu.Unlock()
	if attempts != 0 || imports != 0 || saved.CeilingDigest != replacement || a.infoEnvelope.current.Load().admissionReason != "egress_ceiling_unavailable" {
		t.Fatalf("stale admission or probe crossed custody change: attempts=%d imports=%d custody=%+v", attempts, imports, saved)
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
