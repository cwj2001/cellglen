package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"os"
	"path/filepath"
	"testing"
)

func capturePublished(t *testing.T, h *harness) (core.Instance, core.Snapshot, checkpointstore.Receipt) {
	t.Helper()
	instance, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	snapshot, err := h.client.Capture(context.Background(), instance.ID, "portable-capture")
	mustOK(t, err)
	receipt, err := h.client.PublishCheckpoint(context.Background(), snapshot.ID, "portable-publication")
	mustOK(t, err)
	return instance, snapshot, receipt
}
func TestCheckpointPreservesPlacementAcrossRestore(t *testing.T) {
	ctx := t.Context()
	store := checkpointS3(t)
	source, model := checkpointHarness(t, store, "placement-source")
	req := source.request()
	req.Placement = core.Placement{Labels: map[string]string{"hardware": "gpu"},
		Expressions: []core.LabelRequirement{{Key: "pool", Operator: "Exists"}}}
	inst, err := source.client.Create(ctx, req)
	mustOK(t, err)
	restartCheckpointHarness(t, source, model)
	snapshot, err := source.client.Capture(ctx, inst.ID, "capture")
	mustOK(t, err)
	receipt, err := source.client.PublishCheckpoint(ctx, snapshot.ID, "publish")
	mustOK(t, err)
	target, _ := checkpointHarness(t, store, "placement-target")
	restored, err := target.client.RestoreCheckpoint(ctx, receipt, target.request())
	mustOK(t, err)
	if !restored.Placement.Equal(req.Placement) {
		t.Fatalf("restored placement: %+v", restored.Placement)
	}
}

func TestSharedCheckpointRestoresNewIdentityWithoutSourceAndUsesCurrentTargetBinding(t *testing.T) {
	store := checkpointS3(t)
	source, producer := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	original, snapshot, receipt := capturePublished(t, source)
	mustOK(t, source.client.Remove(context.Background(), original.ID))
	mustOK(t, source.client.RemoveSnapshot(context.Background(), snapshot.ID))
	source.stop()
	target.stop()
	target.cfg.StorageBindings[0].Storage.CredentialsFile = filepath.Join(t.TempDir(), "current-target-only-key.json")
	receiver.storage = target.cfg.StorageBindings[0].Storage
	restartCheckpointHarness(t, target, receiver)
	receiver.graphMu.Lock()
	receiver.importFence = func(id string) error {
		var phase, kind, bindingPhase string
		if target.agent.journal.db.QueryRow("SELECT phase FROM checkpoint_imports WHERE id=?", id).Scan(&phase) != nil || target.agent.journal.db.QueryRow("SELECT kind,phase FROM bindings WHERE id=?", id).Scan(&kind, &bindingPhase) != nil || phase != "effect" || kind != "snapshot" || bindingPhase != "starting" {
			return errors.New("native import preceded durable graph ownership/effect fence")
		}
		return nil
	}
	receiver.graphMu.Unlock()
	descriptor, err := target.client.CheckpointInfo(context.Background(), receipt)
	mustOK(t, err)
	if descriptor.ID != receipt.ID || descriptor.ArchiveBytes < 1 {
		t.Fatal("receiver required source to inspect committed artifact")
	}
	request := target.request()
	restored, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	if restored.ID == original.ID || restored.Owner == original.Owner || restored.AccessToken == original.AccessToken || restored.EnvVars["PRIVATE_VALUE"] != original.EnvVars["PRIVATE_VALUE"] {
		t.Fatal("portable restore reused source grant or lost private fork")
	}
	replayed, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	if replayed.ID != restored.ID || replayed.AccessToken != restored.AccessToken {
		t.Fatal("saved target identity not replayed")
	}
	receiver.graphMu.Lock()
	imports, restores := receiver.imports, receiver.restores
	receiver.graphMu.Unlock()
	producer.graphMu.Lock()
	exports := producer.exports
	producer.graphMu.Unlock()
	if imports != 1 || restores != 1 || exports != 1 {
		t.Fatal("shared replay reexecuted export/import/restore")
	}
	store.mu.Lock()
	for _, body := range store.objects {
		if bytes.Contains(body, []byte(source.cfg.StorageBindings[0].Storage.CredentialsFile)) {
			store.mu.Unlock()
			t.Fatal("source host credential path entered portable artifact/spec")
		}
	}
	store.mu.Unlock()
	mustOK(t, target.client.Remove(context.Background(), restored.ID))
}

func TestSharedCheckpointNoneRestoresWithoutBusinessBindingsOrSource(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	ctx := context.Background()
	request := source.request()
	request.StorageMode, request.StorageBindingID = "none", ""
	original, err := source.client.Create(ctx, request)
	mustOK(t, err)
	snapshot, err := source.client.Capture(ctx, original.ID, "none-portable-capture")
	mustOK(t, err)
	receipt, err := source.client.PublishCheckpoint(ctx, snapshot.ID, "none-portable-publication")
	mustOK(t, err)
	mustOK(t, source.client.Remove(ctx, original.ID))
	mustOK(t, source.client.RemoveSnapshot(ctx, snapshot.ID))
	source.stop()
	target.stop()
	target.cfg.StorageBindings = nil
	restartCheckpointHarness(t, target, receiver)
	conflict := target.request()
	conflict.StorageMode = "binding"
	if _, err := target.client.RestoreCheckpoint(ctx, receipt, conflict); !NotAccepted(err) {
		t.Fatalf("portable restore changed captured mode: %v", err)
	}
	request = target.request()
	request.StorageBindingID = ""
	restored, err := target.client.RestoreCheckpoint(ctx, receipt, request)
	mustOK(t, err)
	if restored.StorageMode != "none" || restored.StorageBindingID != "" || restored.ID == original.ID || restored.Owner == original.Owner || restored.AccessToken == original.AccessToken {
		t.Fatal("portable none restore changed captured selection or reused source grant")
	}
	requireDataUnauthorized(t, target.client, restored.ID, original.AccessToken)
	restartCheckpointHarness(t, target, receiver)
	replayed, err := target.client.RestoreCheckpoint(ctx, receipt, request)
	mustOK(t, err)
	if replayed.StorageMode != "none" || replayed.AccessToken != restored.AccessToken || receiver.imports != 1 || receiver.restores != 1 {
		t.Fatal("restart rewrote/replayed portable none execution")
	}
	mustOK(t, target.client.Remove(ctx, restored.ID))
}

func TestUnknownNativeImportQueriesSameGraphAcrossRestartWithoutReplay(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	_, _, receipt := capturePublished(t, source)
	receiver.graphMu.Lock()
	receiver.lostImportACK = true
	receiver.graphMu.Unlock()
	request := target.request()
	target.agent.mu.Lock()
	checks := target.agent.admissionChecksLocked()
	target.agent.mu.Unlock()
	accepted, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	if err == nil || accepted.ID != request.ID {
		t.Fatal("unknown native import reported completed VM")
	}
	requireCheckpointTarget(t, checks, command{Operation: "create", Create: &request}, false)
	receiver.graphMu.Lock()
	if receiver.imports != 1 || receiver.restores != 0 {
		receiver.graphMu.Unlock()
		t.Fatal("import uncertainty crossed VM execution boundary")
	}
	receiver.graphMu.Unlock()
	restartCheckpointHarness(t, target, receiver)
	receiver.graphMu.Lock()
	if receiver.imports != 1 || receiver.restores != 0 {
		receiver.graphMu.Unlock()
		t.Fatal("startup replayed native import/restore")
	}
	receiver.graphMu.Unlock()
	restored, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	receiver.graphMu.Lock()
	imports, restores := receiver.imports, receiver.restores
	receiver.graphMu.Unlock()
	if imports != 1 || restores != 1 || restored.ID != request.ID {
		t.Fatal("same import intent failed to converge without replay")
	}
	mustOK(t, target.client.Remove(context.Background(), restored.ID))
}

func TestPartialImportRetainsSlotAndForeignGraphFailsStartup(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	_, _, receipt := capturePublished(t, source)
	receiver.graphMu.Lock()
	receiver.partialImport = true
	receiver.graphMu.Unlock()
	request := target.request()
	_, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	if err == nil {
		t.Fatal("partial graph reported ready")
	}
	_, err = target.client.RestoreCheckpoint(context.Background(), receipt, request)
	if err == nil {
		t.Fatal("missing parent graph reported ready")
	}
	receiver.graphMu.Lock()
	if receiver.imports != 1 || receiver.restores != 0 {
		receiver.graphMu.Unlock()
		t.Fatal("partial native import was replayed")
	}
	receiver.graphMu.Unlock()
	target.agent.mu.Lock()
	reserved := target.agent.snapshotCount
	target.agent.mu.Unlock()
	if reserved != 1 {
		t.Fatal("partial import released durable artifact admission")
	}
	competing := request
	competing.OperationID = "different-operation"
	if _, err = target.client.Create(context.Background(), competing); err == nil {
		t.Fatal("ordinary create stole checkpoint's accepted target SID")
	}
	if _, err = target.client.RestoreCheckpoint(context.Background(), receipt, competing); err == nil {
		t.Fatal("another checkpoint operation stole accepted target SID")
	}
	var encoded []byte
	mustOK(t, target.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_imports").Scan(&encoded))
	var record checkpointImport
	mustOK(t, json.Unmarshal(encoded, &record))
	target.stop()
	receiver.graphMu.Lock()
	receiver.groups[record.ID]["foreign"] = record.Graph.Members[0]
	receiver.graphMu.Unlock()
	if agent, err := New(target.cfg, receiver, target.resources); err == nil {
		agent.Close()
		t.Fatal("foreign native member bypassed startup ownership check")
	}
}

func TestPublicationJournalFaultReplaysSameArchiveReceiptAndPartialStoreIsNotRestorable(t *testing.T) {
	store := checkpointS3(t)
	source, producer := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	instance, err := source.client.Create(context.Background(), source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(context.Background(), instance.ID, "fault-capture")
	mustOK(t, err)
	store.mu.Lock()
	store.failManifest = true
	store.mu.Unlock()
	_, err = source.client.PublishCheckpoint(context.Background(), snapshot.ID, "same-publication")
	if err == nil {
		t.Fatal("partial S3 publication reported durable")
	}
	var encoded []byte
	mustOK(t, source.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_publications").Scan(&encoded))
	var publication checkpointPublication
	mustOK(t, json.Unmarshal(encoded, &publication))
	partial := checkpointstore.Receipt{Version: 1, ID: publication.ID, ManifestSHA256: digestPayload([]byte("not-committed"))}
	if _, err = target.client.CheckpointInfo(context.Background(), partial); err == nil {
		t.Fatal("uncommitted objects appeared restorable")
	}
	if _, err = target.client.RestoreCheckpoint(context.Background(), partial, target.request()); err == nil {
		t.Fatal("partial publication entered native restore")
	}
	receiver.graphMu.Lock()
	if receiver.imports != 0 || receiver.restores != 0 {
		receiver.graphMu.Unlock()
		t.Fatal("partial objects caused receiver native effects")
	}
	receiver.graphMu.Unlock()
	// Local removal cannot revoke the already accepted independent publication,
	// even if no final-manifest acknowledgement was received.
	mustOK(t, source.client.RemoveSnapshot(context.Background(), snapshot.ID))
	mustOK(t, source.client.Remove(context.Background(), instance.ID))
	store.mu.Lock()
	store.failManifest = false
	store.mu.Unlock()
	_, err = source.agent.journal.db.Exec("CREATE TRIGGER publication_commit_fault BEFORE UPDATE ON checkpoint_publications WHEN NEW.phase='done' BEGIN SELECT RAISE(FAIL,'publication journal fault'); END")
	mustOK(t, err)
	confirmed, err := source.client.PublishCheckpoint(context.Background(), snapshot.ID, "same-publication")
	mustOK(t, err)
	if confirmed.ID != publication.ID || confirmed.ManifestSHA256 == "" {
		t.Fatal("confirmed shared commit was downgraded by local projection failure")
	}
	var localPhase string
	mustOK(t, source.agent.journal.db.QueryRow("SELECT phase FROM checkpoint_publications WHERE key='publish:same-publication'").Scan(&localPhase))
	if localPhase != "delivery" {
		t.Fatal("fixture did not isolate local receipt-projection failure")
	}
	if _, err = os.Stat(publication.ArchivePath); err != nil {
		t.Fatal("unacknowledged local projection discarded delivery custody")
	}
	receiverStore, err := checkpointstore.Open(store.config)
	mustOK(t, err)
	destination := t.TempDir()
	mustOK(t, os.Chmod(destination, 0700))
	materialized, err := receiverStore.Materialize(context.Background(), confirmed, destination)
	mustOK(t, err)
	if materialized.Spec.SourceID != instance.ID || materialized.Spec.AccessToken != instance.AccessToken {
		t.Fatal("receiver could not materialize confirmed receipt while source projection pending")
	}
	mustOK(t, materialized.Close())
	_, err = source.agent.journal.db.Exec("DROP TRIGGER publication_commit_fault")
	mustOK(t, err)
	restartCheckpointHarness(t, source, producer)
	receipt, err := source.client.PublishCheckpoint(context.Background(), snapshot.ID, "same-publication")
	mustOK(t, err)
	if receipt != confirmed {
		t.Fatal("confirmed publication replay changed exact receipt")
	}
	producer.graphMu.Lock()
	exports := producer.exports
	producer.graphMu.Unlock()
	store.mu.Lock()
	puts := store.manifestPuts
	store.mu.Unlock()
	if exports != 1 || puts != 1 {
		t.Fatal("publication recovery recaptured/reexported or overwrote final manifest")
	}
	producer.mu.Lock()
	live, starts := len(producer.live), producer.starts
	producer.mu.Unlock()
	if live != 0 || starts != 1 {
		t.Fatal("publication convergence revived the deleted source VM")
	}
	_, err = target.client.CheckpointInfo(context.Background(), receipt)
	mustOK(t, err)
}

func TestLegacyLocalArtifactWithoutCapturedRuntimeCannotBePublished(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	instance, err := source.client.Create(context.Background(), source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(context.Background(), instance.ID, "legacy-capture")
	mustOK(t, err)
	_, err = source.agent.journal.db.Exec("DELETE FROM checkpoint_captures WHERE id=?", snapshot.ID)
	mustOK(t, err)
	path := filepath.Join(source.cfg.StateDir, "outcomes", digestPayload([]byte("capture:legacy-capture"))+".json")
	file, err := os.ReadFile(path)
	mustOK(t, err)
	var envelope witnessEnvelope
	mustOK(t, json.Unmarshal(file, &envelope))
	var witness completionWitness
	mustOK(t, json.Unmarshal(envelope.Payload, &witness))
	witness.Result.CaptureEvidence = nil
	witness.Captured = nil
	witness.Result.CaptureRuntimeRequired = false
	envelope.Payload, _ = json.Marshal(witness)
	envelope.SHA256 = digestPayload(envelope.Payload)
	file, _ = json.Marshal(envelope)
	mustOK(t, os.WriteFile(path, file, 0600))
	_, err = source.client.PublishCheckpoint(context.Background(), snapshot.ID, "must-not-backfill")
	var execution *Error
	if !errors.As(err, &execution) || execution.Code != "checkpoint_runtime_unproven" {
		t.Fatal("old artifact used current source executable to invent capture provenance")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.objects) != 0 {
		t.Fatal("unproven legacy artifact uploaded before provenance refusal")
	}
}

func TestRequiredCaptureRuntimeCannotBecomeSuccessFromCurrentSourceHealth(t *testing.T) {
	store := checkpointS3(t)
	source, producer := checkpointHarness(t, store, "source-node")
	instance, err := source.client.Create(context.Background(), source.request())
	mustOK(t, err)
	producer.graphMu.Lock()
	producer.runtimeUnavailable = true
	producer.graphMu.Unlock()
	snapshot, err := source.client.Capture(context.Background(), instance.ID, "missing-runtime")
	if err == nil || snapshot.ID == "" {
		t.Fatal("required runtime evidence unavailable but capture reported success")
	}
	report, err := source.client.Reconcile(context.Background(), "capture:missing-runtime")
	mustOK(t, err)
	if report.Recovered != 0 || len(report.Unknown) != 1 || report.Unknown[0].Reason != "artifact_proven_captured_runtime_unproven" {
		t.Fatal("current source health invented capture-time runtime evidence")
	}
	if _, err = source.client.Capture(context.Background(), instance.ID, "missing-runtime"); err == nil {
		t.Fatal("same unproved capture replayed as success")
	}
	_, err = source.client.PublishCheckpoint(context.Background(), snapshot.ID, "unproven")
	var execution *Error
	if !errors.As(err, &execution) || execution.Code != "checkpoint_runtime_unproven" {
		t.Fatal("unproved runtime reached durable shared publication")
	}
	mustOK(t, source.client.RemoveSnapshot(context.Background(), snapshot.ID))
	mustOK(t, source.client.Remove(context.Background(), instance.ID))
}

func TestCaptureCompletionWitnessRetainsFullPrivateForkAndExactRuntime(t *testing.T) {
	store := checkpointS3(t)
	source, producer := checkpointHarness(t, store, "source-node")
	instance, err := source.client.Create(context.Background(), source.request())
	mustOK(t, err)
	faultCompletion(t, source)
	snapshot, err := source.client.Capture(context.Background(), instance.ID, "saved-private-capture")
	if err == nil || snapshot.ID == "" {
		t.Fatal("capture completion fault hidden")
	}
	witness, err := source.agent.readCompletion("capture:saved-private-capture")
	mustOK(t, err)
	if witness.Captured == nil || witness.Captured.Spec.AccessToken != instance.AccessToken || witness.Captured.Spec.Origin != instance.Owner || witness.Captured.Spec.EnvVars["PRIVATE_VALUE"] != instance.EnvVars["PRIVATE_VALUE"] || witness.Captured.Evidence.NativeID == "" || witness.Captured.Spec.Runtime.EnvdSHA256 == "" {
		t.Fatal("canonical witness omitted captured private fork/runtime/native identity")
	}
	clearCompletionFault(t, source)
	restartCheckpointHarness(t, source, producer)
	replayed, err := source.client.Capture(context.Background(), instance.ID, "saved-private-capture")
	mustOK(t, err)
	if replayed.ID != snapshot.ID || !replayed.CreatedAt.Equal(witness.ReadyAt) {
		t.Fatal("capture recovery changed accepted identity or canonical completion")
	}
	record, err := source.agent.capturedCheckpoint(snapshot.ID)
	mustOK(t, err)
	if record.Evidence != witness.Captured.Evidence {
		t.Fatal("journal runtime differs from canonical witness")
	}
	producer.mu.Lock()
	captures := producer.captures
	producer.mu.Unlock()
	if captures != 1 {
		t.Fatal("saved capture completion reran native capture")
	}
	_, err = source.client.PublishCheckpoint(context.Background(), snapshot.ID, "saved-proof-publication")
	mustOK(t, err)
	mustOK(t, source.client.Remove(context.Background(), instance.ID))
}

func TestCanceledCheckpointTargetNeverExecutesVMLateImportRetainsOwnedGraph(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	_, _, receipt := capturePublished(t, source)
	receiver.graphMu.Lock()
	receiver.lostImportACK = true
	receiver.graphMu.Unlock()
	request := target.request()
	_, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	if err == nil {
		t.Fatal("lost native import acknowledgement hidden")
	}
	mustOK(t, target.client.Remove(context.Background(), request.ID))
	target.agent.mu.Lock()
	retained := target.agent.snapshotCount
	target.agent.mu.Unlock()
	if retained != 1 {
		t.Fatal("cancel prematurely freed imported graph responsibility")
	}
	report, err := target.client.Reconcile(context.Background(), "checkpointRestore:"+request.ID)
	mustOK(t, err)
	if report.Artifacts != 1 {
		t.Fatal("same accepted graph was not read-only reconciled")
	}
	if _, err = target.client.RestoreCheckpoint(context.Background(), receipt, request); err == nil {
		t.Fatal("target tombstone lost to late import proof")
	}
	receiver.graphMu.Lock()
	imports, restores := receiver.imports, receiver.restores
	receiver.graphMu.Unlock()
	if imports != 1 || restores != 0 {
		t.Fatal("cancellation triggered native import replay or new VM")
	}
	var artifactID string
	mustOK(t, target.agent.journal.db.QueryRow("SELECT id FROM checkpoint_imports WHERE target_sid=?", request.ID).Scan(&artifactID))
	mustOK(t, target.client.RemoveSnapshot(context.Background(), artifactID))
	target.agent.mu.Lock()
	retained = target.agent.snapshotCount
	target.agent.mu.Unlock()
	if retained != 0 {
		t.Fatal("proved normal graph absence did not release local admission")
	}
	_, err = target.client.CheckpointInfo(context.Background(), receipt)
	mustOK(t, err)
}

func TestCapturedCheckpointStorageModeChangeIsRejected(t *testing.T) {
	store := checkpointS3(t)
	h, model := checkpointHarness(t, store, "source-node")
	ctx := context.Background()
	source, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	snapshot, err := h.client.Capture(ctx, source.ID, "immutable-storage-capture")
	mustOK(t, err)
	record, err := h.agent.capturedCheckpoint(snapshot.ID)
	mustOK(t, err)
	// Both selections are independently valid, but explicit binding is not the
	// legacy absent representation accepted and frozen into this artifact.
	record.Spec.StorageMode = "binding"
	encoded, err := json.Marshal(record)
	mustOK(t, err)
	_, err = h.agent.journal.db.Exec("UPDATE checkpoint_captures SET payload=? WHERE id=?", encoded, snapshot.ID)
	mustOK(t, err)
	if _, err = h.client.PublishCheckpoint(ctx, snapshot.ID, "changed-storage-publication"); !NotAccepted(err) {
		t.Fatal("publication accepted a changed captured storage mode")
	}
	restartCheckpointHarness(t, h, model)
	_, err = h.client.Snapshot(ctx, snapshot.ID)
	requirePending(t, err)
	mustOK(t, h.client.Remove(ctx, source.ID))
	var bindingBefore, forkBefore []byte
	var phaseBefore string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=? AND kind='snapshot'", snapshot.ID).Scan(&bindingBefore, &phaseBefore))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshot.ID).Scan(&forkBefore))
	h.agent.mu.Lock()
	reservedBefore := h.agent.snapshotCount
	h.agent.mu.Unlock()
	err = h.client.RemoveSnapshot(ctx, snapshot.ID)
	requirePending(t, err)
	var retainedCapture, retainedBinding, retainedFork []byte
	var retainedPhase string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_captures WHERE id=?", snapshot.ID).Scan(&retainedCapture))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=? AND kind='snapshot'", snapshot.ID).Scan(&retainedBinding, &retainedPhase))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshot.ID).Scan(&retainedFork))
	h.agent.mu.Lock()
	reservedAfter := h.agent.snapshotCount
	h.agent.mu.Unlock()
	if !bytes.Equal(retainedCapture, encoded) || !bytes.Equal(retainedBinding, bindingBefore) || !bytes.Equal(retainedFork, forkBefore) || retainedPhase != phaseBefore || reservedBefore != 1 || reservedAfter != reservedBefore {
		t.Fatal("unproven removal rewrote or released retained corrupt artifact authority")
	}
	mustOK(t, model.stateEngine.ProveSnapshot(ctx, snapshot))
}

type interruptedCheckpointExporter struct {
	checkpointBackend
	path        string
	interrupted bool
}

func (e *interruptedCheckpointExporter) ExportCheckpoint(ctx context.Context, snapshot core.Snapshot, evidence worker.CheckpointCapture, path string) error {
	e.path = path
	if !e.interrupted {
		e.interrupted = true
		if err := os.WriteFile(path+".partial", []byte("{\"Source\":"), 0600); err != nil {
			return err
		}
		return errors.New("simulated export process interruption")
	}
	return e.checkpointBackend.ExportCheckpoint(ctx, snapshot, evidence, path)
}

func TestCheckpointPublicationRetriesInterruptedExportWithoutPublishingPartial(t *testing.T) {
	store := checkpointS3(t)
	source, producer := checkpointHarness(t, store, "source-node")
	ctx := context.Background()
	instance, err := source.client.Create(ctx, source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(ctx, instance.ID, "interrupted-export-capture")
	mustOK(t, err)
	backend := &interruptedCheckpointExporter{checkpointBackend: producer}
	q := command{Operation: "checkpointPublish", ID: snapshot.ID, Key: "publish:interrupted-export"}
	first := source.agent.publishCheckpoint(ctx, q, backend)
	if !first.Pending || first.Checkpoint != nil {
		t.Fatalf("interrupted export reported publication: %+v", first)
	}
	if _, err = os.Lstat(backend.path); !os.IsNotExist(err) {
		t.Fatal("interrupted export exposed final archive path")
	}
	store.mu.Lock()
	objects := len(store.objects)
	store.mu.Unlock()
	if objects != 0 {
		t.Fatal("partial export reached shared storage")
	}
	retried := source.agent.publishCheckpoint(ctx, q, backend)
	if retried.Pending || retried.Checkpoint == nil || retried.Checkpoint.Version != 1 {
		t.Fatalf("retry did not re-export and commit: %+v", retried)
	}
	producer.graphMu.Lock()
	exports := producer.exports
	producer.graphMu.Unlock()
	if exports != 1 {
		t.Fatalf("retry completed %d exports, want one", exports)
	}
	descriptor, err := source.client.CheckpointInfo(ctx, *retried.Checkpoint)
	mustOK(t, err)
	var body []byte
	store.mu.Lock()
	for _, candidate := range store.objects {
		if digestPayload(candidate) == descriptor.ArchiveSHA256 {
			body = append([]byte(nil), candidate...)
			break
		}
	}
	store.mu.Unlock()
	var archive checkpointModelArchive
	if json.Unmarshal(body, &archive) != nil || archive.Evidence.Reference != snapshot.EngineRef || descriptor.ArchiveSHA256 != digestPayload(body) {
		t.Fatal("retry published truncated bytes or a different capture")
	}
	replayed := source.agent.publishCheckpoint(ctx, q, backend)
	if replayed.Checkpoint == nil || *replayed.Checkpoint != *retried.Checkpoint {
		t.Fatal("completed publication did not replay the same receipt")
	}
}
