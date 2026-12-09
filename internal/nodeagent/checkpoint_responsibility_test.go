package nodeagent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestAcceptedUnknownPublicationBlocksAdministrativeQuiescenceAfterLocalDeletion(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	instance, err := source.client.Create(context.Background(), source.request())
	mustOK(t, err)
	snapshot, err := source.client.Capture(context.Background(), instance.ID, "quiescence-capture")
	mustOK(t, err)
	store.mu.Lock()
	store.failManifest = true
	store.mu.Unlock()
	if _, err = source.client.PublishCheckpoint(context.Background(), snapshot.ID, "retained-publication"); err == nil {
		t.Fatal("unconfirmed publication reported success")
	}
	mustOK(t, source.client.RemoveSnapshot(context.Background(), snapshot.ID))
	mustOK(t, source.client.Remove(context.Background(), instance.ID))
	proof, err := ProveQuiescent(context.Background(), source.client)
	mustOK(t, err)
	if proof.Quiescent {
		t.Fatal("accepted UNKNOWN delivery custody was invisible to profile retirement")
	}
	store.mu.Lock()
	store.failManifest = false
	store.mu.Unlock()
	_, err = source.client.PublishCheckpoint(context.Background(), snapshot.ID, "retained-publication")
	mustOK(t, err)
	proof, err = ProveQuiescent(context.Background(), source.client)
	mustOK(t, err)
	if !proof.Quiescent {
		t.Fatal("fully reconciled publication and absent local/native state remained administratively active")
	}
}
func TestTwoRetainedCapturesNormalizeParentAliasAndCleanOwnedGraphWithNativeHeadRules(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	instance, err := source.client.Create(context.Background(), source.request())
	mustOK(t, err)
	first, err := source.client.Capture(context.Background(), instance.ID, "first-retained")
	mustOK(t, err)
	second, err := source.client.Capture(context.Background(), instance.ID, "second-retained")
	mustOK(t, err)
	receipt, err := source.client.PublishCheckpoint(context.Background(), second.ID, "retained-lineage")
	mustOK(t, err)
	if _, err = source.client.Snapshot(context.Background(), first.ID); err != nil {
		t.Fatal("producer omitted or deleted retained parent to avoid alias collision")
	}
	request := target.request()
	restored, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	var encoded []byte
	mustOK(t, target.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_imports WHERE target_sid=?", request.ID).Scan(&encoded))
	var record checkpointImport
	mustOK(t, json.Unmarshal(encoded, &record))
	if len(record.Graph.Members) != 3 {
		t.Fatal("retained capture parent closure was narrowed")
	}
	names := make(map[string]bool)
	for _, member := range record.Graph.Members {
		if names[member.Name] {
			t.Fatal("duplicate alias survived committed producer preparation")
		}
		names[member.Name] = true
		if member.ID != record.Graph.HeadID && member.Name != "ancestor-"+member.ID {
			t.Fatal("receiver did not retain exact deterministic parent alias")
		}
	}
	mustOK(t, target.client.Remove(context.Background(), restored.ID))
	receiver.graphMu.Lock()
	receiver.partialRemove = true
	receiver.graphMu.Unlock()
	if err = target.client.RemoveSnapshot(context.Background(), record.ID); err == nil {
		t.Fatal("lost partial graph deletion acknowledgement released custody")
	}
	target.agent.mu.Lock()
	retained := target.agent.snapshotCount
	target.agent.mu.Unlock()
	if retained != 1 {
		t.Fatal("partial graph deletion freed artifact admission")
	}
	mustOK(t, target.client.RemoveSnapshot(context.Background(), record.ID))
	receiver.graphMu.Lock()
	remaining := len(receiver.groups[record.ID])
	receiver.graphMu.Unlock()
	if remaining != 0 {
		t.Fatal("native HEAD/dependency guards prevented owned parent cleanup")
	}
	_, err = target.client.CheckpointInfo(context.Background(), receipt)
	mustOK(t, err)
	mustOK(t, source.client.Remove(context.Background(), instance.ID))
}
