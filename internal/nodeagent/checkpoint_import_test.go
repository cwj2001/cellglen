package nodeagent

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
)

func TestCheckpointReplayOnlyRequiresAcceptedImport(t *testing.T) {
	ctx := t.Context()
	store := &nodeCheckpointS3{objects: make(map[string][]byte)}
	var requests atomic.Int32
	store.config = checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		store.mu.Lock()
		defer store.mu.Unlock()
		checkpointtest.ServeObjects(w, r, store.objects)
	}))
	source, _ := checkpointHarness(t, store, "source")
	target, model := checkpointHarness(t, store, "receiver")
	_, _, receipt := capturePublished(t, source)
	request := target.request()
	request.OperationID = "saved-operation"
	db := target.agent.journal.db
	// Lose the first attempt before the admission transaction can commit.
	_, err := db.Exec(`CREATE TRIGGER refuse_import BEFORE INSERT ON checkpoint_imports
		BEGIN SELECT RAISE(ABORT, 'admission unavailable'); END`)
	mustOK(t, err)
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	requirePending(t, err)
	_, err = db.Exec("DROP TRIGGER refuse_import")
	mustOK(t, err)

	replay := request
	replay.CheckpointAdmission = CheckpointReplayOnly
	before := requests.Load()
	_, err = target.client.RestoreCheckpoint(ctx, receipt, replay)
	requireTemplateCode(t, err, "not_accepted")
	if !NotAccepted(err) || requests.Load() != before {
		t.Fatal("replay without admission inspected or downloaded the checkpoint")
	}
	var imports, bindings int
	mustOK(t, db.QueryRow("SELECT (SELECT count(*) FROM checkpoint_imports), (SELECT count(*) FROM bindings)").Scan(&imports, &bindings))
	model.graphMu.Lock()
	attempts, restores := model.importAttempts, model.restores
	model.graphMu.Unlock()
	if imports != 0 || bindings != 0 || attempts != 0 || restores != 0 {
		t.Fatal("replay-only restore admitted an import or started native work")
	}
	artifactID, err := core.ExecutionIDForOperation(target.agent.routeTag, true, "checkpoint-import:"+request.OperationID)
	mustOK(t, err)
	target.agent.mu.Lock()
	target.agent.ambiguousAdmissions[artifactID] = true
	target.agent.mu.Unlock()
	_, err = target.client.RestoreCheckpoint(ctx, receipt, replay)
	requirePending(t, err)
	target.agent.mu.Lock()
	delete(target.agent.ambiguousAdmissions, artifactID)
	target.agent.mu.Unlock()
	if requests.Load() != before {
		t.Fatal("uncertain admission restarted the download")
	}

	// Once permitted, the same request may be accepted. Lose the native ACK
	// and finish the accepted import using only the replay permission.
	model.graphMu.Lock()
	model.lostImportACK = true
	model.graphMu.Unlock()
	request.CheckpointAdmission = CheckpointStaticOnly
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	requirePending(t, err)
	restartCheckpointHarness(t, target, model)
	before = requests.Load()
	ready, err := target.client.RestoreCheckpoint(ctx, receipt, replay)
	mustOK(t, err)
	again, err := target.client.RestoreCheckpoint(ctx, receipt, replay)
	mustOK(t, err)
	model.graphMu.Lock()
	attempts, restores = model.importAttempts, model.restores
	model.graphMu.Unlock()
	if ready.ID != request.ID || again.AccessToken != ready.AccessToken || requests.Load() != before || attempts != 1 || restores != 1 {
		t.Fatal("accepted replay lost its identity or repeated native work")
	}
	replay.TimeoutSeconds++
	if _, err := target.client.RestoreCheckpoint(ctx, receipt, replay); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay did not conflict: %v", err)
	}
	mustOK(t, target.client.Remove(ctx, ready.ID))
}
