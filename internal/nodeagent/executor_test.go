package nodeagent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testtemplate"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestExecutorCreateForwardsAdmissionAndCompletionSQLiteTrace(t *testing.T) {
	h := batchHarness(t, 4, 8)
	q := h.request()
	q.OperationID = q.ID
	trace := phasetrace.NewRecorder("create", 16)
	ctx := phasetrace.WithRecorder(t.Context(), trace)
	original, err := h.client.Create(ctx, q)
	mustOK(t, err)

	breakdown := trace.Breakdown()
	for _, phase := range []string{"queue", "tx", "commit"} {
		if _, ok := breakdown["node/sqlite/"+phase]; !ok {
			t.Errorf("missing SQLite %s in create response: %v", phase, breakdown)
		}
	}
	if breakdown["count/sqlite/batches"] != 2 || breakdown["count/sqlite/batch_ops"] < 2 {
		t.Fatalf("durable admission and completion were not both traced: %v", breakdown)
	}

	replayed, err := h.client.Create(t.Context(), q)
	mustOK(t, err)
	if original.ID != q.ID || replayed.AccessToken != original.AccessToken || !replayed.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatalf("create replay changed the accepted binding: original %q, replayed %q", original.ID, replayed.ID)
	}
	var starts int
	h.engine.mu.Lock()
	starts = h.engine.starts
	h.engine.mu.Unlock()
	if starts != 1 {
		t.Fatalf("create replay dispatched %d native starts", starts)
	}
}

func TestLostTemplateCheckpointRetirementRequiresCaptureAuthority(t *testing.T) {
	ctx := t.Context()
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 41500, 41512)
	h.cfg.TemplateStore = &templatebuild.StoreConfig{LocalDir: filepath.Join(t.TempDir(), "shared")}
	h.cfg.Worker.CPUCount, h.cfg.Worker.MemoryMB, h.cfg.Worker.DiskSizeMB = 2, 128, 1
	h.engine.cfg = h.cfg.Worker
	store, err := templatebuild.OpenStore(*h.cfg.TemplateStore)
	mustOK(t, err)
	model := newCheckpointModel(h.engine)
	start := func() {
		t.Helper()
		registry := testtemplate.New(h.cfg.Worker.Home, resources)
		svc, err := NewLocal(h.cfg, &onlineCheckpointEngine{model, registry}, resources)
		mustOK(t, err)
		h.agent = svc.(*Agent)
	}
	start()
	f := templateSyncFixture{harness: h, store: store}
	req := f.publish(t, "online", "first")
	_, err = h.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	create := h.request()
	create.TemplateID = req.TemplateID
	source, err := h.agent.Create(ctx, create)
	mustOK(t, err)
	snap, err := h.agent.Capture(ctx, source.ID, "retained")
	mustOK(t, err)
	mustOK(t, h.agent.Remove(ctx, source.ID))
	capture, err := h.agent.capturedCheckpoint(snap.ID)
	mustOK(t, err)
	dir := filepath.Join(h.cfg.Worker.Home, "snapshots", "template-"+req.ManifestSHA256)
	h.stop()
	mustOK(t, os.RemoveAll(dir))
	start()
	_, err = h.agent.Snapshot(ctx, snap.ID)
	requirePending(t, err)

	setCapture := func(record capturedCheckpoint) {
		t.Helper()
		_, err := h.agent.journal.db.Exec("UPDATE checkpoint_captures SET payload=? WHERE id=?", fixtureJSON(t, record), snap.ID)
		mustOK(t, err)
	}
	for _, change := range []func(*capturedCheckpoint){
		func(c *capturedCheckpoint) { c.Spec.StorageMode = "binding" },
		func(c *capturedCheckpoint) { c.Spec.TemplateID = "other" },
		func(c *capturedCheckpoint) { c.Evidence.NativeID = "foreign" },
	} {
		changed := capture
		change(&changed)
		setCapture(changed)
		// A failed reproof needs only committed evidence, not the writer.
		writer, err := h.agent.journal.db.Conn(ctx)
		mustOK(t, err)
		done := make(chan error, 1)
		go func() { done <- h.agent.RemoveSnapshot(ctx, snap.ID) }()
		select {
		case err := <-done:
			mustOK(t, writer.Close())
			requirePending(t, err)
		case <-time.After(time.Second):
			writer.Close()
			t.Fatal("lost-template proof blocked on the journal writer")
		}
		mustOK(t, model.ProveCheckpointCapture(ctx, snap, capture.Evidence))
		_, phase, err := h.agent.journal.snapshot(snap.ID)
		mustOK(t, err)
		if phase != "unknown" {
			t.Fatalf("corrupt capture advanced to %q", phase)
		}
	}
	setCapture(capture)
	requireTemplateCode(t, h.agent.RemoveTemplate(ctx, req.TemplateID), "template_in_use")
	mustOK(t, h.agent.RemoveSnapshot(ctx, snap.ID))
	mustOK(t, h.agent.RemoveTemplate(ctx, req.TemplateID))
	if err := model.ProveSnapshot(ctx, snap); err == nil {
		t.Fatal("intact lost-template capture was not retired")
	}
}
