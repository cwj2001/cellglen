package nodeagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type onlineCheckpointEngine struct {
	*checkpointModel
	worker.DynamicTemplateEngine
}

func (e *onlineCheckpointEngine) CheckpointCompatible(checkpointstore.RuntimeIdentity) error {
	return errors.New("unscoped runtime lookup cannot select this template")
}

func (e *onlineCheckpointEngine) TemplateCheckpointCompatible(id string, runtime checkpointstore.RuntimeIdentity) error {
	registry := e.DynamicTemplateEngine.(*templateSyncTestEngine)
	registry.mu.Lock()
	meta, ok := registry.installed[id]
	registry.mu.Unlock()
	if !ok || meta.Profile.CPUCount != runtime.CPUCount || meta.Profile.MemoryMB != runtime.MemoryMB || meta.Profile.DiskSizeMB != runtime.DiskSizeMB {
		return errors.New("not the installed dynamic runtime")
	}
	return e.checkpointModel.CheckpointCompatible(runtime)
}

func (e *onlineCheckpointEngine) PrepareCheckpointArchive(context.Context, *os.File, string, worker.CheckpointCapture, int64) error {
	return errors.New("publication must select the captured template")
}

func (e *onlineCheckpointEngine) PrepareTemplateCheckpointArchive(ctx context.Context, id string, file *os.File, path string, capture worker.CheckpointCapture, limit int64) error {
	if err := e.TemplateCheckpointCompatible(id, capture.Runtime); err != nil {
		return err
	}
	return e.checkpointModel.PrepareCheckpointArchive(ctx, file, path, capture, limit)
}

func (e *onlineCheckpointEngine) InspectTemplateCheckpointArchive(ctx context.Context, id string, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	if err := e.TemplateCheckpointCompatible(id, runtime); err != nil {
		return worker.CheckpointGraph{}, err
	}
	return e.checkpointModel.InspectCheckpointArchive(ctx, reader, runtime)
}

func TestTemplateCheckpointPublicationAndImport(t *testing.T) {
	ctx := t.Context()
	shared := checkpointS3(t)
	bundles := templatebuild.StoreConfig{LocalDir: filepath.Join(t.TempDir(), "bundles")}
	store, err := templatebuild.OpenStore(bundles)
	mustOK(t, err)
	start := func(id string) templateSyncFixture {
		r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
		mustOK(t, err)
		t.Cleanup(func() { r.Close() })
		h := newHarnessConfig(t, r, 20100, 20120)
		h.cfg.ID, h.cfg.CheckpointStore, h.cfg.TemplateStore = id, &shared.config, &bundles
		h.cfg.Worker.CPUCount, h.cfg.Worker.MemoryMB, h.cfg.Worker.DiskSizeMB = 2, 128, 1
		h.engine.cfg = h.cfg.Worker
		model := newCheckpointModel(h.engine)
		model.poolUUID = r.Identity()
		registry := &templateSyncTestEngine{stateEngine: h.engine, defaultID: h.cfg.TemplateID, installed: make(map[string]worker.TemplateMetadata)}
		service, err := NewLocal(h.cfg, &onlineCheckpointEngine{model, registry}, r)
		mustOK(t, err)
		h.agent = service.(*Agent)
		return templateSyncFixture{harness: h, service: service, store: store}
	}
	source, target := start("source"), start("target")
	req := source.publish(t, "online", "build-1")
	for _, node := range []templateSyncFixture{source, target} {
		_, err = node.agent.SyncTemplate(ctx, req)
		mustOK(t, err)
	}
	create := source.request()
	create.TemplateID = req.TemplateID
	original, err := source.agent.Create(ctx, create)
	mustOK(t, err)
	snap, err := source.agent.Capture(ctx, original.ID, "capture")
	mustOK(t, err)
	receipt, err := source.agent.PublishCheckpoint(ctx, snap.ID, "publish")
	mustOK(t, err)
	desc, err := target.agent.CheckpointInfo(ctx, receipt)
	mustOK(t, err)
	if desc.TemplateID != req.TemplateID {
		t.Fatalf("published template = %q", desc.TemplateID)
	}
	mustOK(t, source.agent.Remove(ctx, original.ID))
	mustOK(t, source.agent.RemoveSnapshot(ctx, snap.ID))
	source.stop()
	_, err = target.agent.RestoreCheckpoint(ctx, receipt, target.request())
	requireTemplateCode(t, err, "checkpoint_incompatible")
	request := target.request()
	request.TemplateID = req.TemplateID
	restored, err := target.agent.RestoreCheckpoint(ctx, receipt, request)
	mustOK(t, err)
	if restored.TemplateID != req.TemplateID || restored.AccessToken == original.AccessToken || restored.Owner == original.Owner {
		t.Fatal("import lost template or reused the original instance")
	}
	mustOK(t, target.agent.Remove(ctx, restored.ID))
}
