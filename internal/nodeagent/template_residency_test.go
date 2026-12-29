package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testtemplate"
	"github.com/cwj2001/cellglen/internal/worker"
)

type residencyTestEngine struct {
	*remoteSuspensionEngine
	*testtemplate.Cache
	defaultID string
}

func (e *residencyTestEngine) requireResident(id string) error {
	if id == e.defaultID {
		return nil
	}
	_, release, ok := e.AcquireTemplatePin(id)
	if !ok {
		return errors.New("native operation did not get a resident template")
	}
	release()
	return nil
}

func (e *residencyTestEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	if err := e.requireResident(i.TemplateID); err != nil {
		return core.LifecycleResult{}, err
	}
	return e.stateEngine.Provision(ctx, i, s)
}

func (e *residencyTestEngine) RestoreCheckpoint(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot, runtime checkpointstore.RuntimeIdentity) (core.LifecycleResult, error) {
	if err := e.requireResident(i.TemplateID); err != nil {
		return core.LifecycleResult{}, err
	}
	return e.model.RestoreCheckpoint(ctx, i, s, snap, runtime)
}

func (e *residencyTestEngine) TemplateCheckpointCompatible(id string, runtime checkpointstore.RuntimeIdentity) error {
	if err := e.requireResident(id); err != nil {
		return err
	}
	return e.model.CheckpointCompatible(runtime)
}

func (e *residencyTestEngine) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot, runtime checkpointstore.RuntimeIdentity, intent worker.SuspensionIntent) error {
	if err := e.requireResident(i.TemplateID); err != nil {
		return err
	}
	return e.remoteSuspensionEngine.RestoreSuspendedCheckpoint(ctx, i, s, snap, runtime, intent)
}

func startResidencyTestEngine(t *testing.T, f *templateSyncFixture) *residencyTestEngine {
	t.Helper()
	f.stop()
	f.cfg.Worker.CPUCount, f.cfg.Worker.MemoryMB, f.cfg.Worker.DiskSizeMB = 2, 128, 1
	f.cfg.Worker.OperationTimeoutSeconds = 10
	f.engine.cfg = f.cfg.Worker
	base := &suspensionStateEngine{stateEngine: f.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
	model := newCheckpointModel(f.engine)
	model.poolUUID = f.resources.Identity()
	native := &remoteSuspensionEngine{suspensionStateEngine: base, checkpointBackend: model, model: model, portable: map[string]string{}, restoreIntents: map[string]worker.SuspensionIntent{}}
	engine := &residencyTestEngine{remoteSuspensionEngine: native, Cache: testtemplate.New(f.cfg.Worker.Home, f.resources), defaultID: f.cfg.TemplateID}
	f.service = startRemoteSuspensionHarness(t, f.harness, engine, true)
	return engine
}

func TestSingleCopyTemplateInstallAndLegacyMigration(t *testing.T) {
	ctx := t.Context()
	f := quotaTemplateHarness(t)
	startResidencyTestEngine(t, &f)
	fresh := f.publish(t, "fresh", "fresh")
	_, err := f.agent.SyncTemplate(ctx, fresh)
	mustOK(t, err)
	parent := filepath.Join(f.cfg.Worker.Home, "snapshots")
	entries, err := os.ReadDir(parent)
	mustOK(t, err)
	if _, statErr := os.Stat(f.cfg.TemplateCacheDir); len(entries) != 1 || entries[0].Name() != "template-"+fresh.ManifestSHA256 || !os.IsNotExist(statErr) {
		t.Fatal("new sync did not install exactly one physical directory")
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, fresh.TemplateID))

	f.restart(t, nil)
	legacy := f.publish(t, "legacy", "first")
	f.seedLegacyTemplate(t, legacy)
	if len(f.cacheEntries(t)) != 1 {
		t.Fatal("legacy extraction fixture missing")
	}
	startResidencyTestEngine(t, &f)
	alias := f.publish(t, "second-name", legacy.BuildID)
	if alias.ManifestSHA256 != legacy.ManifestSHA256 {
		t.Fatal("alias fixture has different identity")
	}
	wantKey := "template:" + legacy.ManifestSHA256
	physical := filepath.Join(f.cfg.Worker.Home, "snapshots", "template-"+legacy.ManifestSHA256)
	check := func() {
		t.Helper()
		info, err := f.service.Info(ctx)
		mustOK(t, err)
		if !slices.Contains(info.Heartbeat.ReadyTemplates, legacy.TemplateID) {
			t.Fatal("migrated registration not ready")
		}
		bundle, err := f.store.GetManifest(ctx, legacy.TemplateID, legacy.BuildID)
		mustOK(t, err)
		mustOK(t, validateCachedTemplate(ctx, physical, bundle))
		if len(f.cacheEntries(t)) != 0 {
			t.Fatal("legacy duplicate was not reclaimed")
		}
		keys, err := f.resources.ListCacheKeys(f.cfg.Worker.Home, "template:", templateStageKeyPrefix, legacyTemplateSourcePrefix)
		mustOK(t, err)
		if !slices.Equal(keys, []string{wantKey}) || f.resources.Status().CommittedCacheBytes != worker.TemplateBundleCacheBytes(templateBundleSource(bundle).Files) {
			t.Fatalf("physical identity was not charged once: %v", keys)
		}
	}
	check()
	_, err = f.agent.SyncTemplate(ctx, alias)
	mustOK(t, err)
	startResidencyTestEngine(t, &f)
	check()
	mustOK(t, f.agent.RemoveTemplate(ctx, legacy.TemplateID))
	if !f.agent.templateReady(alias.TemplateID) {
		t.Fatal("removing an alias lost the shared physical cache")
	}
	if _, err := os.Stat(physical); err != nil {
		t.Fatal(err)
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, alias.TemplateID))
	if _, err := os.Stat(physical); !errors.Is(err, os.ErrNotExist) || f.resources.Status().CommittedCacheBytes != 0 {
		t.Fatalf("last removal failed to retire the physical copy: %v", err)
	}
}

type residencyPullCounter struct {
	templatebuild.ArtifactStore
	id      string
	opens   atomic.Int32
	entered chan struct{}
	allow   chan struct{}
}

func (s *residencyPullCounter) OpenBundle(ctx context.Context, id, build string) (io.ReadCloser, templatebuild.BundleManifest, error) {
	if id == s.id && s.opens.Add(1) == 1 && s.entered != nil {
		close(s.entered)
		select {
		case <-s.allow:
		case <-ctx.Done():
			return nil, templatebuild.BundleManifest{}, ctx.Err()
		}
	}
	return s.ArtifactStore.OpenBundle(ctx, id, build)
}

func TestTemplateLRUEvictionAndLazyRestoreWake(t *testing.T) {
	ctx := t.Context()
	shared := checkpointS3(t)
	f := quotaTemplateHarness(t)
	f.cfg.CheckpointStore = &shared.config
	active := f.publish(t, "active", "active")
	local := f.publish(t, "local", "local")
	remote := f.publish(t, "remote", "remote")
	b, err := f.store.GetManifest(ctx, remote.TemplateID, remote.BuildID)
	mustOK(t, err)
	size := worker.TemplateBundleCacheBytes(templateBundleSource(b).Files)
	f.cfg.TemplateCacheMaxBytes = 3*size + 4096
	native := startResidencyTestEngine(t, &f)
	for _, req := range []TemplateSyncRequest{active, local, remote} {
		_, err := f.agent.SyncTemplate(ctx, req)
		mustOK(t, err)
	}
	create := func(req TemplateSyncRequest) core.Instance {
		t.Helper()
		q := f.request()
		q.TemplateID = req.TemplateID
		i, err := f.service.Create(ctx, q)
		mustOK(t, err)
		return i
	}
	live, hibernated := create(active), create(local)
	suspender := f.service.(SuspensionService)
	ended, err := suspender.Suspend(ctx, hibernated.ID, "hibernate", "local")
	mustOK(t, err)
	sameSuspensionIdentity(t, hibernated, ended, "hibernated")
	var sleeps []core.Instance
	var receipt checkpointstore.Receipt
	for range 2 {
		i := create(remote)
		ended, err := suspender.Suspend(ctx, i.ID, "remote", "remote")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, ended, "remote-hibernated")
		sleeps = append(sleeps, i)
		r, err := f.agent.suspension(i.ID)
		mustOK(t, err)
		receipt = r.Remote.Receipt
	}
	var last TemplateSyncRequest
	for index := range 125 { // 128 distinct managed templates, despite three resident slots.
		id := fmt.Sprintf("idle-%03d", index)
		last = f.publish(t, id, id)
		_, err = f.agent.SyncTemplate(ctx, last)
		mustOK(t, err)
	}
	info, err := f.service.Info(ctx)
	mustOK(t, err)
	for _, req := range []TemplateSyncRequest{active, local, last} {
		if !slices.Contains(info.Heartbeat.ReadyTemplates, req.TemplateID) || !native.TemplateBundleResident(req.ManifestSHA256) {
			t.Fatalf("protected or latest template disappeared: %s", req.TemplateID)
		}
	}
	if native.TemplateBundleResident(remote.ManifestSHA256) || slices.Contains(info.Heartbeat.ReadyTemplates, remote.TemplateID) {
		t.Fatal("remote-hibernated bindings incorrectly prevented eviction")
	}
	var raw []byte
	mustOK(t, f.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", templateKey+remote.TemplateID).Scan(&raw))
	var saved templateRegistration
	if !decodeTemplateRegistration(raw, remote.TemplateID, &saved) || !saved.Evicted || !remote.matches(saved.Bundle) {
		t.Fatal("eviction lost the durable generation needed by an independent wake")
	}
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, remote.TemplateID), "template_in_use")

	counter := &residencyPullCounter{ArtifactStore: f.store, id: remote.TemplateID, entered: make(chan struct{}), allow: make(chan struct{})}
	f.agent.templateStore = counter
	type wakeResult struct {
		original, running core.Instance
		err               error
	}
	wake := make(chan wakeResult, len(sleeps))
	resume := func(i core.Instance) {
		running, err := suspender.Resume(ctx, i.ID, "wake")
		wake <- wakeResult{i, running, err}
	}
	go resume(sleeps[0])
	select {
	case <-counter.entered:
	case res := <-wake:
		t.Fatalf("wake did not materialize the evicted template: %v", res.err)
	case <-time.After(5 * time.Second):
		t.Fatal("wake stalled before opening the bundle")
	}
	go resume(sleeps[1])
	// Do not release the stream until both actual Resume callers overlap.
	joined := time.NewTicker(time.Millisecond)
	defer joined.Stop()
	timeout := time.After(5 * time.Second)
	for {
		f.agent.templatePullMu.Lock()
		flight := f.agent.templatePulls[remote]
		bothWaiting := flight != nil && flight.waiters == 2
		f.agent.templatePullMu.Unlock()
		if bothWaiting {
			break
		}
		select {
		case res := <-wake:
			close(counter.allow)
			t.Fatalf("concurrent wake did not join template materialization: %v", res.err)
		case <-timeout:
			close(counter.allow)
			t.Fatal("concurrent wake was blocked before joining template materialization")
		case <-joined.C:
		}
	}
	close(counter.allow)
	for range sleeps {
		res := <-wake
		mustOK(t, res.err)
		sameSuspensionIdentity(t, res.original, res.running, "running")
	}
	if counter.opens.Load() != 1 || native.TemplateBundleResident(last.ManifestSHA256) {
		t.Fatal("wake did not coalesce the pull and reclaim the idle generation")
	}

	target := quotaTemplateHarness(t)
	target.cfg.ID, target.cfg.CheckpointStore, target.cfg.TemplateStore = "target", &shared.config, f.cfg.TemplateStore
	target.cfg.TemplateCacheMaxBytes = size + 4096
	startResidencyTestEngine(t, &target)
	for _, req := range []TemplateSyncRequest{remote, last} {
		_, err = target.agent.SyncTemplate(ctx, req)
		mustOK(t, err)
	}
	q := target.request()
	q.TemplateID, q.TemplateManifestSHA256, q.LazyTemplateSync, q.OperationID = remote.TemplateID, remote.ManifestSHA256, &remote, "import"
	if target.agent.templateReady(q.TemplateID) {
		t.Fatal("target fixture did not evict the imported template")
	}
	restored, err := target.service.RestoreCheckpoint(ctx, receipt, q)
	mustOK(t, err)
	q.LazyTemplateSync = nil
	replayed, err := target.service.RestoreCheckpoint(ctx, receipt, q)
	mustOK(t, err)
	if restored.State != "running" || restored.TemplateID != remote.TemplateID || replayed.ID != restored.ID || restored.Owner == sleeps[1].Owner {
		t.Fatalf("lazy checkpoint import did not preserve restore identity: %+v / %+v", restored, replayed)
	}
	mustOK(t, target.service.Remove(ctx, restored.ID))
	for _, i := range append(sleeps, live, hibernated) {
		mustOK(t, f.service.Remove(ctx, i.ID))
	}
}
