package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The worker package exercises Firecracker's allocator and backing ownership.
// This adapter connects a disk cache to the real agent, journal, template store
// and checkpoint service without requiring the host jail authority or a VM.
type residencyTestCache struct {
	home      string
	resources *worker.NodeResources
	mu        sync.Mutex
	seq       int
	aliases   map[string]string
	entries   map[string]*residencyTestEntry
	onStage   func(string)
	onRelease func(string)
}

type residencyTestEntry struct {
	bytes     int64
	pins      int
	seq       int
	plan      *imagespec.RuntimePlan
	manifest  fctemplate.Manifest
	preparing chan struct{}
}

func (e *residencyTestCache) path(id string) string {
	return filepath.Join(e.home, "snapshots", "template-"+id)
}

func (e *residencyTestCache) TemplateBundleResident(id string) bool {
	_, err := os.Stat(e.path(id))
	return err == nil
}

func (e *residencyTestCache) PrepareTemplateBundle(ctx context.Context, s worker.TemplateBundleSource, limit int64, unpack func(context.Context, string) error) (worker.PreparedTemplateBundle, error) {
	for {
		e.mu.Lock()
		entry := e.entries[s.ManifestSHA256]
		if entry != nil && entry.preparing != nil {
			done := entry.preparing
			e.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if entry == nil {
			size := worker.TemplateBundleCacheBytes(s.Files)
			if limit > 0 && size+e.cacheBytesLocked() > limit {
				e.mu.Unlock()
				return nil, errors.Join(worker.ErrTemplateBundleCacheAdmission, worker.ErrResourceUnavailable)
			}
			entry = &residencyTestEntry{bytes: size, preparing: make(chan struct{}), pins: 1}
			e.entries[s.ManifestSHA256] = entry
			e.mu.Unlock()
			err := e.materialize(ctx, s, entry, unpack)
			e.mu.Lock()
			close(entry.preparing)
			entry.preparing = nil
			if err != nil {
				delete(e.entries, s.ManifestSHA256)
				e.mu.Unlock()
				if errors.Is(err, worker.ErrResourceUnavailable) {
					err = errors.Join(worker.ErrTemplateBundleCacheAdmission, err)
				}
				return nil, err
			}
			entry.pins--
		}
		e.seq++
		entry.seq = e.seq
		entry.pins++
		meta := worker.TemplateMetadata{ID: s.ID, ManifestSHA256: s.ManifestSHA256, Profile: s.Profile, Manifest: entry.manifest, Launch: entry.plan}
		e.mu.Unlock()
		return &residencyPreparedBundle{cache: e, meta: meta}, nil
	}
}

func (e *residencyTestCache) materialize(ctx context.Context, s worker.TemplateBundleSource, entry *residencyTestEntry, unpack func(context.Context, string) error) error {
	path := e.path(s.ManifestSHA256)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if unpack == nil && s.LegacyDir == "" {
			return worker.ErrTemplateBundleNotResident
		}
		if err := e.install(ctx, s, entry.bytes, unpack); err != nil {
			return err
		}
	}
	m, err := fctemplate.Read(path)
	if err != nil {
		return err
	}
	entry.manifest = m
	if raw, err := os.ReadFile(filepath.Join(path, "manifest.json")); err == nil {
		var manifest imagespec.Manifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return err
		}
		entry.plan = manifest.Launch
	}
	return nil
}

type residencyPreparedBundle struct {
	cache *residencyTestCache
	meta  worker.TemplateMetadata
}

func (p *residencyPreparedBundle) Metadata() worker.TemplateMetadata { return p.meta }

func (p *residencyPreparedBundle) StagePublication() (worker.TemplateAliasUpdate, error) {
	if p.cache.onStage != nil {
		p.cache.onStage(p.meta.ManifestSHA256)
	}
	return p.cache.stageAlias(p.meta.ID, p.meta.ManifestSHA256), nil
}

func (p *residencyPreparedBundle) Release() {
	if p.cache.onRelease != nil {
		p.cache.onRelease(p.meta.ManifestSHA256)
	}
	p.cache.unpin(p.meta.ManifestSHA256)
}

func (e *residencyTestCache) install(ctx context.Context, s worker.TemplateBundleSource, bytes int64, unpack func(context.Context, string) error) error {
	claim, err := e.resources.ReserveCache(ctx, "template:"+s.ManifestSHA256, worker.DiskCacheTemplate, e.home, bytes, worker.DefaultTemplateCacheHostInodes)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = claim.Release()
		}
	}()
	parent := filepath.Dir(e.path(s.ManifestSHA256))
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(parent, ".stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if unpack != nil {
		err = unpack(ctx, dir)
	} else {
		err = os.CopyFS(dir, os.DirFS(s.LegacyDir))
	}
	if err == nil {
		err = os.Rename(dir, e.path(s.ManifestSHA256))
	}
	if err == nil {
		err = claim.Commit(0, int64(len(s.Files)+1))
	}
	committed = err == nil
	return err
}

func (e *residencyTestCache) InstallTemplateBundle(ctx context.Context, s worker.TemplateBundleSource, unpack func(context.Context, string) error) (worker.TemplateMetadata, error) {
	prepared, err := e.PrepareTemplateBundle(ctx, s, 0, unpack)
	if err != nil {
		return worker.TemplateMetadata{}, err
	}
	defer prepared.Release()
	if cleanup := e.stageAlias(s.ID, s.ManifestSHA256)(true); cleanup != nil {
		cleanup()
	}
	return prepared.Metadata(), nil
}

func (e *residencyTestCache) RegisterTemplate(context.Context, worker.TemplateConfig) (worker.TemplateMetadata, error) {
	return worker.TemplateMetadata{}, errors.ErrUnsupported // The single-copy boundary must never use legacy registration.
}

func (e *residencyTestCache) UnregisterTemplate(id string) error {
	update, err := e.StageTemplateWithdrawal(id)
	if err != nil {
		return err
	}
	if cleanup := update(true); cleanup != nil {
		cleanup()
	}
	return nil
}

func (e *residencyTestCache) StageTemplateWithdrawal(id string) (worker.TemplateAliasUpdate, error) {
	return e.stageAlias(id, ""), nil
}

func (e *residencyTestCache) stageAlias(id, identity string) worker.TemplateAliasUpdate {
	return func(committed bool) func() {
		if !committed {
			return nil
		}
		e.mu.Lock()
		old := e.aliases[id]
		if identity == "" {
			delete(e.aliases, id)
		} else {
			e.aliases[id] = identity
		}
		e.mu.Unlock()
		if old == "" || old == identity {
			return nil
		}
		return func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			_ = e.reclaimUnreferenced(old)
		}
	}
}

func (e *residencyTestCache) unpin(identity string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.entries[identity].pins--
	_ = e.reclaimUnreferenced(identity)
}

func (e *residencyTestCache) reclaimUnreferenced(identity string) error {
	if entry := e.entries[identity]; entry == nil || entry.pins != 0 {
		return nil
	}
	for _, other := range e.aliases {
		if other == identity {
			return nil
		}
	}
	if err := os.RemoveAll(e.path(identity)); err != nil {
		return err
	}
	delete(e.entries, identity)
	return e.resources.ConfirmCacheAbsent("template:"+identity, e.home)
}

func (e *residencyTestCache) AcquireTemplatePin(id string) (worker.TemplateMetadata, func(), bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	identity, ok := e.aliases[id]
	if !ok {
		return worker.TemplateMetadata{}, nil, false
	}
	entry := e.entries[identity]
	m := entry.manifest
	e.seq++
	entry.seq = e.seq
	entry.pins++
	meta := worker.TemplateMetadata{ID: id, ManifestSHA256: identity, Profile: imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}, Manifest: m, Launch: entry.plan}
	return meta, func() { e.unpin(identity) }, true
}

func (e *residencyTestCache) cacheBytesLocked() int64 {
	var bytes int64
	for _, x := range e.entries {
		bytes += x.bytes
	}
	return bytes
}

func (e *residencyTestCache) EvictIdleTemplatesForBundle(s worker.TemplateBundleSource, max int64, allowed func([]string) bool) (ids []string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	bytes := e.cacheBytesLocked()
	needed := worker.TemplateBundleCacheBytes(s.Files)
	if entry := e.entries[s.ManifestSHA256]; entry != nil {
		needed -= entry.bytes
	}
	for max > 0 && needed+bytes > max {
		var oldest int
		var victim string
		var aliases []string
		for identity, x := range e.entries {
			if identity == s.ManifestSHA256 || x.pins != 0 || victim != "" && x.seq >= oldest {
				continue
			}
			var candidates []string
			for id, other := range e.aliases {
				if other == identity {
					candidates = append(candidates, id)
				}
			}
			if allowed(candidates) {
				victim, oldest, aliases = identity, x.seq, candidates
			}
		}
		if victim == "" {
			return ids, worker.ErrResourceUnavailable
		}
		size := e.entries[victim].bytes
		for _, id := range aliases {
			delete(e.aliases, id)
		}
		if err := e.reclaimUnreferenced(victim); err != nil {
			return ids, err
		}
		ids, bytes = append(ids, aliases...), bytes-size
	}
	return ids, nil
}

type residencyTestEngine struct {
	*remoteSuspensionEngine
	*residencyTestCache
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
	cache := &residencyTestCache{home: f.cfg.Worker.Home, resources: f.resources, aliases: make(map[string]string), entries: make(map[string]*residencyTestEntry)}
	engine := &residencyTestEngine{remoteSuspensionEngine: native, residencyTestCache: cache, defaultID: f.cfg.TemplateID}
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
	_, err = f.agent.SyncTemplate(ctx, legacy)
	mustOK(t, err)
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
