package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testtemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Only recovery uses the old directory-based registration interface.
type legacyTemplateEngine struct {
	*stateEngine
	installed map[string]worker.TemplateMetadata
}

func (e *legacyTemplateEngine) RegisterTemplate(ctx context.Context, spec worker.TemplateConfig) (worker.TemplateMetadata, error) {
	m, err := fctemplate.Read(spec.Dir)
	if err != nil {
		return worker.TemplateMetadata{}, err
	}
	if m.VCPUs != spec.CPUCount || m.MemMiB != spec.MemoryMB || m.DiskSizeMB != spec.DiskSizeMB {
		return worker.TemplateMetadata{}, errors.New("template registration lost geometry")
	}
	identity, err := m.Identity()
	if err != nil {
		return worker.TemplateMetadata{}, err
	}
	meta := worker.TemplateMetadata{ID: spec.ID, ManifestSHA256: identity, Profile: imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}}
	if raw, err := os.ReadFile(filepath.Join(spec.Dir, "manifest.json")); err == nil {
		var app imagespec.Manifest
		if err := json.Unmarshal(raw, &app); err != nil {
			return worker.TemplateMetadata{}, err
		}
		meta.Launch = app.Launch
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return worker.TemplateMetadata{}, err
	}
	e.installed[spec.ID] = meta
	return meta, nil
}

func (e *legacyTemplateEngine) UnregisterTemplate(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.installed[id]; !ok {
		return errors.New("no native template registration")
	}
	delete(e.installed, id)
	return nil
}

type templateSyncTestEngine struct {
	*stateEngine
	*testtemplate.Cache
	defaultID       string
	registerStarted chan struct{}
}

func newSyncTestEngine(h *harness) *templateSyncTestEngine {
	return &templateSyncTestEngine{stateEngine: h.engine, Cache: testtemplate.New(h.cfg.Worker.Home, h.resources), defaultID: h.cfg.TemplateID}
}

func (e *templateSyncTestEngine) PrepareTemplateBundle(ctx context.Context, src worker.TemplateBundleSource, limit int64, unpack func(context.Context, string) error) (worker.PreparedTemplateBundle, error) {
	if e.registerStarted != nil {
		close(e.registerStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return e.Cache.PrepareTemplateBundle(ctx, src, limit, unpack)
}

func (e *templateSyncTestEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if i.TemplateID != e.defaultID {
		meta, release, ok := e.AcquireTemplatePin(i.TemplateID)
		if ok {
			defer release()
		}
		if !ok || i.CPUCount != meta.Profile.CPUCount || i.MemoryMB != meta.Profile.MemoryMB || i.DiskSizeMB != meta.Profile.DiskSizeMB {
			return core.LifecycleResult{}, errors.New("native provision without matching template registration")
		}
	}
	return e.stateEngine.Provision(ctx, i, storage)
}

type templateSyncFixture struct {
	*harness
	service Service
	store   templatebuild.ArtifactStore
}

func newTemplateSyncFixture(t *testing.T, remote bool, wrapStore func(templatebuild.ArtifactStore) templatebuild.ArtifactStore) templateSyncFixture {
	t.Helper()
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 41500, 41512)
	h.cfg.TemplateCacheDir = filepath.Join(t.TempDir(), "cache")
	h.cfg.TemplateStore = &templatebuild.StoreConfig{LocalDir: filepath.Join(t.TempDir(), "shared")}
	store, err := templatebuild.OpenStore(*h.cfg.TemplateStore)
	mustOK(t, err)
	engine := newSyncTestEngine(h)
	if remote {
		h.agent, err = New(h.cfg, engine, resources)
		mustOK(t, err)
		tc, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
		mustOK(t, err)
		h.server = httptest.NewUnstartedServer(h.agent.Handler())
		h.server.TLS = tc
		h.server.StartTLS()
		h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
		mustOK(t, err)
		return templateSyncFixture{harness: h, service: h.client, store: store}
	}
	service, err := NewLocal(h.cfg, engine, resources)
	mustOK(t, err)
	h.agent = service.(*Agent)
	if wrapStore != nil {
		h.agent.templateStore = wrapStore(h.agent.templateStore)
	}
	return templateSyncFixture{harness: h, service: service, store: store}
}

func (f templateSyncFixture) publish(t *testing.T, id, build string) TemplateSyncRequest {
	t.Helper()
	return f.publishSchema(t, id, build, fctemplate.Schema)
}

func (f templateSyncFixture) publishSchema(t *testing.T, id, build, schema string) TemplateSyncRequest {
	t.Helper()
	dir := t.TempDir()
	root, err := os.Create(filepath.Join(dir, "rootfs.ext4"))
	mustOK(t, err)
	mustOK(t, root.Truncate(fctemplate.MiB))
	mustOK(t, root.Close())
	mustOK(t, os.WriteFile(filepath.Join(dir, "snapshot.mem"), []byte("memory image "+build), 0600))
	mustOK(t, os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("saved state"), 0600))
	m, err := (fctemplate.Manifest{
		Schema: schema, VCPUs: 2, MemMiB: 128, DiskSizeMB: 1, DrivePath: firecracker.JailDisk,
		FirecrackerSHA256: testTemplateDigest("firecracker"), KernelSHA256: testTemplateDigest("kernel"), EnvdSHA256: testTemplateDigest("envd"),
	}).Measure(dir)
	mustOK(t, err)
	encoded, err := json.Marshal(m)
	mustOK(t, err)
	mustOK(t, os.WriteFile(filepath.Join(dir, "template.json"), encoded, 0600))
	mustOK(t, fctemplate.WriteAppManifest(fctemplate.BuildOptions{
		Out: dir, VCPUs: m.VCPUs, Memory: m.MemMiB, DiskMiB: m.DiskSizeMB, StartCmd: "exec /usr/local/bin/app",
	}))
	file, err := os.CreateTemp(t.TempDir(), "bundle-*.tar.zst")
	mustOK(t, err)
	bundle, packErr := templatebuild.PackBundle(t.Context(), id, build, dir, file)
	mustOK(t, errors.Join(packErr, file.Close()))
	mustOK(t, f.store.Publish(t.Context(), id, build, bundle, file.Name()))
	return TemplateSyncRequest{TemplateID: id, BuildID: build, ManifestSHA256: bundle.ManifestSHA256, BundleSHA256: bundle.BundleSHA256}
}

func (f *templateSyncFixture) restartBundles(t *testing.T) *templateSyncTestEngine {
	t.Helper()
	f.stop()
	engine := newSyncTestEngine(f.harness)
	s, err := NewLocal(f.cfg, engine, f.resources)
	mustOK(t, err)
	f.agent, f.service = s.(*Agent), s
	return engine
}

func (f templateSyncFixture) bundleEntries(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.cfg.Worker.Home, "snapshots"))
	if os.IsNotExist(err) {
		return nil
	}
	mustOK(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func (f templateSyncFixture) cacheEntries(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.cfg.TemplateCacheDir)
	mustOK(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() != templateCacheMarker {
			names = append(names, entry.Name())
		}
	}
	return names
}

func requireTemplateCode(t *testing.T, err error, code string) {
	t.Helper()
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func TestTemplateSyncLiveCatalog(t *testing.T) {
	for _, mode := range []string{"local", "mTLS"} {
		t.Run(mode, func(t *testing.T) {
			f := newTemplateSyncFixture(t, mode == "mTLS", nil)
			ctx := t.Context()
			syncer := f.service.(TemplateSyncService)
			req := f.publish(t, "dynamic-app", "build-1")
			before, err := f.service.Info(ctx)
			mustOK(t, err)
			if len(before.TemplateCatalog) != 1 || before.TemplateCatalog[0].Managed == nil || *before.TemplateCatalog[0].Managed {
				t.Fatalf("static template not explicitly marked: %+v", before.TemplateCatalog)
			}
			info, err := syncer.SyncTemplate(ctx, req)
			mustOK(t, err)
			want := TemplateInfo{TemplateID: req.TemplateID, ManifestSHA256: req.ManifestSHA256, Profile: imagespec.Profile{CPUCount: 2, MemoryMB: 128, DiskSizeMB: 1}, Ready: true, Managed: new(true)}
			if !info.Equal(want) {
				t.Fatalf("sync info %+v, want %+v", info, want)
			}
			*info.Managed = false // A local reply must not mutate the published catalog.
			if got := f.bundleEntries(t); !slices.Equal(got, []string{"template-" + req.ManifestSHA256}) {
				t.Fatalf("cache after sync = %v", got)
			}
			after, err := f.service.Info(ctx)
			mustOK(t, err)
			if !slices.ContainsFunc(after.TemplateCatalog, want.Equal) || !slices.Equal(after.Heartbeat.ReadyTemplates, []string{req.TemplateID, f.cfg.TemplateID}) ||
				after.Placement.Catalog.Epoch != before.Placement.Catalog.Epoch || after.Placement.Catalog.Revision != before.Placement.Catalog.Revision+1 {
				t.Fatalf("catalog did not publish immediately: %+v / %+v", after, after.Placement.Catalog)
			}

			create := f.request()
			create.TemplateID = req.TemplateID
			instance, err := f.service.Create(ctx, create)
			mustOK(t, err)
			if instance.TemplateID != req.TemplateID || instance.CPUCount != 2 || instance.MemoryMB != 128 || instance.DiskSizeMB != 1 {
				t.Fatalf("sandbox did not consume synced profile: %+v", instance)
			}
			err = syncer.RemoveTemplate(ctx, req.TemplateID)
			requireTemplateCode(t, err, "template_in_use")
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("in-use refusal must work with errors.Is: %v", err)
			}
			requireTemplateCode(t, syncer.RemoveTemplate(ctx, f.cfg.TemplateID), "template_static_conflict")
			mustOK(t, f.service.Remove(ctx, instance.ID))
			mustOK(t, syncer.RemoveTemplate(ctx, req.TemplateID))
			if err := syncer.RemoveTemplate(ctx, req.TemplateID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second removal = %v, want not found", err)
			}
			end, err := f.service.Info(ctx)
			mustOK(t, err)
			if !slices.Equal(end.Heartbeat.ReadyTemplates, []string{f.cfg.TemplateID}) || slices.ContainsFunc(end.TemplateCatalog, want.Equal) || end.Placement.Catalog.Revision != after.Placement.Catalog.Revision+1 || len(f.bundleEntries(t)) != 0 {
				t.Fatalf("removal did not retire catalog and cache: %+v", end)
			}
			create = f.request()
			create.TemplateID = req.TemplateID
			_, err = f.service.Create(ctx, create)
			requireTemplateCode(t, err, "invalid_request")
		})
	}
}

func TestTemplateRemoveBuildCannotRemoveReplacementOrResurrectOldBuild(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, true, nil)
	syncer := f.service.(TemplateSyncService)
	remover := f.service.(TemplateBuildRemovalService)
	old := f.publish(t, "runtime", "first")
	next := f.publish(t, old.TemplateID, "second")
	_, err := syncer.SyncTemplate(ctx, old)
	mustOK(t, err)
	mustOK(t, remover.RemoveTemplateBuild(ctx, old.TemplateID, old.BuildID))
	_, err = syncer.SyncTemplate(ctx, next)
	mustOK(t, err)
	mustOK(t, remover.RemoveTemplateBuild(ctx, old.TemplateID, old.BuildID))
	_, err = syncer.SyncTemplate(ctx, old)
	requireTemplateCode(t, err, "not_found")

	create := createIntentRequest(f.harness)
	create.TemplateID, create.TemplateManifestSHA256 = next.TemplateID, next.ManifestSHA256
	instance, err := f.service.Create(ctx, create)
	mustOK(t, err)
	requireTemplateCode(t, remover.RemoveTemplateBuild(ctx, next.TemplateID, next.BuildID), "template_in_use")
	mustOK(t, f.service.Remove(ctx, instance.ID))
	mustOK(t, remover.RemoveTemplateBuild(ctx, next.TemplateID, next.BuildID))
	_, err = syncer.SyncTemplate(ctx, next)
	requireTemplateCode(t, err, "not_found")
}

func TestTemplateManifestAdmissionAndReplay(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, true, nil)
	syncer := f.service.(TemplateSyncService)
	old := f.publish(t, "runtime", "first")
	next := f.publish(t, old.TemplateID, "second")
	_, err := syncer.SyncTemplate(ctx, old)
	mustOK(t, err)
	create := createIntentRequest(f.harness)
	create.TemplateID, create.TemplateManifestSHA256 = old.TemplateID, old.ManifestSHA256
	mustOK(t, syncer.RemoveTemplate(ctx, old.TemplateID))
	_, err = syncer.SyncTemplate(ctx, next)
	mustOK(t, err)
	_, err = f.service.Create(ctx, create)
	requireTemplateCode(t, err, "template_manifest_mismatch")
	if !NotAccepted(err) {
		t.Fatal("stale generation not retryable")
	}
	lookupCreateResult(t, f.service, create, true, "unaccepted", "not_accepted")
	create.TemplateManifestSHA256 = "invalid"
	_, err = f.service.Create(ctx, create)
	requireTemplateCode(t, err, "invalid_request")
	create.TemplateManifestSHA256 = next.ManifestSHA256
	instance, err := f.service.Create(ctx, create)
	mustOK(t, err)
	lookupCreateResult(t, f.service, create, true, "accepted", "ready")
	create.TemplateManifestSHA256 = old.ManifestSHA256
	requireCreateResultConflict(t, f.service, create)
	snap, err := f.service.Capture(ctx, instance.ID, "retained")
	mustOK(t, err)
	mustOK(t, f.service.Remove(ctx, instance.ID))
	restore := f.request()
	restore.TemplateID, restore.TemplateManifestSHA256 = next.TemplateID, old.ManifestSHA256
	_, err = f.service.RestoreSandbox(ctx, snap.ID, restore)
	requireTemplateCode(t, err, "template_manifest_mismatch")
	restore.TemplateManifestSHA256 = next.ManifestSHA256
	child, err := f.service.RestoreSandbox(ctx, snap.ID, restore)
	mustOK(t, err)
	mustOK(t, f.service.Remove(ctx, child.ID))
}

type planningTemplateEngine struct {
	*templateSyncTestEngine
	duringPlan func(string)
}

func (e *planningTemplateEngine) PlanEgress(_ context.Context, id string, request egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	e.duringPlan(id)
	return egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, request)
}

func TestTemplateManifestRecheckedAfterEgressPlanning(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, false, nil)
	old := f.publish(t, "runtime", "first")
	next := f.publish(t, old.TemplateID, "second")
	_, err := f.agent.SyncTemplate(ctx, old)
	mustOK(t, err)
	create := f.request()
	create.TemplateID, create.TemplateManifestSHA256 = old.TemplateID, old.ManifestSHA256
	f.stop()
	registry := newSyncTestEngine(f.harness)
	engine := &planningTemplateEngine{registry, func(id string) {
		if id == create.ID {
			_, err := f.agent.SyncTemplate(ctx, next)
			mustOK(t, err)
		}
	}}
	service, err := NewLocal(f.cfg, engine, f.resources)
	mustOK(t, err)
	f.agent = service.(*Agent)
	_, err = service.Create(ctx, create)
	requireTemplateCode(t, err, "template_manifest_mismatch")
	meta, release, ok := registry.AcquireTemplatePin(next.TemplateID)
	if ok {
		defer release()
	}
	if !NotAccepted(err) || f.engine.starts != 0 || !ok || meta.ManifestSHA256 != next.ManifestSHA256 {
		t.Fatal("replacement during egress planning crossed the native admission fence")
	}
}

type pinnedCheckpointEngine struct{ *checkpointModel }

func (e *pinnedCheckpointEngine) TemplateCatalog() []worker.TemplateMetadata {
	return []worker.TemplateMetadata{{ManifestSHA256: testTemplateDigest("current"), Profile: imagespec.Profile{CPUCount: e.cfg.CPUCount, MemoryMB: e.cfg.MemoryMB, DiskSizeMB: e.cfg.DiskSizeMB}}}
}

func TestTemplateManifestCheckpointImport(t *testing.T) {
	ctx := t.Context()
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source")
	_, _, receipt := capturePublished(t, source)
	target, model := checkpointHarness(t, store, "target")
	target.stop()
	service, err := NewLocal(target.cfg, &pinnedCheckpointEngine{model}, target.resources)
	mustOK(t, err)
	target.agent = service.(*Agent)
	restore := target.request()
	restore.TemplateManifestSHA256 = testTemplateDigest("stale")
	_, err = service.RestoreCheckpoint(ctx, receipt, restore)
	requireTemplateCode(t, err, "template_manifest_mismatch")
	if !NotAccepted(err) || model.importAttempts != 0 {
		t.Fatal("stale pin admitted a checkpoint import")
	}
	restore.TemplateManifestSHA256 = testTemplateDigest("current")
	instance, err := service.RestoreCheckpoint(ctx, receipt, restore)
	mustOK(t, err)
	replay, err := service.RestoreCheckpoint(ctx, receipt, restore)
	mustOK(t, err)
	if replay.ID != instance.ID || model.imports != 1 || model.restores != 1 {
		t.Fatal("pinned restore did not replay the original import")
	}
}

func TestTemplateRemovalChecksForkWithoutRegistration(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, false, nil)
	req := f.publish(t, "runtime", "first")
	_, err := f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	create := f.request()
	create.TemplateID = req.TemplateID
	instance, err := f.agent.Create(ctx, create)
	mustOK(t, err)
	snap, err := f.agent.Capture(ctx, instance.ID, "retained")
	mustOK(t, err)
	mustOK(t, f.agent.Remove(ctx, instance.ID))
	_, err = f.agent.journal.db.Exec("DELETE FROM authority WHERE key=?", templateKey+req.TemplateID)
	mustOK(t, err)
	f.restart(t, nil)
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_in_use")
	_, err = f.agent.Snapshot(ctx, snap.ID)
	requirePending(t, err)
	saved, _, err := f.agent.journal.binding(ctx, snap.ID, "snapshot")
	mustOK(t, err)
	foreign := snapshotWire(snap)
	foreign.EngineRef = "platform-foreign:capture"
	_, err = f.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, foreign), snap.ID)
	mustOK(t, err)
	requirePending(t, f.agent.RemoveSnapshot(ctx, snap.ID))
	_, err = f.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", saved, snap.ID)
	mustOK(t, err)
	mustOK(t, f.agent.RemoveSnapshot(ctx, snap.ID))
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "not_found")
}

func TestTemplateSyncReclaimsInterruptedSources(t *testing.T) {
	ctx := t.Context()
	f := newQuotaTemplateFixture(t)
	resources, store := f.resources, f.store
	budget := resources.Status()
	home := f.cfg.Worker.Home
	// Crash after reserving the entire budget but before finishing extraction.
	key := templateStageKeyPrefix + randomID()
	req := f.publish(t, "partial", "broken")
	source := templateSource{Dir: filepath.Join(f.cfg.TemplateCacheDir, "partial-"+req.ManifestSHA256[:16]), RootID: f.agent.templateCacheID, Identity: req.ManifestSHA256}
	mustOK(t, f.agent.trackTemplateSource(ctx, key, source))
	_, err := resources.ReserveCache(ctx, key, worker.DiskCacheTemplate, home, budget.CacheBudgetBytes, budget.CacheBudgetInodes)
	mustOK(t, err)
	staging := filepath.Join(f.cfg.TemplateCacheDir, key)
	mustOK(t, os.Mkdir(staging, 0700))
	mustOK(t, os.WriteFile(filepath.Join(staging, "snapshot.mem"), []byte("partial"), 0600))
	if os.Geteuid() != 0 {
		// A failed sweep must not credit any of the orphan's quota.
		f.stop()
		mustOK(t, os.Chmod(staging, 0500))
		service, err := NewLocal(f.cfg, &legacyTemplateEngine{stateEngine: f.engine}, resources)
		mustOK(t, os.Chmod(staging, 0700))
		if err == nil {
			service.Close()
			t.Fatal("startup accepted an incomplete cache sweep")
		}
		if st := resources.Status(); st.CommittedCacheBytes != budget.CacheBudgetBytes || st.CommittedCacheInodes != budget.CacheBudgetInodes {
			t.Fatalf("failed cleanup released quota: %+v", st)
		}
	}
	f.restart(t, nil)
	if st := resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 || len(f.cacheEntries(t)) != 0 {
		t.Fatalf("partial extraction survived restart: %+v", st)
	}
	kept := f.publish(t, "app", "first")
	owned := f.seedLegacyTemplate(t, kept)
	before := resources.Status()
	// Model a pre-upgrade registration. The superseded claim is unowned
	// even though the committed directory is still in use.
	owned.CacheKey = "template-source:owned"
	legacy, err := f.agent.reserveTemplateSource(ctx, owned)
	mustOK(t, err)
	mustOK(t, legacy.Commit(0, int64(len(owned.Bundle.Files)+1)))
	mustOK(t, f.agent.saveTemplate(ctx, owned))
	// The replacement reached rename and quota commit, but not saveTemplate.
	next := f.publish(t, kept.TemplateID, "replacement")
	rc, bundle, err := store.OpenBundle(ctx, next.TemplateID, next.BuildID)
	mustOK(t, err)
	reg := templateRegistration{Bundle: bundle, Dir: f.agent.templateDir(bundle), CacheKey: templateStageKeyPrefix + randomID()}
	claim, err := f.agent.reserveTemplateSource(ctx, reg)
	mustOK(t, err)
	staging = filepath.Join(f.cfg.TemplateCacheDir, reg.CacheKey)
	_, err = templatebuild.UnpackBundle(ctx, rc, bundle, staging)
	mustOK(t, errors.Join(err, rc.Close()))
	source = f.agent.templateSource(reg)
	mustOK(t, f.agent.bindTemplateSource(ctx, reg.CacheKey, &source, staging))
	mustOK(t, os.Rename(staging, reg.Dir))
	mustOK(t, claim.Commit(0, int64(len(bundle.Files)+1)))
	// A different removal reached the journal commit, but not the unlink.
	retired := f.publish(t, "retired", "first")
	f.seedLegacyTemplate(t, retired)
	_, err = f.agent.journal.db.Exec("DELETE FROM authority WHERE key=?", templateKey+retired.TemplateID)
	mustOK(t, err)
	f.restart(t, nil)
	if st := resources.Status(); st.CommittedCacheBytes != before.CommittedCacheBytes || st.CommittedCacheInodes != before.CommittedCacheInodes {
		t.Fatalf("orphan reservation survived restart: %+v", st)
	}
	if got := f.cacheEntries(t); !slices.Equal(got, []string{filepath.Base(owned.Dir)}) || !f.agent.templateReady(kept.TemplateID) {
		t.Fatalf("wrong source restored: %v", got)
	}
	keys, err := resources.ListCacheKeys(home, "tplstage-", "template-source:")
	mustOK(t, err)
	if !slices.Equal(keys, []string{owned.CacheKey}) {
		t.Fatalf("wrong cache claims after restart: %v", keys)
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, kept.TemplateID))
	full, err := resources.ReserveCache(ctx, "full", worker.DiskCacheTemplate, home, budget.CacheBudgetBytes, budget.CacheBudgetInodes)
	mustOK(t, err)
	mustOK(t, full.Release())
}

func TestTemplateSyncRejectsTamperedBundle(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	ctx := t.Context()
	req := f.publish(t, "dynamic-app", "build-1")
	before, err := f.service.Info(ctx)
	mustOK(t, err)
	wrong := req
	wrong.BundleSHA256 = testTemplateDigest("wrong bundle digest")
	_, err = f.agent.SyncTemplate(ctx, wrong)
	requireTemplateCode(t, err, "template_bundle_mismatch")

	path := filepath.Join(f.cfg.TemplateStore.LocalDir, req.TemplateID, req.BuildID, "bundle.tar.zst")
	data, err := os.ReadFile(path)
	mustOK(t, err)
	data[len(data)/2] ^= 0x80
	mustOK(t, os.WriteFile(path, data, 0600))
	_, err = f.agent.SyncTemplate(ctx, req)
	requireTemplateCode(t, err, "template_bundle_invalid")
	after, err := f.service.Info(ctx)
	mustOK(t, err)
	if !slices.EqualFunc(before.TemplateCatalog, after.TemplateCatalog, TemplateInfo.Equal) || !slices.Equal(before.Heartbeat.ReadyTemplates, after.Heartbeat.ReadyTemplates) || *before.Placement.Catalog != *after.Placement.Catalog || len(f.bundleEntries(t)) != 0 {
		t.Fatalf("failed pull changed catalog or left staging: %+v; cache=%v", after, f.bundleEntries(t))
	}
}

func TestTemplateSyncV3CacheIntegrity(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	ctx := t.Context()
	req := f.publishSchema(t, "sparse-app", "build-3", fctemplate.SchemaV3)
	rc, bundle, err := f.store.OpenBundle(ctx, req.TemplateID, req.BuildID)
	mustOK(t, err)
	dir := filepath.Join(f.cfg.Worker.Home, "snapshots", "template-"+req.ManifestSHA256)
	mustOK(t, os.MkdirAll(dir, 0700))
	_, err = templatebuild.UnpackBundle(ctx, rc, bundle, dir)
	mustOK(t, errors.Join(err, rc.Close()))
	mustOK(t, validateCachedTemplate(ctx, dir, bundle))
	mustOK(t, os.Chmod(filepath.Join(dir, "rootfs.ext4"), 0600))
	root, err := os.OpenFile(filepath.Join(dir, "rootfs.ext4"), os.O_WRONLY, 0)
	mustOK(t, err)
	_, err = root.WriteAt([]byte{1}, 4096)
	mustOK(t, errors.Join(err, root.Close()))
	_, err = f.agent.SyncTemplate(ctx, req)
	requireTemplateCode(t, err, "template_cache_invalid")
}

func TestTemplateSyncRevalidatesExistingCache(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	ctx := t.Context()
	req := f.publish(t, "dynamic-app", "build-1")
	dir := filepath.Join(f.cfg.Worker.Home, "snapshots", "template-"+req.ManifestSHA256)
	mustOK(t, os.MkdirAll(dir, 0700))
	rc, bundle, err := f.store.OpenBundle(ctx, req.TemplateID, req.BuildID)
	mustOK(t, err)
	_, err = templatebuild.UnpackBundle(ctx, rc, bundle, dir)
	mustOK(t, errors.Join(err, rc.Close()))

	// This file is not included in the Firecracker manifest identity.
	app := filepath.Join(dir, "manifest.json")
	original, err := os.ReadFile(app)
	mustOK(t, err)
	altered := slices.Clone(original)
	altered[len(altered)/2] ^= 1
	mustOK(t, os.Chmod(app, 0600))
	mustOK(t, os.WriteFile(app, altered, 0600))
	_, err = f.agent.SyncTemplate(ctx, req)
	requireTemplateCode(t, err, "template_cache_invalid")
	info, err := f.agent.Info(ctx)
	mustOK(t, err)
	if slices.Contains(info.Heartbeat.ReadyTemplates, req.TemplateID) || len(f.bundleEntries(t)) != 1 {
		t.Fatalf("invalid existing cache became ready or left staging: %+v", info.Heartbeat)
	}

	mustOK(t, os.WriteFile(app, original, 0600))
	_, err = f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	_, err = f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	info, err = f.agent.Info(ctx)
	mustOK(t, err)
	if !slices.Contains(info.Heartbeat.ReadyTemplates, req.TemplateID) || info.Placement.Catalog.Revision != 2 || len(f.bundleEntries(t)) != 1 {
		t.Fatalf("valid cache reuse or idempotent replay failed: %+v", info)
	}
}

func TestTemplateSyncConcurrentRoutineInfo(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := f.publish(t, "dynamic-app", "build-1")
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		var revision uint64
		for ctx.Err() == nil {
			o := f.agent.routineInfo(ctx)
			if ctx.Err() != nil {
				break
			}
			if o.Info == nil || o.Info.Placement == nil || o.Info.Placement.Catalog == nil {
				done <- errors.New("missing concurrent placement catalog")
				return
			}
			next := o.Info.Placement.Catalog.Revision
			present := slices.Contains(o.Info.Heartbeat.ReadyTemplates, req.TemplateID)
			if err := ValidatePlacementInfo(*o.Info); err != nil || next < revision || present != (next%2 == 0) {
				done <- errors.New("inconsistent concurrent catalog, heartbeat or revision")
				return
			}
			revision = next
			// Admission and other lock-free readers use the separate snapshot.
			f.agent.templateInfo(req.TemplateID)
		}
		done <- nil
	}()
	<-started
	for range 4 {
		_, err := f.agent.SyncTemplate(ctx, req)
		mustOK(t, err)
		mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
	}
	cancel()
	mustOK(t, <-done)
}

func TestTemplateReplacementDuringStartupPlanning(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := f.publish(t, "dynamic-app", "build-1")
	next := f.publish(t, req.TemplateID, "build-2")
	_, err := f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)

	engine := &stampedeEngine{f.engine, newStampedeStage(), newStampedeStage()}
	close(engine.provision.resume)
	f.agent.mu.Lock()
	f.agent.engine = struct {
		*stampedeEngine
		templateBundleEngine
	}{engine, f.agent.engine.(templateBundleEngine)}
	f.agent.mu.Unlock()
	create := f.request()
	create.TemplateID = req.TemplateID
	done := make(chan error, 1)
	go func() {
		_, err := f.agent.Create(ctx, create)
		done <- err
	}()
	select {
	case <-engine.plan.entered:
	case err := <-done:
		t.Fatalf("create did not reach planning: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Both builds declare the same profile. A queued request must not silently
	// switch to the new image or write a binding for the superseded selection.
	_, err = f.agent.SyncTemplate(ctx, next)
	mustOK(t, err)
	close(engine.plan.resume)
	requireTemplateCode(t, <-done, "template_unavailable")
	_, err = f.agent.Create(ctx, create)
	mustOK(t, err)
	mustOK(t, f.agent.Remove(ctx, create.ID))
	mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
}

func TestTemplateRemovalFencesStartingAdmission(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := f.publish(t, "dynamic-app", "build-1")
	replacement := f.publish(t, req.TemplateID, "build-2")
	_, err := f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	create := f.request()
	create.TemplateID, create.TemplateManifestSHA256 = req.TemplateID, req.ManifestSHA256
	f.engine.mu.Lock()
	f.engine.entered, f.engine.release = make(chan struct{}, 1), make(chan struct{})
	f.engine.mu.Unlock()
	// Hold the only writer so the reservation exists but its binding cannot
	// yet appear in the dependency scan.
	writer, err := f.agent.journal.db.Conn(ctx)
	mustOK(t, err)
	defer writer.Close()
	done := make(chan error, 1)
	go func() {
		_, err := f.agent.Create(ctx, create)
		done <- err
	}()
	for {
		if f.agent.mu.TryLock() {
			reserved := f.agent.journal.admittingIDs[create.ID] != nil
			f.agent.mu.Unlock()
			if reserved {
				break
			}
		}
		select {
		case err := <-done:
			t.Fatalf("create did not reserve admission: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_in_use")
	_, err = f.agent.SyncTemplate(ctx, replacement)
	requireTemplateCode(t, err, "template_in_use")
	mustOK(t, writer.Close())
	select {
	case <-f.engine.entered:
	case err := <-done:
		t.Fatalf("create did not enter native provision: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_in_use")
	_, err = f.agent.SyncTemplate(ctx, replacement)
	requireTemplateCode(t, err, "template_in_use")
	if got := f.bundleEntries(t); !slices.Equal(got, []string{"template-" + req.ManifestSHA256}) {
		t.Fatalf("refused replacement left unexpected cache content: %v", got)
	}
	close(f.engine.release)
	mustOK(t, <-done)
	mustOK(t, f.agent.Remove(ctx, create.ID))
	mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
}

type gatedTemplateStore struct {
	templatebuild.ArtifactStore
	buildID string
	entered chan struct{}
	release chan struct{}
}

func (s gatedTemplateStore) OpenBundle(ctx context.Context, id, build string) (io.ReadCloser, templatebuild.BundleManifest, error) {
	rc, m, err := s.ArtifactStore.OpenBundle(ctx, id, build)
	if err != nil || build != s.buildID {
		return rc, m, err
	}
	return &gatedTemplateReader{ReadCloser: rc, ctx: ctx, entered: s.entered, release: s.release}, m, nil
}

type gatedTemplateReader struct {
	io.ReadCloser
	ctx     context.Context
	entered chan struct{}
	release <-chan struct{}
}

func (r *gatedTemplateReader) Read(p []byte) (int, error) {
	if r.entered != nil {
		close(r.entered)
		r.entered = nil
		select {
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		case <-r.release:
		}
	}
	return r.ReadCloser.Read(p)
}

func TestTemplatePullDoesNotFenceRemoval(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	f := newTemplateSyncFixture(t, false, func(s templatebuild.ArtifactStore) templatebuild.ArtifactStore {
		return gatedTemplateStore{ArtifactStore: s, buildID: "build-2", entered: entered, release: release}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := f.publish(t, "dynamic-app", "build-1")
	_, err := f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	replacement := f.publish(t, req.TemplateID, "build-2")
	done := make(chan error, 1)
	go func() {
		_, err := f.agent.SyncTemplate(ctx, replacement)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("replacement did not reach pull: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
	close(release)
	mustOK(t, <-done)
	info, err := f.agent.Info(ctx)
	mustOK(t, err)
	if info.TemplateCatalog[0].ManifestSHA256 != replacement.ManifestSHA256 || info.Placement.Catalog.Revision != 4 ||
		!slices.Equal(f.bundleEntries(t), []string{"template-" + replacement.ManifestSHA256}) {
		t.Fatalf("pull did not register against current catalog: %+v", info)
	}
}

func TestTemplateReplacementCancelsOnClose(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	first := f.publish(t, "dynamic-app", "build-1")
	_, err := f.agent.SyncTemplate(t.Context(), first)
	mustOK(t, err)
	next := f.publish(t, first.TemplateID, "build-2")
	entered := make(chan struct{})
	f.agent.engine.(*templateSyncTestEngine).registerStarted = entered
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := f.agent.SyncTemplate(ctx, next)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("replacement never reached worker registration: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	mustOK(t, f.agent.Close())
	if ctx.Err() != nil {
		t.Fatal("shutdown waited for the caller deadline while replacing a template")
	}
	requireTemplateCode(t, <-done, "request_cancelled")
	if got := f.bundleEntries(t); !slices.Equal(got, []string{"template-" + first.ManifestSHA256}) {
		t.Fatalf("cancelled replacement changed existing cache: %v", got)
	}
}

func TestTemplatePullCancelsOnClose(t *testing.T) {
	entered := make(chan struct{})
	f := newTemplateSyncFixture(t, false, func(s templatebuild.ArtifactStore) templatebuild.ArtifactStore {
		return gatedTemplateStore{ArtifactStore: s, buildID: "build-1", entered: entered}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := f.publish(t, "dynamic-app", "build-1")
	done := make(chan error, 1)
	go func() {
		_, err := f.agent.SyncTemplate(ctx, req)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("sync did not reach pull: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	mustOK(t, f.agent.Close())
	if ctx.Err() != nil {
		t.Fatal("Close did not cancel the pull before its caller deadline")
	}
	requireTemplateCode(t, <-done, "request_cancelled")
	if got := f.bundleEntries(t); len(got) != 0 {
		t.Fatalf("staging leaked after Close: %v", got)
	}
}
