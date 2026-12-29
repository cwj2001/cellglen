package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type templateSuspensionEngine struct {
	*suspensionStateEngine
	worker.DynamicTemplateEngine
}

func (e *templateSuspensionEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	registry := e.DynamicTemplateEngine.(*legacyTemplateEngine)
	registry.mu.Lock()
	_, installed := registry.installed[i.TemplateID]
	registry.mu.Unlock()
	if !installed {
		return errors.New("running proof preceded template recovery")
	}
	return e.suspensionStateEngine.ProveInstance(ctx, i, storage)
}

// Seed a completed pre-single-copy registration directly. A new request
// may never create this layout, even on an engine that can recover it.
func (f templateSyncFixture) seedLegacyTemplate(t *testing.T, req TemplateSyncRequest) templateRegistration {
	t.Helper()
	ctx := t.Context()
	r, b, err := f.store.OpenBundle(ctx, req.TemplateID, req.BuildID)
	mustOK(t, err)
	reg := templateRegistration{Bundle: b, Dir: f.agent.templateDir(b), CacheKey: templateStageKeyPrefix + randomID()}
	_, err = templatebuild.UnpackBundle(ctx, r, b, reg.Dir)
	mustOK(t, errors.Join(err, r.Close()))
	raw, err := os.ReadFile(filepath.Join(reg.Dir, "manifest.json"))
	mustOK(t, err)
	var app imagespec.Manifest
	mustOK(t, json.Unmarshal(raw, &app))
	reg.Launch = app.Launch
	claim, err := f.agent.reserveTemplateSource(ctx, reg)
	mustOK(t, err)
	mustOK(t, claim.Commit(0, int64(len(b.Files)+1)))
	source := f.agent.templateSource(reg)
	mustOK(t, f.agent.bindTemplateSource(ctx, reg.CacheKey, &source, reg.Dir))
	mustOK(t, f.agent.saveTemplate(ctx, reg))
	return reg
}

func TestLegacyTemplateEngineRecoversButRefusesNewPulls(t *testing.T) {
	f := newQuotaTemplateFixture(t)
	req := f.publish(t, "legacy", "first")
	_, err := f.agent.SyncTemplate(t.Context(), req)
	requireTemplateCode(t, err, "template_sync_unsupported")
	create := awaitedBuildRequest(f, req.TemplateID, req.BuildID)
	_, err = f.agent.Create(t.Context(), create)
	requireTemplateCode(t, err, "template_sync_unsupported")
	lookupCreateResult(t, f.agent, create, true, "unaccepted", "not_accepted")
	if len(f.cacheEntries(t)) != 0 || f.resources.Status().CommittedCacheBytes != 0 {
		t.Fatal("unsupported engine extracted a new source")
	}
	f.seedLegacyTemplate(t, req)
	f.restart(t, nil)
	next := f.publish(t, req.TemplateID, "second")
	_, err = f.agent.SyncTemplate(t.Context(), next)
	requireTemplateCode(t, err, "template_sync_unsupported")
	if !f.agent.templateReady(req.TemplateID) || !req.matches(f.agent.dynamicTemplateDirs[req.TemplateID].Bundle) || len(f.cacheEntries(t)) != 1 {
		t.Fatal("refused replacement displaced a recovered registration")
	}
}

func (f *templateSyncFixture) restart(t *testing.T, native *suspensionStateEngine) *legacyTemplateEngine {
	t.Helper()
	f.stop()
	registry := &legacyTemplateEngine{stateEngine: f.engine, installed: make(map[string]worker.TemplateMetadata)}
	var engine worker.Engine = registry
	if native != nil {
		engine = &templateSuspensionEngine{native, registry}
	}
	service, err := NewLocal(f.cfg, engine, f.resources)
	mustOK(t, err)
	f.agent, f.service = service.(*Agent), service
	return registry
}

func TestTemplateCacheConfigIsolation(t *testing.T) {
	h := newHarnessConfig(t, nil, 21000, 21010)
	base := t.TempDir()
	c := h.cfg
	c.StateDir = filepath.Join(base, "state", "agent")
	c.Worker.Home = filepath.Join(base, "runtime", "home")
	c.Worker.TemplateDir = filepath.Join(base, "static", "base")
	c.TemplateStore = &templatebuild.StoreConfig{LocalDir: filepath.Join(base, "storage", "bundles")}
	c.NodeResources.StateDir = filepath.Join(base, "quota", "pool")
	invalid := c
	invalid.TemplateCacheMaxBytes = -1
	if _, err := NormalizeConfigFields(invalid, true); err == nil {
		t.Fatal("accepted a negative template cache budget")
	}
	normalized, err := NormalizeConfigFields(c, true)
	mustOK(t, err)
	if normalized.TemplateCacheDir != filepath.Join(c.StateDir, "template-cache") {
		t.Fatalf("unexpected default cache: %s", normalized.TemplateCacheDir)
	}
	for _, allowed := range []string{filepath.Join(c.StateDir, "online"), c.Worker.Home + "-cache", c.TemplateStore.LocalDir + "-cache"} {
		c.TemplateCacheDir = allowed
		_, err = NormalizeConfigFields(c, true)
		mustOK(t, err)
	}
	reject := func(cfg Config, dir string) {
		t.Helper()
		cfg.TemplateCacheDir = dir
		if _, err := NormalizeConfigFields(cfg, true); err == nil {
			t.Errorf("accepted overlapping template cache %q", dir)
		}
	}
	for _, bad := range []string{c.StateDir, filepath.Dir(c.StateDir), "/", "relative", base + "/other/../cache",
		filepath.Dir(c.StorageBindings[0].Storage.CredentialsFile)} {
		reject(c, bad)
	}
	for _, name := range []string{"checkpoint-downloads", "checkpoint-exports", "outcomes", "agent.sqlite", "agent.sqlite-wal", "agent.lock", "egress-audit.sqlite"} {
		reject(c, filepath.Join(c.StateDir, name))
		reject(c, filepath.Join(c.StateDir, name, "cache"))
	}
	checkOverlap := func(cfg Config, dir string) {
		t.Helper()
		for _, bad := range []string{dir, filepath.Dir(dir), filepath.Join(dir, "nested")} {
			reject(cfg, bad)
		}
	}
	for _, dir := range []string{c.Worker.Home, c.Worker.TemplateDir, c.TemplateStore.LocalDir, c.NodeResources.StateDir} {
		checkOverlap(c, dir)
	}
	c.Worker.TemplateDir, c.TemplateID = "", ""
	c.Worker.Templates = []worker.TemplateConfig{{ID: "static", Dir: filepath.Join(base, "multi", "app"), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1}}
	_, err = NormalizeConfigFields(c, true)
	mustOK(t, err)
	checkOverlap(c, c.Worker.Templates[0].Dir)
	c.TemplateStore = nil
	reject(c, c.Worker.Home)
}

func TestTemplateCacheRejectsAliasedAndForeignRoots(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	f.restart(t, nil)
	f.stop()
	alias := filepath.Join(t.TempDir(), "alias")
	mustOK(t, os.Symlink(f.cfg.Worker.Home, alias))
	refuse := func(cfg Config, engine worker.Engine) {
		t.Helper()
		if service, err := NewLocal(cfg, engine, f.resources); err == nil {
			service.Close()
			t.Fatalf("accepted unsafe cache %q", cfg.TemplateCacheDir)
		}
	}
	cfg := f.cfg
	cfg.TemplateCacheDir = filepath.Join(alias, "cache")
	refuse(cfg, f.engine)
	if _, err := os.Lstat(filepath.Join(f.cfg.Worker.Home, "cache")); !os.IsNotExist(err) {
		t.Fatalf("cache created through symlink: %v", err)
	}
	cfg = f.cfg
	cfg.StateDir = filepath.Join(t.TempDir(), "other-journal")
	refuse(cfg, f.engine)
	f.restart(t, nil)
}

func TestTemplateRecoveryPreservesUnrelatedEntries(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	f.restart(t, nil)
	dir := f.cfg.TemplateCacheDir
	files := []string{filepath.Join(dir, "operator.txt")}
	for _, name := range []string{"unrelated-sentinel", ".template-123", "tplstage-" + randomID(), "app-0123456789abcdef"} {
		mustOK(t, os.Mkdir(filepath.Join(dir, name), 0700))
		files = append(files, filepath.Join(dir, name, "snapshot.mem"))
	}
	for _, path := range files {
		mustOK(t, os.WriteFile(path, []byte("untouched"), 0600))
	}
	link := filepath.Join(dir, "operator-link")
	mustOK(t, os.Symlink(files[0], link))
	f.restart(t, nil)
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "untouched" {
			t.Fatalf("recovery changed %q: %q, %v", path, data, err)
		}
	}
	if target, err := os.Readlink(link); err != nil || target != files[0] {
		t.Fatalf("recovery changed link: %q, %v", target, err)
	}
}

func TestTemplateRecoveryRelocatedCacheRetainsQuota(t *testing.T) {
	ctx := t.Context()
	f := newQuotaTemplateFixture(t)
	original := f.cfg.TemplateCacheDir
	kept := f.seedLegacyTemplate(t, f.publish(t, "kept", "first"))
	retired := f.seedLegacyTemplate(t, f.publish(t, "retired", "first"))
	_, err := f.agent.journal.db.Exec("DELETE FROM authority WHERE key=?", templateKey+"retired")
	mustOK(t, err)
	// Neither namespace alone proves the location of a pre-upgrade claim.
	for _, key := range []string{"tplstage-unlocated", "template-source:unlocated"} {
		_, err := f.resources.ReserveCache(ctx, key, worker.DiskCacheTemplate, f.cfg.Worker.Home, 4096, 1)
		mustOK(t, err)
	}
	before := f.resources.Status()
	f.cfg.TemplateCacheDir = filepath.Join(t.TempDir(), "moved")
	f.restart(t, nil)
	if f.agent.templateReady("kept") {
		t.Fatal("advertised a source outside the configured root")
	}
	for _, reg := range []templateRegistration{kept, retired} {
		mustOK(t, validateCachedTemplate(ctx, reg.Dir, reg.Bundle))
	}
	if st := f.resources.Status(); st.CommittedCacheBytes != before.CommittedCacheBytes || st.CommittedCacheInodes != before.CommittedCacheInodes {
		t.Fatalf("relocation credited unproven absence: %+v", st)
	}
	f.cfg.TemplateCacheDir = original
	f.restart(t, nil)
	if !f.agent.templateReady("kept") {
		t.Fatal("registration lost custody after returning to original root")
	}
	if _, err := os.Lstat(retired.Dir); !os.IsNotExist(err) {
		t.Fatalf("original root did not recover retired source: %v", err)
	}
	keys, err := f.resources.ListCacheKeys(f.cfg.Worker.Home, templateStageKeyPrefix, legacyTemplateSourcePrefix)
	mustOK(t, err)
	slices.Sort(keys)
	want := []string{kept.CacheKey, "tplstage-unlocated", "template-source:unlocated"}
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Fatalf("unexpected charges after recovery: %v", keys)
	}
}

func TestTemplateRemovalWithStoreDisabled(t *testing.T) {
	for _, mode := range []string{"configured-root", "omitted-root"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := newQuotaTemplateFixture(t)
			req := f.publish(t, "offline", "first")
			reg := f.seedLegacyTemplate(t, req)
			store, cache := f.cfg.TemplateStore, f.cfg.TemplateCacheDir
			f.cfg.TemplateStore = nil
			if mode == "omitted-root" {
				f.cfg.TemplateCacheDir = ""
			}
			registry := f.restart(t, nil)
			if f.agent.templateReady(req.TemplateID) || len(registry.installed) != 0 {
				t.Fatal("disabled store installed an online template")
			}
			_, err := f.agent.SyncTemplate(ctx, req)
			requireTemplateCode(t, err, "template_sync_unsupported")
			requireTemplateCode(t, f.agent.RemoveTemplate(ctx, f.cfg.TemplateID), "template_static_conflict")
			if st := f.resources.Status(); st.CommittedCacheBytes == 0 || st.CommittedCacheInodes == 0 {
				t.Fatal("disabling the store abandoned source custody")
			}
			mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
			if _, err := os.Stat(reg.Dir); !os.IsNotExist(err) {
				t.Fatalf("retired extraction remains: %v", err)
			}
			if st := f.resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 {
				t.Fatalf("disabled removal leaked quota: %+v", st)
			}
			requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "not_found")
			f.cfg.TemplateStore, f.cfg.TemplateCacheDir = store, cache
			registry = f.restart(t, nil)
			if len(registry.installed) != 0 || f.agent.templateReady(req.TemplateID) {
				t.Fatal("deleted template reappeared when the store returned")
			}
			requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "not_found")
		})
	}
}

func TestTemplateRemovalWithStoreDisabledChecksDependencies(t *testing.T) {
	for _, kind := range []string{"instance", "snapshot"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := newTemplateSyncFixture(t, false, nil)
			req := f.publish(t, "used", "first")
			_, err := f.agent.SyncTemplate(ctx, req)
			mustOK(t, err)
			create := f.request()
			create.TemplateID = req.TemplateID
			i, err := f.agent.Create(ctx, create)
			mustOK(t, err)
			var snap core.Snapshot
			if kind == "snapshot" {
				snap, err = f.agent.Capture(ctx, i.ID, "retained")
				mustOK(t, err)
				mustOK(t, f.agent.Remove(ctx, i.ID))
			}
			store := f.cfg.TemplateStore
			f.cfg.TemplateStore = nil
			f.restart(t, nil)
			requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_in_use")
			if kind == "snapshot" {
				var saved []byte
				mustOK(t, f.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snap.ID).Scan(&saved))
				_, err = f.agent.journal.db.Exec("UPDATE forks SET payload='invalid' WHERE id=?", snap.ID)
				mustOK(t, err)
				requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_use_unknown")
				_, err = f.agent.journal.db.Exec("UPDATE forks SET payload=? WHERE id=?", saved, snap.ID)
				mustOK(t, err)
			}
			f.cfg.TemplateStore = store
			f.restartBundles(t)
			if !f.agent.templateReady(req.TemplateID) {
				t.Fatal("refused deletion lost the registration")
			}
		})
	}
}

func TestTemplateRemovalWithStoreDisabledRequiresAuthority(t *testing.T) {
	f := newTemplateSyncFixture(t, false, nil)
	f.restart(t, nil)
	ctx := t.Context()
	req := f.publish(t, "offline", "first")
	reg := f.seedLegacyTemplate(t, req)
	f.cfg.TemplateStore = nil
	f.restart(t, nil)
	// A read failure must not be reported to the controller as absence.
	_, err := f.agent.journal.db.Exec("CREATE TEMP TABLE authority(key TEXT PRIMARY KEY)")
	mustOK(t, err)
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_unregistration_failed")
	_, err = f.agent.journal.db.Exec("DROP TABLE temp.authority")
	mustOK(t, err)
	_, err = f.agent.journal.db.Exec("UPDATE authority SET value='invalid' WHERE key=?", templateKey+req.TemplateID)
	mustOK(t, err)
	f.restart(t, nil)
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_unregistration_failed")
	mustOK(t, validateCachedTemplate(ctx, reg.Dir, reg.Bundle))
}

func TestTemplateRemovalWithStoreDisabledRequiresOriginalRoot(t *testing.T) {
	ctx := t.Context()
	f := newQuotaTemplateFixture(t)
	req := f.publish(t, "offline", "first")
	reg := f.seedLegacyTemplate(t, req)
	store, root := f.cfg.TemplateStore, f.cfg.TemplateCacheDir
	f.cfg.TemplateStore, f.cfg.TemplateCacheDir = nil, ""
	f.restart(t, nil)
	before := f.resources.Status()
	mustOK(t, os.Rename(root, root+"-original"))
	mustOK(t, os.MkdirAll(reg.Dir, 0700))
	sentinel := filepath.Join(reg.Dir, "snapshot.mem")
	mustOK(t, os.WriteFile(sentinel, []byte("preserve"), 0600))
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, req.TemplateID), "template_cache_cleanup_failed")
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "preserve" {
		t.Fatalf("removed an unowned replacement: %q, %v", data, err)
	}
	if st := f.resources.Status(); st.CommittedCacheBytes != before.CommittedCacheBytes || st.CommittedCacheInodes != before.CommittedCacheInodes {
		t.Fatalf("lost charge despite missing custody: %+v", st)
	}
	mustOK(t, os.Rename(root, root+"-unrelated"))
	mustOK(t, os.Rename(root+"-original", root))
	f.cfg.TemplateStore, f.cfg.TemplateCacheDir = store, root
	f.restart(t, nil)
	if st := f.resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 || f.agent.templateReady(req.TemplateID) {
		t.Fatalf("retirement did not finish after custody returned: %+v", st)
	}
}

func TestTemplateRecoveryRestoresRunningAndSuspendedBeforeProofs(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, false, nil)
	native := &suspensionStateEngine{stateEngine: f.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
	f.restart(t, nil)
	req := f.publish(t, "online", "build-1")
	want := f.seedLegacyTemplate(t, req).info()
	f.restart(t, native)
	var instances []core.Instance
	for _, mode := range []string{"running", "resident", "hibernate"} {
		create := f.request()
		create.TemplateID = req.TemplateID
		i, err := f.agent.Create(ctx, create)
		mustOK(t, err)
		if mode != "running" {
			i, err = f.agent.Suspend(ctx, i.ID, mode, "suspend-"+mode)
			mustOK(t, err)
		}
		instances = append(instances, i)
	}
	// A restart must work offline, without consulting the build store.
	mustOK(t, os.RemoveAll(filepath.Join(f.cfg.TemplateStore.LocalDir, req.TemplateID)))
	registry := f.restart(t, native)
	info, err := f.agent.Info(ctx)
	mustOK(t, err)
	recovered := registry.installed[req.TemplateID]
	if !slices.ContainsFunc(info.TemplateCatalog, want.Equal) || recovered.ManifestSHA256 != want.ManifestSHA256 ||
		recovered.Launch == nil || !slices.Equal(recovered.Launch.Command, []string{"/bin/sh", "-c", "exec /usr/local/bin/app"}) {
		t.Fatal("recovered worker and advertised catalog disagree")
	}
	for _, original := range instances {
		got, err := f.agent.Instance(ctx, original.ID)
		mustOK(t, err)
		sameSuspensionIdentity(t, original, got, original.State)
		if got.State != "running" {
			resumed, err := f.agent.Resume(ctx, got.ID, "resume-"+got.State)
			mustOK(t, err)
			sameSuspensionIdentity(t, original, resumed, "running")
		}
		mustOK(t, f.agent.Remove(ctx, got.ID))
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
	registry = f.restart(t, native)
	if len(registry.installed) != 0 || f.agent.templateReady(req.TemplateID) {
		t.Fatal("removed registration returned after restart")
	}
}

func TestTemplateRecoveryIsolatesLostOrCorruptCachesAndReplaysReplacement(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, false, nil)
	f.restart(t, nil)
	var replacement TemplateSyncRequest
	for _, id := range []string{"lost", "corrupt", "launch", "kept", "kept"} {
		build := "first"
		if replacement.TemplateID == id {
			build = "replacement"
		}
		req := f.publish(t, id, build)
		dir := f.seedLegacyTemplate(t, req).Dir
		switch id {
		case "lost":
			f.restart(t, nil)
			create := f.request()
			create.TemplateID = id
			_, err := f.agent.Create(ctx, create)
			mustOK(t, err)
			mustOK(t, os.RemoveAll(dir))
		case "corrupt":
			mustOK(t, os.Chmod(filepath.Join(dir, "snapshot.mem"), 0600))
			mustOK(t, os.WriteFile(filepath.Join(dir, "snapshot.mem"), []byte("damaged"), 0600))
		case "launch":
			mustOK(t, os.Chmod(filepath.Join(dir, "manifest.json"), 0600))
			mustOK(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0600))
		case "kept":
			replacement = req
		}
	}
	registry := f.restart(t, nil)
	if len(registry.installed) != 1 || registry.installed["kept"].ManifestSHA256 != replacement.ManifestSHA256 || !f.agent.templateReady("kept") {
		t.Fatalf("recovery registered wrong templates: %v", registry.installed)
	}
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, "lost"), "template_in_use")
	mustOK(t, f.agent.RemoveTemplate(ctx, "corrupt"))
	mustOK(t, f.agent.RemoveTemplate(ctx, "launch"))
}

func TestTemplateRemovalAndReplacementFenceRetainedSnapshot(t *testing.T) {
	for _, operation := range []string{"delete", "replace"} {
		t.Run(operation, func(t *testing.T) {
			ctx := t.Context()
			f := newTemplateSyncFixture(t, false, nil)
			req := f.publish(t, "online", "first")
			next := f.publish(t, req.TemplateID, "second")
			_, err := f.agent.SyncTemplate(ctx, req)
			mustOK(t, err)
			create := f.request()
			create.TemplateID = req.TemplateID
			i, err := f.agent.Create(ctx, create)
			mustOK(t, err)
			snap, err := f.agent.Capture(ctx, i.ID, "retained")
			mustOK(t, err)
			mustOK(t, f.agent.Remove(ctx, i.ID))
			change := func() error {
				if operation == "delete" {
					return f.agent.RemoveTemplate(ctx, req.TemplateID)
				}
				_, err := f.agent.SyncTemplate(ctx, next)
				return err
			}
			requireTemplateCode(t, change(), "template_in_use")
			// A private runtime backing has the same durable fork but is no
			// longer a public ready snapshot. Unknown custody must fail closed.
			_, err = f.agent.journal.db.Exec("UPDATE bindings SET phase=? WHERE id=?", suspensionBackingPhase, snap.ID)
			mustOK(t, err)
			requireTemplateCode(t, change(), "template_in_use")
			_, err = f.agent.journal.db.Exec("UPDATE bindings SET phase='ready' WHERE id=?", snap.ID)
			mustOK(t, err)
			var saved []byte
			mustOK(t, f.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snap.ID).Scan(&saved))
			_, err = f.agent.journal.db.Exec("UPDATE forks SET payload='invalid' WHERE id=?", snap.ID)
			mustOK(t, err)
			requireTemplateCode(t, change(), "template_use_unknown")
			_, err = f.agent.journal.db.Exec("UPDATE forks SET payload=? WHERE id=?", saved, snap.ID)
			mustOK(t, err)
			fork := f.request()
			fork.TemplateID = req.TemplateID
			child, err := f.agent.RestoreSandbox(ctx, snap.ID, fork)
			mustOK(t, err)
			mustOK(t, f.agent.Remove(ctx, child.ID))
			mustOK(t, f.agent.RemoveSnapshot(ctx, snap.ID))
			mustOK(t, change())
		})
	}
}
