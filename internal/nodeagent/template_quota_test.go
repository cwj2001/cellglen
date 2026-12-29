package nodeagent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type observedTemplateStore struct {
	templatebuild.ArtifactStore
	read func()
}

type observedBundle struct {
	io.ReadCloser
	first func()
}

func (s observedTemplateStore) OpenBundle(ctx context.Context, id, build string) (io.ReadCloser, templatebuild.BundleManifest, error) {
	r, manifest, err := s.ArtifactStore.OpenBundle(ctx, id, build)
	return &observedBundle{r, s.read}, manifest, err
}

func (b *observedBundle) Read(p []byte) (int, error) {
	if b.first != nil {
		b.first()
		b.first = nil
	}
	return b.ReadCloser.Read(p)
}

func newQuotaTemplateFixture(t *testing.T) templateSyncFixture {
	t.Helper()
	f := quotaTemplateHarness(t)
	f.restart(t, nil)
	return f
}

func quotaTemplateHarness(t *testing.T) templateSyncFixture {
	t.Helper()
	base := t.TempDir()
	_, _, resources, _ := openDiskCheckpointTestAgent(t, base, 4<<20)
	h := newHarnessConfig(t, resources, 21000, 21010)
	h.cfg.TemplateCacheDir = filepath.Join(base, "cache")
	h.cfg.TemplateStore = &templatebuild.StoreConfig{LocalDir: filepath.Join(base, "bundles")}
	store, err := templatebuild.OpenStore(*h.cfg.TemplateStore)
	mustOK(t, err)
	return templateSyncFixture{harness: h, store: store}
}

func TestTemplateSyncQuotaBeforeExpansionAndCleanup(t *testing.T) {
	ctx := t.Context()
	f := quotaTemplateHarness(t)
	engine := f.restartBundles(t)
	resources, store := f.resources, f.store
	req := f.publish(t, "app", "first")
	reads := 0
	f.agent.templateStore = observedTemplateStore{store, func() {
		reads++
		st := resources.Status()
		if st.CommittedCacheBytes < 1<<20 || st.CommittedCacheInodes < 6 {
			t.Errorf("bundle read before expanded bytes and inodes were reserved: %+v", st)
		}
	}}
	budget := resources.Status()
	for _, limit := range []struct{ bytes, inodes int64 }{{budget.CacheBudgetBytes - (1 << 20), 1}, {1, budget.CacheBudgetInodes - 5}} {
		hold, err := resources.ReserveCache(ctx, "other", worker.DiskCacheStaging, f.cfg.Worker.Home, limit.bytes, limit.inodes)
		mustOK(t, err)
		_, err = f.agent.SyncTemplate(ctx, req)
		requireTemplateCode(t, err, "node_capacity")
		mustOK(t, hold.Release())
		if reads != 0 || len(f.bundleEntries(t)) != 0 {
			t.Fatal("refused sync read or expanded the bundle")
		}
	}
	bad := f.publish(t, "bad", "broken")
	path := filepath.Join(f.cfg.TemplateStore.LocalDir, bad.TemplateID, bad.BuildID, "bundle.tar.zst")
	mustOK(t, os.Truncate(path, 8))
	_, err := f.agent.SyncTemplate(ctx, bad)
	if err == nil {
		t.Fatal("truncated bundle installed")
	}
	checkEmpty := func() {
		t.Helper()
		if st := resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 || len(f.bundleEntries(t)) != 0 {
			t.Fatalf("leaked cache or quota: %+v", st)
		}
	}
	checkEmpty()
	// Fail the durable write after the worker accepted the cache. Both the
	// registry and disk reservation must roll back, including on replacement.
	failWrite := func() {
		t.Helper()
		_, err := f.agent.journal.db.Exec(`CREATE TEMP TRIGGER fail_template BEFORE INSERT ON authority
			WHEN NEW.key GLOB 'dynamic-template:*' BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		mustOK(t, err)
	}
	clearFault := func() {
		t.Helper()
		_, err := f.agent.journal.db.Exec("DROP TRIGGER fail_template")
		mustOK(t, err)
	}
	failWrite()
	_, err = f.agent.SyncTemplate(ctx, req)
	requireTemplateCode(t, err, "template_registration_failed")
	clearFault()
	checkEmpty()
	if _, release, ok := engine.AcquireTemplatePin(req.TemplateID); ok {
		release()
		t.Fatal("native registration survived failed journal publication")
	}
	_, err = f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	first := resources.Status()
	failWrite()
	_, err = f.agent.SyncTemplate(ctx, f.publish(t, req.TemplateID, "replacement"))
	requireTemplateCode(t, err, "template_registration_failed")
	clearFault()
	got, release, ok := engine.AcquireTemplatePin(req.TemplateID)
	if !ok || got.ManifestSHA256 != req.ManifestSHA256 {
		t.Fatal("failed publication displaced original worker registration")
	}
	release()
	if first.CommittedCacheBytes < 1<<20 || first.CommittedCacheInodes != worker.DefaultTemplateCacheHostInodes || len(f.bundleEntries(t)) != 1 {
		t.Fatalf("durable copy not covered: %+v", first)
	}
	_, err = f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	f.restartBundles(t)
	if st := resources.Status(); st.CommittedCacheBytes != first.CommittedCacheBytes || st.CommittedCacheInodes != first.CommittedCacheInodes {
		t.Fatalf("staging charge retained across replay/restart: %+v", st)
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
	checkEmpty()
}
