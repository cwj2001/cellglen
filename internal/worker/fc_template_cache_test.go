package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

func quotaTemplate(t *testing.T) (*Firecracker, TemplateConfig, fctemplate.Manifest, string) {
	t.Helper()
	f := dynamicFirecrackerFixture(t, false)
	c := f.Config()
	f.w.resources, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(c.Home), testDiskFrame(), Guaranteed)
	dir, m := buildFCTemplateDir(t, c.Firecracker, c.Kernel, 2, 256, 4, "envd", strings.Repeat("m", fcSparsePageSize), "state", nil)
	makeExt4File(t, filepath.Join(dir, "rootfs.ext4"), 4<<20, 512)
	m, err := m.Measure(dir)
	fcMust(t, err)
	writeFCTemplateManifest(t, dir, m)
	identity, err := m.Identity()
	fcMust(t, err)
	spec := TemplateConfig{ID: "online", Dir: dir, CPUCount: 2, MemoryMB: 256, DiskSizeMB: 4}
	return f, spec, m, filepath.Join(c.Home, "snapshots", "template-"+identity)
}

func requireTemplateCache(t *testing.T, f *Firecracker, dir string, m fctemplate.Manifest, present bool) {
	t.Helper()
	status := f.w.resources.Status()
	if !present {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) || status.CommittedCacheBytes != 0 || status.CommittedCacheInodes != 0 {
			t.Fatalf("cache still owned: %v, bytes=%d inodes=%d", err, status.CommittedCacheBytes, status.CommittedCacheInodes)
		}
		return
	}
	fcMust(t, m.ValidateArtifacts(dir))
	bytes, err := fcTemplateCacheBytes(m)
	fcMust(t, err)
	if status.CommittedCacheBytes != bytes || status.CommittedCacheInodes != DefaultTemplateCacheHostInodes {
		t.Fatalf("cache charge = %d bytes, %d inodes, want one immutable identity", status.CommittedCacheBytes, status.CommittedCacheInodes)
	}
}

func TestFirecrackerDynamicTemplateCacheLastRegistrationAndReader(t *testing.T) {
	for _, tc := range []string{"single", "shared", "pinned", "reopen"} {
		t.Run(tc, func(t *testing.T) {
			f, spec, m, dir := quotaTemplate(t)
			_, err := f.RegisterTemplate(t.Context(), spec)
			fcMust(t, err)
			requireTemplateCache(t, f, dir, m, true)
			switch tc {
			case "shared":
				alias := spec
				alias.ID = "alias"
				_, err = f.RegisterTemplate(t.Context(), alias)
				fcMust(t, err)
				fcMust(t, f.UnregisterTemplate(alias.ID))
				requireTemplateCache(t, f, dir, m, true)
			case "pinned":
				entry, ok := f.pinTemplate(spec.ID)
				if !ok {
					t.Fatal("registered reader could not pin template")
				}
				removed := make(chan error, 1)
				go func() { removed <- f.UnregisterTemplate(spec.ID) }()
				fcMust(t, <-removed)
				requireTemplateCache(t, f, entry.cacheDir, m, true)
				f.releaseTemplate(entry.cache)
				requireTemplateCache(t, f, dir, m, false)
				return
			case "reopen":
				// A fresh registry receives a reused claim, not the publishing handle.
				f = &Firecracker{w: f.w, templates: f.templates, templateOrder: f.templateOrder}
				_, err = f.RegisterTemplate(t.Context(), spec)
				fcMust(t, err)
				requireTemplateCache(t, f, dir, m, true)
			}
			fcMust(t, f.UnregisterTemplate(spec.ID))
			requireTemplateCache(t, f, dir, m, false)
		})
	}
}

func TestFirecrackerDynamicTemplateStaticCacheSurvives(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		f := dynamicFirecrackerFixture(t, legacy)
		c := f.Config()
		spec := TemplateConfig{Dir: c.TemplateDir, CPUCount: c.CPUCount, MemoryMB: c.MemoryMB, DiskSizeMB: c.DiskSizeMB}
		if !legacy {
			spec = c.Templates[0]
		}
		spec.ID = "alias"
		meta, err := f.RegisterTemplate(t.Context(), spec)
		fcMust(t, err)
		fcMust(t, f.UnregisterTemplate(spec.ID))
		fcMust(t, meta.Manifest.ValidateArtifacts(filepath.Join(c.Home, "snapshots", "template-"+meta.ManifestSHA256)))
	}
}

// Cancel on the first context observation after the atomic cache rename, never
// on an arbitrary timer or after a guessed number of source reads.
type cancelPublishedTemplate struct {
	context.Context
	cancel context.CancelFunc
	dir    string
}

func (c cancelPublishedTemplate) Err() error {
	if _, err := os.Stat(filepath.Join(c.dir, "template.json")); err == nil {
		c.cancel()
	}
	return c.Context.Err()
}

func TestFirecrackerDynamicTemplatePostPublishCancellationAndReplacement(t *testing.T) {
	f, spec, m, dir := quotaTemplate(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := f.RegisterTemplate(cancelPublishedTemplate{ctx, cancel, dir}, spec)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("post-publication cancellation = %v", err)
	}
	requireTemplateCache(t, f, dir, m, false)
	_, err = f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	fcMust(t, os.WriteFile(filepath.Join(spec.Dir, "snapshot.state"), []byte("new state"), 0600))
	next, err := m.Measure(spec.Dir)
	fcMust(t, err)
	writeFCTemplateManifest(t, spec.Dir, next)
	identity, err := next.Identity()
	fcMust(t, err)
	newDir := filepath.Join(filepath.Dir(dir), "template-"+identity)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	_, err = f.RegisterTemplate(cancelPublishedTemplate{ctx, cancel, newDir}, spec)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled replacement = %v", err)
	}
	if _, err := os.Stat(newDir); !os.IsNotExist(err) {
		t.Fatalf("cancelled replacement retained: %v", err)
	}
	requireTemplateCache(t, f, dir, m, true)
	_, err = f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("superseded cache not reclaimed: %v", err)
	}
	requireTemplateCache(t, f, newDir, next, true)
	fcMust(t, f.UnregisterTemplate(spec.ID))
	requireTemplateCache(t, f, newDir, next, false)
}

func TestFirecrackerDynamicTemplateCacheRetainedByVMOrigin(t *testing.T) {
	f, spec, m, dir := quotaTemplate(t)
	f.driver = &fcAbsentDriver{}
	_, err := f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	i := dynamicFCInstance(spec)
	fcMust(t, os.Mkdir(f.vmDir(i.ID), 0700))
	fcMust(t, f.writeVMOrigin(i.ID, fcVMOrigin{fcSnapshotBase: fcTemplateSnapshotBase(filepath.Base(dir), m)}))
	fcMust(t, f.UnregisterTemplate(spec.ID))
	requireTemplateCache(t, f, dir, m, true)
	fcMust(t, f.Remove(t.Context(), i))
	requireTemplateCache(t, f, dir, m, false)
}

func TestFirecrackerDynamicTemplateCacheRetainedByDiff(t *testing.T) {
	f, spec, m, dir := quotaTemplate(t)
	ctx := t.Context()
	_, err := f.RegisterTemplate(ctx, spec)
	fcMust(t, err)
	s := core.Snapshot{ID: "p-retained", EngineRef: "platform-p-retained:capture"}
	snapshot := filepath.Join(filepath.Dir(dir), s.ID)
	fcMust(t, os.Mkdir(snapshot, 0700))
	fcSparseDisk(t, filepath.Join(snapshot, "snapshot.mem"), m.SnapshotMemBytes)
	fcMust(t, os.WriteFile(filepath.Join(snapshot, "snapshot.state"), []byte("suspended"), 0600))
	base, err := fcTemplateSnapshotBase(filepath.Base(dir), m).open(ctx, dir)
	fcMust(t, err)
	meta, err := (fcHibernationSource{rootfs: filepath.Join(spec.Dir, "rootfs.ext4"), templateID: spec.ID, base: base, dirtyRAM: true}).encode(ctx, snapshot)
	base.close()
	fcMust(t, err)
	if meta.BaseSnapshotID != filepath.Base(dir) {
		t.Fatal("fixture did not produce a dependent diff")
	}
	fcMust(t, writeFCSizedDescriptor(snapshot, "sandbox", spec.ID, meta.sizes()))
	fcMust(t, os.Remove(filepath.Join(snapshot, "snapshot.mem")))
	fcMust(t, os.Remove(filepath.Join(snapshot, "snapshot.state")))
	fcMust(t, writeSynced(filepath.Join(snapshot, "complete")))
	fcMust(t, f.UnregisterTemplate(spec.ID))
	requireTemplateCache(t, f, dir, m, true)
	fcMust(t, meta.prove(ctx, snapshot))
	fcMust(t, f.RemoveSnapshot(ctx, s))
	requireTemplateCache(t, f, dir, m, false)
}
