package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func quotaTemplate(t *testing.T) (*Firecracker, TemplateConfig, fctemplate.Manifest, string) {
	t.Helper()
	f := dynamicFirecrackerFixture(t, false)
	c := f.Config()
	f.w.resources, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(c.Home), testDiskFrame(), Guaranteed)
	spec, m, path := quotaTemplateSpec(t, c)
	return f, spec, m, path
}

func quotaTemplateSpec(t *testing.T, c Config) (TemplateConfig, fctemplate.Manifest, string) {
	t.Helper()
	dir, m := buildFCTemplateDir(t, c.Firecracker, c.Kernel, 2, 256, 4, "envd", strings.Repeat("m", fcSparsePageSize), "state", nil)
	makeExt4File(t, filepath.Join(dir, "rootfs.ext4"), 4<<20, 512)
	m, err := m.Measure(dir)
	fcMust(t, err)
	writeFCTemplateManifest(t, dir, m)
	identity, err := m.Identity()
	fcMust(t, err)
	spec := TemplateConfig{ID: "online", Dir: dir, CPUCount: 2, MemoryMB: 256, DiskSizeMB: 4}
	return spec, m, filepath.Join(c.Home, "snapshots", "template-"+identity)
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

func TestFirecrackerTemplateStagingOwnership(t *testing.T) {
	c, _ := fcTemplateFixture(t, 1)
	parent := filepath.Join(c.Home, "snapshots")
	for _, name := range []string{".template-store", ".template-link", ".template-dir", ".template-interrupted"} {
		fcMust(t, os.MkdirAll(filepath.Join(parent, name), 0700))
	}
	data := filepath.Join(parent, ".template-store", "data")
	fcMust(t, os.WriteFile(data, []byte("keep"), 0600))
	fcMust(t, os.Symlink(data, filepath.Join(parent, ".template-link", fcTemplateStageMarker)))
	fcMust(t, os.Mkdir(filepath.Join(parent, ".template-dir", fcTemplateStageMarker), 0700))
	stage := filepath.Join(parent, ".template-interrupted")
	marker := filepath.Join(stage, fcTemplateStageMarker)
	rootfs, mem := filepath.Join(stage, "rootfs.ext4"), filepath.Join(stage, "snapshot.mem")
	for _, path := range []string{marker, rootfs, mem} {
		fcMust(t, os.WriteFile(path, nil, 0600))
	}
	err := removeFCTemplateStage(stage, func(path string) error {
		if path == mem {
			return os.ErrPermission
		}
		return os.RemoveAll(path)
	})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("partial cleanup: %v", err)
	}
	if _, err := os.Lstat(rootfs); !os.IsNotExist(err) {
		t.Fatalf("first payload not removed: %v", err)
	}
	for _, path := range []string{marker, mem} {
		_, err := os.Lstat(path)
		fcMust(t, err)
	}

	_, _, err = loadFCTemplate(c)
	fcMust(t, err)
	if got, err := os.ReadFile(data); err != nil || string(got) != "keep" {
		t.Fatalf("unrelated template store changed: %q, %v", got, err)
	}
	for _, name := range []string{".template-link", ".template-dir"} {
		_, err := os.Lstat(filepath.Join(parent, name, fcTemplateStageMarker))
		fcMust(t, err)
	}
	if _, err := os.Lstat(stage); !os.IsNotExist(err) {
		t.Fatalf("interrupted staging survived startup: %v", err)
	}
}

func TestFirecrackerParallelTemplateCachePublication(t *testing.T) {
	c, first := fcTemplateFixture(t, 4)
	makeExt4File(t, filepath.Join(c.TemplateDir, "rootfs.ext4"), first.RootfsBytes, 512)
	first, err := first.Measure(c.TemplateDir)
	fcMust(t, err)
	writeFCTemplateManifest(t, c.TemplateDir, first)
	firstID, err := first.Identity()
	fcMust(t, err)
	parent := filepath.Join(c.Home, "snapshots")
	fcMust(t, os.MkdirAll(parent, 0700))
	cold := fcValidatedTemplate{identity: firstID, cacheDir: filepath.Join(parent, "template-"+firstID), manifest: first}

	// A pre-existing cache that hasn't yet been charged to this authority.
	spec, second, dest := quotaTemplateSpec(t, c)
	secondID, err := second.Identity()
	fcMust(t, err)
	warm := fcValidatedTemplate{identity: secondID, cacheDir: dest, manifest: second}
	fcMust(t, publishFCTemplateDirWithQuota(c.Home, spec.Dir, &warm, nil))
	fcMust(t, os.Remove(filepath.Join(dest, "template.json")))
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), testDiskConfig(c.Home), testDiskFrame(), Guaranteed)

	// Neither validation can finish until both have entered. Force the later
	// index to fail first, then invalidate the actual staged copy at index 0.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	staged, checkedWarm := make(chan struct{}), make(chan struct{})
	validate := func(dir string, m fctemplate.Manifest) error {
		if m == first {
			close(staged)
			select {
			case <-checkedWarm:
			case <-ctx.Done():
				return ctx.Err()
			}
			if err := os.Remove(filepath.Join(dir, "snapshot.state")); err != nil {
				return err
			}
		} else {
			select {
			case <-staged:
			case <-ctx.Done():
				return ctx.Err()
			}
			defer close(checkedWarm)
		}
		return validateFCCache(dir, m)
	}
	jobs := []fcTemplatePublication{{sourceDir: c.TemplateDir, entry: &cold}, {sourceDir: spec.Dir, entry: &warm}}
	err = publishFCTemplatesWithQuota(c.Home, jobs, n, validate)
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "snapshot.state") {
		t.Fatalf("expected overlapping validation and the first template's error, got %v", err)
	}
	entries, err := os.ReadDir(parent)
	fcMust(t, err)
	if len(entries) != 1 || entries[0].Name() != filepath.Base(dest) {
		t.Fatalf("staging cleanup changed existing cache or left partial files: %v", entries)
	}
	var phase string
	fcMust(t, n.db.QueryRow("SELECT phase FROM disk_cache WHERE key=?", "template:"+secondID).Scan(&phase))
	want, err := fcTemplateCacheBytes(second)
	fcMust(t, err)
	if s := n.Status(); phase != "unknown" || s.CommittedCacheBytes != want || s.CommittedCacheInodes != DefaultTemplateCacheHostInodes {
		t.Fatalf("expected only the existing cache to retain unknown custody: %s, %d/%d", phase, s.CommittedCacheBytes, s.CommittedCacheInodes)
	}
}

func TestFirecrackerTemplateCacheInterruptedPublication(t *testing.T) {
	for _, phase := range []string{"reserving", "unknown-staging", "renamed", "unknown-renamed", "committed", "corrupt", "wrong-identity"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			c, boot := fcTemplateFixture(t, 4)
			makeExt4File(t, filepath.Join(c.TemplateDir, "rootfs.ext4"), 4<<20, 512)
			boot, err := boot.Measure(c.TemplateDir)
			fcMust(t, err)
			writeFCTemplateManifest(t, c.TemplateDir, boot)
			spec, m, dest := quotaTemplateSpec(t, c)
			identity, err := m.Identity()
			fcMust(t, err)
			bootBytes, err := fcTemplateCacheBytes(boot)
			fcMust(t, err)
			bytes, err := fcTemplateCacheBytes(m)
			fcMust(t, err)
			disk := testDiskConfig(filepath.Dir(c.Home))
			disk.CacheBudgetBytes = bootBytes + bytes
			disk.CacheBudgetInodes = 2 * DefaultTemplateCacheHostInodes
			state := filepath.Join(t.TempDir(), "resources")
			n, _ := openDiskNumeric(t, state, disk, testDiskFrame(), Guaranteed)
			_, bootDir, err := loadFCTemplateWithQuota(c, n)
			fcMust(t, err)
			bootInfo, err := os.Stat(bootDir)
			fcMust(t, err)
			claim, err := n.ReserveCache(ctx, "template:"+identity, DiskCacheTemplate, c.Home, bytes, DefaultTemplateCacheHostInodes)
			fcMust(t, err)
			var published os.FileInfo
			stage := filepath.Join(filepath.Dir(dest), ".template-interrupted")
			switch phase {
			case "reserving", "unknown-staging":
				fcMust(t, os.Mkdir(stage, 0700))
				fcMust(t, os.WriteFile(filepath.Join(stage, fcTemplateStageMarker), nil, 0600))
				fcMust(t, os.WriteFile(filepath.Join(stage, "snapshot.mem"), []byte("partial"), 0600))
			default:
				// Publish real, synced copies without settling the outstanding claim.
				entry := fcValidatedTemplate{identity: identity, cacheDir: dest, manifest: m}
				fcMust(t, publishFCTemplateDirWithQuota(c.Home, spec.Dir, &entry, nil))
				published, err = os.Stat(dest)
				fcMust(t, err)
				switch phase {
				case "corrupt":
					fcMust(t, os.Remove(filepath.Join(dest, "snapshot.state")))
				case "wrong-identity":
					fcMust(t, os.Remove(filepath.Join(dest, "template.json")))
					writeFCTemplateManifest(t, dest, boot)
				case "committed":
					fcMust(t, claim.Commit(0, 5))
				}
			}
			if strings.HasPrefix(phase, "unknown-") {
				fcMust(t, claim.MarkUnknown("interrupted"))
			}
			// An interrupted static registration must also be reusable before
			// the loader tries to reserve its immutable identity.
			bootID, err := boot.Identity()
			fcMust(t, err)
			fcMust(t, n.MarkCacheUnknown("template:"+bootID, c.Home, "interrupted"))
			fcMust(t, n.Close())
			n, _ = openDiskNumeric(t, state, disk, testDiskFrame(), Guaranteed)
			loaded, cache, err := loadFCTemplateWithQuota(c, n)
			fcMust(t, err)
			info, err := os.Stat(cache)
			fcMust(t, err)
			if !os.SameFile(bootInfo, info) || loaded != boot {
				t.Fatal("startup replaced the static template")
			}
			if _, err := os.Lstat(stage); !os.IsNotExist(err) {
				t.Fatalf("staging survived restart: %v", err)
			}
			if pending, err := n.HasResponsibility(); err != nil || pending {
				t.Fatalf("startup left unsettled quota: %v, %v", pending, err)
			}
			checkCharge := func(dynamic bool) {
				t.Helper()
				wantBytes, wantInodes := bootBytes, DefaultTemplateCacheHostInodes
				if dynamic {
					wantBytes += bytes
					wantInodes += DefaultTemplateCacheHostInodes
				}
				if st := n.Status(); st.CommittedCacheBytes != wantBytes || st.CommittedCacheInodes != wantInodes {
					t.Fatalf("cache charge %d/%d, want %d/%d", st.CommittedCacheBytes, st.CommittedCacheInodes, wantBytes, wantInodes)
				}
			}
			reused := published != nil && phase != "corrupt" && phase != "wrong-identity"
			checkCharge(reused)
			if reused {
				info, err := os.Stat(dest)
				fcMust(t, err)
				if !os.SameFile(published, info) {
					t.Fatal("interrupted valid cache was replaced")
				}
				fcMust(t, validateFCCache(dest, m))
			} else if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("interrupted cache not absent: %v", err)
			}
			f := &Firecracker{w: &Worker{config: c, resources: n}, template: cache, validatedTemplate: boot, validatedIdentity: bootID}
			_, err = f.RegisterTemplate(ctx, spec)
			fcMust(t, err)
			fcMust(t, validateFCCache(dest, m))
			if reused {
				// The interrupted publisher ran without quota. Registration must
				// inspect the existing cache inode before handing it to a VM.
				noReopen := watchRootfsOpens(t, filepath.Join(dest, "rootfs.ext4"))
				_, err = validateFCRootfsWithQuota(dest, spec.DiskSizeMB, n)
				fcMust(t, err)
				noReopen()
			}
			checkCharge(true)
			fcMust(t, f.UnregisterTemplate(spec.ID))
			checkCharge(false)
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("last unregister left cache: %v", err)
			}
			f.RetireTemplateCache(bootID)
			fcMust(t, validateFCCache(cache, boot))
			checkCharge(false)
		})
	}
}

// Force the invalid-cache branch while a durable reader still needs the
// immutable files. The missing publication metadata must not authorize unlink.
func recoverDependentTemplate(t *testing.T, f *Firecracker, dir string, m fctemplate.Manifest) {
	t.Helper()
	n := f.w.resources
	identity, err := m.Identity()
	fcMust(t, err)
	fcMust(t, n.MarkCacheUnknown("template:"+identity, f.w.config.Home, "interrupted"))
	fcMust(t, os.Remove(filepath.Join(dir, "template.json")))
	before, err := os.Stat(filepath.Join(dir, "snapshot.mem"))
	fcMust(t, err)
	fcMust(t, n.Close())
	f.w.resources, _ = openDiskNumeric(t, n.cfg.StateDir, n.cfg.Disk, testDiskFrame(), Guaranteed)
	fcMust(t, reconcileFCTemplateCache(f.w.config.Home, nil, nil, f.w.resources))
	after, err := os.Stat(filepath.Join(dir, "snapshot.mem"))
	fcMust(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("recovery replaced a live template backing")
	}
	requireTemplateCache(t, f, dir, m, true)
}

func TestFirecrackerTemplateRetireOfflineRegistration(t *testing.T) {
	f, spec, m, dir := quotaTemplate(t)
	meta, err := f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	f.RetireTemplateCache(meta.ManifestSHA256)
	requireTemplateCache(t, f, dir, m, true)
	// A fresh registry has no dynamic handle to unregister.
	restarted := &Firecracker{w: f.w, templates: f.templates, templateOrder: f.templateOrder}
	restarted.RetireTemplateCache(meta.ManifestSHA256)
	requireTemplateCache(t, restarted, dir, m, false)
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
	// Rebuild the same input path with different ext4 geometry but the same
	// raw size. The replacement must not inherit the old cached inode ceiling.
	rootfs := filepath.Join(spec.Dir, "rootfs.ext4")
	makeExt4File(t, rootfs, m.RootfsBytes, 1024)
	want, err := firecracker.InspectRootfsExt4(rootfs)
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
	noReopen := watchRootfsOpens(t, filepath.Join(newDir, "rootfs.ext4"))
	geometry, err := validateFCRootfsWithQuota(newDir, spec.DiskSizeMB, f.w.resources)
	if err != nil || geometry != want {
		t.Fatalf("replacement geometry: %+v, want %+v, err=%v", geometry, want, err)
	}
	noReopen()
	fcMust(t, f.UnregisterTemplate(spec.ID))
	requireTemplateCache(t, f, newDir, next, false)
}

func TestFirecrackerTemplateGuestInodesAcrossRestores(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, _, i := fcCycleFixture(t)
	ctx := t.Context()
	n := f.w.resources
	check := func(id string, extraHost int64) {
		t.Helper()
		geom, err := firecracker.InspectRootfsExt4(filepath.Join(f.vmDir(id), "rootfs.ext4"))
		fcMust(t, err)
		var guest, host int64
		fcMust(t, n.readHandle().QueryRow("SELECT guest_inodes,disk_inodes FROM disk_resident WHERE sid=?", id).Scan(&guest, &host))
		if guest != int64(geom.InodesCount) || host != n.SandboxHostInodeDemand()+extraHost || n.Status().CommittedDiskInodes != host {
			t.Fatalf("%s: guest=%d host=%d, want guest=%d host=%d", id, guest, host, geom.InodesCount, n.SandboxHostInodeDemand()+extraHost)
		}
	}
	check(i.ID, 0)

	// Same raw size, different ext4 ceilings: neither restore may use the
	// cached template's geometry or charge guest inodes to the host pool.
	disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
	makeExt4File(t, disk, SandboxDiskDemand(i.DiskSizeMB), 1024)
	compact, resume := fcHibernate(t, f, i, "compact")
	fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, compact, resume))
	check(i.ID, 4) // materialization directory, memory, state and retained diff

	makeExt4File(t, disk, SandboxDiskDemand(i.DiskSizeMB), 2048)
	raw := fcCycleSnapshot(i, "raw")
	_, err := f.Capture(ctx, i, raw.ID)
	fcMust(t, err)
	fcMust(t, f.Remove(ctx, i))
	fork := i
	fork.ID, fork.AccessToken = "fork", strings.Repeat("b", 64)
	_, err = f.Restore(ctx, fork, core.Storage{}, raw)
	fcMust(t, err)
	check(fork.ID, 0)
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
	recoverDependentTemplate(t, f, dir, m)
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
	recoverDependentTemplate(t, f, dir, m)
	fcMust(t, meta.prove(ctx, snapshot))
	fcMust(t, f.RemoveSnapshot(ctx, s))
	requireTemplateCache(t, f, dir, m, false)
}
