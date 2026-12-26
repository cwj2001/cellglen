package worker

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"golang.org/x/sys/unix"
)

func packWorkerTemplate(t *testing.T, spec TemplateConfig) (TemplateBundleSource, func(context.Context, string) error) {
	t.Helper()
	var stream bytes.Buffer
	bundle, err := templatebuild.PackBundle(t.Context(), spec.ID, "build", spec.Dir, &stream)
	fcMust(t, err)
	files := make([]TemplateBundleFile, len(bundle.Files))
	for i, file := range bundle.Files {
		files[i] = TemplateBundleFile{Name: file.Name, RawBytes: file.RawBytes, RawSHA256: cmp.Or(file.RawSHA256, file.RootSHA256)}
	}
	return TemplateBundleSource{ID: spec.ID, ManifestSHA256: bundle.ManifestSHA256, Profile: bundle.Profile, Files: files}, func(ctx context.Context, dir string) error {
		_, err := templatebuild.UnpackBundle(ctx, bytes.NewReader(stream.Bytes()), bundle, dir)
		return err
	}
}

func TestTemplateDigestCacheRolloverKeepsRecentArtifacts(t *testing.T) {
	var cache fcDigestCache
	for bundle := range len(cache.order) {
		chunked := bundle%2 != 0
		stamps := [3]fcFileStamp{}
		for i := range stamps {
			stamps[i].ino = uint64(bundle*len(stamps) + i + 1)
			cache.store(stamps[i], chunked, fmt.Sprint(stamps[i].ino))
		}
		for _, stamp := range stamps {
			if digest, ok := cache.load(stamp, chunked); !ok || digest != fmt.Sprint(stamp.ino) {
				t.Fatalf("alias would rehash an artifact just verified for bundle %d", bundle)
			}
		}
	}
	if _, ok := cache.load(fcFileStamp{ino: 1}, false); ok {
		t.Fatal("old verification witnesses outlived the bounded cache")
	}
}

func TestFirecrackerBundleSingleCopyAndPhysicalQuota(t *testing.T) {
	for _, schema := range []string{fctemplate.Schema, fctemplate.SchemaV3} {
		t.Run(schema[len(schema)-1:], func(t *testing.T) {
			f := dynamicFirecrackerFixture(t, false)
			spec, m, _ := quotaTemplateSpec(t, f.Config())
			m.Schema = schema
			m, err := m.Measure(spec.Dir)
			fcMust(t, err)
			writeFCTemplateManifest(t, spec.Dir, m)
			fcMust(t, fctemplate.WriteAppManifest(fctemplate.BuildOptions{Out: spec.Dir, StartCmd: "exec /application"}))
			// The digest-keyed identifier is valid for both field-only worker
			// configuration and installation, not just for controller routing.
			spec.ID = "tpl-" + m.RootfsSHA256
			fcMust(t, ValidateTemplatesFields(Config{Templates: []TemplateConfig{spec}}, true))
			src, unpack := packWorkerTemplate(t, spec)
			disk := testDiskConfig(f.w.config.Home)
			disk.CacheBudgetBytes = TemplateBundleCacheBytes(src.Files)
			disk.CacheBudgetInodes = DefaultTemplateCacheHostInodes
			f.w.resources, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), disk, testDiskFrame(), Guaranteed)
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			fcMust(t, err)
			defer unix.Close(fd)
			prepared, err := f.PrepareTemplateBundle(t.Context(), src, 0, func(ctx context.Context, stage string) error {
				if err := unpack(ctx, stage); err != nil {
					return err
				}
				// Lstat, chmod, and syncing the inode do not read file contents.
				// Observe the staged inode across rename to catch any rehash.
				for _, name := range []string{"snapshot.mem", "snapshot.state"} {
					if _, err := unix.InotifyAddWatch(fd, filepath.Join(stage, name), unix.IN_ACCESS); err != nil {
						return err
					}
				}
				return nil
			})
			fcMust(t, err)
			defer prepared.Release()
			if _, _, ok := f.AcquireTemplatePin(src.ID); ok {
				t.Fatal("preparing files published the logical alias before authority commit")
			}
			update, err := prepared.StagePublication()
			fcMust(t, err)
			if cleanup := update(true); cleanup != nil {
				cleanup()
			}
			meta := prepared.Metadata()
			if meta.Manifest != m || meta.Launch == nil || !slices.Equal(meta.Launch.Command, []string{"/bin/sh", "-c", "exec /application"}) {
				t.Fatalf("incorrect installed template or launch manifest: %+v", meta)
			}
			prepared.Release()
			alias := src
			alias.ID = "same-content"
			other, err := f.InstallTemplateBundle(t.Context(), alias, func(context.Context, string) error { return errors.New("alias fetched an already verified bundle") })
			fcMust(t, err)
			if other.ID != alias.ID || other.ManifestSHA256 != meta.ManifestSHA256 {
				t.Fatalf("wrong alias metadata: %+v", other)
			}
			var events [4096]byte
			if n, err := unix.Read(fd, events[:]); !errors.Is(err, unix.EAGAIN) {
				t.Fatalf("cold install or resident alias re-read authenticated restore data: %d bytes, %v", n, err)
			}
			dir := f.templateBundleDir(src.ManifestSHA256)
			entries, err := os.ReadDir(dir)
			fcMust(t, err)
			if len(entries) != len(src.Files) {
				t.Fatalf("expected only bundle members in physical cache, got %v", entries)
			}
			var physicalBytes int64
			for _, entry := range entries {
				info, err := entry.Info()
				fcMust(t, err)
				physicalBytes += info.Size()
				if got, want := info.Mode().Perm(), templateBundleMode(entry.Name()); got != want {
					t.Fatalf("%s mode = %o, want %o", entry.Name(), got, want)
				}
			}
			if got := TemplateBundleCacheBytes(src.Files); got != physicalBytes {
				t.Fatalf("physical reservation = %d, bundle files = %d", got, physicalBytes)
			}
			keys, err := f.w.resources.ListCacheKeys(f.w.config.Home, "template:", "template-cache:")
			fcMust(t, err)
			status := f.w.resources.Status()
			if !slices.Equal(keys, []string{"template:" + src.ManifestSHA256}) || status.CommittedCacheBytes != physicalBytes || status.CommittedCacheInodes != DefaultTemplateCacheHostInodes {
				t.Fatalf("physical alias quota duplicated: keys=%q bytes=%d inodes=%d", keys, status.CommittedCacheBytes, status.CommittedCacheInodes)
			}
			fcMust(t, f.UnregisterTemplate(src.ID))
			if !f.TemplateBundleResident(alias.ManifestSHA256) {
				t.Fatal("removing one alias removed the shared backing")
			}
			_, release, ok := f.AcquireTemplatePin(alias.ID)
			if !ok {
				t.Fatal("remaining alias could not be pinned")
			}
			fcMust(t, f.UnregisterTemplate(alias.ID))
			if !f.TemplateBundleResident(alias.ManifestSHA256) {
				t.Fatal("last alias removal unlinked a pinned backing")
			}
			release()
			release()
			requireTemplateCache(t, f, dir, m, false)
		})
	}
}

func TestFirecrackerBundleCoalescesColdAliasesAndRejectsCorruption(t *testing.T) {
	f, spec, m, dir := quotaTemplate(t)
	src, unpack := packWorkerTemplate(t, spec)
	invalid := src
	invalid.Files = slices.Clone(src.Files)
	invalid.Files[len(invalid.Files)-2].RawSHA256 = m.RootfsSHA256
	if _, err := f.InstallTemplateBundle(t.Context(), invalid, unpack); err == nil {
		t.Fatal("cold install accepted artifact metadata inconsistent with the template identity")
	}
	requireTemplateCache(t, f, dir, m, false)
	fetched := make(chan struct{})
	unblock := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var loads atomic.Int32
	load := func(ctx context.Context, stage string) error {
		if loads.Add(1) == 1 {
			close(fetched)
		}
		select {
		case <-unblock:
			return unpack(ctx, stage)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	wg.Go(func() {
		_, err := f.InstallTemplateBundle(ctx, src, load)
		results <- err
	})
	select {
	case <-fetched:
	case err := <-results:
		t.Fatalf("cold install failed before unpack: %v", err)
	case <-ctx.Done():
		t.Fatal("cold install never reached unpack")
	}
	alias := src
	alias.ID = "alias"
	wg.Go(func() {
		_, err := f.InstallTemplateBundle(ctx, alias, load)
		results <- err
	})
	// Stalled transfer has already reserved disk and cannot be reclaimed.
	size := TemplateBundleCacheBytes(src.Files)
	ids, freed, err := f.EvictIdleTemplates(size, size, func([]string) bool { return true })
	if !errors.Is(err, ErrResourceUnavailable) || len(ids) != 0 || freed != 0 {
		t.Errorf("in-flight install yielded its reservation: %q %d %v", ids, freed, err)
	}
	close(unblock)
	wg.Wait()
	fcMust(t, <-results)
	fcMust(t, <-results)
	if loads.Load() != 1 {
		t.Fatalf("same identity was unpacked %d times", loads.Load())
	}
	path := filepath.Join(dir, "snapshot.state")
	old, err := os.Stat(path)
	fcMust(t, err)
	fcMust(t, os.Chmod(path, 0600))
	fcMust(t, os.WriteFile(path, []byte(strings.Repeat("x", int(old.Size()))), 0400))
	fcMust(t, os.Chmod(path, old.Mode().Perm()))
	fcMust(t, os.Chtimes(path, old.ModTime(), old.ModTime()))
	wrong := src
	wrong.ID = "corrupted-alias"
	if _, err := f.InstallTemplateBundle(ctx, wrong, load); !errors.Is(err, ErrTemplateBundleCorrupt) || loads.Load() != 1 {
		t.Fatalf("cache did not reject same-size/same-mtime corruption without replacing the backing: %v", err)
	}
	if _, _, ok := f.AcquireTemplatePin(wrong.ID); ok {
		t.Fatal("corrupt cache published a new alias")
	}
	fcMust(t, f.UnregisterTemplate(src.ID))
	fcMust(t, f.UnregisterTemplate(alias.ID))
	requireTemplateCache(t, f, dir, m, false)
}

func TestFirecrackerBundleLRUSkipsBackingsAndEvictsAllIdleAliases(t *testing.T) {
	f := dynamicFirecrackerFixture(t, false)
	ctx := t.Context()
	static := f.w.config.Templates[0]
	static.ID = "static-alias"
	staticSource, _ := packWorkerTemplate(t, static)
	_, err := f.InstallTemplateBundle(ctx, staticSource, nil)
	fcMust(t, err)

	sources := make(map[string]TemplateBundleSource)
	var occupied int64
	c := f.w.config
	for _, name := range []string{"vm", "diff", "journal", "pinned", "touched", "remote"} {
		dir, m := buildFCTemplateDir(t, c.Firecracker, c.Kernel, 2, 256, 1, "envd", strings.Repeat("m", fcSparsePageSize), name, nil)
		spec := TemplateConfig{ID: name, Dir: dir, CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}
		src, unpack := packWorkerTemplate(t, spec)
		_, err := f.InstallTemplateBundle(ctx, src, unpack)
		fcMust(t, err)
		occupied += TemplateBundleCacheBytes(src.Files)
		sources[name] = src
	}

	vm := sources["vm"]
	base := f.templateBundleDir(vm.ManifestSHA256)
	meta, release, ok := f.AcquireTemplatePin(vm.ID)
	if !ok {
		t.Fatal("missing VM template")
	}
	fcMust(t, os.Mkdir(f.vmDir("sandbox"), 0700))
	fcMust(t, f.writeVMOrigin("sandbox", fcVMOrigin{fcSnapshotBase: fcTemplateSnapshotBase(filepath.Base(base), meta.Manifest)}))
	release()

	diff := sources["diff"]
	meta, release, ok = f.AcquireTemplatePin(diff.ID)
	if !ok {
		t.Fatal("missing diff template")
	}
	base = f.templateBundleDir(diff.ManifestSHA256)
	snapshot := filepath.Join(c.Home, "snapshots", "local-diff")
	fcMust(t, os.Mkdir(snapshot, 0700))
	fcSparseDisk(t, filepath.Join(snapshot, "snapshot.mem"), meta.Manifest.SnapshotMemBytes)
	fcMust(t, os.WriteFile(filepath.Join(snapshot, "snapshot.state"), []byte("suspended"), 0600))
	verified, err := fcTemplateSnapshotBase(filepath.Base(base), meta.Manifest).open(ctx, base)
	fcMust(t, err)
	retained, err := (fcHibernationSource{rootfs: filepath.Join(base, "rootfs.ext4"), templateID: diff.ID, base: verified, dirtyRAM: true}).encode(ctx, snapshot)
	verified.close()
	fcMust(t, err)
	if retained.BaseSnapshotID != filepath.Base(base) {
		t.Fatal("fixture did not retain a diff from the immutable base")
	}
	release()

	_, releasePin, ok := f.AcquireTemplatePin("pinned")
	if !ok {
		t.Fatal("missing pin-only template")
	}
	defer releasePin()
	remote := sources["remote"]
	aliases := []string{remote.ID}
	for i := range 127 {
		remote.ID = fmt.Sprintf("remote-%03d", i)
		_, err := f.InstallTemplateBundle(ctx, remote, nil)
		fcMust(t, err)
		aliases = append(aliases, remote.ID)
	}
	_, touch, ok := f.AcquireTemplatePin("touched")
	if !ok {
		t.Fatal("missing idle template")
	}
	touch() // Older installation is now more recent than every remote alias.
	want := TemplateBundleCacheBytes(remote.Files)
	evicted, freed, err := f.EvictIdleTemplates(want, occupied, func(ids []string) bool {
		return !slices.Contains(ids, "journal")
	})
	fcMust(t, err)
	if !slices.Equal(evicted, aliases) || freed != want || f.TemplateBundleResident(remote.ManifestSHA256) {
		t.Fatalf("eviction did not reclaim exactly the oldest eligible identity: aliases=%v bytes=%d", evicted, freed)
	}
	for _, id := range []string{"vm", "diff", "journal", "pinned", "touched", staticSource.ID} {
		metadata, pin, ok := f.AcquireTemplatePin(id)
		if !ok || !f.TemplateBundleResident(metadata.ManifestSHA256) {
			t.Fatalf("eviction lost protected or more recently used template %q", id)
		}
		pin()
	}
}

func TestFirecrackerBundleLegacyMigrationReusesBacking(t *testing.T) {
	for _, existing := range []bool{true, false} {
		name := "cold"
		if existing {
			name = "resident"
		}
		t.Run(name, func(t *testing.T) {
			f, spec, m, dir := quotaTemplate(t)
			fcMust(t, os.Chmod(spec.Dir, 0700))
			fcMust(t, fctemplate.WriteAppManifest(fctemplate.BuildOptions{Out: spec.Dir, StartCmd: "exec /legacy"}))
			if existing {
				_, err := f.RegisterTemplate(t.Context(), spec)
				fcMust(t, err)
				f = &Firecracker{w: f.w, templates: f.templates, templateOrder: f.templateOrder}
			}
			before, _ := os.Stat(filepath.Join(dir, "rootfs.ext4"))
			src, _ := packWorkerTemplate(t, spec)
			src.LegacyDir = spec.Dir
			meta, err := f.InstallTemplateBundle(t.Context(), src, nil)
			fcMust(t, err)
			after, err := os.Stat(filepath.Join(dir, "rootfs.ext4"))
			fcMust(t, err)
			if existing && !os.SameFile(before, after) {
				t.Fatal("migration replaced a resident immutable backing")
			}
			fcMust(t, os.RemoveAll(src.LegacyDir))
			if meta.Manifest != m || meta.Launch == nil || meta.Launch.Command[len(meta.Launch.Command)-1] != "exec /legacy" {
				t.Fatalf("legacy launch was not adopted: %+v", meta)
			}
			src.LegacyDir = ""
			restarted := &Firecracker{w: f.w, templates: f.templates, templateOrder: f.templateOrder}
			adopted, err := restarted.InstallTemplateBundle(t.Context(), src, nil)
			fcMust(t, err)
			if adopted.Launch == nil || !slices.Equal(adopted.Launch.Command, meta.Launch.Command) {
				t.Fatal("clean restart lost launch after legacy source removal")
			}
			keys, err := f.w.resources.ListCacheKeys(f.w.config.Home, "template:")
			fcMust(t, err)
			if !slices.Equal(keys, []string{"template:" + src.ManifestSHA256}) {
				t.Fatalf("migration did not reuse the physical quota key: %v", keys)
			}
			fcMust(t, restarted.UnregisterTemplate(src.ID))
			requireTemplateCache(t, restarted, dir, m, false)
		})
	}
}
