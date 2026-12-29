package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestVerifyTemplateDigestV3ChecksOriginalInodeStamp(t *testing.T) {
	c, m := fcTemplateFixture(t, 1)
	m.Schema = fctemplate.SchemaV3
	m, err := m.Measure(c.TemplateDir)
	fcMust(t, err)
	path := filepath.Join(c.TemplateDir, "snapshot.mem")
	in, err := openFCImage(path, os.O_RDONLY, m.SnapshotMemBytes)
	fcMust(t, err)
	defer in.Close()
	// The bytes and both stats inside VerifyArtifactV3 still agree, but the
	// file acquired another link between admission and verification.
	fcMust(t, os.Link(path, path+".link"))
	if err := in.verifyTemplateDigest(t.Context(), m.SnapshotMemBytes, m.SnapshotMemSHA256, true); err == nil {
		t.Fatal("verified an image whose link count changed since open")
	}
}

func TestFirecrackerMixedTemplatePublication(t *testing.T) {
	ctx := t.Context()
	c, small, large := multiTemplateConfigFixture(t)
	load := loadFCJailConfig
	t.Cleanup(func() { loadFCJailConfig = load })
	loadFCJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: c.Home, Firecracker: c.Firecracker, Kernel: c.Kernel, NodeUID: os.Getuid(), StateDir: c.Home, CgroupRoot: c.Home, Slots: 1}, nil
	}
	resources, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(filepath.Dir(c.Home)), testDiskFrame(), Guaranteed)
	resources.cfg.RuntimeCPU = &RuntimeCPUConfig{Root: c.Home, ScaleByVCPU: true}
	large.Schema = fctemplate.SchemaV3
	byID := map[string]fctemplate.Manifest{"small": small, "large": large}
	var charge int64
	for _, spec := range c.Templates {
		m := byID[spec.ID]
		makeExt4File(t, filepath.Join(spec.Dir, "rootfs.ext4"), m.RootfsBytes, 512)
		if m.Schema == fctemplate.SchemaV3 {
			fcMust(t, os.Truncate(filepath.Join(spec.Dir, "snapshot.mem"), 16<<20))
		}
		m, err := m.Measure(spec.Dir)
		fcMust(t, err)
		writeFCTemplateManifest(t, spec.Dir, m)
		byID[spec.ID] = m
		charge += m.RootfsBytes + m.SnapshotMemBytes + m.SnapshotStateBytes + m.ManifestLimit()
	}
	// A cold start publishes both jobs with quota; a second start must reuse
	// the same verified inodes and claims, not charge the aliases twice.
	var f *Firecracker
	var first os.FileInfo
	for range 2 {
		var err error
		f, err = NewFirecracker(c, resources)
		fcMust(t, err)
		if got := resources.Status().CommittedCacheBytes; got != charge {
			t.Fatalf("cache charge = %d, want %d", got, charge)
		}
		for _, spec := range c.Templates {
			m := byID[spec.ID]
			entry := f.templates[spec.ID]
			id, err := m.Identity()
			fcMust(t, err)
			if entry.manifest != m || entry.identity != id {
				t.Fatalf("published wrong identity for %s", spec.ID)
			}
			fcMust(t, validateFCCache(entry.cacheDir, m))
			mode, err := f.instanceBootMode(dynamicFCInstance(spec), entry, true)
			if err != nil || mode != BootModeSnapshotRestore {
				t.Fatalf("exact template geometry did not select its snapshot: mode=%s err=%v", mode, err)
			}
		}
		info, err := os.Stat(filepath.Join(f.templates["large"].cacheDir, "snapshot.mem"))
		fcMust(t, err)
		if first != nil && !os.SameFile(first, info) {
			t.Fatal("startup replaced a valid v3 cache")
		}
		first = info
	}
	entry := f.templates["large"]
	m, dir := entry.manifest, entry.cacheDir
	baseID := filepath.Base(dir)
	runtime := runtimeIdentityForManifest(m)
	fcMust(t, f.TemplateCheckpointCompatible("large", runtime))
	if dir, ok := f.LocalIncrementalBaseDir(ctx, baseID, "large", runtime); !ok || dir != entry.cacheDir {
		t.Fatalf("invalid v3 incremental base %q", dir)
	}
	// Persisting an origin/diff must not lose the digest algorithm. Force a
	// cache miss via chmod so a hit cannot mask an accidental flat rehash.
	base := fcTemplateSnapshotBase(baseID, m)
	b, err := json.Marshal(base)
	fcMust(t, err)
	var restored fcSnapshotBase
	fcMust(t, json.Unmarshal(b, &restored))
	mem := filepath.Join(dir, "snapshot.mem")
	fcMust(t, os.Chmod(mem, 0600))
	verified, err := restored.open(ctx, dir)
	fcMust(t, err)
	verified.close()
	time.Sleep(fcDigestCacheMinAge)
	fcMust(t, validateFCCache(dir, m))
	before := fcBaseHashCalls.Load()
	verified, err = restored.open(ctx, dir)
	fcMust(t, err)
	verified.close()
	if before != fcBaseHashCalls.Load() {
		t.Fatal("settled v3 cache was rehashed")
	}
	restored.BaseChunkedV3 = false
	if wrong, err := restored.open(ctx, dir); err == nil {
		wrong.close()
		t.Fatal("flat verification reused a cached tree root")
	}
	archives := t.TempDir()
	fcMust(t, os.Chmod(archives, 0700))
	fcMust(t, f.ExportTemplateBaseCheckpoint(ctx, baseID, "large", runtime, filepath.Join(archives, "base")))
	fcPut(t, filepath.Join(dir, "snapshot.state"), 0, []byte("X"))
	if err := f.ExportTemplateBaseCheckpoint(ctx, baseID, "large", runtime, filepath.Join(archives, "bad")); err == nil {
		t.Fatal("exported tampered v3 state")
	}
	fcPut(t, mem, 9<<20, []byte{1})
	if _, ok := f.LocalIncrementalBaseDir(ctx, baseID, "large", runtime); ok {
		t.Fatal("reused a cache after materializing data inside a v3 hole")
	}
	if _, err := NewFirecracker(c, resources); err == nil {
		t.Fatal("reopened a tampered mixed catalog")
	}
}

func TestRegisterV3TemplateAlongsideV2(t *testing.T) {
	f := dynamicFirecrackerFixture(t, true)
	spec, m := dynamicFCTemplate(t, f, "online")
	flatRuntime := runtimeIdentityForManifest(m)
	m.Schema = fctemplate.SchemaV3
	m, err := m.Measure(spec.Dir)
	fcMust(t, err)
	writeFCTemplateManifest(t, spec.Dir, m)
	meta, err := f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	if meta.Manifest != m || f.validatedTemplate.Schema != fctemplate.Schema {
		t.Fatal("online registration changed the wrong template")
	}
	fcMust(t, f.TemplateCheckpointCompatible(spec.ID, flatRuntime))
	fcMust(t, f.UnregisterTemplate(spec.ID))
}
