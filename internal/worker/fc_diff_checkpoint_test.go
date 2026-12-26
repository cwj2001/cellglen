package worker

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/klauspost/compress/zstd"
)

func TestFirecrackerDiffCheckpointRoundTrip(t *testing.T) {
	ctx := t.Context()
	f, baseSnapshot := fcCheckpointFixture(t)
	f.ParallelZstdWorkers = 1
	snapshots := filepath.Join(f.Config().Home, "snapshots")
	baseDir := filepath.Join(snapshots, baseSnapshot.ID)
	const page = fcSparsePageSize

	// Use deterministic incompressible pages shared with the base. Keep a
	// distinct old state so replacement must discard it, not just overlay it.
	pages := make([]byte, 1<<20)
	rand.NewChaCha8([32]byte{17}).Read(pages)
	baseDisk := filepath.Join(baseDir, "rootfs.ext4")
	makeExt4File(t, baseDisk, int64(f.Config().DiskSizeMB)<<20, 1024)
	fcPut(t, baseDisk, 4<<20, pages)
	mem := pages[:len(pages)/2]
	fcMust(t, os.WriteFile(filepath.Join(baseDir, "snapshot.mem"), mem, 0600))
	fcMust(t, os.WriteFile(filepath.Join(baseDir, "snapshot.state"), pages[:2*page], 0600))
	fcMust(t, os.Remove(filepath.Join(baseDir, fcDescriptorName)))
	fcMust(t, writeFCDescriptor(baseDir, baseSnapshot.SourceID))
	base := fcTestBase(t, baseDir)
	baseEvidence, baseArchive := fcExport(t, f, baseSnapshot)
	if _, ok, err := f.DiffBaseSnapshotID(ctx, baseSnapshot, baseEvidence); err != nil || ok {
		t.Fatalf("Full capture reported a diff base: %t, %v", ok, err)
	}

	targetDisk := filepath.Join(t.TempDir(), "rootfs.ext4")
	makeExt4File(t, targetDisk, base.BaseRootfsBytes, 1024)
	fcPut(t, targetDisk, 4<<20+page, pages[page:]) // hole over nonzero base data
	fcPut(t, targetDisk, 2<<20, []byte("new disk data"))
	snapshot := core.Snapshot{ID: "p-diff", SourceID: baseSnapshot.SourceID, EngineRef: "platform-p-diff:capture"}
	dir := filepath.Join(snapshots, snapshot.ID)
	fcMust(t, os.Mkdir(dir, 0700))
	dirty := filepath.Join(dir, "snapshot.mem")
	fcSparseDisk(t, dirty, int64(len(mem)))
	dirtyPage := make([]byte, page)
	fcPut(t, dirty, 0, dirtyPage) // a dirty zero page, not an unchanged RAM hole
	copy(dirtyPage, "new memory data")
	fcPut(t, dirty, 2*page, dirtyPage)
	// Cross the parallel frame boundary in both archive formats.
	state := bytes.Repeat([]byte{0x71}, checkpointstore.DefaultParZstdFrameSize+page)
	fcMust(t, os.WriteFile(filepath.Join(dir, "snapshot.state"), state, 0600))
	meta, err := (fcHibernationSource{rootfs: targetDisk, base: base, dirtyRAM: true}).encode(ctx, dir)
	fcMust(t, err)
	fcMust(t, os.Remove(dirty))
	fcMust(t, os.Remove(filepath.Join(dir, "snapshot.state")))
	fcMust(t, writeFCSizedDescriptor(dir, snapshot.SourceID, meta.TemplateID, meta.sizes()))
	fcMust(t, writeSynced(filepath.Join(dir, "complete")))

	evidence, fullArchive := fcExport(t, f, snapshot)
	// Once exported, the local base need not be present for discovery or diff
	// export. Import must recover untouched pages from the base archive.
	fcMust(t, os.Rename(baseDir, filepath.Join(snapshots, "offline-base")))
	id, ok, err := f.DiffBaseSnapshotID(ctx, snapshot, evidence)
	if err != nil || !ok || id != baseSnapshot.ID {
		t.Fatalf("diff base = %q, %t, %v; want %q", id, ok, err, baseSnapshot.ID)
	}
	diffArchive := filepath.Join(t.TempDir(), "incremental")
	fcMust(t, os.Chmod(filepath.Dir(diffArchive), 0700))
	fcMust(t, f.ExportDiffCheckpoint(ctx, snapshot, evidence, diffArchive))
	for _, path := range []string{fullArchive, diffArchive} {
		reader := openArchive(t, path)
		_, _, offset, err := checkpointstore.ReadArchiveEnvelope(ctx, reader)
		fcMust(t, err)
		var header [zstd.HeaderMaxSize]byte
		_, err = reader.ReadAt(header[:], offset)
		fcMust(t, err)
		var h zstd.Header
		fcMust(t, h.Decode(header[:]))
		if h.HasFCS && h.FrameContentSize <= checkpointstore.DefaultParZstdFrameSize {
			t.Fatalf("one worker split %s into multiple zstd frames", path)
		}
	}
	fullInfo, err := os.Stat(fullArchive)
	fcMust(t, err)
	diffInfo, err := os.Stat(diffArchive)
	fcMust(t, err)
	if diffInfo.Size()*10 >= fullInfo.Size() {
		t.Fatalf("incremental archive = %d bytes; Full = %d bytes", diffInfo.Size(), fullInfo.Size())
	}
	graph, err := f.InspectCheckpointArchive(ctx, openArchive(t, diffArchive), evidence.Runtime)
	fcMust(t, err)
	if head, ok := graph.Head(); !ok || head.ID != evidence.NativeID || head.Digest != evidence.NativeDigest {
		t.Fatalf("incremental head = %+v; want capture %+v", head, evidence)
	}

	f.w.resources, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(f.Config().Home), testDiskFrame(), Guaranteed)
	const importID = "p-incremental-import"
	sha, err := fileSHA256Hex(diffArchive)
	fcMust(t, err)
	fence, err := NewCheckpointImportFence(importID, f.w.resources.Identity(), f.Config().Home, sha, graph)
	fcMust(t, err)
	diffFile, err := os.Open(diffArchive)
	fcMust(t, err)
	defer diffFile.Close()
	baseFile, err := os.Open(baseArchive)
	fcMust(t, err)
	defer baseFile.Close()
	if err = f.ImportCheckpoint(ctx, diffFile, importID, graph, fence); err == nil {
		t.Fatal("Full-only import accepted an incremental archive")
	}
	fcMust(t, f.ImportIncrementalCheckpoint(ctx, baseFile, diffFile, importID, graph, fence))
	fcMust(t, f.ProveCheckpointImportSettled(ctx, fence, graph))
	if status := f.w.resources.Status(); status.CommittedCacheBytes == 0 {
		t.Fatal("incremental import did not commit its disk cache claim")
	}

	wantMem := append([]byte(nil), mem...)
	clear(wantMem[:page])
	copy(wantMem[2*page:], dirtyPage)
	imported := filepath.Join(snapshots, importID)
	fcAssertImage(t, filepath.Join(imported, "rootfs.ext4"), fcBytes(t, targetDisk), firecracker.RestoreInputMode)
	fcAssertImage(t, filepath.Join(imported, "snapshot.mem"), wantMem, firecracker.RestoreInputMode)
	fcAssertImage(t, filepath.Join(imported, "snapshot.state"), state, firecracker.RestoreInputMode)
	fcAssertImage(t, filepath.Join(imported, fcDescriptorName), fcBytes(t, filepath.Join(dir, fcDescriptorName)), 0600)
}

func TestFirecrackerTemplateBaseExportAndLocalBaseImport(t *testing.T) {
	ctx := t.Context()
	const (
		page       = fcSparsePageSize
		templateID = "qualified"
		importID   = "p-local-base-import"
	)
	f, _, instance, _ := fcSuspensionFixture(t)
	c, manifest := fcTemplateFixture(t, 1)
	source := c.TemplateDir
	c.Home, c.TemplateDir = f.Config().Home, ""
	fcMust(t, os.Chmod(c.Home, 0700))
	c.Templates = []TemplateConfig{{ID: templateID, Dir: source, CPUCount: c.CPUCount, MemoryMB: c.MemoryMB, DiskSizeMB: c.DiskSizeMB}}
	fcPut(t, filepath.Join(source, "rootfs.ext4"), 0, []byte("removed disk bytes"))
	fcPut(t, filepath.Join(source, "rootfs.ext4"), page, []byte("retained disk bytes"))
	mem := bytes.Repeat([]byte("m"), 2*page)
	fcMust(t, os.WriteFile(filepath.Join(source, "snapshot.mem"), mem, 0600))
	manifest.Init = fctemplate.OCIInit
	manifest, err := manifest.Measure(source)
	fcMust(t, err)
	writeFCTemplateManifest(t, source, manifest)
	loaded, err := loadFCTemplates(c)
	fcMust(t, err)
	f.w.config = c
	f.templates = map[string]fcValidatedTemplate{templateID: loaded[0]}
	f.templateOrder = []string{templateID}
	baseDir := loaded[0].cacheDir
	baseID := filepath.Base(baseDir)
	runtime := runtimeIdentityForManifest(manifest)
	for _, selected := range []string{templateID, ""} {
		if got, ok := f.LocalIncrementalBaseDir(ctx, baseID, selected, runtime); !ok || got != baseDir {
			t.Fatalf("local template base for %q = %q, %v; want %q", selected, got, ok, baseDir)
		}
	}
	if got, ok := f.LocalIncrementalBaseDir(ctx, baseID, "other-template", runtime); ok || got != "" {
		t.Fatalf("local base accepted for wrong template: %q, %v", got, ok)
	}

	archives := t.TempDir()
	fcMust(t, os.Chmod(archives, 0700))
	baseArchive := filepath.Join(archives, "base")
	fcMust(t, f.ExportTemplateBaseCheckpoint(ctx, baseID, templateID, runtime, baseArchive))
	decoded := t.TempDir()
	d, _, err := fcReadArchive(ctx, openArchive(t, baseArchive), runtime, decoded)
	fcMust(t, err)
	if d.SourceID != baseID || d.TemplateID != templateID || d.CaptureID != loaded[0].identity[:32] || d.Init != fctemplate.OCIInit {
		t.Fatalf("wrong template base descriptor: %+v", d)
	}
	for _, name := range fcCheckpointFiles {
		fcAssertImage(t, filepath.Join(decoded, name), fcBytes(t, filepath.Join(source, name)), firecracker.RestoreInputMode)
	}
	baseState := filepath.Join(baseDir, "snapshot.state")
	fcPut(t, baseState, 0, []byte("S"))
	refused := filepath.Join(archives, "tampered")
	if err = f.ExportTemplateBaseCheckpoint(ctx, baseID, templateID, runtime, refused); err == nil {
		t.Fatal("template export accepted same-size state tampering")
	}
	if _, err = os.Lstat(refused); !os.IsNotExist(err) {
		t.Fatalf("tampered template archive published: %v", err)
	}
	fcPut(t, baseState, 0, []byte("s"))

	target := t.TempDir()
	targetDisk := filepath.Join(target, "rootfs.ext4")
	fcSparseDisk(t, targetDisk, manifest.RootfsBytes)
	fcPut(t, targetDisk, page, []byte("retained disk bytes"))
	fcPut(t, targetDisk, 2*page, []byte("new disk bytes"))
	clear(mem[:page])
	fcMust(t, os.WriteFile(filepath.Join(target, "snapshot.mem"), mem, 0600))
	fcMust(t, os.WriteFile(filepath.Join(target, "snapshot.state"), []byte("replacement state"), 0600))
	fcMust(t, (fcCheckpointDescriptor{SourceID: instance.ID, TemplateID: templateID, Init: manifest.Init}).write(target))
	descriptor := fcBytes(t, filepath.Join(target, fcDescriptorName))
	var members []checkpointstore.DiffSourceMember
	for _, name := range fcCheckpointFiles {
		member := checkpointstore.DiffSourceMember{Name: name, TargetPath: filepath.Join(target, name)}
		if name != "snapshot.state" {
			member.Mode, member.BasePath = checkpointstore.ArchiveMemberModeOverlay, filepath.Join(baseDir, name)
		}
		members = append(members, member)
	}
	diff, err := os.OpenFile(filepath.Join(archives, "diff"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	fcMust(t, err)
	defer diff.Close()
	fcMust(t, checkpointstore.WriteDiffArchiveFromFiles(ctx, diff, descriptor, members))
	graph, err := f.InspectTemplateCheckpointArchive(ctx, templateID, openArchive(t, diff.Name()), runtime)
	fcMust(t, err)
	sha, err := fileSHA256Hex(diff.Name())
	fcMust(t, err)
	fence, err := NewCheckpointImportFence(importID, f.w.resources.Identity(), c.Home, sha, graph)
	fcMust(t, err)

	if err = f.ImportIncrementalCheckpointFromBaseDir(ctx, baseDir+"/", diff, importID, graph, fence); err == nil {
		t.Fatal("local import accepted a path other than the exact validated cache directory")
	}
	baseMem := filepath.Join(baseDir, "snapshot.mem")
	fcPut(t, baseMem, 0, []byte("X"))
	if got, ok := f.LocalIncrementalBaseDir(ctx, baseID, templateID, runtime); ok || got != "" {
		t.Fatalf("tampered template recognized as a local base: %q, %v", got, ok)
	}
	if err = f.ImportIncrementalCheckpointFromBaseDir(ctx, baseDir, diff, importID, graph, fence); err == nil {
		t.Fatal("local import accepted same-size base memory tampering")
	}
	fcPut(t, baseMem, 0, []byte("m"))

	fcMust(t, f.ImportIncrementalCheckpointFromBaseDir(ctx, baseDir, diff, importID, graph, fence))
	fcMust(t, f.ProveCheckpointImportSettled(ctx, fence, graph))
	imported := filepath.Join(c.Home, "snapshots", importID)
	for _, name := range fcCheckpointFiles {
		fcAssertImage(t, filepath.Join(imported, name), fcBytes(t, filepath.Join(target, name)), firecracker.RestoreInputMode)
	}
	fcAssertImage(t, filepath.Join(imported, fcDescriptorName), descriptor, 0600)
}
