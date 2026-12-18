package worker

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestFirecrackerDiffCheckpointRoundTrip(t *testing.T) {
	ctx := t.Context()
	f, baseSnapshot := fcCheckpointFixture(t)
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
	state := []byte("new state")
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
