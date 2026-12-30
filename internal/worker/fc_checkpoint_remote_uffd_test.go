//go:build linux

package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func fcRemoteUFFDTestDescriptor(runtime checkpointstore.RuntimeIdentity, source, template string, stateBytes int64) fcCheckpointDescriptor {
	return fcCheckpointDescriptor{
		Schema: runtime.Format, SourceID: source, TemplateID: template, CaptureID: strings.Repeat("a", 32),
		VCPUs: runtime.CPUCount, MemMiB: runtime.MemoryMB, BaseImageSHA256: runtime.BaseImageSHA256,
		Sizes: map[string]int64{"rootfs.ext4": SandboxDiskDemand(runtime.DiskSizeMB), "snapshot.mem": runtime.RAMBytes, "snapshot.state": stateBytes},
	}
}

func fcRemoteUFFDTestFull(t *testing.T, d fcCheckpointDescriptor, dir string, names ...string) *os.File {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "meta-")
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, file.Close()) })
	encoded, err := json.Marshal(d)
	fcMust(t, err)
	members := make([]checkpointstore.ArchiveSourceMember, 0, len(names))
	for _, name := range names {
		members = append(members, checkpointstore.ArchiveSourceMember{Name: name, Path: filepath.Join(dir, name)})
	}
	fcMust(t, checkpointstore.WriteFullArchiveWithWorkers(t.Context(), file, encoded, members, 1))
	return file
}

func fcRemoteUFFDTestFence(t *testing.T, f *Firecracker, id string, file *os.File, graph CheckpointGraph) CheckpointImportFence {
	t.Helper()
	digest, err := fileSHA256Hex(file.Name())
	fcMust(t, err)
	fence, err := NewCheckpointImportFence(id, f.w.resources.Identity(), f.Config().Home, digest, graph)
	fcMust(t, err)
	return fence
}

func TestFirecrackerRemoteUFFDInspectArchive(t *testing.T) {
	f, source := fcCheckpointFixture(t)
	runtime := runtimeIdentityForManifest(f.validatedTemplate)
	const template = "receiver-template"
	d := fcRemoteUFFDTestDescriptor(runtime, source.SourceID, template, 5)
	dir := filepath.Join(f.Config().Home, "snapshots", source.ID)
	file := fcRemoteUFFDTestFull(t, d, dir, "rootfs.ext4", "snapshot.state")
	graph, err := f.InspectRemoteUFFDCheckpointArchive(t.Context(), source.SourceID, template, openArchive(t, file.Name()), runtime)
	fcMust(t, err)
	encoded, err := json.Marshal(d)
	fcMust(t, err)
	digest := digestBytes(encoded)
	if head, ok := graph.Head(); !ok || len(graph.Members) != 1 || head != (CheckpointMember{ID: "snap_" + digest[:32], Digest: "sha256:" + digest, Name: "capture", Scope: CheckpointScopeRemoteUFFD}) {
		t.Fatalf("archive inspection did not preserve the exact descriptor identity: %+v", graph)
	}
	for _, tc := range []struct {
		name   string
		change func(*fcCheckpointDescriptor, *checkpointstore.RuntimeIdentity)
	}{
		{"different source", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.SourceID = "different" }},
		{"different template", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.TemplateID = "different" }},
		{"untagged", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.TemplateID = "" }},
		{"short RAM", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.Sizes["snapshot.mem"]-- }},
		{"inconsistent runtime RAM", func(_ *fcCheckpointDescriptor, r *checkpointstore.RuntimeIdentity) { r.RAMBytes-- }},
		{"wrong recorded memory MiB", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.MemMiB++ }},
		{"wrong CPU count", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.VCPUs++ }},
		{"wrong disk bytes", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.Sizes["rootfs.ext4"]-- }},
		{"wrong shared drive", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) {
			d.BaseImageSHA256 = strings.Repeat("0", 64)
		}},
		{"oversized state", func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) {
			d.Sizes["snapshot.state"] = fcDiffMaxStateBytes + 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fcRemoteUFFDTestDescriptor(runtime, source.SourceID, template, 5)
			identity := runtime
			tc.change(&d, &identity)
			file := fcRemoteUFFDTestFull(t, d, dir, "rootfs.ext4", "snapshot.state")
			if _, err := f.InspectRemoteUFFDCheckpointArchive(t.Context(), source.SourceID, template, openArchive(t, file.Name()), identity); !errors.Is(err, checkpointstore.ErrCorrupt) {
				t.Fatalf("descriptor mismatch did not reject the metadata archive: %v", err)
			}
		})
	}
	foreign := runtime
	foreign.EngineSHA256 = strings.Repeat("0", 64)
	if _, err = f.InspectRemoteUFFDCheckpointArchive(t.Context(), source.SourceID, template, openArchive(t, file.Name()), foreign); err == nil {
		t.Fatal("accepted a runtime different from the pinned receiver")
	}
}

func TestFirecrackerRemoteUFFDInspectBaseArchive(t *testing.T) {
	f, _ := fcCheckpointFixture(t)
	runtime := runtimeIdentityForManifest(f.validatedTemplate)
	for _, tc := range []struct {
		name   string
		magic  string
		change func(*fcCheckpointDescriptor, *checkpointstore.RuntimeIdentity)
	}{
		{name: "retired source and alias"},
		{name: "diff format", magic: checkpointstore.ArchiveMagicDiff},
		{name: "runtime format", change: func(_ *fcCheckpointDescriptor, r *checkpointstore.RuntimeIdentity) { r.Format = "other" }},
		{name: "runtime architecture", change: func(_ *fcCheckpointDescriptor, r *checkpointstore.RuntimeIdentity) { r.Architecture = "other" }},
		{name: "disk size", change: func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.Sizes["rootfs.ext4"]-- }},
		{name: "RAM size", change: func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.Sizes["snapshot.mem"]-- }},
		{name: "inconsistent runtime RAM", change: func(_ *fcCheckpointDescriptor, r *checkpointstore.RuntimeIdentity) { r.RAMBytes-- }},
		{name: "CPU count", change: func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.VCPUs++ }},
		{name: "memory MiB", change: func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) { d.MemMiB++ }},
		{name: "shared drive", change: func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) {
			d.BaseImageSHA256 = strings.Repeat("a", 64)
		}},
		{name: "state size", change: func(d *fcCheckpointDescriptor, _ *checkpointstore.RuntimeIdentity) {
			d.Sizes["snapshot.state"] = fcDiffMaxStateBytes + 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fcRemoteUFFDTestDescriptor(runtime, "retired-parent-source", "parent-template-alias", 5)
			identity := runtime
			if tc.change != nil {
				tc.change(&d, &identity)
			}
			encoded, err := json.Marshal(d)
			fcMust(t, err)
			var archive bytes.Buffer
			fcMust(t, fcWriteArchiveDescriptor(&archive, encoded))
			if tc.magic != "" {
				copy(archive.Bytes(), tc.magic)
			}
			limit := int64(archive.Len())
			archive.WriteString("member bytes must not be read")
			path := filepath.Join(t.TempDir(), "base")
			fcMust(t, os.WriteFile(path, archive.Bytes(), 0600))
			reader := fcDescriptorOnlyReader{openArchive(t, path), limit}
			err = f.InspectRemoteUFFDBaseArchive(t.Context(), reader, identity)
			if tc.change == nil && tc.magic == "" {
				fcMust(t, err)
			} else if !errors.Is(err, checkpointstore.ErrCorrupt) {
				t.Fatalf("incompatible base should fail as corrupt: %v", err)
			}
		})
	}
}

func TestFirecrackerCloneVerifiedIncrementalBaseMemory(t *testing.T) {
	cfg, manifest := fcTemplateFixture(t, 1)
	cfg.MemoryMB, manifest.MemMiB = 128, 128
	memBytes := int64(cfg.MemoryMB) << 20
	source := filepath.Join(cfg.TemplateDir, "snapshot.mem")
	fcSparseDisk(t, source, memBytes)
	tail := []byte("verified memory tail")
	fcPut(t, source, memBytes-int64(len(tail)), tail)
	manifest, err := manifest.Measure(cfg.TemplateDir)
	fcMust(t, err)
	writeFCTemplateManifest(t, cfg.TemplateDir, manifest)
	loaded, baseDir, err := loadFCTemplate(cfg)
	fcMust(t, err)
	f := &Firecracker{validatedTemplate: loaded, template: baseDir}
	baseID, runtime := filepath.Base(baseDir), runtimeIdentityForManifest(loaded)
	clone := func(t *testing.T, id string) (*os.File, bool, error) {
		t.Helper()
		dst, err := os.CreateTemp(t.TempDir(), "clone-")
		fcMust(t, err)
		t.Cleanup(func() { fcMust(t, dst.Close()) })
		ok, err := f.CloneVerifiedIncrementalBaseMemory(t.Context(), id, "selected-template", runtime, dst)
		return dst, ok, err
	}
	t.Run("no compatible cache", func(t *testing.T) {
		dst, ok, err := clone(t, "template-"+strings.Repeat("0", 64))
		fcMust(t, err)
		st, err := dst.Stat()
		fcMust(t, err)
		if ok || st.Size() != 0 {
			t.Fatalf("cache miss cloned memory: cloned=%t size=%d", ok, st.Size())
		}
	})
	t.Run("verified memory", func(t *testing.T) {
		dst, ok, err := clone(t, baseID)
		fcMust(t, err)
		st, err := dst.Stat()
		fcMust(t, err)
		got := make([]byte, len(tail))
		_, err = dst.ReadAt(got, memBytes-int64(len(tail)))
		fcMust(t, err)
		if !ok || st.Size() != memBytes || !bytes.Equal(got, tail) {
			t.Fatalf("wrong memory clone: cloned=%t size=%d tail=%q", ok, st.Size(), got)
		}
	})
	t.Run("corrupt rootfs", func(t *testing.T) {
		root := filepath.Join(baseDir, "rootfs.ext4")
		fcPut(t, root, 0, []byte("corrupt"))
		t.Cleanup(func() { fcPut(t, root, 0, make([]byte, len("corrupt"))) })
		dst, ok, err := clone(t, baseID)
		st, statErr := dst.Stat()
		fcMust(t, statErr)
		if ok || err == nil || st.Size() != 0 {
			t.Fatalf("corrupt base used or treated as a cache miss: cloned=%t size=%d err=%v", ok, st.Size(), err)
		}
	})
	t.Run("changed memory size", func(t *testing.T) {
		fcMust(t, os.Truncate(filepath.Join(baseDir, "snapshot.mem"), memBytes-1))
		dst, ok, err := clone(t, baseID)
		st, statErr := dst.Stat()
		fcMust(t, statErr)
		if ok || err == nil || st.Size() != 0 {
			t.Fatalf("short base used or treated as a cache miss: cloned=%t size=%d err=%v", ok, st.Size(), err)
		}
	})
}

func TestFirecrackerRemoteUFFDFullImportProofAndQuota(t *testing.T) {
	ctx := t.Context()
	f, source := fcCheckpointFixture(t)
	home := f.Config().Home
	runtime := runtimeIdentityForManifest(f.validatedTemplate)
	dir := filepath.Join(home, "snapshots", source.ID)
	makeExt4File(t, filepath.Join(dir, "rootfs.ext4"), SandboxDiskDemand(runtime.DiskSizeMB), 512)
	const id = "p-remote-uffd"
	const template = "receiver-template"
	const stateBytes = 17 << 20
	state := filepath.Join(dir, "snapshot.state")
	fcSparseDisk(t, state, stateBytes)
	d := fcRemoteUFFDTestDescriptor(runtime, source.SourceID, template, stateBytes)
	quota := testDiskConfig(home)
	quota.CacheBudgetBytes = SandboxDiskDemand(runtime.DiskSizeMB) + stateBytes + 4*fcDiffMaxMetaBytes
	quota.CacheBudgetInodes = 5
	f.w.resources, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), quota, testDiskFrame(), Guaranteed)
	for _, names := range [][]string{
		{"rootfs.ext4"}, {"rootfs.ext4", "snapshot.mem", "snapshot.state"}, {"snapshot.state", "rootfs.ext4"},
	} {
		file := fcRemoteUFFDTestFull(t, d, dir, names...)
		graph, err := f.InspectRemoteUFFDCheckpointArchive(ctx, source.SourceID, template, openArchive(t, file.Name()), runtime)
		fcMust(t, err)
		fence := fcRemoteUFFDTestFence(t, f, id, file, graph)
		if err := f.ImportCheckpoint(ctx, file, id, graph, fence); !errors.Is(err, checkpointstore.ErrCorrupt) {
			t.Fatalf("accepted wrong archive members %v: %v", names, err)
		}
		fcMust(t, f.ProveCheckpointGraphAbsent(ctx, id))
		fcMust(t, f.ProveCheckpointImportSettled(ctx, fence, graph))
	}
	if status := f.w.resources.Status(); status.CommittedCacheBytes != 0 || status.CommittedCacheInodes != 0 {
		t.Fatalf("failed import leaked quota: %+v", status)
	}
	full := fcRemoteUFFDTestFull(t, d, dir, "rootfs.ext4", "snapshot.state")
	graph, err := f.InspectRemoteUFFDCheckpointArchive(ctx, source.SourceID, template, openArchive(t, full.Name()), runtime)
	fcMust(t, err)
	fence := fcRemoteUFFDTestFence(t, f, id, full, graph)
	fcMust(t, f.ImportCheckpoint(ctx, full, id, graph, fence))
	fcMust(t, f.ProveCheckpointGraph(ctx, id, graph))
	fcMust(t, f.ProveCheckpointGraphSubset(ctx, id, graph))
	var bytes, inodes int64
	var phase string
	fcMust(t, f.w.resources.readHandle().QueryRow("SELECT bytes,allocated_inodes,phase FROM disk_cache WHERE key=?", "snapshot:"+id).Scan(&bytes, &inodes, &phase))
	if bytes != quota.CacheBudgetBytes || inodes != 5 || phase != "committed" {
		t.Fatalf("expected only the disk/state envelope and five committed inodes: %d/%d %s", bytes, inodes, phase)
	}
	imported := filepath.Join(home, "snapshots", id)
	mem := filepath.Join(imported, "snapshot.mem")
	if _, err := os.Lstat(mem); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remote import materialized RAM: %v", err)
	}
	_, encoded, err := readFCDescriptor(imported)
	fcMust(t, err)
	if f.ProveCheckpointGraph(ctx, id, fcScopedCheckpointGraph(encoded, "full")) == nil {
		t.Fatal("no-mem import was proven as a local full graph")
	}
	fcMust(t, os.Symlink("missing", mem))
	if f.ProveCheckpointGraph(ctx, id, graph) == nil || f.ProveCheckpointGraphSubset(ctx, id, graph) == nil || f.RemoveCheckpointGraph(ctx, id, graph) == nil {
		t.Fatal("an unexpected snapshot.mem passed proof or cleanup")
	}
	fcMust(t, os.Remove(mem))
	importedState := filepath.Join(imported, "snapshot.state")
	fcMust(t, os.Truncate(importedState, stateBytes-1))
	if f.ProveCheckpointGraph(ctx, id, graph) == nil {
		t.Fatal("truncated state passed remote proof")
	}
	fcMust(t, os.Truncate(importedState, stateBytes))
	fcMust(t, f.RemoveCheckpointGraph(ctx, id, graph))
	fcMust(t, f.ProveCheckpointGraphAbsent(ctx, id))
	if status := f.w.resources.Status(); status.CommittedCacheBytes != 0 || status.CommittedCacheInodes != 0 {
		t.Fatalf("cleanup left remote artifact quota committed: %+v", status)
	}
}

func TestFirecrackerRemoteUFFDUnpinRetry(t *testing.T) {
	ctx := t.Context()
	f, source := fcCheckpointFixture(t)
	store, err := templatebuild.OpenBaseStore(t.TempDir())
	fcMust(t, err)
	basePath := filepath.Join(t.TempDir(), "shared.ext4")
	fcSparseDisk(t, basePath, 4096)
	base, err := store.AcquireBase(ctx, basePath)
	fcMust(t, err)
	f.BaseStore, f.validatedTemplate.BaseImageSHA256 = store, base.ID

	const id, template = "p-unpin-retry", "receiver-template"
	runtime := runtimeIdentityForManifest(f.validatedTemplate)
	d := fcRemoteUFFDTestDescriptor(runtime, source.SourceID, template, 5)
	file := fcRemoteUFFDTestFull(t, d, filepath.Join(f.Config().Home, "snapshots", source.ID), "rootfs.ext4", "snapshot.state")
	graph, err := f.InspectRemoteUFFDCheckpointArchive(ctx, d.SourceID, template, openArchive(t, file.Name()), runtime)
	fcMust(t, err)
	fcMust(t, f.ImportCheckpoint(ctx, file, id, graph, fcRemoteUFFDTestFence(t, f, id, file, graph)))

	f.BaseStore = nil
	if f.RemoveCheckpointGraph(ctx, id, graph) == nil || f.ProveCheckpointGraph(ctx, id, graph) == nil {
		t.Fatal("failed unpin should leave an unpublished, still-owned artifact")
	}
	fcMust(t, f.ProveCheckpointGraphSubset(ctx, id, graph))
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	mem := filepath.Join(dir, "snapshot.mem")
	fcSparseDisk(t, mem, runtime.RAMBytes)
	if f.ProveCheckpointGraphSubset(ctx, id, graph) == nil {
		t.Fatal("an unpublished remote subset accepted a local RAM file")
	}
	fcMust(t, os.Remove(mem))
	f.BaseStore = store
	fcMust(t, f.RemoveCheckpointGraph(ctx, id, graph))
	fcMust(t, f.ProveCheckpointGraphAbsent(ctx, id))
	gc, err := store.GCUnreferencedBases(ctx)
	fcMust(t, err)
	if len(gc) != 1 || gc[0] != base.ID {
		t.Fatalf("unlink retry leaked the shared base pin: %v", gc)
	}
}

func TestFirecrackerRemoteUFFDIncrementalImport(t *testing.T) {
	ctx := t.Context()
	f, source := fcCheckpointFixture(t)
	cfg, manifest := fcTemplateFixture(t, 8)
	cfg.Home, cfg.MemoryMB, manifest.MemMiB = f.Config().Home, 128, 128
	const (
		template = "selected-template"
		diskOff  = 4 << 20
	)
	baseDisk := filepath.Join(cfg.TemplateDir, "rootfs.ext4")
	makeExt4File(t, baseDisk, SandboxDiskDemand(cfg.DiskSizeMB), 512)
	fcPut(t, baseDisk, diskOff, []byte("erase this page"))
	fcPut(t, baseDisk, diskOff+fcSparsePageSize, []byte("inherited data"))
	fcSparseDisk(t, filepath.Join(cfg.TemplateDir, "snapshot.mem"), int64(cfg.MemoryMB)<<20)
	baseState := bytes.Repeat([]byte{0x61}, 2*fcSparsePageSize)
	fcMust(t, os.WriteFile(filepath.Join(cfg.TemplateDir, "snapshot.state"), baseState, 0600))
	manifest, err := manifest.Measure(cfg.TemplateDir)
	fcMust(t, err)
	writeFCTemplateManifest(t, cfg.TemplateDir, manifest)
	loaded, baseDir, err := loadFCTemplate(cfg)
	fcMust(t, err)
	f.w.config, f.validatedTemplate, f.template = cfg, loaded, baseDir
	runtime := runtimeIdentityForManifest(loaded)
	baseID := filepath.Base(baseDir)
	d := fcRemoteUFFDTestDescriptor(runtime, "retired-parent-source", "parent-template-alias", int64(len(baseState)))
	d.VCPUs, d.MemMiB = 0, 0 // pristine template base descriptor
	base := fcRemoteUFFDTestFull(t, d, baseDir, "rootfs.ext4", "snapshot.state")

	targetDir := t.TempDir()
	targetDisk := fcBytes(t, baseDisk)
	clear(targetDisk[diskOff : diskOff+fcSparsePageSize])
	copy(targetDisk[diskOff+2*fcSparsePageSize:], "new disk data")
	newState := make([]byte, fcSparsePageSize+1)
	newState[len(newState)-1] = 0x42
	fcMust(t, os.WriteFile(filepath.Join(targetDir, "rootfs.ext4"), targetDisk, 0600))
	fcMust(t, os.WriteFile(filepath.Join(targetDir, "snapshot.state"), newState, 0600))
	child := fcRemoteUFFDTestDescriptor(runtime, source.SourceID, template, int64(len(newState)))
	encoded, err := json.Marshal(child)
	fcMust(t, err)
	diff, err := os.CreateTemp(t.TempDir(), "diff-")
	fcMust(t, err)
	defer diff.Close()
	fcMust(t, checkpointstore.WriteDiffArchiveFromFilesWithWorkers(ctx, diff, encoded, []checkpointstore.DiffSourceMember{
		{Name: "rootfs.ext4", BasePath: filepath.Join(baseDir, "rootfs.ext4"), TargetPath: filepath.Join(targetDir, "rootfs.ext4"), Mode: checkpointstore.ArchiveMemberModeOverlay},
		{Name: "snapshot.state", TargetPath: filepath.Join(targetDir, "snapshot.state"), Mode: checkpointstore.ArchiveMemberModeReplace},
	}, 1))
	graph, err := f.InspectRemoteUFFDCheckpointArchive(ctx, source.SourceID, template, openArchive(t, diff.Name()), runtime)
	fcMust(t, err)
	for _, local := range []bool{false, true} {
		id := "p-remote-base"
		if local {
			id = "p-local-base"
		}
		fence := fcRemoteUFFDTestFence(t, f, id, diff, graph)
		if local {
			if dir, ok := f.LocalIncrementalBaseDir(ctx, baseID, template, runtime); !ok || dir != baseDir {
				t.Fatalf("exact local base not recognized: %q, %v", dir, ok)
			}
			cachedDisk := filepath.Join(baseDir, "rootfs.ext4")
			fcPut(t, cachedDisk, diskOff, []byte("X"))
			if err := f.ImportIncrementalCheckpointFromBaseDir(ctx, baseDir, diff, id, graph, fence); err == nil {
				t.Fatal("changed local rootfs was accepted as the base")
			}
			fcMust(t, f.ProveCheckpointGraphAbsent(ctx, id))
			fcPut(t, cachedDisk, diskOff, []byte("e"))
			fcMust(t, f.ImportIncrementalCheckpointFromBaseDir(ctx, baseDir, diff, id, graph, fence))
		} else {
			withMemory := fcRemoteUFFDTestFull(t, d, baseDir, "rootfs.ext4", "snapshot.mem", "snapshot.state")
			if err := f.ImportIncrementalCheckpoint(ctx, withMemory, diff, id, graph, fence); !errors.Is(err, checkpointstore.ErrCorrupt) {
				t.Fatalf("import accepted a full-memory base archive: %v", err)
			}
			foreign := d
			foreign.BaseImageSHA256 = strings.Repeat("a", 64)
			wrongGeometry := fcRemoteUFFDTestFull(t, foreign, baseDir, "rootfs.ext4", "snapshot.state")
			if err := f.ImportIncrementalCheckpoint(ctx, wrongGeometry, diff, id, graph, fence); !errors.Is(err, checkpointstore.ErrCorrupt) {
				t.Fatalf("incompatible parent descriptor should fail as corrupt: %v", err)
			}
			fcMust(t, f.ProveCheckpointGraphAbsent(ctx, id))
			fcMust(t, f.ImportIncrementalCheckpoint(ctx, base, diff, id, graph, fence))
		}
		fcMust(t, f.ProveCheckpointGraph(ctx, id, graph))
		imported := filepath.Join(cfg.Home, "snapshots", id)
		fcAssertImage(t, filepath.Join(imported, "rootfs.ext4"), targetDisk, firecracker.RestoreInputMode)
		fcAssertImage(t, filepath.Join(imported, "snapshot.state"), newState, firecracker.RestoreInputMode)
		fcAssertImage(t, filepath.Join(imported, fcDescriptorName), encoded, 0600)
	}
}

func TestFirecrackerRemoteUFFDRawStart(t *testing.T) {
	ctx := t.Context()
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(ctx, i))
	snap := fcCycleSnapshot(i, "p-remote-start")
	i.ID, i.AccessToken = "remote-fork", strings.Repeat("b", 64)
	runtime := runtimeIdentityForManifest(f.validatedTemplate)
	d := fcRemoteUFFDTestDescriptor(runtime, snap.SourceID, i.TemplateID, f.validatedTemplate.SnapshotStateBytes)
	encoded, err := json.Marshal(d)
	fcMust(t, err)
	file := fcRemoteUFFDTestFull(t, d, f.template, "rootfs.ext4", "snapshot.state")
	graph := fcScopedCheckpointGraph(encoded, CheckpointScopeRemoteUFFD)
	fcMust(t, f.ImportCheckpoint(ctx, file, snap.ID, graph, fcRemoteUFFDTestFence(t, f, snap.ID, file, graph)))
	assertEarlyFailure := func(ctxName string, err error) {
		t.Helper()
		var startup *StartupError
		if !errors.As(err, &startup) || startup.StartupStage() != "validation" || startup.NativeStarted() || !startup.CleanupComplete() {
			t.Fatalf("%s did not fail closed at validation: %v", ctxName, err)
		}
		for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID), f.materializedSnapshotDir(i.ID)} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s left resources at %s: %v", ctxName, path, err)
			}
		}
		if s := f.w.resources.Status(); s.CommittedMemoryBytes != 0 || s.ClaimedCPU != 0 || s.CommittedDiskBytes != 0 {
			t.Fatalf("%s consumed startup capacity: %+v", ctxName, s)
		}
	}
	_, err = f.Restore(ctx, i, core.Storage{}, snap)
	assertEarlyFailure("file backend without memory", err)
	mem := filepath.Join(f.Config().Home, "snapshots", snap.ID, "snapshot.mem")
	fcSparseDisk(t, mem, runtime.RAMBytes-1)
	_, err = f.Restore(ctx, i, core.Storage{}, snap)
	assertEarlyFailure("truncated local memory", err)
	fcMust(t, os.Remove(mem))

	driver := fcUseUFFDTestDriver(t, f)
	_, err = f.Restore(ctx, i, core.Storage{}, snap)
	assertEarlyFailure("UFFD without a reader", err)
	const chunkSize = 1 << 20
	chunk := bytes.Repeat([]byte{0x42}, chunkSize)
	small := fcRangeReader(t, fcRangeWire(t, [][]byte{chunk}, chunkSize, checkpointstore.EncodeRangeChunkOptions{Zstd: true}))
	_, err = f.Restore(WithRemoteRangeReader(ctx, small), i, core.Storage{}, snap)
	assertEarlyFailure("incompatible remote memory", err)
	if _, err := small.ReadChunk(ctx, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("validation did not release the rejected reader: %v", err)
	}

	chunks := make([][]byte, i.MemoryMB)
	zeros := make([]byte, chunkSize)
	chunks[0] = chunk
	for j := 1; j < len(chunks); j++ {
		chunks[j] = zeros
	}
	legacy := fcRangeReader(t, fcRangeWire(t, chunks, chunkSize, checkpointstore.EncodeRangeChunkOptions{SparseZeros: true, Zstd: true}))
	_, err = f.Restore(WithRemoteRangeReader(ctx, legacy), i, core.Storage{}, snap)
	assertEarlyFailure("matching-size legacy UFFD without local memory", err)
	if !strings.Contains(err.Error(), "requires authenticated CGUFFD2") {
		t.Fatalf("legacy image was rejected for the wrong reason: %v", err)
	}
	if driver.calls != 0 {
		t.Fatalf("native driver was called on a validation failure: %d", driver.calls)
	}
	if _, err := legacy.ReadChunk(ctx, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("validation did not release the legacy reader: %v", err)
	}

	dir := t.TempDir()
	raw, err := os.Create(filepath.Join(dir, "memory"))
	fcMust(t, err)
	defer raw.Close()
	fcMust(t, raw.Truncate(runtime.RAMBytes))
	_, err = raw.WriteAt(chunk, 0)
	fcMust(t, err)
	wire, err := os.Create(filepath.Join(dir, "range"))
	fcMust(t, err)
	defer wire.Close()
	_, sha, indexSHA, err := EncodeMemoryToRangeChunkFile(ctx, raw, wire, runtime.RAMBytes, chunkSize)
	fcMust(t, err)
	reader := fcRangeV2Reader(t, fcBytes(t, wire.Name()), sha, indexSHA, runtime.RAMBytes)
	firecracker.AcquireUFFDDemand()
	defer firecracker.ReleaseUFFDDemand()
	startCtx, holder := BindRemoteRangeReader(ctx, reader)
	_, err = f.Restore(startCtx, i, core.Storage{}, snap)
	fcMust(t, err)
	if driver.calls != 1 || driver.input.Mem != "" || driver.input.State != filepath.Join(filepath.Dir(mem), "snapshot.state") || holder.Take() != nil {
		t.Fatalf("remote image did not start with only its raw state on disk: calls=%d, input=%+v", driver.calls, driver.input)
	}
	origin, err := f.readVMOrigin(i.ID)
	fcMust(t, err)
	if origin.SourceSnapshotID != snap.ID || !origin.DetachedBacking || !origin.DirtyBitmapReset || origin.ParentFullMemPath != "" {
		t.Fatalf("remote start did not retain detached snapshot origin: %+v", origin)
	}
	fcMust(t, f.Remove(ctx, i))
	if _, err := reader.ReadChunk(ctx, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("remote RAM reader survived VM removal: %v", err)
	}
	fcMust(t, f.RemoveCheckpointGraph(ctx, snap.ID, graph))
}
