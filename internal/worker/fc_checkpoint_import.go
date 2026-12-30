package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var fcRemoteUFFDCheckpointFiles = []string{"rootfs.ext4", "snapshot.state"}

const fcRemoteUFFDCheckpointInodes = 5 // directory, descriptor, complete, disk and state

// FC imports into <Home>/snapshots/<id> through a private staging directory
// <Home>/snapshots/.import-<id>; rename publishes the graph atomically, so a
// lost reply leaves either the staging directory (unsettled) or the proven graph.
func (f *Firecracker) importStaging(id string) string {
	return filepath.Join(f.Config().Home, "snapshots", ".import-"+id)
}

func (f *Firecracker) validateImportFence(fence CheckpointImportFence, graph CheckpointGraph) error {
	head, ok := graph.Head()
	sha, tagged := strings.CutPrefix(head.Digest, "sha256:")
	if !ok || graph.CapturedAt.IsZero() || len(graph.Members) != 1 || !tagged || !validSHA256(sha) || head.ID != "snap_"+sha[:32] ||
		head.Name != "capture" || head.ParentID != "" ||
		(head.Scope != "full" && head.Scope != string(checkpointstore.FidelityRootfs) && head.Scope != CheckpointScopeRemoteUFFD) {
		return errors.New("invalid Firecracker checkpoint import graph")
	}
	expected, err := NewCheckpointImportFence(fence.ArtifactID, f.w.resources.Identity(), f.Config().Home, fence.ArchiveSHA256, graph)
	if err != nil || fence != expected {
		return errors.New("checkpoint import fence does not match this worker")
	}
	return nil
}

func (f *Firecracker) tryAcquireArtifactOp(snapshotID, op string) (release func(), ok bool) {
	f.importMu.Lock()
	defer f.importMu.Unlock()
	if f.artifactOps[snapshotID] != "" {
		return nil, false
	}
	if f.artifactOps == nil {
		f.artifactOps = make(map[string]string)
	}
	f.artifactOps[snapshotID] = op
	return func() {
		f.importMu.Lock()
		delete(f.artifactOps, snapshotID)
		f.importMu.Unlock()
	}, true
}

var errArtifactBusy = errors.New("checkpoint artifact operation in progress")

func (f *Firecracker) ImportCheckpoint(ctx context.Context, file *os.File, snapshotID string, graph CheckpointGraph, fence CheckpointImportFence) error {
	return f.importCheckpoint(ctx, nil, "", file, snapshotID, graph, fence, checkpointstore.ArchiveMagicFull, nil)
}

// ImportIncrementalCheckpoint publishes the coalesced Full graph of the diff.
func (f *Firecracker) ImportIncrementalCheckpoint(ctx context.Context, baseFile, diffFile *os.File, snapshotID string, graph CheckpointGraph, fence CheckpointImportFence) error {
	return f.importCheckpoint(ctx, baseFile, "", diffFile, snapshotID, graph, fence, checkpointstore.ArchiveMagicDiff, nil)
}

// LocalIncrementalBaseDir returns the compatible local template only if its
// overlay inputs still match the validated manifest.
func (f *Firecracker) LocalIncrementalBaseDir(ctx context.Context, parentCheckpointID, templateID string, runtime checkpointstore.RuntimeIdentity) (string, bool) {
	entry, ok := f.pinTemplateForBase(parentCheckpointID, templateID, runtime)
	if !ok {
		return "", false
	}
	defer f.releaseTemplate(entry.cache)
	verified, err := fcTemplateSnapshotBase(parentCheckpointID, entry.manifest).open(ctx, entry.cacheDir)
	if err != nil {
		return "", false
	}
	verified.close()
	return entry.cacheDir, true
}

// CloneVerifiedIncrementalBaseMemory seeds dst from the exact local template
// when cached. The template and its verified files stay pinned through cloning.
func (f *Firecracker) CloneVerifiedIncrementalBaseMemory(ctx context.Context, baseID, templateID string, runtime checkpointstore.RuntimeIdentity, dst *os.File) (bool, error) {
	entry, ok := f.pinTemplateForBase(baseID, templateID, runtime)
	if !ok {
		return false, nil
	}
	defer f.releaseTemplate(entry.cache)
	verified, err := fcTemplateSnapshotBase(baseID, entry.manifest).open(ctx, entry.cacheDir)
	if err != nil {
		return false, err
	}
	defer verified.close()
	if verified.mem.before.Size != runtime.RAMBytes {
		return false, fmt.Errorf("%w: Firecracker template base memory size does not match runtime", checkpointstore.ErrCorrupt)
	}
	err = errors.Join(checkpointstore.CloneFileCoW(ctx, verified.mem.File, dst, runtime.RAMBytes), verified.unchanged())
	return err == nil, err
}

// ImportIncrementalCheckpointFromBaseDir coalesces a diff over the exact
// validated local template instead of unpacking a Full base archive.
func (f *Firecracker) ImportIncrementalCheckpointFromBaseDir(ctx context.Context, baseDir string, diffFile *os.File, snapshotID string, graph CheckpointGraph, fence CheckpointImportFence) error {
	return f.importCheckpoint(ctx, nil, baseDir, diffFile, snapshotID, graph, fence, checkpointstore.ArchiveMagicDiff, nil)
}

// ImportRootfsCheckpoint extracts the saved rootfs without retaining memory or
// device state. An incremental archive needs its verified full base.
func (f *Firecracker) ImportRootfsCheckpoint(ctx context.Context, baseFile, file *os.File, snapshotID string, graph CheckpointGraph, fence CheckpointImportFence, source checkpointstore.RuntimeIdentity) error {
	magic := checkpointstore.ArchiveMagicFull
	if baseFile != nil {
		magic = checkpointstore.ArchiveMagicDiff
	}
	return f.importCheckpoint(ctx, baseFile, "", file, snapshotID, graph, fence, magic, &source)
}

func (f *Firecracker) importCheckpoint(ctx context.Context, baseFile *os.File, baseDir string, file *os.File, snapshotID string, graph CheckpointGraph, fence CheckpointImportFence, expectedMagic string, rootfsSource *checkpointstore.RuntimeIdentity) (resultErr error) {
	if fence.ArtifactID != snapshotID {
		return errors.New("invalid checkpoint import identity")
	}
	if err := f.validateImportFence(fence, graph); err != nil {
		return err
	}
	scope := graph.Members[0].Scope
	if (scope == string(checkpointstore.FidelityRootfs)) != (rootfsSource != nil) {
		return errors.New("checkpoint import scope does not match restore fidelity")
	}
	remote := scope == CheckpointScopeRemoteUFFD
	release, ok := f.tryAcquireArtifactOp(snapshotID, "import")
	if !ok {
		return errArtifactBusy
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.ProveCheckpointGraphAbsent(ctx, snapshotID); err != nil {
		return err
	}
	parent, err := checkpointstore.OpenStagingRoot(filepath.Join(f.Config().Home, "snapshots"))
	if err != nil {
		return err
	}
	defer parent.Close()
	// Register before opening readers so they close before cleanup. Keep the
	// artifact reservation until the disk claim has also been settled.
	var cacheClaim *DiskCacheClaim
	var owned, published bool
	defer func() {
		if resultErr == nil || (!owned && cacheClaim == nil) {
			return
		}
		if owned && !published {
			absent, err := f.discardImportStaging(parent, snapshotID, nil)
			if err == nil && absent {
				resultErr = errors.Join(resultErr, cacheClaim.Release())
				return
			}
			resultErr = errors.Join(resultErr, err)
		} else if !owned && f.ProveCheckpointGraphAbsent(ctx, snapshotID) == nil {
			resultErr = errors.Join(resultErr, cacheClaim.Release())
			return
		}
		resultErr = errors.Join(resultErr, cacheClaim.MarkUnknown("checkpoint-import-unsettled"))
	}()
	reader, err := checkpointstore.NewArchiveReader(file)
	if err != nil {
		return err
	}
	defer reader.Close()
	magic, d, _, _, err := fcReadArchiveEnvelope(ctx, reader)
	if err != nil {
		return err
	}
	if magic != expectedMagic {
		return errors.New("checkpoint archive format does not match import")
	}
	var runtime checkpointstore.RuntimeIdentity
	if rootfsSource != nil {
		runtime = *rootfsSource
		if err = validateFCRootfsArchive(d, runtime); err != nil {
			return err
		}
	} else if d.TemplateID != "" {
		entry, _ := f.pinTemplate(d.TemplateID)
		defer f.releaseTemplate(entry.cache)
		if err = entry.manifest.Validate(); err == nil {
			runtime = runtimeIdentityForManifest(entry.manifest)
		}
	} else {
		runtime, err = f.resolveUntaggedDescriptorRuntime(d, "")
	}
	if err != nil {
		return err
	}
	expectedMembers := fcCheckpointFiles
	if remote {
		if err = validateFCRemoteUFFDGeometry(d, runtime); err != nil {
			return err
		}
		expectedMembers = fcRemoteUFFDCheckpointFiles
	}
	var base checkpointstore.ArchiveReader
	var verifiedBase *fcVerifiedBase
	stateBytes := d.Sizes["snapshot.state"]
	if magic == checkpointstore.ArchiveMagicDiff {
		var matchesBase bool
		if baseFile == nil {
			if baseDir == "" {
				return checkpointstore.ErrPrivatePath
			}
			id := filepath.Base(baseDir)
			entry, ok := f.pinTemplateForBase(id, d.TemplateID, runtime)
			defer f.releaseTemplate(entry.cache)
			if !ok || entry.cacheDir != baseDir {
				return errors.New("incremental checkpoint template base does not match validated cache")
			}
			t := entry.manifest
			verifiedBase, err = fcTemplateSnapshotBase(id, t).open(ctx, baseDir)
			if err != nil {
				return err
			}
			defer verifiedBase.close()
			matchesBase = t.RootfsBytes == d.Sizes["rootfs.ext4"] && t.SnapshotMemBytes == d.Sizes["snapshot.mem"]
		} else {
			base, err = checkpointstore.NewArchiveReader(baseFile)
			if err != nil {
				return err
			}
			defer base.Close()
			var parent fcCheckpointDescriptor
			if remote {
				parent, err = fcReadRemoteUFFDBaseArchive(ctx, base, runtime)
				if err != nil {
					return err
				}
				// Both descriptors now match the same disk and RAM geometry.
				matchesBase = true
			} else {
				var baseMagic string
				baseMagic, parent, _, _, err = fcReadArchiveEnvelope(ctx, base)
				if err != nil {
					return err
				}
				matchesBase = baseMagic == checkpointstore.ArchiveMagicFull && parent.matchesDisk(runtime.DiskSizeMB) &&
					parent.Sizes["snapshot.mem"] == d.Sizes["snapshot.mem"]
			}
			// Both states occupy the same staging inode, one after the other.
			stateBytes = max(stateBytes, parent.Sizes["snapshot.state"])
		}
		if !matchesBase || !d.matchesDisk(runtime.DiskSizeMB) ||
			d.Sizes["snapshot.mem"] > runtime.RAMBytes || stateBytes > fcDiffMaxStateBytes {
			return errors.New("incremental checkpoint does not match Firecracker base or runtime geometry")
		}
	}
	var opts checkpointstore.CoalesceOptions
	if magic == checkpointstore.ArchiveMagicDiff || remote || rootfsSource != nil {
		opts = checkpointstore.CoalesceOptions{
			MaxMemberBytes:  max(d.Sizes["rootfs.ext4"], runtime.RAMBytes, stateBytes),
			ExpectedMembers: expectedMembers,
			MemberLimits: map[string]int64{
				"rootfs.ext4":    d.Sizes["rootfs.ext4"],
				"snapshot.mem":   d.Sizes["snapshot.mem"],
				"snapshot.state": stateBytes,
			},
			ExpectedSizes:   d.Sizes,
			FileMode:        firecracker.RestoreInputMode,
			WriteDescriptor: true,
		}
	}
	if f.w.resources.DiskQuotaEnabled() {
		importBytes := saturatingAdd(d.Sizes["rootfs.ext4"], 64<<10+4<<10) // descriptor and complete
		inodes := DefaultSnapshotHostInodes
		switch {
		case remote:
			importBytes, err = fcSnapshotCacheBytesWithMemory(runtime.DiskSizeMB, 0, stateBytes)
			inodes = fcRemoteUFFDCheckpointInodes
		case rootfsSource == nil:
			importBytes, err = fcSnapshotCacheBytes(runtime.DiskSizeMB, runtime.MemoryMB, stateBytes)
		}
		if err != nil {
			return err
		}
		cacheClaim, err = f.w.resources.ReserveCache(ctx, "snapshot:"+snapshotID, DiskCacheSnapshot, f.Config().Home, importBytes, inodes)
		if err != nil {
			return err
		}
	}
	staging := f.importStaging(snapshotID)
	if err = os.Mkdir(staging, 0700); err != nil {
		return fmt.Errorf("create checkpoint import staging: %w", err)
	}
	owned = true
	var actual CheckpointGraph
	if magic == checkpointstore.ArchiveMagicFull && !remote && rootfsSource == nil {
		_, actual, err = fcReadArchive(ctx, reader, runtime, staging)
	} else {
		var encoded []byte
		if rootfsSource != nil {
			opts.OutputMember = "rootfs.ext4"
		}
		switch {
		case magic == checkpointstore.ArchiveMagicFull:
			encoded, err = checkpointstore.UnpackFullArchiveToDir(ctx, reader, staging, opts)
		case verifiedBase != nil:
			encoded, err = checkpointstore.CoalesceFromBaseDir(ctx, baseDir, reader, staging, opts)
			if err == nil {
				err = verifiedBase.unchanged()
			}
		default:
			encoded, err = checkpointstore.CoalesceArchivesToDir(ctx, base, reader, staging, opts)
		}
		if err == nil {
			actual = fcScopedCheckpointGraph(encoded, scope)
			if rootfsSource != nil {
				err = validateFCRootfs(staging, runtime.DiskSizeMB)
			}
		}
	}
	if err != nil {
		return err
	}
	if f.w.resources.DiskQuotaEnabled() {
		if _, err = validateFCRootfsWithQuota(staging, runtime.DiskSizeMB, f.w.resources); err != nil {
			return err
		}
	}
	if head, _ := actual.Head(); head.ID != graph.HeadID || head != graph.Members[0] {
		return errors.New("imported archive head differs from the reserved graph")
	}
	if err = writeSynced(filepath.Join(staging, "complete")); err != nil {
		return err
	}
	final := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	// Make the descriptor's directory entry durable before acquiring the pin.
	if err = parent.Sync(); err != nil {
		return err
	}
	if err = f.pinSnapshotBase(d.BaseImageSHA256, snapshotID); err != nil {
		return err
	}
	if err = os.Rename(staging, final); err != nil {
		return err
	}
	published = true
	if err = parent.Sync(); err != nil {
		return err
	}
	if err = f.ProveCheckpointGraph(ctx, snapshotID, graph); err != nil {
		return err
	}
	if cacheClaim != nil {
		bytes, inodes := fcNonSharedSnapshotBytes(final), int64(6)
		switch {
		case remote:
			inodes = fcRemoteUFFDCheckpointInodes
			if verifiedBase == nil { // The disk was unpacked, not cloned from a local base.
				bytes = saturatingAdd(bytes, AllocatedFileBytes(filepath.Join(final, "rootfs.ext4")))
			}
		case rootfsSource != nil:
			bytes = saturatingAdd(bytes, AllocatedFileBytes(filepath.Join(final, "rootfs.ext4")))
			inodes = 4 // directory, rootfs, descriptor, complete
		}
		return cacheClaim.Commit(bytes, inodes)
	}
	return nil
}

// ProveCheckpointImportSettled: no import of this artifact is mid-flight.
func (f *Firecracker) ProveCheckpointImportSettled(ctx context.Context, fence CheckpointImportFence, graph CheckpointGraph) error {
	if err := f.validateImportFence(fence, graph); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.importMu.Lock()
	busy := f.artifactOps[fence.ArtifactID] != ""
	f.importMu.Unlock()
	if busy {
		return errArtifactBusy
	}
	if _, err := os.Lstat(f.importStaging(fence.ArtifactID)); !os.IsNotExist(err) {
		return errors.New("checkpoint import staging remains unproven")
	}
	return nil
}

// fcGraphMember returns the single published member, or absent=true.
func (f *Firecracker) fcGraphMember(ctx context.Context, snapshotID string) (CheckpointCapture, bool, error) {
	if !identifier.MatchString(snapshotID) {
		return CheckpointCapture{}, false, errors.New("invalid checkpoint graph identity")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return CheckpointCapture{}, true, nil
	}
	d, _, err := readFCDescriptor(dir)
	if err != nil {
		return CheckpointCapture{}, false, err
	}
	evidence, _, err := f.fcCaptureEvidence(d.SourceID, snapshotID)
	return evidence, false, err
}

func (f *Firecracker) ProveCheckpointGraph(ctx context.Context, snapshotID string, graph CheckpointGraph) error {
	if head, ok := graph.Head(); ok {
		switch head.Scope {
		case string(checkpointstore.FidelityRootfs):
			_, err := f.proveRootfsCheckpoint(snapshotID, graph)
			return err
		case CheckpointScopeRemoteUFFD:
			return f.proveRemoteUFFDCheckpoint(snapshotID, graph)
		}
	}
	evidence, absent, err := f.fcGraphMember(ctx, snapshotID)
	if err != nil || absent {
		return errors.New("checkpoint graph partial or missing")
	}
	head, ok := graph.Head()
	if !ok || len(graph.Members) != 1 || head.Name != "capture" || head.Scope != "full" || head.ID != evidence.NativeID || head.Digest != evidence.NativeDigest {
		return errors.New("checkpoint graph contains foreign or changed member")
	}
	return nil
}
func (f *Firecracker) ProveCheckpointGraphSubset(ctx context.Context, snapshotID string, graph CheckpointGraph) error {
	if !identifier.MatchString(snapshotID) {
		return errors.New("invalid checkpoint graph identity")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return errors.New("checkpoint graph custody unavailable")
	}
	if err = f.ProveCheckpointGraph(ctx, snapshotID, graph); err == nil {
		return nil
	}
	// removeSnapshotDir withdraws publication before releasing a shared-base
	// pin. Permit retry only for a remaining subset of the exact owned import.
	if _, completeErr := os.Lstat(filepath.Join(dir, "complete")); !os.IsNotExist(completeErr) {
		return err
	}
	d, encoded, descErr := readFCDescriptor(dir)
	head, ok := graph.Head()
	if descErr != nil || d.BaseImageSHA256 == "" || !ok || len(graph.Members) != 1 {
		return err
	}
	rootfsOnly := head.Scope == string(checkpointstore.FidelityRootfs)
	remote := head.Scope == CheckpointScopeRemoteUFFD
	if !rootfsOnly && !remote && head.Scope != "full" {
		return err
	}
	actual := fcScopedCheckpointGraph(encoded, head.Scope)
	if head != actual.Members[0] {
		return err
	}
	entries, listErr := os.ReadDir(dir)
	if listErr != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == fcDescriptorName {
			continue
		}
		size, ok := d.Sizes[name]
		if !ok || rootfsOnly && name != "rootfs.ext4" || remote && name == "snapshot.mem" || !fcFileHasSize(filepath.Join(dir, name), size) {
			return err
		}
	}
	return nil
}
func (f *Firecracker) RemoveCheckpointGraph(ctx context.Context, snapshotID string, graph CheckpointGraph) error {
	release, ok := f.tryAcquireArtifactOp(snapshotID, "remove")
	if !ok {
		return errArtifactBusy
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.ProveCheckpointGraphSubset(ctx, snapshotID, graph); err != nil {
		return err
	}
	if err := f.removeSnapshotDir(snapshotID); err != nil {
		return err
	}
	if err := f.ProveCheckpointGraphAbsent(ctx, snapshotID); err != nil {
		return err
	}
	f.reapTemplateBackings()
	if f.w.resources != nil {
		return f.w.resources.ConfirmCacheAbsent("snapshot:"+snapshotID, f.Config().Home)
	}
	return nil
}
func (f *Firecracker) ProveCheckpointGraphAbsent(ctx context.Context, snapshotID string) error {
	if err := f.ProveSnapshotAbsent(ctx, snapshotID); err != nil {
		return err
	}
	if _, err := os.Lstat(f.importStaging(snapshotID)); !os.IsNotExist(err) {
		return errors.New("checkpoint import staging remains present")
	}
	return nil
}

// ProveCheckpointCapture binds a published local capture to its evidence.
func (f *Firecracker) ProveCheckpointCapture(ctx context.Context, snapshot core.Snapshot, evidence CheckpointCapture) error {
	if snapshot.EngineRef != evidence.Reference {
		return errors.New("captured artifact reference changed")
	}
	if err := f.ProveSnapshot(ctx, snapshot); err != nil {
		return err
	}
	local, err := f.fcReadLocalCapture(ctx, snapshot.SourceID, "", snapshot.ID, &evidence.Runtime, true)
	if err != nil || local.evidence != evidence {
		return errors.New("captured artifact identity changed")
	}
	return nil
}

// CaptureCheckpoint is a live (non-suspension) capture plus its evidence.
func (f *Firecracker) CaptureCheckpoint(ctx context.Context, i core.Instance, snapshotID string) (CheckpointCapture, error) {
	if _, err := f.Capture(ctx, i, snapshotID); err != nil {
		return CheckpointCapture{}, err
	}
	evidence, _, err := f.fcCaptureEvidenceFor(i.ID, i.TemplateID, snapshotID, nil)
	return evidence, err
}

type fcColdBootDriver interface {
	Boot(context.Context, string, firecracker.Machine, string, fcNetwork, RuntimeCPUPlacement, string) (fcRun, error)
}

type checkpointColdBootKey struct{}

type fcCheckpointColdBoot struct {
	rootfs *fcCheckpointDescriptor // nil for volumes-only
}

// CheckpointRestoreABI describes the selected template and the cold boot
// format this worker can actually execute.
func (f *Firecracker) CheckpointRestoreABI(templateID string) (checkpointstore.RuntimeABI, error) {
	if _, ok := f.driver.(fcColdBootDriver); !ok {
		return checkpointstore.RuntimeABI{}, errors.ErrUnsupported
	}
	t, err := f.templateIdentityFor(templateID)
	if err != nil {
		return checkpointstore.RuntimeABI{}, err
	}
	r := runtimeIdentityForManifest(t)
	if err = f.verifyPinnedRuntime(r); err != nil {
		return checkpointstore.RuntimeABI{}, err
	}
	return checkpointstore.RuntimeABI{
		Architecture: r.Architecture, EngineSHA256: r.EngineSHA256, FirmwareSHA256: r.FirmwareSHA256,
		TemplateID: templateID, TemplateABI: r.EnvdSHA256, SupportedSnapshotFormats: []string{r.Format},
		SupportedRootfsFormats: []string{fcCheckpointFormat}, AvailableRootfsBases: []string{t.RootfsSHA256},
		BaseImageSHA256: t.BaseImageSHA256,
		CPUCount:        r.CPUCount, MemoryMB: r.MemoryMB, DiskSizeMB: r.DiskSizeMB, RAMBytes: r.RAMBytes,
	}, nil
}

func validateFCRootfsArchive(d fcCheckpointDescriptor, source checkpointstore.RuntimeIdentity) error {
	if source.Architecture != hostCheckpointArchitecture() || source.Format != fcCheckpointFormat || d.BaseImageSHA256 != source.BaseImageSHA256 ||
		!d.matchesDisk(source.DiskSizeMB) || d.Sizes["snapshot.mem"] > source.RAMBytes || d.Sizes["snapshot.state"] > fcDiffMaxStateBytes {
		return errors.New("checkpoint archive does not match Firecracker rootfs restore format or geometry")
	}
	return nil
}

func fcScopedCheckpointGraph(encoded []byte, scope string) CheckpointGraph {
	graph := fcCheckpointGraph(fcEvidence(encoded, "", checkpointstore.RuntimeIdentity{}), time.Unix(0, 0))
	graph.Members[0].Scope = scope
	return graph
}

func validateFCRemoteUFFDGeometry(d fcCheckpointDescriptor, runtime checkpointstore.RuntimeIdentity) error {
	memBytes := int64(runtime.MemoryMB) << 20
	if runtime.Architecture != hostCheckpointArchitecture() || runtime.Format != fcCheckpointFormat ||
		!d.matchesDisk(runtime.DiskSizeMB) || d.BaseImageSHA256 != runtime.BaseImageSHA256 ||
		runtime.RAMBytes != memBytes || d.Sizes["snapshot.mem"] != memBytes || d.Sizes["snapshot.state"] > fcDiffMaxStateBytes ||
		d.VCPUs != 0 && (d.VCPUs != runtime.CPUCount || d.MemMiB != runtime.MemoryMB) {
		return fmt.Errorf("%w: remote UFFD checkpoint does not match Firecracker runtime format or geometry", checkpointstore.ErrCorrupt)
	}
	return nil
}

func fcReadRemoteUFFDBaseArchive(ctx context.Context, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) (fcCheckpointDescriptor, error) {
	magic, d, _, _, err := fcReadArchiveEnvelope(ctx, reader)
	if err != nil {
		return fcCheckpointDescriptor{}, err
	}
	if magic != checkpointstore.ArchiveMagicFull {
		return fcCheckpointDescriptor{}, fmt.Errorf("%w: remote UFFD base requires a full archive", checkpointstore.ErrCorrupt)
	}
	return d, validateFCRemoteUFFDGeometry(d, runtime)
}

// InspectRemoteUFFDBaseArchive checks the authenticated base's descriptor
// without reading members or requiring its original source or template alias.
func (f *Firecracker) InspectRemoteUFFDBaseArchive(ctx context.Context, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) error {
	_, err := fcReadRemoteUFFDBaseArchive(ctx, reader, runtime)
	return err
}

// InspectRemoteUFFDCheckpointArchive binds the metadata archive to its
// authenticated source and receiver runtime. Import validates its member stream.
func (f *Firecracker) InspectRemoteUFFDCheckpointArchive(ctx context.Context, sourceID, templateID string, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) (CheckpointGraph, error) {
	d, encoded, _, err := fcReadArchiveDescriptor(ctx, reader)
	if err != nil {
		return CheckpointGraph{}, err
	}
	if d.SourceID != sourceID || d.TemplateID != templateID {
		return CheckpointGraph{}, fmt.Errorf("%w: remote UFFD checkpoint descriptor does not match the committed source or template", checkpointstore.ErrCorrupt)
	}
	if err = validateFCRemoteUFFDGeometry(d, runtime); err != nil {
		return CheckpointGraph{}, err
	}
	if err = f.TemplateCheckpointCompatible(templateID, runtime); err != nil {
		return CheckpointGraph{}, err
	}
	return fcScopedCheckpointGraph(encoded, CheckpointScopeRemoteUFFD), nil
}

// A remote graph is a published raw disk and device state, never a local
// memory image or a compact hibernation whose dependencies live elsewhere.
func (f *Firecracker) proveRemoteUFFDCheckpoint(id string, graph CheckpointGraph) error {
	if !identifier.MatchString(id) || len(graph.Members) != 1 {
		return errors.New("invalid remote UFFD checkpoint identity")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errors.New("remote UFFD checkpoint directory unavailable")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != fcRemoteUFFDCheckpointInodes-1 {
		return errors.New("remote UFFD checkpoint has missing or unexpected members")
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "complete", fcDescriptorName, "rootfs.ext4", "snapshot.state":
			if entry.Type().IsRegular() {
				continue
			}
		}
		return errors.New("remote UFFD checkpoint has missing or unexpected members")
	}
	d, encoded, err := readFCDescriptor(dir)
	if err != nil {
		return err
	}
	actual := fcScopedCheckpointGraph(encoded, CheckpointScopeRemoteUFFD)
	if graph.HeadID != actual.HeadID || graph.Members[0] != actual.Members[0] {
		return errors.New("remote UFFD checkpoint descriptor changed")
	}
	for _, member := range fcRemoteUFFDCheckpointFiles {
		if !fcFileHasSize(filepath.Join(dir, member), d.Sizes[member]) {
			return errors.New("remote UFFD checkpoint member does not match descriptor")
		}
	}
	return nil
}

// InspectRootfsCheckpointArchive binds a cold rootfs import to its original
// capture, without requiring the receiver to be able to resume its memory.
func (f *Firecracker) InspectRootfsCheckpointArchive(ctx context.Context, sourceID, sourceTemplate string, reader checkpointstore.ArchiveReader, source checkpointstore.RuntimeIdentity) (CheckpointGraph, error) {
	d, encoded, _, err := fcReadArchiveDescriptor(ctx, reader)
	if err != nil {
		return CheckpointGraph{}, err
	}
	if d.SourceID != sourceID || (d.TemplateID != "" && d.TemplateID != sourceTemplate) {
		return CheckpointGraph{}, errors.New("checkpoint descriptor does not match the committed source")
	}
	if err = validateFCRootfsArchive(d, source); err != nil {
		return CheckpointGraph{}, err
	}
	return fcScopedCheckpointGraph(encoded, string(checkpointstore.FidelityRootfs)), nil
}

// Rootfs-only graphs have no resumable RAM or device state, and never pass the
// normal full graph proof. Their descriptor uses the archived sizes unchanged.
func (f *Firecracker) proveRootfsCheckpoint(id string, graph CheckpointGraph) (fcCheckpointDescriptor, error) {
	var zero fcCheckpointDescriptor
	if !identifier.MatchString(id) || len(graph.Members) != 1 {
		return zero, errors.New("invalid rootfs checkpoint identity")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	if info, err := os.Lstat(filepath.Join(dir, "complete")); err != nil || !info.Mode().IsRegular() {
		return zero, errors.New("rootfs checkpoint not published")
	}
	d, encoded, err := readFCDescriptor(dir)
	if err != nil {
		return zero, err
	}
	actual := fcScopedCheckpointGraph(encoded, string(checkpointstore.FidelityRootfs))
	if graph.HeadID != actual.HeadID || graph.Members[0] != actual.Members[0] ||
		!fcFileHasSize(filepath.Join(dir, "rootfs.ext4"), d.Sizes["rootfs.ext4"]) {
		return zero, errors.New("rootfs checkpoint descriptor or member changed")
	}
	for _, member := range []string{"snapshot.mem", "snapshot.state"} {
		if _, err := os.Lstat(filepath.Join(dir, member)); !os.IsNotExist(err) {
			return zero, errors.New("rootfs checkpoint unexpectedly contains memory or device state")
		}
	}
	return d, nil
}

// RestoreCheckpointCold starts a fresh guest boot from exactly the approved
// disk source. There is no retry with another disk source or a memory restore.
func (f *Firecracker) RestoreCheckpointCold(ctx context.Context, i core.Instance, storage core.Storage, snap core.Snapshot, graph CheckpointGraph, tier checkpointstore.RestoreFidelity) (core.LifecycleResult, error) {
	if _, err := f.CheckpointRestoreABI(i.TemplateID); err != nil {
		return core.LifecycleResult{}, err
	}
	var rootfs *core.Snapshot
	var boot fcCheckpointColdBoot
	switch tier {
	case checkpointstore.FidelityRootfs:
		d, err := f.proveRootfsCheckpoint(snap.ID, graph)
		if err != nil {
			return core.LifecycleResult{}, err
		}
		if d.SourceID != snap.SourceID || !d.matchesDisk(i.DiskSizeMB) {
			return core.LifecycleResult{}, errors.New("saved rootfs does not match restore source or target geometry")
		}
		rootfs, boot.rootfs = &snap, &d
	case checkpointstore.FidelityVolumesOnly:
		if len(graph.Members) != 0 || f.ProveCheckpointGraphAbsent(ctx, snap.ID) != nil {
			return core.LifecycleResult{}, errors.New("volumes-only restore must not have a native checkpoint graph")
		}
	default:
		return core.LifecycleResult{}, errors.New("unknown checkpoint cold boot fidelity")
	}
	return f.start(context.WithValue(ctx, checkpointColdBootKey{}, boot), i, storage, rootfs)
}

// RestoreCheckpoint starts a new sandbox (fork) from an imported capture.
func (f *Firecracker) RestoreCheckpoint(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot, identity checkpointstore.RuntimeIdentity) (core.LifecycleResult, error) {
	if err := f.TemplateCheckpointCompatible(i.TemplateID, identity); err != nil {
		return core.LifecycleResult{}, err
	}
	return f.Restore(ctx, i, s, snap)
}

var _ RemoteSuspensionEngine = (*Firecracker)(nil)

func (f *Firecracker) portableSuspension(ctx context.Context, i core.Instance, intent SuspensionIntent) (*suspensionWitness, error) {
	if err := f.validateSuspension(ctx, i); err != nil {
		return nil, err
	}
	return f.w.readPortableSuspension(i, intent)
}

// provePortableCustody mirrors the native rule: a paused cycle must be the
// live paused VMM; a hibernated cycle needs its ended run and absent VM.
func (f *Firecracker) provePortableCustody(ctx context.Context, i core.Instance, record *suspensionWitness, origin string) error {
	if origin != "hibernated" {
		return f.ProveResidentPaused(ctx, i)
	}
	if (record.Phase != "capture-intent" && record.Phase != "captured") || !identifier.MatchString(record.SnapshotID) || acceptedRunState(record.Run) != "run-ended" {
		return errors.New("original portable hibernation custody is not proven")
	}
	return f.ProveInstanceAbsent(ctx, i.ID)
}

func (f *Firecracker) ProvePortableSuspension(ctx context.Context, i core.Instance, intent SuspensionIntent) error {
	if err := validateSuspensionIntent(intent, "paused", "hibernated"); err != nil {
		return err
	}
	record, err := f.portableSuspension(ctx, i, intent)
	if err != nil {
		return err
	}
	return f.provePortableCustody(ctx, i, record, intent.Origin)
}

func (f *Firecracker) ProveSuspendedCheckpoint(ctx context.Context, i core.Instance, snapshot core.Snapshot, intent SuspensionIntent) (CheckpointCapture, error) {
	var zero CheckpointCapture
	if err := validateSuspensionIntent(intent, "ready", "paused", "hibernated"); err != nil {
		return zero, err
	}
	record, err := f.portableSuspension(ctx, i, intent)
	if err != nil {
		return zero, err
	}
	if err = validateSuspendedCheckpointCapture(i, snapshot, record); err != nil {
		return zero, err
	}
	if err = f.provePortableCustody(ctx, i, record, intent.Origin); err != nil {
		return zero, err
	}
	if err = f.ProveSnapshot(ctx, snapshot); err != nil {
		return zero, err
	}
	evidence, _, err := f.fcCaptureEvidenceFor(i.ID, i.TemplateID, snapshot.ID, nil)
	if err != nil {
		return zero, err
	}
	if evidence.Runtime.EnvdSHA256 != record.FrozenEnvdSHA256 {
		return zero, errors.New("portable checkpoint frozen envd identity changed")
	}
	return evidence, nil
}

// RestoreSuspendedCheckpoint continues the same SID from an imported capture.
func (f *Firecracker) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot, identity checkpointstore.RuntimeIdentity, intent SuspensionIntent) error {
	if err := validateSuspensionIntent(intent, "hibernated"); err != nil {
		return err
	}
	record, err := f.portableSuspension(ctx, i, intent)
	if err != nil {
		return err
	}
	if identity.EnvdSHA256 != record.FrozenEnvdSHA256 {
		return errors.New("portable checkpoint frozen envd identity changed")
	}
	if err = f.TemplateCheckpointCompatible(i.TemplateID, identity); err != nil {
		return err
	}
	evidence, err := f.ProveSuspendedCheckpoint(ctx, i, snapshot, intent)
	if err != nil {
		return err
	}
	if evidence.Runtime != identity {
		return errors.New("portable checkpoint runtime changed")
	}
	return f.RestoreSuspended(ctx, i, storage, snapshot, intent)
}

// IndependentSuspensionBackingEngine is implemented by engines whose
// captures can be independently retired once no live VM or active local
// diff chain still references a prior backing snapshot.
type IndependentSuspensionBackingEngine interface {
	BackingStillReferenced(ctx context.Context, instanceID, activeSnapshotID, backingSnapshotID string) (bool, error)
}

var _ IndependentSuspensionBackingEngine = (*Firecracker)(nil)

func (f *Firecracker) BackingStillReferenced(ctx context.Context, instanceID, activeSnapshotID, backingSnapshotID string) (bool, error) {
	if activeSnapshotID != "" && activeSnapshotID == backingSnapshotID {
		return true, nil
	}
	if !identifier.MatchString(backingSnapshotID) || activeSnapshotID != "" && !identifier.MatchString(activeSnapshotID) {
		return true, errors.New("invalid Firecracker backing identity")
	}
	snapshots := filepath.Join(f.Config().Home, "snapshots")
	for depth, id := 0, activeSnapshotID; id != ""; depth++ {
		if depth >= fcMaxUFFDDiffLayers {
			return true, errors.New("cyclic or too deep Firecracker memory diff chain")
		}
		m, err := readFCHibernation(filepath.Join(snapshots, id))
		if err != nil {
			return true, err
		}
		if m == nil || m.Mode != fcHibernationModeDiff {
			if depth != 0 {
				return true, errors.New("invalid Firecracker memory parent")
			}
			break
		}
		if m.BaseSnapshotID == backingSnapshotID || m.ParentSnapshotID == backingSnapshotID {
			return true, nil
		}
		id = m.ParentSnapshotID
	}
	alive, err := f.IsRunning(ctx, core.Instance{ID: instanceID})
	if err != nil {
		return true, err
	}
	if !alive {
		return false, nil
	}
	o, err := f.readVMOrigin(instanceID)
	if err != nil {
		// Untracked live v0.1 runs may still bind the original snapshot.
		return true, nil
	}
	return o.SourceSnapshotID == backingSnapshotID && !o.DetachedBacking ||
		o.ParentFullMemPath == filepath.Join(snapshots, backingSnapshotID, "snapshot.mem"), nil
}

// SnapshotCacheAbsenceConfirmer reconciles a snapshot's disk-cache reservation
// after the underlying directory is already proven absent on disk.
type SnapshotCacheAbsenceConfirmer interface {
	ConfirmSnapshotCacheAbsent(ctx context.Context, snapshotID string) error
}

var _ SnapshotCacheAbsenceConfirmer = (*Firecracker)(nil)

func (f *Firecracker) ConfirmSnapshotCacheAbsent(ctx context.Context, snapshotID string) error {
	release, ok := f.tryAcquireArtifactOp(snapshotID, "settle")
	if !ok {
		return errArtifactBusy
	}
	defer release()
	if err := f.ProveCheckpointGraphAbsent(ctx, snapshotID); err != nil {
		return err
	}
	f.reapTemplateBackings()
	if f.w.resources != nil {
		return f.w.resources.ConfirmCacheAbsent("snapshot:"+snapshotID, f.Config().Home)
	}
	return nil
}

// fcBackingMember derives the immutable CheckpointMember identity for a local
// snapshot directory without requiring validatedTemplate (supporting local-only
// Firecracker nodes where checkpoints are disabled).
func (f *Firecracker) fcBackingMember(ctx context.Context, sourceID, snapshotID string) (CheckpointMember, bool, error) {
	if !identifier.MatchString(snapshotID) {
		return CheckpointMember{}, false, errors.New("invalid Firecracker backing identity")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return CheckpointMember{}, true, nil
	} else if err != nil {
		return CheckpointMember{}, false, err
	}
	if info, err := os.Lstat(filepath.Join(dir, "complete")); err != nil || !info.Mode().IsRegular() {
		return CheckpointMember{}, false, errors.New("Firecracker backing is not published")
	}
	d, encoded, derr := readFCDescriptor(dir)
	if derr == nil {
		if sourceID != "" && d.SourceID != sourceID {
			return CheckpointMember{}, false, errors.New("Firecracker backing source mismatch")
		}
		compact, err := readFCHibernation(dir)
		if err != nil {
			return CheckpointMember{}, false, err
		}
		if compact != nil {
			if err = compact.provePayloads(ctx, dir); err != nil {
				return CheckpointMember{}, false, err
			}
		} else {
			for _, name := range fcCheckpointFiles {
				if !fcFileHasSize(filepath.Join(dir, name), d.Sizes[name]) {
					return CheckpointMember{}, false, errors.New("Firecracker backing member changed")
				}
			}
		}
		digest := digestBytes(encoded)
		return CheckpointMember{ID: "snap_" + digest[:32], Digest: "sha256:" + digest, Name: "capture", Scope: "full"}, false, nil
	}
	if !errors.Is(derr, os.ErrNotExist) {
		return CheckpointMember{}, false, derr
	}
	// Legacy v0.1 raw snapshots without descriptor.json still bind to their sizes.
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "legacy:%s:%s", sourceID, snapshotID)
	for _, name := range fcCheckpointFiles {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 {
			return CheckpointMember{}, false, errors.New("Firecracker legacy backing member unavailable")
		}
		_, _ = fmt.Fprintf(h, ":%s=%d", name, info.Size())
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return CheckpointMember{ID: "snap_" + sum[:32], Digest: "sha256:" + sum, Name: "capture", Scope: "full"}, false, nil
}

var _ SuspensionBackingEngine = (*Firecracker)(nil)

// InspectSuspensionBacking reports the single logical Full checkpoint member.
// Local template dependencies are tracked separately by BackingStillReferenced.
func (f *Firecracker) InspectSuspensionBacking(ctx context.Context, i core.Instance, snapshot core.Snapshot) (CheckpointMember, error) {
	if !validSuspensionBackingSnapshot(snapshot) || snapshot.SourceID != i.ID {
		return CheckpointMember{}, errors.New("suspension backing identity invalid")
	}
	member, absent, err := f.fcBackingMember(ctx, i.ID, snapshot.ID)
	if err != nil || absent {
		return CheckpointMember{}, errors.New("suspension backing identity unavailable")
	}
	return member, nil
}

// ProveSuspensionBackingSubset: the backing is absent or exactly member.
// A partial directory is retained custody, never settled absence.
func (f *Firecracker) ProveSuspensionBackingSubset(ctx context.Context, snapshot core.Snapshot, member CheckpointMember) error {
	if !validSuspensionBackingSnapshot(snapshot) || !validSuspensionBackingMember(member) {
		return errors.New("suspension backing original cleanup identity invalid")
	}
	actual, absent, err := f.fcBackingMember(ctx, snapshot.SourceID, snapshot.ID)
	if err == nil && absent {
		return f.ProveCheckpointGraphAbsent(ctx, snapshot.ID)
	}
	if err != nil || actual != member {
		return errors.New("suspension backing differs from the original member")
	}
	return nil
}

// SuspensionBackingEngine proves which exact capture backs a restored run, so
// the node can keep it until no dependent run can need it.
type SuspensionBackingEngine interface {
	InspectSuspensionBacking(context.Context, core.Instance, core.Snapshot) (CheckpointMember, error)
	ProveSuspensionBackingSubset(context.Context, core.Snapshot, CheckpointMember) error
}

func validSuspensionBackingMember(member CheckpointMember) bool {
	id := strings.TrimPrefix(member.ID, "snap_")
	return member.Name == "capture" && member.Scope == "full" && member.ParentID == "" &&
		strings.HasPrefix(member.ID, "snap_") && len(id) == 32 && validSHA256(strings.Repeat("0", 32)+id) &&
		strings.HasPrefix(member.Digest, "sha256:") && validSHA256(strings.TrimPrefix(member.Digest, "sha256:"))
}

func validSuspensionBackingSnapshot(snapshot core.Snapshot) bool {
	return identifier.MatchString(snapshot.ID) && identifier.MatchString(snapshot.SourceID) &&
		snapshot.EngineRef == "platform-"+snapshot.ID+":capture" && len(snapshot.AccessToken) >= 32 &&
		!strings.ContainsAny(snapshot.AccessToken, "\r\n\x00") &&
		core.ValidateStorageMode(snapshot.StorageMode, snapshot.StorageBindingID) == nil &&
		(snapshot.StorageMode != "none" || snapshot.Endpoint == "" && snapshot.Bucket == "")
}
