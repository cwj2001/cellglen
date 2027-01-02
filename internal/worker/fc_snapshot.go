package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
)

// A VM always rebases on an immutable template, never a chain of captures.
// Keep the parent stream's integrity evidence even after retiring its bundle.
type fcVMOrigin struct {
	fcSnapshotBase
	SourceSnapshotID  string                `json:"sourceSnapshotID,omitempty"`
	DetachedBacking   bool                  `json:"detachedBacking"`
	ParentFullMemPath string                `json:"parentFullMemPath,omitempty"`
	ParentMemDiffFile string                `json:"parentMemDiffFile,omitempty"`
	ParentMemPayload  *fcHibernationPayload `json:"parentMemPayload,omitempty"`
	DirtyBitmapReset  bool                  `json:"dirtyBitmapReset,omitempty"`
}

func (f *Firecracker) readVMOrigin(sid string) (fcVMOrigin, error) {
	return f.readVMOriginByNativeID(f.resolveRunBinding(sid).nativeID)
}

// readVMOriginByNativeID reads an origin from an enumerated physical VM directory.
func (f *Firecracker) readVMOriginByNativeID(nativeID string) (fcVMOrigin, error) {
	var o fcVMOrigin
	if err := readFCJSON(filepath.Join(f.vmDirByNativeID(nativeID), "origin.json"), &o); err != nil {
		return o, err
	}
	if o.SourceSnapshotID == "" && !o.fcSnapshotBase.valid() || o.SourceSnapshotID != "" && !identifier.MatchString(o.SourceSnapshotID) ||
		o.fcSnapshotBase != (fcSnapshotBase{}) && !o.fcSnapshotBase.valid() ||
		(o.ParentMemDiffFile != "") != (o.ParentMemPayload != nil) ||
		o.ParentMemPayload != nil && (o.ParentMemDiffFile != fcParentMemName || !o.ParentMemPayload.valid("mem.diff.zst", o.BaseMemBytes)) {
		return o, errors.New("invalid Firecracker VM origin")
	}
	return o, nil
}

func (f *Firecracker) writeVMOrigin(id string, o fcVMOrigin) error {
	dir := f.vmDir(id)
	file, err := os.CreateTemp(dir, ".origin-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(o)
	if err = errors.Join(err, file.Chmod(0600), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, "origin.json"))
}

func (f *Firecracker) recordVMOrigin(i core.Instance, snap *core.Snapshot, mem string, compact *fcHibernationMetadata, tpl fcValidatedTemplate) error {
	o := fcVMOrigin{DetachedBacking: snap == nil || compact != nil}
	if mem == "" {
		// Remote RAM is a complete image, not a retained local diff. The
		// next capture must compare the entire VM against its template.
		o.DetachedBacking, o.DirtyBitmapReset = true, true
		if snap != nil {
			o.SourceSnapshotID = snap.ID
		}
		if compact != nil && compact.Mode == fcHibernationModeDiff {
			o.fcSnapshotBase = compact.fcSnapshotBase
		} else if tpl.cacheDir != "" && tpl.manifest.Validate() == nil {
			o.fcSnapshotBase = fcTemplateSnapshotBase(filepath.Base(tpl.cacheDir), tpl.manifest)
		} else if snap == nil {
			return nil
		}
		return f.writeVMOrigin(i.ID, o)
	}
	if snap != nil {
		o.SourceSnapshotID = snap.ID
		if compact == nil {
			o.ParentFullMemPath = mem // v0.1: retained by the file mount or UFFD backing
		} else if compact.Mode == fcHibernationModeDiff {
			o.fcSnapshotBase = compact.fcSnapshotBase
			// A layered head alone cannot rebase the next dirty bitmap.
			// Compare the complete guest image against the template instead.
			o.DirtyBitmapReset = compact.ParentSnapshotID != ""
			o.ParentMemDiffFile, o.ParentMemPayload = fcParentMemName, &compact.MemPayload
			return f.writeVMOrigin(i.ID, o)
		}
	}
	t, dir := tpl.manifest, tpl.cacheDir
	if snap == nil {
		dir = filepath.Dir(mem)
	}
	if dir != "" && t.Validate() == nil && (snap == nil || fcFileHasSize(mem, t.SnapshotMemBytes) && fcFileHasSize(filepath.Join(f.vmDir(i.ID), "rootfs.ext4"), t.RootfsBytes)) {
		o.fcSnapshotBase = fcTemplateSnapshotBase(filepath.Base(dir), t)
		if snap != nil {
			o.ParentFullMemPath = mem
		}
	} else if snap == nil {
		return nil
	}
	return f.writeVMOrigin(i.ID, o)
}

// The Full API resets KVM's dirty log even when the reply is lost. Persist
// the conservative choice before dispatch, not after a successful capture.
func (f *Firecracker) markDirtyBitmapReset(id string) error {
	o, err := f.readVMOrigin(id)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || o.DirtyBitmapReset {
		return err
	}
	o.DirtyBitmapReset = true
	return f.writeVMOrigin(id, o)
}

func fcSnapshotCacheBytes(diskMB, memMB int, stateBytes int64) (int64, error) {
	memB := int64(memMB) << 20
	if memMB < 1 || memB <= 0 {
		return 0, errors.New("invalid snapshot memory geometry")
	}
	return fcSnapshotCacheBytesWithMemory(diskMB, memB, stateBytes)
}

func fcSnapshotCacheBytesWithMemory(diskMB int, memB, stateBytes int64) (int64, error) {
	diskB := SandboxDiskDemand(diskMB)
	if diskB <= 0 {
		return 0, errors.New("invalid snapshot disk geometry")
	}
	total, ok := addInt64Checked(diskB, memB)
	if !ok {
		return 0, errors.New("snapshot cache size overflows int64")
	}
	// Live captures use the standard state envelope. Imports can know a
	// larger state size up front, including the base of an incremental pair.
	overhead, ok := addInt64Checked(stateBytes, 4*fcDiffMaxMetaBytes)
	if !ok {
		return 0, errors.New("snapshot state size overflows int64")
	}
	total, ok = addInt64Checked(total, max(16<<20, overhead))
	if !ok {
		return 0, errors.New("snapshot cache size overflows int64")
	}
	return total, nil
}

// Reserve the peak while raw staging and the compact bundle coexist. Unlike
// a live capture, a hibernation also writes a private compressed disk stream.
func fcHibernationCacheBytes(diskMB, memMB int) (int64, error) {
	disk, mem := SandboxDiskDemand(diskMB), SandboxDiskDemand(memMB)
	if !fcLogicalSize(disk) || !fcLogicalSize(mem) {
		return 0, errors.New("invalid Firecracker hibernation geometry")
	}
	bound := func(n int64) int64 { return fcCompressedLimit(fcStreamSize(n, fcMaxExtents(n))) }
	return mem + fcDiffMaxStateBytes + bound(mem) + bound(disk) + fcCompressedLimit(fcDiffMaxStateBytes) + 4*fcDiffMaxMetaBytes, nil
}

// SandboxLocalBytes reports allocated storage for a logical sandbox.
func (f *Firecracker) SandboxLocalBytes(sid, snapshotID string) (int64, bool) {
	return SandboxLocalBytes(f.w.config.Home, f.resolveRunBinding(sid).nativeID, snapshotID)
}

// SandboxLocalBytes reports allocated, not logical, storage. Once hibernated,
// the private compact capture replaces the live writable rootfs.
func SandboxLocalBytes(home, sid, snapshotID string) (int64, bool) {
	if !filepath.IsAbs(home) || !identifier.MatchString(sid) {
		return 0, false
	}
	if snapshotID != "" {
		if !identifier.MatchString(snapshotID) {
			return 0, false
		}
		dir := filepath.Join(home, "snapshots", snapshotID)
		if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
			return 0, false
		}
		size := fcSnapshotActualBytes(dir)
		return size, size >= 0
	}
	var st unix.Stat_t
	if unix.Lstat(filepath.Join(home, "vms", sid, "rootfs.ext4"), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Blocks < 0 {
		return 0, false
	}
	return st.Blocks * 512, true
}

// No published compact member is a reflink. Include block rounding and the
// directory itself; a failed measurement must never release the reservation.
func fcSnapshotActualBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	var st unix.Stat_t
	if unix.Lstat(dir, &st) != nil {
		return -1
	}
	total := st.Blocks * 512
	for _, entry := range entries {
		if unix.Lstat(filepath.Join(dir, entry.Name()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return -1
		}
		total = saturatingAdd(total, st.Blocks*512)
	}
	return total
}

// fcNonSharedSnapshotBytes sums actually allocated physical blocks (st_blocks *
// 512, capped to logical st_size) of non-reflinked snapshot members. Sparse
// holes do not consume statfs.Bavail and must never be credited as consumed.
func fcNonSharedSnapshotBytes(dir string) int64 {
	if _, err := os.Lstat(filepath.Join(dir, fcHibernationMetaName)); err == nil {
		return max(0, fcSnapshotActualBytes(dir))
	}
	var total int64
	for _, name := range []string{"snapshot.mem", "snapshot.state", "descriptor.json", "complete"} {
		total = saturatingAdd(total, AllocatedFileBytes(filepath.Join(dir, name)))
	}
	return total
}

func (f *Firecracker) pinSnapshotBase(base, id string) error {
	if base == "" {
		return nil
	}
	if f.BaseStore == nil {
		return errors.New("Firecracker shared drive requires worker.baseStoreDir")
	}
	return f.BaseStore.PinSnapshot(base, filepath.Join(f.w.config.Home, "snapshots", id))
}

func (f *Firecracker) unpinSnapshotBase(base, id string) error {
	if base == "" {
		return nil
	}
	if f.BaseStore == nil {
		return errors.New("Firecracker shared drive requires worker.baseStoreDir")
	}
	return f.BaseStore.UnpinSnapshot(base, filepath.Join(f.w.config.Home, "snapshots", id))
}

func (f *Firecracker) sharedDrive(ctx context.Context, base string) (string, error) {
	if base == "" {
		return "", nil
	}
	if f.BaseStore == nil {
		return "", errors.New("Firecracker shared drive requires worker.baseStoreDir")
	}
	path, err := f.BaseStore.Path(base)
	if err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return "", err
	}
	stamp, cacheable := fcStampFromStat(&st)
	if cacheable {
		if digest, ok := fcVerifiedDigestCache.load(stamp, false); ok && digest == base {
			return path, nil
		}
	}
	if err := f.BaseStore.VerifyBaseIntegrity(ctx, base); err != nil {
		return "", err
	}
	if cacheable && fcStampSettled(stamp, time.Now()) {
		fcVerifiedDigestCache.store(stamp, false, base)
	}
	return path, nil
}

func (f *Firecracker) removeSnapshotDir(id string) error {
	dir := filepath.Join(f.w.config.Home, "snapshots", id)
	d, _, err := readFCDescriptor(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if d.BaseImageSHA256 != "" {
		// Withdraw publication first. Keep the descriptor for a retry if
		// releasing the pin fails, even after the template was deleted.
		if err := os.Remove(filepath.Join(dir, "complete")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := f.unpinSnapshotBase(d.BaseImageSHA256, id); err != nil {
			return err
		}
	}
	// Missing or incomplete captures must still be removable.
	if m, err := readFCHibernation(dir); err == nil && m != nil && m.Mode == fcHibernationModeDiff {
		var digest [32]byte
		if n, err := hex.Decode(digest[:], []byte(m.MemPayload.CompressedSHA256)); err == nil && n == len(digest) {
			f.sharedChunkCache().EvictStream(digest)
		}
	}
	return os.RemoveAll(dir)
}

// Both live capture modes must undo dispatched transitions even if an ACK
// is lost. Advance only after each prerequisite succeeds, so cleanup can
// resume where the caller stopped without rebinding an already fresh mount.
type captureRecovery struct {
	f                          *Firecracker
	i                          *core.Instance
	nativeID                   string
	paused, vsockReset, thawed bool
}

func (r *captureRecovery) resume(ctx context.Context) error {
	if r.paused {
		if err := r.f.driver.Resume(ctx, r.nativeID); err != nil {
			return err
		}
		r.paused = false
	}
	if r.vsockReset {
		// PUT /snapshot/create resets both envd and guest-initiated streams.
		r.f.EvictVsock(r.i.ID)
		n, err := r.f.readNetwork(r.i.ID)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(n.SharedDirs) != 0 {
			if err := r.f.w.bootstrapSharedFS(ctx, *r.i, n.SharedDirs, true); err != nil {
				return err
			}
		}
		r.vsockReset = false
	}
	if err := r.f.Unfreeze(ctx, *r.i); err != nil {
		return err
	}
	r.thawed = true
	return nil
}

func (r *captureRecovery) unwind(cause *error) {
	if r.thawed {
		return
	}
	ctx, cancel := r.f.w.operation(context.Background())
	defer cancel()
	*cause = errors.Join(*cause, r.resume(ctx))
}

func (f *Firecracker) Capture(ctx context.Context, i core.Instance, id string) (ref string, err error) {
	tpl, registered := f.pinTemplate(i.TemplateID)
	defer f.releaseTemplate(tpl.cache)
	if _, err = f.instanceBootMode(i, tpl, registered); err != nil {
		return "", &StartupError{cause: err, stage: "validation", cleanupComplete: true}
	}
	if !identifier.MatchString(id) {
		return "", &StartupError{cause: errors.New("invalid snapshot ID"), stage: "validation", cleanupComplete: true}
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	var cacheClaim *DiskCacheClaim
	if f.w.resources != nil && f.w.resources.DiskQuotaEnabled() {
		snapBytes, sizeErr := fcSnapshotCacheBytes(i.DiskSizeMB, i.MemoryMB, 0)
		if sizeErr != nil {
			return "", &StartupError{cause: sizeErr, stage: "node resources", cleanupComplete: true}
		}
		cacheClaim, err = f.w.resources.ReserveCache(ctx, "snapshot:"+id, DiskCacheSnapshot, f.Config().Home, snapBytes, DefaultSnapshotHostInodes)
		if err != nil {
			return "", &StartupError{cause: err, stage: "node resources", cleanupComplete: true}
		}
	}
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	if err = os.Mkdir(dir, 0700); err != nil {
		releaseErr := error(nil)
		if cacheClaim != nil {
			releaseErr = cacheClaim.Release()
		}
		return "", &StartupError{cause: errors.Join(err, releaseErr), stage: "node resources", cleanupComplete: releaseErr == nil}
	}
	published := false
	defer func() {
		if published {
			return
		}
		cleanupErr := f.removeSnapshotDir(id)
		if cacheClaim != nil {
			if _, statErr := os.Lstat(dir); cleanupErr == nil && os.IsNotExist(statErr) {
				cleanupErr = cacheClaim.Release()
			} else {
				cleanupErr = errors.Join(cleanupErr, errors.New("snapshot capture cleanup pending"), cacheClaim.MarkUnknown("snapshot-capture-cleanup-pending"))
			}
		}
		err = errors.Join(err, cleanupErr)
	}()
	nativeID := f.resolveRunBinding(i.ID).nativeID
	recovery := captureRecovery{f: f, i: &i, nativeID: nativeID}
	defer recovery.unwind(&err)
	if err = f.w.freeze(ctx, i); err != nil {
		return
	}
	recovery.paused = true
	if err = f.driver.Pause(ctx, nativeID); err != nil {
		return
	}
	if err = reflink(ctx, filepath.Join(f.vmDirByNativeID(nativeID), "rootfs.ext4"), filepath.Join(dir, "rootfs.ext4")); err != nil {
		return
	}
	if err = f.markDirtyBitmapReset(i.ID); err != nil {
		return
	}
	recovery.vsockReset = true
	if err = f.driver.CreateSnapshot(ctx, nativeID, dir); err != nil {
		return
	}
	// Publication happens only after both the VMM and workload have resumed.
	if err = recovery.resume(ctx); err != nil {
		return
	}
	if err = f.writeCaptureDescriptor(dir, i, nil); err != nil {
		return
	}
	if err = os.WriteFile(filepath.Join(dir, "complete"), []byte("1\n"), 0600); err != nil {
		return
	}
	if cacheClaim != nil {
		if err = cacheClaim.Commit(fcNonSharedSnapshotBytes(dir), 6); err != nil {
			return
		}
	}
	published = true
	return "platform-" + id + ":capture", nil
}
func (f *Firecracker) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	id, e := fcSnapshotID(s.EngineRef)
	if e != nil {
		return e
	}
	if id != s.ID {
		return errors.New("snapshot ID mismatch")
	}
	release, ok := f.tryAcquireArtifactOp(id, "remove")
	if !ok {
		return errArtifactBusy
	}
	defer release()
	if _, err := os.Lstat(f.importStaging(id)); !os.IsNotExist(err) {
		return errors.New("snapshot import staging remains unproven")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	if err := f.removeSnapshotDir(id); err != nil {
		return err
	}
	if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
		return errors.New("Firecracker snapshot directory remains present after removal")
	}
	f.reapTemplateBackings()
	if f.w.resources != nil {
		return f.w.resources.ConfirmCacheAbsent("snapshot:"+id, f.Config().Home)
	}
	return nil
}
func (f *Firecracker) SnapshotRefs(ctx context.Context) ([]string, error) {
	entries, e := os.ReadDir(filepath.Join(f.Config().Home, "snapshots"))
	if e != nil {
		return nil, e
	}
	out := []string{}
	for _, entry := range entries {
		if !entry.IsDir() || !identifier.MatchString(entry.Name()) {
			continue
		}
		if _, e = os.Stat(filepath.Join(f.Config().Home, "snapshots", entry.Name(), "complete")); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return nil, e
		}
		out = append(out, "platform-"+entry.Name()+":capture")
	}
	sort.Strings(out)
	return out, nil
}
