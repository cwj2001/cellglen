package worker

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"os"
	"path/filepath"
	"sort"
)

func fcSnapshotCacheBytes(diskMB, memMB int) (int64, error) {
	diskB := SandboxDiskDemand(diskMB)
	if diskB <= 0 {
		return 0, errors.New("invalid snapshot disk geometry")
	}
	memB := int64(memMB) << 20
	if memMB < 1 || memB <= 0 {
		return 0, errors.New("invalid snapshot memory geometry")
	}
	total, ok := addInt64Checked(diskB, memB)
	if !ok {
		return 0, errors.New("snapshot cache size overflows int64")
	}
	// Bounded envelope for snapshot.state, descriptor.json, complete and dir metadata.
	total, ok = addInt64Checked(total, 16<<20)
	if !ok {
		return 0, errors.New("snapshot cache size overflows int64")
	}
	return total, nil
}

// fcNonSharedSnapshotBytes sums actually allocated physical blocks (st_blocks *
// 512, capped to logical st_size) of non-reflinked snapshot members. Sparse
// holes do not consume statfs.Bavail and must never be credited as consumed.
func fcNonSharedSnapshotBytes(dir string) int64 {
	var total int64
	for _, name := range []string{"snapshot.mem", "snapshot.state", "descriptor.json", "complete"} {
		total = saturatingAdd(total, AllocatedFileBytes(filepath.Join(dir, name)))
	}
	return total
}

func (f *Firecracker) Capture(ctx context.Context, i core.Instance, id string) (ref string, err error) {
	if err = f.validateInstance(i); err != nil {
		return "", &StartupError{cause: err, stage: "validation", cleanupComplete: true}
	}
	if !identifier.MatchString(id) {
		return "", &StartupError{cause: errors.New("invalid snapshot ID"), stage: "validation", cleanupComplete: true}
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	var cacheClaim *DiskCacheClaim
	if f.w.resources != nil && f.w.resources.DiskQuotaEnabled() {
		snapBytes, sizeErr := fcSnapshotCacheBytes(i.DiskSizeMB, i.MemoryMB)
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
		if !published {
			rmErr := os.RemoveAll(dir)
			err = errors.Join(err, rmErr)
			if cacheClaim != nil {
				if _, statErr := os.Lstat(dir); rmErr == nil && os.IsNotExist(statErr) {
					_ = cacheClaim.Release()
				} else {
					_ = cacheClaim.MarkUnknown("snapshot-capture-cleanup-pending")
				}
			}
		}
	}()
	// A dispatched freeze can take effect even if its acknowledgement is lost.
	thawed := false
	defer func() {
		if thawed {
			return
		}
		c, stop := f.w.operation(context.Background())
		defer stop()
		err = errors.Join(err, f.Unfreeze(c, i))
		if err != nil {
			ref = ""
		}
	}()
	if err = f.w.freeze(ctx, i); err != nil {
		return
	}
	paused := false
	defer func() {
		if paused {
			c, stop := f.w.operation(context.Background())
			defer stop()
			err = errors.Join(err, f.driver.Resume(c, i.ID))
		}
	}()
	paused = true
	if err = f.driver.Pause(ctx, i.ID); err != nil {
		return
	}
	if err = reflink(ctx, filepath.Join(f.vmDir(i.ID), "rootfs.ext4"), filepath.Join(dir, "rootfs.ext4")); err != nil {
		return
	}
	if err = f.driver.CreateSnapshot(ctx, i.ID, dir); err != nil {
		return
	}
	if err = f.driver.Resume(ctx, i.ID); err != nil {
		return
	}
	paused = false
	// Publication happens only after both the VMM and workload have resumed.
	if err = f.Unfreeze(ctx, i); err != nil {
		return
	}
	thawed = true
	if err = writeFCTemplateDescriptor(dir, i.ID, i.TemplateID); err != nil {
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
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
		return errors.New("Firecracker snapshot directory remains present after removal")
	}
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
