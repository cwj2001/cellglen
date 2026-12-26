//go:build linux

package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// CreateSharedMemfdSnapshot writes only snapshot.state for the paused VM. The
// LSB-first 4 KiB dirty log must cover the entire run since load, including
// earlier steps, not just writes since the last KVM_GET_DIRTY_LOG.
type fcSharedMemfdCaptureDriver interface {
	CreateSharedMemfdSnapshot(ctx context.Context, id, dest string) (dirtyBitmap []byte, err error)
}

type fcVersionDriver interface {
	FirecrackerVersion(context.Context) (string, error)
}

type fcSharedMemfd struct {
	file   *os.File
	size   int64
	origin atomic.Pointer[fcSnapshotBase]
	hot    *HotChunkHint
}

// HasLiveSharedMemfd reports custody without lending out the descriptor.
func (f *Firecracker) HasLiveSharedMemfd(id string) bool {
	_, ok := f.uffd.sharedMemfds.Load(id)
	return ok
}

// registerSharedMemfd takes ownership on success. Record whether the original
// load had a usable base *before* step capture invalidates the legacy KVM log.
func (f *Firecracker) registerSharedMemfd(id string, file *os.File, size int64, hot *HotChunkHint) error {
	if !identifier.MatchString(id) || !fcLogicalSize(size) || size%fcSparsePageSize != 0 {
		return errors.New("invalid Firecracker SharedMemfd identity or size")
	}
	if err := firecracker.ValidateSharedMemfd(file, size); err != nil {
		return err
	}
	live := &fcSharedMemfd{file: file, size: size, hot: hot}
	if f.w != nil {
		if o, err := f.readVMOrigin(id); err == nil && !o.DirtyBitmapReset && o.ParentFullMemPath == "" {
			live.origin.Store(new(o.fcSnapshotBase))
		}
	}
	if _, loaded := f.uffd.sharedMemfds.LoadOrStore(id, live); loaded {
		return errors.New("Firecracker SharedMemfd already registered")
	}
	return nil
}

// Legacy snapshots can drain the KVM log even when their reply is lost.
// Keep the descriptor, but never again assume this run's bitmap covers
// changes since load. State-only shared captures have a cumulative log.
func (f *Firecracker) invalidateSharedMemfdOrigin(id string) {
	if v, ok := f.uffd.sharedMemfds.Load(id); ok {
		v.(*fcSharedMemfd).origin.Store(nil)
	}
}

func (f *Firecracker) takeSharedMemfd(id string) *fcSharedMemfd {
	v, _ := f.uffd.sharedMemfds.LoadAndDelete(id)
	live, _ := v.(*fcSharedMemfd)
	return live
}

func (f *Firecracker) closeSharedMemfd(id string) error {
	if live := f.takeSharedMemfd(id); live != nil {
		return live.file.Close()
	}
	return nil
}

func (f *Firecracker) resolveSharedMemfdMode(ctx context.Context) (bool, error) {
	return firecracker.ResolveSharedMemfdWithSafety(f.w.config.sharedMemfdSetting(), func() (string, error) {
		if probe, ok := f.driver.(fcVersionDriver); ok {
			return probe.FirecrackerVersion(ctx)
		}
		return firecracker.ProbeFirecrackerVersion(ctx, f.Config().Firecracker)
	}, f.uffd.checkSharedMemfdTHP)
}

// A nil result selects the original capture path. After requesting state we
// must never retry another capture: the driver may already have drained KVM.
func (f *Firecracker) captureSharedMemfdHibernation(ctx context.Context, id, dir string, source fcHibernationSource, origin fcVMOrigin) (*fcHibernationMetadata, error) {
	// v1.19 supplies the live RAM file on load, but no state-only capture
	// or dirty bitmap API. Its normal Diff path remains authoritative.
	driver, ok := f.driver.(fcSharedMemfdCaptureDriver)
	if !ok || source.base == nil || origin.ParentFullMemPath != "" {
		return nil, nil
	}
	v, ok := f.uffd.sharedMemfds.Load(id)
	if !ok {
		return nil, nil
	}
	enabled, err := f.resolveSharedMemfdMode(ctx)
	if err != nil || !enabled {
		return nil, err
	}
	live := v.(*fcSharedMemfd)
	if base := live.origin.Load(); base == nil || *base != origin.fcSnapshotBase {
		// A remote/layered restore or a drained bitmap needs a full comparison.
		return nil, nil
	}
	if live.size != source.base.BaseMemBytes {
		return nil, errors.New("Firecracker SharedMemfd differs in size from its base")
	}
	if origin.ParentMemDiffFile != "" {
		source.parentMemDiffPath = filepath.Join(f.vmDir(id), origin.ParentMemDiffFile)
		source.parent = origin.ParentMemPayload
	}
	span := phasetrace.StartFromContext(ctx, phasetrace.CategoryHibernate, "snapshot_create")
	bitmap, err := driver.CreateSharedMemfdSnapshot(ctx, id, dir)
	span.End()
	if err != nil {
		return nil, err
	}
	if h := f.uffdHandler(id); h != nil {
		source.removed = h.RemovedRanges()
	}
	// Prefer this wake's UFFD order, retaining any additional memfd hints.
	if live.hot != nil {
		source.hotChunks = MergeHotChunkHints(live.hot.Seal(), source.hotChunks)
	}
	defer phasetrace.StartFromContext(ctx, phasetrace.CategoryHibernate, "encode_diff").End()
	return source.encodeSharedMemfd(ctx, dir, live.file, bitmap)
}
