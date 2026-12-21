//go:build linux

package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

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
	origin fcSnapshotBase
	hot    *HotChunkHint
}

// The fd belongs to one engine and one live VM, never to the shared base or
// chunk cache. A retiring UFFD handler must not close a replacement VM's fd.
type fcSharedMemfdKey struct {
	engine *Firecracker
	id     string
}

var fcSharedMemfds sync.Map // fcSharedMemfdKey -> *fcSharedMemfd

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
			live.origin = o.fcSnapshotBase
		}
	}
	key := fcSharedMemfdKey{f, id}
	if _, loaded := fcSharedMemfds.LoadOrStore(key, live); loaded {
		return errors.New("Firecracker SharedMemfd already registered")
	}
	if h := f.uffdHandler(id); h != nil {
		go func() {
			<-h.Done()
			if fcSharedMemfds.CompareAndDelete(key, live) {
				_ = file.Close()
			}
		}()
	}
	return nil
}

func (f *Firecracker) takeSharedMemfd(id string) *fcSharedMemfd {
	v, _ := fcSharedMemfds.LoadAndDelete(fcSharedMemfdKey{f, id})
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
	raw := os.Getenv(firecracker.SharedMemfdEnv)
	if _, ok := f.driver.(fcSharedMemfdCaptureDriver); !ok {
		if strings.EqualFold(strings.TrimSpace(raw), "on") {
			return false, fmt.Errorf("%s=on requires a driver with SharedMemfd capture support: %w", firecracker.SharedMemfdEnv, errors.ErrUnsupported)
		}
		return firecracker.ResolveSharedMemfd(raw, nil)
	}
	return firecracker.ResolveSharedMemfd(raw, func() (string, error) {
		if probe, ok := f.driver.(fcVersionDriver); ok {
			return probe.FirecrackerVersion(ctx)
		}
		out, err := exec.CommandContext(ctx, f.Config().Firecracker, "--version").Output()
		return string(out), err
	})
}

func (f *Firecracker) resolveSharedMemfd(ctx context.Context, id string) (*fcSharedMemfd, error) {
	enabled, err := f.resolveSharedMemfdMode(ctx)
	if !enabled || err != nil {
		return nil, err
	}
	v, _ := fcSharedMemfds.Load(fcSharedMemfdKey{f, id})
	live, _ := v.(*fcSharedMemfd)
	return live, nil
}

// A nil result selects the original capture path. After requesting state we
// must never retry another capture: the driver may already have drained KVM.
func (f *Firecracker) captureSharedMemfdHibernation(ctx context.Context, id, dir string, source fcHibernationSource, origin fcVMOrigin) (*fcHibernationMetadata, error) {
	live, err := f.resolveSharedMemfd(ctx, id)
	if err != nil || live == nil || source.base == nil || origin.ParentFullMemPath != "" {
		return nil, err
	}
	if origin.DirtyBitmapReset && live.origin != origin.fcSnapshotBase {
		// Remote or layered restore: the retained head isn't a complete parent.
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
	bitmap, err := f.driver.(fcSharedMemfdCaptureDriver).CreateSharedMemfdSnapshot(ctx, id, dir)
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
