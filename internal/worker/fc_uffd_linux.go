//go:build linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type fcUFFDManager struct {
	mu             sync.Mutex
	handlers       map[string]*firecracker.UFFDHandler
	fallbackLogged atomic.Bool

	envLookup func() string
	probe     func() error
	uffdOpts  []firecracker.UFFDOption
}

// Decide once, before any native effects or the choice of materialization.
// Never retry a dispatched restore using another backend.
func (f *Firecracker) resolveMemBackend() (firecracker.MemBackend, error) {
	raw := os.Getenv(firecracker.MemBackendEnv)
	if f.uffd.envLookup != nil {
		raw = f.uffd.envLookup()
	}
	backend, reason, err := firecracker.ResolveMemBackend(raw, f.uffd.probe)
	if err != nil {
		return "", err
	}
	if _, ok := f.driver.(fcUFFDRestoreDriver); backend == firecracker.MemBackendUffd && !ok {
		const unsupported = "Firecracker UFFD restore requires helper/driver UFFD support"
		if !strings.EqualFold(strings.TrimSpace(raw), string(firecracker.MemBackendAuto)) {
			return "", errors.New(unsupported)
		}
		backend, reason = firecracker.MemBackendFile, unsupported
	}
	if reason != "" && f.uffd.fallbackLogged.CompareAndSwap(false, true) {
		log.Printf("firecracker_mem_backend requested=auto selected=file reason=%q", reason)
	}
	return backend, nil
}

func fcBuildSparseMemBacking(memPath string) (firecracker.UFFDBacking, error) {
	b, err := firecracker.OpenSparseFileUFFDBacking(memPath)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func fcBuildOverlayMemBacking(ctx context.Context, baseMemPath, diffMemPath string, payload fcHibernationPayload, logicalSize int64) (firecracker.UFFDBacking, error) {
	base, err := fcBuildSparseMemBacking(baseMemPath)
	if err != nil {
		return nil, err
	}
	return fcDecodeMemOverlay(ctx, base, diffMemPath, filepath.Dir(diffMemPath), payload, logicalSize, nil)
}

// fcDecodeMemOverlay consumes base. Unlink the private overlay immediately:
// its lifetime is exactly that of the pager, even across a worker crash.
func fcDecodeMemOverlay(ctx context.Context, base firecracker.UFFDBacking, path, vmDir string, payload fcHibernationPayload, size int64, retain *os.File) (backing firecracker.UFFDBacking, err error) {
	var file *os.File
	defer func() {
		if err != nil {
			if file != nil {
				err = errors.Join(err, file.Close())
			}
			err = errors.Join(err, base.Close())
		}
	}()
	if base.Size() != size || size%fcSparsePageSize != 0 || !payload.valid("mem.diff.zst", size) {
		return nil, errors.New("invalid Firecracker UFFD diff size or payload")
	}
	file, err = os.OpenFile(filepath.Join(vmDir, "uffd.overlay"), os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err = os.Remove(file.Name()); err != nil {
		return nil, err
	}
	if err = file.Truncate(size); err != nil {
		return nil, err
	}
	var ranges []firecracker.OverlayRange
	err = decodeFCPayload(ctx, path, payload, size, retain, func(off int64, data []byte) error {
		// The bounded decoder validates sorted, page-aligned extents before
		// delivering their chunks. Coalesce chunks, including dirty holes.
		length := int64(len(data))
		if i := len(ranges) - 1; i >= 0 && ranges[i].Offset+ranges[i].Length == off {
			ranges[i].Length += length
		} else {
			ranges = append(ranges, firecracker.OverlayRange{Offset: off, Length: length})
		}
		start := 0
		for pos := 0; pos < len(data); pos += fcSparsePageSize {
			if !bytes.Equal(data[pos:pos+fcSparsePageSize], fcZeroChunk[:fcSparsePageSize]) {
				continue
			}
			if start < pos {
				if _, err := file.WriteAt(data[start:pos], off+int64(start)); err != nil {
					return err
				}
			}
			start = pos + fcSparsePageSize
		}
		if start < len(data) {
			_, err := file.WriteAt(data[start:], off+int64(start))
			return err
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decode UFFD memory diff: %w", err)
	}
	// Surface deferred allocation failures (including ENOSPC/EDQUOT)
	// before accepting the restore, not at the first guest fault.
	if err := file.Sync(); err != nil {
		return nil, err
	}
	if retain != nil {
		if err := finishFCOutput(retain, 0600, payload.CompressedBytes); err != nil {
			return nil, err
		}
	}
	overlay, err := firecracker.NewFileOverlayUFFDBacking(base, file, ranges)
	if err != nil {
		return nil, err
	}
	return overlay, nil
}

// Admission already opened and verified <snapshots>/<BaseSnapshotID>/snapshot.mem.
// Duplicate that exact inode, not a fresh pathname lookup. The startup scope
// closes its copy while the handler keeps its own until the VM goes away.
func fcPinnedMemOverlay(ctx context.Context, source, vmDir string, m *fcHibernationMetadata, base *fcVerifiedBase) (backing firecracker.UFFDBacking, err error) {
	// Keep the original, checksummed compressed stream in VM custody for
	// the next hibernation, even if the source bundle is retired meanwhile.
	parent, err := os.OpenFile(filepath.Join(vmDir, fcParentMemName), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, parent.Close())
		if err != nil {
			if backing != nil {
				err = errors.Join(err, backing.Close())
				backing = nil
			}
			err = errors.Join(err, os.Remove(parent.Name()))
		}
	}()
	fd, err := unix.FcntlInt(base.mem.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	pinned := firecracker.NewSparseFileUFFDBacking(os.NewFile(uintptr(fd), base.mem.Name()), base.mem.before.Size, true)
	backing, err = fcDecodeMemOverlay(ctx, pinned, filepath.Join(source, m.MemPayload.File), vmDir, m.MemPayload, m.MemLogicalBytes, parent)
	if err == nil {
		err = base.unchanged()
	}
	return backing, err
}

// Admission and materialization must agree on which private RAM file is needed.
func (m *fcHibernationMetadata) usesUFFDOverlay(backend firecracker.MemBackend) bool {
	return backend == firecracker.MemBackendUffd && m.Mode == fcHibernationModeDiff
}

// A diff UFFD restore needs just disk and state on disk. The ordinary
// materializer also clones and patches all of snapshot.mem, so use its
// verified decoder and output checks on these two members only. start owns
// both private output directories and removes them on any pre-boot failure.
func fcMaterializeRestore(ctx context.Context, source string, m *fcHibernationMetadata, base *fcVerifiedBase, dest fcMaterialization, backend firecracker.MemBackend) error {
	if !m.usesUFFDOverlay(backend) {
		return m.materialize(ctx, source, base, dest)
	}
	if base == nil || base.fcSnapshotBase != m.fcSnapshotBase {
		return errors.New("Firecracker UFFD restore base mismatch")
	}
	if err := base.unchanged(); err != nil {
		return err
	}
	for _, item := range []struct {
		path    string
		mode    os.FileMode
		size    int64
		payload fcHibernationPayload
		src     *os.File
	}{
		{filepath.Join(dest.rootfsDir, "rootfs.ext4"), 0600, m.RootfsLogicalBytes, m.RootfsPayload, base.rootfs.File},
		{filepath.Join(dest.memDir, "snapshot.state"), firecracker.RestoreInputMode, m.StateLogicalBytes, m.StatePayload, nil},
	} {
		out, err := os.OpenFile(item.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer out.Close()
		if item.src != nil {
			if err := checkpointstore.CloneFileCoW(ctx, item.src, out, item.size); err != nil {
				return err
			}
		}
		err = decodeFCPayload(ctx, filepath.Join(source, item.payload.File), item.payload, item.size, nil, func(off int64, data []byte) error {
			_, err := out.WriteAt(data, off)
			return err
		})
		if err != nil {
			return fmt.Errorf("decode %s: %w", item.payload.File, err)
		}
		if err := finishFCOutput(out, item.mode, item.size); err != nil {
			return err
		}
	}
	return base.unchanged()
}

func (f *Firecracker) restoreWithUFFD(ctx context.Context, id string, input fcSnapshot, disk string, n fcNetwork, placement RuntimeCPUPlacement, source string, compact *fcHibernationMetadata, base *fcVerifiedBase) (fcRun, error) {
	var backing firecracker.UFFDBacking
	var err error
	if compact != nil && compact.Mode == fcHibernationModeDiff && base != nil {
		backing, err = fcPinnedMemOverlay(ctx, source, f.vmDir(id), compact, base)
		input.Mem = "" // Only snapshot.state exists in the materialized directory.
	} else {
		backing, err = fcBuildSparseMemBacking(input.Mem)
	}
	if err != nil {
		return fcRun{}, err
	}
	h, sock, err := f.startUFFD(id, backing)
	if err != nil {
		return fcRun{}, errors.Join(err, backing.Close())
	}
	// On any dispatched failure start's rollback calls Remove with a fresh
	// context. Don't turn off a working pager before it proves termination.
	driver := f.driver.(fcUFFDRestoreDriver) // checked before materialization
	run, err := driver.RestoreWithUFFD(ctx, id, input, disk, n, placement, sock)
	// Spawn returns the run identity even when boot loses its ACK. Rollback
	// can fail, so supervision must not depend on the ACK or caller lifetime.
	identity := firecracker.RunIdentity(run)
	go f.superviseUFFD(driver, id, n.Index, identity, h)
	if run.PID > 0 {
		if watchErr := h.WatchProcess(identity); watchErr != nil {
			return run, errors.Join(err, fmt.Errorf("watch UFFD VMM: %w", watchErr))
		}
	}
	if err != nil {
		return run, err
	}
	select {
	case <-ctx.Done():
		return run, ctx.Err()
	case <-h.Done():
	case <-h.Ready():
	}
	// Ready is also closed on failure to unblock waiters. An exited VMM
	// can have a nil handler error, but is never a successful restore.
	if !h.ActiveFor(identity) {
		return run, errors.Join(errors.New("UFFD stopped during restore"), h.Close())
	}
	return run, ctx.Err()
}

// checkUFFDRun is used both for startup inventory and individual liveness
// proofs. A PID match alone cannot recreate a pager after a worker restart.
func (f *Firecracker) checkUFFDRun(ctx context.Context, driver fcUFFDRunKiller, id string, slot int, run, pager firecracker.RunIdentity) (bool, error) {
	if h := f.uffdHandler(id); h != nil && h.ActiveFor(run) {
		if pager.PID == 0 { // sudo has no authenticated pager PID
			return true, nil
		}
		if pager.PID == os.Getpid() {
			self, alive, err := firecracker.ProcessIdentity(pager.PID)
			if err != nil {
				return false, err
			}
			if alive && self == pager {
				return true, nil
			}
		}
	}
	if err := driver.KillUFFDRun(ctx, id, slot, run); err != nil {
		return false, fmt.Errorf("fence orphaned UFFD run %s: %w", id, err)
	}
	return false, nil
}

func (f *Firecracker) forgetUFFD(id string, h *firecracker.UFFDHandler) bool {
	m := &f.uffd
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handlers[id] != h {
		return false
	}
	delete(m.handlers, id)
	return true
}

func (f *Firecracker) superviseUFFD(driver fcUFFDRunKiller, id string, slot int, run firecracker.RunIdentity, h *firecracker.UFFDHandler) {
	<-h.Done()
	if !f.forgetUFFD(id, h) || h.Err() == nil {
		return // explicit teardown, a replacement handler, or pidfd exit
	}
	log.Printf("firecracker_uffd_failure id=%s slot=%d pid=%d error=%q", id, slot, run.PID, h.Err())
	ctx, cancel := f.w.operation(context.Background())
	defer cancel()
	if err := driver.KillUFFDRun(ctx, id, slot, run); err != nil {
		log.Printf("firecracker_uffd_fence_failed id=%s slot=%d pid=%d error=%q", id, slot, run.PID, err)
	}
}

func (f *Firecracker) startUFFD(id string, backing firecracker.UFFDBacking) (*firecracker.UFFDHandler, string, error) {
	if !identifier.MatchString(id) {
		return nil, "", errors.New("invalid instance ID")
	}
	m := &f.uffd
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handlers[id] != nil {
		return nil, "", errors.New("Firecracker UFFD handler already registered")
	}
	dir := f.vmDir(id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, firecracker.UFFDSocketName)
	h, err := firecracker.NewUFFDHandler(path, backing, m.uffdOpts...)
	if err != nil {
		return nil, "", err
	}
	if m.handlers == nil {
		m.handlers = make(map[string]*firecracker.UFFDHandler)
	}
	m.handlers[id] = h
	return h, path, nil
}

func (f *Firecracker) uffdHandler(id string) *firecracker.UFFDHandler {
	f.uffd.mu.Lock()
	defer f.uffd.mu.Unlock()
	return f.uffd.handlers[id]
}

func (f *Firecracker) closeUFFD(id string) error {
	m := &f.uffd
	m.mu.Lock()
	h := m.handlers[id]
	delete(m.handlers, id)
	m.mu.Unlock()
	if h != nil {
		return h.Close()
	}
	return nil
}

func (f *Firecracker) CloseUFFD() error {
	m := &f.uffd
	m.mu.Lock()
	handlers := m.handlers
	m.handlers = nil
	m.mu.Unlock()
	var err error
	for _, h := range handlers {
		err = errors.Join(err, h.Close())
	}
	return err
}
