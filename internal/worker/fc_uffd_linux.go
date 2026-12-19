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

// UFFD is an explicit capability, not a change to the existing helper
// protocol. The socket is the only RAM source: for a diff, s.Mem is not
// materialized. The driver must expose the socket in the jail before load.
type fcUFFDRestoreDriver interface {
	RestoreWithUFFD(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement, uffdSock string) (fcRun, error)
}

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
	return fcDecodeMemOverlay(ctx, base, diffMemPath, payload, logicalSize, nil)
}

// fcDecodeMemOverlay consumes base. The decoder reuses its buffer between
// extents and between chunks of an extent, so retain only owned dirty bytes.
func fcDecodeMemOverlay(ctx context.Context, base firecracker.UFFDBacking, path string, payload fcHibernationPayload, size int64, retain *os.File) (backing firecracker.UFFDBacking, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, base.Close())
		}
	}()
	if base.Size() != size || size%fcSparsePageSize != 0 || !payload.valid("mem.diff.zst", size) {
		return nil, errors.New("invalid Firecracker UFFD diff size or payload")
	}
	var extents []firecracker.OverlayExtent
	err = decodeFCPayload(ctx, path, payload, size, retain, func(off int64, data []byte) error {
		extents = append(extents, firecracker.OverlayExtent{Offset: off, Data: bytes.Clone(data)})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decode UFFD memory diff: %w", err)
	}
	if retain != nil {
		if err := finishFCOutput(retain, 0600, payload.CompressedBytes); err != nil {
			return nil, err
		}
	}
	overlay, err := firecracker.NewOverlayUFFDBacking(base, extents, true)
	if err != nil {
		return nil, err
	}
	return overlay, nil
}

// Admission already opened and verified <snapshots>/<BaseSnapshotID>/snapshot.mem.
// Duplicate that exact inode, not a fresh pathname lookup. The startup scope
// closes its copy while the handler keeps its own until the VM goes away.
func fcPinnedMemOverlay(ctx context.Context, source, vmDir string, m *fcHibernationMetadata, base *fcVerifiedBase) (firecracker.UFFDBacking, error) {
	// Keep the original, checksummed compressed stream in VM custody for
	// the next hibernation, even if the source bundle is retired meanwhile.
	parent, err := os.OpenFile(filepath.Join(vmDir, fcParentMemName), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	fd, err := unix.FcntlInt(base.mem.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	pinned := firecracker.NewSparseFileUFFDBacking(os.NewFile(uintptr(fd), base.mem.Name()), base.mem.before.Size, true)
	backing, err := fcDecodeMemOverlay(ctx, pinned, filepath.Join(source, m.MemPayload.File), m.MemPayload, m.MemLogicalBytes, parent)
	if err != nil {
		return nil, err
	}
	if err := base.unchanged(); err != nil {
		return nil, errors.Join(err, backing.Close())
	}
	return backing, nil
}

// A diff UFFD restore needs just disk and state on disk. The ordinary
// materializer also clones and patches all of snapshot.mem, so use its
// verified decoder and output checks on these two members only. start owns
// both private output directories and removes them on any pre-boot failure.
func fcMaterializeRestore(ctx context.Context, source string, m *fcHibernationMetadata, base *fcVerifiedBase, dest fcMaterialization, backend firecracker.MemBackend) error {
	if backend != firecracker.MemBackendUffd || m.Mode != fcHibernationModeDiff {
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
	} else {
		backing, err = fcBuildSparseMemBacking(input.Mem)
	}
	if err != nil {
		return fcRun{}, err
	}
	_, sock, err := f.startUFFD(id, backing)
	if err != nil {
		return fcRun{}, errors.Join(err, backing.Close())
	}
	driver := f.driver.(fcUFFDRestoreDriver) // checked before materialization
	run, err := driver.RestoreWithUFFD(ctx, id, input, disk, n, placement, sock)
	if err != nil {
		return run, errors.Join(err, f.closeUFFD(id))
	}
	return run, nil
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
	path := filepath.Join(dir, "uffd.sock")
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
