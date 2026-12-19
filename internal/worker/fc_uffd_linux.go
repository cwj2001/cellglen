//go:build linux

package worker

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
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

const (
	fcUFFDChunkCacheMaxBytes = 4 << 20
	fcUFFDChunkPrefetchBytes = 2 << 20
)

type fcChunkOption func(*ChunkIndexedUFFDBacking)

func withChunkCacheMaxBytes(n int) fcChunkOption {
	return func(b *ChunkIndexedUFFDBacking) { b.maxCacheBytes = min(max(0, n), fcUFFDChunkCacheMaxBytes) }
}

func withChunkPrefetchBudget(n int) fcChunkOption {
	return func(b *ChunkIndexedUFFDBacking) { b.prefetchBudget = max(0, n) }
}

type fcCachedChunk struct {
	index int
	data  *[]byte
}

// ChunkIndexedUFFDBacking overlays immutable, individually verified FCSDC1
// chunks on a sparse base. Only the index is needed to start paging.
type ChunkIndexedUFFDBacking struct {
	base     firecracker.UFFDBacking
	diffFile *os.File
	entries  []fcChunkEntry

	// life excludes teardown from foreground operations. Prefetch is joined
	// separately and never needs life, even while Close is waiting for it.
	life sync.RWMutex
	stop chan struct{}
	wg   sync.WaitGroup

	mu             sync.Mutex
	cache          map[int]*list.Element
	lru            list.List
	cachedBytes    int
	maxCacheBytes  int
	prefetchBudget int
}

// NewChunkIndexedUFFDBacking consumes both descriptors, including on error.
// All metadata reads are positional; no chunk is required to open the file.
func NewChunkIndexedUFFDBacking(base firecracker.UFFDBacking, diffFile *os.File, payload fcHibernationPayload, size int64, opts ...fcChunkOption) (_ *ChunkIndexedUFFDBacking, err error) {
	defer func() {
		if err != nil {
			if base != nil {
				err = errors.Join(err, base.Close())
			}
			if diffFile != nil {
				err = errors.Join(err, diffFile.Close())
			}
		}
	}()
	if base == nil || base.Size() != size || size%fcSparsePageSize != 0 || payload.File != "mem.diff.zst" || diffFile == nil {
		return nil, errors.New("invalid Firecracker chunk overlay inputs")
	}
	in := fcImage{File: diffFile}
	if err = unix.Fstat(int(diffFile.Fd()), &in.before); err != nil {
		return nil, err
	}
	if in.before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("invalid Firecracker chunk overlay file")
	}
	entries, err := fcReadChunkIndex(context.Background(), diffFile, in.before.Size, payload, size)
	if err != nil {
		return nil, err
	}
	if err = in.unchanged(); err != nil {
		return nil, err
	}
	return fcStartChunkBacking(base, diffFile, entries, opts...), nil
}

// The pinned restore has already validated the source index before cloning.
func fcStartChunkBacking(base firecracker.UFFDBacking, diff *os.File, entries []fcChunkEntry, opts ...fcChunkOption) *ChunkIndexedUFFDBacking {
	b := &ChunkIndexedUFFDBacking{
		base: base, diffFile: diff, entries: entries, cache: make(map[int]*list.Element),
		maxCacheBytes: fcUFFDChunkCacheMaxBytes, prefetchBudget: fcUFFDChunkPrefetchBytes,
	}
	for _, opt := range opts {
		opt(b)
	}
	b.prefetchBudget = min(b.prefetchBudget, b.maxCacheBytes)
	if b.prefetchBudget > 0 && len(entries) > 0 {
		b.stop = make(chan struct{})
		b.wg.Go(b.prefetch)
	}
	return b
}

func (b *ChunkIndexedUFFDBacking) Size() int64 { return b.base.Size() }

// span returns -1 for a gap. Adjacent zero entries are one I/O-free span,
// but a nonzero span never requires decoding a second chunk.
func (b *ChunkIndexedUFFDBacking) span(off, n int64) (int, int64) {
	i := sort.Search(len(b.entries), func(i int) bool { return b.entries[i].end() > off })
	if i == len(b.entries) {
		return -1, n
	}
	e := b.entries[i]
	if off < e.guestOffset {
		return -1, min(n, e.guestOffset-off)
	}
	end := e.end()
	if e.kind == fcChunkKindZero {
		for j := i + 1; j < len(b.entries) && end-off < n; j++ {
			next := b.entries[j]
			if next.kind != fcChunkKindZero || next.guestOffset != end {
				break
			}
			end = next.end()
		}
	}
	return i, min(n, end-off)
}

func (b *ChunkIndexedUFFDBacking) PlanBatch(off, maxLen, page int64) (int64, bool, error) {
	b.life.RLock()
	defer b.life.RUnlock()
	if b.diffFile == nil {
		return 0, false, os.ErrClosed
	}
	if page <= 0 || off < 0 || off%page != 0 || maxLen < page || maxLen%page != 0 || maxLen > b.Size()-off {
		return 0, false, errors.New("invalid chunk UFFD window")
	}
	i, n := b.span(off, maxLen)
	if n < page {
		return page, false, nil // ReadAt composes a huge page across sources.
	}
	n -= n % page
	if i < 0 {
		return b.base.PlanBatch(off, n, page)
	}
	return n, b.entries[i].kind == fcChunkKindZero, nil
}

func (b *ChunkIndexedUFFDBacking) ReadAt(dst []byte, off int64) error {
	b.life.RLock()
	defer b.life.RUnlock()
	if b.diffFile == nil {
		return os.ErrClosed
	}
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return io.ErrUnexpectedEOF
	}
	for len(dst) > 0 {
		i, n := b.span(off, int64(len(dst)))
		switch {
		case i < 0:
			if err := b.base.ReadAt(dst[:n], off); err != nil {
				return err
			}
		case b.entries[i].kind == fcChunkKindZero:
			clear(dst[:n])
		default:
			if err := b.readChunk(i, dst[:n], off-b.entries[i].guestOffset); err != nil {
				return err
			}
		}
		off, dst = off+n, dst[n:]
	}
	return nil
}

func (b *ChunkIndexedUFFDBacking) evictOldest() {
	v := b.lru.Remove(b.lru.Back()).(fcCachedChunk)
	delete(b.cache, v.index)
	b.cachedBytes -= len(*v.data)
	fcReleaseChunk(v.data)
}

// Copy under the lock on hits so eviction cannot recycle live bytes. On a
// miss we own a private buffer and never block a fault on prefetch I/O.
func (b *ChunkIndexedUFFDBacking) readChunk(i int, dst []byte, start int64) error {
	b.mu.Lock()
	if hit := b.cache[i]; hit != nil {
		b.lru.MoveToFront(hit)
		copy(dst, (*hit.Value.(fcCachedChunk).data)[start:])
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()

	e := b.entries[i]
	job := fcChunkJob{entry: e, data: fcBorrowChunk(int(e.compLen))}
	if _, err := b.diffFile.ReadAt(*job.data, e.fileOffset); err != nil {
		fcReleaseChunk(job.data)
		return err
	}
	if err := job.unpack(); err != nil {
		fcReleaseChunk(job.data)
		return fmt.Errorf("Firecracker memory chunk at %d: %w", e.guestOffset, err)
	}
	copy(dst, (*job.data)[start:])
	n := len(*job.data)
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.maxCacheBytes || b.cache[i] != nil {
		// A concurrent demand read or prefetch may have won the race.
		fcReleaseChunk(job.data)
		return nil
	}
	for b.cachedBytes+n > b.maxCacheBytes {
		b.evictOldest()
	}
	b.cache[i] = b.lru.PushFront(fcCachedChunk{i, job.data})
	b.cachedBytes += n
	return nil
}

func (b *ChunkIndexedUFFDBacking) prefetch() {
	left := b.prefetchBudget
	for i, e := range b.entries {
		select {
		case <-b.stop:
			return
		default:
		}
		if e.kind == fcChunkKindZero {
			continue
		}
		if int(e.rawLen) > left || b.readChunk(i, nil, 0) != nil {
			return // Demand reads must verify the chunk for themselves.
		}
		left -= int(e.rawLen)
		if left == 0 {
			return
		}
	}
}

func (b *ChunkIndexedUFFDBacking) Close() error {
	b.life.Lock()
	defer b.life.Unlock()
	if b.diffFile == nil {
		return nil
	}
	if b.stop != nil {
		close(b.stop)
		b.wg.Wait()
	}
	for b.lru.Len() != 0 {
		b.evictOldest()
	}
	err := errors.Join(b.diffFile.Close(), b.base.Close())
	b.diffFile = nil
	return err
}

// Return the very inode whose magic we checked, or nil for the legacy
// decoder, which opens and verifies the complete zstd stream itself.
func fcOpenChunkDiff(ctx context.Context, path string, p fcHibernationPayload, size int64) (*fcImage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if size%fcSparsePageSize != 0 || !p.valid("mem.diff.zst", size) {
		return nil, errors.New("invalid Firecracker UFFD diff size or payload")
	}
	src, err := openFCImage(path, os.O_RDONLY, p.CompressedBytes)
	if err != nil {
		return nil, err
	}
	if src.before.Size != p.CompressedBytes {
		return nil, errors.Join(errors.New("Firecracker UFFD diff size changed"), src.Close())
	}
	chunked, err := fcIsChunkStream(src.File)
	if err != nil || !chunked {
		return nil, errors.Join(err, src.Close())
	}
	return src, nil
}

func fcBuildOverlayMemBacking(ctx context.Context, baseMemPath, diffMemPath string, payload fcHibernationPayload, logicalSize int64) (firecracker.UFFDBacking, error) {
	base, err := fcBuildSparseMemBacking(baseMemPath)
	if err != nil {
		return nil, err
	}
	src, err := fcOpenChunkDiff(ctx, diffMemPath, payload, logicalSize)
	if err != nil {
		return nil, errors.Join(err, base.Close())
	}
	if src != nil {
		b, err := NewChunkIndexedUFFDBacking(base, src.File, payload, logicalSize)
		if err != nil {
			return nil, err
		}
		return b, nil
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

// Pin FCSDC1 at admission. Only a legacy diff admitted with decoded-overlay
// quota may take the pathname-based decoder; never reselect it at dispatch.
type fcUFFDOverlay struct {
	meta   *fcHibernationMetadata
	base   *fcVerifiedBase
	path   string
	chunks *fcImage
}

func fcOpenUFFDOverlay(ctx context.Context, source string, m *fcHibernationMetadata, base *fcVerifiedBase) (*fcUFFDOverlay, error) {
	path := filepath.Join(source, m.MemPayload.File)
	chunks, err := fcOpenChunkDiff(ctx, path, m.MemPayload, m.MemLogicalBytes)
	if err != nil {
		return nil, err
	}
	return &fcUFFDOverlay{meta: m, base: base, path: path, chunks: chunks}, nil
}

func (o *fcUFFDOverlay) close() {
	if o.chunks != nil {
		o.chunks.Close()
	}
}

// Admission already opened and verified <snapshots>/<BaseSnapshotID>/snapshot.mem.
// Duplicate that exact inode, not a fresh pathname lookup. The startup scope
// closes its copy while the handler keeps its own until the VM goes away.
func fcPinnedMemOverlay(ctx context.Context, vmDir string, overlay *fcUFFDOverlay) (backing firecracker.UFFDBacking, err error) {
	p, size := overlay.meta.MemPayload, overlay.meta.MemLogicalBytes
	base, src := overlay.base, overlay.chunks
	var entries []fcChunkEntry
	access := os.O_WRONLY
	if src != nil {
		if base.mem.before.Size != size {
			return nil, errors.New("Firecracker UFFD base size mismatch")
		}
		// Reject a bad address map before creating anything in VM custody.
		entries, err = fcReadChunkIndex(ctx, src.File, src.before.Size, p, size)
		if err != nil {
			return nil, err
		}
		access = os.O_RDWR
	}
	// Keep the original compressed stream for the next hibernation even
	// if the source bundle is retired while this VM is still running.
	parent, err := os.OpenFile(filepath.Join(vmDir, fcParentMemName), access|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if src != nil && err == nil {
			return // The indexed pager owns parent.
		}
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
	if src != nil {
		if err = checkpointstore.CloneFileCoW(ctx, src.File, parent, p.CompressedBytes); err == nil {
			err = parent.Chmod(0600)
		}
		if err == nil {
			err = errors.Join(checkFCOutput(parent, 0600, p.CompressedBytes), src.unchanged(), base.unchanged(), ctx.Err())
		}
		if err != nil {
			return nil, errors.Join(err, pinned.Close())
		}
		return fcStartChunkBacking(pinned, parent, entries), nil
	}
	backing, err = fcDecodeMemOverlay(ctx, pinned, overlay.path, vmDir, p, size, parent)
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

func (f *Firecracker) restoreWithUFFD(ctx context.Context, id string, input fcSnapshot, disk string, n fcNetwork, placement RuntimeCPUPlacement, overlay *fcUFFDOverlay) (fcRun, error) {
	var backing firecracker.UFFDBacking
	var err error
	if overlay != nil {
		backing, err = fcPinnedMemOverlay(ctx, f.vmDir(id), overlay)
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
