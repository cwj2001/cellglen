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
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type fcUFFDStartupSealer interface{ sealStartup() }

type fcUFFDRegistration struct {
	runBinding // Immutable for the lifetime of this handler.
	handler    *firecracker.UFFDHandler
	hint       *HotChunkHint
	startup    fcUFFDStartupSealer
	supervised chan struct{} // Closed when background superviseUFFD exits.
	fencing    chan struct{} // Only allocated while settling a fatal pager failure.
	retiring   chan struct{} // Holds this registration until its shared filesystem shuts down.
	dispatch   *fcUFFDRemovalDispatch
}

type fcUFFDRemovalDispatch struct {
	done    chan struct{}
	stopped bool // Published by closing done.
}

type fcUFFDManager struct {
	mu             sync.Mutex
	handlers       map[string]fcUFFDRegistration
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
	if _, ok := f.driver.(fcUFFDRestoreDriver); !ok && fcMemBackendCanPage(backend) {
		const unsupported = "Firecracker UFFD restore requires helper/driver UFFD support"
		if backend != firecracker.MemBackendHybrid && !strings.EqualFold(strings.TrimSpace(raw), string(firecracker.MemBackendAuto)) {
			return "", errors.New(unsupported)
		}
		backend, reason = firecracker.MemBackendFile, unsupported
	}
	if reason != "" && f.uffd.fallbackLogged.CompareAndSwap(false, true) {
		log.Printf("firecracker_mem_backend requested=%s selected=file reason=%q", strings.ToLower(strings.TrimSpace(raw)), reason)
	}
	return backend, nil
}

func fcMemBackendCanPage(backend firecracker.MemBackend) bool {
	return backend == firecracker.MemBackendUffd || backend == firecracker.MemBackendHybrid
}

// UsesUFFDMemoryBackend reports whether the worker can restore remote Range RAM via UFFD.
func (f *Firecracker) UsesUFFDMemoryBackend() bool {
	backend, err := f.resolveMemBackend()
	return err == nil && fcMemBackendCanPage(backend)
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

// UFFDStats counts work at the backing, before the kernel's copy/zero ioctl.
// A nonzero plan and its subsequent read are one fault, not two.
type UFFDStats struct {
	FaultCount, PagesServed, PagesZeroed uint64
	PrefetchedChunks, PrefetchHits       uint64
	SharedCacheHits, SharedCacheMisses   uint64
	CompressedBytesRead                  uint64
	TotalFaultServiceNanos               uint64
}

type fcUFFDCounters struct {
	faults, served, zeroed       atomic.Uint64
	prefetched, prefetchHits     atomic.Uint64
	sharedHits, sharedMisses     atomic.Uint64
	compressedBytes, serviceTime atomic.Uint64
}

func (b *fcChunkPager) Stats() UFFDStats {
	s := &b.stats
	return UFFDStats{
		FaultCount: s.faults.Load(), PagesServed: s.served.Load(), PagesZeroed: s.zeroed.Load(),
		PrefetchedChunks: s.prefetched.Load(), PrefetchHits: s.prefetchHits.Load(),
		SharedCacheHits: s.sharedHits.Load(), SharedCacheMisses: s.sharedMisses.Load(),
		CompressedBytesRead: s.compressedBytes.Load(), TotalFaultServiceNanos: s.serviceTime.Load(),
	}
}

func (s *fcUFFDCounters) fault(start time.Time, served, zeroed uint64) {
	s.faults.Add(1)
	if served != 0 {
		s.served.Add(served)
	}
	if zeroed != 0 {
		s.zeroed.Add(zeroed)
	}
	s.serviceTime.Add(uint64(time.Since(start)))
}

type fcChunkOption func(*fcChunkPager)

func withChunkCacheMaxBytes(n int) fcChunkOption {
	return func(b *fcChunkPager) { b.maxCacheBytes = min(max(0, n), fcUFFDChunkCacheMaxBytes) }
}

type fcChunkRef struct{ layer, index int }

type fcCachedChunk struct {
	ref        fcChunkRef
	data       *[]byte
	prefetched bool
}

// ChunkIndexedUFFDBacking overlays immutable, individually verified FCSDC1
// chunks on a sparse base. Only the index is needed to start paging.
type ChunkIndexedUFFDBacking struct{ fcChunkPager }

// Both backings use one resolution and fault path. In particular an upper
// layer's gap bounds every lower lookup, including delegation to the base.
type fcChunkPager struct {
	trace      *phasetrace.Recorder
	base       firecracker.UFFDBacking
	borrowBase bool
	layers     []fcChunkLayer
	stats      fcUFFDCounters

	life      sync.RWMutex
	closeOnce sync.Once
	closeErr  error

	fcChunkPrefetch
	shared         *SharedChunkCache
	expectedDigest *[32]byte
	mu             sync.Mutex
	cache          map[fcChunkRef]*list.Element
	lru            list.List
	cachedBytes    int
	maxCacheBytes  int
}

// NewChunkIndexedUFFDBacking consumes both descriptors, including on error,
// unless withSharedBase requests a borrowed base. All metadata reads are
// positional; no chunk is required to open the file.
func NewChunkIndexedUFFDBacking(base firecracker.UFFDBacking, diffFile *os.File, payload fcHibernationPayload, size int64, opts ...fcChunkOption) (*ChunkIndexedUFFDBacking, error) {
	b := new(ChunkIndexedUFFDBacking)
	if err := b.open(base, []LayeredDiffLayer{{File: diffFile, Payload: payload}}, size, opts); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *fcChunkPager) Size() int64                 { return b.base.Size() }
func (b *fcChunkPager) hotChunkHint() *HotChunkHint { return b.recorder }

// Adjacent zero entries are one I/O-free span, but a nonzero span never
// requires decoding a second chunk.
func fcChunkSpan(entries []fcChunkEntry, off, n int64) (int, int64) {
	i := sort.Search(len(entries), func(i int) bool { return entries[i].end() > off })
	if i == len(entries) {
		return -1, n
	}
	e := entries[i]
	if off < e.guestOffset {
		return -1, min(n, e.guestOffset-off)
	}
	end := e.end()
	if e.kind == fcChunkKindZero {
		for j := i + 1; j < len(entries) && end-off < n; j++ {
			next := entries[j]
			if next.kind != fcChunkKindZero || next.guestOffset != end {
				break
			}
			end = next.end()
		}
	}
	return i, min(n, end-off)
}

func (b *fcChunkPager) resolve(off, limit int64) (fcChunkRef, int64) {
	for l := range b.layers {
		i, n := fcChunkSpan(b.layers[l].entries, off, limit)
		if i >= 0 {
			return fcChunkRef{l, i}, n
		}
		limit = n
	}
	return fcChunkRef{layer: -1}, limit
}

// Resolve every boundary anew: even a contiguous lower run may be split
// by an upper layer starting partway through its next chunk.
func (b *fcChunkPager) planChunkBatch(ref fcChunkRef, off, n, limit int64) int64 {
	limit = min(limit, 4*fcDiffChunkSize)
	for count := 1; count < 4 && n < limit; count++ {
		next, span := b.resolve(off+n, limit-n)
		if next.layer != ref.layer || next.index != ref.index+count ||
			b.layers[next.layer].entries[next.index].kind == fcChunkKindZero {
			break
		}
		n += span
	}
	return min(n, limit)
}

func (b *fcChunkPager) PlanBatch(off, maxLen, page int64) (n int64, zero bool, err error) {
	b.life.RLock()
	defer b.life.RUnlock()
	if b.layers == nil {
		return 0, false, os.ErrClosed
	}
	if page <= 0 || off < 0 || off%page != 0 || maxLen < page || maxLen%page != 0 || maxLen > b.Size()-off {
		return 0, false, errors.New("invalid chunk UFFD window")
	}
	start := b.beginDemand()
	defer b.endDemand()
	b.recordDemand(off)
	ref, n := b.resolve(off, maxLen)
	if ref.layer >= 0 && b.layers[ref.layer].entries[ref.index].kind != fcChunkKindZero {
		n = b.planChunkBatch(ref, off, n, maxLen)
	}
	if n < page {
		return page, false, nil // ReadAt composes a huge page across sources.
	}
	n -= n % page
	if ref.layer < 0 {
		n, zero, err = b.base.PlanBatch(off, n, page)
	} else {
		zero = b.layers[ref.layer].entries[ref.index].kind == fcChunkKindZero
	}
	if zero && err == nil {
		b.stats.fault(start, 0, uint64(n/page))
	}
	return n, zero, err
}

func (b *fcChunkPager) TryReadAt(dst []byte, off int64) (bool, error) {
	return b.readAt(dst, off, true)
}

func (b *fcChunkPager) ReadAt(dst []byte, off int64) error {
	_, err := b.readAt(dst, off, false)
	return err
}

// A multi-source read commits only after the last span verifies. Inline
// misses leave the destination untouched for the read worker.
func (b *fcChunkPager) readAt(dst []byte, offset int64, inline bool) (ok bool, err error) {
	if b.trace != nil {
		span := b.trace.Start(phasetrace.CategoryUFFD, "chunk_read")
		defer func() {
			if ok || err != nil {
				span.End()
			}
		}()
	}
	b.life.RLock()
	defer b.life.RUnlock()
	if b.layers == nil {
		return true, os.ErrClosed
	}
	if offset < 0 || int64(len(dst)) > b.Size()-offset {
		return true, io.ErrUnexpectedEOF
	}
	if inline && len(dst) > 4*fcDiffChunkSize {
		return false, nil // leave huge-page scratch and assembly to a worker
	}
	start := b.beginDemand()
	defer b.endDemand()
	if !inline {
		b.recordDemand(offset)
	}
	var served, zeroed uint64
	defer func() {
		if ok || err != nil {
			if inline {
				b.recordDemand(offset)
			}
			b.stats.fault(start, served, zeroed)
		}
	}()
	for off := offset; len(dst) > 0; {
		ref, n := b.resolve(off, int64(len(dst)))
		if off == offset && n < int64(len(dst)) {
			out := dst
			if len(dst) <= fcMaxChunkSize {
				buf := fcBorrowChunk(len(dst))
				defer fcReleaseChunk(buf)
				dst = *buf
			} else {
				dst = make([]byte, len(dst)) // huge guest page
			}
			scratch := dst
			defer func() {
				if ok && err == nil {
					copy(out, scratch)
				}
			}()
		}
		pages := uint64(fcMaxExtents(n))
		switch {
		case ref.layer < 0:
			if inline {
				fastBase, ok := b.base.(firecracker.UFFDFastBacking)
				if !ok {
					return false, nil
				}
				if ok, err := fastBase.TryReadAt(dst[:n], off); !ok || err != nil {
					return ok, err
				}
			} else if err := b.base.ReadAt(dst[:n], off); err != nil {
				return true, err
			}
			// Direct and huge-page reads can include sparse base pages
			// without having gone through an all-zero PlanBatch.
			for pos := int64(0); pos < n; pos += fcSparsePageSize {
				data := dst[pos:min(n, pos+fcSparsePageSize)]
				if bytes.Equal(data, fcZeroChunk[:len(data)]) {
					zeroed++
				} else {
					served++
				}
			}
		case b.layers[ref.layer].entries[ref.index].kind == fcChunkKindZero:
			clear(dst[:n])
			zeroed += pages
		default:
			if ok, err := b.readChunk(ref, dst[:n], off, inline, false); !ok || err != nil {
				return ok, err
			}
			served += pages
		}
		off, dst = off+n, dst[n:]
	}
	return true, nil
}

func (b *fcChunkPager) evictOldest() {
	v := b.lru.Remove(b.lru.Back()).(*fcCachedChunk)
	delete(b.cache, v.ref)
	b.cachedBytes -= len(*v.data)
	fcReleaseChunk(v.data)
}

func (b *fcChunkPager) loadChunk(file *os.File, e fcChunkEntry) (*[]byte, error) {
	packed, err := e.readPacked(file)
	if err != nil {
		return nil, err
	}
	job := fcChunkJob{entry: e, data: packed}
	b.stats.compressedBytes.Add(uint64(e.compLen))
	if err := job.unpack(); err != nil {
		fcReleaseChunk(job.data)
		return nil, fmt.Errorf("Firecracker memory chunk at %d: %w", e.guestOffset, err)
	}
	return job.data, nil
}

// Inline reads only use resident chunks. Raw data lives in the kernel
// page cache, never in a private LRU or the shared decoded cache.
func (b *fcChunkPager) readChunk(ref fcChunkRef, dst []byte, off int64, inline, prefetch bool) (bool, error) {
	layer := &b.layers[ref.layer]
	e := layer.entries[ref.index]
	start := off - e.guestOffset
	if e.kind == fcChunkKindRaw {
		if inline {
			return false, nil
		}
		if prefetch {
			// The ready slot is private until publication. The index
			// requires compLen == rawLen for raw entries.
			if _, err := layer.file.ReadAt(dst, e.fileOffset); err != nil {
				return true, err
			}
			b.stats.compressedBytes.Add(uint64(e.compLen))
			return true, e.verifyCRC(dst)
		}
		buf, err := b.loadChunk(layer.file, e)
		if err != nil {
			return true, err
		}
		copy(dst, (*buf)[start:])
		fcReleaseChunk(buf)
		return true, nil
	}
	if b.shared != nil {
		key := SharedChunkKey{CompressedSHA256: layer.digest, ChunkIdx: uint32(ref.index)}
		if inline {
			data, ok := b.shared.tryGet(key, b)
			if !ok {
				return false, nil
			}
			copy(dst, data[start:])
			return true, nil
		}
		data, err := b.shared.load(key, b, prefetch, func() ([]byte, error) {
			buf, err := b.loadChunk(layer.file, e)
			if err != nil {
				return nil, err
			}
			// Detach from the pool forever, including after eviction.
			return *buf, nil
		})
		if err == nil {
			copy(dst, data[start:])
		}
		return true, err
	}
	b.mu.Lock()
	if hit := b.cache[ref]; hit != nil {
		v := hit.Value.(*fcCachedChunk)
		if !prefetch && v.prefetched {
			v.prefetched = false
			b.stats.prefetchHits.Add(1)
		}
		b.lru.MoveToFront(hit)
		copy(dst, (*v.data)[start:])
		b.mu.Unlock()
		return true, nil
	}
	b.mu.Unlock()
	if inline {
		return false, nil
	}

	if prefetch && !b.waitIdle() {
		return true, os.ErrClosed
	}
	data, err := b.loadChunk(layer.file, e)
	if err != nil {
		return true, err
	}
	copy(dst, (*data)[start:])
	n := len(*data)
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.maxCacheBytes || b.cache[ref] != nil {
		// A concurrent demand read or prefetch may have won the race.
		fcReleaseChunk(data)
		return true, nil
	}
	for b.cachedBytes+n > b.maxCacheBytes {
		b.evictOldest()
	}
	b.cache[ref] = b.lru.PushFront(&fcCachedChunk{ref, data, prefetch})
	b.cachedBytes += n
	if prefetch {
		b.stats.prefetched.Add(1)
	}
	return true, nil
}

func (b *fcChunkPager) Close() error {
	b.closeOnce.Do(func() {
		// Stop speculative work even if a foreground reader still owns life.
		if b.stop != nil {
			b.CancelPrefill()
			b.wg.Wait()
		}
		b.life.Lock()
		defer b.life.Unlock()
		for b.lru.Len() != 0 {
			b.evictOldest()
		}
		for _, layer := range b.layers {
			if !layer.borrowed {
				b.closeErr = errors.Join(b.closeErr, layer.file.Close())
			}
		}
		b.layers = nil
		if !b.borrowBase {
			b.closeErr = errors.Join(b.closeErr, b.base.Close())
		}
	})
	return b.closeErr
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
		b.trace = phasetrace.FromContext(ctx)
		return b, nil
	}
	return fcDecodeMemOverlay(ctx, base, diffMemPath, filepath.Dir(diffMemPath), payload, logicalSize, nil)
}

// A shared cache key authenticates the entire stream, not just its index.
// Verify the same descriptor that will supply faults or be cloned into VM custody.
func (src LayeredDiffSource) open(ctx context.Context, size int64) (*fcImage, error) {
	in, err := fcOpenChunkDiff(ctx, src.Path, src.Payload, size)
	if err != nil {
		return nil, err
	}
	if in == nil {
		return nil, errors.New("layered Firecracker memory requires FCSDC1 diffs")
	}
	if err := in.verifyCachedSHA256(ctx, src.Payload.CompressedBytes, src.Payload.CompressedSHA256); err != nil {
		return nil, errors.Join(err, in.Close())
	}
	return in, nil
}

// fcBuildLayeredOverlayMemBacking takes diffs newest first.
func fcBuildLayeredOverlayMemBacking(ctx context.Context, baseMemPath string, diffs []LayeredDiffSource, logicalSize int64) (firecracker.UFFDBacking, error) {
	if len(diffs) == 1 {
		return fcBuildOverlayMemBacking(ctx, baseMemPath, diffs[0].Path, diffs[0].Payload, logicalSize)
	}
	if len(diffs) < 2 || len(diffs) > fcMaxUFFDDiffLayers {
		return nil, fmt.Errorf("invalid Firecracker memory diff layer count %d", len(diffs))
	}
	base, err := fcBuildSparseMemBacking(baseMemPath)
	if err != nil {
		return nil, err
	}
	return fcLayeredMemBacking(ctx, base, logicalSize, fcNodeSharedChunks, nil, len(diffs), func(i int) (LayeredDiffLayer, error) {
		src, err := diffs[i].open(ctx, logicalSize)
		if err != nil {
			return LayeredDiffLayer{}, err
		}
		return LayeredDiffLayer{File: src.File, Payload: diffs[i].Payload}, nil
	})
}

// Both path-based and pinned restores transfer ownership to the pager only
// after opening every layer. The constructor consumes all files even on error.
func fcLayeredMemBacking(ctx context.Context, base firecracker.UFFDBacking, size int64, cache *SharedChunkCache, hint *HotChunkHint, count int, open func(int) (LayeredDiffLayer, error)) (firecracker.UFFDBacking, error) {
	layers := make([]LayeredDiffLayer, count)
	for i := range layers {
		layer, err := open(i)
		if err != nil {
			for _, l := range layers[:i] {
				err = errors.Join(err, l.File.Close())
			}
			return nil, errors.Join(err, base.Close())
		}
		layers[i] = layer
	}
	b, err := NewLayeredChunkUFFDBacking(base, layers, size, withSharedChunkCache(cache), withHotChunkRecorder(hint), withReadyPrefill)
	if err != nil {
		return nil, err
	}
	b.trace = phasetrace.FromContext(ctx)
	return b, nil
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
	meta      *fcHibernationMetadata
	base      *fcVerifiedBase
	path      string
	chunks    *fcImage
	ancestors []fcUFFDAncestor
}

type fcUFFDAncestor struct {
	chunks  *fcImage
	payload fcHibernationPayload
}

func fcOpenUFFDOverlay(ctx context.Context, source string, m *fcHibernationMetadata, base *fcVerifiedBase) (*fcUFFDOverlay, error) {
	path := filepath.Join(source, m.MemPayload.File)
	if m.ParentSnapshotID == "" {
		chunks, err := fcOpenChunkDiff(ctx, path, m.MemPayload, m.MemLogicalBytes)
		if err != nil {
			return nil, err
		}
		if chunks != nil {
			if err := chunks.verifyCachedSHA256(ctx, m.MemPayload.CompressedBytes, m.MemPayload.CompressedSHA256); err != nil {
				return nil, errors.Join(err, chunks.Close())
			}
		}
		return &fcUFFDOverlay{meta: m, base: base, path: path, chunks: chunks}, nil
	}
	ancestors, err := m.memoryAncestors(ctx, source)
	if err != nil {
		return nil, err
	}
	head := LayeredDiffSource{Path: path, Payload: m.MemPayload}
	chunks, err := head.open(ctx, m.MemLogicalBytes)
	if err != nil {
		return nil, err
	}
	o := &fcUFFDOverlay{meta: m, base: base, path: path, chunks: chunks}
	o.ancestors = make([]fcUFFDAncestor, 0, len(ancestors))
	for _, src := range ancestors {
		in, err := src.open(ctx, m.MemLogicalBytes)
		if err != nil {
			o.close()
			return nil, err
		}
		o.ancestors = append(o.ancestors, fcUFFDAncestor{chunks: in, payload: src.Payload})
	}
	return o, nil
}

func (o *fcUFFDOverlay) close() {
	if o.chunks != nil {
		o.chunks.Close()
	}
	for _, ancestor := range o.ancestors {
		ancestor.chunks.Close()
	}
}

// Admission already opened and verified <snapshots>/<BaseSnapshotID>/snapshot.mem.
// Duplicate that exact inode, not a fresh pathname lookup. The startup scope
// closes its copy while the handler keeps its own until the VM goes away.
func (base *fcVerifiedBase) pinMem(hotset bool) (firecracker.UFFDBacking, error) {
	if hotset {
		return base.pinMemAt(&fcNodeTemplateHotSets, time.Now())
	}
	return base.pinMemAt(nil, time.Time{})
}

func (base *fcVerifiedBase) pinMemAt(cache *fcTemplateHotCache, now time.Time) (firecracker.UFFDBacking, error) {
	fd, err := unix.FcntlInt(base.mem.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), base.mem.Name())
	if cache != nil {
		b, err := cache.openHotSet(&fcImage{File: file, before: base.mem.before}, now)
		if err != nil {
			return nil, errors.Join(err, file.Close())
		}
		if b != nil {
			return b, nil
		}
	}
	b, err := firecracker.NewSparseFileUFFDBacking(file, base.mem.before.Size, true)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return b, nil
}

// Keep the writer pinned until the read-only pager descriptor is proven
// to refer to the same clone. Permissions are not a digest witness.
func fcCloneParent(ctx context.Context, base *fcVerifiedBase, src *fcImage, out *os.File, p fcHibernationPayload) (*os.File, error) {
	if err := checkpointstore.CloneFileCoW(ctx, src.File, out, p.CompressedBytes); err != nil {
		return nil, err
	}
	if err := errors.Join(finishFCOutput(out, 0400, p.CompressedBytes), src.unchanged(), base.unchanged(), ctx.Err()); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(out.Fd()), &st); err != nil {
		return nil, err
	}
	parent, err := openFCImage(out.Name(), os.O_RDONLY, p.CompressedBytes)
	if err != nil {
		return nil, err
	}
	stamp, ok := fcStampFromStat(&parent.before)
	original, valid := fcStampFromStat(&st)
	if !ok || !valid || stamp != original || stamp.mode&0777 != 0400 || stamp.size != p.CompressedBytes {
		return nil, errors.Join(errors.New("Firecracker parent changed during pin"), parent.Close())
	}
	if p.CompressedBytes <= 256<<20 {
		_ = unix.Fadvise(int(parent.Fd()), 0, 0, unix.FADV_WILLNEED)
	}
	return parent.File, nil
}

func (o *fcUFFDOverlay) pinLayers(ctx context.Context, vmDir string, cache *SharedChunkCache, hotset bool) (_ firecracker.UFFDBacking, err error) {
	pinned, err := o.base.pinMem(hotset)
	if err != nil {
		return nil, err
	}
	count := 1 + len(o.ancestors)
	created := make([]string, 0, count)
	defer func() {
		if err != nil {
			for _, path := range created {
				err = errors.Join(err, os.Remove(path))
			}
		}
	}()
	return fcLayeredMemBacking(ctx, pinned, o.meta.MemLogicalBytes, cache, new(HotChunkHint), count, func(i int) (LayeredDiffLayer, error) {
		name, src, p := fcParentMemName, o.chunks, o.meta.MemPayload
		if i > 0 {
			ancestor := o.ancestors[i-1]
			name, src, p = fmt.Sprintf("parent-mem-%d.diff.zst", i), ancestor.chunks, ancestor.payload
		}
		file, err := os.OpenFile(filepath.Join(vmDir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return LayeredDiffLayer{}, err
		}
		created = append(created, file.Name())
		parent, err := fcCloneParent(ctx, o.base, src, file, p)
		if err = errors.Join(err, file.Close()); err != nil {
			if parent != nil {
				err = errors.Join(err, parent.Close())
			}
			return LayeredDiffLayer{}, err
		}
		return LayeredDiffLayer{File: parent, Payload: p}, nil
	})
}

func (f *Firecracker) pinMemOverlay(ctx context.Context, vmDir string, overlay *fcUFFDOverlay) (backing firecracker.UFFDBacking, err error) {
	cache := f.sharedChunkCache()
	hotset := f.w != nil && f.w.config.uffdHotsetEnabled()
	if len(overlay.ancestors) != 0 {
		return overlay.pinLayers(ctx, vmDir, cache, hotset)
	}
	p, size := overlay.meta.MemPayload, overlay.meta.MemLogicalBytes
	base, src := overlay.base, overlay.chunks
	var layer fcChunkLayer
	if src != nil {
		if base.mem.before.Size != size {
			return nil, errors.New("Firecracker UFFD base size mismatch")
		}
		// Reject a bad address map before creating anything in VM custody.
		err = layer.readIndex(ctx, src, p, size)
		if err != nil {
			return nil, err
		}
	}
	// Keep the original compressed stream for the next hibernation even
	// if the source bundle is retired while this VM is still running.
	parent, err := os.OpenFile(filepath.Join(vmDir, fcParentMemName), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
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
	pinned, err := base.pinMem(hotset)
	if err != nil {
		return nil, err
	}
	if src != nil {
		layer.file, err = fcCloneParent(ctx, base, src, parent, p)
		if err != nil {
			return nil, errors.Join(err, pinned.Close())
		}
		b := new(ChunkIndexedUFFDBacking)
		// All VMs in this worker can share decompressed bytes from the
		// verified fork point, even though each owns a different clone.
		b.configure(pinned, []fcChunkOption{withSharedChunkCache(cache), withHotChunkRecorder(new(HotChunkHint)), withReadyPrefill})
		b.trace = phasetrace.FromContext(ctx)
		b.layers = []fcChunkLayer{layer}
		b.start()
		return b, nil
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

// An overlay or a complete remote RAM image needs only disk and state locally.
func fcMaterializeRestore(ctx context.Context, source string, m *fcHibernationMetadata, base *fcVerifiedBase, dest fcMaterialization, backend firecracker.MemBackend) error {
	dest.skipMem = dest.skipMem || m.usesUFFDOverlay(backend)
	return m.materialize(ctx, source, base, dest)
}

func (f *Firecracker) openUFFDRestoreMem(path string, templateSource bool) (firecracker.UFFDBacking, error) {
	if templateSource {
		return fcNodeTemplateHotSets.open(path, f.w.config.uffdHotsetEnabled())
	}
	return fcBuildSparseMemBacking(path)
}

// The second result is true only when guarded kill proved the returned run dead.
func (f *Firecracker) restoreWithUFFD(ctx context.Context, logicalSID string, input fcSnapshot, disk string, n fcNetwork, placement RuntimeCPUPlacement, templateSource bool, overlay *fcUFFDOverlay, remote *RangeChunkUFFDBacking) (fcRun, bool, error) {
	defer phasetrace.StartFromContext(ctx, phasetrace.CategoryUFFD, "uffd_setup").End()
	binding := f.resolveRunBinding(logicalSID)
	nativeID := binding.nativeID
	var (
		backing firecracker.UFFDBacking
		err     error
	)
	switch {
	case remote != nil:
		backing = remote
	case overlay != nil:
		backing, err = f.pinMemOverlay(ctx, f.vmDirByNativeID(nativeID), overlay)
		input.Mem = "" // Only snapshot.state exists in the materialized directory.
	default:
		backing, err = f.openUFFDRestoreMem(input.Mem, templateSource)
	}
	if err != nil {
		return fcRun{}, false, err
	}
	h, sock, err := f.listenUFFD(nativeID, binding.resourceSID, backing, firecracker.UFFDOptions{PrefillMaxBytes: fcMaxPrefillBytes})
	if err != nil {
		return fcRun{}, false, errors.Join(err, backing.Close())
	}
	driver := f.driver.(fcUFFDRestoreDriver) // checked before materialization
	run, err := driver.RestoreWithUFFD(ctx, nativeID, input, disk, n, placement, sock)
	if err != nil && run.PID == 0 && !firecracker.SpawnACKLost(err) {
		return run, false, err
	}
	identity := firecracker.RunIdentity(run)
	if run.PID > 1 && run.StartTicks != 0 {
		if watchErr := h.WatchProcess(identity); watchErr != nil {
			err = errors.Join(err, fmt.Errorf("watch UFFD VMM: %w", watchErr))
		}
	}
	if err == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-h.Done():
		case <-h.Ready():
		}
		// Ready also closes on failure. A stopped handler by itself is
		// not proof that this exact VMM exited.
		if err == nil && !h.ActiveFor(identity) {
			err = errors.New("UFFD stopped during restore")
		}
	}
	// If the pager already failed, collect its guarded kill result here.
	// A background supervisor must not race startup's custody decision.
	if cause := h.Err(); cause != nil {
		terminated, killErr := f.superviseUFFD(driver, nativeID, n.Index, identity, h)
		return run, terminated, errors.Join(err, cause, killErr)
	}
	// Keep a working pager supervised even on lost ACK or cancellation.
	// Install the supervision channel before spawning the goroutine so a
	// concurrent removeVM cannot slip between h.Done() and reg.fencing.
	supervised := make(chan struct{})
	f.uffd.mu.Lock()
	if reg := f.uffd.handlers[nativeID]; reg.handler == h {
		reg.supervised = supervised
		f.uffd.handlers[nativeID] = reg
	}
	f.uffd.mu.Unlock()
	go func() {
		defer close(supervised)
		f.superviseUFFD(driver, nativeID, n.Index, identity, h)
	}()
	if err != nil {
		return run, false, err
	}
	return run, false, ctx.Err()
}

// checkUFFDRun is used both for startup inventory and individual liveness
// proofs. A PID match alone cannot recreate a pager after a worker restart.
func (f *Firecracker) checkUFFDRun(ctx context.Context, driver fcUFFDRunKiller, nativeID string, slot int, run, pager firecracker.RunIdentity) (bool, error) {
	if h := f.uffdHandler(nativeID); h != nil && h.ActiveFor(run) {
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
	if err := driver.KillUFFDRun(ctx, nativeID, slot, run); err != nil {
		return false, fmt.Errorf("fence orphaned UFFD run %s: %w", nativeID, err)
	}
	return false, nil
}

func (f *Firecracker) forgetUFFD(nativeID string, h *firecracker.UFFDHandler) bool {
	m := &f.uffd
	m.mu.Lock()
	reg := m.handlers[nativeID]
	if h == nil || reg.handler != h || reg.retiring != nil {
		m.mu.Unlock()
		return false
	}
	// Keep the native ID claimed while draining the logical sandbox's
	// listener, without holding up pagers for other IDs.
	reg.retiring = make(chan struct{})
	m.handlers[nativeID] = reg
	m.mu.Unlock()

	if err := f.stopSharedFSForVM(reg.resourceSID); err != nil {
		log.Printf("firecracker_sharedfs_close id=%s error=%q", nativeID, err)
	}

	m.mu.Lock()
	if m.handlers[nativeID].retiring == reg.retiring {
		delete(m.handlers, nativeID)
	}
	close(reg.retiring)
	m.mu.Unlock()
	return true
}

func (f *Firecracker) superviseUFFD(driver fcUFFDRunKiller, nativeID string, slot int, run firecracker.RunIdentity, h *firecracker.UFFDHandler) (terminated bool, err error) {
	<-h.Done()
	cause := h.Err()
	if cause == nil {
		f.forgetUFFD(nativeID, h)
		return false, nil // explicit teardown or pidfd exit
	}
	var reg fcUFFDRegistration
	for {
		f.uffd.mu.Lock()
		reg = f.uffd.handlers[nativeID]
		if reg.handler != h || reg.retiring != nil || run.PID <= 1 || run.StartTicks == 0 {
			f.uffd.mu.Unlock()
			return false, nil // replaced or retiring handler, or missing spawn receipt
		}
		if dispatch := reg.dispatch; dispatch != nil {
			f.uffd.mu.Unlock()
			<-dispatch.done
			if dispatch.stopped {
				return false, nil // The dispatched removal already stopped this run.
			}
			continue // Failed removal leaves the pager's guarded kill authoritative.
		}
		reg.fencing = make(chan struct{})
		f.uffd.handlers[nativeID] = reg
		f.uffd.mu.Unlock()
		break
	}
	defer close(reg.fencing)
	log.Printf("firecracker_uffd_failure id=%s slot=%d pid=%d error=%q", reg.nativeID, slot, run.PID, cause)
	ctx, cancel := f.w.operation(context.Background())
	defer cancel()
	if err := driver.KillUFFDRun(ctx, reg.nativeID, slot, run); err != nil {
		if f.uffdHandler(reg.nativeID) == h {
			err = errors.Join(err, f.w.resources.markNativeCustodyUnknown(reg.resourceSID, err))
		}
		log.Printf("firecracker_uffd_fence_failed id=%s slot=%d pid=%d error=%q", reg.nativeID, slot, run.PID, err)
		return false, errors.Join(errIndeterminateCustody, err)
	}
	f.forgetUFFD(reg.nativeID, h)
	return true, nil
}

// dispatchVMRemoval claims the active registration at the last instant before
// the ordinary helper call. A pager failure or supervisor that got there first
// must settle independently; a failed ordinary call must not suppress it.
func (f *Firecracker) dispatchVMRemoval(logicalSID string, kill func() error) error {
	binding := f.resolveRunBinding(logicalSID)
	nativeID := binding.nativeID
	m := &f.uffd
	m.mu.Lock()
	reg := m.handlers[nativeID]
	if reg.retiring != nil || reg.fencing != nil || f.w.resources.NativeCustodyUnknown(binding.resourceSID) ||
		(reg.handler != nil && reg.handler.Err() != nil) {
		m.mu.Unlock()
		return errIndeterminateCustody
	}
	if reg.handler == nil {
		m.mu.Unlock()
		return kill()
	}
	dispatch := &fcUFFDRemovalDispatch{done: make(chan struct{})}
	reg.dispatch = dispatch
	m.handlers[nativeID] = reg
	m.mu.Unlock()

	err := kill()
	m.mu.Lock()
	dispatch.stopped = err == nil
	if current := m.handlers[nativeID]; err != nil && current.dispatch == dispatch {
		current.dispatch = nil
		m.handlers[nativeID] = current
	}
	close(dispatch.done)
	m.mu.Unlock()
	return err
}

// The resident removal guard excludes a new pager. Its supervisor must finish
// fencing and retirement before we can act on a dead run, including the
// interval between handler exit and the supervisor publishing its fence.
func (f *Firecracker) uffdRemovalReady(nativeID string) bool {
	f.uffd.mu.Lock()
	reg := f.uffd.handlers[nativeID]
	f.uffd.mu.Unlock()
	if reg.handler != nil {
		select {
		case <-reg.handler.Done():
		default:
			return false
		}
	}
	for _, done := range [...]chan struct{}{reg.supervised, reg.fencing, reg.retiring} {
		if done != nil {
			select {
			case <-done:
			default:
				return false
			}
		}
	}
	return true
}

// A rollback must not authorize a slot kill before a racing guarded kill
// or shared filesystem retirement has settled. Never wait under the handler mutex.
func (f *Firecracker) waitUFFDFence(ctx context.Context, nativeID string) error {
	f.uffd.mu.Lock()
	reg := f.uffd.handlers[nativeID]
	f.uffd.mu.Unlock()
	done := reg.fencing
	if done == nil {
		done = reg.retiring
	}
	if done == nil && reg.handler != nil && reg.supervised != nil {
		select {
		case <-reg.handler.Done():
			if reg.handler.Err() != nil {
				done = reg.supervised
			}
		default:
		}
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return errors.Join(errIndeterminateCustody, ctx.Err())
		}
	}
	return nil
}

func (f *Firecracker) listenUFFD(nativeID, resourceSID string, backing firecracker.UFFDBacking, options firecracker.UFFDOptions) (*firecracker.UFFDHandler, string, error) {
	if !identifier.MatchString(nativeID) {
		return nil, "", errors.New("invalid instance ID")
	}
	m := &f.uffd
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handlers[nativeID].handler != nil {
		return nil, "", errors.New("Firecracker UFFD handler already registered")
	}
	dir := f.vmDirByNativeID(nativeID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, firecracker.UFFDSocketName)
	options.KeepPollerWarm = true
	switch backing.(type) {
	case *ChunkIndexedUFFDBacking, *LayeredChunkUFFDBacking:
		options.DefaultCopyBytes = 4 * fcDiffChunkSize
	}
	h, err := firecracker.StartUFFDHandler(path, backing, options, m.uffdOpts...)
	if err != nil {
		return nil, "", err
	}
	if m.handlers == nil {
		m.handlers = make(map[string]fcUFFDRegistration)
	}
	reg := fcUFFDRegistration{runBinding: runBinding{nativeID: nativeID, resourceSID: resourceSID}, handler: h}
	if b, ok := backing.(interface{ hotChunkHint() *HotChunkHint }); ok {
		reg.hint = b.hotChunkHint()
	}
	reg.startup, _ = backing.(fcUFFDStartupSealer)
	m.handlers[nativeID] = reg
	return h, path, nil
}

func (f *Firecracker) uffdHandler(nativeID string) *firecracker.UFFDHandler {
	f.uffd.mu.Lock()
	defer f.uffd.mu.Unlock()
	return f.uffd.handlers[nativeID].handler
}

// End template learning without retiring the pager or consuming its wake order.
func (f *Firecracker) sealTemplateHotSet(nativeID string) *firecracker.UFFDHandler {
	f.uffd.mu.Lock()
	reg := f.uffd.handlers[nativeID]
	f.uffd.mu.Unlock()
	if reg.handler != nil {
		reg.handler.SealPrefill()
	}
	if reg.startup != nil {
		reg.startup.sealStartup()
	}
	return reg.handler
}

// sealHotChunkHint snapshots the current VM's wake order for FCSDC1 capture.
// Keep the sealed recorder with its handler so a failed capture can retry.
func (f *Firecracker) sealHotChunkHint(nativeID string) []uint64 {
	f.uffd.mu.Lock()
	hint := f.uffd.handlers[nativeID].hint
	f.uffd.mu.Unlock()
	if hint == nil {
		return nil
	}
	return hint.Seal()
}

func (f *Firecracker) closeUFFD(nativeID string) error {
	m := &f.uffd
	m.mu.Lock()
	reg := m.handlers[nativeID]
	if reg.retiring == nil {
		delete(m.handlers, nativeID)
	}
	m.mu.Unlock()
	if reg.retiring != nil {
		<-reg.retiring
	} else if reg.handler != nil {
		return reg.handler.Close()
	}
	return nil
}

func (f *Firecracker) CloseUFFD() error {
	m := &f.uffd
	m.mu.Lock()
	handlers := m.handlers
	m.handlers = nil
	// forgetUFFD still owns these IDs; only detach handlers we can close.
	for id, reg := range handlers {
		if reg.retiring != nil {
			if m.handlers == nil {
				m.handlers = make(map[string]fcUFFDRegistration)
			}
			m.handlers[id] = reg
		}
	}
	m.mu.Unlock()

	var err error
	for _, reg := range handlers {
		if reg.retiring == nil && reg.handler != nil {
			err = errors.Join(err, reg.handler.Close())
		}
	}
	for _, reg := range handlers {
		if reg.retiring != nil {
			<-reg.retiring
		}
	}
	return err
}
