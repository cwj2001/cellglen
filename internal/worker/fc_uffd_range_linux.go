//go:build linux

package worker

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type remoteRangeReaderKey struct{}

// RemoteRangeReaderHolder holds a pinned RAM image until UFFD or the caller
// takes it. The taker owns its lifetime.
type RemoteRangeReaderHolder struct {
	reader atomic.Pointer[checkpointstore.RangeChunkReader]
}

func BindRemoteRangeReader(ctx context.Context, reader *checkpointstore.RangeChunkReader) (context.Context, *RemoteRangeReaderHolder) {
	holder := &RemoteRangeReaderHolder{}
	holder.reader.Store(reader)
	return context.WithValue(ctx, remoteRangeReaderKey{}, holder), holder
}

// WithRemoteRangeReader supplies one pinned RAM image for a single startup.
// UFFD takes ownership on selection; a file-backed start leaves it to the caller.
func WithRemoteRangeReader(ctx context.Context, reader *checkpointstore.RangeChunkReader) context.Context {
	ctx, _ = BindRemoteRangeReader(ctx, reader)
	return ctx
}

func (h *RemoteRangeReaderHolder) Take() *checkpointstore.RangeChunkReader {
	if h == nil {
		return nil
	}
	return h.reader.Swap(nil)
}

func TakeRemoteRangeReader(ctx context.Context) *checkpointstore.RangeChunkReader {
	h, _ := ctx.Value(remoteRangeReaderKey{}).(*RemoteRangeReaderHolder)
	return h.Take()
}

// RemoteRangeReaderFromContext borrows the reader without changing custody.
func RemoteRangeReaderFromContext(ctx context.Context) *checkpointstore.RangeChunkReader {
	h, _ := ctx.Value(remoteRangeReaderKey{}).(*RemoteRangeReaderHolder)
	if h == nil {
		return nil
	}
	return h.reader.Load()
}

// EncodeMemoryToRangeChunkObject borrows mem without moving its offset.
func EncodeMemoryToRangeChunkObject(ctx context.Context, mem *os.File, logicalSize int64, chunkSize uint32) ([]byte, error) {
	if mem == nil || !fcLogicalSize(logicalSize) || chunkSize == 0 {
		return nil, checkpointstore.ErrInvalid
	}
	st, err := mem.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() < logicalSize {
		return nil, checkpointstore.ErrInvalid
	}
	return checkpointstore.EncodeRangeChunkedReader(ctx, io.NewSectionReader(mem, 0, logicalSize), logicalSize, chunkSize,
		checkpointstore.EncodeRangeChunkOptions{Zstd: true, SparseZeros: true})
}

// EncodeMemoryToRangeChunkFile streams the encoded image to dst without moving mem's offset.
func EncodeMemoryToRangeChunkFile(ctx context.Context, mem *os.File, dst *os.File, logicalSize int64, chunkSize uint32) (int64, string, error) {
	if mem == nil || dst == nil || !fcLogicalSize(logicalSize) || chunkSize == 0 {
		return 0, "", checkpointstore.ErrInvalid
	}
	st, err := mem.Stat()
	if err != nil {
		return 0, "", err
	}
	if !st.Mode().IsRegular() || st.Size() < logicalSize {
		return 0, "", checkpointstore.ErrInvalid
	}
	return checkpointstore.EncodeRangeChunkedToFile(ctx, io.NewSectionReader(mem, 0, logicalSize), dst, logicalSize, chunkSize,
		checkpointstore.EncodeRangeChunkOptions{Zstd: true, SparseZeros: true})
}

const (
	rangeChunkFaultAttemptTimeout = 5 * time.Second
	rangeChunkFaultTotalBudget    = 30 * time.Second
	rangeChunkFaultRetryBase      = 50 * time.Millisecond
	rangeChunkFaultRetryMax       = 2 * time.Second

	rangeHydrateBatchBytes        = 4 << 20
	rangeHydrateMaxGapBytes       = 64 << 10
	rangeHydrateBackoffBase       = 250 * time.Millisecond
	rangeHydrateBackoffMax        = 10 * time.Second
	fcDefaultNodeHydrationWorkers = 4
)

var fcNodeHydrationSem = make(chan struct{}, fcDefaultNodeHydrationWorkers)

type RangeUFFDOption func(*RangeChunkUFFDBacking)

// WithRangeHydrationDir starts hydration during construction, rather than
// deferring it until the caller invokes StartHydration.
func WithRangeHydrationDir(vmDir string) RangeUFFDOption {
	return func(b *RangeChunkUFFDBacking) { b.hydrateDir = vmDir }
}

func WithRangeFaultRetryBudget(total, perAttempt time.Duration) RangeUFFDOption {
	return func(b *RangeChunkUFFDBacking) { b.faultBudget, b.attemptTimeout = total, perAttempt }
}

type RangeHydrationStats struct {
	TotalNonZeroChunks int
	HydratedChunks     int
	HydratedBytes      int64
	S3FaultRetries     uint64
	BackgroundErrors   uint64
	FullyHydrated      bool
	DiskDegraded       bool
}

// RangeChunkUFFDBacking pages a dense CGUFFD1 logical image. A sparse entry
// explicitly overrides any base with zeros; a failed GET is never a gap.
type RangeChunkUFFDBacking struct {
	reader    *checkpointstore.RangeChunkReader
	readerMu  sync.RWMutex // keeps the reader live while a disk read can still degrade hydration
	ownedBase firecracker.UFFDBacking

	logicalSize  int64
	chunkSize    int64
	entries      []checkpointstore.RangeChunkIndexEntry
	ends         []int64 // only needed for short interior chunks
	offsets      []int64
	nonZeroBytes int64 // page-aligned reservation, not the hydrated byte count
	nonZeroCount int

	hydrateDir    string
	hydrateMu     sync.Mutex // serializes StartHydration, publication and writes
	hydrateFile   *os.File   // published to readers by chunkHydrated; never reset
	hydrateCancel context.CancelFunc
	hydrateWG     sync.WaitGroup
	chunkHydrated []atomic.Bool
	hydratedCount atomic.Int32
	hydratedBytes atomic.Int64
	fullyHydrated atomic.Bool
	diskFailed    atomic.Bool

	demandInFlight atomic.Int32
	demandIdle     chan struct{} // one hydrator waits on a buffered wakeup

	faultBudget    time.Duration
	attemptTimeout time.Duration
	s3FaultRetries atomic.Uint64
	bgErrors       atomic.Uint64

	trace     *phasetrace.Recorder
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
}

var (
	_ firecracker.UFFDBacking       = (*RangeChunkUFFDBacking)(nil)
	_ firecracker.UFFDFastBacking   = (*RangeChunkUFFDBacking)(nil)
	_ firecracker.UFFDRemoteBacking = (*RangeChunkUFFDBacking)(nil)
)

// NewRangeChunkUFFDBacking consumes reader and any non-borrowed base, even on
// failure. Faults outlive the startup context and stop when the backing closes.
func NewRangeChunkUFFDBacking(ctx context.Context, reader *checkpointstore.RangeChunkReader, base firecracker.UFFDBacking, borrowBase bool, opts ...RangeUFFDOption) (*RangeChunkUFFDBacking, error) {
	b := &RangeChunkUFFDBacking{
		reader: reader, trace: phasetrace.FromContext(ctx),
		faultBudget: rangeChunkFaultTotalBudget, attemptTimeout: rangeChunkFaultAttemptTimeout,
		demandIdle: make(chan struct{}, 1),
	}
	b.ctx, b.cancel = context.WithCancel(context.Background())
	if !borrowBase {
		b.ownedBase = base
	}
	if reader != nil {
		b.logicalSize = int64(reader.LogicalSize())
		b.chunkSize = int64(reader.ChunkSize())
	}
	if !fcLogicalSize(b.logicalSize) || b.logicalSize%fcSparsePageSize != 0 || base != nil && base.Size() != b.logicalSize {
		return nil, errors.Join(errors.New("invalid remote UFFD image or base size"), b.Close())
	}

	for _, opt := range opts {
		opt(b)
	}
	if b.faultBudget <= 0 || b.attemptTimeout <= 0 {
		return nil, errors.Join(checkpointstore.ErrInvalid, b.Close())
	}
	b.entries = make([]checkpointstore.RangeChunkIndexEntry, reader.ChunkCount())
	b.offsets = make([]int64, len(b.entries))
	b.chunkHydrated = make([]atomic.Bool, len(b.entries))
	var end int64
	for i := range b.entries {
		e, _ := reader.ChunkEntry(i)
		b.entries[i], b.offsets[i] = e, end
		end += int64(e.LogicalLength)
		if e.Flags != checkpointstore.RangeChunkFlagZero {
			b.nonZeroCount++
			b.nonZeroBytes += (int64(e.LogicalLength) + fcSparsePageSize - 1) &^ (fcSparsePageSize - 1)
		}
	}
	// Every entry is bounded by ChunkSize. If the prefix reaches its
	// maximum, division locates chunks; otherwise search the next start.
	last := len(b.entries) - 1
	if b.offsets[last] != int64(last)*b.chunkSize {
		b.ends = make([]int64, len(b.entries))
		copy(b.ends, b.offsets[1:])
		b.ends[last] = end
	}
	if b.hydrateDir != "" {
		if err := b.StartHydration(b.hydrateDir); err != nil {
			return nil, errors.Join(err, b.Close())
		}
	}
	return b, nil
}

// StartHydration creates the private sparse file before scheduling any GETs.
func (b *RangeChunkUFFDBacking) StartHydration(vmDir string) error {
	b.hydrateMu.Lock()
	defer b.hydrateMu.Unlock()
	if b.ctx.Err() != nil {
		return os.ErrClosed
	}
	if b.nonZeroCount == 0 {
		b.fullyHydrated.Store(true)
		_ = b.closeReader()
		return nil
	}
	if b.hydrateFile != nil {
		return nil
	}
	path := filepath.Join(vmDir, "uffd.hydrate")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Truncate(b.logicalSize); err != nil {
		return errors.Join(err, f.Close())
	}
	b.hydrateFile = f
	if !b.fullyHydrated.Load() {
		var ctx context.Context
		ctx, b.hydrateCancel = context.WithCancel(b.ctx)
		b.hydrateWG.Go(func() { b.hydrateLoop(ctx) })
	}
	return nil
}

func (b *RangeChunkUFFDBacking) IsRemoteBacking() bool    { return !b.fullyHydrated.Load() && b.nonZeroCount > 0 }
func (b *RangeChunkUFFDBacking) HydratedDataBytes() int64 { return b.nonZeroBytes }
func (b *RangeChunkUFFDBacking) Size() int64              { return b.logicalSize }

func (b *RangeChunkUFFDBacking) HydrationStats() RangeHydrationStats {
	b.hydrateMu.Lock()
	defer b.hydrateMu.Unlock()
	return RangeHydrationStats{
		TotalNonZeroChunks: b.nonZeroCount,
		HydratedChunks:     int(b.hydratedCount.Load()),
		HydratedBytes:      b.hydratedBytes.Load(),
		S3FaultRetries:     b.s3FaultRetries.Load(),
		BackgroundErrors:   b.bgErrors.Load(),
		FullyHydrated:      b.fullyHydrated.Load(),
		DiskDegraded:       b.diskFailed.Load(),
	}
}

func (b *RangeChunkUFFDBacking) locate(off int64) (int, int64, checkpointstore.RangeChunkIndexEntry) {
	var idx int
	if b.ends == nil {
		idx = int(off / b.chunkSize)
	} else {
		idx = sort.Search(len(b.ends), func(i int) bool { return b.ends[i] > off })
	}
	return idx, b.offsets[idx], b.entries[idx]
}

func (b *RangeChunkUFFDBacking) PlanBatch(off, maxLen, page int64) (int64, bool, error) {
	if b.ctx.Err() != nil {
		return 0, false, os.ErrClosed
	}
	if page <= 0 || off < 0 || off%page != 0 || maxLen < page || maxLen%page != 0 || maxLen > b.Size()-off {
		return 0, false, errors.New("invalid remote UFFD window")
	}
	idx, start, entry := b.locate(off)
	n := start + int64(entry.LogicalLength) - off
	zero := entry.Flags == checkpointstore.RangeChunkFlagZero
	for zero && n < maxLen {
		idx++
		next := b.entries[idx]
		if next.Flags != checkpointstore.RangeChunkFlagZero {
			break
		}
		n += int64(next.LogicalLength)
	}
	if n < page {
		return page, false, nil // ReadAt assembles a page spanning chunks.
	}
	return min(maxLen, n-n%page), zero, nil
}

func (b *RangeChunkUFFDBacking) checkRead(dst []byte, off int64) error {
	if b.ctx.Err() != nil {
		return os.ErrClosed
	}
	if off < 0 || int64(len(dst)) > b.logicalSize-off {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func (b *RangeChunkUFFDBacking) TryReadAt(dst []byte, off int64) (bool, error) {
	if err := b.checkRead(dst, off); err != nil {
		return false, err
	}
	if len(dst) == 0 {
		return true, nil
	}
	idx, _, _ := b.locate(off)
	end := off + int64(len(dst))
	// Check the whole window before touching dst. Recheck when reading:
	// a disk error can invalidate previously hydrated chunks.
	for i := idx; i < len(b.entries) && b.offsets[i] < end; i++ {
		if b.entries[i].Flags != checkpointstore.RangeChunkFlagZero && (!b.chunkHydrated[i].Load() || b.diskFailed.Load()) {
			return false, nil
		}
	}
	for len(dst) > 0 {
		e := b.entries[idx]
		n := min(int64(len(dst)), b.offsets[idx]+int64(e.LogicalLength)-off)
		if e.Flags == checkpointstore.RangeChunkFlagZero {
			clear(dst[:n])
		} else if ok, err := b.readHydratedAt(dst[:n], idx, off); !ok || err != nil {
			return false, err
		}
		dst, off, idx = dst[n:], off+n, idx+1
	}
	return true, nil
}

func (b *RangeChunkUFFDBacking) readHydratedAt(dst []byte, idx int, off int64) (bool, error) {
	if !b.chunkHydrated[idx].Load() || b.diskFailed.Load() {
		return false, nil
	}
	if !b.fullyHydrated.Load() {
		// A last write may finish while this read is in flight. Retirement
		// must wait until we know whether the read needs the fallback.
		b.readerMu.RLock()
		defer b.readerMu.RUnlock()
		if b.diskFailed.Load() {
			return false, nil
		}
	}

	_, err := b.hydrateFile.ReadAt(dst, off)
	if err != nil && !b.fullyHydrated.Load() && b.ctx.Err() == nil {
		b.failHydrationDisk()
		return false, nil
	}
	return err == nil && !b.diskFailed.Load(), err
}

func (b *RangeChunkUFFDBacking) ReadAt(dst []byte, off int64) error {
	if b.trace != nil {
		defer b.trace.Start(phasetrace.CategoryUFFD, "range_read").End()
	}
	if err := b.checkRead(dst, off); err != nil {
		return err
	}
	if len(dst) == 0 {
		return nil
	}
	idx, _, _ := b.locate(off)
	var faultCtx context.Context
	for len(dst) > 0 {
		entry := b.entries[idx]
		n := min(int64(len(dst)), b.offsets[idx]+int64(entry.LogicalLength)-off)
		if entry.Flags == checkpointstore.RangeChunkFlagZero {
			clear(dst[:n])
		} else if ok, err := b.readHydratedAt(dst[:n], idx, off); err != nil {
			return err
		} else if !ok {
			if faultCtx == nil {
				b.demandInFlight.Add(1)
				defer b.endDemand()
				var cancel context.CancelFunc
				faultCtx, cancel = context.WithTimeout(b.ctx, b.faultBudget)
				defer cancel()
			}
			if err := b.readChunkWithRetry(faultCtx, dst[:n], idx, off); err != nil {
				return err
			}
		}
		dst, off, idx = dst[n:], off+n, idx+1
	}
	return nil
}

func (b *RangeChunkUFFDBacking) endDemand() {
	if b.demandInFlight.Add(-1) == 0 {
		select {
		case b.demandIdle <- struct{}{}:
		default:
		}
	}
}

func (b *RangeChunkUFFDBacking) rangeReader() *checkpointstore.RangeChunkReader {
	b.readerMu.RLock()
	defer b.readerMu.RUnlock()
	return b.reader
}

func (b *RangeChunkUFFDBacking) readChunkWithRetry(ctx context.Context, dst []byte, idx int, off int64) error {
	delay := rangeChunkFaultRetryBase
	for attempt := 0; ; attempt++ {
		reader := b.rangeReader()
		if ok, err := b.readHydratedAt(dst, idx, off); ok || err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Retirement publishes all hydrated bits before dropping the reader.
		// A nil reader on a miss can only come from backing teardown.
		if reader == nil {
			return os.ErrClosed
		}

		attemptCtx, cancel := context.WithTimeout(ctx, b.attemptTimeout)
		if attempt > 0 {
			b.s3FaultRetries.Add(1)
		}
		data, err := reader.ReadChunk(attemptCtx, idx)
		cancel()
		if err == nil {
			b.persistChunk(idx, data)
			copy(dst, data[off-b.offsets[idx]:])
			return nil
		}
		if errors.Is(err, os.ErrClosed) && b.chunkHydrated[idx].Load() && !b.diskFailed.Load() {
			// The reader may retire between taking our snapshot and opening
			// the GET. Try the file; a miss here means disk degradation
			// kept the reader live, so go back through the fault budget.
			if ok, diskErr := b.readHydratedAt(dst, idx, off); ok || diskErr != nil {
				return diskErr
			}
			continue
		}
		if !rangeUFFDRetryable(err) {
			return err
		}
		if err := rangeHydrationBackoff(ctx, delay); err != nil {
			return err
		}
		delay = min(delay*2, rangeChunkFaultRetryMax)
	}
}

func rangeUFFDRetryable(err error) bool {
	// Unlike the inner reader we can retry an expired attempt under the
	// remaining fault budget, but never a permanent failure wrapping it.
	if errors.Is(err, context.DeadlineExceeded) {
		return !checkpointstore.IsPermanentRangeError(err)
	}
	return checkpointstore.IsRetryableRangeError(err)
}

func rangeHydrationBackoff(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := time.NewTimer(delay - rand.N(delay/2+1))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (b *RangeChunkUFFDBacking) failHydrationDisk() {
	if b.diskFailed.CompareAndSwap(false, true) {
		// StartHydration installs the cancel function before the first
		// write can run or publish a chunk to readers.
		b.hydrateCancel()
	}
}

// All data passed here has already passed the reader's length and checksum
// checks. Serialize writes so concurrent foreground/background hits cannot
// publish the same chunk twice or race teardown.
func (b *RangeChunkUFFDBacking) persistChunk(idx int, data []byte) {
	b.hydrateMu.Lock()
	if b.hydrateFile == nil || b.diskFailed.Load() || b.chunkHydrated[idx].Load() || b.ctx.Err() != nil {
		b.hydrateMu.Unlock()
		return
	}
	if _, err := b.hydrateFile.WriteAt(data, b.offsets[idx]); err != nil {
		b.failHydrationDisk()
		b.hydrateMu.Unlock()
		return
	}
	b.chunkHydrated[idx].Store(true)
	b.hydratedBytes.Add(int64(len(data)))
	complete := int(b.hydratedCount.Add(1)) == b.nonZeroCount
	b.hydrateMu.Unlock()
	if complete {
		b.readerMu.Lock()
		if !b.diskFailed.Load() && b.reader != nil {
			b.hydrateCancel()
			_ = b.closeReaderLocked()
			b.fullyHydrated.Store(true)
		}
		b.readerMu.Unlock()
	}
}

func (b *RangeChunkUFFDBacking) acquireHydrationSlot(ctx context.Context) bool {
	for ctx.Err() == nil {
		if b.demandInFlight.Load() != 0 {
			select {
			case <-b.demandIdle:
				continue
			case <-ctx.Done():
				return false
			}
		}
		if !firecracker.WaitUFFDDemandIdle(ctx.Done()) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case fcNodeHydrationSem <- struct{}{}:
		}
		// Demand may have arrived while waiting for the other gate or a
		// semaphore slot. Never hold the slot while yielding to demand.
		if ctx.Err() == nil && b.demandInFlight.Load() == 0 && !firecracker.UFFDDemandActive() {
			return true
		}
		<-fcNodeHydrationSem
	}
	return false
}

func (b *RangeChunkUFFDBacking) nextHydrationBatch(batch []int, idx int) ([]int, int) {
	batch = batch[:0]
	var start, end uint64
	var decoded int64
	for ; idx < len(b.entries); idx++ {
		e := b.entries[idx]
		if e.Flags == checkpointstore.RangeChunkFlagZero || b.chunkHydrated[idx].Load() {
			continue
		}
		nextEnd := e.Offset + uint64(e.StoredLength)
		if len(batch) == 0 {
			if e.StoredLength > rangeHydrateBatchBytes {
				// A reader with non-default limits can admit a chunk too
				// large for a background GET. Hydrate it on demand only.
				continue
			}
			start = e.Offset
		} else if e.Offset-end > rangeHydrateMaxGapBytes || nextEnd-start > rangeHydrateBatchBytes ||
			decoded+int64(e.LogicalLength) > rangeHydrateBatchBytes {
			break
		}
		end = nextEnd
		decoded += int64(e.LogicalLength)
		batch = append(batch, idx)
	}
	return batch, idx
}

func (b *RangeChunkUFFDBacking) hydrateLoop(ctx context.Context) {
	delay := rangeHydrateBackoffBase
	var batch []int
	for idx := 0; idx < len(b.entries) && !b.diskFailed.Load(); {
		if !b.acquireHydrationSlot(ctx) {
			return
		}
		var next int
		batch, next = b.nextHydrationBatch(batch, idx)
		if len(batch) == 0 {
			<-fcNodeHydrationSem
			return
		}
		err := b.hydrateBatch(ctx, batch)
		<-fcNodeHydrationSem
		if err == nil {
			idx, delay = next, rangeHydrateBackoffBase
			continue
		}
		if ctx.Err() != nil {
			return
		}
		b.bgErrors.Add(1)
		if !rangeUFFDRetryable(err) || rangeHydrationBackoff(ctx, delay) != nil {
			return
		}
		delay = min(delay*2, rangeHydrateBackoffMax)
	}
}

func (b *RangeChunkUFFDBacking) hydrateBatch(ctx context.Context, batch []int) error {
	reader := b.rangeReader()
	if reader == nil {
		return os.ErrClosed
	}
	batchCtx, cancel := context.WithTimeout(ctx, b.attemptTimeout)
	data, err := reader.ReadChunksUncached(batchCtx, batch)
	cancel()
	if err != nil {
		return err
	}
	for i, idx := range batch {
		if ctx.Err() != nil {
			break
		}
		b.persistChunk(idx, data[i])
	}
	return nil
}

func (b *RangeChunkUFFDBacking) closeReader() error {
	b.readerMu.Lock()
	defer b.readerMu.Unlock()
	return b.closeReaderLocked()
}

func (b *RangeChunkUFFDBacking) closeReaderLocked() error {
	if b.reader == nil {
		return nil
	}
	err := b.reader.Close()
	b.reader = nil
	return err
}

// CancelReads interrupts in-flight faults without closing shared backing state.
func (b *RangeChunkUFFDBacking) CancelReads() { b.cancel() }

func (b *RangeChunkUFFDBacking) Close() error {
	b.closeOnce.Do(func() {
		b.CancelReads()
		// Synchronize with an in-progress StartHydration before waiting.
		b.hydrateMu.Lock()
		file := b.hydrateFile
		b.hydrateMu.Unlock()
		b.hydrateWG.Wait()
		b.closeErr = b.closeReader()
		if file != nil {
			b.closeErr = errors.Join(b.closeErr, file.Close())
		}
		if b.ownedBase != nil {
			b.closeErr = errors.Join(b.closeErr, b.ownedBase.Close())
		}
	})
	return b.closeErr
}
