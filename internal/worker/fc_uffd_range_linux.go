//go:build linux

package worker

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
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

// A stalled object store must not pin the shared poller (including retries).
const rangeChunkFaultTimeout = 5 * time.Second

// RangeChunkUFFDBacking pages a dense CGUFFD1 logical image. A sparse entry
// explicitly overrides any base with zeros; a failed GET is never a gap.
type RangeChunkUFFDBacking struct {
	reader    *checkpointstore.RangeChunkReader
	ownedBase firecracker.UFFDBacking
	ends      []int64 // only needed for short interior chunks
	trace     *phasetrace.Recorder
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
}

var _ firecracker.UFFDBacking = (*RangeChunkUFFDBacking)(nil)

// NewRangeChunkUFFDBacking consumes reader and any non-borrowed base, even on
// failure. Faults outlive the startup context and stop when the backing closes.
func NewRangeChunkUFFDBacking(ctx context.Context, reader *checkpointstore.RangeChunkReader, base firecracker.UFFDBacking, borrowBase bool) (*RangeChunkUFFDBacking, error) {
	b := &RangeChunkUFFDBacking{reader: reader, trace: phasetrace.FromContext(ctx)}
	b.ctx, b.cancel = context.WithCancel(context.Background())
	if !borrowBase {
		b.ownedBase = base
	}
	if reader == nil || !fcLogicalSize(b.Size()) || b.Size()%fcSparsePageSize != 0 || base != nil && base.Size() != b.Size() {
		return nil, errors.Join(errors.New("invalid remote UFFD image or base size"), b.Close())
	}
	// The index bounds every chunk by ChunkSize. If their sum is maximal
	// before the tail, division locates every page without another index.
	last := reader.ChunkCount() - 1
	tail, _ := reader.ChunkEntry(last)
	if uint64(last)*uint64(reader.ChunkSize())+uint64(tail.LogicalLength) != reader.LogicalSize() {
		b.ends = make([]int64, reader.ChunkCount())
		var end int64
		for i := range b.ends {
			e, _ := reader.ChunkEntry(i)
			end += int64(e.LogicalLength)
			b.ends[i] = end
		}
	}
	return b, nil
}

func (b *RangeChunkUFFDBacking) Size() int64 { return int64(b.reader.LogicalSize()) }

func (b *RangeChunkUFFDBacking) locate(off int64) (int, int64, checkpointstore.RangeChunkIndexEntry) {
	var idx int
	var start int64
	if b.ends == nil {
		chunk := int64(b.reader.ChunkSize())
		idx = int(off / chunk)
		start = int64(idx) * chunk
	} else {
		idx = sort.Search(len(b.ends), func(i int) bool { return b.ends[i] > off })
		if idx > 0 {
			start = b.ends[idx-1]
		}
	}
	entry, _ := b.reader.ChunkEntry(idx)
	return idx, start, entry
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
		next, _ := b.reader.ChunkEntry(idx)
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

func (b *RangeChunkUFFDBacking) ReadAt(dst []byte, off int64) error {
	if b.trace != nil {
		defer b.trace.Start(phasetrace.CategoryUFFD, "range_read").End()
	}
	if b.ctx.Err() != nil {
		return os.ErrClosed
	}
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return io.ErrUnexpectedEOF
	}
	var readCtx context.Context
	for len(dst) > 0 {
		idx, start, entry := b.locate(off)
		within := off - start
		n := min(int64(len(dst)), int64(entry.LogicalLength)-within)
		if entry.Flags == checkpointstore.RangeChunkFlagZero {
			clear(dst[:n])
		} else {
			if readCtx == nil {
				var cancel context.CancelFunc
				readCtx, cancel = context.WithTimeout(b.ctx, rangeChunkFaultTimeout)
				defer cancel()
			}
			data, err := b.reader.ReadChunk(readCtx, idx)
			if err != nil {
				return err
			}
			copy(dst[:n], data[within:within+n])
		}
		dst, off = dst[n:], off+n
	}
	return nil
}

// CancelReads interrupts in-flight faults without closing shared backing state.
func (b *RangeChunkUFFDBacking) CancelReads() { b.cancel() }

func (b *RangeChunkUFFDBacking) Close() error {
	b.closeOnce.Do(func() {
		b.CancelReads()
		if b.reader != nil {
			b.closeErr = b.reader.Close()
		}
		if b.ownedBase != nil {
			b.closeErr = errors.Join(b.closeErr, b.ownedBase.Close())
		}
	})
	return b.closeErr
}
