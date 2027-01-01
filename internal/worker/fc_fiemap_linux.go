package worker

import (
	"context"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux uapi/linux/fiemap.h. Only plain extents have comparable addresses.
const (
	fsIocFiemap          = uintptr(0xc020660b)
	fiemapFlagSync       = uint32(0x00000001)
	fiemapExtentLast     = uint32(0x00000001)
	fiemapExtentUnknown  = uint32(0x00000002)
	fiemapExtentDelalloc = uint32(0x00000004)
	fiemapExtentShared   = uint32(0x00002000)
	fiemapAllowedFlags   = fiemapExtentLast | fiemapExtentShared
)

type fiemapExtent struct {
	Logical, Physical, Length uint64
	Reserved64                [2]uint64
	Flags                     uint32
	Reserved                  [3]uint32
}

type fiemapHeader struct {
	Start, Length                               uint64
	Flags, MappedExtents, ExtentCount, Reserved uint32
}

type fiemapRequest struct {
	fiemapHeader
	Extents [256]fiemapExtent
}

type fcLogicalRange struct{ start, end int64 }

func fcReadFiemap(ctx context.Context, file *os.File, size int64, flags uint32) ([]fiemapExtent, bool) {
	var req fiemapRequest
	var extents []fiemapExtent
	limit := uint64(size)
	for start := uint64(0); start < limit; {
		if ctx.Err() != nil {
			return nil, false
		}
		req.fiemapHeader = fiemapHeader{Start: start, Length: limit - start, ExtentCount: uint32(len(req.Extents))}
		if start == 0 {
			req.Flags = flags
		}
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), fsIocFiemap, uintptr(unsafe.Pointer(&req)))
		runtime.KeepAlive(file)
		if errno == unix.EINTR {
			continue
		}
		n := req.MappedExtents
		if errno != 0 || n > uint32(len(req.Extents)) || len(extents)+int(n) > 1<<20 {
			return nil, false
		}
		if n == 0 {
			break
		}
		batch := req.Extents[:n]
		for i := range batch {
			e := &batch[i]
			next := e.Logical + e.Length
			if e.Logical < start || next <= e.Logical || e.Flags&fiemapExtentLast != 0 && i != len(batch)-1 {
				return nil, false
			}
			start = next
		}
		extents = append(extents, batch...)
		if batch[n-1].Flags&fiemapExtentLast != 0 {
			break
		}
	}
	return extents, true
}

// Return only pages that need comparing. A hole and a plain extent can
// together prove a whole page identical, even if neither is page-aligned.
func fcDiffRangesFromExtents(cur, base []fiemapExtent, size int64) []fcLogicalRange {
	limit := uint64(size)
	span := func(es []fiemapExtent, pos uint64) (*fiemapExtent, uint64) {
		if len(es) == 0 {
			return nil, limit
		}
		e := &es[0]
		if pos < e.Logical {
			return nil, e.Logical
		}
		return e, e.Logical + e.Length
	}
	var ranges []fcLogicalRange
	var cursor, idStart int64
	skipIdentical := func(idEnd int64) {
		skipStart := (idStart + fcSparsePageSize - 1) / fcSparsePageSize * fcSparsePageSize
		skipEnd := idEnd / fcSparsePageSize * fcSparsePageSize
		if idEnd == size && skipStart < size {
			skipEnd = size
		}
		if skipStart >= skipEnd {
			return
		}
		if cursor < skipStart {
			ranges = append(ranges, fcLogicalRange{cursor, skipStart})
		}
		cursor = skipEnd
	}
	for pos := uint64(0); pos < limit; {
		ce, cEnd := span(cur, pos)
		be, bEnd := span(base, pos)
		next := min(cEnd, bEnd, limit)
		same := ce == nil && be == nil
		if ce != nil && be != nil && (ce.Flags|be.Flags)&^fiemapAllowedFlags == 0 {
			cp := ce.Physical + (pos - ce.Logical)
			bp := be.Physical + (pos - be.Logical)
			same = cp >= ce.Physical && bp >= be.Physical && cp == bp
		}
		if !same {
			if int64(pos) > idStart {
				skipIdentical(int64(pos))
			}
			idStart = int64(next)
		}
		if ce != nil && next == cEnd {
			cur = cur[1:]
		}
		if be != nil && next == bEnd {
			base = base[1:]
		}
		pos = next
	}
	skipIdentical(size)
	if cursor < size {
		ranges = append(ranges, fcLogicalRange{cursor, size})
	}
	return ranges
}

func fcFiemapDiffRanges(ctx context.Context, current, base *os.File, size int64) ([]fcLogicalRange, bool) {
	return fcFiemapDiffRangesWith(ctx, current, base, size, fcReadFiemap)
}

func fcFiemapDiffRangesWith(ctx context.Context, current, base *os.File, size int64, read func(context.Context, *os.File, int64, uint32) ([]fiemapExtent, bool)) ([]fcLogicalRange, bool) {
	cur, ok := read(ctx, current, size, fiemapFlagSync)
	if !ok {
		return nil, false
	}
	// The read-only base normally has stable allocation. Discard the entire
	// observation if any batch still has pending or unknown physical mappings.
	other, ok := read(ctx, base, size, 0)
	if !ok {
		return nil, false
	}
	for _, e := range other {
		if e.Flags&(fiemapExtentDelalloc|fiemapExtentUnknown) != 0 {
			other, ok = read(ctx, base, size, fiemapFlagSync)
			if !ok {
				return nil, false
			}
			break
		}
	}
	return fcDiffRangesFromExtents(cur, other, size), true
}
