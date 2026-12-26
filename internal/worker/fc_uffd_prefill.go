//go:build linux

package worker

import (
	"bytes"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// The startup working set is independent of the coarser hibernation hints.
// Only the first observation of a page determines its priority.
type fcPageSpanOrder struct {
	mu     sync.Mutex
	sealed atomic.Bool
	pages  []int64
	seen   map[int64]struct{}
}

func (o *fcPageSpanOrder) record(b *firecracker.SparseFileUFFDBacking, off, length int64) {
	if o.sealed.Load() {
		return
	}
	const page = fcSparsePageSize
	end := min((off+length+page-1)/page*page, b.Size()/page*page)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.sealed.Load() {
		return
	}
	for off -= off % page; off < end; {
		n, hole, err := b.PlanBatch(off, end-off, page)
		if err != nil {
			return
		}
		if !hole {
			if o.seen == nil {
				o.seen = make(map[int64]struct{})
			}
			for pos := off; pos < off+n; pos += page {
				if _, ok := o.seen[pos]; ok {
					continue
				}
				o.seen[pos] = struct{}{}
				o.pages = append(o.pages, pos)
				if len(o.pages) == fcMaxTemplateHotSpans*4 {
					o.sealed.Store(true)
					return
				}
			}
		}
		off += n
	}
}

func (o *fcPageSpanOrder) seal() []int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sealed.Store(true)
	pages := o.pages
	o.seen, o.pages = nil, nil
	return pages
}

func fcIncludePageTails(hot []uint64, pages []int64, limit int) []uint64 {
	if len(hot) >= limit || len(pages) == 0 {
		return hot
	}
	order := fcHotOrder{chunks: hot, seen: make(map[uint64]struct{}, len(hot))}
	for _, idx := range hot {
		order.seen[idx] = struct{}{}
	}
	for _, off := range pages {
		order.add(uint64(off/fcDiffChunkSize), limit)
	}
	return order.chunks
}

// Only combine pages that are contiguous in both backing and slab. PlanBatch
// proves that a gap is allocated; checking the slab also excludes explicitly
// written zero pages, which should stay on the zeropage path.
func fcTemplatePrefillSpans(b *firecracker.SparseFileUFFDBacking, pages []int64, hot []uint64, slab []byte) []firecracker.UFFDHotSpan {
	const page = fcSparsePageSize
	var spans []firecracker.UFFDHotSpan
	var total int64
	// One bit per page in the bounded reactive slab prevents a later
	// observation from recharging a page already bridged into a span.
	var covered [fcMaxTemplateHotChunks * fcDiffChunkSize / page / 64]uint64
	available := func(at int) bool {
		i := at / page
		return covered[i/64]&(1<<(i%64)) == 0 && !bytes.Equal(slab[at:at+page], fcZeroChunk[:page])
	}
	bridge := func(end, gap int64, at int) bool {
		if gap == 0 {
			return true
		}
		n, hole, err := b.PlanBatch(end, gap, page)
		if err != nil || hole || n != gap {
			return false
		}
		for i := at - int(gap); i < at; i += page {
			if !available(i) {
				return false
			}
		}
		return true
	}
	for _, off := range pages {
		if total+page > fcMaxPrefillBytes {
			break
		}
		i, ok := slices.BinarySearch(hot, uint64(off/fcDiffChunkSize))
		if !ok {
			continue // the reactive cache budget was exhausted
		}
		at := i*fcDiffChunkSize + int(off%fcDiffChunkSize)
		if !available(at) {
			continue
		}
		add := int64(page)
		merged := false
		if len(spans) != 0 {
			last := &spans[len(spans)-1]
			end := last.Offset + last.Length
			gap := off - end
			if gap >= 0 && gap <= firecracker.UFFDPrefillCoalesceGapBytes &&
				last.Length+gap+page <= firecracker.UFFDMaxPrefillBatchBytes && total+gap+page <= fcMaxPrefillBytes &&
				at-last.SlabAt == int(off-last.Offset) && bridge(end, gap, at) {
				add += gap
				last.Length += add
				merged = true
			}
		}
		if !merged {
			if len(spans) == fcMaxTemplateHotSpans {
				break
			}
			spans = append(spans, firecracker.UFFDHotSpan{Offset: off, Length: page, SlabAt: at})
		}
		total += add
		for i := (at + page - int(add)) / page; i <= at/page; i++ {
			covered[i/64] |= 1 << (i % 64)
		}
	}
	return spans
}
