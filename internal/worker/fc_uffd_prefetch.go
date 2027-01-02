//go:build linux

package worker

import (
	"container/list"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const (
	fcMaxHotChunkHints      = 256
	fcUFFDMaxPrefetchBudget = 16 << 20
	fcReadyNodeBytes        = 32 << 20
	fcReadyVMBytes          = 8 << 20
)

// HotChunkHint captures one wake window. Its zero value is ready for use.
// Record only the fault address, not the handler's speculative batch tail.
type HotChunkHint struct {
	mu     sync.Mutex
	sealed atomic.Bool
	order  fcHotOrder
}

type fcHotOrder struct {
	chunks []uint64
	seen   map[uint64]struct{}
}

func (o *fcHotOrder) add(idx uint64, limit int) {
	if len(o.chunks) >= limit {
		return
	}
	if o.seen == nil {
		o.seen = make(map[uint64]struct{})
	}
	if _, ok := o.seen[idx]; !ok {
		o.seen[idx] = struct{}{}
		o.chunks = append(o.chunks, idx)
	}
}

func (h *HotChunkHint) Record(guestOffset int64) {
	h.record(guestOffset, fcMaxHotChunkHints)
}

func (h *HotChunkHint) record(guestOffset int64, limit int) {
	if guestOffset < 0 || h.sealed.Load() {
		return
	}
	h.mu.Lock()
	if !h.sealed.Load() {
		h.order.add(uint64(guestOffset/fcDiffChunkSize), limit)
		if len(h.order.chunks) == limit {
			h.sealed.Store(true)
		}
	}
	h.mu.Unlock()
}

// Seal ends capture at first exec and returns an independent priority list.
func (h *HotChunkHint) Seal() []uint64 {
	return h.seal(fcMaxHotChunkHints)
}

func (h *HotChunkHint) seal(limit int) []uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sealed.Store(true)
	h.order.seen = nil
	return slices.Clone(h.order.chunks[:min(limit, len(h.order.chunks))])
}

func fcHotChunks(hints []uint64, size int64) []uint64 {
	var order fcHotOrder
	limit := uint64((size + fcDiffChunkSize - 1) / fcDiffChunkSize)
	for _, idx := range hints {
		if idx < limit {
			order.add(idx, fcMaxHotChunkHints)
		}
		if len(order.chunks) == fcMaxHotChunkHints {
			break
		}
	}
	return order.chunks
}

func withHotChunkRecorder(recorder *HotChunkHint) fcChunkOption {
	return func(b *fcChunkPager) { b.recorder = recorder }
}

func withHotChunkHint(hot []uint64) fcChunkOption {
	return func(b *fcChunkPager) { b.hot = hot }
}

func withChunkPrefetchBudget(n int) fcChunkOption {
	return func(b *fcChunkPager) { b.prefetchBudget = min(max(0, n), fcUFFDMaxPrefetchBudget) }
}

type fcChunkPrefetch struct {
	recorder       *HotChunkHint
	hot            []uint64
	prefetchBudget int
	demandInFlight atomic.Int32
	stop           chan struct{}
	cancel         sync.Once
	wg             sync.WaitGroup
	ready          chan *firecracker.UFFDReadyChunk
}

// Charge a full aligned slot even for a short entry. The charge follows
// ownership through the producer, ring and poller's partial-copy cursor.
var fcReadySlots = make(chan struct{}, fcReadyNodeBytes/fcDiffChunkSize)
var fcReadyPool = sync.Pool{New: func() any {
	buf := make([]byte, fcDiffChunkSize)
	align := uintptr(os.Getpagesize())
	if uintptr(unsafe.Pointer(&buf[0]))%align != 0 {
		buf = make([]byte, fcDiffChunkSize+int(align)-1)
		start := -uintptr(unsafe.Pointer(&buf[0])) & (align - 1)
		buf = buf[start : start+fcDiffChunkSize : start+fcDiffChunkSize]
	}
	return &firecracker.UFFDReadyChunk{Data: buf}
}}

func withReadyPrefill(b *fcChunkPager) {
	b.prefetchBudget = fcReadyVMBytes
	b.ready = make(chan *firecracker.UFFDReadyChunk, fcReadyVMBytes/fcDiffChunkSize)
}

func (p *fcChunkPrefetch) borrowReady(e fcChunkEntry) *firecracker.UFFDReadyChunk {
	if len(p.ready) == cap(p.ready) {
		return nil
	}
	select {
	case fcReadySlots <- struct{}{}:
		c := fcReadyPool.Get().(*firecracker.UFFDReadyChunk)
		c.Offset, c.Data = e.guestOffset, c.Data[:e.rawLen]
		return c
	default:
		return nil
	}
}

// TryPopReady distinguishes temporary starvation from a drained producer.
func (p *fcChunkPrefetch) TryPopReady() (*firecracker.UFFDReadyChunk, bool) {
	if p.ready == nil {
		return nil, true
	}
	select {
	case c, ok := <-p.ready:
		return c, !ok
	default:
		return nil, false
	}
}

func (p *fcChunkPrefetch) ReleaseReady(c *firecracker.UFFDReadyChunk) {
	fcReadyPool.Put(c)
	<-fcReadySlots
}

func (p *fcChunkPrefetch) drainReady() {
	for {
		c, _ := p.TryPopReady()
		if c == nil {
			return
		}
		p.ReleaseReady(c)
	}
}

// CancelPrefill never joins on the poller. Close joins the producer before
// releasing descriptors; a racing final send is drained by the producer.
func (p *fcChunkPrefetch) CancelPrefill() {
	if p.stop != nil {
		p.cancel.Do(func() { close(p.stop) })
		p.drainReady()
	}
}

func (p *fcChunkPrefetch) beginDemand() time.Time {
	firecracker.AcquireUFFDDemand()
	p.demandInFlight.Add(1)
	return time.Now()
}

func (p *fcChunkPrefetch) recordDemand(off int64) {
	if p.recorder != nil {
		p.recorder.Record(off)
	}
}

func (p *fcChunkPrefetch) endDemand() {
	p.demandInFlight.Add(-1)
	firecracker.ReleaseUFFDDemand()
}

// The global gate brackets the per-pager counter. Its idle transition
// therefore wakes local and sibling speculative readers together.
func (p *fcChunkPrefetch) waitIdle() bool {
	for firecracker.WaitUFFDDemandIdle(p.stop) {
		if p.demandInFlight.Load() == 0 {
			return true
		}
	}
	return false
}

func (b *fcChunkPager) sealStartup() {
	if s, ok := b.base.(fcUFFDStartupSealer); ok {
		s.sealStartup()
	}
}

func (b *fcChunkPager) start() {
	if b.shared == nil {
		b.prefetchBudget = min(b.prefetchBudget, b.maxCacheBytes)
		if b.maxCacheBytes > 0 {
			b.cache = make(map[fcChunkRef]*list.Element)
		}
	} else if b.ready == nil {
		b.prefetchBudget = int(min(int64(b.prefetchBudget), b.shared.maxBytes))
	}
	if b.prefetchBudget > 0 {
		for i := range b.layers {
			if len(b.layers[i].entries) != 0 {
				b.hot = fcHotChunks(b.hot, b.Size())
				b.stop = make(chan struct{})
				b.wg.Go(b.prefetch)
				return
			}
		}
	}
	b.hot = nil
	b.ready = nil
}

func (b *fcChunkPager) prefetch() {
	if b.ready != nil {
		defer func() {
			close(b.ready)
			select {
			case <-b.stop:
				b.drainReady()
			default:
			}
		}()
	}
	left := b.prefetchBudget
	var hinted map[fcChunkRef]bool
	visit := func(ref fcChunkRef) bool {
		if !b.waitIdle() {
			return false
		}
		e := b.layers[ref.layer].entries[ref.index]
		if e.kind == fcChunkKindZero || hinted[ref] {
			return true
		}
		if ref.layer != 0 {
			// Never offer a lower chunk that would overwrite even one
			// newer page, including an explicit zero override.
			source, n := b.resolve(e.guestOffset, int64(e.rawLen))
			if source != ref || n != int64(e.rawLen) {
				return true
			}
		}
		if int(e.rawLen) > left {
			return false
		}
		var c *firecracker.UFFDReadyChunk
		var dst []byte
		if b.ready != nil {
			if e.rawLen > fcDiffChunkSize {
				return true // larger external frames are demand-only
			}
			c = b.borrowReady(e)
			if c == nil {
				return false // no speculative reads beyond either cap
			}
			dst = c.Data
		} else if e.kind == fcChunkKindRaw {
			return true // no decoded-cache benefit
		}
		_, err := b.readChunk(ref, dst, e.guestOffset, false, true)
		if c != nil {
			if err != nil || !b.waitIdle() {
				b.ReleaseReady(c)
				return false
			}
			select {
			case b.ready <- c:
				if e.kind == fcChunkKindRaw {
					b.stats.prefetched.Add(1)
				}
			default:
				b.ReleaseReady(c)
			}
		}
		if err != nil {
			return false // Demand must verify a failed chunk for itself.
		}
		left -= int(e.rawLen)
		return left > 0
	}
	if len(b.hot) != 0 {
		hinted = make(map[fcChunkRef]bool)
		for _, idx := range b.hot {
			off := int64(idx) * fcDiffChunkSize
			for l := range b.layers {
				entries := b.layers[l].entries
				i := sort.Search(len(entries), func(i int) bool { return entries[i].end() > off })
				for ; i < len(entries) && entries[i].guestOffset < off+fcDiffChunkSize; i++ {
					ref := fcChunkRef{l, i}
					if !visit(ref) {
						return
					}
					hinted[ref] = true
				}
			}
		}
	}
	for l, layer := range b.layers {
		if layer.physical != nil {
			for _, i := range layer.physical {
				if !visit(fcChunkRef{l, int(i)}) {
					return
				}
			}
		} else {
			for i := range layer.entries {
				if !visit(fcChunkRef{l, i}) {
					return
				}
			}
		}
	}
}
