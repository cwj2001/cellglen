//go:build linux

package worker

import (
	"container/list"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fcMaxHotChunkHints      = 256
	fcUFFDMaxPrefetchBudget = 16 << 20
	fcHotChunkRounds        = 3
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

// MergeHotChunkHints takes sealed rounds oldest first. A chunk's most recent
// appearance determines rank, with ties broken by first fault in that round.
// After three wakes without a fault only the static template can retain it.
func MergeHotChunkHints(template []uint64, rounds ...[]uint64) []uint64 {
	var order fcHotOrder
	for i := len(rounds) - 1; i >= max(0, len(rounds)-fcHotChunkRounds); i-- {
		for _, idx := range rounds[i] {
			order.add(idx, fcMaxHotChunkHints)
		}
	}
	for _, idx := range template {
		order.add(idx, fcMaxHotChunkHints)
	}
	return order.chunks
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
	idle           chan struct{}
	stop           chan struct{}
	wg             sync.WaitGroup
}

func (p *fcChunkPrefetch) beginDemand() time.Time {
	p.demandInFlight.Add(1)
	return time.Now()
}

func (p *fcChunkPrefetch) recordDemand(off int64) {
	if p.recorder != nil {
		p.recorder.Record(off)
	}
}

func (p *fcChunkPrefetch) endDemand() {
	if p.demandInFlight.Add(-1) == 0 && p.idle != nil {
		select {
		case p.idle <- struct{}{}:
		default:
		}
	}
}

// The buffered notification closes the load-to-select race. A stale signal
// is harmless: only the counter, never the signal, authorizes another read.
func (p *fcChunkPrefetch) waitIdle() bool {
	for {
		select {
		case <-p.stop:
			return false
		default:
		}
		if p.demandInFlight.Load() == 0 {
			return true
		}
		select {
		case <-p.stop:
			return false
		case <-p.idle:
		}
	}
}

func (b *fcChunkPager) start() {
	if b.shared == nil {
		b.prefetchBudget = min(b.prefetchBudget, b.maxCacheBytes)
		if b.maxCacheBytes > 0 {
			b.cache = make(map[fcChunkRef]*list.Element)
		}
	} else {
		b.prefetchBudget = int(min(int64(b.prefetchBudget), b.shared.maxBytes))
	}
	if b.prefetchBudget > 0 {
		for i := range b.layers {
			if len(b.layers[i].entries) != 0 {
				b.hot = fcHotChunks(b.hot, b.Size())
				b.stop = make(chan struct{})
				b.idle = make(chan struct{}, 1)
				b.wg.Go(b.prefetch)
				return
			}
		}
	}
	b.hot = nil
}

// A lower chunk is worth loading only if at least one byte survives the
// newer layers. In particular never speculate through a full zero override.
func (b *fcChunkPager) visible(ref fcChunkRef, e fcChunkEntry) bool {
	if ref.layer == 0 {
		return true
	}
	for off := e.guestOffset; off < e.end(); {
		source, n := b.resolve(off, e.end()-off)
		if source == ref {
			return true
		}
		off += n
	}
	return false
}

func (b *fcChunkPager) prefetch() {
	left := b.prefetchBudget
	var hinted map[fcChunkRef]bool
	visit := func(ref fcChunkRef) bool {
		if !b.waitIdle() {
			return false
		}
		e := b.layers[ref.layer].entries[ref.index]
		if e.kind == fcChunkKindZero || hinted[ref] || !b.visible(ref, e) {
			return true
		}
		if int(e.rawLen) > left {
			return false
		}
		if _, err := b.readChunk(ref, nil, e.guestOffset, false); err != nil {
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
