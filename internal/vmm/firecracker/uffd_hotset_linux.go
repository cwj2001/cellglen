//go:build linux

package firecracker

import (
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const (
	UFFDHotChunkSize            = 64 << 10
	UFFDDefaultPrefillMaxBytes  = 8 << 20
	UFFDMaxPrefillBatchBytes    = 256 << 10
	UFFDPrefillCoalesceGapBytes = 16 << 10
	uffdDefaultPrefetch         = 64 << 10
	uffdHotPrefetch             = uffdDefaultPrefetch
)

// Only local demand participates. Allocate a broadcast channel lazily: a
// foreground read with no speculative waiters needs no channel allocation.
var uffdDemand struct {
	active atomic.Int32
	mu     sync.Mutex
	idle   chan struct{}
	parked map[*uffdPoller]struct{} // only while blocked in epoll for local demand
}

func AcquireUFFDDemand() { uffdDemand.active.Add(1) }

func ReleaseUFFDDemand() {
	if uffdDemand.active.Add(-1) == 0 {
		uffdDemand.mu.Lock()
		if uffdDemand.idle != nil {
			close(uffdDemand.idle)
			uffdDemand.idle = nil
		}
		for p := range uffdDemand.parked {
			p.signal()
			delete(uffdDemand.parked, p)
		}
		uffdDemand.mu.Unlock()
	}
}

func UFFDDemandActive() bool { return uffdDemand.active.Load() != 0 }

// WaitUFFDDemandIdle returns false on cancellation, even when already idle.
func WaitUFFDDemandIdle(stop <-chan struct{}) bool {
	for {
		select {
		case <-stop:
			return false
		default:
		}
		if !UFFDDemandActive() {
			return true
		}
		uffdDemand.mu.Lock()
		if !UFFDDemandActive() {
			uffdDemand.mu.Unlock()
			continue
		}
		if uffdDemand.idle == nil {
			uffdDemand.idle = make(chan struct{})
		}
		idle := uffdDemand.idle
		uffdDemand.mu.Unlock()
		select {
		case <-stop:
			return false
		case <-idle:
		}
	}
}

// waitPrefill sleeps on the existing eventfd until demand drains or another
// event takes priority. The poller owns the fd through this call: it removes
// itself under the broadcast lock before it can process any teardown.
func (p *uffdPoller) waitPrefill(events []unix.EpollEvent, ms int) (int, error) {
	uffdDemand.mu.Lock()
	if !UFFDDemandActive() {
		uffdDemand.mu.Unlock()
		return unix.EpollWait(p.epollFD, events, 0)
	}
	if uffdDemand.parked == nil {
		uffdDemand.parked = make(map[*uffdPoller]struct{})
	}
	uffdDemand.parked[p] = struct{}{}
	uffdDemand.mu.Unlock()

	n, err := unix.EpollWait(p.epollFD, events, ms)
	uffdDemand.mu.Lock()
	delete(uffdDemand.parked, p)
	uffdDemand.mu.Unlock()
	return n, err
}

// UFFDHotSpan maps a page-aligned interval of guest backing to the profile slab.
type UFFDHotSpan struct {
	Offset int64
	Length int64
	SlabAt int
}

func (span UFFDHotSpan) valid(slabSize, prefillBytes int64) bool {
	return validUFFDWindow(slabSize, int64(span.SlabAt), span.Length, 4096) &&
		span.Length <= UFFDMaxPrefillBatchBytes && span.Offset >= 0 && span.Offset%4096 == 0 &&
		span.Offset <= math.MaxInt64-span.Length && prefillBytes <= math.MaxInt64-span.Length
}

type uffdHotProfile struct {
	chunks       uffdHotChunks
	slab         []byte
	prefillSpans []UFFDHotSpan
	prefillBytes int64
}

// TemplateHotSet publishes reactive and startup data as one immutable view.
// A running copy or prefill window may pin the old view across eviction.
type TemplateHotSet struct {
	profile atomic.Pointer[uffdHotProfile]
}

// Publish transfers ownership of complete UFFDHotChunkSize windows (the last
// one may end at EOF), keyed by chunk number. A nil table evicts the set.
func (s *TemplateHotSet) Publish(chunks map[uint64][]byte) {
	s.PublishProfile(chunks, nil, nil)
}

// PublishProfile takes ownership of the chunks, aligned slab and fault order.
// An unusable speculative profile must not invalidate reactive reads.
func (s *TemplateHotSet) PublishProfile(chunks map[uint64][]byte, slab []byte, spans []UFFDHotSpan) {
	if chunks == nil && len(spans) == 0 {
		s.profile.Store(nil)
		return
	}
	p := &uffdHotProfile{chunks: chunks, slab: slab, prefillSpans: spans}
	for _, span := range spans {
		if !span.valid(int64(len(slab)), p.prefillBytes) {
			p.slab, p.prefillSpans, p.prefillBytes = nil, nil, 0
			break
		}
		p.prefillBytes += span.Length
	}
	s.profile.Store(p)
}

type uffdHotChunks map[uint64][]byte

// window returns a view if one immutable chunk covers the read. Multiple
// chunks can cover it too, but the caller must assemble them in scratch.
func (c uffdHotChunks) window(off, n int64) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	chunk := c[uint64(off/UFFDHotChunkSize)]
	start := off % UFFDHotChunkSize
	if start >= int64(len(chunk)) {
		return nil, false
	}
	if n <= int64(len(chunk))-start {
		return chunk[start : start+n : start+n], true
	}
	for n > int64(len(chunk))-start {
		if len(chunk) != UFFDHotChunkSize {
			return nil, false
		}
		next := (off/UFFDHotChunkSize + 1) * UFFDHotChunkSize
		n -= next - off
		off, start = next, 0
		chunk = c[uint64(off/UFFDHotChunkSize)]
	}
	return nil, true
}

func (c uffdHotChunks) copyAt(dst []byte, off int64) {
	for len(dst) != 0 {
		chunk := c[uint64(off/UFFDHotChunkSize)]
		n := copy(dst, chunk[off%UFFDHotChunkSize:])
		off, dst = off+int64(n), dst[n:]
	}
}

// HotSetUFFDBacking borrows the hot set and owns the pinned sparse backing.
// Only proven RAM hits run inline; cold windows go to a read worker.
type HotSetUFFDBacking struct {
	*SparseFileUFFDBacking
	Hot *TemplateHotSet
}

func (b *HotSetUFFDBacking) PlanBatch(off, n, page int64) (int64, bool, error) {
	n, zero, err := b.SparseFileUFFDBacking.PlanBatch(off, n, page)
	if err != nil || zero {
		return n, zero, err
	}
	// Hot and cold data faults have the same window. Look up chunks only at copy time.
	return min(n, max(page, uffdHotPrefetch/page*page)), false, nil
}

func (b *HotSetUFFDBacking) hotChunks() uffdHotChunks {
	if b.Hot != nil {
		if profile := b.Hot.profile.Load(); profile != nil {
			return profile.chunks
		}
	}
	return nil
}

func (b *HotSetUFFDBacking) TryReadAt(dst []byte, off int64) (bool, error) {
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return false, io.ErrUnexpectedEOF
	}
	if len(dst) == 0 {
		return true, nil
	}
	chunks := b.hotChunks()
	view, ok := chunks.window(off, int64(len(dst)))
	if !ok {
		return false, nil
	}
	if view != nil {
		copy(dst, view)
	} else {
		chunks.copyAt(dst, off)
	}
	return true, nil
}

func (b *HotSetUFFDBacking) ReadAt(dst []byte, off int64) error {
	ok, err := b.TryReadAt(dst, off)
	if ok || err != nil {
		return err
	}
	return b.SparseFileUFFDBacking.ReadAt(dst, off)
}

// UFFDReadyChunk holds page-aligned, verified guest data until ReleaseReady.
type UFFDReadyChunk struct {
	Offset int64
	Data   []byte
}

// UFFDReadySource transfers ownership without I/O or waiting. A nil chunk
// with done=false means try again later. CancelPrefill stops publication;
// backing.Close joins the producer off the poller.
type UFFDReadySource interface {
	TryPopReady() (chunk *UFFDReadyChunk, done bool)
	ReleaseReady(*UFFDReadyChunk)
	CancelPrefill()
}

// Except for sealed, the cursor and the region bitmaps belong to run.
type uffdPrefillState struct {
	profile  *uffdHotProfile
	source   UFFDReadySource
	chunk    *UFFDReadyChunk
	spanIdx  int
	spanDone int64
	copied   int64
	budget   int64
	sealed   atomic.Bool
}

// SealPrefill ends speculative copies without stopping demand service.
func (h *UFFDHandler) SealPrefill() {
	p := h.poller
	p.mu.Lock()
	if l := p.sessions[h.id]; l != nil && l.options.PrefillMaxBytes != 0 {
		if !l.prefill.sealed.Swap(true) {
			p.sealPending = true
			p.signal()
		}
	}
	p.mu.Unlock()
}

func (l *uffdSession) startPrefill() {
	budget := l.options.PrefillMaxBytes
	if budget == 0 || l.prefill.sealed.Load() {
		if source, ok := l.backing.(UFFDReadySource); ok {
			source.CancelPrefill()
		}
		return
	}
	if budget < 0 {
		budget = UFFDDefaultPrefillMaxBytes
	}
	switch b := l.backing.(type) {
	case *HotSetUFFDBacking:
		if b.Hot == nil {
			return
		}
		profile := b.Hot.profile.Load()
		if profile == nil || profile.prefillBytes == 0 {
			return
		}
		l.prefill.profile = profile
		budget = min(budget, profile.prefillBytes)
	case UFFDReadySource:
		l.prefill.source = b
	default:
		return
	}
	l.prefill.budget = budget
	l.poller.prefilling[l] = struct{}{}
}

func (l *uffdSession) stopPrefill() {
	delete(l.poller.prefilling, l)
	s := &l.prefill
	s.profile = nil
	if s.source != nil {
		if s.chunk != nil {
			s.source.ReleaseReady(s.chunk)
			s.chunk = nil
		}
		s.source.CancelPrefill()
		s.source = nil
	}
}

// prefillTurn issues at most one COPY before returning to epoll. Never
// borrow the demand scratch buffer or retry cursor for speculative data.
func (l *uffdSession) prefillTurn() (yield bool, err error) {
	s := &l.prefill
	var span UFFDHotSpan
	var slab []byte
	if s.source != nil {
		if s.chunk == nil {
			if s.sealed.Load() || l.closing.Load() || UFFDDemandActive() {
				return false, nil
			}
			chunk, done := s.source.TryPopReady()
			if chunk == nil {
				if done {
					l.stopPrefill()
				}
				return false, nil
			}
			s.chunk = chunk
		}
		slab = s.chunk.Data
		span = UFFDHotSpan{Offset: s.chunk.Offset, Length: int64(len(slab))}
	} else {
		slab = s.profile.slab
		span = s.profile.prefillSpans[s.spanIdx]
	}
	off := uint64(span.Offset + s.spanDone)
	var r *uffdRegion
	for i := range l.regions {
		candidate := &l.regions[i]
		if off >= candidate.offset && off-candidate.offset < candidate.end-candidate.base {
			r = candidate
			break
		}
	}
	// A fractional final page cannot be copied. Drop the pinned profile
	// now, rather than spending one epoll turn per remaining span.
	if r != nil && s.budget-s.copied < int64(r.pageSize) {
		l.stopPrefill()
		return false, nil
	}
	defer func() {
		if s.spanDone == span.Length {
			if s.chunk != nil {
				s.source.ReleaseReady(s.chunk)
				s.chunk = nil
			} else {
				s.spanIdx++
			}
			s.spanDone = 0
		}
		if s.profile != nil && s.spanIdx == len(s.profile.prefillSpans) || s.sealed.Load() || l.closing.Load() ||
			(r != nil && s.budget-s.copied < int64(r.pageSize)) {
			l.stopPrefill()
		}
	}()
	if r == nil || off%r.pageSize != 0 || r.pageSize > UFFDMaxPrefillBatchBytes {
		s.spanDone = span.Length
		return true, nil
	}
	page := int64(r.pageSize)
	addr := r.base + off - r.offset
	idx := (addr - r.base) / r.pageSize
	limit := min(span.Length-s.spanDone, s.budget-s.copied, int64(r.end-addr)) / page
	if limit == 0 {
		s.spanDone = span.Length
		return true, nil
	}
	// A removed or already resident page may split a span in the middle.
	for limit > 0 && (r.has(idx) || r.isRemoved(idx)) {
		idx++
		addr += r.pageSize
		s.spanDone += page
		limit--
	}
	if limit == 0 {
		return true, nil
	}
	n := int64(1)
	for n < limit && !r.has(idx+uint64(n)) && !r.isRemoved(idx+uint64(n)) {
		n++
	}
	at := int64(span.SlabAt) + s.spanDone
	data := slab[at : at+n*page]
	if s.chunk != nil {
		// Raw FCSDC1 entries can contain whole zero pages. Leave those
		// unmapped for demand ZEROPAGE instead of populating private RAM.
		length, zero := uffdPageRun(data, page)
		if zero {
			s.spanDone += length
			return true, nil
		}
		data = data[:length]
	}
	if s.sealed.Load() || l.closing.Load() || UFFDDemandActive() {
		return false, nil
	}
	l.stats.copyIoctls.Add(1)
	l.stats.prefillIoctls.Add(1)
	count, err := l.ops.copy(l.fd, addr, data)
	if count > 0 {
		if count > int64(len(data)) || count%page != 0 {
			return false, errors.New("invalid UFFD prefill progress")
		}
		pages := uint64(count / page)
		for i := idx; i < idx+pages; i++ {
			r.loaded[i/64] |= 1 << (i % 64)
		}
		l.stats.pagesCopied.Add(pages)
		l.stats.prefillPages.Add(pages)
		s.spanDone += count
		s.copied += count
		addr += uint64(count)
		idx += pages
	}
	switch err {
	case unix.EEXIST:
		l.stats.eexistCount.Add(1)
		if int64(len(data)) > page {
			// Any later page could have caused the conflict. Keep only
			// confirmed progress and let demand resolve the suffix.
			s.spanDone = span.Length
			return true, nil
		}
		if count < page {
			r.loaded[idx/64] |= 1 << (idx % 64)
			s.spanDone += page
			return true, l.wake(addr, r.pageSize)
		}
	case unix.EAGAIN, unix.EINTR:
		// Drain any queued balloon events before retrying the suffix.
		return count > 0, nil
	case unix.ESRCH, unix.EBADF:
		return false, errUFFDStopped
	default:
		if err != nil || count <= 0 {
			// An unsupported speculative copy must not fail a live VM.
			s.sealed.Store(true)
		}
	}
	return true, nil
}
