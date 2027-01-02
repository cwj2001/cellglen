//go:build linux

package firecracker

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type uffdReadyTestBacking struct {
	UFFDBacking
	queue     chan *UFFDReadyChunk
	released  chan *UFFDReadyChunk
	cancelled chan struct{}
}

func (b *uffdReadyTestBacking) TryPopReady() (*UFFDReadyChunk, bool) {
	select {
	case c, ok := <-b.queue:
		return c, !ok
	default:
		return nil, false
	}
}

func (b *uffdReadyTestBacking) ReleaseReady(c *UFFDReadyChunk) { b.released <- c }
func (b *uffdReadyTestBacking) CancelPrefill()                 { close(b.cancelled) }

func TestUFFDReadyPrefillHandoff(t *testing.T) {
	page := int64(os.Getpagesize())
	slab := (&uffdSession{UFFDHandler: new(UFFDHandler)}).buffer(6 * page)
	for i := range slab {
		slab[i] = byte(int64(i)/page + 1)
	}
	clear(slab[page : 2*page])
	for _, stop := range []string{"seal", "unmap", "shutdown", "drained"} {
		t.Run(stop, func(t *testing.T) {
			b := &uffdReadyTestBacking{
				UFFDBacking: uffdOpen(t, uffdFile(t, 6, map[int]byte{5: 6})),
				queue:       make(chan *UFFDReadyChunk, 1), released: make(chan *UFFDReadyChunk, 2), cancelled: make(chan struct{}),
			}
			probe := &uffdPrefillProbe{entered: make(chan uffdCall), result: make(chan uffdResult), stop: make(chan struct{})}
			h, err := StartUFFDHandler(filepath.Join(t.TempDir(), "ready.sock"), b, UFFDOptions{PrefillMaxBytes: -1}, withUFFDOps(probe))
			uffdMust(t, err)
			defer h.Close()
			defer close(probe.stop)
			peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(len(slab))})
			defer unix.Close(peer)
			expect := func(first, count int64) {
				t.Helper()
				select {
				case c := <-probe.entered:
					if c.addr != uffdTestAddr+uint64(first*page) || !bytes.Equal(c.data, slab[first*page:(first+count)*page]) {
						t.Fatalf("unexpected COPY %#x+%d, want %d+%d pages", c.addr, c.length, first, count)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("poller stalled")
				}
			}
			// An empty, open ring must not delay demand. A removed page and
			// this resident page also split the subsequent speculative run.
			uffdSendEvents(t, peer, uffdMsg{event: UFFD_EVENT_REMOVE, arg: [3]uint64{uffdTestAddr + uint64(3*page), uffdTestAddr + uint64(4*page)}}, uffdFault(5))
			expect(5, 1)
			chunk := &UFFDReadyChunk{Data: slab}
			b.queue <- chunk
			close(b.queue)
			probe.result <- uffdResult{count: page}
			expect(0, 1) // second page is all zero
			probe.result <- uffdResult{count: page}
			expect(2, 1)
			select {
			case <-b.released:
				t.Fatal("released source during COPY")
			default:
			}
			switch stop {
			case "seal":
				h.SealPrefill()
			case "unmap":
				uffdSendEvents(t, peer, uffdMsg{event: UFFD_EVENT_UNMAP, arg: [3]uint64{uffdTestAddr + uint64(4*page), uffdTestAddr + uint64(5*page)}})
			case "shutdown":
				uffdMust(t, unix.Shutdown(peer, unix.SHUT_WR))
			}
			probe.result <- uffdResult{count: page}
			if stop == "drained" {
				expect(4, 1)
				probe.result <- uffdResult{count: page}
			}
			uffdWait(t, b.cancelled)
			uffdMust(t, h.Close())
			if len(b.released) != 1 || <-b.released != chunk {
				t.Fatal("lost or double-released ready buffer")
			}
			want := uint64(2)
			if stop == "drained" {
				want++
			}
			if stats := h.Stats(); stats.PrefillPages != want || stats.PrefillIoctls != want || stats.Faults != 1 || stats.Errors != 0 {
				t.Fatalf("wrong demand/prefill accounting: %+v", stats)
			}
		})
	}
}

func TestUFFDPrefillLaterPageExists(t *testing.T) {
	page := int64(os.Getpagesize())
	for _, confirmed := range []int64{0, 1} {
		// The last page already exists. A multi-page EEXIST cannot tell
		// us that the first page after the confirmed prefix is present.
		p := &uffdPoller{prefilling: make(map[*uffdSession]struct{})}
		regions, err := uffdRegions([]UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr, Size: uint64(4 * page)}}, 4*page)
		uffdMust(t, err)
		ops := &uffdRecorder{checkedFD: true, results: []uffdResult{{confirmed * page, unix.EEXIST}}}
		h := &UFFDHandler{poller: p, regions: regions, ops: ops, prefetch: int(page)}
		b := &HotSetUFFDBacking{SparseFileUFFDBacking: uffdOpen(t, uffdFile(t, 4, map[int]byte{0: 1, 1: 2, 2: 3, 3: 4})), Hot: new(TemplateHotSet)}
		defer b.Close()
		l := &uffdSession{UFFDHandler: h, backing: b, options: UFFDOptions{PrefillMaxBytes: -1}}
		slab := l.buffer(4 * page)
		for i := range slab {
			slab[i] = 0x57
		}
		b.Hot.PublishProfile(map[uint64][]byte{0: slab}, slab, []UFFDHotSpan{{Length: 4 * page}})
		l.startPrefill()
		_, err = l.prefillTurn()
		uffdMust(t, err)
		if regions[0].loaded[0] != (1<<confirmed)-1 || h.Stats().PrefillPages != uint64(confirmed) || len(ops.calls) != 1 {
			t.Fatalf("invented progress after %d pages: bitmap=%b stats=%+v", confirmed, regions[0].loaded[0], h.Stats())
		}
		// Demand for the missing page must still COPY, not WAKE.
		addr := uffdTestAddr + uint64(confirmed*page)
		uffdMust(t, l.fault(addr, false))
		if len(ops.calls) != 2 || ops.calls[1].kind != "copy" || ops.calls[1].addr != addr || ops.calls[1].length != uint64(page) {
			t.Fatal("demand skipped a missing page after speculative conflict")
		}
	}
}

func TestUFFDSealPrefillDuringSiblingRetry(t *testing.T) {
	page := uint64(os.Getpagesize())
	mem := uffdFile(t, 1, nil)
	ops := &uffdRetryOps{started: make(chan struct{})}
	busy := uffdStartTest(t, filepath.Join(t.TempDir(), "busy.sock"), uffdOpen(t, mem), withUFFDOps(ops))
	peer := uffdAttach(t, busy, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: page})
	defer unix.Close(peer)
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, ops.started)

	uffdNextID.Add(uint64(len(uffdPollerPool) - 1))
	b := &uffdReadyTestBacking{UFFDBacking: uffdOpen(t, mem), queue: make(chan *UFFDReadyChunk), cancelled: make(chan struct{})}
	h, err := StartUFFDHandler(filepath.Join(t.TempDir(), "sealed.sock"), b, UFFDOptions{PrefillMaxBytes: -1})
	uffdMust(t, err)
	defer h.Close()
	if h.poller != busy.poller {
		t.Fatal("different shards")
	}
	sibling := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: page})
	defer unix.Close(sibling)
	AcquireUFFDDemand()
	defer ReleaseUFFDDemand()
	h.SealPrefill()
	uffdWait(t, b.cancelled)
	if h.Stats().PrefillIoctls != 0 || busy.Stats().ZeroIoctls == 0 {
		t.Fatal("seal depended on speculative service")
	}
}

func TestUFFDHotProfileOverflowKeepsReactiveReads(t *testing.T) {
	const page = 4096
	slab := bytes.Repeat([]byte{0x51}, UFFDHotChunkSize)
	b := uffdHotBacking(t, slab, 1)
	defer b.Close()
	// The last page-aligned start in int64 cannot represent its end.
	span := UFFDHotSpan{Offset: math.MaxInt64 - page + 1, Length: page}
	b.Hot.PublishProfile(b.hotChunks(), slab, []UFFDHotSpan{{Length: page}, span})
	if p := b.Hot.profile.Load(); p.prefillBytes != 0 || p.prefillSpans != nil || p.slab != nil {
		t.Fatal("overflowing interval retained a partial prefill plan")
	}
	var dst [page]byte
	if ok, err := b.TryReadAt(dst[:], 0); !ok || err != nil || !bytes.Equal(dst[:], slab[:page]) {
		t.Fatalf("invalid prefill discarded reactive data: hit=%t err=%v", ok, err)
	}
	// Exercise the cumulative limit without constructing trillions of spans.
	span.Offset -= page
	if !span.valid(page, math.MaxInt64-page) || span.valid(page, math.MaxInt64-page+1) {
		t.Fatal("prefill byte count does not respect the int64 boundary")
	}
}

func TestUFFDPrefillStopsAtFractionalBudget(t *testing.T) {
	page := int64(os.Getpagesize())
	for _, budget := range []int64{page - 1, page + 1} {
		p := &uffdPoller{prefilling: make(map[*uffdSession]struct{})}
		regions, err := uffdRegions([]UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr, Size: uint64(3 * page)}}, 3*page)
		uffdMust(t, err)
		ops := &uffdRecorder{checkedFD: true}
		h := &UFFDHandler{poller: p, regions: regions, ops: ops}
		b := &HotSetUFFDBacking{Hot: new(TemplateHotSet)}
		l := &uffdSession{UFFDHandler: h, backing: b, options: UFFDOptions{PrefillMaxBytes: budget}}
		b.Hot.PublishProfile(nil, l.buffer(page), []UFFDHotSpan{
			{Length: page}, {Offset: page, Length: page}, {Offset: 2 * page, Length: page},
		})
		l.startPrefill()
		_, err = l.prefillTurn()
		uffdMust(t, err)
		if l.prefill.profile != nil || len(p.prefilling) != 0 || int64(len(ops.calls)) != budget/page || l.prefill.copied != budget/page*page {
			t.Fatalf("budget %d retained a partial page or copied the wrong prefix: %d bytes, %d calls", budget, l.prefill.copied, len(ops.calls))
		}
	}
}

func TestUFFDPrefillDemandIdleBroadcast(t *testing.T) {
	// Park real epoll descriptors without a timeout-driven retry. A concurrent
	// event on one shard must not consume the other shard's idle notification.
	var pollers [2]uffdPoller
	for i := range pollers {
		p := &pollers[i]
		uffdMust(t, p.start())
		defer p.stop()
	}
	AcquireUFFDDemand()
	var waits [2]chan error
	for i := range pollers {
		waits[i] = make(chan error, 1)
		go func() {
			var events [1]unix.EpollEvent
			for {
				n, err := pollers[i].waitPrefill(events[:], 3000)
				if err == unix.EINTR {
					continue
				}
				if err == nil && (n != 1 || events[0].Events&unix.EPOLLIN == 0) {
					err = os.ErrDeadlineExceeded
				}
				waits[i] <- err
				return
			}
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		uffdDemand.mu.Lock()
		_, first := uffdDemand.parked[&pollers[0]]
		_, second := uffdDemand.parked[&pollers[1]]
		uffdDemand.mu.Unlock()
		if first && second || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	pollers[0].signal()
	firstErr := <-waits[0]
	ReleaseUFFDDemand()
	secondErr := <-waits[1]
	uffdMust(t, firstErr)
	uffdMust(t, secondErr)
	var buf [8]byte
	_, err := unix.Read(pollers[0].wakeFD, buf[:])
	uffdMust(t, err)
	if binary.NativeEndian.Uint64(buf[:]) != 1 {
		t.Fatal("idle broadcast signaled a shard that had already left epoll")
	}
}

// Halt only at the ioctl boundary. The real poller receives socket events,
// processes completions and owns all page state throughout these tests.
type uffdPrefillProbe struct {
	uffdRecorder
	entered chan uffdCall
	result  chan uffdResult
	stop    chan struct{}
}

func (p *uffdPrefillProbe) copy(fd int, addr uint64, data []byte) (int64, error) {
	if _, err := p.uffdRecorder.copy(fd, addr, data); err != nil {
		return 0, err
	}
	select {
	case p.entered <- p.calls[len(p.calls)-1]:
	case <-p.stop:
		return 0, unix.EBADF
	}
	select {
	case result := <-p.result:
		return result.count, result.err
	case <-p.stop:
		return 0, unix.EBADF
	}
}

func TestUFFDBulkPrefillPreemptedByDemandAndRemove(t *testing.T) {
	for _, stop := range []string{"seal", "unmap"} {
		t.Run(stop, func(t *testing.T) {
			page := os.Getpagesize()
			slab := (&uffdSession{UFFDHandler: new(UFFDHandler)}).buffer(int64(16 * page))
			for i := range slab {
				slab[i] = byte(i/page + 1)
			}
			b := uffdHotBacking(t, slab, len(slab)/UFFDHotChunkSize)
			var spans []UFFDHotSpan
			for i := 0; i < 12; i += 4 {
				spans = append(spans, UFFDHotSpan{Offset: int64(i * page), Length: int64(4 * page), SlabAt: i * page})
			}
			b.Hot.PublishProfile(b.hotChunks(), slab, spans)
			probe := &uffdPrefillProbe{entered: make(chan uffdCall), result: make(chan uffdResult), stop: make(chan struct{})}
			AcquireUFFDDemand()
			held := true
			defer func() {
				if held {
					ReleaseUFFDDemand()
				}
			}()
			h, err := StartUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), b, UFFDOptions{PrefillMaxBytes: -1}, withUFFDOps(probe), WithUFFDPrefetchBytes(page))
			uffdMust(t, err)
			defer h.Close()
			defer close(probe.stop)
			peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(len(slab))})
			defer unix.Close(peer)
			expect := func(start, pages int) {
				t.Helper()
				select {
				case call := <-probe.entered:
					if call.addr != uffdTestAddr+uint64(start*page) || !bytes.Equal(call.data, slab[start*page:(start+pages)*page]) {
						t.Fatalf("COPY at %#x+%d, want page %d+%d with original data", call.addr, call.length, start, pages)
					}
				case <-h.Done():
					t.Fatalf("premature shutdown: %v", h.Err())
				case <-time.After(3 * time.Second):
					t.Fatalf("stalled before COPY page %d: %+v", start, h.Stats())
				}
			}
			invalidate := func(event byte, first, end int) uffdMsg {
				return uffdMsg{event: event, arg: [3]uint64{uffdTestAddr + uint64(first*page), uffdTestAddr + uint64(end*page)}}
			}
			ok := uffdResult{count: int64(page)}
			uffdSendEvents(t, peer, uffdFault(12))
			expect(12, 1) // sibling demand excludes prefill, not this demand
			probe.result <- ok
			ReleaseUFFDDemand()
			held = false
			expect(0, 4)
			uffdSendEvents(t, peer, invalidate(UFFD_EVENT_REMOVE, 2, 3), uffdFault(5), uffdFault(2))
			probe.result <- uffdResult{int64(page), unix.EAGAIN}
			expect(5, 1)
			probe.result <- ok
			expect(1, 1) // the removed middle page splits the retry
			probe.result <- uffdResult{0, unix.EEXIST}
			expect(3, 1)
			probe.result <- ok
			expect(4, 1) // page 5 was already served on demand
			if stop == "seal" {
				h.SealPrefill()
			} else {
				uffdSendEvents(t, peer, invalidate(UFFD_EVENT_UNMAP, 6, 8))
			}
			uffdSendEvents(t, peer, uffdFault(1), uffdFault(9))
			probe.result <- ok
			expect(9, 1)
			probe.result <- ok
			uffdMust(t, unix.Shutdown(peer, unix.SHUT_WR))
			uffdWait(t, h.Done())
			uffdMust(t, h.Err())
			uffdExpectCalls(t, probe.calls, "copy:12+1", "copy:0+4", "copy:5+1", "zero:2+1", "copy:1+1", "wake:1+1", "copy:3+1", "copy:4+1", "wake:1+1", "copy:9+1")
			if s := h.Stats(); s.Faults != 5 || s.PrefillIoctls != 4 || s.PrefillPages != 3 || s.EExistCount != 1 || s.Errors != 0 {
				t.Fatalf("wrong prefill accounting: %+v", s)
			}
		})
	}
}

func TestUFFDPrefillBudgetAcrossMappingsAndEviction(t *testing.T) {
	page := int64(os.Getpagesize())
	slab := (&uffdSession{UFFDHandler: new(UFFDHandler)}).buffer(4 * page)
	for i := range slab {
		slab[i] = byte(i/int(page) + 1)
	}
	b := uffdHotBacking(t, slab, 0)
	b.Hot.PublishProfile(nil, slab, []UFFDHotSpan{{Length: 4 * page}})
	ops := &uffdHotCopyProbe{started: make(chan struct{}), release: make(chan struct{})}
	h, err := StartUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), b, UFFDOptions{PrefillMaxBytes: 3*page + 1}, withUFFDOps(ops))
	uffdMust(t, err)
	defer h.Close()
	defer close(ops.release)
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Offset: uint64(2 * page), Size: uint64(2 * page)},
		UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr + uint64(4*page), Size: uint64(2 * page)})
	defer unix.Close(peer)
	uffdWait(t, ops.started)
	b.Hot.Publish(nil)
	if b.Hot.profile.Load() != nil {
		t.Fatal("eviction retained the startup profile")
	}
	ops.release <- struct{}{}
	deadline := time.Now().Add(3 * time.Second)
	for h.Stats().PrefillPages < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	uffdMust(t, h.Close())
	uffdExpectCalls(t, ops.calls, "copy:4+2", "copy:0+1")
	base := uintptr(unsafe.Pointer(unsafe.SliceData(slab)))
	if ops.sources[0] != base || ops.sources[1] != base+uintptr(2*page) || h.Stats().PrefillPages != 3 {
		t.Fatalf("profile slab not used directly within budget: %+v", h.Stats())
	}
}
