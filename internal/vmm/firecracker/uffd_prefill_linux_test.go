//go:build linux

package firecracker

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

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

func TestUFFDPrefillTurnDefersForLocalDemand(t *testing.T) {
	page := int64(os.Getpagesize())
	p := &uffdPoller{prefilling: make(map[*uffdSession]struct{})}
	regions, err := uffdRegions([]UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr, Size: uint64(page)}}, page)
	uffdMust(t, err)
	ops := &uffdRecorder{checkedFD: true}
	h := &UFFDHandler{poller: p, regions: regions, ops: ops}
	b := &HotSetUFFDBacking{Hot: new(TemplateHotSet)}
	l := &uffdSession{UFFDHandler: h, backing: b, options: UFFDOptions{PrefillMaxBytes: page}}
	b.Hot.PublishProfile(nil, l.buffer(page), []UFFDHotSpan{{Length: page}})
	l.startPrefill()

	p.localWorkersActive.Store(1)
	_, err = l.prefillTurn()
	uffdMust(t, err)
	if len(ops.calls) != 0 {
		t.Fatal("prefill copied while a local demand read was active")
	}

	p.localWorkersActive.Store(0)
	_, err = l.prefillTurn()
	uffdMust(t, err)
	uffdExpectCalls(t, ops.calls, "copy:0+1")
}

func TestUFFDPrefillDoesNotWaitForOtherShardDemand(t *testing.T) {
	page := os.Getpagesize()
	slab := bytes.Repeat([]byte{0x51}, page)
	b := &uffdHotReadGate{
		HotSetUFFDBacking: uffdHotBacking(t, slab, 0),
		started:           make(chan struct{}),
		release:           make(chan struct{}),
	}
	cold := uffdStartTest(t, filepath.Join(t.TempDir(), "cold.sock"), b, withUFFDOps(new(uffdRecorder)))
	defer close(b.release)
	mapping := UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(page)}
	coldPeer := uffdAttach(t, cold, mapping)
	defer unix.Close(coldPeer)
	uffdSendEvents(t, coldPeer, uffdFault(0))
	uffdWait(t, b.started)

	hot := uffdHotBacking(t, slab, 0)
	hot.Hot.PublishProfile(nil, slab, []UFFDHotSpan{{Length: int64(page)}})
	ops := &uffdHotCopyProbe{started: make(chan struct{}), release: make(chan struct{})}
	h, err := StartUFFDHandler(filepath.Join(t.TempDir(), "hot.sock"), hot, UFFDOptions{PrefillMaxBytes: -1}, withUFFDOps(ops))
	uffdMust(t, err)
	defer h.Close()
	defer close(ops.release)
	if h.poller == cold.poller {
		t.Fatal("test requires demand and prefill on different shards")
	}
	peer := uffdAttach(t, h, mapping)
	defer unix.Close(peer)
	uffdWait(t, ops.started)
	ops.release <- struct{}{}
	uffdMust(t, unix.Shutdown(peer, unix.SHUT_WR))
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	uffdExpectCalls(t, ops.calls, "copy:0+1")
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
			expect(0, 4)
			uffdSendEvents(t, peer, invalidate(UFFD_EVENT_REMOVE, 2, 3), uffdFault(5), uffdFault(2))
			probe.result <- uffdResult{int64(page), unix.EAGAIN}
			expect(5, 1)
			probe.result <- uffdResult{0, unix.EAGAIN}
			expect(5, 1) // The pending demand COPY must finish before prefill resumes.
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
			uffdExpectCalls(t, probe.calls, "copy:0+4", "copy:5+1", "copy:5+1", "zero:2+1", "copy:1+1", "wake:1+1", "copy:3+1", "copy:4+1", "wake:1+1", "copy:9+1")
			if s := h.Stats(); s.Faults != 4 || s.PrefillIoctls != 4 || s.PrefillPages != 3 || s.EExistCount != 1 || s.Errors != 0 {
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
