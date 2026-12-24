//go:build linux

package firecracker

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func uffdHotBacking(t *testing.T, data []byte, hot int) *HotSetUFFDBacking {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	uffdMust(t, os.WriteFile(path, data, 0600))
	chunks := make(map[uint64][]byte, hot)
	for i := range hot {
		chunks[uint64(i)] = data[i*UFFDHotChunkSize : (i+1)*UFFDHotChunkSize]
	}
	b := &HotSetUFFDBacking{SparseFileUFFDBacking: uffdOpen(t, path), Hot: new(TemplateHotSet)}
	b.Hot.Publish(chunks)
	return b
}

func TestUFFDHotBoundedCopy(t *testing.T) {
	const chunk = 64 << 10
	data := bytes.Repeat([]byte{0x63}, 6*chunk)
	for i := range 6 {
		data[i*chunk] = byte(i + 1)
	}
	p := uint64(os.Getpagesize())
	b := uffdHotBacking(t, data, 4)
	if n, zero, err := b.PlanBatch(int64(p), 4*chunk, int64(p)); err != nil || zero || n != chunk {
		t.Fatalf("unaligned hot prefix: %d zero=%t err=%v", n, zero, err)
	}
	calls, stats, err := uffdRun(t, b, nil, []uffdMsg{uffdFault(0), uffdFault(4 * chunk / p)}, nil)
	uffdMust(t, err)
	if len(calls) != 2 || stats.CopyIoctls != 2 || !bytes.Equal(calls[0].data, data[:chunk]) || !bytes.Equal(calls[1].data, data[4*chunk:5*chunk]) {
		t.Fatalf("want one 64 KiB copy per hot or cold fault: %+v", stats)
	}
}

func TestUFFDHotZeroAndRemoved(t *testing.T) {
	const chunk = 64 << 10
	p := uint64(os.Getpagesize())
	data := bytes.Repeat([]byte{0x53}, 4*chunk)
	clear(data[chunk : chunk+p]) // allocated, but must still take ZEROPAGE
	zero, removed := chunk/p, 3*chunk/p
	addr := uffdTestAddr + 3*chunk
	calls, stats, err := uffdRun(t, uffdHotBacking(t, data, 4), nil, []uffdMsg{
		{event: UFFD_EVENT_REMOVE, arg: [3]uint64{addr, addr + p}},
		uffdFault(0), uffdFault(zero), uffdFault(zero + 1), uffdFault(2*zero + 1), uffdFault(removed),
	}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, fmt.Sprintf("copy:0+%d", zero), fmt.Sprintf("zero:%d+1", zero),
		fmt.Sprintf("copy:%d+%d", zero+1, zero), fmt.Sprintf("copy:%d+%d", 2*zero+1, zero-1),
		fmt.Sprintf("zero:%d+1", removed))
	if stats.PagesZeroed != 2 || !bytes.Equal(calls[2].data, data[chunk+p:2*chunk+p]) || !bytes.Equal(calls[3].data, data[2*chunk+p:3*chunk]) {
		t.Fatalf("hot batch lost zero or discard boundary: %+v", stats)
	}
}

type uffdHotReadGate struct {
	*HotSetUFFDBacking
	started, release chan struct{}
}

func (b *uffdHotReadGate) ReadAt(dst []byte, off int64) error {
	close(b.started)
	<-b.release
	return b.HotSetUFFDBacking.ReadAt(dst, off)
}

func TestUFFDHotMissUsesReadWorker(t *testing.T) {
	const chunk = UFFDHotChunkSize
	page := uint64(os.Getpagesize())
	data := append(bytes.Repeat([]byte{0x31}, chunk), bytes.Repeat([]byte{0x42}, chunk)...)
	hot := uffdHotBacking(t, data, 1)
	buf := bytes.Repeat([]byte{0x19}, int(2*page))
	if ok, err := hot.TryReadAt(buf, int64(chunk)-int64(page)); ok || err != nil || !bytes.Equal(buf, bytes.Repeat([]byte{0x19}, len(buf))) {
		t.Fatalf("partial hit must defer the entire window: ok=%t err=%v", ok, err)
	}
	b := &uffdHotReadGate{hot, make(chan struct{}), make(chan struct{})}
	ops := &uffdRecorder{}
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "cold.sock"), b, withUFFDOps(ops))
	defer close(b.release)
	mapping := UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(b.Size())}
	peer := uffdAttach(t, h, mapping)
	defer unix.Close(peer)
	uffdSendEvents(t, peer, uffdFault(chunk/page))
	uffdWait(t, b.started)

	uffdNextID.Add(uint64(len(uffdPollerPool) - 1))
	siblingOps := &uffdRecorder{}
	sibling := uffdStartTest(t, filepath.Join(t.TempDir(), "hot.sock"), uffdHotBacking(t, data, 1), withUFFDOps(siblingOps))
	if sibling.poller != h.poller {
		t.Fatal("sibling assigned to a different poller")
	}
	siblingPeer := uffdAttach(t, sibling, mapping)
	uffdSendEvents(t, siblingPeer, uffdFault(0))
	uffdMust(t, unix.Close(siblingPeer))
	uffdWait(t, sibling.Done())
	uffdMust(t, sibling.Err())
	if len(siblingOps.calls) != 1 || !bytes.Equal(siblingOps.calls[0].data, data[:chunk]) {
		t.Fatal("hot sibling did not complete while cold read was blocked")
	}

	uffdMust(t, unix.Shutdown(peer, unix.SHUT_WR))
	b.release <- struct{}{}
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	if len(ops.calls) != 1 || !bytes.Equal(ops.calls[0].data, data[chunk:]) {
		t.Fatal("cold read did not resume with the complete backing window")
	}
}

type uffdHotCopyProbe struct {
	uffdRecorder
	sources          []uintptr
	started, release chan struct{}
}

func (o *uffdHotCopyProbe) copy(fd int, addr uint64, data []byte) (int64, error) {
	o.sources = append(o.sources, uintptr(unsafe.Pointer(unsafe.SliceData(data))))
	if len(o.sources) == 1 && o.started != nil {
		close(o.started)
		<-o.release
	}
	return o.uffdRecorder.copy(fd, addr, data)
}

func TestUFFDHotAlignedViewSurvivesEvictionAndRetry(t *testing.T) {
	const chunk = UFFDHotChunkSize
	page := os.Getpagesize()
	prefix := page
	if prefix >= chunk {
		prefix = 0 // retry the entire chunk on hosts with one page per chunk
	}
	hotData := (&uffdSession{UFFDHandler: new(UFFDHandler)}).buffer(chunk)
	for i := range hotData {
		hotData[i] = byte(i/page + 1)
	}
	want := bytes.Clone(hotData[prefix:])
	b := uffdHotBacking(t, hotData, 1)
	src := uintptr(unsafe.Pointer(unsafe.SliceData(hotData)))
	ops := &uffdHotCopyProbe{
		uffdRecorder: uffdRecorder{results: []uffdResult{{int64(prefix), unix.EAGAIN}}},
		started:      make(chan struct{}),
		release:      make(chan struct{}),
	}
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, withUFFDOps(ops))
	defer close(ops.release)
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: chunk})
	defer unix.Close(peer)
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, ops.started)
	b.Hot.Publish(nil)
	var buf [1]byte
	if ok, err := b.TryReadAt(buf[:], 0); ok || err != nil {
		t.Fatalf("new read still sees evicted bytes: %t, %v", ok, err)
	}
	uffdMust(t, unix.Shutdown(peer, unix.SHUT_WR))
	ops.release <- struct{}{}
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	if len(ops.sources) != 2 || ops.sources[0] != src || ops.sources[1] != src+uintptr(prefix) {
		t.Fatalf("COPY did not reuse the original hot view and its suffix: %x", ops.sources)
	}
	if len(ops.calls) != 2 || !bytes.Equal(ops.calls[1].data, want) {
		t.Fatal("COPY retry used the wrong evicted bytes")
	}
}

func TestUFFDHotUnalignedViewUsesAlignedScratch(t *testing.T) {
	const chunk = UFFDHotChunkSize
	data := (&uffdSession{UFFDHandler: new(UFFDHandler)}).buffer(chunk + 1)[1:]
	for i := range data {
		data[i] = 0x61
	}
	b := uffdHotBacking(t, data, 1)
	ops := &uffdHotCopyProbe{}
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, withUFFDOps(ops))
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: chunk})
	uffdSendEvents(t, peer, uffdFault(0))
	uffdMust(t, unix.Close(peer))
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	if len(ops.sources) != 1 || ops.sources[0]%uintptr(os.Getpagesize()) != 0 || !bytes.Equal(ops.calls[0].data, data) {
		t.Fatal("unaligned hot hit did not use aligned scratch")
	}
}

func TestUFFDHotHugePageFallback(t *testing.T) {
	const huge = 2 << 20
	data := make([]byte, 2*huge)
	data[0], data[huge-1] = 21, 39
	mappings := []UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr, Size: 2 * huge, PageSize: huge}}
	calls, _, err := uffdRun(t, uffdHotBacking(t, data, 1), mappings,
		[]uffdMsg{uffdFault(0), uffdFault(huge / uint64(os.Getpagesize()))}, []uffdResult{{huge, nil}, {0, unix.ENOTSUP}})
	uffdMust(t, err)
	if len(calls) != 3 || !bytes.Equal(calls[0].data, data[:huge]) || calls[1].kind != "zero" || calls[1].length != huge || !bytes.Equal(calls[2].data, data[huge:]) {
		t.Fatal("partly hot huge page or ZEROPAGE fallback lost bytes")
	}
}
