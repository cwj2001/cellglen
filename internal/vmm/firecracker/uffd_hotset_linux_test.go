//go:build linux

package firecracker

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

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
