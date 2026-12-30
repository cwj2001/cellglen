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

func TestUFFDDefaultZeroBatch(t *testing.T) {
	const batch = 2 << 20
	page := uint64(os.Getpagesize())
	pages := batch / page
	mem := uffdFile(t, int(2*pages), nil)
	b := &HotSetUFFDBacking{SparseFileUFFDBacking: uffdOpen(t, mem)}
	if n, zero, err := b.PlanBatch(0, batch, int64(page)); n != batch || !zero || err != nil {
		t.Fatalf("hot set truncated the sparse zero plan: %d, %t, %v", n, zero, err)
	}
	calls, stats, err := uffdRun(t, b, nil, []uffdMsg{
		uffdFault(pages + 1), uffdFault(0), uffdFault(pages), uffdFault(pages + 1),
	}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, fmt.Sprintf("zero:%d+%d", pages+1, pages-1), fmt.Sprintf("zero:0+%d", pages),
		fmt.Sprintf("zero:%d+1", pages), fmt.Sprintf("wake:%d+1", pages+1))
	if stats.PagesZeroed != 2*pages || stats.PagesCopied != 0 {
		t.Fatalf("wrong zero batch progress: %+v", stats)
	}

	for _, override := range []int{64 << 10, (128 << 10) + 1} {
		b := &HotSetUFFDBacking{SparseFileUFFDBacking: uffdOpen(t, mem)}
		calls, _, err := uffdRun(t, b, nil, []uffdMsg{uffdFault(0)}, nil, WithUFFDPrefetchBytes(override))
		uffdMust(t, err)
		uffdExpectCalls(t, calls, fmt.Sprintf("zero:0+%d", uint64(override)/page))
	}
}

func TestUFFDDefaultZeroBatchDoesNotExpandNonzeroRead(t *testing.T) {
	const copyBytes = 64 << 10
	data := bytes.Repeat([]byte{0x57}, 2<<20)
	mem := filepath.Join(t.TempDir(), "snapshot.mem")
	uffdMust(t, os.WriteFile(mem, data, 0600))
	// A sparse file backing can plan the entire allocated 2 MiB at once.
	// Bound the read itself as well as the resulting private COPY.
	b := &uffdMeasuredRead{UFFDBacking: uffdOpen(t, mem)}
	calls, stats, err := uffdRun(t, b, nil, []uffdMsg{uffdFault(0)}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, fmt.Sprintf("copy:0+%d", copyBytes/os.Getpagesize()))
	if b.readBytes != copyBytes || !bytes.Equal(calls[0].data, data[:copyBytes]) || stats.PagesZeroed != 0 {
		t.Fatalf("nonzero fault read %d bytes, stats %+v", b.readBytes, stats)
	}
}

type uffdMeasuredRead struct {
	UFFDBacking
	readBytes int
}

func (b *uffdMeasuredRead) ReadAt(data []byte, off int64) error {
	b.readBytes += len(data)
	return b.UFFDBacking.ReadAt(data, off)
}

func TestUFFDZeroFallbackCapsPrivatePages(t *testing.T) {
	const batch, copyBytes = 2 << 20, 64 << 10
	page := int64(os.Getpagesize())
	batchPages, copyPages := batch/page, copyBytes/page
	mem := uffdFile(t, int(batchPages), nil)
	for _, tc := range []struct {
		name  string
		done  int64
		errno error
	}{
		{"rejected", 0, unix.EINVAL},
		{"partial", copyBytes - page, unix.ENOTSUP},
		{"already_past_copy_limit", copyBytes + page, unix.ENOTSUP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, stats, err := uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{uffdFault(0), uffdFault(uint64(copyPages + 1))}, []uffdResult{{tc.done, tc.errno}})
			uffdMust(t, err)
			want := []string{fmt.Sprintf("zero:0+%d", batchPages)}
			copied := max(0, copyBytes-tc.done) / page
			if copied > 0 {
				want = append(want, fmt.Sprintf("copy:%d+%d", tc.done/page, copied))
			}
			want = append(want, fmt.Sprintf("zero:%d+%d", copyPages+1, batchPages-copyPages-1))
			uffdExpectCalls(t, calls, want...)
			if stats.PagesCopied != uint64(copied) || copied > 0 && !isAllZero(calls[1].data) {
				t.Fatalf("invalid zero fallback: %+v", stats)
			}
		})
	}

	// A removed range must retry the bounded zero buffer, not restart
	// ZEROPAGE or read the stale snapshot bytes from the removed page.
	mem = uffdFile(t, int(batchPages)+1, map[int]byte{0: 0x73})
	remove := uffdMsg{event: UFFD_EVENT_REMOVE, arg: [3]uint64{uffdTestAddr, uffdTestAddr + batch}}
	calls, _, err := uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{remove, uffdFault(0), uffdFault(uint64(copyPages))},
		[]uffdResult{{0, unix.ENOTSUP}, {0, unix.EAGAIN}})
	uffdMust(t, err)
	copyCall := fmt.Sprintf("copy:0+%d", copyPages)
	uffdExpectCalls(t, calls, fmt.Sprintf("zero:0+%d", batchPages), copyCall, copyCall,
		fmt.Sprintf("zero:%d+%d", copyPages, batchPages-copyPages))
	if !isAllZero(calls[2].data) {
		t.Fatal("discarded snapshot data reached COPY")
	}
}
