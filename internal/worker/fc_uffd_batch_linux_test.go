//go:build linux

package worker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestFCChunkBatchVisibilityAndIntegrity(t *testing.T) {
	const chunk, page, size = fcDiffChunkSize, fcSparsePageSize, 1 << 20
	mem, dirty := fcDenseDirtyMemory(t, size, false)
	want := fcBytes(t, dirty)
	p := fcTestEncodeChunks(t, mem, dirty, size)
	path := filepath.Join(filepath.Dir(dirty), p.File)
	b := fcOpenTestChunks(t, mem, path, p, size, withChunkPrefetchBudget(0), withChunkCacheMaxBytes(0))
	plan := func(b firecracker.UFFDBacking, off, limit, length int64, zero bool) {
		t.Helper()
		n, z, err := b.PlanBatch(off, limit, page)
		if err != nil || n != length || z != zero {
			t.Fatalf("off %d: plan %d zero %t err %v; want %d zero %t", off, n, z, err, length, zero)
		}
	}
	plan(b, 0, size, 4*chunk, false)
	plan(b, page, size-page, 4*chunk-page, false)
	plan(b, 0, chunk+page, chunk+page, false)
	if _, n := b.resolve(page, size-page); n != chunk-page {
		t.Fatalf("decoder spanned %d bytes", n)
	}
	buf := make([]byte, 4*chunk)
	fcMust(t, b.ReadAt(buf, 0))
	if !bytes.Equal(buf, want[:len(buf)]) {
		t.Fatal("wrong 256 KiB decode")
	}

	upper := filepath.Join(t.TempDir(), "upper")
	fcSparseDisk(t, upper, size)
	const mask = 2*chunk + page
	fcPut(t, upper, mask, make([]byte, page))
	fcPut(t, upper, 3*chunk, bytes.Repeat([]byte{0x42}, chunk))
	top := fcTestEncodeChunks(t, dirty, upper, size)
	base, err := fcBuildSparseMemBacking(mem)
	fcMust(t, err)
	layers := []LayeredDiffLayer{fcOpenLayer(t, filepath.Join(filepath.Dir(upper), top.File), top), fcOpenLayer(t, path, p)}
	stack, err := NewLayeredChunkUFFDBacking(base, layers, size, withSharedChunkCache(NewSharedChunkCache(size)), withReadyPrefill)
	fcMust(t, err)
	defer stack.Close()
	plan(stack, 0, size, mask, false)
	plan(stack, mask, chunk, page, true)
	plan(stack, mask+page, chunk, chunk-2*page, false)
	plan(stack, 3*chunk, 2*chunk, chunk, false)
	clear(want[mask : mask+page])
	copy(want[3*chunk:], bytes.Repeat([]byte{0x42}, chunk))
	fcMust(t, stack.ReadAt(buf, 0))
	if !bytes.Equal(buf, want[:len(buf)]) {
		t.Fatal("masked lower data escaped")
	}
	stack.wg.Wait()
	seen := make(map[int64]bool)
	for {
		c, done := stack.TryPopReady()
		if done {
			break
		}
		if c == nil {
			t.Fatal("producer never finished")
		}
		if seen[c.Offset] || c.Offset == 2*chunk || !bytes.Equal(c.Data, want[c.Offset:c.Offset+int64(len(c.Data))]) {
			t.Errorf("masked or duplicate prefill at %d", c.Offset)
		}
		seen[c.Offset] = true
		stack.ReleaseReady(c)
	}
	if !seen[0] || !seen[3*chunk] {
		t.Fatal("missing visible chunks")
	}
	fcMust(t, stack.Close())

	// Corrupt only the fourth frame, after the first three decode successfully.
	fcPut(t, path, b.layers[0].entries[3].fileOffset, []byte{0})
	sentinel := bytes.Repeat([]byte{0xaa}, len(buf))
	copy(buf, sentinel)
	if err := b.ReadAt(buf, 0); err == nil || !bytes.Equal(buf, sentinel) {
		t.Fatalf("partial read escaped: %v", err)
	}
}

func TestFCChunkOversizedInlineMiss(t *testing.T) {
	const size = 1 << 20
	mem, dirty := fcDenseDirtyMemory(t, size, false)
	p := fcTestEncodeChunks(t, mem, dirty, size)
	path := filepath.Join(filepath.Dir(dirty), p.File)
	b := fcOpenTestChunks(t, mem, path, p, size, withChunkPrefetchBudget(0))
	want := fcBytes(t, dirty)
	buf := make([]byte, size)
	fcMust(t, b.ReadAt(buf, 0)) // make every chunk resident
	clear(buf)
	before := b.Stats()
	if ok, err := b.TryReadAt(buf, 0); ok || err != nil || b.Stats() != before || !bytes.Equal(buf, make([]byte, size)) {
		t.Fatalf("oversized request ran inline: ok=%t err=%v", ok, err)
	}
	fcMust(t, b.ReadAt(buf, 0))
	if !bytes.Equal(buf, want) {
		t.Fatal("worker failed to assemble the huge page")
	}
}

func TestFCChunkHandlerDemandWindow(t *testing.T) {
	const dataSize, size = 1 << 20, 3 << 20
	mem, dirty := fcDenseDirtyMemory(t, dataSize, false)
	fcMust(t, os.Truncate(mem, size))
	fcMust(t, os.Truncate(dirty, size))
	p := fcTestEncodeChunks(t, mem, dirty, size)
	path := filepath.Join(filepath.Dir(dirty), p.File)
	for _, tc := range []struct {
		name           string
		layered        bool
		override, want int
		zero           bool
	}{
		{"indexed", false, 0, 256 << 10, false}, {"layered", true, 0, 256 << 10, false}, {"operator", true, 8192, 8192, false},
		{"indexed-zero", false, 0, 2 << 20, true}, {"layered-zero", true, 0, 2 << 20, true}, {"operator-zero", true, 8192, 8192, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
			if tc.override > 0 {
				f.uffd.uffdOpts = []firecracker.UFFDOption{firecracker.WithUFFDPrefetchBytes(tc.override)}
			}
			var b interface {
				firecracker.UFFDBacking
				Stats() UFFDStats
			}
			if tc.layered {
				base, err := fcBuildSparseMemBacking(mem)
				fcMust(t, err)
				b, err = NewLayeredChunkUFFDBacking(base, []LayeredDiffLayer{fcOpenLayer(t, path, p)}, size, withChunkPrefetchBudget(0))
				fcMust(t, err)
			} else {
				b = fcOpenTestChunks(t, mem, path, p, size, withChunkPrefetchBudget(0))
			}
			h, _, err := f.startUFFD("batch", b)
			fcMust(t, err)
			defer f.CloseUFFD()
			peer := fcUFFDPair(t, h, size)
			defer unix.Close(peer)
			var event [32]byte
			event[0] = firecracker.UFFD_EVENT_PAGEFAULT
			addr := fcUFFDAddr
			if tc.zero {
				addr += dataSize
			}
			binary.NativeEndian.PutUint64(event[16:], addr)
			_, err = unix.Write(peer, event[:])
			fcMust(t, err)
			select {
			case <-h.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("dispatch stalled")
			}
			pages := b.Stats().PagesServed
			if tc.zero {
				pages = b.Stats().PagesZeroed
			}
			if !errors.Is(h.Err(), unix.ENOTTY) || pages != uint64(tc.want/fcSparsePageSize) {
				t.Fatalf("unexpected demand: %+v %v", b.Stats(), h.Err())
			}
		})
	}
}

func TestFCReadyPrefillBudgetAndShutdown(t *testing.T) {
	const size = 9 << 20
	mem, dirty := fcDenseDirtyMemory(t, size, false)
	p := fcTestEncodeChunks(t, mem, dirty, size)
	path := filepath.Join(filepath.Dir(dirty), p.File)
	cache := NewSharedChunkCache(size)
	open := func() *ChunkIndexedUFFDBacking {
		return fcOpenTestChunks(t, mem, path, p, size, withSharedChunkCache(cache), withReadyPrefill)
	}
	var pagers []*ChunkIndexedUFFDBacking
	for i := range 5 {
		b := open()
		pagers = append(pagers, b)
		b.wg.Wait() // no poller draining: a full queue must not block
		want := 128
		if i == 4 {
			want = 0
		}
		if len(b.ready) != want {
			t.Fatalf("VM %d queued %d chunks, want %d", i, len(b.ready), want)
		}
	}
	var wg sync.WaitGroup
	for _, b := range pagers {
		wg.Go(func() {
			for {
				c, done := b.TryPopReady()
				if done {
					return
				}
				if c != nil {
					b.ReleaseReady(c)
				}
			}
		})
		wg.Go(func() {
			if err := b.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(fcReadySlots) != 0 {
		t.Fatalf("%d speculative slots leaked", len(fcReadySlots))
	}
	firecracker.AcquireUFFDDemand()
	defer firecracker.ReleaseUFFDDemand()
	b := open()
	if c, done := b.TryPopReady(); c != nil || done {
		t.Fatal("prefetch ran under demand or stopped early")
	}
	fcMust(t, b.Close())
	if c, done := b.TryPopReady(); !done || c != nil || len(fcReadySlots) != 0 {
		t.Fatal("close did not join idle producer")
	}
}

func TestFCRawPrefillBypassesSharedCache(t *testing.T) {
	mem, path, p, want := fcTestChunkWire(t)
	cache := NewSharedChunkCache(fcChunkTestSize)
	b := fcOpenTestChunks(t, mem, path, p, fcChunkTestSize, withSharedChunkCache(cache), withReadyPrefill)
	b.wg.Wait()
	c, done := b.TryPopReady()
	if done || c == nil {
		t.Fatal("missing ready raw frame")
	}
	defer b.ReleaseReady(c)
	if c.Offset != 0 || !bytes.Equal(c.Data, want[:fcDiffChunkSize]) {
		t.Fatal("corrupt ready frame")
	}
	buf := make([]byte, fcSparsePageSize)
	for range 2 {
		fcMust(t, b.ReadAt(buf, 0))
	}
	if !bytes.Equal(buf, want[:len(buf)]) || cache.Entries() != 2 || cache.s3.Has(SharedChunkKey{b.layers[0].digest, 0}) || cache.Hits() != 0 {
		t.Fatal("raw prefill or demand polluted shared cache")
	}
}
