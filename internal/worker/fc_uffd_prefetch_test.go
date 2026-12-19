//go:build linux

package worker

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestFCUFFDHotChunkHint(t *testing.T) {
	var h HotChunkHint
	for _, i := range []int64{9, 2, 9, 7, 2} {
		h.Record(i*fcDiffChunkSize + 17)
	}
	first := h.Seal()
	h.Record(5 * fcDiffChunkSize)
	if !slices.Equal(first, []uint64{9, 2, 7}) || !slices.Equal(h.Seal(), first) {
		t.Fatalf("fault order or seal failed: %v, %v", first, h.Seal())
	}
	first[0] = 100
	if h.Seal()[0] != 9 {
		t.Fatal("returned hints alias the recorder")
	}
	static := []uint64{3, 7, 3, 4}
	rounds := [][]uint64{h.Seal(), {2, 11, 2}, {11, 8}}
	if got := MergeHotChunkHints(static, rounds...); !slices.Equal(got, []uint64{11, 8, 2, 9, 7, 3, 4}) {
		t.Fatalf("new hot chunks did not outrank stale chunks: %v", got)
	}
	rounds = append(rounds, []uint64{42, 11})
	if got := MergeHotChunkHints(static, rounds...); !slices.Equal(got, []uint64{42, 11, 8, 2, 3, 7, 4}) {
		t.Fatalf("stale chunk did not expire or template was lost: %v", got)
	}
	var concurrent HotChunkHint
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 512 {
				concurrent.Record(int64((j + i) * fcDiffChunkSize))
			}
		})
	}
	wg.Wait()
	full := concurrent.Seal()
	merged := MergeHotChunkHints(full, []uint64{1000, 1000, 1001})
	if len(full) != 256 || len(merged) != 256 || merged[0] != 1000 || merged[1] != 1001 {
		t.Fatalf("window bounds or priority: %d, %v", len(full), merged)
	}
	for _, list := range [][]uint64{full, merged} {
		slices.Sort(list)
		if len(slices.Compact(list)) != 256 {
			t.Fatal("duplicate entries consumed hint capacity")
		}
	}
}

func TestFCUFFDHotPrefetchStats(t *testing.T) {
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	base, path, p, want := fcTestChunkWire(t)
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			var h HotChunkHint
			var cache *SharedChunkCache
			if shared {
				cache = NewSharedChunkCache(2 * chunk)
			}
			// Hit the final one-page chunk first, then the physical front.
			b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withChunkPrefetchBudget(chunk+page),
				withHotChunkHint([]uint64{2, 3, 3}), withHotChunkRecorder(&h), withSharedChunkCache(cache))
			b.wg.Wait()
			loaded := uint64(chunk + b.layers[0].entries[3].compLen)
			s := b.Stats()
			if s.FaultCount != 0 || s.PagesServed != 0 || s.PagesZeroed != 0 || s.TotalFaultServiceNanos != 0 ||
				s.PrefetchedChunks != 2 || s.PrefetchHits != 0 || s.CompressedBytesRead != loaded {
				t.Fatalf("speculative accounting: %+v", s)
			}
			n, zero, err := b.PlanBatch(2*chunk, chunk, page)
			if err != nil || n != 2*page || !zero {
				t.Fatalf("zero plan: %d %t %v", n, zero, err)
			}
			s = b.Stats()
			if s.FaultCount != 1 || s.PagesZeroed != 2 || s.PagesServed != 0 || s.TotalFaultServiceNanos == 0 {
				t.Fatalf("zero-only fault: %+v", s)
			}
			if _, zero, err = b.PlanBatch(3*chunk, page, page); err != nil || zero || b.Stats() != s {
				t.Fatalf("nonzero plan counted a fault: %t %v %+v", zero, err, b.Stats())
			}
			read := func(off int64, n int) {
				buf := make([]byte, n)
				fcMust(t, b.ReadAt(buf, off))
				if !bytes.Equal(buf, want[off:off+int64(n)]) {
					t.Fatalf("wrong warmed bytes at %d", off)
				}
			}
			read(3*chunk, page)
			read(3*chunk, page)
			read(0, page+1)
			if got := h.Seal(); !slices.Equal(got, []uint64{2, 3, 0}) {
				t.Fatalf("speculation polluted fault history: %v", got)
			}
			read(2*chunk, page+1)
			s = b.Stats()
			if s.PrefetchHits != 2 || s.PrefetchedChunks != 2 || s.CompressedBytesRead != loaded ||
				s.FaultCount != 5 || s.PagesServed != 4 || s.PagesZeroed != 4 || s.TotalFaultServiceNanos == 0 {
				t.Fatalf("demand accounting: %+v", s)
			}
			if shared {
				if s.SharedCacheMisses != 2 || s.SharedCacheHits != 3 {
					t.Fatalf("shared accounting: %+v", s)
				}
				other := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withChunkPrefetchBudget(chunk), withSharedChunkCache(cache, b.layers[0].digest))
				other.wg.Wait()
				if got := other.Stats(); got != (UFFDStats{SharedCacheHits: 1}) {
					t.Fatalf("already cached chunk charged as a prefetch: %+v", got)
				}
			}
		})
	}
}

// Pause a real base operation in a gap. synctest.Wait establishes that the
// prefetch worker has reached a blocking select, not just been descheduled.
type fcHeldBase struct {
	firecracker.UFFDBacking
	release chan struct{}
}

func (b *fcHeldBase) ReadAt(dst []byte, off int64) error {
	<-b.release
	return b.UFFDBacking.ReadAt(dst, off)
}

func (b *fcHeldBase) PlanBatch(off, n, page int64) (int64, bool, error) {
	<-b.release
	return b.UFFDBacking.PlanBatch(off, n, page)
}

func TestFCUFFDPrefetchYieldsAndJoins(t *testing.T) {
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	base, path, p, _ := fcTestChunkWire(t)
	before, goroutines := fcUFFDFDCount(t), runtime.NumGoroutine()
	for _, layered := range []bool{false, true} {
		for _, cancel := range []bool{false, true} {
			t.Run(fmt.Sprintf("layered=%t/close=%t", layered, cancel), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					baseFile, err := fcBuildSparseMemBacking(base)
					fcMust(t, err)
					held := &fcHeldBase{baseFile, make(chan struct{})}
					file, err := os.Open(path)
					fcMust(t, err)
					// Hold the launch gate until the foreground operation is blocked.
					gate := func(b *fcChunkPager) { b.demandInFlight.Add(1) }
					var b *fcChunkPager
					if layered {
						l, err := NewLayeredChunkUFFDBacking(held, []LayeredDiffLayer{{File: file, Payload: p}}, fcChunkTestSize,
							gate, withChunkPrefetchBudget(chunk), withSharedChunkCache(NewSharedChunkCache(chunk)))
						fcMust(t, err)
						b = &l.fcChunkPager
					} else {
						single, err := NewChunkIndexedUFFDBacking(held, file, p, fcChunkTestSize, gate, withChunkPrefetchBudget(chunk))
						fcMust(t, err)
						b = &single.fcChunkPager
					}
					done := make(chan error, 1)
					go func() {
						if layered {
							_, _, err := b.PlanBatch(2*chunk+3*page, page, page)
							done <- err
						} else {
							done <- b.ReadAt(make([]byte, page), 2*chunk+2*page)
						}
					}()
					synctest.Wait()
					b.endDemand()
					synctest.Wait()
					if b.demandInFlight.Load() != 1 || b.Stats().CompressedBytesRead != 0 {
						t.Fatalf("prefetch passed a live foreground fault: %+v", b.Stats())
					}
					time.Sleep(2 * time.Millisecond) // virtual service time
					if cancel {
						closed := make(chan error, 1)
						go func() { closed <- b.Close() }()
						<-b.stop
						b.wg.Wait() // must join before the foreground reader exits
						close(held.release)
						fcMust(t, <-closed)
					} else {
						close(held.release)
						b.wg.Wait()
					}
					fcMust(t, <-done)
					s := b.Stats()
					if s.FaultCount != 1 || s.TotalFaultServiceNanos != uint64(2*time.Millisecond) ||
						cancel && (s.PrefetchedChunks != 0 || s.CompressedBytesRead != 0) ||
						!cancel && (s.PrefetchedChunks != 1 || s.CompressedBytesRead != chunk) {
						t.Fatalf("yield/resume or close accounting: %+v", s)
					}
					fcMust(t, b.Close())
				})
			})
		}
	}
	if got := fcUFFDFDCount(t); got != before {
		t.Fatalf("pager FD leak: %d -> %d", before, got)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for runtime.NumGoroutine() > goroutines && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if got := runtime.NumGoroutine(); got > goroutines {
		t.Fatalf("pager goroutine leak: %d -> %d", goroutines, got)
	}
}

func TestFCUFFDPrefetchCloseDuringSharedFlight(t *testing.T) {
	mem, path, p, _ := fcTestChunkWire(t)
	leader := fcOpenTestChunks(t, mem, path, p, fcChunkTestSize, withChunkPrefetchBudget(0))
	cache := NewSharedChunkCache(2 * fcDiffChunkSize)
	key := SharedChunkKey{CompressedSHA256: leader.layers[0].digest, ChunkIdx: 1}
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		go func() {
			_, _ = cache.load(key, &leader.fcChunkPager, false, func() ([]byte, error) {
				<-release
				return nil, os.ErrClosed
			})
		}()
		synctest.Wait()
		b := fcOpenTestChunks(t, mem, path, p, fcChunkTestSize, withSharedChunkCache(cache))
		synctest.Wait()
		if s := b.Stats(); s.PrefetchedChunks != 1 || s.CompressedBytesRead != fcDiffChunkSize {
			t.Fatalf("expected prefetch parked on the second chunk: %+v", s)
		}
		// Closing this branch must not require a different VM to finish I/O.
		fcMust(t, b.Close())
		close(release)
	})
}

func TestFCUFFDLayeredPrefetchLimit(t *testing.T) {
	const size = 17 << 20
	mem, dirty := fcDenseDirtyMemory(t, size, false)
	p := fcTestEncodeChunks(t, mem, dirty, size)
	base, err := fcBuildSparseMemBacking(mem)
	fcMust(t, err)
	file, err := os.Open(filepath.Join(filepath.Dir(dirty), p.File))
	fcMust(t, err)
	cache := NewSharedChunkCache(fcDefaultSharedChunkCacheBytes)
	var h HotChunkHint
	b, err := NewLayeredChunkUFFDBacking(base, []LayeredDiffLayer{{File: file, Payload: p}}, size,
		withChunkPrefetchBudget(size), withSharedChunkCache(cache), withHotChunkHint([]uint64{271, 271}), withHotChunkRecorder(&h))
	fcMust(t, err)
	defer b.Close()
	b.wg.Wait()
	if s := b.Stats(); cache.Bytes() != 16<<20 || s.PrefetchedChunks != 256 || s.SharedCacheMisses != 256 || s.FaultCount != 0 {
		t.Fatalf("unbounded layered prefetch: %d bytes, %+v", cache.Bytes(), s)
	}
	buf := make([]byte, fcSparsePageSize)
	for _, i := range []int64{271, 254, 255} {
		fcMust(t, b.ReadAt(buf, i*fcDiffChunkSize))
	}
	if s := b.Stats(); s.PrefetchHits != 2 || s.SharedCacheHits != 2 || s.SharedCacheMisses != 257 || !slices.Equal(h.Seal(), []uint64{271, 254, 255}) {
		t.Fatalf("priority then front order: %+v, %v", s, h.Seal())
	}
}
