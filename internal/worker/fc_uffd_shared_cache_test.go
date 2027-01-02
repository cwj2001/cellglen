//go:build linux

package worker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestFCSharedChunkCachePrepopulate(t *testing.T) {
	cache := NewSharedChunkCache(8)
	digest := [32]byte{0x61}
	key := SharedChunkKey{CompressedSHA256: digest, ChunkIdx: 7}
	cache.Prepopulate(digest, 7, []byte("verified"))
	var pager fcChunkPager
	data, ok := cache.tryGet(key, &pager)
	if !ok || string(data) != "verified" {
		t.Fatalf("inline hit = %q, %t", data, ok)
	}
	data, err := cache.load(key, &pager, false, func() ([]byte, error) {
		return nil, errors.New("demand reloaded a prepopulated chunk")
	})
	fcMust(t, err)
	if s := pager.Stats(); string(data) != "verified" || s.SharedCacheHits != 2 || s.PrefetchHits != 0 || s.SharedCacheMisses != 0 {
		t.Fatalf("prepopulated demand = %q, stats=%+v", data, s)
	}
	cache.Prepopulate(digest, 8, []byte("oversized"))
	cache.Prepopulate(digest, 9, nil)
	if cache.Entries() != 1 || cache.Bytes() != 8 {
		t.Fatal("invalid prepopulation displaced a resident chunk")
	}
}

func TestFCSharedChunkCacheLRU(t *testing.T) {
	c := NewSharedChunkCache(8)
	var pager fcChunkPager
	get := func(i uint32) []byte {
		data, err := c.load(SharedChunkKey{ChunkIdx: i}, &pager, false, func() ([]byte, error) {
			return bytes.Repeat([]byte{byte(i)}, 4), nil
		})
		fcMust(t, err)
		if c.Bytes() > 8 {
			t.Fatalf("exceeded shared byte cap: %d", c.Bytes())
		}
		return data
	}
	one, two := get(1), get(2)
	if &get(1)[0] != &one[0] {
		t.Fatal("a shared hit copied the backing slice")
	}
	get(3) // evicts 2, not the recently accessed 1, across shards
	if &get(1)[0] != &one[0] || &get(2)[0] == &two[0] || c.Hits() != 2 || c.Misses() != 4 || c.Evictions() != 2 || c.Entries() != 2 || c.Bytes() != 8 {
		t.Fatalf("wrong LRU: %d hits, %d misses, %d evictions, %d entries, %d bytes", c.Hits(), c.Misses(), c.Evictions(), c.Entries(), c.Bytes())
	}
	for _, limit := range []int64{-1, 0, 3} {
		c = NewSharedChunkCache(limit)
		if &get(7)[0] == &get(7)[0] || c.Bytes() != 0 || c.Entries() != 0 || c.Hits() != 0 {
			t.Fatalf("cached oversized bytes with limit %d", limit)
		}
	}
	// Readers keep references across evictions. No pool or LRU mutation
	// may alter them, even when the key is loaded again.
	c = NewSharedChunkCache(32)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			var b fcChunkPager
			for j := range 64 {
				idx := uint32((i + 3*j) % 128)
				data, err := c.load(SharedChunkKey{ChunkIdx: idx}, &b, false, func() ([]byte, error) {
					return []byte{byte(idx), 9, 8, 7}, nil
				})
				if err != nil || c.Bytes() > 32 || !bytes.Equal(data, []byte{byte(idx), 9, 8, 7}) {
					t.Errorf("concurrent lookup %d: %x, %v", idx, data, err)
					return
				}
			}
		})
	}
	wg.Wait()
	if c.Hits()+c.Misses() != 64*64 || c.Misses()-c.Evictions() != 8 || !bytes.Equal(two, []byte{2, 2, 2, 2}) {
		t.Fatalf("unstable retained data or accounting: %x, %d/%d/%d", two, c.Hits(), c.Misses(), c.Evictions())
	}
}

func TestFCSharedChunkCacheScanResistance(t *testing.T) {
	const capacity, hot = 24, 20
	const scan = 10 * capacity
	c := NewSharedChunkCache(capacity * fcSparsePageSize)
	parent := func(i int) SharedChunkKey {
		return SharedChunkKey{CompressedSHA256: [32]byte{1}, ChunkIdx: uint32(i)}
	}
	fault := func(b *fcChunkPager, key SharedChunkKey) {
		tag := byte(key.ChunkIdx)
		data, err := c.load(key, b, false, func() ([]byte, error) {
			return bytes.Repeat([]byte{tag}, fcSparsePageSize), nil
		})
		if err != nil || len(data) != fcSparsePageSize || data[0] != tag {
			t.Errorf("fault %v returned invalid data: %v", key, err)
		}
	}
	var pager fcChunkPager
	for range 3 {
		for i := range hot {
			fault(&pager, parent(i))
		}
	}
	// Readers keep faulting a subset. The other hot chunks must survive
	// even without a single refresh throughout the entire sequential scan.
	var readers sync.WaitGroup
	for i := range 4 {
		readers.Go(func() {
			var branch fcChunkPager
			for range scan {
				fault(&branch, parent(i))
			}
		})
	}
	for i := range scan {
		key := SharedChunkKey{CompressedSHA256: [32]byte{2}, ChunkIdx: uint32(i)}
		fault(&pager, key)
		if !c.s3.Has(key) { // observing residency must not promote scan entries
			t.Fatalf("just-loaded scan chunk %d missing", i)
		}
	}
	readers.Wait()
	for i := range hot {
		if !c.s3.Has(parent(i)) {
			t.Fatalf("scan displaced hot parent chunk %d", i)
		}
	}
	if c.Misses() != hot+scan || c.Evictions() != hot+scan-capacity || c.Bytes() != capacity*fcSparsePageSize {
		t.Fatalf("scan: %d misses, %d evictions, %d bytes", c.Misses(), c.Evictions(), c.Bytes())
	}
}

func TestFCSharedChunkCacheSeparatesIdenticalIndexes(t *testing.T) {
	const size = fcSparsePageSize
	base := filepath.Join(t.TempDir(), "base")
	fcSparseDisk(t, base, size)
	cache := NewSharedChunkCache(2 * size)
	want, got := make([]byte, size), make([]byte, size)
	var first fcHibernationPayload
	var pagers [2]*ChunkIndexedUFFDBacking
	for _, tag := range []byte{1, 2} {
		// Appending the little-endian CRC32C leaves the same residue for either tag.
		want[0] = tag
		binary.LittleEndian.PutUint32(want[1:], crc32.Checksum(want[:1], fcChunkCRC))
		dir := t.TempDir()
		dirty := filepath.Join(dir, "dirty")
		fcMust(t, os.WriteFile(dirty, want, 0600))
		p := fcTestEncodeChunks(t, base, dirty, size)
		if tag == 1 {
			first = p
		} else if p.PayloadSHA256 != first.PayloadSHA256 || p.CompressedSHA256 == first.CompressedSHA256 {
			t.Fatal("expected distinct streams with identical chunk indexes")
		}
		b := fcOpenTestChunks(t, base, filepath.Join(dir, p.File), p, size, withSharedChunkCache(cache), withChunkPrefetchBudget(0))
		pagers[tag-1] = b
		if b.layers[0].entries[0].kind != fcChunkKindZstd {
			t.Fatal("fixture is not cache eligible")
		}
		fcMust(t, b.ReadAt(got, 0))
		if !bytes.Equal(got, want) || cache.Misses() != uint64(tag) || cache.Entries() != int(tag) {
			t.Fatalf("stream %d did not get its own cache admission", tag)
		}
	}
	for _, tag := range []byte{1, 2} {
		want[0] = tag
		binary.LittleEndian.PutUint32(want[1:], crc32.Checksum(want[:1], fcChunkCRC))
		clear(got)
		if ok, err := pagers[tag-1].TryReadAt(got, 0); err != nil || !ok || !bytes.Equal(got, want) || cache.Hits() != uint64(tag) {
			t.Fatalf("stream %d cache hit: ok=%t err=%v hits=%d", tag, ok, err, cache.Hits())
		}
	}
}

func TestFCSharedChunkCacheFlights(t *testing.T) {
	for _, failure := range []error{nil, fmt.Errorf("closed leader: %w", os.ErrClosed), os.ErrPermission} {
		t.Run(fmt.Sprint(failure), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewSharedChunkCache(64)
				var key SharedChunkKey
				var leader, waiter fcChunkPager
				release := make(chan struct{})
				var loads atomic.Int32
				var wg sync.WaitGroup
				var first, second []byte
				var err1, err2 error
				wg.Go(func() {
					first, err1 = c.load(key, &leader, false, func() ([]byte, error) {
						loads.Add(1)
						<-release
						if failure != nil {
							return nil, failure
						}
						return []byte("parent"), nil
					})
				})
				synctest.Wait()
				retry := func() ([]byte, error) { loads.Add(1); return []byte("retry"), nil }
				wg.Go(func() { second, err2 = c.load(key, &waiter, false, retry) })
				synctest.Wait()
				if loads.Load() != 1 {
					t.Fatal("waiter performed its own in-flight read")
				}
				close(release)
				wg.Wait()
				if err1 != failure || leader.Stats().SharedCacheMisses != 1 {
					t.Fatalf("leader: %v %+v", err1, leader.Stats())
				}
				switch {
				case failure == nil:
					if err2 != nil || string(second) != "parent" || &first[0] != &second[0] || loads.Load() != 1 || waiter.Stats().SharedCacheHits != 1 {
						t.Fatalf("coalesced load: %q %v %+v", second, err2, waiter.Stats())
					}
				case errors.Is(failure, os.ErrClosed):
					if err2 != nil || string(second) != "retry" || loads.Load() != 2 || waiter.Stats().SharedCacheMisses != 1 {
						t.Fatalf("closed leader poisoned waiter: %q %v %+v", second, err2, waiter.Stats())
					}
				default:
					if err2 != failure || c.Entries() != 0 || loads.Load() != 1 {
						t.Fatalf("failed flight: %v, %d entries, %d loads", err2, c.Entries(), loads.Load())
					}
					data, err := c.load(key, &waiter, false, retry)
					if err != nil || string(data) != "retry" || c.Entries() != 1 {
						t.Fatalf("error was cached: %q %v", data, err)
					}
				}
			})
		})
	}
}

func TestFCSharedChunkCachePrefetchWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewSharedChunkCache(64)
		var key SharedChunkKey
		var leader, demand fcChunkPager
		release := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			_, err := c.load(key, &leader, true, func() ([]byte, error) {
				<-release
				return []byte("parent"), nil
			})
			if err != nil {
				t.Error(err)
			}
		})
		synctest.Wait()
		fault := func() {
			got, err := c.load(key, &demand, false, func() ([]byte, error) { return nil, os.ErrInvalid })
			if err != nil || string(got) != "parent" {
				t.Errorf("joined prefetch: %q, %v", got, err)
			}
		}
		for range 4 {
			wg.Go(fault)
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		fault() // A later resident hit cannot claim the same prefetch again.
		if s := demand.Stats(); s.PrefetchHits != 1 || s.SharedCacheHits != 5 || leader.Stats().PrefetchedChunks != 1 {
			t.Fatalf("prefetch accounting: leader %+v, demand %+v", leader.Stats(), s)
		}
	})
}

func fcOpenLayer(t testing.TB, path string, p fcHibernationPayload) LayeredDiffLayer {
	t.Helper()
	file, err := os.Open(path)
	fcMust(t, err)
	return LayeredDiffLayer{File: file, Payload: p}
}

func TestFCUFFDLayerLimitsAndOwnership(t *testing.T) {
	mem, path, p, _ := fcTestChunkWire(t)
	before := fcUFFDFDCount(t)
	for _, count := range []int{0, 5, 3} {
		base, err := fcBuildSparseMemBacking(mem)
		fcMust(t, err)
		layers := make([]LayeredDiffLayer, count)
		for i := range layers {
			layers[i] = fcOpenLayer(t, path, p)
		}
		if count == 3 {
			layers[1].Payload.PayloadSHA256 = digestBytes([]byte("bad digest"))
		}
		if b, err := NewLayeredChunkUFFDBacking(base, layers, fcChunkTestSize); err == nil || b != nil {
			t.Fatalf("invalid %d-layer stack accepted: %v", count, err)
		}
		if got := fcUFFDFDCount(t); got != before {
			t.Fatalf("failed stack leaked FDs: %d -> %d", before, got)
		}
	}
	base, err := fcBuildSparseMemBacking(mem)
	fcMust(t, err)
	defer base.Close()
	layer := fcOpenLayer(t, path, p)
	layer.Borrowed = true
	defer layer.File.Close()
	if b, err := NewLayeredChunkUFFDBacking(base, []LayeredDiffLayer{layer}, fcChunkTestSize,
		withSharedBase(), withSharedChunkCache(NewSharedChunkCache(1<<20), [32]byte{})); err == nil || b != nil {
		t.Fatal("cache identity could be forged")
	}
	if _, err := layer.File.Stat(); err != nil {
		t.Fatal("failed branch closed a borrowed layer")
	}
	fcMust(t, base.ReadAt(make([]byte, fcSparsePageSize), 0))
}

func TestFCUFFDLayerResolution(t *testing.T) {
	const page, size = fcSparsePageSize, 16 * fcSparsePageSize
	mem := filepath.Join(t.TempDir(), "snapshot.mem")
	image := bytes.Repeat([]byte{0xc8}, size)
	fcMust(t, os.WriteFile(mem, image, 0600))
	previous := mem
	var layers []LayeredDiffLayer
	for depth := 1; depth <= 4; depth++ {
		if depth == 1 {
			copy(image, bytes.Repeat([]byte{0x79}, 10*page))
			clear(image[12*page : 13*page])
		} else {
			start := (2*depth - 3) * page
			copy(image[start:], bytes.Repeat([]byte{byte(depth)}, page))
			clear(image[start+page : start+2*page])
		}
		current := filepath.Join(t.TempDir(), "current")
		fcMust(t, os.WriteFile(current, image, 0600))
		p := fcTestEncodeChunks(t, previous, current, size)
		previous = current
		layer := fcOpenLayer(t, filepath.Join(filepath.Dir(current), p.File), p)
		defer layer.File.Close()
		layer.Borrowed = true
		layers = append([]LayeredDiffLayer{layer}, layers...)
		t.Run(fmt.Sprintf("depth=%d", depth), func(t *testing.T) {
			base, err := fcBuildSparseMemBacking(mem)
			fcMust(t, err)
			b, err := NewLayeredChunkUFFDBacking(base, layers, size, withChunkPrefetchBudget(0))
			fcMust(t, err)
			defer b.Close()
			plan := func(off, granularity, length int64, zero bool) {
				t.Helper()
				n, allZero, err := b.PlanBatch(off, size-off, granularity)
				if err != nil || n != length || allZero != zero {
					t.Fatalf("plan at %d: %d %t %v, want %d %t", off, n, allZero, err, length, zero)
				}
			}
			plan(0, size, size, false) // huge page composed from all sources
			buf := make([]byte, size)
			fcMust(t, b.ReadAt(buf, 0))
			if s := b.Stats(); !bytes.Equal(buf, image) || s.FaultCount != 1 || s.PagesZeroed != uint64(depth) || s.PagesServed != uint64(16-depth) {
				t.Fatalf("stack composition or page totals: %+v", s)
			}
			first := int64(10 * page)
			if depth > 1 {
				first = page
				top := int64((2*depth - 3) * page)
				plan(top, page, page, false)
				plan(top+page, page, page, true)
				clear(buf)
				copy(buf, bytes.Repeat([]byte{0xff}, page))
				fcMust(t, b.ReadAt(buf[:page], top+page))
				if !bytes.Equal(buf[:page], fcZeroChunk[:page]) {
					t.Fatal("dirty zero fell through to nonzero parent or base")
				}
			}
			plan(0, page, first, false)
			plan(10*page, page, 2*page, false) // base, bounded by an older zero
			plan(12*page, page, page, true)
			fcCheckChunkBatches(t, b, image)
			fcMust(t, b.ReadAt(buf[1:size-1], 1))
			if !bytes.Equal(buf[1:size-1], image[1:size-1]) {
				t.Fatal("unaligned, cross-layer read differed")
			}
			fcMust(t, b.Close())
			if _, _, err := b.PlanBatch(0, page, page); !errors.Is(err, os.ErrClosed) || !errors.Is(b.ReadAt(buf, 0), os.ErrClosed) {
				t.Fatal("closed stack accepted a fault")
			}
		})
	}
}

const (
	fcForkBranches   = 64
	fcForkDataChunks = 4
	fcForkSize       = 9 * fcDiffChunkSize
)

// Each branch replaces the first two parent pages with unique data and
// zero, and clears a distinct page of the nonzero base. Every parent data
// chunk still has one visible span. The fifth window is a parent zero run.
type fcForkFixture struct {
	branches [fcForkBranches]*LayeredChunkUFFDBacking
	parent   []byte
	base     firecracker.UFFDBacking
	file     *os.File
}

func (f *fcForkFixture) close() error {
	var err error
	for _, b := range f.branches {
		if b != nil {
			err = errors.Join(err, b.Close())
		}
	}
	return errors.Join(err, f.file.Close(), f.base.Close())
}

func fcNewForkFixture(t testing.TB, cache *SharedChunkCache, privateCap int) *fcForkFixture {
	t.Helper()
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	dir := t.TempDir()
	mem, parent := filepath.Join(dir, "snapshot.mem"), filepath.Join(dir, "parent")
	image := bytes.Repeat([]byte{0xba}, fcForkSize)
	fcMust(t, os.WriteFile(mem, image, 0600))
	for i := range fcForkDataChunks {
		copy(image[i*chunk:], bytes.Repeat([]byte{byte(i + 2)}, chunk))
	}
	clear(image[4*chunk : 5*chunk])
	fcMust(t, os.WriteFile(parent, image, 0600))
	p := fcTestEncodeChunks(t, mem, parent, fcForkSize)
	shared := fcOpenLayer(t, filepath.Join(dir, p.File), p)
	shared.Borrowed = true
	base, err := fcBuildSparseMemBacking(mem)
	fcMust(t, err)
	f := &fcForkFixture{parent: image, base: base, file: shared.File}
	t.Cleanup(func() { fcMust(t, f.close()) })
	for i := range fcForkBranches {
		branchDir := t.TempDir()
		dirty := filepath.Join(branchDir, "dirty")
		file, err := os.Create(dirty)
		fcMust(t, err)
		fcMust(t, file.Truncate(fcForkSize))
		delta := make([]byte, 2*page)
		delta[0] = byte(0x50 + i)
		_, err = file.WriteAt(delta, 0)
		fcMust(t, err)
		_, err = file.WriteAt(delta[page:], int64(5*chunk+i*page))
		fcMust(t, errors.Join(err, file.Close()))
		branch := fcTestEncodeChunks(t, parent, dirty, fcForkSize)
		top := fcOpenLayer(t, filepath.Join(branchDir, branch.File), branch)
		f.branches[i], err = NewLayeredChunkUFFDBacking(base, []LayeredDiffLayer{top, shared}, fcForkSize,
			withSharedBase(), withChunkPrefetchBudget(0), withSharedChunkCache(cache), withChunkCacheMaxBytes(privateCap))
		fcMust(t, err)
	}
	return f
}

func TestFCUFFDLayered64BranchesSharedCache(t *testing.T) {
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	before := fcUFFDFDCount(t)
	cache := NewSharedChunkCache(fcDefaultSharedChunkCacheBytes)
	t.Run("parallel", func(t *testing.T) {
		f := fcNewForkFixture(t, cache, 0)
		var images [fcForkBranches][]byte
		for i := range images {
			images[i] = make([]byte, fcForkSize)
		}
		var expectedBytes uint64
		var last [fcForkBranches]UFFDStats
		for j := range fcForkDataChunks {
			e := f.branches[0].layers[1].entries[j]
			if e.kind != fcChunkKindZstd || e.guestOffset != int64(j*chunk) {
				t.Fatalf("expected compressed shared chunk %d, got %+v", j, e)
			}
			start := make(chan struct{})
			var ready, done sync.WaitGroup
			ready.Add(fcForkBranches)
			for i, b := range f.branches {
				done.Go(func() {
					off := max(2*page, j*chunk)
					ready.Done()
					<-start
					if err := b.ReadAt(images[i][off:(j+1)*chunk], int64(off)); err != nil {
						t.Errorf("fork %d, chunk %d: %v", i, j, err)
					}
				})
			}
			ready.Wait()
			close(start)
			done.Wait()
			var misses, hits, read uint64
			for i, b := range f.branches {
				s := b.Stats()
				miss := s.SharedCacheMisses - last[i].SharedCacheMisses
				hit := s.SharedCacheHits - last[i].SharedCacheHits
				n := s.CompressedBytesRead - last[i].CompressedBytesRead
				if hit+miss != 1 || n != miss*uint64(e.compLen) || s.FaultCount != uint64(j+1) || s.PagesServed != uint64((j+1)*chunk/page-2) ||
					s.PagesZeroed != 0 || s.TotalFaultServiceNanos <= last[i].TotalFaultServiceNanos {
					t.Fatalf("branch %d shared fault %d: %+v after %+v", i, j, s, last[i])
				}
				misses, hits, read = misses+miss, hits+hit, read+n
				last[i] = s
			}
			if misses != 1 || hits != 63 || read != uint64(e.compLen) {
				t.Fatalf("parent chunk %d: %d loads, %d hits, %d compressed bytes", j, misses, hits, read)
			}
			expectedBytes += uint64(e.compLen)
		}
		if cache.Misses() != fcForkDataChunks || cache.Hits() != 63*fcForkDataChunks || cache.Bytes() != fcForkDataChunks*chunk {
			t.Fatalf("shared totals: %d misses, %d hits, %d bytes", cache.Misses(), cache.Hits(), cache.Bytes())
		}
		var actualBytes uint64
		for i, b := range f.branches {
			buf := images[i]
			fcMust(t, b.ReadAt(buf[:2*page], 0))
			fcMust(t, b.ReadAt(buf[4*chunk:], 4*chunk))
			want := bytes.Clone(f.parent)
			clear(want[:2*page])
			want[0] = byte(0x50 + i)
			clear(want[5*chunk+i*page : 5*chunk+(i+1)*page])
			if !bytes.Equal(buf, want) {
				t.Fatalf("fork %d memory mismatch", i)
			}
			s := b.Stats()
			branchBytes := uint64(b.layers[0].entries[0].compLen)
			if s.FaultCount != 6 || s.PagesZeroed != chunk/page+2 || s.PagesServed+s.PagesZeroed != fcForkSize/page ||
				s.SharedCacheMisses != last[i].SharedCacheMisses+1 || s.SharedCacheHits != last[i].SharedCacheHits ||
				s.CompressedBytesRead != last[i].CompressedBytesRead+branchBytes || s.TotalFaultServiceNanos <= last[i].TotalFaultServiceNanos ||
				s.PrefetchHits != 0 || s.PrefetchedChunks != 0 {
				t.Fatalf("fork %d totals: %+v", i, s)
			}
			expectedBytes += branchBytes
			actualBytes += s.CompressedBytesRead
			fcMust(t, b.Close()) // later branches still need the same parent and base
		}
		if actualBytes != expectedBytes || cache.Misses() != fcForkDataChunks+64 || cache.Hits() != 63*fcForkDataChunks || cache.Evictions() != 0 {
			t.Fatalf("node accounting: %d/%d bytes, %d misses, %d hits", actualBytes, expectedBytes, cache.Misses(), cache.Hits())
		}
	})
	if got := fcUFFDFDCount(t); got != before {
		t.Fatalf("64 branches leaked descriptors: %d -> %d", before, got)
	}
}

func BenchmarkFCUFFDLayered64BranchesSharedCache(b *testing.B) {
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	// Cycle four chunks through two-chunk LRUs. Each op is one new cold
	// page fault per branch, not a warmed-cache loop or a constructor test.
	for _, shared := range []bool{false, true} {
		b.Run(fmt.Sprintf("shared=%t", shared), func(b *testing.B) {
			var cache *SharedChunkCache
			if shared {
				cache = NewSharedChunkCache(2 * chunk)
			}
			f := fcNewForkFixture(b, cache, 2*chunk)
			var buffers [fcForkBranches][page]byte
			b.ReportAllocs()
			b.SetBytes(fcForkBranches * page)
			var op int
			var oneCopy uint64
			for b.Loop() {
				index := op % fcForkDataChunks
				off := int64(index*chunk + 2*page)
				oneCopy += uint64(f.branches[0].layers[1].entries[index].compLen)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, branch := range f.branches {
					wg.Go(func() {
						<-start
						if err := branch.ReadAt(buffers[i][:], off); err != nil || buffers[i][0] != byte(index+2) {
							b.Errorf("branch %d returned %x, %v", i, buffers[i][0], err)
						}
					})
				}
				close(start)
				wg.Wait()
				op++
			}
			var read uint64
			for _, branch := range f.branches {
				read += branch.Stats().CompressedBytesRead
			}
			b.ReportMetric(float64(read)/float64(oneCopy), "reads/op")
			b.ReportMetric(float64(read)/float64(op), "compressed_B/op")
		})
	}
}
