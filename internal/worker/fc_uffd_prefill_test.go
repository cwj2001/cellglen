//go:build linux

package worker

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestUFFDNodeDemandGatePreemptsPrefetchAndHotSetLoad(t *testing.T) {
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	base, diff, payload, _ := fcTestChunkWire(t)
	path := filepath.Join(t.TempDir(), "template.mem")
	data := bytes.Repeat([]byte{0x71}, chunk)
	fcMust(t, os.WriteFile(path, data, 0600))
	wire, err := checkpointstore.EncodeRangeChunkedObject([][]byte{data}, chunk, checkpointstore.EncodeRangeChunkOptions{})
	fcMust(t, err)
	synctest.Test(t, func(t *testing.T) {
		// A real local demand read on B stalls in a gap in its overlay.
		backing, err := fcBuildSparseMemBacking(base)
		fcMust(t, err)
		held := &fcHeldBase{backing, make(chan struct{})}
		file, err := os.Open(diff)
		fcMust(t, err)
		vmB, err := NewChunkIndexedUFFDBacking(held, file, payload, fcChunkTestSize, withChunkPrefetchBudget(0))
		fcMust(t, err)
		defer vmB.Close()
		release := sync.OnceFunc(func() { close(held.release) })
		defer release()
		read := make(chan error, 1)
		go func() { read <- vmB.ReadAt(make([]byte, page), 2*chunk+2*page) }()
		synctest.Wait()
		if !firecracker.UFFDDemandActive() {
			t.Fatal("blocked local read did not acquire node demand")
		}
		vmA := fcOpenTestChunks(t, base, diff, payload, fcChunkTestSize, withChunkPrefetchBudget(chunk))
		cache := fcTemplateHotCache{maxBytes: chunk}
		learner, err := cache.openAt(path, fcTemplateSettledAt(t, path))
		fcMust(t, err)
		fcMust(t, learner.ReadAt(make([]byte, page), 0))
		fcMust(t, learner.Close())
		r := fcRangeReader(t, wire)
		before := r.Stats().RangeRequests
		remote, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false, WithRangeHydrationDir(t.TempDir()))
		fcMust(t, err)
		defer remote.Close()
		synctest.Wait()
		if vmA.Stats().CompressedBytesRead != 0 || cache.loading != 1 || cache.lru.Len() != 0 || r.Stats().RangeRequests != before {
			t.Errorf("speculation passed live demand: %+v, fills=%d, range=%+v", vmA.Stats(), cache.loading, r.Stats())
		}
		release()
		fcMust(t, <-read)
		vmA.wg.Wait()
		cache.wg.Wait()
		remote.hydrateWG.Wait()
		if firecracker.UFFDDemandActive() || vmA.Stats().PrefetchedChunks != 1 || !remote.HydrationStats().FullyHydrated {
			t.Fatalf("speculation did not resume: %+v, %+v", vmA.Stats(), remote.HydrationStats())
		}
		hot := fcOpenHotTemplate(t, &cache, path)
		defer hot.Close()
		buf := make([]byte, chunk)
		if ok, err := hot.TryReadAt(buf, 0); !ok || err != nil || !bytes.Equal(buf, data) {
			t.Fatalf("hot set did not resume: %v, %v", ok, err)
		}
	})
}

func TestFCStartupPageProfile(t *testing.T) {
	const page, chunk = fcSparsePageSize, fcDiffChunkSize
	path := filepath.Join(t.TempDir(), "template.mem")
	data := bytes.Repeat([]byte{0x48}, 3*chunk)
	clear(data[8*page : 9*page])
	fcMust(t, os.WriteFile(path, data, 0600))
	image, err := openFCImage(path, os.O_RDONLY, fcDiffMaxLogicalBytes)
	fcMust(t, err)
	defer image.Close()
	// Model a hole independently of how the test filesystem allocates it.
	b := firecracker.NewSparseFileUFFDBackingWithBoundaries(image.File, 3*chunk, false, []int64{0, 6 * page, 7 * page, 3 * chunk})
	var order fcPageSpanOrder
	order.record(b, 30*page, 4*page) // cross a reactive chunk boundary
	for _, i := range []int64{0, 5, 3, 5, 6, 7, 8, 9, 15} {
		order.record(b, i*page, page)
	}
	pages := order.seal()
	order.record(b, 12*page, page)
	if len(pages) != 11 || slices.Contains(pages, 6*page) || len(order.seal()) != 0 {
		t.Fatalf("unexpected page order: %v", pages)
	}
	hot := fcIncludePageTails([]uint64{1, 0}, pages, 3)
	_, slab := fcReadTemplateHotSet(image, hot, nil)
	if !bytes.Equal(slab, data) {
		t.Fatal("physical slab order or unaligned demand tail lost")
	}
	got := fcTemplatePrefillSpans(b, pages, hot, slab)
	want := []firecracker.UFFDHotSpan{
		{Offset: 30 * page, Length: 4 * page, SlabAt: 30 * page},
		{Offset: 0, Length: 6 * page}, // four allocated gap pages, no duplicate page 3
		{Offset: 7 * page, Length: page, SlabAt: 7 * page},
		{Offset: 9 * page, Length: page, SlabAt: 9 * page},
		{Offset: 15 * page, Length: page, SlabAt: 15 * page},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("spans = %+v, want %+v", got, want)
	}
	stop := make(chan struct{})
	close(stop)
	if chunks, _ := fcReadTemplateHotSet(image, hot, stop); chunks != nil {
		t.Fatal("canceled background read published a profile")
	}
}

func TestFCStartupProfileBoundsAndSwitch(t *testing.T) {
	const size = 2 * fcMaxPrefillBytes
	b := firecracker.NewSparseFileUFFDBackingWithBoundaries(nil, size, false, []int64{0, size})
	var order fcPageSpanOrder
	order.record(b, 0, size)
	pages := order.seal()
	hot := fcIncludePageTails(nil, pages, fcMaxTemplateHotChunks)
	spans := fcTemplatePrefillSpans(b, pages, hot, bytes.Repeat([]byte{1}, fcMaxPrefillBytes))
	var copied int64
	for _, s := range spans {
		if s.Length > firecracker.UFFDMaxPrefillBatchBytes || s.Offset != copied || s.SlabAt != int(copied) {
			t.Fatalf("unbounded or discontinuous prefill: %+v", s)
		}
		copied += s.Length
	}
	if len(pages) != fcMaxTemplateHotSpans*4 || copied != fcMaxPrefillBytes {
		t.Fatalf("profile pages=%d bytes=%d", len(pages), copied)
	}
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	enabled := false
	cfg := Config{UFFDHotset: &enabled}
	cloned := cfg.normalized()
	enabled = true
	if cloned.uffdHotsetEnabled() || !cfg.uffdHotsetEnabled() || cfg.Equal(cloned) {
		t.Fatal("config copy changed the hotset override")
	}
	t.Setenv("CELLGLEN_UFFD_HOTSET", "off")
	if cfg.uffdHotsetEnabled() {
		t.Fatal("environment override did not disable learning and prefill")
	}
}
