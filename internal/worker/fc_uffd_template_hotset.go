//go:build linux

package worker

import (
	"container/list"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"time"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const (
	fcMaxTemplateHotChunks = 384 // 24 MiB, independent of the diff hint budget.
	fcMaxTemplateHotSpans  = 512
	fcMaxPrefillBytes      = firecracker.UFFDDefaultPrefillMaxBytes
)

var fcNodeTemplateHotSets = fcTemplateHotCache{maxBytes: 256 << 20}

// One entry per pinned file identity, never per pathname. The LRU tracks
// restore activity, not individual faults. In-flight fills are also charged.
type fcTemplateHotCache struct {
	mu       sync.Mutex
	maxBytes int
	bytes    int
	loading  int
	entries  map[fcFileStamp]*fcTemplateHotEntry
	lru      list.List
	wg       sync.WaitGroup
}

type fcTemplateHotEntry struct {
	stamp      fcFileStamp
	indexOnce  sync.Once
	boundaries []int64
	indexErr   error
	learners   int
	set        firecracker.TemplateHotSet
	bytes      int
	elem       *list.Element // nil until the fill completes
}

func (c *fcTemplateHotCache) open(path string, hotset bool) (firecracker.UFFDBacking, error) {
	if !hotset || c.maxBytes < fcDiffChunkSize {
		return fcBuildSparseMemBacking(path)
	}
	// A slow sparse scan must not age an ambiguous stamp into eligibility.
	return c.openAt(path, time.Now())
}

func (c *fcTemplateHotCache) openAt(path string, now time.Time) (firecracker.UFFDBacking, error) {
	image, err := openFCImage(path, os.O_RDONLY, fcDiffMaxLogicalBytes)
	if err != nil {
		return nil, err
	}
	backing, err := c.openHotSet(image, now)
	if backing == nil && err == nil {
		backing, err = firecracker.NewSparseFileUFFDBacking(image.File, image.before.Size, true)
		if err == nil {
			err = image.unchanged()
		}
	}
	if err != nil {
		return nil, errors.Join(err, image.Close())
	}
	return backing, nil
}

// openHotSet consumes image only when it returns a backing. An ineligible
// image falls back to the caller's preferred cold backing.
func (c *fcTemplateHotCache) openHotSet(image *fcImage, now time.Time) (firecracker.UFFDBacking, error) {
	if c.maxBytes < fcDiffChunkSize {
		return nil, nil
	}
	stamp, ok := fcStampFromStat(&image.before)
	if !ok || !fcStampSettled(stamp, now) {
		return nil, nil
	}
	e, learn := c.acquire(stamp)
	var base *firecracker.SparseFileUFFDBacking
	// Concurrent first restores share the scan without blocking other stamps.
	e.indexOnce.Do(func() {
		base, e.indexErr = firecracker.NewSparseFileUFFDBacking(image.File, stamp.size, true)
		if e.indexErr == nil {
			e.boundaries = base.Boundaries()
		}
	})
	err := e.indexErr
	if err == nil {
		err = image.unchanged()
	}
	if err != nil {
		if learn {
			c.mu.Lock()
			c.releaseLearner(e)
			c.mu.Unlock()
		}
		return nil, err
	}
	if base == nil {
		base = firecracker.NewSparseFileUFFDBackingWithBoundaries(image.File, stamp.size, true, e.boundaries)
	}
	if learn {
		return &fcTemplateLearner{SparseFileUFFDBacking: base, image: image, cache: c, entry: e}, nil
	}
	return &firecracker.HotSetUFFDBacking{SparseFileUFFDBacking: base, Hot: &e.set}, nil
}

func (c *fcTemplateHotCache) acquire(stamp fcFileStamp) (*fcTemplateHotEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[fcFileStamp]*fcTemplateHotEntry)
	}
	e := c.entries[stamp]
	if e == nil {
		e = &fcTemplateHotEntry{stamp: stamp}
		c.entries[stamp] = e
	}
	if e.bytes == 0 {
		e.learners++
		return e, true
	}
	if e.elem != nil {
		c.lru.MoveToFront(e.elem)
	}
	return e, false
}

// Called with c.mu held. Don't retain uncharged indexes after failed or empty wakes.
func (c *fcTemplateHotCache) releaseLearner(e *fcTemplateHotEntry) {
	e.learners--
	if e.learners == 0 && e.bytes == 0 && c.entries[e.stamp] == e {
		delete(c.entries, e.stamp)
	}
}

// Record demand reads on the read worker. Proven holes neither read nor learn.
type fcTemplateLearner struct {
	*firecracker.SparseFileUFFDBacking
	image *fcImage
	cache *fcTemplateHotCache
	entry *fcTemplateHotEntry
	hint  HotChunkHint
	pages fcPageSpanOrder
	once  sync.Once
}

func (b *fcTemplateLearner) hotChunkHint() *HotChunkHint { return &b.hint }
func (b *fcTemplateLearner) sealStartup()                { b.once.Do(b.seal) }

func (b *fcTemplateLearner) TryReadAt(dst []byte, off int64) (bool, error) {
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return false, io.ErrUnexpectedEOF
	}
	return len(dst) == 0, nil
}

func (b *fcTemplateLearner) ReadAt(dst []byte, off int64) error {
	if err := b.SparseFileUFFDBacking.ReadAt(dst, off); err != nil {
		return err
	}
	if len(dst) != 0 && !b.hint.sealed.Load() {
		b.pages.record(b.SparseFileUFFDBacking, off, int64(len(dst)))
		b.hint.record(off, fcMaxTemplateHotChunks)
		if b.hint.sealed.Load() {
			b.sealStartup()
		}
	}
	return nil
}

func (b *fcTemplateLearner) Close() error {
	b.sealStartup()
	return b.SparseFileUFFDBacking.Close()
}

// Do not queue speculative I/O behind other fills or keep a worker alive when idle.
func (b *fcTemplateLearner) seal() {
	c, e := b.cache, b.entry
	limit := min(fcMaxTemplateHotChunks, c.maxBytes/fcDiffChunkSize)
	hot := b.hint.seal(limit)
	pages := b.pages.seal()
	// A demand starting mid-chunk can reach the next window. Retain those
	// tails only after reserving every higher-priority reactive hint.
	hot = fcIncludePageTails(hot, pages, limit)
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.releaseLearner(e)
	if len(hot) == 0 || e.bytes != 0 || c.entries[e.stamp] != e || c.loading >= 4 {
		return
	}
	cost := len(hot) * fcDiffChunkSize
	for c.bytes+cost > c.maxBytes {
		oldest := c.lru.Back()
		if oldest == nil {
			return // the remaining budget is in flight
		}
		old := c.lru.Remove(oldest).(*fcTemplateHotEntry)
		delete(c.entries, old.stamp)
		old.set.Publish(nil)
		c.bytes -= old.bytes
	}
	// The handler may close immediately. Duplicate the verified descriptor,
	// never reopen a name that could now refer to a rebuilt template.
	fd, err := unix.FcntlInt(b.image.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return
	}
	image := fcImage{File: os.NewFile(uintptr(fd), b.image.Name()), before: b.image.before}
	e.bytes = cost
	c.bytes += cost
	c.loading++
	c.wg.Go(func() {
		// A fill outlives the learning VM, but sustained demand must not
		// retain a duplicate descriptor and an in-flight reservation forever.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		chunks, slab := fcReadTemplateHotSet(&image, hot, ctx.Done())
		cancel()
		image.Close()
		var spans []firecracker.UFFDHotSpan
		if chunks != nil {
			spans = fcTemplatePrefillSpans(b.SparseFileUFFDBacking, pages, hot, slab)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.loading--
		if chunks == nil {
			delete(c.entries, e.stamp)
			c.bytes -= cost
			return
		}
		e.set.PublishProfile(chunks, slab, spans)
		e.elem = c.lru.PushFront(e)
	})
}

func fcReadTemplateHotSet(image *fcImage, hot []uint64, stop <-chan struct{}) (map[uint64][]byte, []byte) {
	// Physical order makes adjacent chunks contiguous in the same charged
	// slab. The separate page order determines which spans run first.
	slices.Sort(hot)
	chunks := make(map[uint64][]byte, len(hot))
	// Keep the immutable chunks in Go-managed memory so eviction cannot
	// invalidate a view borrowed by an in-flight UFFDIO_COPY.
	align := os.Getpagesize()
	slab := make([]byte, len(hot)*fcDiffChunkSize+align-1)
	start := -uintptr(unsafe.Pointer(unsafe.SliceData(slab))) & uintptr(align-1)
	slab = slab[start : int(start)+len(hot)*fcDiffChunkSize]
	for i, idx := range hot {
		if !firecracker.WaitUFFDDemandIdle(stop) {
			return nil, nil
		}
		off := int64(idx) * fcDiffChunkSize
		n := min(fcDiffChunkSize, image.before.Size-off)
		data := slab[i*fcDiffChunkSize:][:n:n]
		if _, err := image.ReadAt(data, off); err != nil {
			return nil, nil
		}
		chunks[idx] = data
	}
	if image.unchanged() != nil {
		return nil, nil
	}
	return chunks, slab
}
