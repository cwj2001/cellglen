//go:build linux

package worker

import (
	"container/list"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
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
	stamp fcFileStamp
	set   firecracker.TemplateHotSet
	bytes int
	elem  *list.Element // nil until the fill completes
}

func (c *fcTemplateHotCache) open(path string) (firecracker.UFFDBacking, error) {
	if c.maxBytes < fcDiffChunkSize || strings.EqualFold(strings.TrimSpace(os.Getenv("CELLGLEN_UFFD_HOTSET")), "off") {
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
	base, err := firecracker.NewSparseFileUFFDBacking(image.File, image.before.Size, true)
	if err == nil {
		err = image.unchanged()
	}
	if err != nil {
		return nil, errors.Join(err, image.Close())
	}
	stamp, ok := fcStampFromStat(&image.before)
	if !ok || !fcStampSettled(stamp, now) {
		return base, nil
	}
	c.mu.Lock()
	e := c.entries[stamp]
	if e != nil && e.elem != nil {
		c.lru.MoveToFront(e.elem)
	}
	c.mu.Unlock()
	if e != nil {
		return &firecracker.HotSetUFFDBacking{SparseFileUFFDBacking: base, Hot: &e.set}, nil
	}
	return &fcTemplateLearner{SparseFileUFFDBacking: base, image: image, cache: c, stamp: stamp}, nil
}

// The poller only plans sparse spans. Record the demand address on the
// read worker: proven holes need neither a pread nor a slot in the hot set.
type fcTemplateLearner struct {
	*firecracker.SparseFileUFFDBacking
	image *fcImage
	cache *fcTemplateHotCache
	stamp fcFileStamp
	hint  HotChunkHint
	once  sync.Once
}

func (b *fcTemplateLearner) hotChunkHint() *HotChunkHint { return &b.hint }
func (b *fcTemplateLearner) sealStartup()                { b.once.Do(b.seal) }

func (*fcTemplateLearner) TryReadAt([]byte, int64) (bool, error) { return false, nil }

func (b *fcTemplateLearner) ReadAt(dst []byte, off int64) error {
	if err := b.SparseFileUFFDBacking.ReadAt(dst, off); err != nil {
		return err
	}
	if len(dst) != 0 && !b.hint.sealed.Load() {
		b.hint.Record(off)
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

// HotChunkHint bounds a wake to 256 x 64 KiB (16 MiB). Do not queue
// speculative I/O behind other fills or keep a worker alive when idle.
func (b *fcTemplateLearner) seal() {
	c := b.cache
	hot := b.hint.Seal()
	hot = hot[:min(len(hot), c.maxBytes/fcDiffChunkSize)]
	if len(hot) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[b.stamp] != nil || c.loading >= 4 {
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
	e := &fcTemplateHotEntry{stamp: b.stamp, bytes: cost}
	if c.entries == nil {
		c.entries = make(map[fcFileStamp]*fcTemplateHotEntry)
	}
	c.entries[e.stamp] = e
	c.bytes += cost
	c.loading++
	c.wg.Go(func() {
		chunks := fcReadTemplateHotSet(&image, hot)
		image.Close()
		c.mu.Lock()
		defer c.mu.Unlock()
		c.loading--
		if chunks == nil {
			delete(c.entries, e.stamp)
			c.bytes -= cost
			return
		}
		e.set.Publish(chunks)
		e.elem = c.lru.PushFront(e)
	})
}

func fcReadTemplateHotSet(image *fcImage, hot []uint64) map[uint64][]byte {
	chunks := make(map[uint64][]byte, len(hot))
	slab := make([]byte, len(hot)*fcDiffChunkSize)
	for _, idx := range hot {
		off := int64(idx) * fcDiffChunkSize
		n := min(fcDiffChunkSize, image.before.Size-off)
		data := slab[:n:n]
		slab = slab[fcDiffChunkSize:]
		if _, err := image.ReadAt(data, off); err != nil {
			return nil
		}
		chunks[idx] = data
	}
	if image.unchanged() != nil {
		return nil
	}
	return chunks
}
