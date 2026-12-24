//go:build linux

package firecracker

import (
	"io"
	"sync/atomic"
)

const (
	UFFDHotChunkSize    = 64 << 10
	uffdDefaultPrefetch = 64 << 10
	uffdHotPrefetch     = uffdDefaultPrefetch
)

// TemplateHotSet shares one immutable table across restores. Eviction drops
// the bytes even for running VMs; only an in-progress copy retains its view.
type TemplateHotSet struct {
	chunks atomic.Pointer[uffdHotChunks]
}

// Publish transfers ownership of complete UFFDHotChunkSize windows (the last
// one may end at EOF), keyed by chunk number. A nil table evicts the set.
func (s *TemplateHotSet) Publish(chunks map[uint64][]byte) {
	if chunks == nil {
		s.chunks.Store(nil)
		return
	}
	table := uffdHotChunks(chunks)
	s.chunks.Store(&table)
}

type uffdHotChunks map[uint64][]byte

// window returns a view if one immutable chunk covers the read. Multiple
// chunks can cover it too, but the caller must assemble them in scratch.
func (c uffdHotChunks) window(off, n int64) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	chunk := c[uint64(off/UFFDHotChunkSize)]
	start := off % UFFDHotChunkSize
	if start >= int64(len(chunk)) {
		return nil, false
	}
	if n <= int64(len(chunk))-start {
		return chunk[start : start+n : start+n], true
	}
	for n > int64(len(chunk))-start {
		if len(chunk) != UFFDHotChunkSize {
			return nil, false
		}
		next := (off/UFFDHotChunkSize + 1) * UFFDHotChunkSize
		n -= next - off
		off, start = next, 0
		chunk = c[uint64(off/UFFDHotChunkSize)]
	}
	return nil, true
}

func (c uffdHotChunks) copyAt(dst []byte, off int64) {
	for len(dst) != 0 {
		chunk := c[uint64(off/UFFDHotChunkSize)]
		n := copy(dst, chunk[off%UFFDHotChunkSize:])
		off, dst = off+int64(n), dst[n:]
	}
}

// HotSetUFFDBacking borrows the hot set and owns the pinned sparse backing.
// Only proven RAM hits run inline; cold windows go to a read worker.
type HotSetUFFDBacking struct {
	*SparseFileUFFDBacking
	Hot *TemplateHotSet
}

func (b *HotSetUFFDBacking) PlanBatch(off, n, page int64) (int64, bool, error) {
	n, zero, err := b.SparseFileUFFDBacking.PlanBatch(off, n, page)
	if err != nil {
		return 0, false, err
	}
	// Hot and cold faults have the same window. Look up chunks only at copy time.
	return min(n, max(page, uffdHotPrefetch/page*page)), zero, nil
}

func (b *HotSetUFFDBacking) hotChunks() uffdHotChunks {
	if b.Hot != nil {
		if table := b.Hot.chunks.Load(); table != nil {
			return *table
		}
	}
	return nil
}

func (b *HotSetUFFDBacking) TryReadAt(dst []byte, off int64) (bool, error) {
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return false, io.ErrUnexpectedEOF
	}
	if len(dst) == 0 {
		return true, nil
	}
	chunks := b.hotChunks()
	view, ok := chunks.window(off, int64(len(dst)))
	if !ok {
		return false, nil
	}
	if view != nil {
		copy(dst, view)
	} else {
		chunks.copyAt(dst, off)
	}
	return true, nil
}

func (b *HotSetUFFDBacking) ReadAt(dst []byte, off int64) error {
	ok, err := b.TryReadAt(dst, off)
	if ok || err != nil {
		return err
	}
	return b.SparseFileUFFDBacking.ReadAt(dst, off)
}
