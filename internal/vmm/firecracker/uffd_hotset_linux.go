//go:build linux

package firecracker

import (
	"io"
	"sync/atomic"
)

const (
	UFFDHotChunkSize    = 64 << 10
	uffdDefaultPrefetch = 64 << 10
	uffdHotPrefetch     = 256 << 10
)

// TemplateHotSet shares one immutable table across restores. Eviction drops
// the bytes even for running VMs; only an in-progress copy retains its view.
type TemplateHotSet struct {
	chunks atomic.Pointer[map[uint64][]byte]
}

// Publish transfers ownership of complete UFFDHotChunkSize windows (the last
// one may end at EOF), keyed by chunk number. A nil table evicts the set.
func (s *TemplateHotSet) Publish(chunks map[uint64][]byte) {
	if chunks == nil {
		s.chunks.Store(nil)
		return
	}
	s.chunks.Store(&chunks)
}

// HotSetUFFDBacking borrows the hot set and owns the pinned sparse backing.
// A miss always goes to a read worker, never to pread on the epoll thread.
type HotSetUFFDBacking struct {
	*SparseFileUFFDBacking
	Hot *TemplateHotSet
}

func (b *HotSetUFFDBacking) PlanBatch(off, n, page int64) (int64, bool, error) {
	n, zero, err := b.SparseFileUFFDBacking.PlanBatch(off, n, page)
	if err != nil {
		return 0, false, err
	}
	cold := min(n, max(page, uffdDefaultPrefetch/page*page))
	chunks := b.Hot.chunks.Load()
	if zero || chunks == nil || page > uffdHotPrefetch {
		return cold, zero, nil
	}
	end := off + min(n, uffdHotPrefetch)
	pos := off
	for pos < end {
		chunk := (*chunks)[uint64(pos/UFFDHotChunkSize)]
		left := int64(len(chunk)) - pos%UFFDHotChunkSize
		if left <= 0 {
			break
		}
		pos += min(left, end-pos)
	}
	if pos-off < page {
		return cold, false, nil
	}
	return (pos - off) / page * page, false, nil
}

func (b *HotSetUFFDBacking) TryReadAt(dst []byte, off int64) (bool, error) {
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return false, io.ErrUnexpectedEOF
	}
	chunks := b.Hot.chunks.Load()
	if chunks == nil {
		return false, nil
	}
	for len(dst) != 0 {
		chunk := (*chunks)[uint64(off/UFFDHotChunkSize)]
		start := off % UFFDHotChunkSize
		if start >= int64(len(chunk)) {
			return false, nil
		}
		n := copy(dst, chunk[start:])
		off, dst = off+int64(n), dst[n:]
	}
	return true, nil
}

func (b *HotSetUFFDBacking) ReadAt(dst []byte, off int64) error {
	if ok, err := b.TryReadAt(dst, off); ok || err != nil {
		return err
	}
	return b.SparseFileUFFDBacking.ReadAt(dst, off)
}
