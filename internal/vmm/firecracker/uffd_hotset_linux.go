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
// Both RAM hits and local file reads run inline on the poller.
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

func (b *HotSetUFFDBacking) TryReadAt(dst []byte, off int64) (bool, error) {
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return false, io.ErrUnexpectedEOF
	}
	if b.Hot == nil {
		return b.SparseFileUFFDBacking.TryReadAt(dst, off)
	}
	chunks := b.Hot.chunks.Load()
	for chunks != nil && len(dst) != 0 {
		chunk := (*chunks)[uint64(off/UFFDHotChunkSize)]
		start := off % UFFDHotChunkSize
		if start >= int64(len(chunk)) {
			break
		}
		n := copy(dst, chunk[start:])
		off, dst = off+int64(n), dst[n:]
	}
	if len(dst) == 0 {
		return true, nil
	}
	return b.SparseFileUFFDBacking.TryReadAt(dst, off)
}

func (b *HotSetUFFDBacking) ReadAt(dst []byte, off int64) error {
	_, err := b.TryReadAt(dst, off)
	return err
}
