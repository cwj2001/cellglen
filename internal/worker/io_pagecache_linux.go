//go:build linux

package worker

import (
	"io"
	"math"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

type PageCacheIsolatorOptions struct {
	ChunkBytes         int64 // Zero selects 4 MiB. Round up to at least one page.
	MinDropBytes       int64 // Defer writer hints until this many bytes have been written.
	SharedReadOnlyBase bool
	Disabled           bool
}

// PageCacheStats counts completed writeback and successful DONTNEED ranges,
// not physical evictions. Calls include failed attempts.
type PageCacheStats struct {
	BytesWritten, BytesRead, BytesFlushed, BytesDropped int64
	FlushCalls, DropCalls, Errors                       int64
	Unsupported                                         bool
}

// StreamPageCacheIsolator borrows a file for one sequential stream. The caller
// owns the file and must not move its offset until Close or Finish returns.
// SharedReadOnlyBase and Disabled are pure pass-through: no sync_file_range or
// fadvise, even at Close. Never evict a template shared by other VMs.
type StreamPageCacheIsolator struct {
	mu     sync.Mutex
	file   *os.File
	reader bool
	stats  PageCacheStats

	raw          syscall.RawConn // nil once hints are disabled or unsupported
	windows      func(uintptr)
	chunk        int64
	minDropBytes int64
	start        int64
	mark         int64 // end of the last whole chunk
	end          int64
}

func NewPageCacheDropWriter(f *os.File, opts PageCacheIsolatorOptions) (*StreamPageCacheIsolator, error) {
	return newPageCacheIsolator(f, opts, false)
}

func NewPageCacheOneShotReader(f *os.File, opts PageCacheIsolatorOptions) (*StreamPageCacheIsolator, error) {
	return newPageCacheIsolator(f, opts, true)
}

func newPageCacheIsolator(f *os.File, opts PageCacheIsolatorOptions, reader bool) (*StreamPageCacheIsolator, error) {
	if f == nil {
		return nil, os.ErrInvalid
	}
	s := &StreamPageCacheIsolator{file: f, reader: reader}
	if opts.Disabled || opts.SharedReadOnlyBase {
		return s, nil
	}
	page := int64(os.Getpagesize())
	n := opts.ChunkBytes
	if n == 0 {
		n = 4 << 20
	}
	// Cap the page count before multiplying, including for MaxInt64.
	s.chunk = min((max(n, 1)-1)/page+1, math.MaxInt64/page) * page
	if off, err := f.Seek(0, io.SeekCurrent); err == nil && off > 0 {
		s.start = off
	}
	s.mark, s.end = s.start, s.start

	// Control pins the descriptor without switching a pipe to blocking I/O.
	raw, err := f.SyscallConn()
	if !s.hintOK(err) {
		return s, nil
	}
	s.raw = raw
	if reader {
		s.windows = s.readWindows
		s.hintOK(raw.Control(func(fd uintptr) {
			s.hintOK(unix.Fadvise(int(fd), 0, 0, unix.FADV_SEQUENTIAL))
		}))
	} else {
		s.windows = s.writeWindows
		s.minDropBytes = opts.MinDropBytes
	}
	return s, nil
}

func (s *StreamPageCacheIsolator) Stats() PageCacheStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func (s *StreamPageCacheIsolator) Write(p []byte) (int, error) { return s.transfer(p, false) }
func (s *StreamPageCacheIsolator) Read(p []byte) (int, error)  { return s.transfer(p, true) }

func (s *StreamPageCacheIsolator) transfer(p []byte, read bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return 0, os.ErrClosed
	}
	if read != s.reader {
		return 0, os.ErrInvalid
	}
	var n int
	var err error
	if read {
		n, err = s.file.Read(p)
		s.stats.BytesRead += min(int64(n), math.MaxInt64-s.stats.BytesRead)
	} else {
		n, err = s.file.Write(p)
		s.stats.BytesWritten += min(int64(n), math.MaxInt64-s.stats.BytesWritten)
	}
	if s.raw != nil && n > 0 {
		s.end += min(int64(n), math.MaxInt64-s.end)
		if s.end-s.mark >= s.chunk && s.end-s.start >= s.minDropBytes {
			s.hintOK(s.raw.Control(s.windows))
		}
	}
	return n, err
}

func (s *StreamPageCacheIsolator) hintOK(err error) bool {
	if err == nil {
		return true
	}
	s.stats.Errors++
	switch err {
	case unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP, unix.ESPIPE:
		s.stats.Unsupported = true
		s.raw = nil
	}
	return false
}

// A zero length means through EOF, not an empty range.
func (s *StreamPageCacheIsolator) drop(fd uintptr, start, end int64) int64 {
	if s.raw == nil || start >= end {
		return 0
	}
	s.stats.DropCalls++
	if !s.hintOK(unix.Fadvise(int(fd), start, end-start, unix.FADV_DONTNEED)) {
		return 0
	}
	return end - start
}

func syncFileRange(fd int, off, n int64, flags int) (err error) {
	for {
		if err = unix.SyncFileRange(fd, off, n, flags); err != unix.EINTR {
			return err
		}
	}
}

// Only a successful wait advances the completed prefix, never async submission.
func (s *StreamPageCacheIsolator) waitThrough(fd uintptr, end int64) {
	const flags = unix.SYNC_FILE_RANGE_WAIT_BEFORE | unix.SYNC_FILE_RANGE_WRITE | unix.SYNC_FILE_RANGE_WAIT_AFTER
	start := s.start + s.stats.BytesFlushed
	s.stats.FlushCalls++
	if s.hintOK(syncFileRange(int(fd), start, end-start, flags)) {
		s.stats.BytesFlushed = end - s.start
	}
}

func (s *StreamPageCacheIsolator) writeWindows(fd uintptr) {
	for s.raw != nil && s.end-s.mark >= s.chunk {
		// Submit the newest window before waiting on its predecessor.
		s.stats.FlushCalls++
		s.hintOK(syncFileRange(int(fd), s.mark, s.chunk, unix.SYNC_FILE_RANGE_WRITE))
		if s.raw != nil && s.mark > s.start {
			s.waitThrough(fd, s.mark)
			s.stats.BytesDropped += s.drop(fd, s.mark-s.chunk, s.mark)
		}
		s.mark += s.chunk
	}
}

func (s *StreamPageCacheIsolator) readWindows(fd uintptr) {
	mask := int64(os.Getpagesize() - 1)
	for s.raw != nil && s.end-s.mark >= s.chunk {
		start := s.mark &^ mask
		if start < s.start {
			start += mask + 1 // leave the partial first page for Finish
		}
		s.mark += s.chunk
		s.stats.BytesDropped += s.drop(fd, start, s.mark&^mask)
	}
}

func (s *StreamPageCacheIsolator) finish(fd uintptr) {
	if !s.reader {
		s.waitThrough(fd, s.end)
		// A successful final hint covers all earlier windows, including gaps.
		dropped := s.drop(fd, s.start, s.end)
		s.stats.BytesDropped = max(s.stats.BytesDropped, dropped)
		return
	}
	start := s.start
	if s.mark > s.start {
		mask := int64(os.Getpagesize() - 1)
		s.stats.BytesDropped += s.drop(fd, s.start, (s.start+mask)&^mask)
		start = s.mark &^ mask
	}
	s.stats.BytesDropped += s.drop(fd, start, s.end)
}

// Finish completes outstanding hints once. It neither closes nor fsyncs the file.
func (s *StreamPageCacheIsolator) Finish() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raw != nil && s.end > s.start && s.end-s.start >= s.minDropBytes {
		s.hintOK(s.raw.Control(s.finish))
	}
	s.file, s.raw, s.windows = nil, nil, nil
	return nil
}

// Close is equivalent to Finish. The caller still owns the file.
func (s *StreamPageCacheIsolator) Close() error { return s.Finish() }
