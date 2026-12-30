//go:build !linux

package worker

import (
	"math"
	"os"
	"sync"
)

type PageCacheIsolatorOptions struct {
	ChunkBytes         int64
	MinDropBytes       int64
	SharedReadOnlyBase bool
	Disabled           bool
}

type PageCacheStats struct {
	BytesWritten, BytesRead, BytesFlushed, BytesDropped int64
	FlushCalls, DropCalls, Errors                       int64
	Unsupported                                         bool
}

// StreamPageCacheIsolator borrows a file for one sequential stream. Outside
// Linux all modes, including SharedReadOnlyBase and Disabled, pass through
// without cache hints. Close and Finish never close the caller's file.
type StreamPageCacheIsolator struct {
	mu     sync.Mutex
	file   *os.File
	reader bool
	stats  PageCacheStats
}

func NewPageCacheDropWriter(f *os.File, opts PageCacheIsolatorOptions) (*StreamPageCacheIsolator, error) {
	return newPageCacheIsolator(f, false)
}

func NewPageCacheOneShotReader(f *os.File, opts PageCacheIsolatorOptions) (*StreamPageCacheIsolator, error) {
	return newPageCacheIsolator(f, true)
}

func newPageCacheIsolator(f *os.File, reader bool) (*StreamPageCacheIsolator, error) {
	if f == nil {
		return nil, os.ErrInvalid
	}
	return &StreamPageCacheIsolator{file: f, reader: reader, stats: PageCacheStats{Unsupported: true}}, nil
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
	if read {
		n, err := s.file.Read(p)
		s.stats.BytesRead += min(int64(n), math.MaxInt64-s.stats.BytesRead)
		return n, err
	}
	n, err := s.file.Write(p)
	s.stats.BytesWritten += min(int64(n), math.MaxInt64-s.stats.BytesWritten)
	return n, err
}

func (s *StreamPageCacheIsolator) Finish() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.file = nil
	return nil
}

func (s *StreamPageCacheIsolator) Close() error { return s.Finish() }
