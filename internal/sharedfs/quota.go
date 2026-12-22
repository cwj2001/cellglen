package sharedfs

import (
	"math"
	"sync"
	"syscall"
)

// QuotaTracker counts logical bytes (including holes) and directory entries,
// excluding the export root. The lock covers stat, limit check, syscall and
// accounting as one transaction across every session, not network I/O.
type QuotaTracker struct {
	mu                  sync.Mutex
	bytes, inodes       int64
	maxBytes, maxInodes int64
	openFiles           int
	// An unlinked file still consumes storage until its last handle closes.
	open map[uint64]int
}

func (q *QuotaTracker) check(bytes, inodes int64) error {
	if bytes > q.maxBytes-q.bytes || inodes > q.maxInodes-q.inodes {
		return syscall.ENOSPC
	}
	return nil
}

func (q *QuotaTracker) scanEntry(size int64) error {
	if size < 0 || size > math.MaxInt64-q.bytes || q.inodes >= maxExportInodes {
		return syscall.EOVERFLOW
	}
	if err := q.check(size, 1); err != nil {
		return err
	}
	q.bytes += size
	q.inodes++
	return nil
}

func (q *QuotaTracker) resize(old, next int64) {
	q.bytes += next - old
}

func (q *QuotaTracker) remove(ino uint64, size int64) {
	if q.open[ino] == 0 {
		q.bytes -= size
		q.inodes--
	}
}

func (q *QuotaTracker) statfs(readOnly bool) StatFS {
	stats := StatFS{Bytes: max(q.bytes, q.maxBytes), Inodes: max(q.inodes, q.maxInodes)}
	// Read-only trees need not have been scanned. Their uncharged contents
	// are not evidence of writable space, even on a shared quota tracker.
	if !readOnly {
		stats.FreeBytes = max(0, q.maxBytes-q.bytes)
		stats.FreeInodes = max(0, q.maxInodes-q.inodes)
	}
	return stats
}
