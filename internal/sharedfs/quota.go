package sharedfs

import (
	"math"
	"sync"
	"syscall"
)

// QuotaTracker counts logical bytes (including holes) and directory entries,
// excluding the export root. The lock protects namespace changes, the handle
// tables and the ledger, including growth reserved by outstanding writes.
type QuotaTracker struct {
	mu                  sync.Mutex
	external            bool // Storage enforces space limits; still share namespace and handle policy.
	bytes, inodes       int64
	maxBytes, maxInodes int64
	openFiles           int
	openFilesBySandbox  map[string]int
	// An unlinked file still consumes storage until its last handle closes.
	open   map[uint64]*openInode
	scopes map[*grant]struct{} // Subdirectory pins whose depth can change on rename.
}

// All aliases and streams share the same size transaction for a local inode.
// Only allocate a condition variable if a write actually contends.
type openInode struct {
	refs    int
	writing bool
	idle    *sync.Cond
}

// Called with mu held. Waiting drops mu, so callers resolving by name must
// look up the entry again if this returns true.
func (q *QuotaTracker) waitWriter(ino uint64) bool {
	f := q.open[ino]
	if f == nil || !f.writing {
		return false
	}
	if f.idle == nil {
		f.idle = sync.NewCond(&q.mu)
	}
	for f.writing {
		f.idle.Wait()
	}
	return true
}

// A single sandbox can use at most half the export's handles, rounded up so
// that even a one-handle export remains usable. Every policy checks against
// the shared counts, including on live read-only views after a reload.
func (q *QuotaTracker) checkOpen(sandboxID string, exportLimit int) error {
	if q.openFiles >= exportLimit || q.openFilesBySandbox[sandboxID] >= exportLimit/2+exportLimit%2 {
		return syscall.EMFILE
	}
	return nil
}

func (q *QuotaTracker) opened(sandboxID string) {
	if q.openFilesBySandbox == nil {
		q.openFilesBySandbox = make(map[string]int)
	}
	q.openFilesBySandbox[sandboxID]++
	q.openFiles++
}

func (q *QuotaTracker) closed(sandboxID string) {
	if n := q.openFilesBySandbox[sandboxID]; n == 1 {
		delete(q.openFilesBySandbox, sandboxID)
	} else {
		q.openFilesBySandbox[sandboxID] = n - 1
	}
	q.openFiles--
}

func (q *QuotaTracker) check(bytes, inodes int64) error {
	if q.external {
		return nil
	}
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
	q.charge(size, 1)
	return nil
}

func (q *QuotaTracker) charge(bytes, inodes int64) {
	if !q.external {
		q.bytes += bytes
		q.inodes += inodes
	}
}

func (q *QuotaTracker) remove(ino uint64, size int64) {
	if q.open[ino] == nil {
		q.charge(-size, -1)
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
