package worker

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

const (
	maxRetained = 256
	vmLogTTL    = 15 * time.Minute
)

// A serial inode belongs to one run, even across same-ID rewinds. Keep its
// stat result, not an open descriptor or a path to look up after teardown.
type vmLogRecord struct {
	diagnostics.SandboxLogs
	serial os.FileInfo
}

// The helper owns live serial files. Retain only bounded, immutable projections
// of the last runs; no per-VM polling, background goroutines or creation work.
type diagRing struct {
	mu      sync.Mutex
	next    int
	entries [maxRetained]*vmLogRecord
}

func (r *diagRing) record(logs vmLogRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if logs.Exit.Reason == "stopped" {
		// Concurrent teardown may already have retired the OOM counters.
		// A generic stop must not obscure evidence from the same run.
		if prev := r.recentLocked(logs.SandboxID, logs.Exit.Timestamp); prev != nil &&
			prev.Exit.Reason != "stopped" && os.SameFile(prev.serial, logs.serial) {
			return
		}
	}
	r.entries[r.next] = &logs
	r.next = (r.next + 1) % maxRetained
}

func (r *diagRing) recent(id string, now time.Time) diagnostics.SandboxLogs {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry := r.recentLocked(id, now); entry != nil {
		return entry.SandboxLogs
	}
	return diagnostics.SandboxLogs{SandboxID: id}
}

func (r *diagRing) recentLocked(id string, now time.Time) *vmLogRecord {
	for offset := 1; offset <= maxRetained; offset++ {
		idx := (r.next + maxRetained - offset) % maxRetained
		entry := r.entries[idx]
		if entry == nil {
			continue
		}
		if !now.Before(entry.Exit.Timestamp.Add(vmLogTTL)) {
			r.entries[idx] = nil
			continue
		}
		if entry.SandboxID == id {
			return entry
		}
	}
	return nil
}

// SandboxLogs is read-only, even for a sandbox whose original run is gone.
func (f *Firecracker) SandboxLogs(ctx context.Context, id string) diagnostics.SandboxLogs {
	now := time.Now()
	logs := f.readVMLogs(ctx, id, false).SandboxLogs
	if logs.Exit == nil {
		previous := f.diagnostics.recent(id, now)
		if logs.SerialAt.IsZero() {
			return previous
		}
		// A same-ID resume or rewind has a new serial inode. Keep the
		// previous exit, but never mix its tail into the current run.
		logs.Exit = previous.Exit
	}
	if logs.Exit != nil && !now.Before(logs.Exit.Timestamp.Add(vmLogTTL)) {
		return diagnostics.SandboxLogs{SandboxID: id}
	}
	return logs
}
