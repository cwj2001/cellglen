package worker

import (
	"context"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

const (
	maxRetained = 256
	vmLogTTL    = 15 * time.Minute
)

// The helper owns live serial files. Retain only bounded, immutable projections
// of the last runs; no per-VM polling, background goroutines or creation work.
type diagRing struct {
	mu      sync.Mutex
	next    int
	entries [maxRetained]*diagnostics.SandboxLogs
}

func (r *diagRing) record(logs diagnostics.SandboxLogs) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.next] = &logs
	r.next = (r.next + 1) % maxRetained
}

func (r *diagRing) recent(id string, now time.Time) diagnostics.SandboxLogs {
	r.mu.Lock()
	defer r.mu.Unlock()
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
			return *entry
		}
	}
	return diagnostics.SandboxLogs{SandboxID: id}
}

// SandboxLogs is read-only, even for a sandbox whose original run is gone.
func (f *Firecracker) SandboxLogs(ctx context.Context, id string) diagnostics.SandboxLogs {
	now := time.Now()
	logs := f.readVMLogs(ctx, id, false)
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
