package worker

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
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
	owner  core.ExecutionOwner
}

type pendingLogKey struct {
	id    string
	owner core.ExecutionOwner
}

type terminalLogKey struct{}

// WithTerminalLogCapture gives one exclusive removal (or failed start) its
// own result slot. Only the synchronous teardown of this run may fill it.
// An earlier authenticated observation survives even if the jail is gone.
func WithTerminalLogCapture(ctx context.Context, id string, obs *UnexpectedExitObservation) (context.Context, *diagnostics.SandboxLogs) {
	result := &diagnostics.SandboxLogs{SandboxID: id}
	if obs != nil && obs.Exited {
		e := &diagnostics.VMExit{Timestamp: obs.ObservedAt, OOMKilled: obs.OOMKilled, Signal: obs.Signal, ExitCode: obs.ExitCode}
		if e.Timestamp.IsZero() {
			e.Timestamp = time.Now().UTC()
		}
		if e.Signal != 0 {
			e.ExitCode = nil
		}
		switch {
		case e.OOMKilled:
			e.Reason = "oom_killed"
		case e.Signal != 0:
			e.Reason = "signaled"
		case e.ExitCode != nil:
			e.Reason = "exited"
		default:
			e.Reason = "stopped"
		}
		if e.Valid() {
			result.Exit = e
		}
	}
	return context.WithValue(ctx, terminalLogKey{}, result), result
}

// CaptureTerminalLogs combines the final cgroup/wait observation with the
// admission proof before publishing either the ring entry or the result.
func CaptureTerminalLogs(ctx context.Context, logs diagnostics.SandboxLogs) diagnostics.SandboxLogs {
	result, _ := ctx.Value(terminalLogKey{}).(*diagnostics.SandboxLogs)
	if result == nil || result.SandboxID != logs.SandboxID {
		return logs
	}
	*result = mergeRunLogs(logs, *result)
	return *result
}

func mergeRunLogs(logs, prior diagnostics.SandboxLogs) diagnostics.SandboxLogs {
	if len(logs.SerialTail) == 0 && len(prior.SerialTail) != 0 {
		logs.SerialAt, logs.SerialTail = prior.SerialAt, prior.SerialTail
	}
	if observed := prior.Exit; observed != nil {
		if logs.Exit == nil || logs.Exit.Reason == "stopped" {
			logs.Exit = observed
		} else if observed.Reason != "stopped" {
			exit := *observed
			if exit.Signal == 0 && exit.ExitCode == nil {
				exit.Signal, exit.ExitCode = logs.Exit.Signal, logs.Exit.ExitCode
			}
			if logs.Exit.OOMKilled {
				exit.OOMKilled, exit.Reason = true, "oom_killed"
			}
			logs.Exit = &exit
		}
	}
	return logs
}

// The helper owns live serial files. Retain only bounded, immutable projections
// of the last runs; no per-VM polling or background goroutines.
type diagRing struct {
	mu      sync.Mutex
	next    int
	entries [maxRetained]*vmLogRecord
	pending map[pendingLogKey]*vmLogRecord
	windows map[string]*logWindow
}

// Entries exist only during reads or same-ID replacements. A replacement
// invalidates overlapping reads without waiting for console or cgroup I/O.
type logWindow struct{ users, replacing, generation int }

func (r *diagRing) enter(id string, replace bool) func() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.windows == nil {
		r.windows = make(map[string]*logWindow)
	}
	w := r.windows[id]
	if w == nil {
		w = new(logWindow)
		r.windows[id] = w
	}
	if replace {
		w.replacing++
		w.generation++
	} else if w.replacing != 0 {
		return nil
	}
	w.users++
	generation := w.generation
	return func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		if replace {
			w.replacing--
		}
		w.users--
		if w.users == 0 {
			delete(r.windows, id)
		}
		return generation == w.generation
	}
}

func (r *diagRing) record(ctx context.Context, logs vmLogRecord, confirmed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := pendingLogKey{logs.SandboxID, logs.owner}
	if p := r.pending[key]; p != nil {
		delete(r.pending, key)
		if logs.serial == nil || os.SameFile(p.serial, logs.serial) {
			logs.SandboxLogs = mergeRunLogs(logs.SandboxLogs, p.SandboxLogs)
			logs.serial = p.serial
		}
	}
	// A successful kill may precede failed network, volume or journal
	// settlement. A new birth clears the entry before spawn (forget).
	prev := r.recentLocked(logs.SandboxID, time.Now())
	sameRun := prev != nil && prev.owner == logs.owner && (os.SameFile(prev.serial, logs.serial) ||
		logs.serial == nil && logs.owner.Generation != 0)
	if sameRun {
		logs.SandboxLogs = mergeRunLogs(logs.SandboxLogs, prev.SandboxLogs)
		logs.serial = prev.serial
	}
	logs.SandboxLogs = CaptureTerminalLogs(ctx, logs.SandboxLogs)
	if !confirmed {
		// Kill can unlink the jail before reporting an error. Hold the
		// evidence privately; only a confirmed retry may publish it.
		if logs.Exit != nil && len(r.pending) < maxRetained {
			if r.pending == nil {
				r.pending = make(map[pendingLogKey]*vmLogRecord)
			}
			r.pending[key] = &logs
		}
		return
	}
	if sameRun {
		*prev = logs
	} else if logs.Exit != nil {
		r.entries[r.next] = &logs
		r.next = (r.next + 1) % maxRetained
	}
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

// A new birth invalidates even an unexpired stop of the same sandbox ID.
func (r *diagRing) forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key := range r.pending {
		if key.id == id {
			delete(r.pending, key)
		}
	}
	for idx, entry := range r.entries {
		if entry != nil && entry.SandboxID == id {
			r.entries[idx] = nil
		}
	}
}

// SandboxLogs inspects the current run only. In particular, a missing serial
// file during a rewind or wake does not authorize reading the previous run.
func (f *Firecracker) SandboxLogs(ctx context.Context, id string) diagnostics.SandboxLogs {
	finish := f.diagnostics.enter(id, false)
	if finish != nil {
		logs := f.readVMLogs(ctx, id, false)
		if finish() {
			return logs.SandboxLogs
		}
	}
	return diagnostics.SandboxLogs{SandboxID: id}
}

// TerminalSandboxLogs is only for callers that have proved a terminal binding.
func (f *Firecracker) TerminalSandboxLogs(id string) diagnostics.SandboxLogs {
	return f.diagnostics.recent(id, time.Now())
}
