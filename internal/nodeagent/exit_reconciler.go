package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/worker"
)

func (a *Agent) startExitReconciler() {
	inspector, ok := a.engine.(worker.UnexpectedExitInspector)
	seconds := a.cfg.UnexpectedExitSweepSeconds
	if !ok {
		return
	}
	discover := seconds >= 0
	if !discover {
		seconds = 1 // Retry only emergency removals already owned at startup.
	} else if seconds == 0 {
		seconds = 5
	}
	ctx := a.lifeCtx
	trigger := make(chan struct{}, 1)
	if discover && a.resources.SandboxCgroupMetricsEnabled() {
		a.wg.Go(func() { watchWorkloadOOM(ctx, a.resources.WorkloadOOMKillCount, trigger) })
	}
	a.wg.Go(func() {
		tick := time.NewTicker(time.Duration(seconds) * time.Second)
		defer tick.Stop()
		var cursor string
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			case <-trigger:
			}
			if ctx.Err() != nil || a.selfFenced.Load() {
				return
			}
			if !discover {
				if a.retryUnexpectedExits(ctx) == 0 {
					return
				}
				continue
			}
			cursor = a.sweepUnexpectedExits(ctx, inspector, cursor)
		}
	})
}

// This is only an accelerator. Missing or local-only counters must not
// suppress the periodic inventory. A reset establishes a new baseline.
func watchWorkloadOOM(ctx context.Context, read func() (uint64, bool), trigger chan<- struct{}) {
	previous, known := read()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		count, ok := read()
		if !ok {
			continue
		}
		if known && count > previous {
			select {
			case trigger <- struct{}{}:
			default:
			}
		}
		previous, known = count, true
	}
}

const (
	maxExitCandidates = 32
	exitWorkers       = 8
)

// These removals still own active. Their network and resident receipts may
// already be gone, so neither inventory nor a second inspection can find them.
// Count them against the same batch limit before taking on any new work.
func (a *Agent) retryUnexpectedExits(ctx context.Context) int {
	type retry struct {
		id  string
		obs *worker.UnexpectedExitObservation
	}
	a.mu.Lock()
	if len(a.pendingExits) == 0 {
		a.mu.Unlock()
		return 0
	}
	retries := make([]retry, 0, len(a.pendingExits))
	for id, obs := range a.pendingExits {
		retries = append(retries, retry{id, obs})
	}
	a.mu.Unlock()
	startup.For(len(retries), exitWorkers, func(idx int) {
		if ctx.Err() == nil {
			r := retries[idx]
			q := command{Operation: "remove", ID: r.id, Key: "remove:" + r.id}
			a.executeWithOptions(ctx, q, executionOptions{exitRetry: r.obs})
		}
	})
	return len(retries)
}

// The single sweep loop owns the cursor and joins all workers before it can
// consume another trigger. Discovery can read ahead of the dispatch deadline.
func (a *Agent) sweepUnexpectedExits(parent context.Context, inspector worker.UnexpectedExitInspector, cursor string) string {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	limit := maxExitCandidates - a.retryUnexpectedExits(ctx)
	if limit <= 0 || ctx.Err() != nil {
		return cursor
	}
	live, err := inspector.ListLiveSandboxIDs(ctx)
	if err != nil {
		slog.DebugContext(ctx, "unexpected exit inventory unavailable", "err", err)
		return cursor
	}
	const pageSize = 128
	var candidates [maxExitCandidates]string
	scan, n := cursor, 0
	for n < limit {
		rows, err := a.journal.reader().QueryContext(ctx, `SELECT id FROM bindings
			WHERE kind='instance' AND phase IN ('ready','paused') AND id>? ORDER BY id LIMIT ?`, scan, pageSize)
		if err != nil {
			return cursor
		}
		count := 0
		for n < limit && rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				break
			}
			count++
			scan = id
			if !live[id] {
				candidates[n] = id
				n++
			}
		}
		// Do not pin a WAL snapshot across any native inspection or cleanup.
		if errors.Join(err, rows.Err(), rows.Close()) != nil {
			return cursor
		}
		if count < pageSize {
			break
		}
	}
	var dispatched [maxExitCandidates]bool
	startup.For(n, exitWorkers, func(idx int) {
		if ctx.Err() == nil {
			id := candidates[idx]
			q := command{Operation: "remove", ID: id, Key: "remove:" + id}
			dispatched[idx] = true
			a.executeWithOptions(ctx, q, executionOptions{exitInspector: inspector})
		}
	})
	// Workers may start out of order. Only advance over a contiguous prefix,
	// including indeterminate probes. Wrap only after dispatching the last page.
	for idx, id := range candidates[:n] {
		if !dispatched[idx] {
			return cursor
		}
		cursor = id
	}
	if n < limit {
		return ""
	}
	return cursor
}

// Enter and return with a.mu held. The inspection owns active but does not
// modify the binding or revoke streams. Exact DELETEs wait on the canonical
// key, then either join admission or proceed on their own after a failed proof.
func (a *Agent) inspectUnexpectedExitLocked(ctx context.Context, inspector worker.UnexpectedExitInspector, q command, i core.Instance, phase string) *worker.UnexpectedExitObservation {
	id, j := q.ID, a.journal
	_, removing := a.removals[q.Key]
	if ctx.Err() != nil || a.closed || a.selfFenced.Load() || i.ID != id || removing || a.active[id] ||
		a.fencedOps[id] != nil || a.ambiguousAdmissions[id] || j.admittingIDs[id] != nil || j.admittingKeys[q.Key].done != nil {
		return nil
	}
	a.active[id] = true
	if j.admittingKeys == nil {
		j.admittingKeys = make(map[string]journalAdmission)
	}
	done := make(chan struct{})
	j.admittingKeys[q.Key] = journalAdmission{done: done}
	a.mu.Unlock()
	obs, err := inspector.InspectUnexpectedExit(ctx, i)
	a.mu.Lock()
	delete(j.admittingKeys, q.Key)
	close(done)
	if err == nil && obs.Exited && ctx.Err() == nil && !a.closed && !a.selfFenced.Load() && !a.hasUnknownCustodyLocked(id) && a.active[id] && a.fencedOps[id] == nil {
		cur, currentPhase, err := j.instanceContext(ctx, id)
		if err == nil && currentPhase == phase && sameInstanceIdentity(cur, i) && cur.CreatedAt.Equal(i.CreatedAt) {
			// Transfer active directly to admission, without an unlock gap.
			return &obs
		}
	}
	delete(a.active, id)
	return nil
}

const unexpectedExitKey = "unexpectedExit:"

// Persist a retry in the same transaction as admission: a crash can prevent
// runAdmitted from ever returning Pending. Attribution is metadata, never a
// new command, admission token, or reason to remove an unreserved binding.
func recordUnexpectedExit(tx *sql.Tx, id string, obs *worker.UnexpectedExitObservation) error {
	if err := markCancelling(tx, id, "instance"); err != nil {
		return err
	}
	return storeUnexpectedExit(tx, id, obs)
}

func storeUnexpectedExit(tx *sql.Tx, id string, obs *worker.UnexpectedExitObservation) error {
	raw, err := json.Marshal(obs)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", unexpectedExitKey+id, raw)
	return err
}

func (a *Agent) pendingUnexpectedExit(ctx context.Context, id string) (*worker.UnexpectedExitObservation, error) {
	var raw []byte
	err := a.journal.reader().QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", unexpectedExitKey+id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var obs worker.UnexpectedExitObservation
	if err := strictPersisted(raw, &obs); err != nil {
		return nil, err
	}
	return &obs, nil
}

func (a *Agent) reportUnexpectedExit(i core.Instance, obs *worker.UnexpectedExitObservation) {
	slog.Warn("sandbox_exited_unexpectedly", "sandbox_id", i.ID, "reason", obs.Reason, "oom_killed", obs.OOMKilled, "signal", obs.Signal)
	if metrics := a.redMetrics.Load(); metrics != nil {
		metrics.IncUnexpectedExit(obs.Reason)
	}
	// Delivery is best effort: a full async sink cannot undo terminal custody.
	if sink := a.EventSink(); sink != nil {
		event := a.sandboxEvent(observability.EventSandboxTerminated, i)
		event.Reason, event.OOMKilled = obs.Reason, obs.OOMKilled
		sink.Emit(event)
	}
	if a.local {
		started := time.Now()
		a.reportHint(a.placementHint(), started)
	} else {
		a.wakeHeartbeat()
	}
}
