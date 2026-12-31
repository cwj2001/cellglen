package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func parseHeartbeatFence(status int, body []byte, expectedNodeID, expectedIncarnation string) bool {
	if status != http.StatusConflict || expectedNodeID == "" || expectedIncarnation == "" {
		return false
	}
	// Older stream controllers returned a bare Fenced response to this
	// incarnation's mTLS heartbeat. Never treat a mismatched owner or an
	// ordinary conflict as that legacy signal.
	if string(body) == "Fenced" || string(body) == "Fenced\n" {
		return true
	}
	var resp HeartbeatFenceResponse
	if json.Unmarshal(body, &resp) != nil {
		return false
	}
	if resp.ErrorCode == "" && resp.NodeID == "" && resp.FencedIncarnation == "" {
		return resp.Message == "Fenced" && (resp.Code == 0 || resp.Code == http.StatusConflict)
	}
	return resp.ErrorCode == ErrorCodeNodeIncarnationFenced &&
		resp.NodeID == expectedNodeID && resp.FencedIncarnation == expectedIncarnation
}

// Volume RPCs can run under a sandbox lock. Close admission and publication
// immediately, then hand off teardown without taking mu or starting a worker.
func (a *Agent) signalControllerFence() {
	a.markSelfFenced()
	select {
	case a.controllerFence <- struct{}{}:
	default:
	}
}

func (a *Agent) listenControllerFence() {
	select {
	case <-a.fenceCtx.Done():
		a.selfFence()
	case <-a.lifeCtx.Done():
		return
	}

	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	for {
		select {
		case <-a.lifeCtx.Done():
			return
		case <-a.controllerFence:
			a.selfFence()
		case <-retry.C:
			a.retryFencedTeardown(a.lifeCtx)
		}
	}
}

// Startup/shutdown drain without racing journal/store disposal; there are no
// serving RPCs or renewal callbacks left when Close calls this after Wait.
func (a *Agent) drainControllerFence() {
	if a.selfFenced.Load() {
		a.selfFence()
	}
}

func (a *Agent) markSelfFenced() {
	a.selfFenced.Store(true)
	if a.fenceCancel != nil {
		a.fenceCancel()
	}
	if a.stopVolumePublish != nil {
		a.stopVolumePublish()
	}
}

const fenceWriteGrace = 250 * time.Millisecond

func (a *Agent) persistFence() <-chan struct{} {
	if a.fencedPersisted.Load() {
		return nil
	}
	a.fencePersistMu.Lock()
	defer a.fencePersistMu.Unlock()
	if a.fencedPersisted.Load() {
		return nil
	}
	if done := a.persistFenceDone; done != nil {
		select {
		case <-done:
		default:
			return done
		}
	}
	done := make(chan struct{})
	a.persistFenceDone = done
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := a.journal.db.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES('fenced_incarnation',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, a.Incarnation()); err != nil {
			slog.ErrorContext(ctx, "fenced_incarnation_persist_failed", "nodeID", a.cfg.ID, "err", err)
			return
		}
		a.fencedPersisted.Store(true)
	}()
	return done
}

func (a *Agent) joinFencePersistence() {
	a.fencePersistMu.Lock()
	done := a.persistFenceDone
	a.fencePersistMu.Unlock()
	if done != nil {
		<-done
	}
}

type fencedOp struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (a *Agent) withFenceCancellation(ctx context.Context) (context.Context, context.CancelFunc) {
	run, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(a.fenceCtx, cancel)
	if a.selfFenced.Load() {
		cancel()
	}
	return run, func() {
		stop()
		cancel()
	}
}

// The caller holds mu and has verified the sandbox is not already active.
func (a *Agent) beginFencedOpLocked(ctx context.Context, id string) (context.Context, *fencedOp) {
	if a.selfFenced.Load() {
		return ctx, nil
	}
	run, cancel := a.withFenceCancellation(ctx)
	op := &fencedOp{cancel: cancel, done: make(chan struct{})}
	if a.fencedOps == nil {
		a.fencedOps = make(map[string]*fencedOp)
	}
	a.fencedOps[id] = op
	a.active[id] = true
	return run, op
}

// Defer this before any operation-specific cleanup. Settle only once all
// native dispatch and resource cleanup are complete and outside agent locks.
func (a *Agent) finishFencedOp(id string, op *fencedOp) {
	op.cancel()
	a.mu.Lock()
	delete(a.active, id)
	delete(a.fencedOps, id)
	a.mu.Unlock()
	close(op.done)
}

func (a *Agent) clearBootFenceVerification(ctx context.Context) bool {
	a.mu.Lock()
	pending := !a.closed && a.bootFencePending && !a.selfFenced.Load()
	a.mu.Unlock()
	if !pending {
		return false
	}

	if err := a.journal.batcher.Do(ctx, a.journal.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM authority WHERE key='bootFencePending'")
		return err
	}); err != nil {
		return false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || !a.bootFencePending || a.selfFenced.Load() {
		return false
	}
	a.bootFencePending = false
	a.publishPlacementGateLocked()
	return true
}

func (a *Agent) volatileBindingIDs(ctx context.Context) ([]string, error) {
	rows, err := a.journal.reader().QueryContext(ctx, `SELECT id FROM bindings WHERE kind='instance'
		AND phase NOT IN ('removed','cancelled','hibernated','remote-hibernated')`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		ids = append(ids, id)
	}
	return ids, errors.Join(err, rows.Err(), rows.Close())
}

func (a *Agent) fenceKillContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), max(30*time.Second, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second))
}

func (a *Agent) selfFenceNode(reason string) {
	a.markSelfFenced()
	persistDone := a.persistFence()
	a.selfFenceOnce.Do(func() {
		a.mu.Lock()
		a.publishPlacementGateLocked()
		a.closeDataStreamsLocked()
		pending := a.cancelFencedStartupsLocked()
		a.mu.Unlock()

		if p := a.standbyPool; p != nil {
			p.pause()
		}
		killCtx, cancel := a.fenceKillContext()
		defer cancel()
		slog.WarnContext(killCtx, "node incarnation fenced; terminating local executions", "nodeID", a.cfg.ID, "reason", reason)
		complete := a.collectFencedInventory(killCtx, pending)
		// Initial removal is native-only. A locked journal writer, slow detach
		// or an operation that has not returned must not hold up other kills.
		runFenceWave(pending, func(id string, target *fenceTarget) {
			target.removed = a.removeFencedSandboxNative(killCtx, id)
		})
		for id := range pending {
			a.retireSandboxBrokerSession(id)
		}
		standbyPending := a.drainStandbys() != nil
		a.convergeFencedTeardown(killCtx, pending, true)
		a.mu.Lock()
		a.fencePending, a.fenceInventoryPending, a.fenceStandbyPending = pending, !complete, standbyPending
		a.mu.Unlock()
	})
	if persistDone != nil {
		select {
		case <-persistDone:
		case <-time.After(fenceWriteGrace):
		}
	}
}

type fenceTarget struct {
	done      []<-chan struct{}
	removed   bool
	converged bool
}

func fenceTargetFor(targets map[string]*fenceTarget, id string) *fenceTarget {
	target := targets[id]
	if target == nil {
		target = &fenceTarget{}
		targets[id] = target
	}
	return target
}

func (a *Agent) collectFencedInventory(ctx context.Context, targets map[string]*fenceTarget) bool {
	live, nativeErr := a.engine.RunningIDs(ctx)
	for id := range live {
		// The pool joins in-flight preparation and owns anonymous teardown.
		// Never let a slow fill delay the initial wave of tenant kills.
		if p := a.standbyPool; p != nil && p.anonymous(id) {
			continue
		}
		fenceTargetFor(targets, id)
	}
	ids, journalErr := a.volatileBindingIDs(ctx)
	for _, id := range ids {
		fenceTargetFor(targets, id)
	}
	if nativeErr != nil || journalErr != nil {
		slog.ErrorContext(ctx, "fenced execution inventory incomplete", "nodeID", a.cfg.ID,
			"nativeInventoryFailed", nativeErr != nil, "journalInventoryFailed", journalErr != nil)
		return false
	}
	return true
}

func runFenceWave(targets map[string]*fenceTarget, run func(string, *fenceTarget)) {
	if len(targets) == 0 {
		return
	}
	ids := make(chan string)
	var workers sync.WaitGroup
	for range min(8, len(targets)) {
		workers.Go(func() {
			for id := range ids {
				run(id, targets[id])
			}
		})
	}
	for id := range targets {
		ids <- id
	}
	close(ids)
	workers.Wait()
}

func (a *Agent) convergeFencedTeardown(ctx context.Context, targets map[string]*fenceTarget, wait bool) {
	runFenceWave(targets, func(id string, target *fenceTarget) {
		for _, done := range target.done {
			if wait {
				select {
				case <-done:
				case <-ctx.Done():
					return
				}
			} else {
				select {
				case <-done:
				default:
					return
				}
			}
		}
		target.done = nil
		if ctx.Err() != nil || a.hasUnknownCustody(id) {
			return
		}
		// A cancelled operation can still cross its final launch check. The
		// first removal is not absence evidence until that operation settles.
		if target.removed && a.proveFencedSandboxAbsent(ctx, id) {
			target.converged = true
			return
		}
		target.removed = a.removeFencedSandboxNative(ctx, id)
		target.converged = target.removed && a.proveFencedSandboxAbsent(ctx, id)
	})

	// Do not let bookkeeping on one target delay native convergence for any
	// other target. Failed writes and unproven targets remain on the retry set.
	settle, cancel := context.WithTimeout(ctx, fenceWriteGrace)
	defer cancel()
	for id, target := range targets {
		if a.releaseFencedVolumeSet(settle, id, target.converged) && a.queueFencedCancellation(settle, id) {
			delete(targets, id)
		} else {
			target.converged = false
		}
	}
}

func (a *Agent) retryFencedTeardown(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	// Native teardown can converge while the journal writer is still blocked.
	a.persistFence()
	a.mu.Lock()
	targets, incomplete, standbyPending := a.fencePending, a.fenceInventoryPending, a.fenceStandbyPending
	a.fencePending = nil
	a.mu.Unlock()
	if len(targets) == 0 && !incomplete && !standbyPending {
		return
	}
	if targets == nil {
		targets = make(map[string]*fenceTarget)
	}
	ctx, cancel := context.WithTimeout(ctx, volumeRenewalAttemptTimeout)
	defer cancel()
	if incomplete {
		incomplete = !a.collectFencedInventory(ctx, targets)
	}
	a.convergeFencedTeardown(ctx, targets, false)
	if standbyPending {
		standbyPending = a.drainStandbys() != nil
	}
	a.mu.Lock()
	a.fencePending, a.fenceInventoryPending, a.fenceStandbyPending = targets, incomplete, standbyPending
	a.mu.Unlock()
}

func (a *Agent) proveFencedSandboxAbsent(ctx context.Context, id string) bool {
	if ctx.Err() != nil {
		return false
	}
	if proof, ok := a.engine.(interface {
		ProveInstanceAbsent(context.Context, string) error
	}); ok {
		return proof.ProveInstanceAbsent(ctx, id) == nil
	}
	alive, err := a.engine.IsRunning(ctx, core.Instance{ID: id})
	return err == nil && !alive
}

func (a *Agent) removeFencedSandboxNative(ctx context.Context, id string) bool {
	if ctx.Err() != nil || a.hasUnknownCustody(id) {
		return false
	}
	i, _, err := a.journal.instanceContext(ctx, id)
	if err != nil {
		i = core.Instance{ID: id}
	}
	if err := a.engine.Remove(ctx, i); err != nil {
		slog.ErrorContext(ctx, "fenced native removal incomplete", "nodeID", a.cfg.ID, "sandboxID", id, "err", err)
		return false
	}
	return true
}

func (a *Agent) releaseFencedVolumeSet(ctx context.Context, id string, absent bool) bool {
	if a.hasUnknownCustody(id) {
		return false
	}
	if absent {
		a.retireSandboxBrokerSession(id)
		a.closeRemoteRangeReader(id)
	}
	entry, locked := a.volumeState.tryLockExisting(id)
	if !locked {
		return false
	}
	if entry == nil {
		return absent
	}
	defer a.volumeState.unlock(id, entry)
	set := &entry.set
	for n := range set.bindings {
		set.bindings[n].abort = true
	}
	if !absent {
		return false
	}
	// The first kill is not an absence proof. Only this post-join pass
	// can return a receiver's pre-ready leases to suspended custody.
	record, aborted, err := a.preReadyAdoption(ctx, id)
	if err != nil || aborted {
		return err == nil
	}
	if record.ID != "" {
		return a.abortAdoptedVolumesLocked(ctx, record, set, set.manager) == nil
	}
	return a.releaseVolumeSetLocked(ctx, id, set, volumeRelease{abort: true}) == nil
}

func (a *Agent) queueFencedCancellation(ctx context.Context, id string) bool {
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	var phase string
	err = tx.QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&phase)
	if errors.Is(err, sql.ErrNoRows) || bindingTerminal(phase) {
		return true
	}
	if err != nil {
		return false
	}
	if phase == "queued" {
		i, _, err := a.journal.instanceContext(ctx, id)
		if err != nil || settleQueued(tx, i, "instance_cancelled") != nil || tx.Commit() != nil {
			return false
		}
		a.mu.Lock()
		a.releaseAdmission(id, "instance")
		a.mu.Unlock()
		return true
	}
	return markCancelling(tx, id, "instance") == nil && tx.Commit() == nil
}

// The caller owns mu. Capture outstanding admission writes and native
// handles without waiting for SQLite or any worker to acknowledge cancellation.
func (a *Agent) cancelFencedStartupsLocked() map[string]*fenceTarget {
	targets := make(map[string]*fenceTarget)
	for id, start := range a.starts.byID {
		start.cancelled = true
		if start.cancel != nil {
			start.cancel()
		}
		if start.fenceCancel != nil {
			start.fenceCancel()
		}
		if start.job != nil && a.journal.admittingIDs[id] == nil {
			// Drop the in-memory work; the independent cancellation pass
			// settles the queued row after the initial native kill wave.
			a.dropQueuedLocked(start.job)
		}
		target := fenceTargetFor(targets, id)
		target.done = append(target.done, start.readyCh)
	}
	for id, op := range a.fencedOps {
		op.cancel()
		target := fenceTargetFor(targets, id)
		target.done = append(target.done, op.done)
	}
	for id, done := range a.journal.admittingIDs {
		if !a.acceptsID(id, false) {
			continue
		}
		target := fenceTargetFor(targets, id)
		target.done = append(target.done, done)
	}
	return targets
}

func (a *Agent) killFencedSandbox(ctx context.Context, id string) {
	if a.hasUnknownCustody(id) {
		return
	}
	a.latchVolumeAbort(id)
	a.retireSandboxBrokerSession(id)

	i, _, err := a.journal.instanceContext(ctx, id)
	if err != nil {
		i = core.Instance{ID: id}
	}
	nativeErr := a.engine.Remove(ctx, i)
	var volumeErr error
	if nativeErr == nil {
		// A startup still in its native call can appear after this Remove.
		// Its own settlement or the joined second removal owns image cleanup.
		a.mu.Lock()
		starting := a.starts.byID[id] != nil
		a.mu.Unlock()
		if starting {
			return
		}
		// Bound catalog cleanup independently so it cannot delay native death.
		// The cancellation reaper can settle a pending detach.
		abortCtx, cancelAbort := context.WithTimeout(ctx, volumeRenewalAttemptTimeout)
		_, volumeErr = a.releaseStoppedVolumes(abortCtx, id, volumeRelease{abort: true})
		cancelAbort()
	}
	if nativeErr != nil || volumeErr != nil {
		slog.ErrorContext(ctx, "fenced sandbox teardown incomplete", "nodeID", a.cfg.ID, "sandboxID", id,
			"volumeReleaseFailed", volumeErr != nil, "nativeRemoveFailed", nativeErr != nil)
	}
}

func (a *Agent) terminateVolumeFencedSandbox(id, volumeID, reason string) {
	killCtx, cancel := a.fenceKillContext()
	defer cancel()
	slog.WarnContext(killCtx, "volume lease fenced; terminating sandbox", "nodeID", a.cfg.ID, "sandboxID", id, "volumeID", volumeID, "reason", reason)
	a.queueCancellation(id, "instance")
	a.killFencedSandbox(killCtx, id)
	a.execute(a.lifeCtx, command{Operation: "remove", ID: id, Key: "fence-remove:" + id})
}
