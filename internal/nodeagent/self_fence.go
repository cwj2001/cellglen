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
	case <-a.controllerFence:
		a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
	case <-a.lifeCtx.Done():
	}
}

// Startup/shutdown drain without racing journal/store disposal; there are no
// serving RPCs or renewal callbacks left when Close calls this after Wait.
func (a *Agent) drainControllerFence() {
	select {
	case <-a.controllerFence:
		a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
	default:
	}
}

func (a *Agent) markSelfFenced() {
	a.selfFenced.Store(true)
	if a.stopVolumePublish != nil {
		a.stopVolumePublish()
	}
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
	a.selfFenceOnce.Do(func() {
		a.markSelfFenced()
		a.mu.Lock()
		a.publishPlacementGateLocked()
		a.closeDataStreamsLocked()
		starting := a.cancelFencedStartupsLocked()
		a.mu.Unlock()

		killCtx, cancel := a.fenceKillContext()
		defer cancel()
		slog.WarnContext(killCtx, "node incarnation fenced; terminating local executions", "nodeID", a.cfg.ID, "reason", reason)
		live, nativeErr := a.engine.RunningIDs(killCtx)
		if live == nil {
			live = make(map[string]bool)
		}
		ids, journalErr := a.volatileBindingIDs(killCtx)
		for _, id := range ids {
			live[id] = true
		}
		for id := range starting {
			live[id] = true
		}
		if nativeErr != nil || journalErr != nil {
			slog.ErrorContext(killCtx, "fenced execution inventory incomplete", "nodeID", a.cfg.ID,
				"nativeInventoryFailed", nativeErr != nil, "journalInventoryFailed", journalErr != nil)
		}
		targets := make(chan string)
		var workers sync.WaitGroup
		for range min(8, len(live)) {
			workers.Go(func() {
				for id := range targets {
					a.killFencedSandbox(killCtx, id)
					a.mu.Lock()
					a.queueCancellation(id, "instance")
					a.mu.Unlock()
					// The native call may have crossed its final launch
					// check before it was cancelled. Do not leave a
					// process that appeared after the first removal.
					if done := starting[id]; done != nil {
						select {
						case <-done:
							i := core.Instance{ID: id}
							if alive, err := a.engine.IsRunning(killCtx, i); alive || err != nil {
								a.killFencedSandbox(killCtx, id)
							}
						case <-killCtx.Done():
						}
					}
				}
			})
		}
		for id := range live {
			targets <- id
		}
		close(targets)
		workers.Wait()
	})
}

// The caller owns mu. A pre-fence COMMIT may still publish a start; wait for
// its handoff as well as for writes an async worker made to an existing start.
func (a *Agent) cancelFencedStartupsLocked() map[string]<-chan struct{} {
	admissions := make([]<-chan struct{}, 0, len(a.journal.admittingIDs))
	for _, admitting := range a.journal.admittingIDs {
		admissions = append(admissions, admitting)
	}
	if len(admissions) != 0 {
		a.mu.Unlock()
		for _, admitting := range admissions {
			<-admitting
		}
		a.mu.Lock()
	}
	var active map[string]<-chan struct{}
	for id, start := range a.starts.byID {
		for done := a.journal.admittingIDs[id]; done != nil; done = a.journal.admittingIDs[id] {
			a.mu.Unlock()
			<-done
			a.mu.Lock()
		}
		if a.starts.byID[id] != start {
			continue
		}
		if start.job != nil {
			i, _, err := a.journal.instance(id)
			if err == nil && !a.cancelQueuedLocked(i, "instance_cancelled", 0).Pending {
				continue
			}
			if a.starts.byID[id] == start && start.job != nil {
				a.dropQueuedLocked(start.job)
			}
		} else {
			// A native startup can report success after cancellation. Fence
			// its ready publication as well as its execution context.
			a.queueCancellation(id, "instance")
			start.cancelled = true
			if start.cancel != nil {
				start.cancel()
			}
			if start.fenceCancel != nil {
				start.fenceCancel()
			}
			if active == nil {
				active = make(map[string]<-chan struct{})
			}
			active[id] = start.readyCh
		}
	}
	return active
}

func (a *Agent) killFencedSandbox(ctx context.Context, id string) {
	// Prevent publication on every retry, but keep the working images until
	// native removal succeeds. The sandbox lock must not cover native I/O.
	unlock := a.sandboxLocks.Lock(id)
	if set := a.shard(id).volumes[id]; set != nil {
		for n := range set.bindings {
			set.bindings[n].abort = true
		}
	}
	unlock()
	a.retireSandboxBrokerSession(id)

	i, _, err := a.journal.instanceContext(ctx, id)
	if err != nil {
		i = core.Instance{ID: id}
	}
	nativeErr := a.engine.Remove(ctx, i)
	var volumeErr error
	if nativeErr == nil {
		// Bound catalog cleanup independently so it cannot delay native death.
		// The cancellation reaper can settle a pending detach.
		abortCtx, cancelAbort := context.WithTimeout(ctx, volumeRenewalAttemptTimeout)
		volumeErr = a.releaseSandboxVolumes(abortCtx, id, false, true)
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
	a.mu.Lock()
	a.queueCancellation(id, "instance")
	a.mu.Unlock()
	a.killFencedSandbox(killCtx, id)
	a.execute(a.lifeCtx, command{Operation: "remove", ID: id, Key: "fence-remove:" + id})
}
