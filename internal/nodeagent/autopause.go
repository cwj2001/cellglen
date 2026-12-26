package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

const defaultAutoPauseRetention = 30 * 24 * time.Hour

func (a *Agent) autoPauseRetention() time.Duration {
	seconds := a.cfg.AutoPauseRetentionSeconds
	if p := a.runtimePolicy.current.Load(); p != nil {
		seconds = p.limits.AutoPauseRetentionSeconds
	}
	if seconds == 0 {
		return defaultAutoPauseRetention
	}
	return time.Duration(seconds) * time.Second
}

func (a *Agent) autoPauseSettlementWindow() time.Duration {
	// Allow one operation budget for delivery and another for read-only
	// recovery, without outliving a shorter configured retention period.
	return min(2*time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second, a.autoPauseRetention())
}

func putSuspensionDeadline(tx *sql.Tx, i core.Instance) error {
	_, err := tx.Exec("INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", i.ID, i.ExpiresAt.UnixNano())
	return err
}

// Auto-pause and its resume commit the pending binding and settlement
// deadline together. Only the suspension record retains the longer deadline
// while a resume is uncertain. Manual suspensions keep their active lease.
func markSuspensionPending(tx *sql.Tx, i core.Instance, settling bool) error {
	if !settling {
		_, err := tx.Exec("UPDATE bindings SET phase='suspension-pending' WHERE id=?", i.ID)
		return err
	}
	payload, err := json.Marshal(instanceWire(i))
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE bindings SET payload=?,phase='suspension-pending' WHERE id=?", payload, i.ID); err != nil {
		return err
	}
	return putSuspensionDeadline(tx, i)
}

// The expiry flag is not serialized in the command. Use the accepted cycle
// on recovery, but never renew retention on a later resume or level change.
func (r suspensionRecord) autoPauseAdmission() bool {
	return r.AutoPaused && r.Origin == "ready"
}

func (a *Agent) retainAutoPause(tx *sql.Tx, i *core.Instance) error {
	i.ExpiresAt = a.wallTime().Add(a.autoPauseRetention()).UTC()
	return putSuspensionDeadline(tx, *i)
}

func apOpID(deadline time.Time) string {
	return "ap-" + strconv.FormatInt(deadline.UnixNano(), 36)
}

func residentExpiryCommand(id, op string) command {
	return command{Operation: "pause", ID: id, Key: "pause:" + id + ":ap-p-" + strings.TrimPrefix(op, "ap-"), expiry: true}
}

func (a *Agent) autoPauseCommandLocked(i core.Instance) command {
	// An active operation can delay suspension, but cannot extend a data grant.
	a.invalidateDataStreamsLocked(i.ID)
	op := apOpID(i.ExpiresAt)
	if a.tieredDemoter() != nil || a.snapshotCount >= a.policy.MaxSnapshots {
		return residentExpiryCommand(i.ID, op)
	}
	return command{Operation: "hibernate", ID: i.ID, Key: "hibernate:" + i.ID + ":" + op, expiry: true}
}

func (a *Agent) expiryCommandLocked(id string) command {
	i, phase, err := a.journal.instance(id)
	if err == nil && i.AutoPause && phase == "ready" && a.instanceExpired(i) {
		return a.autoPauseCommandLocked(i)
	}
	// Both unresolved settlement and suspended retention expire into removal.
	return command{Operation: "remove", ID: id, Key: "remove:" + id, expiry: true}
}

func (a *Agent) executeExpiryTask(ctx context.Context, q command) response {
	out := a.execute(ctx, q)
	if q.expiry && q.Operation == "hibernate" && out.CleanupConfirmed && out.Code != "" {
		// Another admission may have taken the last snapshot slot. Never
		// attempt a second mutation after an uncertain native effect.
		op := strings.TrimPrefix(q.Key, "hibernate:"+q.ID+":")
		return a.execute(ctx, residentExpiryCommand(q.ID, op))
	}
	return out
}

// MaybeWakeForTraffic joins the node's authenticated wake, including when
// traffic beats the expiry scan. Callers must resolve the target again on success.
func (a *Agent) MaybeWakeForTraffic(ctx context.Context, selected guestproxy.Request, owner core.ExecutionOwner) (bool, *guestproxy.Error) {
	// Authenticate each caller before joining a flight, not just its leader.
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return false, nil
	}
	i, phase, problem := a.trafficInstanceLocked(selected, owner)
	a.mu.Unlock()
	if problem != nil {
		return false, problem
	}
	if !i.TrafficAutoResume() || ctx.Err() != nil || phase == "queued" || phase == "starting" || phase == "cancelling" || bindingTerminal(phase) {
		return false, nil
	}
	ch := a.wakeGroup.DoChan(selected.ID, func() (any, error) {
		// The last waiting relay may disconnect before this goroutine exits.
		// Join it independently so Close cannot tear down the journal under it.
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			return nil, ErrClosed
		}
		a.wg.Add(1)
		a.mu.Unlock()
		defer a.wg.Done()
		wakeCtx, cancel := context.WithTimeout(a.lifeCtx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
		defer cancel()
		return nil, a.wakeForTraffic(wakeCtx, selected, owner)
	})
	select {
	case <-ctx.Done():
		return false, nil
	case result := <-ch:
		problem, _ := result.Err.(*guestproxy.Error)
		return result.Err == nil, problem
	}
}

// autoPauseExtend renews only the ready lease cycle seen by the
// authenticated caller. The reaper serializes admission on the same mutex;
// if it won, join its suspension rather than overwriting the settlement lease.
func (a *Agent) autoPauseExtend(ctx context.Context, q command, expected core.Instance) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := q.ID
	if a.closed || a.selfFenced.Load() || a.egressIntegrityFencedLocked(id) {
		return false, ErrConflict
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var payload []byte
	var phase string
	if err := tx.QueryRowContext(ctx, "SELECT payload,phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&payload, &phase); err != nil {
		return false, err
	}
	if phase != "ready" || a.active[id] {
		return false, nil
	}
	var dto instanceDTO
	if err := json.Unmarshal(payload, &dto); err != nil {
		return false, err
	}
	i := dto.core()
	if !i.TrafficAutoResume() || i.AutoPauseTimeoutSeconds < 1 ||
		i.Owner != a.owner(i.Owner.Generation) || !sameInstanceIdentity(i, expected) {
		return false, ErrConflict
	}
	now := a.wallTime()
	if q.Key != "ap-extend:"+id+":"+apOpID(i.ExpiresAt) || !a.instanceExpiredAt(i, now) {
		return false, nil
	}
	ports, err := readBindingPorts(tx, id)
	if err != nil || !a.matchesPortReservationLocked(id, i.Ports, ports) {
		return false, ErrConflict
	}
	i.ExpiresAt = now.Add(time.Duration(i.AutoPauseTimeoutSeconds) * time.Second).UTC()
	dto.ExpiresAt = i.ExpiresAt
	payload, err = json.Marshal(dto)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE bindings SET payload=? WHERE id=? AND kind='instance'", payload, id); err != nil {
		return false, err
	}
	if err := putSuspensionDeadline(tx, i); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		a.invalidateDataStreamsLocked(id)
		return false, err
	}
	// The SQLite update hook invalidates the previous cache entry. Repopulate
	// it before another relay can recheck the lease under a.mu.
	a.scheduleExpiry(id, i.ExpiresAt)
	a.extendDataStreamsLocked(id, i)
	_, _, err = a.journal.cachedInstance(id)
	return true, err
}

func (a *Agent) wakeForTraffic(ctx context.Context, selected guestproxy.Request, owner core.ExecutionOwner) error {
	id := selected.ID
	if d := a.tieredDemoter(); d != nil {
		release, err := d.PreemptForWake(ctx, id)
		if err != nil {
			return err
		}
		defer release()
	}
	for ctx.Err() == nil {
		a.mu.Lock()
		i, phase, problem := a.trafficInstanceLocked(selected, owner)
		if problem != nil {
			a.mu.Unlock()
			return problem
		}
		if !i.TrafficAutoResume() || a.closed || a.selfFenced.Load() || a.egressIntegrityFencedLocked(id) {
			a.mu.Unlock()
			return ErrConflict
		}
		expired, busy := a.instanceExpired(i), a.active[id]
		var expiry command
		if phase == "ready" && expired && !busy {
			if i.AutoPauseTimeoutSeconds > 0 {
				expiry = command{Operation: "autoPauseExtend", ID: id, Key: "ap-extend:" + id + ":" + apOpID(i.ExpiresAt)}
			} else {
				expiry = a.autoPauseCommandLocked(i)
			}
		}
		a.mu.Unlock()

		switch {
		case busy || phase == "suspension-pending":
			// Wait for the accepted operation, never redeliver its effects.
		case expiry.Operation == "autoPauseExtend":
			extended, err := a.autoPauseExtend(ctx, expiry, i)
			if err != nil {
				return err
			}
			if !extended {
				continue
			}
			a.deflateForWake(ctx, id)
			return nil
		case expiry.expiry:
			// Traffic can beat the reaper. Use the same admission and operation
			// ID; never forward under an expired or a retention-only lease.
			out := a.executeExpiryTask(ctx, expiry)
			if !out.Pending {
				if out.Code != "" {
					return ErrConflict
				}
				continue
			}
		case phase == "ready":
			a.deflateForWake(ctx, id)
			return nil
		case expired || !stableSuspensionPhase(phase):
			return ErrConflict
		default:
			op, err := a.newID(false)
			if err != nil {
				return err
			}
			out := a.execute(ctx, command{Operation: "resume", ID: id, Key: "resume:" + id + ":" + op})
			if out.Code != "" || out.Pending || out.Instance == nil || out.Instance.State != "running" {
				return ErrConflict
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return ctx.Err()
}
