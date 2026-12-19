package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

const defaultAutoPauseRetention = 30 * 24 * time.Hour

func (a *Agent) autoPauseRetention() time.Duration {
	if a.cfg.AutoPauseRetentionSeconds == 0 {
		return defaultAutoPauseRetention
	}
	return time.Duration(a.cfg.AutoPauseRetentionSeconds) * time.Second
}

func putSuspensionDeadline(tx *sql.Tx, i core.Instance) error {
	_, err := tx.Exec("INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", i.ID, i.ExpiresAt.UnixNano())
	return err
}

// Only an expiry admission can replace the active lease with retention. Neither
// the longer deadline nor the pending binding can be observed independently.
func markSuspensionPending(tx *sql.Tx, i core.Instance, autoPause bool) error {
	if !autoPause {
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
	if a.snapshotCount >= a.policy.MaxSnapshots {
		return residentExpiryCommand(i.ID, op)
	}
	return command{Operation: "hibernate", ID: i.ID, Key: "hibernate:" + i.ID + ":" + op, expiry: true}
}

func (a *Agent) expiryCommandLocked(id string) command {
	i, phase, err := a.journal.instance(id)
	if err == nil && i.AutoPause && phase == "ready" && a.instanceExpired(i) {
		return a.autoPauseCommandLocked(i)
	}
	// A suspended binding's deadline is final, including retained auto-pauses.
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

func trafficCredentialsMatch(i *core.Instance, id, token string, owner core.ExecutionOwner) bool {
	return i.ID == id && i.Owner.NodeID == owner.NodeID && i.Owner.Incarnation == owner.Incarnation &&
		i.Owner.Generation != 0 && (owner.Generation == 0 || i.Owner.Generation == owner.Generation) &&
		guestproxy.MatchToken(i.AccessToken, token)
}

func (a *Agent) maybeWakeForTraffic(ctx context.Context, id, token string, owner core.ExecutionOwner) (bool, *guestproxy.Error) {
	// Authenticate each caller before joining a flight, not just its leader.
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return false, nil
	}
	i, _, err := a.journal.cachedInstance(id)
	a.mu.Unlock()
	if err != nil || !trafficCredentialsMatch(&i, id, token, owner) {
		return false, &guestproxy.Error{Status: http.StatusUnauthorized, Message: "invalid sandbox credentials"}
	}
	if !i.AutoPause || ctx.Err() != nil {
		return false, nil
	}
	ch := a.wakeGroup.DoChan(id, func() (any, error) {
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
		return nil, a.wakeForTraffic(wakeCtx, id, token, owner)
	})
	select {
	case <-ctx.Done():
		return false, nil
	case result := <-ch:
		problem, _ := result.Err.(*guestproxy.Error)
		return result.Err == nil, problem
	}
}

func (a *Agent) wakeForTraffic(ctx context.Context, id, token string, owner core.ExecutionOwner) error {
	for ctx.Err() == nil {
		a.mu.Lock()
		i, phase, err := a.journal.cachedInstance(id)
		if err != nil || !trafficCredentialsMatch(&i, id, token, owner) {
			a.mu.Unlock()
			return &guestproxy.Error{Status: http.StatusUnauthorized, Message: "invalid sandbox credentials"}
		}
		if !i.AutoPause || a.closed || a.egressIntegrityFencedLocked(id) {
			a.mu.Unlock()
			return ErrConflict
		}
		expired, busy := a.instanceExpired(i), a.active[id]
		var expiry command
		if phase == "ready" && expired && !busy {
			expiry = a.autoPauseCommandLocked(i)
		}
		a.mu.Unlock()

		switch {
		case busy || phase == "suspension-pending":
			// Wait for the accepted operation, never redeliver its effects.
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
