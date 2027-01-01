package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

type lifetimeCommandWire struct {
	Format    int             `json:"format"`
	Key       string          `json:"key"`
	Operation string          `json:"operation"`
	ID        string          `json:"id"`
	Timeout   *TimeoutRequest `json:"timeout"`
}

func validTimeoutRequest(q TimeoutRequest) bool {
	if !identifier.MatchString(q.ID) || q.TimeoutSeconds < 1 || q.TimeoutSeconds > 86400 || len(q.OperationID) == 0 || len(q.OperationID) > 200 {
		return false
	}
	for _, c := range q.OperationID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.:-", c)) {
			return false
		}
	}
	return true
}

func validLifetimeResponse(q TimeoutRequest, r response) bool {
	i := r.Instance
	return r.Code == "" && !r.Pending && i != nil && i.ID == q.ID && i.Owner == r.Owner && i.Owner.Generation != 0 && identifier.MatchString(i.Owner.NodeID) && identifier.MatchString(i.Owner.Incarnation) && core.ValidStaticTemplateID(i.TemplateID) && !i.CreatedAt.IsZero() && !i.ExpiresAt.IsZero() && len(i.AccessToken) >= 32 && i.CPUCount > 0 && i.MemoryMB > 0 && i.DiskSizeMB > 0 && core.ValidateGuestPortMappings(i.Ports) == nil && (i.StorageMode == "" || core.ValidateStorageMode(i.StorageMode, i.StorageBindingID) == nil)
}

func (a *Agent) instanceExpired(i core.Instance) bool { return a.instanceExpiredAt(i, a.wallTime()) }
func (a *Agent) instanceExpiredAt(i core.Instance, now time.Time) bool {
	return !now.Before(i.ExpiresAt)
}
func (a *Agent) wallTime() time.Time {
	if now := a.wallNow.Load(); now != nil {
		return (*now)()
	}
	return time.Now()
}

func boundedLease(start time.Time, seconds int, limit time.Time) time.Time {
	deadline := start.Add(time.Duration(seconds) * time.Second)
	if !limit.IsZero() && limit.Before(deadline) {
		return limit
	}
	return deadline
}

// The journal is the lease authority. The result and deadline share one commit,
// so replay never recomputes a deadline, including after expiry or removal.
func (a *Agent) executeLifetime(ctx context.Context, q command) response {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return refused("closed")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return pending()
	}
	defer tx.Rollback()
	// Both callers now extend only; the legacy connect flag is not a second
	// operation intent. Identity is SID + operation ID + timeout seconds.
	request := *q.Timeout
	request.ExtendOnly = false
	q.Timeout = &request
	dg := digest(q)
	var oldDigest, phase string
	var raw []byte
	err = tx.QueryRowContext(ctx, "SELECT digest,phase,result FROM operations WHERE key=? AND sid=?", q.Key, q.ID).Scan(&oldDigest, &phase, &raw)
	if err == nil {
		if oldDigest != dg {
			return refused("operation_conflict")
		}
		var out response
		if phase != "done" || json.Unmarshal(raw, &out) != nil {
			return pending()
		}
		return out
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return pending()
	}
	var payload []byte
	err = tx.QueryRowContext(ctx, "SELECT payload,phase FROM bindings WHERE id=? AND kind='instance'", q.ID).Scan(&payload, &phase)
	out := refused("not_found")
	extended := false
	var i instanceDTO
	if err == nil {
		if json.Unmarshal(payload, &i) != nil {
			return pending()
		}
		instance := i.core()
		code, failed, err := a.terminalFailureRefusalCode(ctx, tx, q.ID, phase, instance, payload)
		if err != nil {
			return pending()
		}
		live := !bindingTerminal(phase) && phase != "cancelling" && phase != "removing" && !a.instanceExpired(instance)
		if (failed || live) && (i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation)) {
			return refused("owner_mismatch")
		}
		if failed {
			out = refused(code)
		} else if live {
			if a.active[q.ID] || a.custodyUnknown[q.ID] || !stableSuspensionPhase(phase) {
				return pending()
			}
			ports, err := readBindingPorts(tx, q.ID)
			if err != nil || !a.matchesPortReservationLocked(q.ID, i.Ports, ports) {
				return pending()
			}
			now := a.wallTime().UTC()
			deadline := boundedLease(now, q.Timeout.TimeoutSeconds, q.Timeout.ExpiresNoLaterThan)
			if !now.Before(deadline) {
				return refused("expired")
			}
			if deadline.After(i.ExpiresAt) {
				i.ExpiresAt = deadline
				extended = true
			}
			payload, err = json.Marshal(i)
			if err != nil {
				return pending()
			}
			if _, err = tx.ExecContext(ctx, "UPDATE bindings SET payload=? WHERE id=? AND kind='instance'", payload, q.ID); err != nil {
				return pending()
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", q.ID, i.ExpiresAt.UnixNano()); err != nil {
				return pending()
			}
			out = response{Owner: i.Owner, Instance: &i}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return pending()
	}
	raw, err = json.Marshal(out)
	if err != nil {
		return pending()
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO operations VALUES(?,?,?,?, 'done')", q.Key, q.ID, dg, raw); err != nil {
		return pending()
	}
	intent, err := json.Marshal(q)
	if err != nil {
		return pending()
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO intents VALUES(?,?)", q.Key, intent); err != nil {
		return pending()
	}
	commitErr := error(nil)
	if a.journal.commitAdmission == nil {
		commitErr = tx.Commit()
	} else {
		commitErr = a.journal.commitAdmission(tx)
	}
	if commitErr != nil {
		// An ambiguous commit may or may not have updated i.ExpiresAt.
		// Never extend active streams without confirmed commit; revoke old
		// streams when an extension might have committed.
		if extended {
			a.invalidateDataStreamsLocked(q.ID)
		}
		return pending()
	}
	if extended {
		a.scheduleExpiry(i.ID, i.ExpiresAt)
		a.extendDataStreamsLocked(q.ID, i.core())
	}
	return out
}

func hibernatedSuspensionOrigin(origin string) bool {
	return origin == "hibernated" || origin == "remote-hibernated"
}

// Suspension uses the same committed journal lease as reads and the reaper.
// Caller holds a.mu.
func (a *Agent) suspensionRemainingLocked(i core.Instance) time.Duration {
	current, phase, err := a.journal.instance(i.ID)
	if err != nil || phase == "removing" || phase == "cancelling" || bindingTerminal(phase) || !sameInstanceIdentity(current, i) || !current.CreatedAt.Equal(i.CreatedAt) || !current.ExpiresAt.Equal(i.ExpiresAt) {
		return 0
	}
	return max(0, current.ExpiresAt.Sub(a.wallTime()))
}

func (a *Agent) suspensionBoundedContext(ctx context.Context, i core.Instance) (context.Context, context.CancelFunc) {
	a.mu.Lock()
	remaining := a.suspensionRemainingLocked(i)
	a.mu.Unlock()
	return context.WithTimeout(ctx, remaining)
}
