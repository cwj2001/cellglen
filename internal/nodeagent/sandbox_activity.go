package nodeagent

import (
	"context"
	"encoding/json"
	"time"
)

type sandboxActivity struct {
	lastActiveAt time.Time
	inflight     int
}

func (a *Agent) sandboxActivity(id string) sandboxActivity {
	defer a.sandboxLocks.RLock(id)()
	if entry, ok := a.activities.Load(id); ok {
		return *entry.(*sandboxActivity)
	}
	return sandboxActivity{}
}

func (a *Agent) recordActivity(id string, delta int) {
	if a.sandboxLocks == nil {
		return
	}
	defer a.sandboxLocks.Lock(id)()
	value, ok := a.activities.Load(id)
	if !ok {
		if delta < 0 { // Removal revoked an outstanding stream.
			return
		}
		value = new(sandboxActivity)
		a.activities.Store(id, value)
	}
	entry := value.(*sandboxActivity)
	entry.inflight += delta
	entry.lastActiveAt = a.wallTime()
}

func (a *Agent) forgetActivity(id string) {
	// Admission retires the entry under Agent.mu. Never wait on a shard
	// here; in-flight updates to the retired pointer cannot reinsert it.
	a.activities.Delete(id)
}

// Read one WAL snapshot without holding the admission lock over a fleet scan.
func (a *Agent) visitResourceCandidates(ctx context.Context, running bool, visit func(instanceDTO, string, sandboxActivity)) error {
	filter := "phase IN ('paused','hibernated')"
	if running {
		filter = "phase='ready'"
	}
	rows, err := a.journal.reader().QueryContext(ctx, "SELECT payload,phase FROM bindings WHERE kind='instance' AND "+filter)
	if err != nil {
		return err
	}
	defer rows.Close()
	now := a.wallTime()
	for rows.Next() {
		var raw []byte
		var phase string
		var i instanceDTO
		if err := rows.Scan(&raw, &phase); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &i); err != nil {
			return err
		}
		if !now.Before(i.ExpiresAt) {
			continue
		}
		activity := a.sandboxActivity(i.ID)
		if activity.lastActiveAt.IsZero() {
			activity.lastActiveAt = i.CreatedAt
		}
		visit(i, phase, activity)
	}
	return rows.Err()
}

func (a *Agent) scheduleExpiry(id string, deadline time.Time) {
	if !a.expiryWheel.Reschedule(id, deadline) {
		a.expiryWheel.Schedule(id, deadline, func() { a.triggerSandboxExpiry(id) })
	}
}

func (a *Agent) triggerSandboxExpiry(id string) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	i, phase, err := a.journal.instance(id)
	if err != nil || bindingTerminal(phase) || !a.instanceExpired(i) {
		a.mu.Unlock()
		return
	}
	q := a.expiryCommandLocked(id)
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()
	a.executeExpiryTask(a.lifeCtx, q)
}
