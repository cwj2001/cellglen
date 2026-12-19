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

// Each map is protected by the corresponding sandboxLocks shard. Activity
// uses the authorized stream's lifetime, including response bodies and upgrades.
type sandboxShard struct {
	activity map[string]sandboxActivity
	volumes  map[string]*sandboxVolumes
}

func (a *Agent) shard(id string) *sandboxShard {
	return &a.sandboxShards[a.sandboxLocks.ShardIndex(id)]
}

func (a *Agent) recordActivity(id string, delta int) {
	if a.sandboxLocks == nil {
		return
	}
	defer a.sandboxLocks.Lock(id)()
	s := a.shard(id)
	entry, ok := s.activity[id]
	if !ok && delta < 0 { // Removal revoked an outstanding stream.
		return
	}
	if s.activity == nil {
		s.activity = make(map[string]sandboxActivity)
	}
	entry.inflight += delta
	entry.lastActiveAt = a.wallTime()
	s.activity[id] = entry
}

func (a *Agent) forgetActivity(id string) {
	defer a.sandboxLocks.Lock(id)()
	delete(a.shard(id).activity, id)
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
		unlock := a.sandboxLocks.RLock(i.ID)
		activity := a.shard(i.ID).activity[i.ID]
		unlock()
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
