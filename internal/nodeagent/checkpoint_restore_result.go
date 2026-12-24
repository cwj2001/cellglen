package nodeagent

import (
	"context"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// Artifact verification and historical operation success are not current VM
// readiness. Every shared-restore success (including cached DONE replay) crosses
// this SAME current-instance domain before the extension can return Ready/201.
func (a *Agent) restoreCheckpoint(ctx context.Context, q command, backend checkpointBackend) response {
	historical := a.restoreCheckpointOperation(ctx, q, backend)
	if historical.Code != "" || historical.Pending {
		return historical
	}
	if q.Create == nil || historical.Instance == nil || historical.Instance.ID != q.Create.ID {
		return pending()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.active[q.Create.ID] {
		return pendingCheckpointTarget(a, q.Create.ID)
	}
	current := a.readLocked(ctx, command{Operation: "instance", ID: q.Create.ID})
	if current.Code != "" || current.Pending {
		return current
	}
	if current.Instance == nil {
		return pendingCheckpointTarget(a, q.Create.ID)
	}
	if current.Instance.Owner != historical.Instance.Owner || !guestproxy.MatchToken(current.Instance.AccessToken, historical.Instance.AccessToken) {
		return refused("owner_mismatch")
	}
	current.CheckpointPlan = historical.CheckpointPlan
	return current
}
