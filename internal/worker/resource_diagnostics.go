package worker

import (
	"context"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

// DiagnosticSnapshot observes cached accounting without sampling or changing the
// admission authority. A failed diagnostic SQL read must not latch ledgerErr.
func (n *NodeResources) DiagnosticSnapshot(parent context.Context) diagnostics.Capacity {
	s, db := n.observeCapacity(parent)
	if s.Availability == "unavailable" {
		return s
	}
	if db == nil {
		s.Availability, s.ReasonCode = "partial", "ledger_unavailable"
		return s
	}
	// Do not hold the admission mutex while waiting for the ledger connection.
	// This aggregate has a separate short read budget and exports no SID map.
	ctx, cancel := context.WithTimeout(parent, 100*time.Millisecond)
	defer cancel()
	var tracked int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM resident").Scan(&tracked); err != nil {
		s.Availability, s.ReasonCode = "partial", "ledger_unavailable"
	} else {
		s.TrackedResidents = &tracked
	}
	return s
}
