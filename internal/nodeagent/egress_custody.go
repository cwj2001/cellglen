package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"time"
)

type egressCustody struct {
	Version       int    `json:"version"`
	CeilingDigest string `json:"ceilingDigest"`
}

func validEgressAdmissionReason(reason string) bool {
	switch reason {
	case "", "egress_ceiling_changed_requires_drain", "egress_ceiling_unavailable":
		return true
	default:
		return false
	}
}

// Ceiling changes fence new admission, not the existing execution authority.
// A drained journal has no retained binding that could need the old ceiling.
func (a *Agent) acceptEgressCeilingLocked(current string) error {
	if !canonicalCommandDigest(current) {
		return errors.New("egress_ceiling_unavailable")
	}
	var raw []byte
	err := a.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressCustody'").Scan(&raw)
	var saved egressCustody
	if err == nil {
		if strictPersisted(raw, &saved) != nil || saved.Version != 1 || !canonicalCommandDigest(saved.CeilingDigest) {
			return errors.New("invalid egress custody")
		}
		if saved.CeilingDigest == current {
			a.egressAdmissionFence = ""
			a.publishPlacementGateLocked()
			return nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var retained int
	if err := a.journal.db.QueryRow("SELECT (SELECT COUNT(*) FROM bindings WHERE phase NOT IN ('removed','cancelled')) + (SELECT COUNT(*) FROM operations WHERE phase!='done') + (SELECT COUNT(*) FROM checkpoint_imports WHERE phase IN ('accepted','effect'))").Scan(&retained); err != nil {
		return err
	}
	if retained != 0 {
		a.egressAdmissionFence = "egress_ceiling_changed_requires_drain"
		a.publishPlacementGateLocked()
		return nil
	}
	raw, err = json.Marshal(egressCustody{Version: 1, CeilingDigest: current})
	if err != nil {
		return err
	}
	if _, err = a.journal.db.Exec("INSERT INTO authority(key,value) VALUES('egressCustody',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", raw); err != nil {
		return err
	}
	a.egressAdmissionFence = ""
	a.publishPlacementGateLocked()
	return nil
}

func (a *Agent) loadEgressCustody(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	policy, err := a.resolveEgress(ctx, "egress-custody", egress.Request{}, "none", core.Storage{})
	if err != nil {
		a.egressAdmissionFence = "egress_ceiling_unavailable"
		a.publishPlacementGateLocked()
		return nil
	}
	return a.acceptEgressCeilingLocked(policy.CeilingDigest)
}
