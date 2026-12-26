package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type egressCustody struct {
	Version       int    `json:"version"`
	CeilingDigest string `json:"ceilingDigest"`
	PolicyDigest  string `json:"policyDigest,omitempty"`
}

type egressPolicySource interface {
	EgressPolicy() (firecracker.JailConfig, []netip.Addr, error)
}

func validEgressAdmissionReason(reason string) bool {
	switch reason {
	case "", "egress_ceiling_changed_requires_drain", "egress_ceiling_unavailable",
		AdmissionFenceNodeFenced, AdmissionFenceBootVerify:
		return true
	default:
		return false
	}
}

// Keep the normalized declaration out of the admission fast path. Bind it to
// the small custody record and publish both in one journal transaction.
func (a *Agent) verifiedEgressPolicy(saved egressCustody, current string, transition bool) ([]byte, error) {
	source, ok := a.engine.(egressPolicySource)
	if !ok {
		return nil, nil
	}
	next, hosts, err := source.EgressPolicy()
	if err != nil {
		return nil, nil
	}
	if transition {
		if !canonicalCommandDigest(saved.PolicyDigest) {
			return nil, nil
		}
		var raw []byte
		err := a.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressPolicy'").Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		var old firecracker.JailConfig
		if digestPayload(raw) != saved.PolicyDigest || strictPersisted(raw, &old) != nil ||
			!helperpolicy.VerifyTransition(old, next, hosts, saved.CeilingDigest, current) {
			return nil, nil
		}
	} else {
		topology, err := next.NetworkTopology(1, hosts)
		if err != nil {
			return nil, nil
		}
		digest, _, err := egress.InspectCeiling(next.BoundCeiling(topology))
		if err != nil || digest != current {
			return nil, nil
		}
	}
	return json.Marshal(next)
}

// Only a drained journal or a verified monotonic transition may adopt a new
// ceiling. The fence never changes existing execution or replay authority.
func (a *Agent) acceptEgressCeilingLocked(current string) error {
	var raw []byte
	err := a.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressCustody'").Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var saved egressCustody
	valid := err == nil && strictPersisted(raw, &saved) == nil && saved.Version == 1 && canonicalCommandDigest(saved.CeilingDigest)
	same := valid && saved.CeilingDigest == current
	_, canVerify := a.engine.(egressPolicySource)
	if same && (saved.PolicyDigest != "" || !canVerify) {
		a.egressAdmissionFence = ""
		a.publishPlacementGateLocked()
		return nil
	}
	var retained bool
	if err := a.journal.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM bindings WHERE phase NOT IN ('removed','cancelled'))
		OR EXISTS(SELECT 1 FROM operations WHERE phase!='done')
		OR EXISTS(SELECT 1 FROM checkpoint_imports WHERE phase IN ('accepted','effect'))`).Scan(&retained); err != nil {
		return err
	}
	transition := retained && !same
	var policy []byte
	if canonicalCommandDigest(current) && (!transition || valid) {
		policy, err = a.verifiedEgressPolicy(saved, current, transition)
		if err != nil {
			return err
		}
	}
	if transition && policy == nil {
		a.egressAdmissionFence = "egress_ceiling_changed_requires_drain"
		a.publishPlacementGateLocked()
		return nil
	}
	if !canonicalCommandDigest(current) {
		return errors.New("egress_ceiling_unavailable")
	}
	next := egressCustody{Version: 1, CeilingDigest: current}
	if policy != nil {
		next.PolicyDigest = digestPayload(policy)
	}
	raw, err = json.Marshal(next)
	if err != nil {
		return err
	}
	tx, err := a.journal.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const put = "INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
	if policy != nil {
		_, err = tx.Exec(put, "egressPolicy", policy)
	} else if saved.PolicyDigest != "" {
		_, err = tx.Exec("DELETE FROM authority WHERE key='egressPolicy'")
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(put, "egressCustody", raw); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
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
