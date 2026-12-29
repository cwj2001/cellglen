package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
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

var egressFenceRetryInterval = 2 * time.Second

func isRecoverableEgressFence(reason string) bool {
	return reason == "egress_ceiling_unavailable" || reason == "egress_ceiling_changed_requires_drain"
}

func validEgressAdmissionReason(reason string) bool {
	return reason == "" || isRecoverableEgressFence(reason) ||
		reason == AdmissionFenceNodeFenced || reason == AdmissionFenceBootVerify
}

func (a *Agent) startEgressFenceReconciler() {
	planner, ok := a.engine.(egressPlanner)
	if !ok {
		return
	}
	source, _ := a.engine.(egressPolicySource)
	interval := egressFenceRetryInterval
	a.wg.Go(func() {
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-a.lifeCtx.Done():
				return
			case <-tick.C:
			}
			if a.selfFenced.Load() {
				return
			}
			a.reconcileEgressFence(planner, source)
		}
	})
}

func (a *Agent) canProbeEgressLocked() bool {
	return !a.closed && !a.selfFenced.Load() && isRecoverableEgressFence(a.egressAdmissionFence) &&
		len(a.journal.admittingKeys) == 0 && a.foregroundCreates.Load() == 0
}

func (a *Agent) reconcileEgressFence(planner egressPlanner, source egressPolicySource) {
	a.mu.Lock()
	if !a.canProbeEgressLocked() {
		a.mu.Unlock()
		return
	}
	gen := a.egressCustodyGen
	timeout := min(5*time.Second, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	a.mu.Unlock()

	// Neither the helper RPC nor the host inventory may hold up admission or Close.
	ctx, cancel := context.WithTimeout(a.lifeCtx, timeout)
	defer cancel()
	policy, err := planner.PlanEgress(ctx, "egress-custody", egress.Request{}, "none", core.Storage{})
	if err != nil || ctx.Err() != nil {
		return
	}
	evidence := readEgressPolicy(source)

	a.mu.Lock()
	if !a.canProbeEgressLocked() || a.egressCustodyGen != gen || ctx.Err() != nil {
		a.mu.Unlock()
		return
	}
	prev := a.egressAdmissionFence
	err = a.acceptEgressCeilingWithEvidenceLocked(ctx, policy.CeilingDigest, evidence)
	next := a.egressAdmissionFence
	a.mu.Unlock()
	if err == nil && prev != next {
		slog.Info("node egress admission fence changed", "previous", prev, "current", next)
		a.wakeHeartbeat()
	}
}

type egressPolicyEvidence struct {
	cfg   firecracker.JailConfig
	hosts []netip.Addr
}

func readEgressPolicy(source egressPolicySource) *egressPolicyEvidence {
	if source == nil {
		return nil
	}
	cfg, hosts, err := source.EgressPolicy()
	if err != nil {
		return nil
	}
	return &egressPolicyEvidence{cfg, hosts}
}

// Keep the normalized declaration out of the admission fast path. Bind it to
// the small custody record and publish both in one journal transaction.
func verifiedEgressPolicy(ctx context.Context, reader *sql.DB, saved egressCustody, current string, transition bool, evidence *egressPolicyEvidence) ([]byte, error) {
	if evidence == nil {
		return nil, nil
	}
	next, hosts := evidence.cfg, evidence.hosts
	if transition {
		if !canonicalCommandDigest(saved.PolicyDigest) {
			return nil, nil
		}
		var raw []byte
		err := reader.QueryRowContext(ctx, "SELECT value FROM authority WHERE key='egressPolicy'").Scan(&raw)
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

// Absent or invalid custody cannot authorize a transition with retained work.
// A drained node can still establish its first valid record.
func readEgressCustody(ctx context.Context, db *sql.DB) (egressCustody, error) {
	var raw []byte
	err := db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key='egressCustody'").Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return egressCustody{}, err
	}
	var saved egressCustody
	if err != nil || strictPersisted(raw, &saved) != nil || saved.Version != 1 || !canonicalCommandDigest(saved.CeilingDigest) {
		return egressCustody{}, nil
	}
	return saved, nil
}

func (saved egressCustody) matches(current string) bool {
	return saved.CeilingDigest != "" && saved.CeilingDigest == current
}

func (saved egressCustody) upToDate(current string, evidence *egressPolicyEvidence) bool {
	return saved.matches(current) && (saved.PolicyDigest != "" || evidence == nil)
}

func (a *Agent) setEgressAdmissionFenceLocked(reason string) {
	if a.egressAdmissionFence != reason {
		a.egressAdmissionFence = reason
		a.egressCeilingGen++
		a.publishPlacementGateLocked()
	}
}

// Only a drained journal or a verified monotonic transition may adopt a new
// ceiling. The fence never changes existing execution or replay authority.
// The caller holds mu and supplies a bounded context.
func (a *Agent) acceptEgressCeilingWithEvidenceLocked(ctx context.Context, current string, evidence *egressPolicyEvidence) error {
	a.egressCustodyGen++
	reader := a.journal.reader()
	saved, err := readEgressCustody(ctx, reader)
	if err != nil {
		return err
	}
	if saved.upToDate(current, evidence) {
		a.setEgressAdmissionFenceLocked("")
		return nil
	}
	var retained bool
	if err := reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bindings WHERE phase NOT IN ('removed','cancelled'))
		OR EXISTS(SELECT 1 FROM operations WHERE phase!='done')
		OR EXISTS(SELECT 1 FROM checkpoint_imports WHERE phase IN ('accepted','effect'))`).Scan(&retained); err != nil {
		return err
	}
	transition := retained && !saved.matches(current)
	var policy []byte
	if canonicalCommandDigest(current) && (!transition || saved.CeilingDigest != "") {
		policy, err = verifiedEgressPolicy(ctx, reader, saved, current, transition, evidence)
		if err != nil {
			return err
		}
	}
	if transition && policy == nil {
		a.setEgressAdmissionFenceLocked("egress_ceiling_changed_requires_drain")
		return nil
	}
	if !canonicalCommandDigest(current) {
		return errors.New("egress_ceiling_unavailable")
	}
	next := egressCustody{Version: 1, CeilingDigest: current}
	if policy != nil {
		next.PolicyDigest = digestPayload(policy)
	}
	if next == saved {
		a.setEgressAdmissionFenceLocked("")
		return nil
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const put = "INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
	if policy != nil {
		_, err = tx.ExecContext(ctx, put, "egressPolicy", policy)
	} else if saved.PolicyDigest != "" {
		_, err = tx.ExecContext(ctx, "DELETE FROM authority WHERE key='egressPolicy'")
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, put, "egressCustody", raw); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	a.egressCeilingGen++
	a.setEgressAdmissionFenceLocked("")
	return nil
}

func (a *Agent) canLoadEgressCustodyLocked() error {
	if a.closed || a.selfFenced.Load() {
		return ErrClosed
	}
	if a.egressAdmissionFence != "" && !isRecoverableEgressFence(a.egressAdmissionFence) {
		return errors.New(a.egressAdmissionFence)
	}
	return nil
}

// Called with mu held on startup and before staging a new checkpoint. Only
// mutations require quiescence; unrelated admissions may verify the same record.
func (a *Agent) loadEgressCustody(ctx context.Context) error {
	if err := a.canLoadEgressCustodyLocked(); err != nil {
		return err
	}
	a.egressCustodyGen++
	gen := a.egressCustodyGen
	planner, _ := a.engine.(egressPlanner)
	source, _ := a.engine.(egressPolicySource)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	a.mu.Unlock()
	policy, err := a.planEgress(ctx, planner, "egress-custody", egress.Request{}, "none", core.Storage{})
	var evidence *egressPolicyEvidence
	if err == nil {
		evidence = readEgressPolicy(source)
	}
	a.mu.Lock()
	if err := a.canLoadEgressCustodyLocked(); err != nil {
		return err
	}
	if err != nil && a.egressAdmissionFence == "egress_ceiling_unavailable" {
		return nil
	}
	if a.egressCustodyGen != gen || len(a.journal.admittingKeys) != 0 {
		if err == nil && a.egressAdmissionFence == "" {
			// The writer may be committing an unrelated admission.
			saved, readErr := readEgressCustody(ctx, a.journal.reader())
			if readErr != nil {
				return readErr
			}
			if saved.matches(policy.CeilingDigest) {
				return nil
			}
		}
		return errors.New("egress ceiling change during admission")
	}
	if err != nil {
		a.setEgressAdmissionFenceLocked("egress_ceiling_unavailable")
		return nil
	}
	return a.acceptEgressCeilingWithEvidenceLocked(ctx, policy.CeilingDigest, evidence)
}
