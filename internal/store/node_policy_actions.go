package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
)

// NodePolicyActionRequest is the complete immutable binding of a controller action.
// Limits describe the originally observed policy; they do not authorize new limits.
type NodePolicyActionRequest struct {
	ActionID, ClusterID, NodeID, Incarnation string
	ExpectedRevision                         uint64
	State                                    string
	MaxInstances, MaxSnapshots               int
	HTTPPortPolicy                           string
	TieredDemotion                           string
}

// NodePolicyAction separates historical decision/application from current relevance.
// Current is derived from one database snapshot and is never application evidence.
type NodePolicyAction struct {
	Request                          NodePolicyActionRequest
	Owner                            core.ExecutionOwner
	PoolIdentity, NativeHomeIdentity string
	Decision, Reason                 string
	Policy                           Policy
	Applied, Current                 bool
}

var policyActionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func ValidNodePolicyActionID(id string) bool { return policyActionID.MatchString(id) }

// Existing owner and cluster identifiers are opaque persisted text. Their
// registered binding, not a second transport/template regexp, is the authority.
func ValidNodePolicyActionRequest(r NodePolicyActionRequest) bool {
	return ValidNodePolicyActionID(r.ActionID) && strings.TrimSpace(r.ClusterID) != "" && utf8.ValidString(r.ClusterID) && !strings.ContainsRune(r.ClusterID, 0) &&
		r.NodeID != "" && utf8.ValidString(r.NodeID) && !strings.ContainsRune(r.NodeID, 0) &&
		r.Incarnation != "" && utf8.ValidString(r.Incarnation) && !strings.ContainsRune(r.Incarnation, 0) &&
		r.ExpectedRevision > 0 && r.ExpectedRevision <= math.MaxInt64 &&
		(r.State == core.NodeReady || r.State == core.NodeDraining) &&
		r.MaxInstances > 0 && r.MaxInstances <= math.MaxInt32 && r.MaxSnapshots > 0 && r.MaxSnapshots <= math.MaxInt32
}

// Historical receipts deliberately have no foreign key to the mutable catalog.
const policyActionColumns = `a.action_id,a.cluster_id,a.node_id,a.incarnation,a.expected_revision,a.request_state,a.request_max_instances,a.request_max_snapshots,a.generation,a.pool_identity,a.native_home_identity,a.decision,a.reason,a.policy_revision,a.policy_draining,a.policy_max_instances,a.policy_max_snapshots,a.applied,a.request_http_port_policy,a.policy_http_port_policy,a.request_tiered_demotion,a.policy_tiered_demotion`
const policyActionCurrent = `EXISTS(SELECT 1 FROM cluster_nodes n JOIN node_policy p ON p.node_id=n.id WHERE a.decision='committed' AND a.generation=1 AND n.id=a.node_id AND n.incarnation=a.incarnation AND n.state=a.request_state AND p.pool_identity=a.pool_identity AND p.native_home_identity=a.native_home_identity AND p.version=a.policy_revision AND (n.state='draining')=a.policy_draining AND n.max_instances=a.policy_max_instances AND p.max_snapshots=a.policy_max_snapshots AND p.http_port_policy=a.policy_http_port_policy AND p.tiered_demotion=a.policy_tiered_demotion)`
const readPolicyActionSQL = `SELECT ` + policyActionColumns + `,` + policyActionCurrent + ` FROM node_policy_actions a JOIN cluster_policy_metadata m ON m.key='cluster_id' AND m.value=a.cluster_id WHERE a.action_id=$1`

func scanPolicyAction(row scanner) (NodePolicyAction, error) {
	var a NodePolicyAction
	err := row.Scan(&a.Request.ActionID, &a.Request.ClusterID, &a.Request.NodeID, &a.Request.Incarnation, &a.Request.ExpectedRevision, &a.Request.State, &a.Request.MaxInstances, &a.Request.MaxSnapshots, &a.Owner.Generation, &a.PoolIdentity, &a.NativeHomeIdentity, &a.Decision, &a.Reason, &a.Policy.Version, &a.Policy.Draining, &a.Policy.MaxInstances, &a.Policy.MaxSnapshots, &a.Applied, &a.Request.HTTPPortPolicy, &a.Policy.HTTPPortPolicy, &a.Request.TieredDemotion, &a.Policy.TieredDemotion, &a.Current)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	a.Owner.NodeID, a.Owner.Incarnation = a.Request.NodeID, a.Request.Incarnation
	return a, databaseError(err)
}

// ReadNodePolicyAction reads history without any live node, lease or RPC dependency.
func (s *Store) ReadNodePolicyAction(ctx context.Context, actionID string) (NodePolicyAction, error) {
	if !ValidNodePolicyActionID(actionID) {
		return NodePolicyAction{}, ErrConflict
	}
	return scanPolicyAction(s.db.QueryRowContext(ctx, readPolicyActionSQL, actionID))
}

// DecideNodePolicyAction atomically retains either the original refusal or desired
// policy CAS. A lost commit acknowledgement is resolved by retrying this binding.
func (s *Store) DecideNodePolicyAction(ctx context.Context, r NodePolicyActionRequest, precondition string) (NodePolicyAction, error) {
	if !ValidNodePolicyActionRequest(r) {
		return NodePolicyAction{}, ErrConflict
	}
	switch precondition {
	case "", "node_not_found", "owner_unavailable", "owner_conflict", "lease_not_fresh":
	default:
		return NodePolicyAction{}, ErrConflict
	}
	defer s.lockLocalWrite()()
	var txOpts *sql.TxOptions
	if !s.local {
		txOpts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	tx, err := s.db.BeginTx(ctx, txOpts)
	if err != nil {
		return NodePolicyAction{}, databaseError(err)
	}
	defer tx.Rollback()
	return s.decideNodePolicyActionTx(ctx, tx, r, precondition)
}

// DecideNodeDrain serializes cordons and uncordons across controllers. A
// registry transition or resumed drain has no static policy action to write.
func (s *Store) DecideNodeDrain(ctx context.Context, plan func([]core.Node) (NodePolicyActionRequest, error)) (NodePolicyAction, error) {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodePolicyAction{}, databaseError(err)
	}
	defer tx.Rollback()
	if err := s.lockConfig(ctx, tx); err != nil {
		return NodePolicyAction{}, err
	}
	nodes, err := scanNodes(tx.QueryContext(ctx, "SELECT "+policyNodeColumns+" FROM cluster_nodes"))
	if err != nil {
		return NodePolicyAction{}, err
	}
	r, err := plan(nodes)
	if err != nil || r == (NodePolicyActionRequest{}) {
		return NodePolicyAction{}, err
	}
	if !ValidNodePolicyActionRequest(r) {
		return NodePolicyAction{}, ErrConflict
	}
	return s.decideNodePolicyActionTx(ctx, tx, r, "")
}

func (s *Store) decideNodePolicyActionTx(ctx context.Context, tx *sql.Tx, r NodePolicyActionRequest, precondition string) (NodePolicyAction, error) {
	var cluster string
	var err error
	if err = tx.QueryRowContext(ctx, "SELECT value FROM cluster_policy_metadata WHERE key='cluster_id'").Scan(&cluster); errors.Is(err, sql.ErrNoRows) {
		return NodePolicyAction{}, ErrOwnerMismatch
	} else if err != nil {
		return NodePolicyAction{}, databaseError(err)
	}
	if !s.local {
		// Cross-process serialization is action-local, namespaced by schema and cluster.
		// Hash collisions only serialize unrelated identities; equality is checked below.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':' || $1 || ':' || $2,0))", cluster, r.ActionID); err != nil {
			return NodePolicyAction{}, databaseError(err)
		}
	}
	saved, err := scanPolicyAction(tx.QueryRowContext(ctx, readPolicyActionSQL, r.ActionID))
	if err == nil {
		if saved.Request != r {
			return NodePolicyAction{}, ErrPolicyActionConflict
		}
		return saved, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return NodePolicyAction{}, err
	}
	if cluster != r.ClusterID {
		return NodePolicyAction{}, ErrOwnerMismatch
	}
	a := NodePolicyAction{Request: r, Owner: core.ExecutionOwner{NodeID: r.NodeID, Incarnation: r.Incarnation, Generation: 1}, Decision: "refused", Reason: precondition}
	// Preserve node-before-policy lock order used by registration/configuration.
	var incarnation, state string
	var current Policy
	err = tx.QueryRowContext(ctx, "SELECT incarnation,max_instances,state FROM cluster_nodes WHERE id=$1"+s.forUpdate(), r.NodeID).Scan(&incarnation, &current.MaxInstances, &state)
	if errors.Is(err, sql.ErrNoRows) {
		if a.Reason == "" {
			a.Reason = "node_not_found"
		}
	} else if err != nil {
		return NodePolicyAction{}, databaseError(err)
	} else {
		var version int64
		var pool, home string
		if err = tx.QueryRowContext(ctx, "SELECT version,max_snapshots,pool_identity,native_home_identity,http_port_policy,tiered_demotion FROM node_policy WHERE node_id=$1"+s.forUpdate(), r.NodeID).Scan(&version, &current.MaxSnapshots, &pool, &home, &current.HTTPPortPolicy, &current.TieredDemotion); err != nil {
			return NodePolicyAction{}, databaseError(err)
		}
		if incarnation == r.Incarnation {
			a.PoolIdentity, a.NativeHomeIdentity = pool, home
		}
		if a.Reason == "" {
			switch {
			case incarnation != r.Incarnation:
				a.Reason = "owner_conflict"
			case pool == "" || home == "":
				a.Reason = "owner_unavailable"
			case version <= 0 || version == math.MaxInt64 || current.MaxInstances <= 0 || current.MaxSnapshots <= 0:
				a.Reason = "invalid_policy"
			case uint64(version) != r.ExpectedRevision || (r.HTTPPortPolicy != "" || r.TieredDemotion != "") && state != r.State:
				a.Reason = "revision_conflict"
			case current.MaxInstances != r.MaxInstances || current.MaxSnapshots != r.MaxSnapshots:
				a.Reason = "limits_conflict"
			default:
				if _, err = tx.ExecContext(ctx, "UPDATE cluster_nodes SET state=$1 WHERE id=$2", r.State, r.NodeID); err != nil {
					return NodePolicyAction{}, databaseError(err)
				}
				if r.HTTPPortPolicy != "" {
					current.HTTPPortPolicy = r.HTTPPortPolicy
				}
				if r.TieredDemotion != "" {
					current.TieredDemotion = r.TieredDemotion
				}
				if _, err = tx.ExecContext(ctx, "UPDATE node_policy SET version=version+1,http_port_policy=$1,tiered_demotion=$2 WHERE node_id=$3", current.HTTPPortPolicy, current.TieredDemotion, r.NodeID); err != nil {
					return NodePolicyAction{}, databaseError(err)
				}
				current.Version, current.Draining = uint64(version)+1, r.State == core.NodeDraining
				a.Decision, a.Policy, a.Current = "committed", current, true
			}
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO node_policy_actions(action_id,cluster_id,node_id,incarnation,expected_revision,request_state,request_max_instances,request_max_snapshots,generation,pool_identity,native_home_identity,decision,reason,policy_revision,policy_draining,policy_max_instances,policy_max_snapshots,applied,request_http_port_policy,policy_http_port_policy,request_tiered_demotion,policy_tiered_demotion) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,false,$18,$19,$20,$21)`, r.ActionID, r.ClusterID, r.NodeID, r.Incarnation, r.ExpectedRevision, r.State, r.MaxInstances, r.MaxSnapshots, a.Owner.Generation, a.PoolIdentity, a.NativeHomeIdentity, a.Decision, a.Reason, a.Policy.Version, a.Policy.Draining, a.Policy.MaxInstances, a.Policy.MaxSnapshots, r.HTTPPortPolicy, a.Policy.HTTPPortPolicy, r.TieredDemotion, a.Policy.TieredDemotion)
	if err != nil {
		return NodePolicyAction{}, databaseError(err)
	}
	if err = tx.Commit(); err != nil {
		return NodePolicyAction{}, databaseError(err)
	}
	return a, nil
}

// MarkNodePolicyActionApplied records only an exact original successful ACK. It
// neither changes current desired policy nor requires the action to remain current.
func (s *Store) MarkNodePolicyActionApplied(ctx context.Context, a NodePolicyAction) error {
	r := a.Request
	if !ValidNodePolicyActionRequest(r) || a.Decision != "committed" || a.Reason != "" || a.Owner != (core.ExecutionOwner{NodeID: r.NodeID, Incarnation: r.Incarnation, Generation: 1}) || a.PoolIdentity == "" || a.NativeHomeIdentity == "" || a.Policy.Version == 0 || a.Policy.Version > math.MaxInt64 {
		return ErrPolicyActionConflict
	}
	defer s.lockLocalWrite()()
	result, err := s.db.ExecContext(ctx, `UPDATE node_policy_actions SET applied=true WHERE action_id=$1 AND cluster_id=$2 AND node_id=$3 AND incarnation=$4 AND expected_revision=$5 AND request_state=$6 AND request_max_instances=$7 AND request_max_snapshots=$8 AND generation=$9 AND pool_identity=$10 AND native_home_identity=$11 AND decision=$12 AND reason=$13 AND policy_revision=$14 AND policy_draining=$15 AND policy_max_instances=$16 AND policy_max_snapshots=$17 AND request_http_port_policy=$18 AND policy_http_port_policy=$19 AND request_tiered_demotion=$20 AND policy_tiered_demotion=$21 AND EXISTS(SELECT 1 FROM cluster_policy_metadata m WHERE m.key='cluster_id' AND m.value=node_policy_actions.cluster_id)`, r.ActionID, r.ClusterID, r.NodeID, r.Incarnation, r.ExpectedRevision, r.State, r.MaxInstances, r.MaxSnapshots, a.Owner.Generation, a.PoolIdentity, a.NativeHomeIdentity, a.Decision, a.Reason, a.Policy.Version, a.Policy.Draining, a.Policy.MaxInstances, a.Policy.MaxSnapshots, r.HTTPPortPolicy, a.Policy.HTTPPortPolicy, r.TieredDemotion, a.Policy.TieredDemotion)
	if err != nil {
		return databaseError(err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return databaseError(err)
	}
	if count != 1 {
		return ErrPolicyActionConflict
	}
	return nil
}
