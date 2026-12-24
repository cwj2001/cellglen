package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

// NodeProof is a fresh, authenticated node authority observation. Quiescent
// means native resources and artifacts were positively checked, not an empty
// metadata table. Only the controller's configured Service supplies this proof.
// ForceOffline is an explicit administrative eviction override valid ONLY when
// removing a registered node that is already in draining state in PostgreSQL.
type NodeProof struct {
	Owner              core.ExecutionOwner
	PoolIdentity       string
	NativeHomeIdentity string
	Quiescent          bool
	ForceOffline       bool
	Heartbeat          core.NodeHeartbeat
}

type Policy struct {
	Version        uint64
	Draining       bool
	MaxInstances   int
	MaxSnapshots   int
	HTTPPortPolicy string // Canonical JSON; empty means leave the node's policy unchanged.
	TieredDemotion string // Empty preserves the node override; JSON null explicitly restores file authority.
}

// NodePolicyView joins desired policy with registered expected custody, not node application.
type NodePolicyView struct {
	NodeID             string
	Incarnation        string
	State              string
	Policy             Policy
	PoolIdentity       string
	NativeHomeIdentity string
}

const policyNodeColumns = "id,address,template_id,max_instances,port_min,port_max,cpu,memory,disk,incarnation,state"

type scanner interface{ Scan(...any) error }

func scanNode(row scanner) (core.Node, error) {
	var n core.Node
	err := row.Scan(&n.ID, &n.Address, &n.TemplateID, &n.MaxInstances, &n.PortMin, &n.PortMax, &n.CPUCount, &n.MemoryMB, &n.DiskSizeMB, &n.Incarnation, &n.State)
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrNotFound
	}
	return n, databaseError(err)
}
func (s *Store) Node(ctx context.Context, id string) (core.Node, error) {
	return scanNode(s.db.QueryRowContext(ctx, "SELECT "+policyNodeColumns+" FROM cluster_nodes WHERE id=$1", id))
}
func (s *Store) Nodes(ctx context.Context) ([]core.Node, error) {
	return scanNodes(s.db.QueryContext(ctx, "SELECT "+policyNodeColumns+" FROM cluster_nodes ORDER BY id"))
}

func scanNodes(rows *sql.Rows, err error) ([]core.Node, error) {
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	out := make([]core.Node, 0)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, databaseError(rows.Err())
}
func validateNode(n core.NodeConfig) error {
	if strings.TrimSpace(n.ID) == "" || (n.TemplateID != "" && strings.TrimSpace(n.TemplateID) == "") || n.MaxInstances <= 0 || n.MaxInstances > math.MaxInt32 || n.PortMin < 1 || n.PortMax > 65535 || n.PortMax < n.PortMin || n.CPUCount <= 0 || n.CPUCount > math.MaxInt32 || n.MemoryMB <= 0 || n.MemoryMB > math.MaxInt32 || n.DiskSizeMB <= 0 || n.DiskSizeMB > math.MaxInt32 {
		return errors.New("invalid configured node identity or geometry")
	}
	if n.Address != "" {
		u, err := url.Parse(n.Address)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
			return errors.New("node address must be an operator-configured HTTPS origin")
		}
	} else if n.ID != "local" {
		return errors.New("only the local node may have an empty address")
	}
	return nil
}
func (s *Store) ConfigureNodes(ctx context.Context, configs []core.NodeConfig, proofs ...NodeProof) error {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	if err = s.lockConfig(ctx, tx); err != nil {
		return err
	}
	if err = s.checkUnpublished(ctx, tx); err != nil {
		return err
	}
	if err = s.configureNodesTx(ctx, tx, configs, proofs); err != nil {
		return err
	}
	return databaseError(tx.Commit())
}

// configureNodesTx is shared by unpublished configuration and publication.
// The caller holds the catalog/metadata locks for the whole configuration.
func (s *Store) configureNodesTx(ctx context.Context, tx *sql.Tx, configs []core.NodeConfig, proofs []NodeProof) error {
	wanted := make(map[string]core.NodeConfig, len(configs))
	for _, n := range configs {
		if err := validateNode(n); err != nil {
			return err
		}
		if _, ok := wanted[n.ID]; ok {
			return errors.New("duplicate configured node ID")
		}
		wanted[n.ID] = n
	}
	observed := make(map[string]NodeProof, len(proofs))
	for _, p := range proofs {
		if _, ok := observed[p.Owner.NodeID]; ok {
			return ErrConflict
		}
		observed[p.Owner.NodeID] = p
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+policyNodeColumns+" FROM cluster_nodes ORDER BY id"+s.forUpdate())
	if err != nil {
		return databaseError(err)
	}
	var old []core.Node
	previous := make(map[string]core.NodeConfig)
	for rows.Next() {
		n, e := scanNode(rows)
		if e != nil {
			rows.Close()
			return e
		}
		old = append(old, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return databaseError(err)
	}
	for _, n := range old {
		previous[n.ID] = n.NodeConfig
	}
	for _, n := range old {
		next, exists := wanted[n.ID]
		if exists && n.CanRetainRegistration(next) {
			continue
		}
		if n.Incarnation != "" {
			p, ok := observed[n.ID]
			var pool, home string
			if err = tx.QueryRowContext(ctx, "SELECT pool_identity,native_home_identity FROM node_policy WHERE node_id=$1", n.ID).Scan(&pool, &home); err != nil {
				return databaseError(err)
			}
			if !exists && ok && p.ForceOffline {
				if n.State != core.NodeDraining || p.Owner.NodeID != n.ID || p.Owner.Incarnation != n.Incarnation || p.Owner.Generation != 1 || pool == "" || home == "" {
					return ErrOwnerMismatch
				}
			} else if !ok || !p.Quiescent || p.Owner.NodeID != n.ID || p.Owner.Incarnation != n.Incarnation || p.Owner.Generation != 1 || pool == "" || p.PoolIdentity != pool || home == "" || p.NativeHomeIdentity != home {
				return ErrOwnerMismatch
			}
		}
		if !exists {
			if _, err = tx.ExecContext(ctx, "DELETE FROM node_policy WHERE node_id=$1", n.ID); err != nil {
				return databaseError(err)
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM cluster_nodes WHERE id=$1", n.ID); err != nil {
				return databaseError(err)
			}
		} else {
			if _, err = tx.ExecContext(ctx, "UPDATE cluster_nodes SET address=$1,template_id=$2,port_min=$3,port_max=$4,cpu=$5,memory=$6,disk=$7,incarnation='',state=CASE WHEN state='draining' THEN state ELSE 'joining' END WHERE id=$8", next.Address, next.TemplateID, next.PortMin, next.PortMax, next.CPUCount, next.MemoryMB, next.DiskSizeMB, n.ID); err != nil {
				return databaseError(err)
			}
		}
	}
	for _, n := range configs {
		if _, err = tx.ExecContext(ctx, `INSERT INTO cluster_nodes(id,address,template_id,max_instances,port_min,port_max,cpu,memory,disk) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO UPDATE SET max_instances=EXCLUDED.max_instances,port_min=EXCLUDED.port_min,port_max=EXCLUDED.port_max`, n.ID, n.Address, n.TemplateID, n.MaxInstances, n.PortMin, n.PortMax, n.CPUCount, n.MemoryMB, n.DiskSizeMB); err != nil {
			return databaseError(err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO node_policy(node_id,version,pool_identity,max_snapshots) VALUES($1,1,'',COALESCE((SELECT CAST(value AS INTEGER) FROM cluster_policy_metadata WHERE key='max_snapshots'),0)) ON CONFLICT(node_id) DO NOTHING`, n.ID); err != nil {
			return databaseError(err)
		}
		if prior, ok := previous[n.ID]; ok && prior != n {
			var version int64
			if err = tx.QueryRowContext(ctx, "SELECT version FROM node_policy WHERE node_id=$1"+s.forUpdate(), n.ID).Scan(&version); err != nil {
				return databaseError(err)
			}
			if version <= 0 || version == math.MaxInt64 {
				return ErrConflict
			}
			if _, err = tx.ExecContext(ctx, "UPDATE node_policy SET version=version+1 WHERE node_id=$1", n.ID); err != nil {
				return databaseError(err)
			}
		}
	}
	return nil
}

// RegisterNode supports unpublished local/bootstrap configuration before any
// publication. Published remote registration must use RegisterPublishedNode
// so its configuration revision is fenced atomically.
func (s *Store) RegisterNode(ctx context.Context, p NodeProof) (core.Node, error) {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return core.Node{}, databaseError(err)
	}
	defer tx.Rollback()
	if err = s.lockConfig(ctx, tx); err != nil {
		return core.Node{}, err
	}
	if err = s.checkUnpublished(ctx, tx); err != nil {
		return core.Node{}, err
	}
	n, err := s.registerNodeTx(ctx, tx, p)
	if err != nil {
		return n, err
	}
	return n, databaseError(tx.Commit())
}

// registerNodeTx retains the shared custody and physical-quiescence guards.
// Its caller holds the configuration lock until commit.
func (s *Store) registerNodeTx(ctx context.Context, tx *sql.Tx, p NodeProof) (core.Node, error) {
	if !validOwner(p.Owner) || p.Owner.Generation != 1 || strings.TrimSpace(p.PoolIdentity) == "" || strings.TrimSpace(p.NativeHomeIdentity) == "" || p.Heartbeat.ID != p.Owner.NodeID || p.Heartbeat.Incarnation != p.Owner.Incarnation {
		return core.Node{}, ErrOwnerMismatch
	}
	n, err := scanNode(tx.QueryRowContext(ctx, "SELECT "+policyNodeColumns+" FROM cluster_nodes WHERE id=$1"+s.forUpdate(), p.Owner.NodeID))
	if err != nil {
		return n, err
	}
	h := p.Heartbeat
	if n.TemplateID != h.TemplateID || n.CPUCount != h.CPUCount || n.MemoryMB != h.MemoryMB || n.DiskSizeMB != h.DiskSizeMB {
		return n, ErrOwnerMismatch
	}
	var pool, home string
	if err = tx.QueryRowContext(ctx, "SELECT pool_identity,native_home_identity FROM node_policy WHERE node_id=$1"+s.forUpdate(), n.ID).Scan(&pool, &home); err != nil {
		return n, databaseError(err)
	}
	if (pool != "" && pool != p.PoolIdentity) || (home != "" && home != p.NativeHomeIdentity) {
		return n, ErrOwnerMismatch
	}
	if n.Incarnation != "" && n.Incarnation != p.Owner.Incarnation && !p.Quiescent {
		return n, ErrOwnerMismatch
	}
	n.Incarnation = p.Owner.Incarnation
	if n.State != core.NodeDraining {
		n.State = core.NodeReady
	}
	if _, err = tx.ExecContext(ctx, "UPDATE cluster_nodes SET incarnation=$1,state=$2 WHERE id=$3", n.Incarnation, n.State, n.ID); err != nil {
		return n, databaseError(err)
	}
	if _, err = tx.ExecContext(ctx, "UPDATE node_policy SET pool_identity=$1,native_home_identity=$2 WHERE node_id=$3", p.PoolIdentity, p.NativeHomeIdentity, n.ID); err != nil {
		return n, databaseError(err)
	}
	return n, nil
}

// ReadNodePolicy observes owner, custody, state, revision and limits in one snapshot.
func (s *Store) ReadNodePolicy(ctx context.Context, id string) (NodePolicyView, error) {
	var view NodePolicyView
	var version int64
	err := s.db.QueryRowContext(ctx, "SELECT n.id,n.incarnation,n.state,p.version,n.max_instances,p.max_snapshots,p.pool_identity,p.native_home_identity,p.http_port_policy,p.tiered_demotion FROM cluster_nodes n JOIN node_policy p ON p.node_id=n.id WHERE n.id=$1", id).Scan(&view.NodeID, &view.Incarnation, &view.State, &version, &view.Policy.MaxInstances, &view.Policy.MaxSnapshots, &view.PoolIdentity, &view.NativeHomeIdentity, &view.Policy.HTTPPortPolicy, &view.Policy.TieredDemotion)
	if errors.Is(err, sql.ErrNoRows) {
		return view, ErrNotFound
	}
	if err != nil {
		return view, databaseError(err)
	}
	if version <= 0 || view.Policy.MaxInstances <= 0 || view.Policy.MaxSnapshots <= 0 {
		return view, ErrConflict
	}
	view.Policy.Version = uint64(version)
	view.Policy.Draining = view.State == core.NodeDraining
	return view, nil
}
func (s *Store) NodePolicy(ctx context.Context, id string) (Policy, error) {
	var p Policy
	err := s.db.QueryRowContext(ctx, "SELECT p.version,n.state='draining',n.max_instances,p.max_snapshots,p.http_port_policy,p.tiered_demotion FROM node_policy p JOIN cluster_nodes n ON n.id=p.node_id WHERE n.id=$1", id).Scan(&p.Version, &p.Draining, &p.MaxInstances, &p.MaxSnapshots, &p.HTTPPortPolicy, &p.TieredDemotion)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err == nil && p.MaxSnapshots <= 0 {
		return p, ErrConflict
	}
	return p, databaseError(err)
}

func (s *Store) ConfigureClusterID(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("cluster ID must be nonempty")
	}
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	if err = s.lockConfig(ctx, tx); err != nil {
		return err
	}
	if err = s.checkUnpublished(ctx, tx); err != nil {
		return err
	}
	if err = configureClusterIDTx(ctx, tx, id); err != nil {
		return err
	}
	return databaseError(tx.Commit())
}

func configureClusterIDTx(ctx context.Context, tx *sql.Tx, id string) error {
	var stored string
	err := tx.QueryRowContext(ctx, "SELECT value FROM cluster_policy_metadata WHERE key='cluster_id'").Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		var bound bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM cluster_nodes WHERE incarnation <> '')").Scan(&bound); err != nil {
			return databaseError(err)
		}
		if bound {
			return ErrOwnerMismatch
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO cluster_policy_metadata(key,value) VALUES('cluster_id',$1)", id)
	} else if err == nil && stored != id {
		return ErrOwnerMismatch
	}
	if err != nil {
		return databaseError(err)
	}
	return nil
}
func (s *Store) ClusterID(ctx context.Context) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM cluster_policy_metadata WHERE key='cluster_id'").Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err == nil && strings.TrimSpace(id) == "" {
		return "", ErrOwnerMismatch
	}
	return id, databaseError(err)
}

// ConfigureSnapshotLimit versions the durable desired snapshot admission limit.
// Shrinking never removes existing artifacts or changes their resource custody.
func (s *Store) ConfigureSnapshotLimit(ctx context.Context, limit int) error {
	if limit <= 0 || limit > math.MaxInt32 {
		return ErrConflict
	}
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	if err = s.lockConfig(ctx, tx); err != nil {
		return err
	}
	if err = s.checkUnpublished(ctx, tx); err != nil {
		return err
	}
	if err = configureSnapshotLimitTx(ctx, tx, limit); err != nil {
		return err
	}
	return databaseError(tx.Commit())
}

func configureSnapshotLimitTx(ctx context.Context, tx *sql.Tx, limit int) error {
	var exhausted bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM node_policy WHERE max_snapshots<>$1 AND version=$2)", limit, int64(math.MaxInt64)).Scan(&exhausted); err != nil {
		return databaseError(err)
	}
	if exhausted {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO cluster_policy_metadata(key,value) VALUES('max_snapshots',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", fmt.Sprint(limit)); err != nil {
		return databaseError(err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE node_policy SET max_snapshots=$1,version=version+1 WHERE max_snapshots<>$1", limit); err != nil {
		return databaseError(err)
	}
	return nil
}
