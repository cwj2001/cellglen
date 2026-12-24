package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/cwj2001/cellglen/internal/core"
)

// NodePolicySnapshot retains actual static configuration alongside complete
// desired policy and registered custody. A missing policy has a zero Desired.
// Callers compare these rows with installed owners; this read adopts no nodes.
type NodePolicySnapshot struct {
	Config  core.NodeConfig
	Desired NodePolicyView
}

// ReadConfigurationPolicies observes publication, global configuration and all
// current node policies in one read-only repeatable-read snapshot. Only the
// expected receipt's revision and ID are inputs; durable canonical content is
// authenticated by the publication scanner before it is used for comparisons.
func (s *Store) ReadConfigurationPolicies(ctx context.Context, publication ConfigurationPublication) ([]NodePolicySnapshot, error) {
	if s.local {
		return nil, ErrConfigurationConflict
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, databaseError(err)
	}
	defer tx.Rollback()
	saved, err := scanConfigurationPublication(tx.QueryRowContext(ctx, "SELECT "+publicationColumns+" FROM configuration_publications ORDER BY revision DESC LIMIT 1"))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrConfigurationConflict
	}
	if err != nil {
		return nil, err
	}
	if saved.Revision != publication.Revision || saved.ID != publication.ID {
		return nil, ErrConfigurationConflict
	}
	var cluster, limit sql.NullString
	if err = tx.QueryRowContext(ctx, "SELECT (SELECT value FROM cluster_policy_metadata WHERE key='cluster_id'),(SELECT value FROM cluster_policy_metadata WHERE key='max_snapshots')").Scan(&cluster, &limit); err != nil {
		return nil, databaseError(err)
	}
	if !cluster.Valid || !limit.Valid || cluster.String != saved.Configuration.ClusterID || limit.String != strconv.Itoa(saved.Configuration.MaxSnapshots) {
		return nil, ErrConfigurationConflict
	}
	rows, err := tx.QueryContext(ctx, "SELECT n.id,n.address,n.template_id,n.max_instances,n.port_min,n.port_max,n.cpu,n.memory,n.disk,p.node_id,n.incarnation,n.state,p.version,p.max_snapshots,p.pool_identity,p.native_home_identity,p.http_port_policy,p.tiered_demotion FROM cluster_nodes n LEFT JOIN node_policy p ON p.node_id=n.id ORDER BY n.id COLLATE \"C\"")
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	out := make([]NodePolicySnapshot, 0, len(saved.Configuration.Nodes))
	for rows.Next() {
		var row NodePolicySnapshot
		var nodeID, pool, home, ports, demotion sql.NullString
		var incarnation, state string
		var version, snapshots sql.NullInt64
		n := &row.Config
		if err = rows.Scan(&n.ID, &n.Address, &n.TemplateID, &n.MaxInstances, &n.PortMin, &n.PortMax, &n.CPUCount, &n.MemoryMB, &n.DiskSizeMB, &nodeID, &incarnation, &state, &version, &snapshots, &pool, &home, &ports, &demotion); err != nil {
			return nil, databaseError(err)
		}
		if nodeID.Valid {
			row.Desired = NodePolicyView{
				NodeID: nodeID.String, Incarnation: incarnation, State: state,
				Policy:       Policy{Draining: state == core.NodeDraining, MaxInstances: n.MaxInstances, MaxSnapshots: int(snapshots.Int64), HTTPPortPolicy: ports.String, TieredDemotion: demotion.String},
				PoolIdentity: pool.String, NativeHomeIdentity: home.String,
			}
			// An invalid signed revision must remain invalid, never wrap into an
			// apparently newer unsigned policy and affect unrelated owners.
			if version.Valid && version.Int64 > 0 {
				row.Desired.Policy.Version = uint64(version.Int64)
			}
		}
		out = append(out, row)
	}
	if err = rows.Err(); err != nil {
		return nil, databaseError(err)
	}
	if err = rows.Close(); err != nil {
		return nil, databaseError(err)
	}
	if err = tx.Commit(); err != nil {
		return nil, databaseError(err)
	}
	return out, nil
}
