package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/store"
)

// PostgresNodeRegistry shares a directory across controllers using the same
// schema. Configure ClusterID consistently on those controllers before use.
type PostgresNodeRegistry struct {
	Now       func() time.Time
	ClusterID string

	db                                        *sql.DB
	ownsDB, readOnly                          bool
	nodesTable, revisionTable, tombstoneTable string
}

var errPostgresNodeRegistryReadOnly = errors.New("PostgreSQL node registry is read-only")

func OpenPostgresNodeRegistry(ctx context.Context, dsnFile, schema, tlsPolicy string, now func() time.Time) (*PostgresNodeRegistry, error) {
	cfg, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(dsnFile, tlsPolicy)
	if err != nil {
		return nil, err
	}
	db := store.OpenRotatingDB(cfg, dsnFile, tlsPolicy)
	store.ConfigurePostgresPool(db, 8, 2)
	s, err := NewPostgresNodeRegistry(ctx, db, schema, now, defaultStatementTimeoutInjected)
	if err != nil {
		db.Close()
		return nil, err
	}
	s.ownsDB = true
	return s, nil
}

// OpenReadOnlyPostgresNodeRegistry opens an existing directory without running
// migrations. A controller must initialize the schema before readers start.
func OpenReadOnlyPostgresNodeRegistry(ctx context.Context, dsnFile, schema, tlsPolicy string, now func() time.Time) (*PostgresNodeRegistry, error) {
	schema, err := store.NormalizeSchemaName(schema)
	if err != nil {
		return nil, err
	}
	cfg, err := store.ReadPostgresConfigWithPolicy(dsnFile, tlsPolicy)
	if err != nil {
		return nil, err
	}
	db := store.OpenRotatingDB(cfg, dsnFile, tlsPolicy)
	store.ConfigurePostgresPool(db, 8, 2)
	s := newPostgresNodeRegistry(db, schema, now)
	s.ownsDB, s.readOnly = true, true
	if err := s.probeReadOnly(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *PostgresNodeRegistry) probeReadOnly(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, store.DefaultStartupQueryTimeout)
	defer cancel()
	var revision uint64
	if err := s.db.QueryRowContext(ctx, `SELECT revision FROM `+s.revisionTable+` WHERE singleton = 1`).Scan(&revision); err != nil {
		return err
	}
	for _, table := range [...]string{s.nodesTable, s.tombstoneTable} {
		if _, err := s.db.ExecContext(ctx, `SELECT 1 FROM `+table+` LIMIT 0`); err != nil {
			return err
		}
	}
	return nil
}

func newPostgresNodeRegistry(db *sql.DB, schema string, now func() time.Time) *PostgresNodeRegistry {
	quoted := `"` + schema + `"`
	return &PostgresNodeRegistry{
		db: db, Now: now,
		nodesTable:     quoted + `.cellglen_cluster_nodes`,
		revisionTable:  quoted + `.cellglen_cluster_nodes_revision`,
		tombstoneTable: quoted + `.cellglen_cluster_node_tombstones`,
	}
}

// NewPostgresNodeRegistry borrows db. The caller retains pool ownership and
// need not set search_path on any connection.
func NewPostgresNodeRegistry(ctx context.Context, db *sql.DB, schema string, now func() time.Time, defaultStatementTimeoutInjected bool) (*PostgresNodeRegistry, error) {
	if db == nil {
		return nil, errors.New("PostgreSQL node registry requires a database")
	}
	schema, err := store.NormalizeSchemaName(schema)
	if err != nil {
		return nil, err
	}
	s := newPostgresNodeRegistry(db, schema, now)
	ctx, cancel, tx, err := store.BeginMigrationTx(ctx, db, "cellglen-cluster-nodes:"+schema, defaultStatementTimeoutInjected)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS "`+schema+`";
		CREATE TABLE IF NOT EXISTS `+s.nodesTable+` (
			node_id TEXT PRIMARY KEY,
			identity TEXT NOT NULL UNIQUE,
			address TEXT NOT NULL UNIQUE,
			origin TEXT NOT NULL UNIQUE,
			incarnation TEXT NOT NULL,
			labels_json JSONB NOT NULL DEFAULT '{}'::jsonb,
			taints_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			fenced_incarnation TEXT NOT NULL DEFAULT '',
			revision BIGINT NOT NULL CHECK (revision > 0),
			updated_at TIMESTAMPTZ NOT NULL
		);
		ALTER TABLE `+s.nodesTable+` ADD COLUMN IF NOT EXISTS taints_json JSONB NOT NULL DEFAULT '[]'::jsonb;
		ALTER TABLE `+s.nodesTable+` ADD COLUMN IF NOT EXISTS policy_version BIGINT NOT NULL DEFAULT 0,
			ADD COLUMN IF NOT EXISTS draining BOOLEAN NOT NULL DEFAULT FALSE,
			ADD COLUMN IF NOT EXISTS http_port_policy TEXT NOT NULL DEFAULT '',
			ADD COLUMN IF NOT EXISTS tiered_demotion TEXT NOT NULL DEFAULT '';
		DO $migration$ BEGIN
			IF EXISTS (SELECT FROM pg_attribute WHERE attrelid = '`+s.nodesTable+`'::regclass AND attname = 'drain_version') THEN
				UPDATE `+s.nodesTable+` SET policy_version = drain_version, draining = TRUE WHERE drain_version > policy_version;
				ALTER TABLE `+s.nodesTable+` DROP COLUMN drain_version;
			END IF;
		END $migration$;
		CREATE TABLE IF NOT EXISTS `+s.revisionTable+` (
			singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
			revision BIGINT NOT NULL CHECK (revision >= 0)
		);
		CREATE TABLE IF NOT EXISTS `+s.tombstoneTable+` (
			node_id TEXT NOT NULL,
			incarnation TEXT NOT NULL,
			fenced_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (node_id, incarnation)
		);
		CREATE INDEX IF NOT EXISTS cellglen_cluster_node_tombstones_recent_idx
			ON `+s.tombstoneTable+` (fenced_at DESC, node_id COLLATE "C", incarnation COLLATE "C");
		INSERT INTO `+s.revisionTable+` (singleton, revision) VALUES (1, 0)
		ON CONFLICT (singleton) DO NOTHING`); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PostgresNodeRegistry) Close() error {
	if s.ownsDB {
		return s.db.Close()
	}
	return nil
}

func (s *PostgresNodeRegistry) RegisterNode(ctx context.Context, node RegisteredNode) (RegisteredNode, error) {
	return s.write(ctx, registryRegister, node)
}

func (s *PostgresNodeRegistry) UpdateNodeLabels(ctx context.Context, nodeID string, expectedRevision uint64, labels map[string]string) (RegisteredNode, error) {
	return s.write(ctx, registryRelabel, RegisteredNode{NodeID: nodeID, Revision: expectedRevision, Labels: labels})
}

func (s *PostgresNodeRegistry) UpdateNodeTaints(ctx context.Context, nodeID string, expectedRevision uint64, taints []NodeTaint) (RegisteredNode, error) {
	return s.write(ctx, registryRetaint, RegisteredNode{NodeID: nodeID, Revision: expectedRevision, Taints: taints})
}

func (s *PostgresNodeRegistry) FenceNodeIncarnation(ctx context.Context, nodeID, incarnation string) (RegisteredNode, error) {
	return s.write(ctx, registryFence, RegisteredNode{NodeID: nodeID, Incarnation: incarnation})
}

func (s *PostgresNodeRegistry) RemoveNode(ctx context.Context, nodeID string, expectedRevision uint64) error {
	_, err := s.write(ctx, registryRemove, RegisteredNode{NodeID: nodeID, Revision: expectedRevision})
	return err
}

const registryNodeColumns = `n.node_id, n.identity, n.address, n.incarnation, n.labels_json, n.taints_json, n.fenced_incarnation, n.policy_version, n.draining, n.revision, n.updated_at, n.http_port_policy, n.tiered_demotion`

// A LEFT JOIN against an empty directory still returns the singleton revision.
// Only ListNodes includes that leading column; both queries use the same codec.
func scanRegistryNode(row interface{ Scan(...any) error }, clusterRevision *uint64) (RegisteredNode, error) {
	var id, identity, address, incarnation, fence, ports, demotion sql.NullString
	var labels, taints []byte
	var revision, policyVersion sql.NullInt64
	var draining sql.NullBool
	var updated sql.NullTime
	fields := []any{clusterRevision, &id, &identity, &address, &incarnation, &labels, &taints, &fence, &policyVersion, &draining, &revision, &updated, &ports, &demotion}
	if clusterRevision == nil {
		fields = fields[1:]
	}
	if err := row.Scan(fields...); err != nil {
		return RegisteredNode{}, err
	}
	if !id.Valid {
		return RegisteredNode{}, nil
	}
	n := RegisteredNode{
		NodeID: id.String, Identity: identity.String, Address: address.String, Incarnation: incarnation.String,
		FencedIncarnation: fence.String, policyVersion: uint64(policyVersion.Int64), draining: draining.Bool, httpPortPolicy: ports.String,
		tieredDemotion: demotion.String, Revision: uint64(revision.Int64), UpdatedAt: updated.Time.UTC(),
	}
	if err := json.Unmarshal(labels, &n.Labels); err != nil {
		return RegisteredNode{}, err
	}
	if len(n.Labels) == 0 {
		n.Labels = nil
	}
	if err := json.Unmarshal(taints, &n.Taints); err != nil {
		return RegisteredNode{}, err
	}
	if len(n.Taints) == 0 {
		n.Taints = nil
	}
	return n, nil
}

func (s *PostgresNodeRegistry) ListNodes(ctx context.Context) ([]RegisteredNode, uint64, error) {
	return s.listNodes(ctx, s.db)
}

func (s *PostgresNodeRegistry) listNodes(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]RegisteredNode, uint64, error) {
	// Use bytewise ordering to match Go even on a locale-aware database.
	rows, err := db.QueryContext(ctx, `SELECT m.revision, `+registryNodeColumns+`
		FROM `+s.revisionTable+` m LEFT JOIN `+s.nodesTable+` n ON TRUE
		WHERE m.singleton = 1 ORDER BY n.node_id COLLATE "C" ASC`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	nodes := make([]RegisteredNode, 0)
	var rev uint64
	for rows.Next() {
		n, err := scanRegistryNode(rows, &rev)
		if err != nil {
			return nil, 0, err
		}
		if n.NodeID != "" {
			nodes = append(nodes, n)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return nodes, rev, nil
}

func (s *PostgresNodeRegistry) ListNodeDirectory(ctx context.Context) ([]RegisteredNode, []NodeFenceTombstone, uint64, error) {
	// Both SELECTs must observe a single database snapshot even when an
	// ownership transition commits between the queries.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, nil, 0, err
	}
	defer tx.Rollback()
	nodes, rev, err := s.listNodes(ctx, tx)
	if err != nil {
		return nil, nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT node_id, incarnation, fenced_at FROM `+s.tombstoneTable+`
		WHERE fenced_at >= COALESCE($1::timestamptz, statement_timestamp()) - ($2::bigint * INTERVAL '1 second')
		ORDER BY fenced_at DESC, node_id COLLATE "C", incarnation COLLATE "C" LIMIT $3`,
		s.now(), int64(recentTombstoneWindow/time.Second), recentTombstoneLimit)
	if err != nil {
		return nil, nil, 0, err
	}
	defer rows.Close()
	var recent []NodeFenceTombstone
	for rows.Next() {
		var t NodeFenceTombstone
		if err := rows.Scan(&t.NodeID, &t.Incarnation, &t.FencedAt); err != nil {
			return nil, nil, 0, err
		}
		t.FencedAt = t.FencedAt.UTC()
		recent = append(recent, t)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, 0, err
	}
	return nodes, recent, rev, nil
}

func (s *PostgresNodeRegistry) IsIncarnationTombstoned(ctx context.Context, nodeID, incarnation string) (bool, error) {
	return s.isIncarnationTombstoned(ctx, s.db, nodeID, incarnation)
}

func (s *PostgresNodeRegistry) isIncarnationTombstoned(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, nodeID, incarnation string) (bool, error) {
	var retired bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM `+s.tombstoneTable+` WHERE node_id = $1 AND incarnation = $2
	)`, nodeID, incarnation).Scan(&retired)
	return retired, err
}

func (s *PostgresNodeRegistry) now() any {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return nil // Production uses the database clock across controllers.
}

func (s *PostgresNodeRegistry) write(ctx context.Context, op registryMutation, request RegisteredNode) (RegisteredNode, error) {
	if s.readOnly {
		return RegisteredNode{}, errPostgresNodeRegistryReadOnly
	}
	n, origin, err := op.prepare(request)
	if err != nil {
		return RegisteredNode{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return RegisteredNode{}, err
	}
	defer tx.Rollback()
	// Lock before reading any node. Unlike a sequence, this serializes commit
	// visibility as well as allocation, and a rollback consumes no revision.
	var rev uint64
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM `+s.revisionTable+` WHERE singleton = 1 FOR UPDATE`).Scan(&rev); err != nil {
		return RegisteredNode{}, err
	}
	if op == registryRegister {
		retired, err := s.isIncarnationTombstoned(ctx, tx, n.NodeID, n.Incarnation)
		if err != nil {
			return RegisteredNode{}, err
		}
		if retired {
			return RegisteredNode{}, ErrNodeRegistryConflict
		}
	}
	current, err := scanRegistryNode(tx.QueryRowContext(ctx, `SELECT `+registryNodeColumns+` FROM `+s.nodesTable+` n WHERE n.node_id = $1`, n.NodeID), nil)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return RegisteredNode{}, err
	}
	n, changed, err := op.apply(current, n)
	if err != nil || !changed {
		return n, err
	}
	if op == registryRegister && s.ClusterID != "" {
		if err := s.checkRouteTag(ctx, tx, n); err != nil {
			return RegisteredNode{}, err
		}
	}
	if rev == math.MaxInt64 {
		return RegisteredNode{}, errRegistryRevisionExhausted
	}
	rev++
	now := s.now()
	if op.retires(current, n) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO `+s.tombstoneTable+` (node_id, incarnation, fenced_at)
			VALUES ($1, $2, COALESCE($3::timestamptz, clock_timestamp()))`, current.NodeID, current.Incarnation, now); err != nil {
			return RegisteredNode{}, err
		}
	}
	if op == registryRemove {
		_, err = tx.ExecContext(ctx, `DELETE FROM `+s.nodesTable+` WHERE node_id = $1`, n.NodeID)
	} else {
		n, err = s.saveNode(ctx, tx, op, n, origin, rev, now)
	}
	if err != nil {
		if isUniqueConstraintErr(err) {
			return RegisteredNode{}, ErrNodeRegistryConflict
		}
		return RegisteredNode{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+s.revisionTable+` SET revision = $1 WHERE singleton = 1`, rev); err != nil {
		return RegisteredNode{}, err
	}
	if err := tx.Commit(); err != nil {
		return RegisteredNode{}, err
	}
	return n, nil
}

func (s *PostgresNodeRegistry) checkRouteTag(ctx context.Context, tx *sql.Tx, n RegisteredNode) error {
	rows, err := tx.QueryContext(ctx, `SELECT node_id, incarnation FROM `+s.nodesTable+` WHERE node_id <> $1`, n.NodeID)
	if err != nil {
		return err
	}
	defer rows.Close()
	tag := core.ExecutionRouteTag(n.NodeID, n.Incarnation, s.ClusterID)
	for rows.Next() {
		var id, incarnation string
		if err := rows.Scan(&id, &incarnation); err != nil {
			return err
		}
		if core.ExecutionRouteTag(id, incarnation, s.ClusterID) == tag {
			return ErrNodeRegistryConflict
		}
	}
	return rows.Err()
}

func (s *PostgresNodeRegistry) saveNode(ctx context.Context, tx *sql.Tx, op registryMutation, n RegisteredNode, origin string, rev uint64, now any) (RegisteredNode, error) {
	var labels any = "{}"
	if (op == registryRegister || op == registryRelabel) && len(n.Labels) != 0 {
		data, err := json.Marshal(n.Labels)
		if err != nil {
			return RegisteredNode{}, err
		}
		labels = data
	}
	var taints any = "[]"
	if (op == registryRegister || op == registryRetaint) && len(n.Taints) != 0 {
		data, err := json.Marshal(n.Taints)
		if err != nil {
			return RegisteredNode{}, err
		}
		taints = data
	}
	var row *sql.Row
	switch op {
	case registryFence:
		row = tx.QueryRowContext(ctx, `UPDATE `+s.nodesTable+` SET fenced_incarnation = $2, revision = $3,
			updated_at = COALESCE($4::timestamptz, clock_timestamp()) WHERE node_id = $1 RETURNING updated_at`,
			n.NodeID, n.FencedIncarnation, rev, now)
	case registryRelabel:
		row = tx.QueryRowContext(ctx, `UPDATE `+s.nodesTable+` SET labels_json = $2, revision = $3,
			updated_at = COALESCE($4::timestamptz, clock_timestamp()) WHERE node_id = $1 RETURNING updated_at`,
			n.NodeID, labels, rev, now)
	case registryRetaint:
		row = tx.QueryRowContext(ctx, `UPDATE `+s.nodesTable+` SET taints_json = $2, revision = $3,
			updated_at = COALESCE($4::timestamptz, clock_timestamp()) WHERE node_id = $1 RETURNING updated_at`,
			n.NodeID, taints, rev, now)
	case registryRegister:
		query := `INSERT INTO ` + s.nodesTable + ` (node_id, identity, address, origin, incarnation, labels_json, taints_json, fenced_incarnation, revision, updated_at, policy_version, draining, http_port_policy, tiered_demotion)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, COALESCE($10::timestamptz, clock_timestamp()), $11, $12, $13, $14) RETURNING updated_at`
		if n.Revision != 0 {
			query = `UPDATE ` + s.nodesTable + ` SET identity = $2, address = $3, origin = $4, incarnation = $5, labels_json = $6,
				taints_json = $7, fenced_incarnation = $8, revision = $9, updated_at = COALESCE($10::timestamptz, clock_timestamp()), policy_version = $11, draining = $12, http_port_policy = $13, tiered_demotion = $14
				WHERE node_id = $1 RETURNING updated_at`
		}
		row = tx.QueryRowContext(ctx, query, n.NodeID, n.Identity, n.Address, origin, n.Incarnation, labels, taints, n.FencedIncarnation, rev, now, n.policyVersion, n.draining, n.httpPortPolicy, n.tieredDemotion)
	}
	if err := row.Scan(&n.UpdatedAt); err != nil {
		return RegisteredNode{}, err
	}
	n.UpdatedAt, n.Revision = n.UpdatedAt.UTC(), rev
	return n, nil
}
