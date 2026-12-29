package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
)

// PostgresFailoverLeaseStore serializes relocations across controller replicas.
// The clock is fixed at construction; nil uses PostgreSQL time on every replica.
type PostgresFailoverLeaseStore struct {
	db                      *sql.DB
	ownsDB                  bool
	table, handoffTable     string
	catalog, attachments    string
	Now                     func() time.Time
	acquire, check, release string
}

func OpenPostgresFailoverLeaseStore(ctx context.Context, dsnFile, schema, tlsPolicy string, now func() time.Time) (*PostgresFailoverLeaseStore, error) {
	pgCfg, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(dsnFile, tlsPolicy)
	if err != nil {
		return nil, err
	}
	normSchema, err := store.NormalizeSchemaName(schema)
	if err != nil {
		return nil, err
	}
	if pgCfg.RuntimeParams == nil {
		pgCfg.RuntimeParams = make(map[string]string)
	}
	pgCfg.RuntimeParams["search_path"] = `"` + normSchema + `"`
	db := store.OpenRotatingDB(pgCfg, dsnFile, tlsPolicy)
	store.ConfigurePostgresPool(db, 8, 2)
	ctx, cancel := store.WithMigrationTimeout(ctx)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect PostgreSQL failover leases: %w", err)
	}
	s, err := NewPostgresFailoverLeaseStore(ctx, db, normSchema, now, defaultStatementTimeoutInjected)
	if err != nil {
		db.Close()
		return nil, err
	}
	s.ownsDB = true
	return s, nil
}

// NewPostgresFailoverLeaseStore borrows db from the caller. Qualify the
// table explicitly so a caller-supplied pool need not set search_path.
func NewPostgresFailoverLeaseStore(ctx context.Context, db *sql.DB, schema string, now func() time.Time, defaultStatementTimeoutInjected bool) (*PostgresFailoverLeaseStore, error) {
	schema, err := store.NormalizeSchemaName(schema)
	if err != nil {
		return nil, err
	}
	ctx, cancel, tx, err := store.BeginMigrationTx(ctx, db, "cellglen-failover-leases:"+schema, defaultStatementTimeoutInjected)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS "`+schema+`"`); err != nil {
		return nil, err
	}
	prefix := `"` + schema + `".`
	table := prefix + "cellglen_failover_leases"
	handoffs := prefix + "cellglen_failover_volume_handoffs"
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+table+` (
		sandbox_id TEXT PRIMARY KEY,
		source_node_id TEXT NOT NULL,
		controller_id TEXT NOT NULL,
		token TEXT NOT NULL,
		acquired_at TIMESTAMPTZ NOT NULL,
		expires_at TIMESTAMPTZ NOT NULL
	)`); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+handoffs+` (
		source_sandbox_id TEXT NOT NULL,
		checkpoint_digest TEXT NOT NULL,
		source_node_id TEXT NOT NULL,
		target_sandbox_id TEXT NOT NULL,
		target_node_id TEXT NOT NULL,
		target_incarnation TEXT NOT NULL,
		attempt_epoch BIGINT NOT NULL DEFAULT 1,
		phase TEXT NOT NULL CHECK (phase IN ('relocated', 'rolled_back', 'completed')),
		restore_command JSONB NOT NULL,
		expected_volumes JSONB NOT NULL,
		relocated_tokens JSONB NOT NULL,
		updated_at_ns BIGINT NOT NULL,
		PRIMARY KEY (source_sandbox_id, checkpoint_digest)
	)`); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	stamps, clock := `clock_timestamp(), clock_timestamp() + ($5 * interval '1 microsecond')`, `clock_timestamp()`
	if now != nil {
		stamps, clock = `$5, $6`, `$4`
	}
	return &PostgresFailoverLeaseStore{
		db: db, Now: now, table: table, handoffTable: handoffs,
		catalog: prefix + "volume_catalog", attachments: prefix + "volume_attachments",
		acquire: `INSERT INTO ` + table + ` (sandbox_id, source_node_id, controller_id, token, acquired_at, expires_at)
			VALUES ($1, $2, $3, $4, ` + stamps + `)
			ON CONFLICT (sandbox_id) DO UPDATE SET
				source_node_id = EXCLUDED.source_node_id, controller_id = EXCLUDED.controller_id,
				token = EXCLUDED.token, acquired_at = EXCLUDED.acquired_at, expires_at = EXCLUDED.expires_at
			WHERE cellglen_failover_leases.expires_at <= EXCLUDED.acquired_at
			RETURNING acquired_at, expires_at`,
		check: `SELECT EXISTS (SELECT 1 FROM ` + table + `
			WHERE sandbox_id = $1 AND source_node_id = $2 AND token = $3 AND expires_at > ` + clock + `)`,
		release: `WITH released AS (
			DELETE FROM ` + table + ` WHERE sandbox_id = $1 AND source_node_id = $2 AND controller_id = $3 AND token = $4
			RETURNING 1
		) SELECT NOT EXISTS (SELECT 1 FROM released) AND EXISTS (SELECT 1 FROM ` + table + ` WHERE sandbox_id = $1 FOR UPDATE)`,
	}, nil
}

func (s *PostgresFailoverLeaseStore) Close() error {
	if s.ownsDB {
		return s.db.Close()
	}
	return nil
}

func (s *PostgresFailoverLeaseStore) TryAcquireRelocationLease(ctx context.Context, sandboxID, sourceNodeID, controllerID string, ttl time.Duration) (RelocationLease, bool, error) {
	if sandboxID == "" || sourceNodeID == "" || controllerID == "" || ttl <= 0 {
		return RelocationLease{}, false, fmt.Errorf("%w: invalid relocation lease parameters", ErrInvalidFailoverConfig)
	}
	l := RelocationLease{SandboxID: sandboxID, SourceNodeID: sourceNodeID, ControllerID: controllerID, Token: rand.Text()}
	var row *sql.Row
	if s.Now == nil {
		row = s.db.QueryRowContext(ctx, s.acquire, sandboxID, sourceNodeID, controllerID, l.Token, ttl.Microseconds())
	} else {
		now := s.Now().UTC()
		row = s.db.QueryRowContext(ctx, s.acquire, sandboxID, sourceNodeID, controllerID, l.Token, now, now.Add(ttl))
	}
	if err := row.Scan(&l.AcquiredAt, &l.ExpiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RelocationLease{}, false, nil
		}
		return RelocationLease{}, false, err
	}
	l.AcquiredAt, l.ExpiresAt = l.AcquiredAt.UTC(), l.ExpiresAt.UTC()
	return l, true, nil
}

func (s *PostgresFailoverLeaseStore) CheckLease(ctx context.Context, sandboxID, sourceNodeID, token string) (bool, error) {
	if sandboxID == "" || sourceNodeID == "" || token == "" {
		return false, nil
	}
	var held bool
	var err error
	if s.Now == nil {
		err = s.db.QueryRowContext(ctx, s.check, sandboxID, sourceNodeID, token).Scan(&held)
	} else {
		err = s.db.QueryRowContext(ctx, s.check, sandboxID, sourceNodeID, token, s.Now().UTC()).Scan(&held)
	}
	return held, err
}

func (s *PostgresFailoverLeaseStore) ReleaseRelocationLease(ctx context.Context, l RelocationLease) error {
	var held bool
	if err := s.db.QueryRowContext(ctx, s.release, l.SandboxID, l.SourceNodeID, l.ControllerID, l.Token).Scan(&held); err != nil {
		return err
	}
	if held {
		return ErrRelocationLeaseHeld
	}
	return nil
}
