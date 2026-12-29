package volumes

import (
	"context"
	"database/sql"
	"errors"

	"github.com/cwj2001/cellglen/internal/store/pgmigration"
)

// PostgresStore serializes lease changes on the parent volume row.
type PostgresStore struct{ sqlStore }

var _ Store = (*PostgresStore)(nil)

const postgresSchema = `
CREATE TABLE IF NOT EXISTS volume_catalog (
 id TEXT COLLATE "C" PRIMARY KEY, name TEXT COLLATE "C" NOT NULL UNIQUE,
 state TEXT NOT NULL CHECK(state IN ('available','attached','deleting','error')),
 size_mib BIGINT NOT NULL CHECK(size_mib > 0), filesystem TEXT NOT NULL,
 mount_path TEXT NOT NULL, labels_json TEXT NOT NULL,
 created_at_ns BIGINT NOT NULL, updated_at_ns BIGINT NOT NULL,
 revision BIGINT NOT NULL CHECK(revision > 0), fence_token BIGINT NOT NULL CHECK(fence_token >= 0)
);
CREATE INDEX IF NOT EXISTS idx_volume_catalog_created ON volume_catalog(created_at_ns,id);
CREATE TABLE IF NOT EXISTS volume_fence (
 volume_id TEXT COLLATE "C" PRIMARY KEY, fence_token BIGINT NOT NULL CHECK(fence_token > 0)
);
CREATE TABLE IF NOT EXISTS volume_labels (
 volume_id TEXT COLLATE "C" NOT NULL REFERENCES volume_catalog(id) ON DELETE CASCADE,
 label_key TEXT COLLATE "C" NOT NULL, label_value TEXT COLLATE "C" NOT NULL, PRIMARY KEY(volume_id,label_key)
);
CREATE INDEX IF NOT EXISTS idx_volume_labels_lookup ON volume_labels(label_key,label_value,volume_id);
CREATE TABLE IF NOT EXISTS volume_attachments (
 rowid BIGINT GENERATED ALWAYS AS IDENTITY,
 volume_id TEXT COLLATE "C" NOT NULL REFERENCES volume_catalog(id) ON DELETE RESTRICT,
 sandbox_id TEXT COLLATE "C" NOT NULL, node_id TEXT COLLATE "C" NOT NULL, mount_path TEXT NOT NULL,
 read_only BOOLEAN NOT NULL, fence_token BIGINT NOT NULL CHECK(fence_token > 0),
 state TEXT NOT NULL CHECK(state IN ('attaching','attached','detaching','suspended-bound')),
 lease_expires_at_ns BIGINT NOT NULL, created_at_ns BIGINT NOT NULL, updated_at_ns BIGINT NOT NULL,
 PRIMARY KEY(volume_id,sandbox_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_volume_attachments_single_writer ON volume_attachments(volume_id) WHERE NOT read_only;
CREATE INDEX IF NOT EXISTS idx_volume_attachments_expiry ON volume_attachments(lease_expires_at_ns);
CREATE INDEX IF NOT EXISTS idx_volume_attachments_node ON volume_attachments(node_id,sandbox_id,rowid);
`

// OpenPostgresStore takes ownership of db and migrates the current search_path schema.
func OpenPostgresStore(ctx context.Context, db *sql.DB, defaultStatementTimeoutInjected bool) (*PostgresStore, error) {
	return openPostgresStore(ctx, db, true, defaultStatementTimeoutInjected)
}

// NewPostgresStore migrates the current schema on a borrowed controller pool.
func NewPostgresStore(ctx context.Context, db *sql.DB, defaultStatementTimeoutInjected bool) (*PostgresStore, error) {
	return openPostgresStore(ctx, db, false, defaultStatementTimeoutInjected)
}

func openPostgresStore(ctx context.Context, db *sql.DB, ownsDB, defaultStatementTimeoutInjected bool) (*PostgresStore, error) {
	s := &PostgresStore{sqlStore{db: db, catalog: "volume_catalog", postgres: true, ownsDB: ownsDB}}
	if err := migratePostgresStore(ctx, db, defaultStatementTimeoutInjected); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func migratePostgresStore(ctx context.Context, db *sql.DB, defaultStatementTimeoutInjected bool) error {
	ctx, stop := context.WithTimeout(ctx, pgmigration.DefaultTimeout)
	defer stop()
	// current_schema() is NULL on first use of a new, single-schema search_path.
	const selectSchema = `SELECT quote_ident(COALESCE(current_schema()::text,
 (parse_ident(current_setting('search_path')))[1]))`
	var schema string
	if err := db.QueryRowContext(ctx, selectSchema).Scan(&schema); err != nil {
		return err
	}
	ctx, cancel, tx, err := pgmigration.BeginMigrationTx(ctx, db, "cellglen-volumes:"+schema, pgmigration.DefaultTimeout, pgmigration.DefaultLockTimeout, defaultStatementTimeoutInjected)
	if err != nil {
		return err
	}
	defer cancel()
	defer tx.Rollback()
	// The externally supplied pool need not return the preflight connection.
	var txSchema string
	if err := tx.QueryRowContext(ctx, selectSchema).Scan(&txSchema); err != nil {
		return err
	}
	if txSchema != schema {
		return errors.New("PostgreSQL volume schema changed during migration")
	}
	if _, err := tx.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS `+schema); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, postgresSchema); err != nil {
		return err
	}
	return tx.Commit()
}
