package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"

	"github.com/cwj2001/cellglen/internal/store/pgmigration"
)

var (
	defaultMigrateTimeout     = pgmigration.DefaultTimeout
	defaultMigrateLockTimeout = pgmigration.DefaultLockTimeout
)

// WithMigrationTimeout bounds any preflight work needed to resolve a migration
// lock key. Pass the resulting context to BeginMigrationTx to share the budget.
func WithMigrationTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, defaultMigrateTimeout)
}

// BeginMigrationTx starts a bounded, read-committed migration transaction and
// acquires its advisory lock. Pass the timeout provenance of db so only a
// CellGlen-injected setting can be adjusted for the migration. The caller must
// use the returned context for all transaction work and commit or roll back
// before canceling it.
func BeginMigrationTx(ctx context.Context, db *sql.DB, lockKey string, defaultStatementTimeoutInjected bool) (context.Context, context.CancelFunc, *sql.Tx, error) {
	return pgmigration.BeginMigrationTx(ctx, db, lockKey, defaultMigrateTimeout, defaultMigrateLockTimeout, defaultStatementTimeoutInjected)
}

// Schema creation is the only schema-wide serialization point. The advisory
// transaction lock is released before serving; it is never a dispatch or
// controller-leadership lock. Runtime reservation locking is node-local.
func migrate(ctx context.Context, db *sql.DB, schema string, defaultStatementTimeoutInjected bool) error {
	ctx, cancel, tx, err := BeginMigrationTx(ctx, db, "cellglen-schema:"+schema, defaultStatementTimeoutInjected)
	if err != nil {
		return databaseError(err)
	}
	defer cancel()
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS "`+schema+`"`); err != nil {
		return databaseError(err)
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL, identity_token TEXT NOT NULL)`); err != nil {
		return databaseError(err)
	}
	var version int
	var identity string
	err = tx.QueryRowContext(ctx, "SELECT version,identity_token FROM schema_version WHERE singleton=1").Scan(&version, &identity)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseError(err)
	}
	if err == nil && ((version < 2 || version > 7) || identity == "") {
		return errors.New("unsupported or incomplete PostgreSQL store schema version")
	}
	if errors.Is(err, sql.ErrNoRows) {
		if _, err = tx.ExecContext(ctx, `CREATE TABLE cluster_nodes (
 id TEXT PRIMARY KEY,address TEXT NOT NULL,template_id TEXT NOT NULL,max_instances INTEGER NOT NULL CHECK(max_instances>0),
 port_min INTEGER NOT NULL,port_max INTEGER NOT NULL,cpu INTEGER NOT NULL,memory INTEGER NOT NULL,disk INTEGER NOT NULL,
 incarnation TEXT NOT NULL DEFAULT '',state TEXT NOT NULL DEFAULT 'joining');
CREATE TABLE cluster_policy_metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE node_policy (
 node_id TEXT PRIMARY KEY REFERENCES cluster_nodes(id),version BIGINT NOT NULL CHECK(version>0),pool_identity TEXT NOT NULL,
 native_home_identity TEXT NOT NULL DEFAULT '',max_snapshots INTEGER NOT NULL DEFAULT 0 CHECK(max_snapshots>=0)
);`); err != nil {
			return databaseError(err)
		}
		token := make([]byte, 32)
		if _, err = rand.Read(token); err != nil {
			return errors.New("cannot create PostgreSQL schema identity")
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_version(singleton,version,identity_token) VALUES(1,2,$1)", hex.EncodeToString(token)); err != nil {
			return databaseError(err)
		}
		version = 2
	}
	// PG2 -> PG3 is a stopped, coordinated serving-binary upgrade. The version
	// gate rejects older binaries on restart; it does not fence already running
	// PG2 writers. The schema identity remains unchanged.
	if version < 3 {
		if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS node_policy_actions (
 action_id TEXT NOT NULL,cluster_id TEXT NOT NULL,node_id TEXT NOT NULL,incarnation TEXT NOT NULL,
 expected_revision BIGINT NOT NULL CHECK(expected_revision>0),
 request_state TEXT NOT NULL CHECK(request_state IN ('ready','draining')),
 request_max_instances INTEGER NOT NULL CHECK(request_max_instances>0),
 request_max_snapshots INTEGER NOT NULL CHECK(request_max_snapshots>0),
 generation BIGINT NOT NULL CHECK(generation=1),pool_identity TEXT NOT NULL,native_home_identity TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('committed','refused')),reason TEXT NOT NULL,
 policy_revision BIGINT NOT NULL,policy_draining BOOLEAN NOT NULL,
 policy_max_instances INTEGER NOT NULL,policy_max_snapshots INTEGER NOT NULL,
 applied BOOLEAN NOT NULL DEFAULT false,PRIMARY KEY(cluster_id,action_id),
 CHECK((decision='committed' AND reason='' AND pool_identity<>'' AND native_home_identity<>'' AND
        policy_revision>0 AND policy_max_instances=request_max_instances AND
        policy_max_snapshots=request_max_snapshots AND policy_draining=(request_state='draining')) OR
       (decision='refused' AND reason IN ('node_not_found','owner_unavailable','owner_conflict','lease_not_fresh',
        'revision_conflict','limits_conflict','invalid_policy') AND policy_revision=0 AND
        NOT policy_draining AND policy_max_instances=0 AND policy_max_snapshots=0 AND NOT applied))
);
UPDATE schema_version SET version=3 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	// PG3 -> PG4 also requires every older controller to be stopped. The
	// restart gate cannot fence an already-running pre-publication writer.
	// Immutable history is the sole publication revision authority.
	if version < 4 {
		if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS configuration_publications (
 revision BIGINT PRIMARY KEY CHECK(revision>0),
 previous_revision BIGINT NOT NULL CHECK(previous_revision>=0 AND previous_revision=revision-1),
 id TEXT NOT NULL CHECK(length(id)=64),
 configuration TEXT NOT NULL,
 UNIQUE(previous_revision,id)
);
UPDATE schema_version SET version=4 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if version < 5 {
		if _, err = tx.ExecContext(ctx, managedTemplateSchema+`UPDATE schema_version SET version=5 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if version < 6 {
		if _, err = tx.ExecContext(ctx, `ALTER TABLE node_policy ADD COLUMN IF NOT EXISTS http_port_policy TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN IF NOT EXISTS request_http_port_policy TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN IF NOT EXISTS policy_http_port_policy TEXT NOT NULL DEFAULT '';
UPDATE schema_version SET version=6 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if version < 7 {
		if _, err = tx.ExecContext(ctx, `ALTER TABLE node_policy ADD COLUMN IF NOT EXISTS tiered_demotion TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN IF NOT EXISTS request_tiered_demotion TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN IF NOT EXISTS policy_tiered_demotion TEXT NOT NULL DEFAULT '';
UPDATE schema_version SET version=7 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if _, err = tx.ExecContext(ctx, controlStreamSchema); err != nil {
		return databaseError(err)
	}
	if _, err = tx.ExecContext(ctx, managedTemplateDeletionSchema+managedOCIRefSchema); err != nil {
		return databaseError(err)
	}
	// Additive on PG7. Avoid taking an exclusive table lock once the columns
	// are present. BeginMigrationTx already bounded the ALTER's lock wait.
	var provenanceColumns int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_attribute
 WHERE attrelid='managed_templates'::regclass AND NOT attisdropped
   AND attname IN ('base_image','preset','dockerfile','dockerfile_sha256')`).Scan(&provenanceColumns); err != nil {
		return databaseError(err)
	}
	if provenanceColumns < 4 {
		if _, err = tx.ExecContext(ctx, `ALTER TABLE managed_templates
 ADD COLUMN IF NOT EXISTS base_image TEXT,
 ADD COLUMN IF NOT EXISTS preset TEXT,
 ADD COLUMN IF NOT EXISTS dockerfile TEXT,
 ADD COLUMN IF NOT EXISTS dockerfile_sha256 TEXT`); err != nil {
			return databaseError(err)
		}
	}
	if err := scrubManagedTemplateSpecs(ctx, tx, " FOR UPDATE"); err != nil {
		return err
	}
	for _, query := range []string{
		"SELECT " + policyNodeColumns + " FROM cluster_nodes LIMIT 0",
		"SELECT key,value FROM cluster_policy_metadata LIMIT 0",
		"SELECT node_id,version,pool_identity,native_home_identity,max_snapshots,http_port_policy,tiered_demotion FROM node_policy LIMIT 0",
		"SELECT " + policyActionColumns + " FROM node_policy_actions a LIMIT 0",
		"SELECT " + publicationColumns + " FROM configuration_publications LIMIT 0",
		"SELECT " + managedTemplateFullColumns + " FROM managed_templates LIMIT 0",
		"SELECT name,template_id FROM managed_template_names LIMIT 0",
		"SELECT image_ref,arch,geometry_key,manifest_digest,template_id,updated_at FROM managed_oci_refs LIMIT 0",
	} {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return databaseError(err)
		}
		if err = rows.Close(); err != nil {
			return databaseError(err)
		}
	}
	return databaseError(tx.Commit())
}
