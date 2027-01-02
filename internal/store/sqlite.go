package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const localPolicyFilename = "policy.sqlite"

// OpenLocal opens an embedded single-host SQLite policy store inside dataDir.
// It is reserved for single-host local mode (no remote nodes, no PostgreSQL).
// A directory already bound to PostgreSQL or containing foreign files is refused.
func OpenLocal(ctx context.Context, dataDir string) (*Store, error) {
	if !filepath.IsAbs(dataDir) || filepath.Clean(dataDir) != dataDir {
		return nil, errors.New("dataDir must be a canonical absolute path")
	}
	if err := privateDirectory(dataDir, true); err != nil {
		return nil, err
	}
	owner, err := claimOwner(dataDir)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			owner.Close()
		}
	}()
	if err := ensureLocalPolicyDirectory(dataDir); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, localPolicyFilename)
	u := &url.URL{
		Scheme:   "file",
		Path:     dbPath,
		RawQuery: "_txlock=immediate&_busy_timeout=5000&_foreign_keys=on&_journal_mode=WAL&_synchronous=FULL",
	}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, errors.New("cannot open local policy store")
	}
	defer func() {
		if !keep {
			db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		return nil, databaseError(err)
	}
	if err := migrateLocal(ctx, db); err != nil {
		return nil, err
	}
	s := &Store{db: db, owner: owner, local: true, controller: "local"}
	if err := s.recoverInterruptedTemplates(ctx); err != nil {
		return nil, err
	}
	keep = true
	return s, nil
}

func ensureLocalPolicyDirectory(dataDir string) error {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return errors.New("cannot inspect local policy directory")
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "postgres-state.json" || strings.HasPrefix(name, ".postgres-state-") || strings.HasPrefix(name, ".postgres-import-") {
			return errors.New("dataDir is bound to PostgreSQL; local SQLite mode refused")
		}
	}
	dbPath := filepath.Join(dataDir, localPolicyFilename)
	info, err := os.Lstat(dbPath)
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != uint32(os.Getuid()) || st.Nlink != 1 {
			return errors.New("local policy store must be a caller-owned single-link regular file (0600)")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot inspect local policy store")
	}
	entries, err = readVaultDataEntries(dataDir)
	if err != nil {
		return errors.New("cannot inspect local policy directory")
	}
	for _, entry := range entries {
		if !isAllowedUnboundDataEntry(dataDir, entry) {
			return errors.New("fresh local policy dataDir must be empty")
		}
	}
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("cannot initialize local policy store file")
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return errors.New("cannot secure local policy store file")
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return errors.New("cannot persist local policy store file")
	}
	dir, err := os.Open(dataDir)
	if err != nil {
		return errors.New("cannot sync local policy directory")
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return errors.New("cannot sync local policy directory")
	}
	return nil
}

func migrateLocal(ctx context.Context, db *sql.DB) error {
	ctx, cancel := WithMigrationTimeout(ctx)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 version INTEGER NOT NULL,
 identity_token TEXT NOT NULL
)`); err != nil {
		return databaseError(err)
	}
	var version int
	var identity string
	err = tx.QueryRowContext(ctx, "SELECT version,identity_token FROM schema_version WHERE singleton=1").Scan(&version, &identity)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseError(err)
	}
	if err == nil && (version < 1 || version > 4 || identity == "") {
		return errors.New("unsupported or incomplete local policy store schema version")
	}
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE cluster_nodes (
 id TEXT PRIMARY KEY,
 address TEXT NOT NULL,
 template_id TEXT NOT NULL,
 max_instances INTEGER NOT NULL CHECK(max_instances>0),
 port_min INTEGER NOT NULL,
 port_max INTEGER NOT NULL,
 cpu INTEGER NOT NULL,
 memory INTEGER NOT NULL,
 disk INTEGER NOT NULL,
 incarnation TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'joining'
);
CREATE TABLE cluster_policy_metadata (
 key TEXT PRIMARY KEY,
 value TEXT NOT NULL
);
CREATE TABLE node_policy (
 node_id TEXT PRIMARY KEY REFERENCES cluster_nodes(id),
 version INTEGER NOT NULL CHECK(version>0),
 pool_identity TEXT NOT NULL,
 native_home_identity TEXT NOT NULL DEFAULT '',
 max_snapshots INTEGER NOT NULL DEFAULT 0 CHECK(max_snapshots>=0)
);
CREATE TABLE node_policy_actions (
 action_id TEXT NOT NULL,
 cluster_id TEXT NOT NULL,
 node_id TEXT NOT NULL,
 incarnation TEXT NOT NULL,
 expected_revision INTEGER NOT NULL CHECK(expected_revision>0),
 request_state TEXT NOT NULL CHECK(request_state IN ('ready','draining')),
 request_max_instances INTEGER NOT NULL CHECK(request_max_instances>0),
 request_max_snapshots INTEGER NOT NULL CHECK(request_max_snapshots>0),
 generation INTEGER NOT NULL CHECK(generation=1),
 pool_identity TEXT NOT NULL,
 native_home_identity TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('committed','refused')),
 reason TEXT NOT NULL,
 policy_revision INTEGER NOT NULL,
 policy_draining INTEGER NOT NULL CHECK(policy_draining IN (0,1)),
 policy_max_instances INTEGER NOT NULL,
 policy_max_snapshots INTEGER NOT NULL,
 applied INTEGER NOT NULL DEFAULT 0 CHECK(applied IN (0,1)),
 PRIMARY KEY(cluster_id,action_id),
 CHECK((decision='committed' AND reason='' AND pool_identity<>'' AND native_home_identity<>'' AND
        policy_revision>0 AND policy_max_instances=request_max_instances AND
        policy_max_snapshots=request_max_snapshots AND policy_draining=(request_state='draining')) OR
       (decision='refused' AND reason IN ('node_not_found','owner_unavailable','owner_conflict','lease_not_fresh',
        'revision_conflict','limits_conflict','invalid_policy') AND policy_revision=0 AND
        policy_draining=0 AND policy_max_instances=0 AND policy_max_snapshots=0 AND applied=0))
);`); err != nil {
			return databaseError(err)
		}
		token := make([]byte, 32)
		if _, err := rand.Read(token); err != nil {
			return errors.New("cannot create local policy store identity")
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_version(singleton,version,identity_token) VALUES(1,1,$1)", hex.EncodeToString(token)); err != nil {
			return databaseError(err)
		}
	}
	if version < 2 {
		if _, err := tx.ExecContext(ctx, managedTemplateSchema+`UPDATE schema_version SET version=2 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if version < 3 {
		if _, err = tx.ExecContext(ctx, `ALTER TABLE node_policy ADD COLUMN http_port_policy TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN request_http_port_policy TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN policy_http_port_policy TEXT NOT NULL DEFAULT '';
UPDATE schema_version SET version=3 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if version < 4 {
		if _, err = tx.ExecContext(ctx, `ALTER TABLE node_policy ADD COLUMN tiered_demotion TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN request_tiered_demotion TEXT NOT NULL DEFAULT '';
ALTER TABLE node_policy_actions ADD COLUMN policy_tiered_demotion TEXT NOT NULL DEFAULT '';
UPDATE schema_version SET version=4 WHERE singleton=1;`); err != nil {
			return databaseError(err)
		}
	}
	if _, err = tx.ExecContext(ctx, controlStreamSchema); err != nil {
		return databaseError(err)
	}
	if _, err = tx.ExecContext(ctx, managedTemplateDeletionSchema+managedOCIRefSchema); err != nil {
		return databaseError(err)
	}
	if err := ensureLocalTemplateProvenance(ctx, tx); err != nil {
		return err
	}
	if err := scrubManagedTemplateSpecs(ctx, tx, ""); err != nil {
		return err
	}
	for _, query := range []string{
		"SELECT " + policyNodeColumns + " FROM cluster_nodes LIMIT 0",
		"SELECT key,value FROM cluster_policy_metadata LIMIT 0",
		"SELECT node_id,version,pool_identity,native_home_identity,max_snapshots,http_port_policy,tiered_demotion FROM node_policy LIMIT 0",
		"SELECT " + policyActionColumns + " FROM node_policy_actions a LIMIT 0",
		"SELECT " + managedTemplateFullColumns + " FROM managed_templates LIMIT 0",
		"SELECT name,template_id FROM managed_template_names LIMIT 0",
		"SELECT image_ref,arch,geometry_key,manifest_digest,template_id,updated_at FROM managed_oci_refs LIMIT 0",
	} {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return databaseError(err)
		}
		if err := rows.Close(); err != nil {
			return databaseError(err)
		}
	}
	return databaseError(tx.Commit())
}

// Additive on SQLite4. SQLite has no ALTER TABLE ADD COLUMN IF NOT EXISTS.
func ensureLocalTemplateProvenance(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM pragma_table_info('managed_templates')`)
	if err != nil {
		return databaseError(err)
	}
	exists := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return databaseError(err)
		}
		exists[name] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return databaseError(err)
	}
	for _, name := range []string{"base_image", "preset", "dockerfile", "dockerfile_sha256"} {
		if !exists[name] {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE managed_templates ADD COLUMN "+name+" TEXT"); err != nil {
				return databaseError(err)
			}
		}
	}
	return nil
}
