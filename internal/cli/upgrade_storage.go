package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
)

const upgradePostgresVersion = 7

type upgradeDeployment struct {
	role            string
	agent           string
	resources       string
	postgresSkipped bool
	postgres        *pgx.ConnConfig
	schema          string
}

func readUpgradeDeployment(dir string, offline bool) (upgradeDeployment, error) {
	var d upgradeDeployment
	dir, err := filepath.Abs(dir)
	if err != nil {
		return d, hintErr("cannot resolve deployment directory")
	}
	env := defaultHostEnv()
	role, path, _, reason := detectDeploymentRole(dir, env.lstat)
	if reason != "" {
		return d, hintErr("expected exactly one role configuration in the deployment config directory")
	}
	d.role = role
	raw, err := readSafeConfigBytes(path, env, 2<<20)
	if err != nil {
		return d, hintErr("cannot read deployment role configuration")
	}
	badJSON := hintErr("invalid deployment role configuration JSON")
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || raw[0] != '{' {
		return d, badJSON
	}
	switch role {
	case "local", "controller":
		var cfg server.Config
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return d, badJSON
		}
		if role == "local" {
			if !isCanonicalAbs(cfg.DataDir) || !isCanonicalAbs(cfg.NodeResources.StateDir) {
				return d, hintErr("local dataDir and nodeResources.stateDir must be absolute and canonical")
			}
			d.agent = filepath.Join(cfg.DataDir, "execution", "agent.sqlite")
			d.resources = filepath.Join(cfg.NodeResources.StateDir, "resources.sqlite")
		}
		if role == "controller" && cfg.PostgresDSNFile != "" {
			if offline {
				d.postgresSkipped = true
				break
			}
			d.schema, err = store.NormalizeSchemaName(cfg.PostgresSchema)
			if err != nil {
				return d, hintErr("invalid postgresSchema")
			}
			policy, err := store.NormalizeTLSPolicy(cfg.PostgresTLSPolicy)
			if err != nil {
				return d, hintErr("invalid postgresTlsPolicy")
			}
			d.postgres, err = store.ReadPostgresConfigWithPolicy(cfg.PostgresDSNFile, policy)
			if err != nil {
				return d, hintErr("cannot load postgresDsnFile under the configured PostgreSQL TLS policy")
			}
		}
	case "node-agent":
		var cfg nodeagent.Config
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return d, badJSON
		}
		if !isCanonicalAbs(cfg.StateDir) || !isCanonicalAbs(cfg.NodeResources.StateDir) {
			return d, hintErr("node-agent stateDir and nodeResources.stateDir must be absolute and canonical")
		}
		d.agent = filepath.Join(cfg.StateDir, "agent.sqlite")
		d.resources = filepath.Join(cfg.NodeResources.StateDir, "resources.sqlite")
	case "data-gateway":
		var cfg datagateway.Config
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return d, badJSON
		}
	}
	return d, nil
}

func (d upgradeDeployment) inspect(ctx context.Context, check *upgradeCheck) {
	if d.postgresSkipped {
		check.note("skipped", "PostgreSQL inspection is unavailable in --offline mode")
		return
	}
	if d.agent == "" && d.postgres == nil {
		check.note("skipped", "no persisted format configured for this deployment role")
		return
	}
	check.Status = "pass"
	if d.agent != "" {
		inspectUpgradeSQLite(ctx, d.agent, check, func(tx *sql.Tx) error {
			var version int
			if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
				return err
			}
			if version != 0 && version != 8 {
				check.note("blocker", fmt.Sprintf("agent.sqlite user_version %d is unsupported (expected 0 or 8)", version))
				return nil
			}
			// Older journals may omit authority. If present, the key alone
			// retains custody, even if its value or physical path is missing.
			var authorityType string
			err := tx.QueryRowContext(ctx, `SELECT type FROM sqlite_master
				WHERE name='authority' COLLATE NOCASE AND type IN ('table','view')`).Scan(&authorityType)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if authorityType != "table" {
				return errors.New("agent authority is not a table")
			}
			var retained bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority
				WHERE key GLOB 'volume-stage-owner:*')`).Scan(&retained); err != nil {
				return err
			}
			if retained {
				check.note("blocker", "agent.sqlite has retained physical volume staging custody; settle it with the current binary before downgrade")
			}
			return nil
		})
		inspectUpgradeSQLite(ctx, d.resources, check, func(tx *sql.Tx) error {
			var versionColumn, modeColumn int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE name='version'), count(*) FILTER (WHERE name='mode') FROM pragma_table_info('policy')`).Scan(&versionColumn, &modeColumn); err != nil {
				return err
			}
			var version int
			query := `SELECT version FROM policy WHERE id=1`
			if versionColumn == 0 && modeColumn == 1 {
				// The baseline v1 schema has no explicit version column.
				query = `SELECT 1 FROM policy WHERE id=1 AND mode IS NOT NULL AND pool IS NOT NULL`
			}
			if err := tx.QueryRowContext(ctx, query).Scan(&version); err != nil {
				return err
			}
			if version != 1 && version != 2 {
				check.note("blocker", fmt.Sprintf("resources.sqlite policy version %d is unsupported (expected 1 or 2)", version))
				return nil
			}
			var count int64
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM resident WHERE reason != ''`).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				check.note("blocker", fmt.Sprintf("resources.sqlite has %d resident custody blockers", count))
			}
			// Older ledgers may omit metadata. A present but unreadable
			// metadata table must not be mistaken for an empty one.
			var metadataType string
			err := tx.QueryRowContext(ctx, `SELECT type FROM sqlite_master
				WHERE name='metadata' COLLATE NOCASE AND type IN ('table','view')`).Scan(&metadataType)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil {
				if metadataType != "table" {
					return errors.New("resources metadata is not a table")
				}
				var retained bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM metadata
					WHERE key LIKE 'native_binding:%' OR key LIKE 'native_owner:%')`).Scan(&retained); err != nil {
					return err
				}
				if retained {
					check.note("blocker", "resources.sqlite has retained native custody; settle it with the current binary before downgrade")
				}
			}
			if version == 2 {
				var hasRuns bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='runtime_cpu_run')`).Scan(&hasRuns); err != nil {
					return err
				}
				if hasRuns {
					// The older CHECK permits 'intent', not a separate
					// retirement state. A creation intent has no child.
					if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM runtime_cpu_run WHERE state='intent'
						AND json_type(receipt,'$.Created')='true' AND json_type(receipt,'$.Retired')='false'
						AND json_type(receipt,'$.Child.Inode')='integer' AND json_extract(receipt,'$.Child.Inode')>0`).Scan(&count); err != nil {
						return err
					}
					if count != 0 {
						check.note("blocker", fmt.Sprintf("resources.sqlite has %d pending runtime CPU retirements; settle them with the current binary before downgrade", count))
					}
				}
			}
			return nil
		})
	}
	if d.postgres != nil {
		if err := d.inspectPostgres(ctx, check); err != nil {
			check.note("blocker", "cannot inspect PostgreSQL schema: "+sanitizeClusterPGError(err).Error())
		}
	}
}

// Normal SQLite mode=ro can still create or modify the shared-memory sidecar.
// Immutable opens avoid this, but ignore recovery sidecars. Refuse to certify
// that view if there is recovery state, rather than declaring a stale database
// compatible. Recheck appearance/identity/mtime after the read as well.
func inspectUpgradeSQLite(ctx context.Context, path string, check *upgradeCheck, query func(*sql.Tx) error) {
	name := filepath.Base(path)
	main, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) || main != nil && !main.Mode().IsRegular() {
		check.note("blocker", "cannot safely inspect "+name)
		return
	}
	sidecarsClean := func() bool {
		for _, suffix := range []string{"-wal", "-journal"} {
			fi, err := os.Lstat(path + suffix)
			if !errors.Is(err, os.ErrNotExist) && (err != nil || !fi.Mode().IsRegular() || fi.Size() != 0) {
				return false
			}
		}
		return true
	}
	if !sidecarsClean() {
		check.note("blocker", name+" has recovery sidecar state; stop its writer cleanly and rerun preflight")
		return
	}
	if main == nil {
		check.note("warning", name+" does not exist; no schema was inspected")
		return
	}
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite3", u.String()+"?mode=ro&_query_only=1&immutable=1")
	if err != nil {
		check.note("blocker", "cannot open "+name+" for read-only inspection")
		return
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err == nil {
		err = query(tx)
		_ = tx.Rollback()
	}
	after, statErr := os.Lstat(path)
	if statErr != nil || !os.SameFile(main, after) || main.Size() != after.Size() || !main.ModTime().Equal(after.ModTime()) || !sidecarsClean() {
		check.note("blocker", name+" changed during inspection; stop its writer cleanly and rerun preflight")
	} else if err != nil {
		check.note("blocker", "cannot read "+name+" schema or custody")
	}
}

func (d upgradeDeployment) inspectPostgres(ctx context.Context, check *upgradeCheck) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, d.postgres)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	schemaVersion := pgx.Identifier{d.schema, "schema_version"}.Sanitize()
	var version int
	if err := tx.QueryRow(ctx, `SELECT version FROM `+schemaVersion+` WHERE singleton=1`).Scan(&version); err != nil {
		return err
	}
	if version < 2 || version > upgradePostgresVersion {
		check.note("blocker", fmt.Sprintf("PostgreSQL schema_version %d is unsupported (expected 2 through %d)", version, upgradePostgresVersion))
		return nil
	}
	if version < upgradePostgresVersion {
		check.note("warning", fmt.Sprintf("upgrade will perform a one-way PostgreSQL migration from schema version %d to %d", version, upgradePostgresVersion))
	}
	// Before PG5 the managed-template table did not exist.
	if version >= 5 {
		templates := pgx.Identifier{d.schema, "managed_templates"}.Sanitize()
		var count int64
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM `+templates+` WHERE status IN ('building','deleting')`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			check.note("blocker", fmt.Sprintf("PostgreSQL has %d managed templates building or deleting", count))
		}
	}
	return nil
}
