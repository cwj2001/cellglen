package server

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestPostgresRegistryMigrationStatementTimeoutProvenance(t *testing.T) {
	t.Setenv(secretsKeyEnvVar, "")
	for _, tc := range []struct {
		name, param, value string
		runtimeMS          int
	}{
		{name: "cellglen default", runtimeMS: 30000},
		{name: "explicit 30s", param: "statement_timeout", value: "30000", runtimeMS: 30000},
		{name: "options 30s", param: "options", value: "-cstatement_timeout=30000", runtimeMS: 30000},
		{name: "options disabled", param: "options", value: "-c statement_timeout=0", runtimeMS: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pg := testpg.New(t)
			raw, err := os.ReadFile(pg.DSNFile)
			if err != nil {
				t.Fatal("cannot read test PostgreSQL DSN")
			}
			base, query, _ := strings.Cut(strings.TrimSpace(string(raw)), "?")
			q, err := url.ParseQuery(query)
			if err != nil {
				t.Fatal("invalid test PostgreSQL DSN options")
			}
			for key := range q {
				if strings.EqualFold(key, "statement_timeout") || strings.EqualFold(key, "options") {
					q.Del(key)
				}
			}
			if tc.param != "" {
				q.Set(tc.param, tc.value)
			}
			dsnFile := filepath.Join(pg.DataDir, "migration.dsn")
			if err := os.WriteFile(dsnFile, []byte(base+"?"+q.Encode()), 0600); err != nil {
				t.Fatal(err)
			}

			seed := openRegistryController(t, pg, nil)
			schema := `"` + pg.Schema + `"`
			samples := schema + `.migration_timeout_samples`
			probe := schema + `.record_migration_timeout`
			// The migration's INSERT fires the statement trigger even if its
			// singleton already exists, so this observes inside the transaction.
			if _, err := seed.db.ExecContext(t.Context(), `CREATE TABLE `+samples+` (ms INTEGER NOT NULL);
				CREATE FUNCTION `+probe+`() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN
					INSERT INTO `+samples+` SELECT setting::int FROM pg_catalog.pg_settings WHERE name = 'statement_timeout';
					RETURN NULL;
				END;
				$$;
				CREATE TRIGGER observe_migration BEFORE INSERT ON `+seed.revisionTable+`
					FOR EACH STATEMENT EXECUTE FUNCTION `+probe+`()`); err != nil {
				t.Fatal(err)
			}

			const budget = 10 * time.Second
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			check := func(path string, db *sql.DB) {
				t.Helper()
				var got int
				if err := seed.db.QueryRowContext(ctx, `DELETE FROM `+samples+` RETURNING ms`).Scan(&got); err != nil {
					t.Fatalf("%s: read migration statement timeout: %v", path, err)
				}
				if tc.param == "" {
					if got <= 0 || got > int(budget.Milliseconds()) {
						t.Errorf("%s: default was not adjusted to the remaining migration budget: %dms", path, got)
					}
				} else if got != tc.runtimeMS {
					t.Errorf("%s: migration overrode the operator's %dms timeout with %dms", path, tc.runtimeMS, got)
				}
				if err := db.QueryRowContext(ctx, `SELECT setting FROM pg_catalog.pg_settings WHERE name = 'statement_timeout'`).Scan(&got); err != nil || got != tc.runtimeMS {
					t.Errorf("%s: serving timeout = %dms, want %dms (error: %v)", path, got, tc.runtimeMS, err)
				}
			}

			cfg := registryControllerConfig(t, newControllerCA(t))
			cfg.PostgresDSNFile, cfg.PostgresSchema = dsnFile, pg.Schema
			app, err := New(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			check("shared policy pool", app.policy.db.PostgresDB())

			standalone, err := OpenPostgresNodeRegistry(ctx, dsnFile, pg.Schema, store.PostgresTLSStrict, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer standalone.Close()
			check("independent registry pool", standalone.db)
		})
	}
}

func TestControllerPostgresPoolConsolidation(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 2, func(cfg *Config) {
		// Label only this controller's sessions. Other packages may be
		// exercising their own testpg schemas on the same server.
		raw, err := os.ReadFile(cfg.PostgresDSNFile)
		if err != nil {
			t.Fatal(err)
		}
		dsn, err := url.Parse(strings.TrimSpace(string(raw)))
		if err != nil {
			t.Fatal("invalid fixture URI")
		}
		q := dsn.Query()
		q.Set("application_name", cfg.PostgresSchema)
		dsn.RawQuery = q.Encode()
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		cfg.PostgresDSNFile = filepath.Join(dir, "pool.dsn")
		if err := os.WriteFile(cfg.PostgresDSNFile, []byte(dsn.String()), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.CheckpointStore = &checkpointtest.New(t).Config
		cfg.NodeFailover = &NodeFailoverConfig{}
		cfg.NodeRegistry = &NodeRegistryConfig{Enabled: true}
		cfg.Volumes = &VolumesConfig{Enabled: true, Backend: "object"}
		cfg.TemplateBuild = &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}, WorkDir: filepath.Join(t.TempDir(), "work"),
			Store: templatebuild.StoreConfig{LocalDir: filepath.Join(t.TempDir(), "templates")}}
	})
	s := f.app
	db := s.policy.db.PostgresDB()
	registry := s.registryAPI.cfg.Store.(*PostgresNodeRegistry)
	leases := s.failover.cfg.Leases.(*PostgresFailoverLeaseStore)
	if db == nil || db != leases.db || db != registry.db || db != s.idempotency.pg || db != s.secrets.db ||
		s.templateMetadata != s.policy.db || s.templateBuilds == nil || leases.ownsDB || registry.ownsDB || s.secrets.ownsDB {
		t.Fatal("controller subsystems did not borrow the policy store pool")
	}
	if db.Stats().MaxOpenConnections != 16 || store.DefaultPostgresConnMaxLifetime != 30*time.Minute || store.DefaultPostgresConnMaxIdleTime != 5*time.Minute {
		t.Fatalf("wrong controller pool limits: %+v", db.Stats())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for n := range 64 {
		wg.Go(func() {
			var err error
			switch n % 5 {
			case 0:
				_, _, err = registry.ListNodes(ctx)
			case 1:
				_, err = s.volumes.store.ListNodeAttachments(ctx, "node-a")
			case 2:
				_, err = s.templateMetadata.ListManagedTemplates(ctx)
			case 3:
				_, _, err = s.secrets.List(ctx, 10, "")
			case 4:
				_, err = leases.CheckLease(ctx, "box", "node-a", "test")
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	var sessions int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_stat_activity WHERE application_name=$1`, s.cfg.PostgresSchema).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if sessions < 1 || sessions > 16 || db.Stats().Idle > 4 {
		t.Fatalf("sessions=%d idle=%d", sessions, db.Stats().Idle)
	}
	// Exhaust the controller pool. A volume query must now wait on that
	// exact same pool, not a second set of PostgreSQL sessions.
	var held []*sql.Conn
	defer func() {
		for _, conn := range held {
			_ = conn.Close()
		}
	}()
	for range 16 {
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}
	waits := db.Stats().WaitCount
	probe, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	_, err := s.volumes.store.GetVolume(probe, "absent")
	stop()
	if !errors.Is(err, context.DeadlineExceeded) || db.Stats().WaitCount <= waits {
		t.Fatalf("volume query escaped controller pool: %v", err)
	}
	for _, conn := range held {
		_ = conn.Close()
	}
	held = nil
	if err := errors.Join(leases.Close(), registry.Close(), s.volumes.store.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.volumes.store.GetVolume(ctx, "absent"); !errors.Is(err, volumes.ErrNotFound) {
		t.Fatalf("borrower closed shared database: %v", err)
	}
	if err := s.Close(); err != nil || db.PingContext(ctx) == nil {
		t.Fatalf("controller did not close shared pool last: %v", err)
	}
}
