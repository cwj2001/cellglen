package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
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

func TestPostgresPoolAndAdaptiveMetadataBounds(t *testing.T) {
	base, _ := reloadConfig(t, nil)
	base.WriteGuard = &WriteGuardConfig{Mode: "aimd"}
	for _, tc := range []struct {
		open, idle                                       PostgresPoolLimit
		wantOpen, wantIdle, min, initial, max, threshold int
	}{
		{0, 0, 16, 4, 4, 8, 12, 6},
		{0, 16, 16, 16, 4, 8, 12, 6},
		{4, 0, 4, 4, 3, 3, 3, 3},
		{5, 1, 5, 1, 3, 3, 3, 3},
		{8, 0, 8, 4, 4, 4, 6, 4},
		{16, 4, 16, 4, 4, 8, 12, 6},
		{32, 8, 32, 8, 4, 16, 24, 12},
		{64, 0, 64, 4, 4, 32, 48, 24},
		{256, 256, 256, 256, 4, 128, 128, 64},
		{0, 0, 0, 0, 4, 16, 128, 64}, // SQLite
	} {
		cfg := base
		if tc.wantOpen != 0 {
			cfg.PostgresDSNFile = "/private/pool.dsn"
		}
		cfg.PostgresMaxOpenConns, cfg.PostgresMaxIdleConns = tc.open, tc.idle
		cfg, err := NormalizeConfigFields(cfg)
		if err != nil {
			t.Fatal(err)
		}
		open, idle := cfg.postgresPool()
		if open != tc.wantOpen || idle != tc.wantIdle {
			t.Fatalf("pool limits %d/%d, want %d/%d", open, idle, tc.wantOpen, tc.wantIdle)
		}
		write, meta, err := guards(cfg.WriteGuard, open)
		if err != nil {
			t.Fatal(err)
		}
		w, m := write.(aimdAdmission).cfg, meta.(aimdAdmission).cfg
		if w.MinLimit != 4 || w.InitialLimit != 16 || w.MaxLimit != 128 || w.TargetRTT != 1500*time.Millisecond ||
			m.MinLimit != tc.min || m.InitialLimit != tc.initial || m.MaxLimit != tc.max || m.SlowStartThreshold != tc.threshold {
			t.Fatalf("pool %d: writes=%+v metadata=%+v", open, w, m)
		}
	}
	for _, fields := range []string{
		`{"postgresMaxOpenConns":16}`, `{"postgresMaxIdleConns":4}`,
		`{"postgresDsnFile":"/db","postgresMaxOpenConns":3}`, `{"postgresDsnFile":"/db","postgresMaxOpenConns":257}`,
		`{"postgresDsnFile":"/db","postgresMaxIdleConns":-1}`,
		`{"postgresDsnFile":"/db","postgresMaxIdleConns":17}`, `{"postgresDsnFile":"/db","postgresMaxOpenConns":5,"postgresMaxIdleConns":6}`,
	} {
		cfg := base
		if err := json.Unmarshal([]byte(fields), &cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "postgresMax") {
			t.Errorf("pool validation for %s: %v", fields, err)
		}
		if _, err := DecodeConfig([]byte(fields)); err == nil || !strings.Contains(err.Error(), "postgresMax") {
			t.Errorf("decoded invalid pool %s: %v", fields, err)
		}
	}
}

func TestPostgresFixedAIMDWindowAtStartupAndReload(t *testing.T) {
	fixed := &WriteGuardConfig{Mode: "aimd", MinLimit: 16, MaxLimit: 16}
	s := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.WriteGuard = fixed
	}).app
	check := func(want int) {
		t.Helper()
		for _, metadata := range []bool{false, true} {
			g := s.currentWriteGuard(metadata).(aimdAdmission).AIMDWriteGuard
			if got := g.Snapshot().Limit; got != want {
				t.Fatalf("metadata=%t: window=%d, want %d", metadata, got, want)
			}
		}
	}
	check(16)
	next := *s.liveConfig()
	next.WriteGuard = &WriteGuardConfig{Mode: "aimd", InitialLimit: 7}
	if err := s.reloadLocalPolicy(t.Context(), &next, true); err != nil {
		t.Fatal(err)
	}
	check(7)
	next.WriteGuard = fixed
	if err := s.reloadLocalPolicy(t.Context(), &next, true); err != nil {
		t.Fatal(err)
	}
	check(16)
}

func TestPostgresPoolMetadataPolicyReplay(t *testing.T) {
	pg := testpg.New(t)
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
	cfg.PostgresMaxOpenConns, cfg.PostgresMaxIdleConns = 8, 1
	cfg.WriteGuard = &WriteGuardConfig{Mode: "aimd", InitialLimit: 32}
	start := func() *Server {
		t.Helper()
		s, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	s := start()
	db := s.policy.db.PostgresDB()
	if db.Stats().MaxOpenConnections != 8 || s.currentWriteGuard(true).(aimdAdmission).cfg.InitialLimit != 6 ||
		s.currentWriteGuard(false).(aimdAdmission).cfg.InitialLimit != 32 {
		t.Fatal("startup did not isolate metadata admission on the configured pool")
	}
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Force a second physical connection, then release both.
	if err := errors.Join(db.PingContext(t.Context()), conn.Close()); err != nil {
		t.Fatal(err)
	}
	if stats := db.Stats(); stats.Idle > 1 || stats.MaxIdleClosed == 0 {
		t.Fatalf("configured idle bound not applied: %+v", stats)
	}

	// A policy persisted by a larger replica must load at runtime and on restart.
	entry := controlstreams.PolicyLogEntry{PolicyBundle: controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: cfg.ClusterID, Revision: 1, IssuedAt: time.Now().UTC(),
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster},
		Governance: &controlstreams.GovernancePolicy{WriteGuard: json.RawMessage(`{"mode":"aimd","minLimit":16,"maxLimit":32}`)},
	}}
	var logs strings.Builder
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	if err := s.policy.db.AppendPolicy(t.Context(), entry); err != nil {
		t.Fatal(err)
	}
	if err := s.syncPolicyStream(t.Context()); err != nil {
		t.Fatal(err)
	}
	check := func(s *Server) {
		t.Helper()
		w, m := s.currentWriteGuard(false).(aimdAdmission).cfg, s.currentWriteGuard(true).(aimdAdmission).cfg
		if w.MinLimit != 16 || w.MaxLimit != 32 || s.liveConfig().WriteGuard.MinLimit != 16 ||
			m.MinLimit != 6 || m.InitialLimit != 6 || m.MaxLimit != 6 || m.SlowStartThreshold != 6 {
			t.Fatalf("incorrect policy clamp: writes=%+v metadata=%+v", w, m)
		}
	}
	check(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = start()
	check(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Count(logs.String(), "minLimit=16 pgCap=6 postgresMaxOpenConns=8") != 2 {
		t.Fatalf("missing structured clamp warnings: %s", logs.String())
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
	// A scrape must not wait for a connection, even when every one is held.
	// Other borrowers can enter or leave the wait queue during the HTTP call.
	before := db.Stats()
	raw, _ := diagnosticHTTP(t, f, controllerREDMetrics, f.key, 200)
	after := db.Stats()
	body := string(raw)
	for _, sample := range []struct {
		name      string
		low, high float64
	}{
		{"open_connections", 16, 16}, {"in_use_connections", 16, 16}, {"idle_connections", 0, 0},
		{"wait_count_total", float64(before.WaitCount), float64(after.WaitCount)},
		{"wait_duration_seconds_total", before.WaitDuration.Seconds(), after.WaitDuration.Seconds()},
	} {
		_, rest, found := strings.Cut(body, "\ncellglen_postgres_pool_"+sample.name+" ")
		text, _, _ := strings.Cut(rest, "\n")
		got, err := strconv.ParseFloat(text, 64)
		if !found || err != nil || !(sample.low <= got && got <= sample.high) {
			t.Errorf("PostgreSQL metric %s=%q, want [%g, %g]", sample.name, text, sample.low, sample.high)
		}
	}
	for _, conn := range held {
		_ = conn.Close()
	}
	held = nil
	for _, path := range []string{"/v1/diagnostics/nodes/metrics", "/v1/diagnostics/nodes/node-a/metrics"} {
		raw, _ := diagnosticHTTP(t, f, path, f.key, 200)
		if strings.Contains(string(raw), "cellglen_postgres_pool_") {
			t.Errorf("controller pool leaked into %s", path)
		}
	}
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
