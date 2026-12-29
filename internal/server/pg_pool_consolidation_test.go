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
	"github.com/cwj2001/cellglen/internal/volumes"
)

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
