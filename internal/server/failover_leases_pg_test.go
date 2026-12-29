package server

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5/stdlib"
)

func openTestFailoverLeases(t *testing.T, cfg testpg.Config, now func() time.Time) *PostgresFailoverLeaseStore {
	t.Helper()
	s, err := OpenPostgresFailoverLeaseStore(t.Context(), cfg.DSNFile, cfg.Schema, "", now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestPostgresFailoverLeaseCAS(t *testing.T) {
	ctx := t.Context()
	cfg := testpg.New(t)
	now := time.Unix(1700000000, 123000).UTC()
	clock := func() time.Time { return now }
	// A supplied pool need not have the controller's search_path.
	conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.DSNFile, store.PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*conn)
	defer db.Close()
	a, err := NewPostgresFailoverLeaseStore(ctx, db, cfg.Schema, clock, defaultStatementTimeoutInjected)
	if err != nil {
		t.Fatal(err)
	}
	b := openTestFailoverLeases(t, cfg, clock)
	for _, invalid := range []struct {
		id, source, controller string
		ttl                    time.Duration
	}{
		{"", "src", "a", time.Minute}, {"sb", "", "a", time.Minute}, {"sb", "src", "", time.Minute},
		{"sb", "src", "a", 0}, {"sb", "src", "a", -time.Minute},
	} {
		if _, ok, err := a.TryAcquireRelocationLease(ctx, invalid.id, invalid.source, invalid.controller, invalid.ttl); ok || !errors.Is(err, ErrInvalidFailoverConfig) {
			t.Fatalf("invalid acquire %+v: ok=%v err=%v", invalid, ok, err)
		}
	}
	acquire := func(s *PostgresFailoverLeaseStore, source, controller string, want bool) RelocationLease {
		t.Helper()
		l, ok, err := s.TryAcquireRelocationLease(ctx, "sb", source, controller, time.Minute)
		if err != nil || ok != want || !ok && l != (RelocationLease{}) {
			t.Fatalf("acquire for %s: ok=%v err=%v, want %v", controller, ok, err, want)
		}
		if ok && (l.Token == "" || !l.AcquiredAt.Equal(now) || !l.ExpiresAt.Equal(now.Add(time.Minute))) {
			t.Fatalf("wrong acquisition timestamps or missing token: %v, %v", l.AcquiredAt, l.ExpiresAt)
		}
		return l
	}
	check := func(id, source, token string, want bool) {
		t.Helper()
		if held, err := b.CheckLease(ctx, id, source, token); err != nil || held != want {
			t.Fatalf("check %s/%s: held=%v err=%v, want %v", id, source, held, err, want)
		}
	}
	first := acquire(a, "src", "a", true)
	acquire(a, "src", "a", false)
	check("", "src", first.Token, false)
	check("sb", "", first.Token, false)
	check("sb", "src", "", false)
	check("sb", "other", first.Token, false)
	check("sb", "src", "wrong", false)
	for _, field := range []string{"token", "controller", "source"} {
		wrong := first
		switch field {
		case "token":
			wrong.Token = "wrong"
		case "controller":
			wrong.ControllerID = "b"
		case "source":
			wrong.SourceNodeID = "other"
		}
		if err := b.ReleaseRelocationLease(ctx, wrong); !errors.Is(err, ErrRelocationLeaseHeld) {
			t.Fatalf("wrong %s release: %v", field, err)
		}
		check("sb", "src", first.Token, true)
	}
	now = first.ExpiresAt.Add(-time.Microsecond)
	acquire(b, "other", "b", false)
	now = first.ExpiresAt
	check("sb", "src", first.Token, false)
	second := acquire(b, "other", "b", true)
	if second.Token == first.Token || !errors.Is(a.ReleaseRelocationLease(ctx, first), ErrRelocationLeaseHeld) {
		t.Fatal("stale lease could release its successor")
	}
	check("sb", "other", second.Token, true)
	for range 2 {
		if err := b.ReleaseRelocationLease(ctx, second); err != nil {
			t.Fatal(err)
		}
	}
	check("sb", "other", second.Token, false)
	acquire(a, "src", "a", true)
}

func TestPostgresFailoverLeaseContention(t *testing.T) {
	cfg := testpg.New(t)
	stores := []*PostgresFailoverLeaseStore{openTestFailoverLeases(t, cfg, nil), openTestFailoverLeases(t, cfg, nil)}
	start := make(chan struct{})
	winners := make(chan RelocationLease, 16)
	var wg sync.WaitGroup
	for i := range cap(winners) {
		wg.Go(func() {
			<-start
			l, ok, err := stores[i%2].TryAcquireRelocationLease(t.Context(), "sb", "src", []string{"a", "b"}[i%2], time.Minute)
			if err != nil {
				t.Error(err)
			} else if ok {
				winners <- l
			}
		})
	}
	close(start)
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("acquired %d leases for one sandbox", len(winners))
	}
	l := <-winners
	if l.AcquiredAt.IsZero() || l.ExpiresAt.Sub(l.AcquiredAt) < time.Minute {
		t.Fatalf("invalid PostgreSQL lease duration: %v", l.ExpiresAt.Sub(l.AcquiredAt))
	}
	for _, s := range stores {
		if held, err := s.CheckLease(t.Context(), "sb", "src", l.Token); !held || err != nil {
			t.Fatalf("winner not visible: held=%v err=%v", held, err)
		}
	}
}

func TestPostgresFailoverServerLifecycle(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.CheckpointStore = &checkpointtest.New(t).Config
		cfg.NodeFailover = &NodeFailoverConfig{}
	})
	cfg := f.app.cfg
	peer := openTestFailoverLeases(t, testpg.Config{DSNFile: cfg.PostgresDSNFile, Schema: cfg.PostgresSchema}, nil)
	leases := f.app.failover.cfg.Leases
	l, ok, err := leases.TryAcquireRelocationLease(t.Context(), "sb", "src", "a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("server acquire: %v, %v", ok, err)
	}
	if held, err := peer.CheckLease(t.Context(), "sb", "src", l.Token); !held || err != nil {
		t.Fatalf("server did not publish its lease: %v, %v", held, err)
	}
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := leases.TryAcquireRelocationLease(t.Context(), "other", "src", "a", time.Minute); err == nil {
		t.Fatal("server left its lease pool open")
	}
	cfg.NodeFailover = &NodeFailoverConfig{LeaseTTL: -1}
	if _, err := New(t.Context(), cfg); !errors.Is(err, ErrInvalidFailoverConfig) {
		t.Fatalf("invalid failover startup: %v", err)
	}
}

func TestPostgresFailoverConcurrentControllers(t *testing.T) {
	cfg := testpg.New(t)
	testConcurrentServerFailover(t, openTestFailoverLeases(t, cfg, nil), openTestFailoverLeases(t, cfg, nil))
}
