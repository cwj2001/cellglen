package server

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/store"
)

func TestStartupQueriesHaveIndependentBudgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := store.DefaultStartupQueryTimeout
		parent, cancel := context.WithTimeout(t.Context(), 3*budget)
		defer cancel()

		var first context.Context
		queryErr := errors.New("startup query failed")
		if err := withStartupQueryTimeout(parent, func(ctx context.Context) error {
			first = ctx
			time.Sleep(budget / 2)
			return queryErr
		}); err != queryErr {
			t.Fatalf("startup query error = %v, want %v", err, queryErr)
		}
		if err := first.Err(); err != context.Canceled {
			t.Fatalf("finished query context error = %v, want cancellation", err)
		}

		started := time.Now()
		err := withStartupQueryTimeout(parent, func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		})
		if elapsed := time.Since(started); err != context.DeadlineExceeded || elapsed != budget || parent.Err() != nil {
			t.Fatalf("blocking query returned %v after %s, want deadline after %s with parent still live (parent error: %v)", err, elapsed, budget, parent.Err())
		}
	})
}

func TestReadOnlyPostgresNodeRegistryStartupTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Exhaust a database/sql pool before the first probe. No driver query
		// can run, so use a local connection and advance the virtual clock.
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		held, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		registry := PostgresNodeRegistry{db: db, readOnly: true}
		parent, cancel := context.WithTimeout(t.Context(), 2*store.DefaultStartupQueryTimeout)
		defer cancel()
		start := time.Now()
		err = registry.probeReadOnly(parent)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != store.DefaultStartupQueryTimeout || parent.Err() != nil {
			t.Fatalf("registry startup returned %v after %s (caller: %v)", err, time.Since(start), parent.Err())
		}
	})
}

func TestStartupQueryTimeoutDoesNotStopIdentityRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Registry-only SQLite mode starts the real controller without listeners
		// or external execution nodes inside the fake-clock bubble.
		cfg := registryControllerConfig(t, newControllerCA(t))
		cfg.ControlPlaneURLs = []string{"https://controller.example.test"}
		cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "identity.key")
		streamTestKey(t, cfg.StreamSigningKeyFile)
		s, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := s.Close(); err != nil {
				t.Error(err)
			}
		}()
		before := s.membership()
		if before.Revision == 0 {
			t.Fatal("no initial signed identity published")
		}

		// Advance beyond both the startup budget and the initial head's expiry.
		time.Sleep(controlstreams.IdentitySnapshotTTL)
		synctest.Wait()
		after := s.membership()
		if after.Revision <= before.Revision || !time.Now().Before(after.EffectiveExpiresAt(controlstreams.IdentitySnapshotTTL)) {
			t.Fatalf("identity revision %d not replaced by a fresh head: revision=%d, expiry=%v", before.Revision, after.Revision, after.ExpiresAt)
		}
	})
}
