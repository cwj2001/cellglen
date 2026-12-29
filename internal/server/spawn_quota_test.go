package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestSpawnQuotaStore(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		q := openTestSpawnQuota(t, nil, false)
		testSpawnQuotaContract(t, [2]SpawnQuotaStore{q, q})
	})
	t.Run("postgres", func(t *testing.T) {
		pg := testpg.New(t)
		open := func() (*sql.DB, bool) {
			conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(pg.DSNFile, store.PostgresTLSStrict)
			if err != nil {
				t.Fatal(err)
			}
			conn.RuntimeParams["search_path"] = pg.Schema
			db := stdlib.OpenDB(*conn)
			db.SetMaxOpenConns(8)
			t.Cleanup(func() { db.Close() })
			return db, defaultStatementTimeoutInjected
		}
		db, injected := open()
		peer, peerInjected := open()
		if _, err := db.ExecContext(t.Context(), `CREATE SCHEMA "`+pg.Schema+`"`); err != nil {
			t.Fatal(err)
		}
		testSpawnQuotaContract(t, [2]SpawnQuotaStore{openTestSpawnQuota(t, db, injected), openTestSpawnQuota(t, peer, peerInjected)})
	})
}

func openTestSpawnQuota(t *testing.T, db *sql.DB, defaultStatementTimeoutInjected bool) SpawnQuotaStore {
	t.Helper()
	q, err := newSpawnQuotaStore(t.Context(), db, defaultStatementTimeoutInjected)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func testSpawnQuotaContract(t *testing.T, stores [2]SpawnQuotaStore) {
	t.Helper()
	t.Run("parent limit is shared across callers and token rotation", func(t *testing.T) {
		c := SpawnCapabilityClaims{RootID: "parent-root", ParentID: "parent", MaxChildren: 6}
		reserveSpawnBurst(t, stores, 24, c.MaxChildren, func(i int) SpawnCapabilityClaims {
			c := c
			c.CapabilityID = fmt.Sprint(i)
			return c
		})
		// A new capability for the same lineage does not restore the spent quota,
		// nor can rebinding the parent to another root reset it.
		c.CapabilityID = "replacement"
		requireSpawnQuotaExceeded(t, stores[1], c)
		c.RootID = "different-root"
		c.MaxChildren++
		requireSpawnQuotaExceeded(t, stores[1], c)
	})
	t.Run("release is detached from caller cancellation and only works once", func(t *testing.T) {
		c := SpawnCapabilityClaims{RootID: "refund-root", ParentID: "refund-parent", MaxChildren: 1}
		ctx, cancel := context.WithCancel(t.Context())
		release, commit, err := stores[0].TryReserveChild(ctx, c)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		// Cancellation, without a proven refusal, must not refund the charge.
		requireSpawnQuotaExceeded(t, stores[1], c)
		done := make(chan struct{}, 2)
		for range 2 {
			go func() { release(); done <- struct{}{} }()
		}
		<-done
		<-done
		commit()
		releaseNext, commitNext, err := stores[1].TryReserveChild(t.Context(), c)
		if err != nil {
			t.Fatalf("clean refusal did not free the slot: %v", err)
		}
		commitNext()
		releaseNext()
		release()
		requireSpawnQuotaExceeded(t, stores[0], c)
	})
	t.Run("tree charges are shared and failed reservations change neither limit", func(t *testing.T) {
		const root = "tree-root"
		held := SpawnCapabilityClaims{RootID: root, ParentID: "held", MaxChildren: 1}
		release, _, err := stores[0].TryReserveChild(t.Context(), held)
		if err != nil {
			t.Fatal(err)
		}
		// Rejected requests at the parent cap cannot debit the tree.
		for range 3 {
			requireSpawnQuotaExceeded(t, stores[1], held)
		}
		reserveSpawnBurst(t, stores, MaxSpawnTreeSandboxes+8, MaxSpawnTreeSandboxes-1, func(i int) SpawnCapabilityClaims {
			return SpawnCapabilityClaims{RootID: root, ParentID: fmt.Sprintf("sibling-%d", i), MaxChildren: 1}
		})
		fresh := SpawnCapabilityClaims{RootID: root, ParentID: "fresh", MaxChildren: 1}
		requireSpawnQuotaExceeded(t, stores[1], fresh)
		release()
		// The failed reservation at the tree cap must not have charged fresh's
		// parent row. The explicit release freed exactly one tree slot.
		_, commit, err := stores[1].TryReserveChild(t.Context(), fresh)
		if err != nil {
			t.Fatalf("tree refund/failed reservation left a stale charge: %v", err)
		}
		commit()
		release()
		requireSpawnQuotaExceeded(t, stores[0], held)
		other := SpawnCapabilityClaims{RootID: "other-tree", ParentID: "other-parent", MaxChildren: 1}
		_, commit, err = stores[0].TryReserveChild(t.Context(), other)
		if err != nil {
			t.Fatalf("full tree blocked an independent tree: %v", err)
		}
		commit()
	})
	t.Run("zero limit does not reserve the first child", func(t *testing.T) {
		c := SpawnCapabilityClaims{RootID: "bounded-root", ParentID: "bounded-parent"}
		requireSpawnQuotaExceeded(t, stores[0], c)
		c.MaxChildren = 1
		_, commit, err := stores[1].TryReserveChild(t.Context(), c)
		if err != nil {
			t.Fatalf("zero-limit refusal consumed quota: %v", err)
		}
		commit()
	})
}

func requireSpawnQuotaExceeded(t *testing.T, q SpawnQuotaStore, c SpawnCapabilityClaims) {
	t.Helper()
	if _, _, err := q.TryReserveChild(t.Context(), c); !errors.Is(err, errSpawnQuotaExceeded) {
		t.Fatalf("reservation error = %v, want %v", err, errSpawnQuotaExceeded)
	}
}

func reserveSpawnBurst(t *testing.T, stores [2]SpawnQuotaStore, n, want int, claims func(int) SpawnCapabilityClaims) {
	t.Helper()
	const workers = 16
	start, results := make(chan struct{}), make(chan error, n)
	ctx := t.Context()
	for worker := range workers {
		go func() {
			<-start
			for i := worker; i < n; i += workers {
				_, commit, err := stores[worker%len(stores)].TryReserveChild(ctx, claims(i))
				if err == nil {
					commit()
				}
				results <- err
			}
		}()
	}
	close(start)
	var admitted int
	for range n {
		err := <-results
		if err == nil {
			admitted++
		} else if !errors.Is(err, errSpawnQuotaExceeded) {
			t.Errorf("unexpected concurrent reservation error: %v", err)
		}
	}
	if admitted != want {
		t.Fatalf("admitted %d of %d, want %d", admitted, n, want)
	}
}
