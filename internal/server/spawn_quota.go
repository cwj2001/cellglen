package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
)

var errSpawnQuotaExceeded = errors.New("spawn quota exceeded")

// SpawnQuotaStore charges each reservation before admission. Only release a
// proven pre-admission refusal; commit closes the reservation without refunding
// it. Deletion and unknown outcomes never refund it. Both callbacks are safe to
// call more than once; the first disposition wins.
type SpawnQuotaStore interface {
	TryReserveChild(context.Context, SpawnCapabilityClaims) (release func(), commit func(), err error)
}

func newSpawnQuotaStore(ctx context.Context, db *sql.DB, defaultStatementTimeoutInjected bool) (SpawnQuotaStore, error) {
	if db == nil {
		return &memorySpawnQuotaStore{parents: make(map[string]spawnParentQuota), trees: make(map[string]int)}, nil
	}
	// The pool is schema-scoped. Serialize schema creation across controllers.
	ctx, stop := store.WithMigrationTimeout(ctx)
	defer stop()
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return nil, fmt.Errorf("initialize spawn quotas: %w", err)
	}
	ctx, cancel, tx, err := store.BeginMigrationTx(ctx, db, schema+":spawn-quotas", defaultStatementTimeoutInjected)
	if err != nil {
		return nil, fmt.Errorf("initialize spawn quotas: %w", err)
	}
	defer cancel()
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS cellglen_spawn_quotas (
			parent_id TEXT PRIMARY KEY, root_id TEXT NOT NULL, spawned_count INT NOT NULL CHECK (spawned_count >= 0)
		);
		CREATE TABLE IF NOT EXISTS cellglen_spawn_tree_quotas (
			root_id TEXT PRIMARY KEY, spawned_count INT NOT NULL CHECK (spawned_count >= 0)
		)`); err != nil {
		return nil, fmt.Errorf("initialize spawn quotas: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("initialize spawn quotas: %w", err)
	}
	return &postgresSpawnQuotaStore{db: db}, nil
}

func spawnQuotaDisposition(refund func()) (release func(), commit func(), err error) {
	var once sync.Once
	return func() { once.Do(refund) }, func() { once.Do(func() {}) }, nil
}

type spawnParentQuota struct {
	root  string
	count int
}

type memorySpawnQuotaStore struct {
	mu      sync.Mutex
	parents map[string]spawnParentQuota
	trees   map[string]int
}

func (q *memorySpawnQuotaStore) TryReserveChild(ctx context.Context, c SpawnCapabilityClaims) (func(), func(), error) {
	parent, root := c.ParentID, c.RootID
	q.mu.Lock()
	if err := ctx.Err(); err != nil {
		q.mu.Unlock()
		return nil, nil, err
	}
	p, exists := q.parents[parent]
	if (exists && p.root != root) || p.count >= c.MaxChildren || q.trees[root] >= MaxSpawnTreeSandboxes {
		q.mu.Unlock()
		return nil, nil, errSpawnQuotaExceeded
	}
	q.parents[parent] = spawnParentQuota{root: root, count: p.count + 1}
	q.trees[root]++
	q.mu.Unlock()
	return spawnQuotaDisposition(func() {
		q.mu.Lock()
		p := q.parents[parent]
		p.count--
		q.parents[parent] = p
		q.trees[root]--
		q.mu.Unlock()
	})
}

type postgresSpawnQuotaStore struct {
	db *sql.DB
}

func (q *postgresSpawnQuotaStore) TryReserveChild(ctx context.Context, c SpawnCapabilityClaims) (func(), func(), error) {
	if c.MaxChildren <= 0 {
		return nil, nil, errSpawnQuotaExceeded
	}
	parent, root := c.ParentID, c.RootID
	if err := q.reserve(ctx, parent, root, c.MaxChildren); err != nil {
		return nil, nil, err
	}
	return spawnQuotaDisposition(func() {
		// Clean refusals may arrive after an HTTP cancellation. A failed or
		// ambiguous refund keeps the quota charged; don't retry the decrement.
		refundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := q.refund(refundCtx, parent, root); err != nil {
			slog.WarnContext(refundCtx, "spawn quota refund could not be confirmed")
		}
	})
}

func (q *postgresSpawnQuotaStore) reserve(ctx context.Context, parent, root string, maxChildren int) error {
	tx, err := q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// All transactions lock parent before root, including refunds. ON CONFLICT
	// evaluates the predicate on the locked row, not a stale snapshot count.
	if err = execSpawnQuotaChange(ctx, tx, `
		INSERT INTO cellglen_spawn_quotas AS quota (parent_id, root_id, spawned_count) VALUES ($1, $2, 1)
		ON CONFLICT (parent_id) DO UPDATE SET spawned_count = quota.spawned_count + 1
		WHERE quota.root_id = EXCLUDED.root_id AND quota.spawned_count < $3`, parent, root, maxChildren); err != nil {
		return err
	}
	if err = execSpawnQuotaChange(ctx, tx, `
		INSERT INTO cellglen_spawn_tree_quotas AS quota (root_id, spawned_count) VALUES ($1, 1)
		ON CONFLICT (root_id) DO UPDATE SET spawned_count = quota.spawned_count + 1
		WHERE quota.spawned_count < $2`, root, MaxSpawnTreeSandboxes); err != nil {
		return err
	}
	return tx.Commit()
}

func (q *postgresSpawnQuotaStore) refund(ctx context.Context, parent, root string) error {
	tx, err := q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = execSpawnQuotaChange(ctx, tx, `UPDATE cellglen_spawn_quotas SET spawned_count = spawned_count - 1
		WHERE parent_id = $1 AND root_id = $2 AND spawned_count > 0`, parent, root); err != nil {
		return err
	}
	if err = execSpawnQuotaChange(ctx, tx, `UPDATE cellglen_spawn_tree_quotas SET spawned_count = spawned_count - 1
		WHERE root_id = $1 AND spawned_count > 0`, root); err != nil {
		return err
	}
	return tx.Commit()
}

func execSpawnQuotaChange(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return errSpawnQuotaExceeded
	}
	return err
}
