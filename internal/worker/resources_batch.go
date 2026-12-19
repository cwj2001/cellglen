package worker

import (
	"context"
	"database/sql"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
)

// OpenSQLiteWALReader opens a companion pool for an already initialized WAL
// database. Readers cannot write or take the writer's IMMEDIATE transaction.
func OpenSQLiteWALReader(u url.URL) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", u.String()+"?mode=ro&_query_only=on&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=10000")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// SQLiteBatcher groups concurrent writes to one SQLite database. The zero
// value is ready for use. Callbacks must use only tx for database access and
// must not end the transaction or re-enter the batcher.
type SQLiteBatcher struct {
	mu       sync.Mutex
	running  bool
	pending  []*batchOp
	batches  atomic.Uint64
	ops      atomic.Uint64
	maxBatch atomic.Uint64
}

type batchOp struct {
	ctx  context.Context
	fn   func(*sql.Tx) error
	done chan error
}

// SQLiteBatchStats counts attempted transactions and their non-cancelled operations.
type SQLiteBatchStats struct {
	Batches, Ops, MaxBatch uint64
}

func (b *SQLiteBatcher) Stats() SQLiteBatchStats {
	return SQLiteBatchStats{b.batches.Load(), b.ops.Load(), b.maxBatch.Load()}
}

func (b *SQLiteBatcher) writerLeased(db *sql.DB) bool {
	if db.Stats().InUse == 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.running
}

func (b *SQLiteBatcher) record(size uint64) {
	b.batches.Add(1)
	b.ops.Add(size)
	// Only the current writer records stats.
	if size > b.maxBatch.Load() {
		b.maxBatch.Store(size)
	}
}

// Do returns success only after COMMIT. Once submitted, wait for the outcome
// even on cancellation: the callback may already be executing.
func (b *SQLiteBatcher) Do(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	if b.running {
		op := &batchOp{ctx: ctx, fn: fn, done: make(chan error, 1)}
		b.pending = append(b.pending, op)
		b.mu.Unlock()
		return <-op.done
	}
	b.running = true
	b.mu.Unlock()

	// No channel, queue allocation, savepoint or batching delay when idle.
	b.record(1)
	result := singleTransaction(ctx, db, fn)
	b.mu.Lock()
	pending := len(b.pending) != 0
	b.running = pending
	b.mu.Unlock()
	if pending {
		go b.drain(db)
	}
	return result
}

func (b *SQLiteBatcher) drain(db *sql.DB) {
	for {
		b.mu.Lock()
		if len(b.pending) == 0 {
			b.running = false
			b.mu.Unlock()
			return
		}
		size := min(256, len(b.pending))
		batch := b.pending[:size:size]
		b.pending = b.pending[size:]
		if len(b.pending) == 0 {
			b.pending = nil
		}
		b.mu.Unlock()
		b.execute(db, batch)
	}
}

func singleTransaction(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (b *SQLiteBatcher) execute(db *sql.DB, batch []*batchOp) {
	active := batch[:0]
	for _, op := range batch {
		if err := op.ctx.Err(); err != nil {
			op.done <- err
		} else {
			active = append(active, op)
		}
	}
	if len(active) == 0 {
		return
	}
	b.record(uint64(len(active)))
	if len(active) == 1 {
		op := active[0]
		op.done <- singleTransaction(op.ctx, db, op.fn)
		return
	}

	// No caller owns the outer transaction's lifetime. Mark delivered failures
	// nil so even a lost savepoint fails all remaining operations exactly once.
	tx, err := db.BeginTx(context.Background(), nil)
	if err == nil {
		succeeded := 0
		for i, op := range active {
			if cancelled := op.ctx.Err(); cancelled != nil {
				op.done <- cancelled
				active[i] = nil
				continue
			}
			sp := "cg_sp_" + strconv.Itoa(i)
			if _, err = tx.Exec("SAVEPOINT " + sp); err != nil {
				break
			}
			opErr := op.fn(tx)
			if opErr != nil {
				if _, err = tx.Exec("ROLLBACK TO SAVEPOINT " + sp); err != nil {
					break
				}
			}
			if _, err = tx.Exec("RELEASE SAVEPOINT " + sp); err != nil {
				break
			}
			if opErr != nil {
				op.done <- opErr
				active[i] = nil
			} else {
				succeeded++
			}
		}
		if err != nil || succeeded == 0 {
			_ = tx.Rollback()
		} else {
			err = tx.Commit()
		}
	}
	for _, op := range active {
		if op != nil {
			op.done <- err
		}
	}
}
