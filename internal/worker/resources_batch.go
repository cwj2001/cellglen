package worker

import (
	"context"
	"database/sql"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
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
	queueNS  atomic.Uint64
	txNS     atomic.Uint64
	commitNS atomic.Uint64
	commits  atomic.Uint64
}

type batchOp struct {
	ctx       context.Context
	fn        func(*sql.Tx) error
	done      chan error
	submitted time.Time
}

// SQLiteBatchStats is cumulative. Ops counts operations eligible when a
// transaction is attempted. QueueTime sums per-operation wait, including work
// cancelled in queue. TxTime sums begin, callback, savepoint and rollback time
// per transaction; CommitTime separately sums the time of all commit attempts.
type SQLiteBatchStats struct {
	Batches, Ops, MaxBatch, CommitAttempts uint64
	QueueTime, TxTime, CommitTime          time.Duration
}

func (b *SQLiteBatcher) Stats() SQLiteBatchStats {
	return SQLiteBatchStats{
		Batches: b.batches.Load(), Ops: b.ops.Load(), MaxBatch: b.maxBatch.Load(),
		CommitAttempts: b.commits.Load(), QueueTime: time.Duration(b.queueNS.Load()),
		TxTime: time.Duration(b.txNS.Load()), CommitTime: time.Duration(b.commitNS.Load()),
	}
}

type sqliteBatchTiming struct {
	start, commitStart time.Time
	tx, commit         time.Duration
}

func (t *sqliteBatchTiming) finish() {
	end := time.Now()
	if t.commitStart.IsZero() {
		t.tx = end.Sub(t.start)
	} else {
		t.tx = t.commitStart.Sub(t.start)
		t.commit = end.Sub(t.commitStart)
	}
}

func (b *SQLiteBatcher) recordQueue(trace *phasetrace.Recorder, start, end time.Time) {
	wait := end.Sub(start)
	b.queueNS.Add(uint64(wait))
	trace.Record("sqlite", "queue", start, wait)
}

func recordSQLiteBatch(trace *phasetrace.Recorder, t *sqliteBatchTiming, size int) {
	if trace == nil {
		return
	}
	trace.AddCounter("sqlite", "batches", 1)
	trace.AddCounter("sqlite", "batch_ops", int64(size))
	trace.Record("sqlite", "tx", t.start, t.tx)
	if !t.commitStart.IsZero() {
		trace.Record("sqlite", "commit", t.commitStart, t.commit)
	}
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

func (b *SQLiteBatcher) recordTiming(t *sqliteBatchTiming) {
	b.txNS.Add(uint64(t.tx))
	if !t.commitStart.IsZero() {
		b.commits.Add(1)
		b.commitNS.Add(uint64(t.commit))
	}
}

// Do returns success only after COMMIT. Once submitted, wait for the outcome
// even on cancellation: the callback may already be executing.
func (b *SQLiteBatcher) Do(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	submitted := time.Now()
	b.mu.Lock()
	if b.running {
		op := &batchOp{ctx: ctx, fn: fn, done: make(chan error, 1), submitted: submitted}
		b.pending = append(b.pending, op)
		b.mu.Unlock()
		return <-op.done
	}
	b.running = true
	b.mu.Unlock()

	// No channel, queue allocation, savepoint or batching delay when idle.
	result := b.single(ctx, db, fn, submitted)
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
		clear(batch)
	}
}

func (b *SQLiteBatcher) single(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error, submitted time.Time) error {
	b.record(1)
	timing := sqliteBatchTiming{start: time.Now()}
	err := singleTransaction(ctx, db, fn, &timing)
	timing.finish()
	b.recordTiming(&timing)
	trace := phasetrace.FromContext(ctx)
	b.recordQueue(trace, submitted, timing.start)
	recordSQLiteBatch(trace, &timing, 1)
	return err
}

func singleTransaction(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error, timing *sqliteBatchTiming) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if timing != nil {
		timing.commitStart = time.Now()
	}
	return tx.Commit()
}

func (b *SQLiteBatcher) execute(db *sql.DB, batch []*batchOp) {
	active := batch[:0]
	for _, op := range batch {
		if err := op.ctx.Err(); err != nil {
			b.recordQueue(phasetrace.FromContext(op.ctx), op.submitted, time.Now())
			op.done <- err
		} else {
			active = append(active, op)
		}
	}
	if len(active) == 0 {
		return
	}
	if len(active) == 1 {
		op := active[0]
		op.done <- b.single(op.ctx, db, op.fn, op.submitted)
		return
	}

	// No caller owns the outer transaction's lifetime. Preserve early error
	// delivery once an operation has no effects left in the transaction.
	size := len(active)
	b.record(uint64(size))
	timing := sqliteBatchTiming{start: time.Now()}
	refuse := func(i int, op *batchOp, err error) {
		trace := phasetrace.FromContext(op.ctx)
		b.recordQueue(trace, op.submitted, timing.start)
		if trace != nil {
			observed := sqliteBatchTiming{start: timing.start, tx: time.Since(timing.start)}
			recordSQLiteBatch(trace, &observed, size)
		}
		op.done <- err
		active[i] = nil
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err == nil {
		succeeded := 0
		for i, op := range active {
			if cancelled := op.ctx.Err(); cancelled != nil {
				refuse(i, op, cancelled)
				continue
			}
			if _, err = tx.Exec("SAVEPOINT cg_write"); err != nil {
				break
			}
			opErr := op.fn(tx)
			if opErr != nil {
				// SQLite can roll back the entire transaction on SQLITE_FULL.
				// Preserve that cause for every uncommitted writer rather
				// than replacing it with a missing-savepoint error.
				if IsStorageFullError(opErr) {
					err = opErr
					break
				}
				if _, err = tx.Exec("ROLLBACK TO SAVEPOINT cg_write"); err != nil {
					break
				}
			}
			if _, err = tx.Exec("RELEASE SAVEPOINT cg_write"); err != nil {
				break
			}
			if opErr != nil {
				refuse(i, op, opErr)
			} else {
				succeeded++
			}
		}
		if err != nil || succeeded == 0 {
			_ = tx.Rollback()
		} else {
			timing.commitStart = time.Now()
			err = tx.Commit()
		}
	}
	timing.finish()
	b.recordTiming(&timing)
	for _, op := range active {
		if op != nil {
			trace := phasetrace.FromContext(op.ctx)
			b.recordQueue(trace, op.submitted, timing.start)
			recordSQLiteBatch(trace, &timing, size)
			op.done <- err
		}
	}
}
