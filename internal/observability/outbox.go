package observability

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	randv2 "math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const (
	MaxOutboxEvents = 100_000
	MaxOutboxBytes  = 64 << 20
	outboxBatchSize = 128
)

// Payloads are immutable. Reconcile usage on open, then maintain both limits
// transactionally without scanning up to 64 MiB on every append or ack.
const outboxSchema = `
CREATE TABLE IF NOT EXISTS event_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    payload BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_event_outbox_due ON event_outbox(next_at, seq);
CREATE TABLE IF NOT EXISTS event_outbox_usage (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    events INTEGER NOT NULL,
    bytes INTEGER NOT NULL
);
INSERT OR REPLACE INTO event_outbox_usage
    SELECT 1, COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM event_outbox;
CREATE TRIGGER IF NOT EXISTS event_outbox_added AFTER INSERT ON event_outbox BEGIN
    UPDATE event_outbox_usage SET events = events + 1, bytes = bytes + LENGTH(NEW.payload);
END;
CREATE TRIGGER IF NOT EXISTS event_outbox_removed AFTER DELETE ON event_outbox BEGIN
    UPDATE event_outbox_usage SET events = events - 1, bytes = bytes - LENGTH(OLD.payload);
END;`

type outboxBatchKey struct{}

// DurableOutboxBackend commits each batch locally before asynchronous,
// at-least-once delivery. Each destination needs its own outbox directory.
type DurableOutboxBackend struct {
	db     *sql.DB
	inner  Backend
	notify chan struct{}
	done   chan struct{}
	close  func() error

	mu      sync.Mutex // publish metrics in commit order, never held over delivery
	depth   atomic.Int64
	evicted atomic.Uint64
}

// NewDurableOutboxBackend resumes delivery of unacknowledged events and takes
// ownership of inner on success. Timestamps in SQLite are Unix milliseconds.
func NewDurableOutboxBackend(dir string, inner Backend) (*DurableOutboxBackend, error) {
	if dir == "" || inner == nil {
		return nil, errors.New("event outbox requires a directory and a backend")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path, err := filepath.Abs(filepath.Join(dir, "event-outbox.sqlite"))
	if err != nil {
		return nil, err
	}
	// Create privately before SQLite can create the database or its sidecars.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		err = errors.New("event outbox must be a single-link regular file")
	}
	if err == nil && info.Mode().Perm() != 0o600 {
		err = f.Chmod(0o600)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000&_txlock=immediate"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	b := &DurableOutboxBackend{db: db, inner: inner, notify: make(chan struct{}, 1), done: make(chan struct{})}
	if err := b.update(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(outboxSchema)
		return err
	}); err != nil {
		db.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.close = sync.OnceValue(func() error {
		cancel()
		<-b.done
		return errors.Join(db.Close(), inner.Close())
	})
	b.notify <- struct{}{} // startup replay does not require a new event
	go b.run(ctx)
	return b, nil
}

// Close stops delivery without discarding outstanding or in-flight rows.
func (b *DurableOutboxBackend) Close() error { return b.close() }

// Write durably appends the entire batch. Repeated IDs already awaiting
// delivery keep the original payload and retry deadline.
func (b *DurableOutboxBackend) Write(ctx context.Context, batch []RuntimeEvent) error {
	if len(batch) == 0 {
		return nil
	}
	err := b.update(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO event_outbox(event_id, payload, created_at)
			VALUES (?, ?, ?) ON CONFLICT(event_id) DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		now := time.Now().UnixMilli()
		for _, ev := range batch {
			ev.ensureID()
			payload, err := json.Marshal(&ev)
			if err != nil {
				return err
			}
			if _, err = stmt.ExecContext(ctx, ev.EventID, payload, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	select {
	case b.notify <- struct{}{}:
	default:
	}
	return nil
}

func (b *DurableOutboxBackend) update(ctx context.Context, change func(*sql.Tx) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return err
	}
	var count, size int64
	if err := tx.QueryRowContext(ctx, `SELECT events, bytes FROM event_outbox_usage`).Scan(&count, &size); err != nil {
		return err
	}
	var removed int64
	if count > MaxOutboxEvents || size > MaxOutboxBytes {
		// Read only the oldest prefix necessary to satisfy BOTH limits.
		rows, err := tx.QueryContext(ctx, `SELECT seq, LENGTH(payload) FROM event_outbox ORDER BY seq`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var last, n int64
		for rows.Next() {
			if err := rows.Scan(&last, &n); err != nil {
				return err
			}
			removed++
			size -= n
			if count-removed <= MaxOutboxEvents && size <= MaxOutboxBytes {
				break
			}
		}
		if err := errors.Join(rows.Close(), rows.Err()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM event_outbox WHERE seq <= ?`, last); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	b.depth.Store(count - removed)
	b.evicted.Add(uint64(removed))
	return nil
}

func (b *DurableOutboxBackend) run(ctx context.Context) {
	defer close(b.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var events [outboxBatchSize]RuntimeEvent
	var seqs [outboxBatchSize]any
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.notify:
		case <-tick.C:
		}
		for ctx.Err() == nil && b.depth.Load() > 0 {
			n, err := b.readDue(ctx, events[:], seqs[:])
			var retry bool
			if err == nil && n > 0 {
				// Never hold rows or a transaction across a downstream write.
				retry = b.inner.Write(context.WithValue(ctx, outboxBatchKey{}, rand.Text()), events[:n]) != nil
				if ctx.Err() != nil {
					return
				}
				err = b.finish(ctx, seqs[:n], retry)
			}
			clear(events[:n])
			if err != nil && ctx.Err() == nil {
				slog.Warn("runtime event outbox replay failed", "error", err)
			}
			if err != nil || retry || n < outboxBatchSize {
				break
			}
		}
	}
}

func (b *DurableOutboxBackend) readDue(ctx context.Context, events []RuntimeEvent, seqs []any) (int, error) {
	rows, err := b.db.QueryContext(ctx, `SELECT seq, payload FROM event_outbox
		WHERE next_at <= ? ORDER BY seq LIMIT ?`, time.Now().UnixMilli(), len(events))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var payload sql.RawBytes
		if err := rows.Scan(&seqs[n], &payload); err != nil {
			return n, err
		}
		n++
		if err := json.Unmarshal(payload, &events[n-1]); err != nil {
			return n, err
		}
	}
	return n, rows.Err()
}

// A batch may have holes (deferred retries), or have been evicted while in
// flight. Only modify its exact, never-reused sequence numbers.
func (b *DurableOutboxBackend) finish(ctx context.Context, seqs []any, retry bool) error {
	where := ` WHERE seq IN (?` + strings.Repeat(",?", len(seqs)-1) + `)`
	if retry {
		// Each row doubles its own delay from a jittered 1s base to at most 5m.
		args := append([]any{time.Now().UnixMilli(), (5 * time.Minute).Milliseconds(), 1000 + randv2.IntN(250)}, seqs...)
		_, err := b.db.ExecContext(ctx, `UPDATE event_outbox SET next_at = ? + MIN(?, ? << MIN(attempts, 9)),
			attempts = attempts + 1`+where, args...)
		return err
	}
	return b.update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM event_outbox`+where, seqs...)
		return err
	})
}
