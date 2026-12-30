package observability

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	randv2 "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	MaxOutboxEvents = 100_000
	MaxOutboxBytes  = 64 << 20
	outboxBatchSize = 128
	outboxFile      = "event-outbox.sqlite"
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
	root   *os.File
	notify chan struct{}
	done   chan struct{}
	cancel context.CancelFunc
	close  func() error // idempotent release of the original owner's reference

	mu      sync.Mutex // protects ownership and metric publication, never held over delivery
	refs    int        // one per queue, including prepared and draining queues
	inner   Backend    // temporarily nil while borrowed by the single replay worker
	depth   atomic.Int64
	evicted atomic.Uint64
}

// SQLite manages its own WAL, shared memory and rollback journal. Inspect all
// existing entries without following links before giving SQLite the directory.
func prepareOutboxFiles(dirfd int) error {
	uid := uint32(os.Geteuid())
	var st unix.Stat_t
	ownedRegular := func() bool {
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 && st.Uid == uid
	}
	for _, name := range []string{outboxFile + "-wal", outboxFile + "-shm", outboxFile + "-journal"} {
		err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		if !ownedRegular() || st.Mode&0o077 != 0 {
			return fmt.Errorf("%s must be an owned private single-link regular file", name)
		}
	}
	fd, err := unix.Openat(dirfd, outboxFile, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if !ownedRegular() {
		return errors.New("event outbox must be an owned single-link regular file")
	}
	if st.Mode&0o7777 != 0o600 {
		return unix.Fchmod(fd, 0o600)
	}
	return nil
}

// NewDurableOutboxBackend resumes delivery of unacknowledged events and takes
// ownership of inner on success. Timestamps in SQLite are Unix milliseconds.
func NewDurableOutboxBackend(dir string, inner Backend) (*DurableOutboxBackend, error) {
	b, err := acquireOutbox(nil, dir, inner)
	if err != nil {
		return nil, err
	}
	b.activate(inner)
	return b, nil
}

// PrepareOutboxReload stages a new admission queue without publishing its
// destination. On success it owns inner. Call commit before publishing the
// replacement, or Close the replacement to abort. A nil previous sink means
// re-enabling delivery: even startup replay must wait for commit.
func PrepareOutboxReload(previous *AsyncEventSink, dir string, inner Backend, opts AsyncSinkOptions) (*AsyncEventSink, func(), error) {
	b, err := acquireOutbox(previous, dir, inner)
	if err != nil {
		return nil, nil, err
	}
	var decision sync.Once
	commit := func() { decision.Do(func() { b.activate(inner) }) }
	release := func() error {
		var discard error
		decision.Do(func() { discard = inner.Close() })
		return errors.Join(discard, b.release())
	}
	return newAsyncEventSink(b, opts, release), commit, nil
}

func acquireOutbox(previous *AsyncEventSink, dir string, inner Backend) (_ *DurableOutboxBackend, err error) {
	if dir == "" || inner == nil {
		return nil, errors.New("event outbox requires a directory and a backend")
	}
	path, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if previous != nil {
		b := previous.outbox
		if b == nil || b.root.Name() != path {
			return nil, errors.New("reload requires the same pinned event outbox")
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.refs == 0 {
			return nil, os.ErrClosed
		}
		b.refs++
		return b, nil
	}
	root, err := openTelemetryDir(path, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	// SQLite's transaction locks do not exclude another worker while HTTP
	// delivery is outstanding. Hold the directory lease until the last drain.
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("lock event outbox: %w", err)
	}
	if err := prepareOutboxFiles(int(root.Fd())); err != nil {
		return nil, err
	}
	// Keep the directory pinned for the pool's lifetime, including reopens.
	dsn := fmt.Sprintf("file:/proc/self/fd/%d/%s?mode=rw&_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000&_txlock=immediate", root.Fd(), outboxFile)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	b := &DurableOutboxBackend{db: db, root: root, refs: 1, notify: make(chan struct{}, 1), done: make(chan struct{})}
	if err := b.update(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(outboxSchema)
		return err
	}); err != nil {
		db.Close()
		return nil, err
	}
	b.close = sync.OnceValue(b.release)
	return b, nil
}

func (b *DurableOutboxBackend) activate(next Backend) {
	b.mu.Lock()
	old := b.inner
	b.inner = next
	if b.cancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		b.cancel = cancel
		go b.run(ctx)
	}
	b.mu.Unlock()
	b.signal()
	closeRetiredDestination(old)
}

// Borrow the destination for just one write. If commit installs a new one
// mid-request, the worker (not commit) closes the old one after its result.
func (b *DurableOutboxBackend) deliver(ctx context.Context, events []RuntimeEvent) error {
	b.mu.Lock()
	inner := b.inner
	b.inner = nil
	b.mu.Unlock()

	err := inner.Write(context.WithValue(ctx, outboxBatchKey{}, rand.Text()), events)
	b.mu.Lock()
	if b.inner == nil {
		b.inner, inner = inner, nil
	}
	b.mu.Unlock()
	closeRetiredDestination(inner)
	return err
}

func closeRetiredDestination(inner Backend) {
	if inner != nil && inner.Close() != nil {
		slog.Warn("retired event outbox destination failed to close")
	}
}

// Close releases the original owner. Replacements retain the worker until
// the last admission queue has finished flushing to SQLite.
func (b *DurableOutboxBackend) Close() error { return b.close() }

func (b *DurableOutboxBackend) release() error {
	b.mu.Lock()
	b.refs--
	last := b.refs == 0
	b.mu.Unlock()
	if !last {
		return nil
	}
	var err error
	if b.cancel != nil {
		b.cancel()
		<-b.done
		err = b.inner.Close()
	}
	return errors.Join(err, b.db.Close(), b.root.Close())
}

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
	b.signal()
	return nil
}

func (b *DurableOutboxBackend) signal() {
	select {
	case b.notify <- struct{}{}:
	default:
	}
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
				retry = b.deliver(ctx, events[:n]) != nil
				if !retry {
					// Close cancels delivery, not an ACK already earned by a
					// successful write. Bound the final local transaction.
					ack, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					_, err = b.remove(ack, seqs[:n])
					cancel()
				} else if ctx.Err() == nil {
					err = b.retry(ctx, seqs[:n])
				}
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
	rows, err := b.db.QueryContext(ctx, `SELECT seq, event_id, payload FROM event_outbox
		WHERE next_at <= ? ORDER BY seq LIMIT ?`, time.Now().UnixMilli(), len(events))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var corrupt []any
	n := 0
	for rows.Next() {
		var storedID string
		var payload sql.RawBytes
		if err := rows.Scan(&seqs[n], &storedID, &payload); err != nil {
			return n, err
		}
		ev := &events[n]
		if err := json.Unmarshal(payload, ev); err != nil || ev.EventID == "" || ev.EventID != storedID {
			slog.Warn("discarding corrupt runtime event outbox row", "seq", seqs[n])
			corrupt = append(corrupt, seqs[n])
			events[n] = RuntimeEvent{}
			continue
		}
		n++
	}
	// Exhaust the cursor before taking the pool's single connection for deletion.
	if err := rows.Err(); err != nil || len(corrupt) == 0 {
		return n, err
	}
	removed, err := b.remove(ctx, corrupt)
	if err == nil {
		b.evicted.Add(uint64(removed))
		if n+len(corrupt) == len(events) {
			b.signal()
		}
	}
	return n, err
}

// A batch may have holes (deferred retries), or have been evicted while in
// flight. Only modify its exact, never-reused sequence numbers.
func outboxWhere(seqs []any) string {
	return ` WHERE seq IN (?` + strings.Repeat(",?", len(seqs)-1) + `)`
}

func (b *DurableOutboxBackend) retry(ctx context.Context, seqs []any) error {
	// Each row doubles its own delay from a jittered 1s base to at most 5m.
	args := append([]any{time.Now().UnixMilli(), (5 * time.Minute).Milliseconds(), 1000 + randv2.IntN(250)}, seqs...)
	_, err := b.db.ExecContext(ctx, `UPDATE event_outbox SET next_at = ? + MIN(?, ? << MIN(attempts, 9)),
		attempts = attempts + 1`+outboxWhere(seqs), args...)
	return err
}

func (b *DurableOutboxBackend) remove(ctx context.Context, seqs []any) (int64, error) {
	var removed int64
	err := b.update(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM event_outbox`+outboxWhere(seqs), seqs...)
		if err != nil {
			return err
		}
		removed, err = result.RowsAffected()
		return err
	})
	return removed, err
}
