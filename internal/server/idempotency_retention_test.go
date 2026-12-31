package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestInMemoryIdempotency8192TimedOutBoundEntriesNeverLockout(t *testing.T) {
	s, _ := keyedCreateServer(t)
	node := s.router.nodes()[0]
	now := time.Unix(1700000000, 0)
	s.idempotency.now = func() time.Time { return now }
	s.idempotency.boundTTL = boundIdempotencyRetention(2700)
	var observed createOwner
	s.handler = s.withCreateIdempotency(func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.createRequestFor(r, node, "test", 30, ""); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		observed = keyedEntry(r.Context()).createOwner
		switch r.Header.Get("Idempotency-Key") {
		case "key-8193":
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	})
	post := func(key, body string, want int) createOwner {
		t.Helper()
		if w := keyedCreate(t.Context(), s, "/sandboxes", key, body); w.Code != want {
			t.Fatalf("%s: got %d, want %d: %s", key, w.Code, want, w.Body)
		}
		return observed
	}
	var first, replay, expires createOwner
	for i := 1; i <= 8201; i++ {
		key := fmt.Sprintf("key-%d", i)
		if i == 8193 {
			post(key, `{}`, http.StatusCreated)
			continue
		}
		owner := post(key, `{}`, http.StatusGatewayTimeout)
		switch i {
		case 1:
			first = owner
		case 8200:
			replay = owner
		case 8201:
			expires = owner
		}
	}
	if got := post("key-1", `{ }`, http.StatusGatewayTimeout); got.operationID == first.operationID {
		t.Fatal("capacity did not evict the oldest settled binding")
	}
	// The operation timeout exceeds the floor: the binding still conflicts
	// after one hour, and a same-body retry must hit the original execution.
	now = now.Add(90*time.Minute - time.Nanosecond)
	post("key-8201", `{ }`, http.StatusConflict)
	if got := post("key-8200", `{}`, http.StatusGatewayTimeout); got != replay {
		t.Fatalf("retry lost the original binding: %+v, want %+v", got, replay)
	}
	now = now.Add(time.Nanosecond)
	if got := post("key-8201", `{ }`, http.StatusGatewayTimeout); got.operationID == expires.operationID {
		t.Fatal("expired key dispatched to the old operation")
	}
}

func TestInMemoryIdempotencyEvictionPreservesActiveBoundRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := keyedCreateServer(t)
		s.idempotency.maxEntries = 2
		node := s.router.nodes()[0]
		unblock := make(chan struct{})
		release := sync.OnceFunc(func() { close(unblock) })
		defer release()
		var retryCalls atomic.Int32
		s.handler = s.withCreateIdempotency(func(w http.ResponseWriter, r *http.Request) {
			e := keyedEntry(r.Context())
			if _, err := s.createRequestFor(r, node, "test", 30, ""); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			switch {
			case e.key == "retry" && e.replaying:
				retryCalls.Add(1)
				<-unblock
				w.WriteHeader(http.StatusCreated)
			case e.key == "completed" || e.key == "new":
				w.WriteHeader(http.StatusCreated)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		})
		request := func(key, body string) int {
			return keyedCreate(t.Context(), s, "/sandboxes", key, body).Code
		}
		post := func(key, body string, want int) {
			t.Helper()
			if got := request(key, body); got != want {
				t.Fatalf("%s: got %d, want %d", key, got, want)
			}
		}
		post("retry", `{}`, http.StatusServiceUnavailable)
		post("completed", `{}`, http.StatusCreated)
		post("bound", `{}`, http.StatusServiceUnavailable)
		post("retry", `{ }`, http.StatusConflict) // Completed entries are evicted first.

		done := make(chan int, 2)
		go func() { done <- request("retry", `{}`) }()
		synctest.Wait()
		post("new", `{}`, http.StatusCreated) // Evict "bound", not the now-active "retry".
		post("retry", `{ }`, http.StatusConflict)
		go func() { done <- request("retry", `{}`) }()
		synctest.Wait()
		if retryCalls.Load() != 1 || len(done) != 0 {
			t.Fatalf("eviction split the active retry: dispatches=%d replies=%d", retryCalls.Load(), len(done))
		}
		release()
		for range 2 {
			if status := <-done; status != http.StatusCreated {
				t.Errorf("retry status: %d", status)
			}
		}
	})
}

func idempotencyRetentionDB(t *testing.T) (*sql.DB, bool) {
	t.Helper()
	cfg := testpg.New(t)
	db, defaultStatementTimeoutInjected := openRetentionDB(t, cfg)
	execRetentionSQL(t, db, `CREATE SCHEMA "`+cfg.Schema+`"`)
	return db, defaultStatementTimeoutInjected
}

func openRetentionDB(t *testing.T, cfg testpg.Config) (*sql.DB, bool) {
	t.Helper()
	conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.DSNFile, store.PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	conn.RuntimeParams["search_path"] = cfg.Schema
	db := stdlib.OpenDB(*conn)
	t.Cleanup(func() { db.Close() })
	return db, defaultStatementTimeoutInjected
}

func execRetentionSQL(t *testing.T, db *sql.DB, sql string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func requireRetentionClaim(t *testing.T, c *idempotencyStore, e *createEntry, token string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if claimed, err := c.claimPostgres(ctx, e, token, time.Minute); err != nil || !claimed {
		t.Fatalf("claim %s: claimed=%t error=%v", e.key, claimed, err)
	}
}

func requireRetentionReap(t *testing.T, ctx context.Context, c *idempotencyStore, limit int, want int64) {
	t.Helper()
	if got, err := c.ReapExpired(ctx, limit); err != nil || got != want {
		t.Fatalf("reap with limit %d: deleted=%d want=%d error=%v", limit, got, want, err)
	}
}

func newRetentionStore(t *testing.T) *idempotencyStore {
	t.Helper()
	db, defaultStatementTimeoutInjected := idempotencyRetentionDB(t)
	c := &idempotencyStore{}
	if err := c.initPostgres(t.Context(), db, defaultStatementTimeoutInjected); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPostgresIdempotencyBoundRetention(t *testing.T) {
	ctx := t.Context()
	db, defaultStatementTimeoutInjected := idempotencyRetentionDB(t)
	c := idempotencyStore{boundTTL: boundIdempotencyRetention(2700)}
	if err := c.initPostgres(ctx, db, defaultStatementTimeoutInjected); err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256([]byte(`{}`))
	owner := createOwner{"node", "birth", "sandbox", "operation"}
	bind := func(e *createEntry) {
		t.Helper()
		e.createOwner = owner
		if err := c.bindPostgres(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	finish := func(e *createEntry, status int) {
		t.Helper()
		e.status = status
		if err := c.finishPostgres(ctx, e, e.claimToken); err != nil {
			t.Fatal(err)
		}
	}
	requireConflict := func(key string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if claimed, err := c.claimPostgres(ctx, &createEntry{key: key}, "wrong", time.Minute); claimed || err != errIdempotencyConflict {
			t.Fatalf("different fingerprint for %s: claimed=%t error=%v", key, claimed, err)
		}
	}
	boundFailure := func(key string) {
		t.Helper()
		e := &createEntry{key: key, fingerprint: fingerprint}
		requireRetentionClaim(t, &c, e, "first")
		bind(e)
		finish(e, http.StatusGatewayTimeout)
	}
	ongoing := &createEntry{key: "ongoing", fingerprint: fingerprint}
	requireRetentionClaim(t, &c, ongoing, "initial")
	// Verify that binding refreshes retention, not just the initial insert.
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET retain_until=now() WHERE key='ongoing'`)
	bind(ongoing)
	finish(ongoing, http.StatusGatewayTimeout)
	var valid bool
	if err := db.QueryRowContext(ctx, `SELECT expires_at <= now() AND retain_until > now() + interval '89 minutes'
		AND retain_until <= now() + interval '90 minutes' FROM cellglen_create_idempotency WHERE key='ongoing'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("binding did not refresh retention or release its claim: valid=%t error=%v", valid, err)
	}
	requireConflict(ongoing.key)
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET retain_until=now()+interval '20 seconds' WHERE key='ongoing'`)
	replay := &createEntry{key: ongoing.key, fingerprint: fingerprint}
	requireRetentionClaim(t, &c, replay, "replay")
	if replay.createOwner != owner {
		t.Fatalf("active retry did not keep owner: %+v", replay.createOwner)
	}
	if err := db.QueryRowContext(ctx, `SELECT expires_at > now()+interval '20 seconds' AND retain_until=expires_at
		FROM cellglen_create_idempotency WHERE key='ongoing'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("late retry was not protected for only its claim lease: valid=%t error=%v", valid, err)
	}
	requireConflict(ongoing.key)

	boundFailure("expired-bound")
	boundFailure("reusable")
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET retain_until=now()-interval '1 second' WHERE key <> 'ongoing'`)
	reused := &createEntry{key: "reusable"}
	requireRetentionClaim(t, &c, reused, "different")
	if reused.createOwner != (createOwner{}) {
		t.Fatalf("new lifetime inherited old identity: %+v", reused.createOwner)
	}

	crashed := &createEntry{key: "crashed-unbound"}
	requireRetentionClaim(t, &c, crashed, "crashed")
	if err := db.QueryRowContext(ctx, `SELECT retain_until > expires_at FROM cellglen_create_idempotency
		WHERE key='crashed-unbound'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("initial claim did not set separate retention: valid=%t error=%v", valid, err)
	}
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET expires_at=now(), retain_until=now() WHERE key='crashed-unbound'`)

	// All three finalization paths leave unrelated expired rows to the reaper.
	finish(reused, http.StatusBadRequest)
	boundFailure("bound-failure")
	completed := &createEntry{key: "completed"}
	requireRetentionClaim(t, &c, completed, "completion")
	finish(completed, http.StatusCreated)
	var expired int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM cellglen_create_idempotency
		WHERE retain_until <= now()`).Scan(&expired); err != nil || expired != 2 {
		t.Fatalf("finalization reaped unrelated rows: expired=%d want=2 error=%v", expired, err)
	}
	requireRetentionReap(t, ctx, &c, 256, 2)
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM cellglen_create_idempotency
		WHERE key IN ('expired-bound', 'crashed-unbound')`).Scan(&expired); err != nil || expired != 0 {
		t.Fatalf("expired claims survived reaping: remaining=%d error=%v", expired, err)
	}
	requireConflict("bound-failure") // An expired lease alone does not make the row reclaimable by another fingerprint.
	// The active replay survived reaping and still owns its claim.
	finish(replay, http.StatusCreated)
	if err := db.QueryRowContext(ctx, `SELECT state='completed' AND retain_until=expires_at
		AND retain_until > now() + interval '9 minutes' AND retain_until <= now() + interval '10 minutes'
		FROM cellglen_create_idempotency WHERE key='ongoing'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("completion did not replace the bound retention with its replay TTL: valid=%t error=%v", valid, err)
	}
}

func TestPostgresIdempotencyReapExpiredSkipsLocked(t *testing.T) {
	c := newRetentionStore(t)
	db := c.pg
	ctx := t.Context()
	execRetentionSQL(t, db, `INSERT INTO cellglen_create_idempotency (key, fingerprint, state, status, expires_at, retain_until)
		SELECT key, ''::bytea, 'pending', 0, now() + interval '1 hour', now() + age
		FROM (VALUES ('expired-1', interval '-4 minutes'), ('expired-2', interval '-3 minutes'),
			('expired-3', interval '-2 minutes'), ('expired-4', interval '-1 minute'),
			('retained', interval '1 hour'), ('no-retention', NULL)) AS fixture(key, age)`)
	execRetentionSQL(t, db, `ANALYZE cellglen_create_idempotency`)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Force the index comparison on a tiny fixture and explain the real DELETE.
	if _, err := tx.ExecContext(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, `EXPLAIN `+reapExpiredIdempotencySQL, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&plan, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "Index Scan using cellglen_create_idempotency_reap_idx") {
		t.Fatalf("reap query did not use the partial retention index:\n%s", plan.String())
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM cellglen_create_idempotency WHERE key='expired-1' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}

	// Concurrent reapers must each delete one unlocked row, while a separate
	// transaction keeps the oldest row locked until both reapers complete.
	type reapResult struct {
		deleted int64
		err     error
	}
	reapCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start, results := make(chan struct{}), make(chan reapResult, 2)
	for range 2 {
		go func() {
			<-start
			deleted, err := c.ReapExpired(reapCtx, 1)
			results <- reapResult{deleted, err}
		}()
	}
	close(start)
	for range 2 {
		if result := <-results; result.err != nil || result.deleted != 1 {
			t.Errorf("concurrent reap: deleted=%d want=1 error=%v", result.deleted, result.err)
		}
	}
	requireKeys := func(want string) {
		t.Helper()
		var keys string
		if err := db.QueryRowContext(ctx, `SELECT string_agg(key, ',' ORDER BY key) FROM cellglen_create_idempotency`).
			Scan(&keys); err != nil || keys != want {
			t.Fatalf("remaining keys: got=%q want=%q error=%v", keys, want, err)
		}
	}
	requireKeys("expired-1,expired-4,no-retention,retained")
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	requireRetentionReap(t, ctx, c, 1, 1)
	requireKeys("expired-4,no-retention,retained")
	requireRetentionReap(t, ctx, c, 1, 1)
	requireKeys("no-retention,retained")
}

func TestPostgresIdempotencyReapTickBoundedDrain(t *testing.T) {
	c := newRetentionStore(t)
	ctx := t.Context()
	execRetentionSQL(t, c.pg, `INSERT INTO cellglen_create_idempotency (key, fingerprint, state, status, expires_at, retain_until)
		SELECT i::text, ''::bytea, 'pending', 0, now(), now()
		FROM generate_series(1, 2050) AS fixture(i);
		CREATE TABLE reap_calls (calls integer NOT NULL);
		INSERT INTO reap_calls VALUES (0);
		CREATE FUNCTION record_reap() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			UPDATE reap_calls SET calls = calls + 1;
			RETURN NULL;
		END;
		$$;
		CREATE TRIGGER record_reap AFTER DELETE ON cellglen_create_idempotency
			FOR EACH STATEMENT EXECUTE FUNCTION record_reap()`)
	requireDrain := func(wantRows, wantCalls int) {
		t.Helper()
		var rows, calls int
		if err := c.pg.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM cellglen_create_idempotency), calls FROM reap_calls`).
			Scan(&rows, &calls); err != nil || rows != wantRows || calls != wantCalls {
			t.Fatalf("drain: remaining=%d want=%d calls=%d want=%d error=%v", rows, wantRows, calls, wantCalls, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if deleted, err := c.ReapExpired(canceled, 256); deleted != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("reap with canceled context: deleted=%d error=%v", deleted, err)
	}
	c.reapTick(canceled)
	requireDrain(2050, 0)
	c.reapTick(ctx)
	requireDrain(2, 8)
	c.reapTick(ctx)
	requireDrain(0, 9) // A short batch ends the tick.
	c.reapTick(ctx)
	requireDrain(0, 10) // An idle tick still checks once.
}

func TestPostgresIdempotencyReapTickRedactsError(t *testing.T) {
	defer slog.SetDefault(slog.Default())
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("sensitive-connection-details"), "postgres operation failed"},
		{fmt.Errorf("sensitive-wrapper: %w", &pgconn.PgError{Code: "22000", Message: "sensitive-message"}), "postgres operation failed (SQLSTATE 22000)"},
	} {
		// Fail at the driver boundary before dialing, even without a test DSN.
		db := stdlib.OpenDB(pgx.ConnConfig{}, stdlib.OptionBeforeConnect(func(context.Context, *pgx.ConnConfig) error {
			return tc.err
		}))
		var logs strings.Builder
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		c := idempotencyStore{pg: db}
		c.reapTick(t.Context())
		db.Close()
		text := logs.String()
		if !strings.Contains(text, "level=WARN") || !strings.Contains(text, `error="`+tc.want+`"`) || strings.Contains(text, "sensitive-") {
			t.Fatalf("unexpected reaper warning: %s", text)
		}
	}
}

func TestPostgresIdempotencyReapTickParentCancellation(t *testing.T) {
	c := newRetentionStore(t)
	db := c.pg
	execRetentionSQL(t, db, `INSERT INTO cellglen_create_idempotency (key, fingerprint, state, status, expires_at, retain_until)
		VALUES ('expired', ''::bytea, 'pending', 0, now(), now())`)
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Row locks would be skipped. A table lock pauses the real SQL until the
	// parent cancels it, which exercises the same cancellation as shutdown.
	if _, err := tx.ExecContext(t.Context(), `LOCK TABLE cellglen_create_idempotency IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.reapTick(ctx)
	}()
	defer func() {
		cancel()
		tx.Rollback()
		<-done
	}()
	poll, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	waitRetentionReapLockState(t, poll, db, done, true)
	cancel()
	select {
	case <-done:
	case <-poll.Done():
		t.Fatal("parent cancellation did not stop the in-flight tick")
	}
	var remaining int
	if err := tx.QueryRowContext(t.Context(), `SELECT count(*) FROM cellglen_create_idempotency`).
		Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("canceled tick: remaining=%d want=1 error=%v", remaining, err)
	}
}

func waitRetentionReapLockState(t *testing.T, poll context.Context, db *sql.DB, done <-chan struct{}, wantWaiting bool) {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := db.QueryRowContext(poll, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE relation = 'cellglen_create_idempotency'::regclass AND NOT granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == wantWaiting {
			return
		}
		select {
		case <-done:
			t.Fatal("tick returned before attempting to reap")
		case <-poll.Done():
			t.Fatalf("reaper lock wait state did not become waiting=%t", wantWaiting)
		case <-ticker.C:
		}
	}
}

func TestPostgresIdempotencyReaperServerClose(t *testing.T) {
	pg := testpg.New(t)
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
	s, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	// Use an independent pool so shutdown cannot release the blocking lock.
	db, _ := openRetentionDB(t, pg)
	execRetentionSQL(t, db, `INSERT INTO cellglen_create_idempotency (key, fingerprint, state, status, expires_at, retain_until)
		VALUES ('expired-1', ''::bytea, 'pending', 0, now(), now()),
			('expired-2', ''::bytea, 'pending', 0, now(), now())`)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `LOCK TABLE cellglen_create_idempotency IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	waitRetentionReapLockState(t, ctx, db, nil, true)

	// One second is below the reaper's two-second tick timeout. Close must
	// cancel the blocked query and join the background work with the lock held.
	shutdown, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-shutdown.Done():
		t.Fatal("server shutdown did not cancel and join the blocked reaper")
	}
	waitRetentionReapLockState(t, shutdown, db, nil, false)
	var remaining int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM cellglen_create_idempotency`).
		Scan(&remaining); err != nil || remaining != 2 {
		t.Fatalf("server shutdown under lock: remaining=%d want=2 error=%v", remaining, err)
	}
}

func TestPostgresIdempotencyRetentionMigratesLegacyRows(t *testing.T) {
	ctx := t.Context()
	db, defaultStatementTimeoutInjected := idempotencyRetentionDB(t)
	execRetentionSQL(t, db, `CREATE TABLE cellglen_create_idempotency (
		key TEXT PRIMARY KEY, fingerprint BYTEA NOT NULL, state TEXT NOT NULL,
		status INT NOT NULL, body BYTEA, trace TEXT NOT NULL DEFAULT '', expires_at TIMESTAMPTZ NOT NULL,
		location TEXT NOT NULL DEFAULT '', owner_node_id TEXT NOT NULL DEFAULT '', owner_incarnation TEXT NOT NULL DEFAULT '',
		sandbox_id TEXT NOT NULL DEFAULT '', operation_id TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX cellglen_create_idempotency_expiry ON cellglen_create_idempotency (expires_at);
	INSERT INTO cellglen_create_idempotency (key, fingerprint, state, status, body, trace, expires_at, owner_node_id, owner_incarnation, sandbox_id, operation_id) VALUES
		('done', decode(repeat('00',32),'hex'), 'completed', 201, convert_to('descriptor','UTF8'), 'response trace', now() + interval '5 minutes', 'node', 'birth', 'done-id', 'done-op'),
		('unbound', decode(repeat('00',32),'hex'), 'pending', 0, NULL, 'old-claim', now() - interval '1 hour', '', '', '', ''),
		('bound', decode(repeat('00',32),'hex'), 'pending', 0, NULL, 'old-claim', now() - interval '1 hour', 'node', 'birth', 'bound-id', 'bound-op'),
		('leased', decode(repeat('00',32),'hex'), 'pending', 0, NULL, 'old-claim', now() + interval '2 hours', 'node', 'birth', 'lease-id', 'lease-op')`)
	var c, peer idempotencyStore
	migrations := make(chan error, 2)
	go func() { migrations <- c.initPostgres(ctx, db, defaultStatementTimeoutInjected) }()
	go func() { migrations <- peer.initPostgres(ctx, db, defaultStatementTimeoutInjected) }()
	if first, second := <-migrations, <-migrations; first != nil || second != nil {
		t.Fatalf("concurrent migration failed: %v; %v", first, second)
	}
	var retained int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM cellglen_create_idempotency WHERE
		(key='bound' AND retain_until BETWEEN now()+interval '59 minutes' AND now()+interval '1 hour')
		OR (key IN ('done','unbound','leased') AND retain_until=expires_at)`).Scan(&retained); err != nil || retained != 4 {
		t.Fatalf("migration retention for legacy rows: matched=%d error=%v", retained, err)
	}
	var removed bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('cellglen_create_idempotency_expiry') IS NULL`).Scan(&removed); err != nil || !removed {
		t.Fatalf("legacy expiry index not removed: removed=%t error=%v", removed, err)
	}
	migrated := &createEntry{key: "done"}
	wait, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if claimed, err := c.claimPostgres(wait, migrated, "replay", time.Minute); claimed || err != nil || migrated.status != 201 ||
		string(migrated.body) != "descriptor" || migrated.trace != "response trace" {
		t.Fatalf("migration lost completed replay: claimed=%t status=%d body=%q trace=%q error=%v", claimed, migrated.status, migrated.body, migrated.trace, err)
	}
	requireRetentionClaim(t, &c, &createEntry{key: "unbound", fingerprint: sha256.Sum256([]byte(`{}`))}, "replaced")
	bound := &createEntry{key: "bound"}
	requireRetentionClaim(t, &peer, bound, "retry")
	if bound.createOwner != (createOwner{"node", "birth", "bound-id", "bound-op"}) {
		t.Fatalf("migration lost existing binding: %+v", bound.createOwner)
	}
	if err := peer.finishPostgres(ctx, bound, "retry"); err != nil {
		t.Fatal(err)
	}
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET retain_until=now() WHERE key='bound'`)
	if err := c.initPostgres(ctx, db, defaultStatementTimeoutInjected); err != nil {
		t.Fatal(err)
	}
	fresh := &createEntry{key: "bound", fingerprint: sha256.Sum256([]byte(`{ }`))}
	requireRetentionClaim(t, &c, fresh, "fresh")
	if fresh.createOwner != (createOwner{}) {
		t.Fatalf("repeated startup renewed expired retention: %+v", fresh.createOwner)
	}
}
