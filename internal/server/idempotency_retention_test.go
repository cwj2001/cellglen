package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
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
	conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.DSNFile, store.PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	conn.RuntimeParams["search_path"] = cfg.Schema
	db := stdlib.OpenDB(*conn)
	t.Cleanup(func() { db.Close() })
	execRetentionSQL(t, db, `CREATE SCHEMA "`+cfg.Schema+`"`)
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

func TestPostgresIdempotencyBoundRetentionAndLeftEdgeIndexReap(t *testing.T) {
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
	for i := range 100 {
		boundFailure(fmt.Sprintf("stale-%03d", i))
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

	boundFailure("reusable")
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET retain_until=now()-interval '1 second' WHERE key <> 'ongoing'`)
	reused := &createEntry{key: "reusable"}
	requireRetentionClaim(t, &c, reused, "different")
	if reused.createOwner != (createOwner{}) {
		t.Fatalf("new lifetime inherited old identity: %+v", reused.createOwner)
	}

	// Force the indexed-plan comparison on the small fixture and lock the
	// oldest expired row so the first finalization must skip it without waiting.
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET retain_until=now()-interval '2 seconds' WHERE key='stale-000'`)
	execRetentionSQL(t, db, `ANALYZE cellglen_create_idempotency`)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, `EXPLAIN `+reapCreateIdempotency+` SELECT 1`, "current")
	if err != nil {
		t.Fatal(err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		fmt.Fprintln(&plan, line)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "Index Scan using cellglen_create_idempotency_reap_idx") {
		t.Fatalf("reap query did not use the partial expiry index:\n%s", plan.String())
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM cellglen_create_idempotency WHERE key='stale-000' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	countStale := func(want int) {
		t.Helper()
		var got int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM cellglen_create_idempotency WHERE key LIKE 'stale-%'`).Scan(&got); err != nil || got != want {
			t.Fatalf("stale rows after reap: got=%d want=%d error=%v", got, want, err)
		}
	}
	finish(reused, http.StatusBadRequest) // Unbound failure.
	countStale(68)
	var locked bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM cellglen_create_idempotency WHERE key='stale-000')`).Scan(&locked); err != nil || !locked {
		t.Fatalf("locked stale row did not survive reaping: %t %v", locked, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	boundFailure("bound-failure")
	countStale(36)
	completed := &createEntry{key: "completed"}
	requireRetentionClaim(t, &c, completed, "completion")
	finish(completed, http.StatusCreated)
	countStale(4)
	crashed := &createEntry{key: "crashed-unbound"}
	requireRetentionClaim(t, &c, crashed, "crashed")
	if err := db.QueryRowContext(ctx, `SELECT retain_until > expires_at FROM cellglen_create_idempotency
		WHERE key='crashed-unbound'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("initial claim did not set separate retention: valid=%t error=%v", valid, err)
	}
	execRetentionSQL(t, db, `UPDATE cellglen_create_idempotency SET expires_at=now(), retain_until=now() WHERE key='crashed-unbound'`)
	unbound := &createEntry{key: "unbound"}
	requireRetentionClaim(t, &c, unbound, "failure")
	finish(unbound, http.StatusBadRequest)
	countStale(0)
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM cellglen_create_idempotency WHERE key='crashed-unbound')`).Scan(&valid); err != nil || valid {
		t.Fatalf("expired unbound claim was not reaped: retained=%t error=%v", valid, err)
	}
	// The replay survived unrelated finalizers and still owns its claim.
	finish(replay, http.StatusCreated)
	if err := db.QueryRowContext(ctx, `SELECT state='completed' AND retain_until=expires_at
		AND retain_until > now() + interval '9 minutes' AND retain_until <= now() + interval '10 minutes'
		FROM cellglen_create_idempotency WHERE key='ongoing'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("completion did not replace the bound retention with its replay TTL: valid=%t error=%v", valid, err)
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
