package server

import (
	"bytes"
	"database/sql"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5/stdlib"
)

func openClusterEventTestDB(t *testing.T, cfg testpg.Config) (*sql.DB, bool) {
	t.Helper()
	conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.DSNFile, store.PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	// The constructor must qualify tables even on an unscoped pool.
	db := stdlib.OpenDB(*conn)
	t.Cleanup(func() { _ = db.Close() })
	return db, defaultStatementTimeoutInjected
}

func openClusterEventTestStore(t *testing.T, cfg testpg.Config) *PostgresClusterEventStore {
	t.Helper()
	db, defaultStatementTimeoutInjected := openClusterEventTestDB(t, cfg)
	events, err := NewPostgresClusterEventStore(t.Context(), db, cfg.Schema, defaultStatementTimeoutInjected)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func execClusterEventTestSQL(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestClusterEventStoreRingConcurrent(t *testing.T) {
	ring := observability.NewClusterEventLog(64)
	testClusterEventConcurrentHistory(t, ring, ring)
}

func TestPostgresClusterEventStoreConcurrentReplicas(t *testing.T) {
	cfg := testpg.New(t)
	aDB, injectedA := openClusterEventTestDB(t, cfg)
	bDB, injectedB := openClusterEventTestDB(t, cfg)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var a, b *PostgresClusterEventStore
	var aErr, bErr error
	wg.Go(func() {
		<-start
		a, aErr = NewPostgresClusterEventStore(t.Context(), aDB, cfg.Schema, injectedA)
	})
	wg.Go(func() {
		<-start
		b, bErr = NewPostgresClusterEventStore(t.Context(), bDB, cfg.Schema, injectedB)
	})
	close(start)
	wg.Wait()
	if aErr != nil || bErr != nil {
		t.Fatalf("concurrent initialization failed: %v; %v", aErr, bErr)
	}
	testClusterEventConcurrentHistory(t, a, b)
}

func testClusterEventConcurrentHistory(t *testing.T, a, b observability.ClusterEventStore) {
	t.Helper()
	const perReplica = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, replica := range []observability.ClusterEventStore{a, b} {
		node := []string{"node-a", "node-b"}[i]
		wg.Go(func() {
			<-start
			for range perReplica {
				if event := replica.Append(observability.ClusterOpEvent{Kind: observability.EventNodeRegistered, NodeID: node}); event.ID == 0 || event.Time.IsZero() || event.Time.Location() != time.UTC {
					t.Errorf("%s did not get an assigned event with UTC time: %+v", node, event)
				}
			}
		})
		wg.Go(func() {
			<-start
			var cursor uint64
			for range perReplica {
				page := replica.ListPage(3, cursor, "")
				for j, event := range page.Events {
					if want := cursor + uint64(j) + 1; event.ID != want {
						t.Errorf("%s exposed event %d before %d", node, event.ID, want)
						return
					}
				}
				if want := cursor + uint64(len(page.Events)); page.NextSinceID != want || page.Truncated {
					t.Errorf("%s lost concurrent history: %+v", node, page)
					return
				}
				cursor = page.NextSinceID
			}
		})
	}
	close(start)
	wg.Wait()
	for _, replica := range []observability.ClusterEventStore{a, b} {
		page := replica.ListPage(math.MaxInt, 0, "")
		if len(page.Events) != 2*perReplica || page.NextSinceID != 2*perReplica || page.HasMore || page.Truncated {
			t.Fatalf("replica lost committed history: count=%d next=%d more=%v truncated=%v", len(page.Events), page.NextSinceID, page.HasMore, page.Truncated)
		}
		for i, event := range page.Events {
			if event.ID != uint64(i+1) {
				t.Fatalf("committed history has an ID gap: index=%d id=%d", i, event.ID)
			}
		}
		if got := len(replica.List(0, 0, "node-a")); got != perReplica {
			t.Errorf("replica retained %d events for node-a, want %d", got, perReplica)
		}
		if got := replica.Len(); got != 2*perReplica {
			t.Errorf("replica retained %d total events, want %d", got, 2*perReplica)
		}
	}
}

func TestPostgresClusterEventStoreHTTPPagination(t *testing.T) {
	cfg := testpg.New(t)
	a := openClusterEventTestStore(t, cfg)
	ring := observability.NewClusterEventLog(16)
	msg := strings.Repeat("x", 4095)
	stamp := time.Date(2026, 1, 1, 12, 0, 0, 123456000, time.UTC)
	appendBoth := func(replica observability.ClusterEventStore, i int, node string) {
		t.Helper()
		ev := observability.ClusterOpEvent{
			ID: 999, Time: stamp.Add(time.Duration(i) * time.Second), Kind: observability.EventNodeRegistered,
			NodeID: node, SandboxID: "sandbox-a", Reason: "test", Message: msg + "界suffix",
		}
		want := ring.Append(ev)
		ev.Time = ev.Time.In(time.FixedZone("test", 3600))
		if got := replica.Append(ev); got != want || got.Message != msg {
			t.Fatalf("append did not preserve ring semantics: got ID=%d time=%v message bytes=%d; want ID=%d time=%v bytes=%d", got.ID, got.Time, len(got.Message), want.ID, want.Time, len(msg))
		}
	}
	appendBoth(a, 0, "node-a")
	// Initializing a new replica after writes must not reset its cursor.
	b := openClusterEventTestStore(t, cfg)
	appendBoth(b, 1, "node-b")
	appendBoth(a, 2, "node-a")
	appendBoth(b, 3, "")
	appendBoth(a, 4, "node-b")

	mount := func(events observability.ClusterEventStore) http.Handler {
		c := day2TestCluster{}
		cfg := c.config(t, nil, nil)
		cfg.Events = events
		return day2Mount(t, cfg)
	}
	wantMux := mount(ring)
	replicas := []http.Handler{mount(a), mount(b)}
	for _, query := range []string{
		"?limit=2", "?limit=2&after=2", "?limit=2&after=4",
		"?node=node-a&limit=1", "?node=node-a&limit=1&after=1", "?node=node-b&after=2",
		"?node=node-missing&after=3", "?after=9223372036854775808", "?after=18446744073709551615",
	} {
		path := "/v2/cluster/events" + query
		want := day2Request(wantMux, http.MethodGet, path, "", day2TestKey)
		for n, mux := range replicas {
			got := day2Request(mux, http.MethodGet, path, "", day2TestKey)
			if got.Code != http.StatusOK || got.Code != want.Code || !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) {
				t.Errorf("replica %d %s: status=%d body bytes=%d; expected identical ring response (status=%d bytes=%d)", n, query, got.Code, got.Body.Len(), want.Code, want.Body.Len())
			}
		}
	}
}

func TestPostgresClusterEventStoreReaping(t *testing.T) {
	cfg := testpg.New(t)
	a, b := openClusterEventTestStore(t, cfg), openClusterEventTestStore(t, cfg)
	aDB := a.db
	table := `"` + cfg.Schema + `".cellglen_cluster_events`
	seq := table + `_seq`
	// Seed the retained range in bulk, then exercise eviction through Append.
	execClusterEventTestSQL(t, aDB, `INSERT INTO `+table+` (id, ts, kind, node_id)
		SELECT id, clock_timestamp(), 'seed', 'node-a' FROM generate_series(1, $1::bigint) AS seed(id)`, MaxPGClusterEvents)
	execClusterEventTestSQL(t, aDB, `UPDATE `+seq+` SET last_id = $1 WHERE singleton = 1`, MaxPGClusterEvents)
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Go(func() {
		<-start
		for range 12 {
			page := b.ListPage(1, 0, "")
			if len(page.Events) != 1 || !page.HasMore || page.Truncated != (page.NextSinceID > 1) || page.NextSinceID != page.Events[0].ID {
				t.Errorf("watermark disagrees with concurrently reaped page: %+v", page)
				return
			}
		}
	})
	close(start)
	const last = MaxPGClusterEvents + 1
	appended := a.Append(observability.ClusterOpEvent{Kind: observability.EventNodeRegistered, NodeID: "node-b"})
	wg.Wait()
	if appended.ID != last || b.Len() != MaxPGClusterEvents {
		t.Fatalf("did not reap to the retention limit: id=%d count=%d", appended.ID, b.Len())
	}
	for _, tc := range []struct {
		since, next     uint64
		node            string
		more, truncated bool
	}{
		{0, 2, "", true, true},
		{1, 2, "node-a", true, false},
		{0, last, "node-b", false, true},
	} {
		page := b.ListPage(1, tc.since, tc.node)
		if len(page.Events) != 1 || page.Events[0].ID != tc.next || page.NextSinceID != tc.next || page.HasMore != tc.more || page.Truncated != tc.truncated {
			t.Errorf("retained page after %d for %q: %+v", tc.since, tc.node, page)
		}
	}

	execClusterEventTestSQL(t, aDB, `TRUNCATE `+table)
	for _, sinceID := range []uint64{0, last - 1, last, math.MaxUint64} {
		page := b.ListPage(1, sinceID, "node-a")
		if len(page.Events) != 0 || page.NextSinceID != sinceID || page.HasMore || page.Truncated != (sinceID < last) {
			t.Errorf("empty page lost its watermark after %d: %+v", sinceID, page)
		}
	}
	if ev := b.Append(observability.ClusterOpEvent{Kind: observability.EventNodeRegistered}); ev.ID != last+1 {
		t.Fatalf("reaping all rows reset the sequence: id=%d", ev.ID)
	}
	if page := a.ListPage(1, last, ""); len(page.Events) != 1 || page.NextSinceID != last+1 || page.Truncated || page.HasMore {
		t.Fatalf("resume from the empty watermark failed: %+v", page)
	}
}

func TestPostgresClusterEventStoreRollbackAndUnavailable(t *testing.T) {
	cfg := testpg.New(t)
	a, b := openClusterEventTestStore(t, cfg), openClusterEventTestStore(t, cfg)
	aDB := a.db
	table := `"` + cfg.Schema + `".cellglen_cluster_events`
	execClusterEventTestSQL(t, aDB, `ALTER TABLE `+table+` ADD CHECK (kind <> 'rejected')`)
	ev := observability.ClusterOpEvent{Kind: observability.EventNodeRegistered}
	if got := a.Append(ev); got.ID != 1 {
		t.Fatalf("first append returned id=%d", got.ID)
	}
	if got := a.Append(observability.ClusterOpEvent{ID: 42, Kind: "rejected"}); got.ID != 0 {
		t.Fatalf("rolled-back append returned id=%d", got.ID)
	}
	if got := b.Append(ev); got.ID != 2 {
		t.Fatalf("another replica did not reuse the rolled-back ID: id=%d", got.ID)
	}
	if page := a.ListPage(2, 0, ""); len(page.Events) != 2 || page.Events[0].ID != 1 || page.Events[1].ID != 2 || page.HasMore || page.Truncated {
		t.Fatalf("rollback left an event or an ID gap: %+v", page)
	}

	// Fail the page query without failing its watermark query. The response
	// must not report history loss based on only the first half of the read.
	execClusterEventTestSQL(t, aDB, `DELETE FROM `+table+` WHERE id = 1`)
	execClusterEventTestSQL(t, aDB, `ALTER TABLE `+table+` RENAME COLUMN message TO saved_message`)
	if page := a.ListPage(1, 0, ""); len(page.Events) != 0 || page.NextSinceID != 0 || page.HasMore || page.Truncated {
		t.Fatalf("failed page query exposed partial data: %+v", page)
	}
	if got := a.List(1, 0, ""); len(got) != 0 {
		t.Fatalf("failed list query exposed events: %+v", got)
	}
	t.Run("HTTP page query failure", func(t *testing.T) {
		c := day2TestCluster{}
		ops := c.config(t, nil, nil)
		ops.Events = a
		w := day2Request(day2Mount(t, ops), http.MethodGet, "/v2/cluster/events?limit=1", "", day2TestKey)
		body := w.Body.String()
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" ||
			!strings.Contains(body, "cluster events unavailable") || strings.Contains(body, "does not exist") {
			t.Fatalf("query failure: status=%d headers=%v body=%s", w.Code, w.Header(), body)
		}
	})
	execClusterEventTestSQL(t, aDB, `ALTER TABLE `+table+` RENAME COLUMN saved_message TO message`)
	if page := a.ListPage(1, 0, ""); len(page.Events) != 1 || page.NextSinceID != 2 || page.HasMore || !page.Truncated {
		t.Fatalf("replica did not recover after a transient read error: %+v", page)
	}

	if err := aDB.Close(); err != nil {
		t.Fatal(err)
	}
	if got := a.Append(ev); got.ID != 0 || a.Len() != 0 || len(a.List(1, 2, "")) != 0 {
		t.Fatalf("unavailable pool exposed local fallback state: %+v", got)
	}
	if page := a.ListPage(1, 2, ""); len(page.Events) != 0 || page.NextSinceID != 2 || page.HasMore || page.Truncated {
		t.Fatalf("unavailable pool advanced the caller's cursor: %+v", page)
	}
	if got := b.Append(ev); got.ID != 3 {
		t.Fatalf("unavailable replica changed shared history: id=%d", got.ID)
	}
}

func TestPostgresClusterEventStorePoolDeadline(t *testing.T) {
	t.Parallel()
	cfg := testpg.New(t)
	events := openClusterEventTestStore(t, cfg)
	db := events.db
	db.SetMaxOpenConns(1)
	held, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	// Hold the only connection longer than the internal deadline. Even a
	// saturated policy pool must not block control operations indefinitely.
	release := time.AfterFunc(10*time.Second, func() { _ = held.Close() })
	defer release.Stop()
	start := time.Now()
	var wg sync.WaitGroup
	wg.Go(func() {
		if ev := events.Append(observability.ClusterOpEvent{Kind: observability.EventNodeRegistered}); ev.ID != 0 {
			t.Errorf("unavailable append claimed ID %d", ev.ID)
		}
	})
	wg.Go(func() {
		if page := events.ListPage(1, 7, ""); page.NextSinceID != 7 || page.HasMore || page.Truncated {
			t.Errorf("unavailable page changed cursor: %+v", page)
		}
	})
	wg.Go(func() { events.List(1, 0, "") })
	wg.Go(func() { events.Len() })
	wg.Wait()
	if elapsed := time.Since(start); elapsed < 5*time.Second || elapsed > 8*time.Second {
		t.Fatalf("pool wait = %s, expected a five-second deadline", elapsed)
	}
}

func TestPostgresClusterEventStoreOversizedCursor(t *testing.T) {
	// Out-of-range cursors cannot match a PostgreSQL BIGINT, even when the
	// sequence is at its maximum. They should not touch the database.
	var events PostgresClusterEventStore
	for _, sinceID := range []uint64{math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		if page := events.ListPage(1, sinceID, "node-a"); len(page.Events) != 0 || page.NextSinceID != sinceID || page.HasMore || page.Truncated {
			t.Errorf("out-of-range page changed cursor %d: %+v", sinceID, page)
		}
		if got := events.List(1, sinceID, "node-a"); len(got) != 0 {
			t.Errorf("out-of-range list returned events: %+v", got)
		}
	}
}
