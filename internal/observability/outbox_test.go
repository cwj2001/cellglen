package observability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func waitForOutbox(t *testing.T, condition func() bool) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	timeout := time.After(5 * time.Second)
	for !condition() {
		select {
		case <-tick.C:
		case <-timeout:
			t.Fatal("timed out waiting for outbox delivery state")
		}
	}
}

func TestDurableOutboxRejectsUnsafePaths(t *testing.T) {
	for _, kind := range []string{
		"directory symlink", "ancestor symlink", "permissive directory", "writable ancestor",
		"database symlink", "database hard link", "database FIFO",
		"wal symlink", "shm symlink", "journal symlink", "wal FIFO", "shm hard link",
	} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "outbox")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(root, "target")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "event-outbox.sqlite")
			var err error
			switch kind {
			case "directory symlink":
				link := filepath.Join(root, "alias")
				err = os.Symlink(dir, link)
				dir = link
			case "ancestor symlink":
				link := filepath.Join(root, "alias")
				err = os.Symlink(root, link)
				dir = filepath.Join(link, "missing", "outbox")
			case "permissive directory":
				err = os.Chmod(dir, 0o750)
			case "writable ancestor":
				err = os.Chmod(root, 0o770)
			case "database symlink":
				err = os.Symlink(target, path)
			case "database hard link":
				err = os.Link(target, path)
			case "database FIFO":
				err = unix.Mkfifo(path, 0o600)
			case "wal symlink", "shm symlink", "journal symlink":
				err = os.Symlink(target, path+"-"+strings.TrimSuffix(kind, " symlink"))
			case "wal FIFO":
				err = unix.Mkfifo(path+"-wal", 0o600)
			case "shm hard link":
				err = os.Link(target, path+"-shm")
			}
			if err != nil {
				t.Fatal(err)
			}
			if b, err := NewDurableOutboxBackend(dir, eventSinkTestBackend{}); err == nil {
				b.Close()
				t.Fatal("opened an unsafe outbox")
			}
			if info, err := os.Stat(target); err != nil || info.Size() != 0 || info.Mode().Perm() != 0o600 {
				t.Fatalf("modified unrelated file: %v, %v", info, err)
			}
			if _, err := os.Stat(filepath.Join(root, "missing")); !os.IsNotExist(err) {
				t.Fatalf("created a directory through a symlink: %v", err)
			}
		})
	}
}

func TestDurableOutboxCloseSettlesAcknowledgedBatch(t *testing.T) {
	for _, acknowledged := range []bool{true, false} {
		t.Run(fmt.Sprintf("ack=%t", acknowledged), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "nested", "outbox")
			started := make(chan struct{})
			b, err := NewDurableOutboxBackend(dir, eventSinkTestBackend{write: func(ctx context.Context, _ []RuntimeEvent) error {
				close(started)
				<-ctx.Done() // Close races with the downstream's final result.
				if acknowledged {
					return nil
				}
				return ctx.Err()
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if err := b.Write(t.Context(), []RuntimeEvent{{EventID: "in-flight"}}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("delivery did not start")
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}

			var delivered []string
			reopened, err := NewDurableOutboxBackend(dir, eventSinkTestBackend{write: func(_ context.Context, events []RuntimeEvent) error {
				for _, ev := range events {
					delivered = append(delivered, ev.EventID)
				}
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if err := reopened.Write(t.Context(), []RuntimeEvent{{EventID: "next"}}); err != nil {
				t.Fatal(err)
			}
			waitForOutbox(t, func() bool { return reopened.depth.Load() == 0 })
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			want := []string{"next"}
			if !acknowledged {
				want = []string{"in-flight", "next"}
			}
			if !slices.Equal(delivered, want) {
				t.Fatalf("delivered after restart: %v, want %v", delivered, want)
			}
		})
	}
}

func TestOutboxReloadDrainsQueuesWithoutOverlappingDelivery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	started, release := make(chan struct{}), make(chan struct{})
	var oldClosed, newClosed atomic.Int32
	var active atomic.Bool
	old := eventSinkTestBackend{
		write: func(ctx context.Context, events []RuntimeEvent) error {
			if len(events) != 2 || events[0].EventID != "first" || events[1].EventID != "second" {
				t.Errorf("old endpoint received unexpected events: %+v", events)
			}
			active.Store(true)
			defer active.Store(false)
			close(started)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				t.Error("retiring the queue canceled an in-flight delivery")
				return ctx.Err()
			case <-time.After(10 * time.Second):
				t.Error("handoff waited for in-flight delivery")
				return context.DeadlineExceeded
			}
		},
		closeFn: func() error {
			if active.Load() {
				t.Error("closed the old backend during Write")
			}
			oldClosed.Add(1)
			return nil
		},
	}
	b, err := NewDurableOutboxBackend(dir, old)
	if err != nil {
		t.Fatal(err)
	}
	first := NewAsyncEventSink(b, AsyncSinkOptions{BatchSize: 2, FlushInterval: time.Hour})
	defer first.Close(t.Context())
	for _, id := range []string{"first", "second", "partial"} {
		if !first.Emit(RuntimeEvent{EventID: id}) {
			t.Fatal("old queue rejected", id)
		}
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first batch never reached the old endpoint")
	}

	var received []string
	replacement := eventSinkTestBackend{
		write: func(_ context.Context, events []RuntimeEvent) error {
			if active.Load() {
				t.Error("two replay workers delivered concurrently")
			}
			for _, ev := range events {
				received = append(received, ev.EventID)
			}
			return nil
		},
		closeFn: func() error { newClosed.Add(1); return nil },
	}
	next, commit, err := PrepareOutboxReload(first, dir, replacement, AsyncSinkOptions{BatchSize: 1, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close(t.Context())
	commit()
	if err := first.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !next.Emit(RuntimeEvent{EventID: "new"}) {
		t.Fatal("replacement rejected a new event")
	}
	// Both the retired queue's partial batch and the new size-one batch
	// must be durable while the single old HTTP request is still in flight.
	waitForOutbox(t, func() bool { return b.depth.Load() == 4 })
	close(release)
	waitForOutbox(t, func() bool { return b.depth.Load() == 0 })
	if err := next.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(received, []string{"partial", "new"}) || oldClosed.Load() != 1 || newClosed.Load() != 1 {
		t.Fatalf("received=%v old closes=%d new closes=%d", received, oldClosed.Load(), newClosed.Load())
	}
}

func TestOutboxReloadRollbackAndReenable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	var original, discarded, closed atomic.Int32
	first, err := NewDurableOutboxBackend(dir, eventSinkTestBackend{write: func(ctx context.Context, _ []RuntimeEvent) error {
		original.Add(1)
		<-ctx.Done()
		return ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	opts := AsyncSinkOptions{BatchSize: 1}
	sink := NewAsyncEventSink(first, opts)
	defer sink.Close(t.Context())
	abort := func(previous *AsyncEventSink) {
		t.Helper()
		candidate, _, err := PrepareOutboxReload(previous, dir, eventSinkTestBackend{
			write:   func(context.Context, []RuntimeEvent) error { discarded.Add(1); return nil },
			closeFn: func() error { closed.Add(1); return nil },
		}, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := candidate.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if !sink.Emit(RuntimeEvent{EventID: "retained"}) {
		t.Fatal("original queue rejected the first event")
	}
	waitForOutbox(t, func() bool { return original.Load() == 1 })
	abort(sink)
	if !sink.Emit(RuntimeEvent{EventID: "after-abort"}) {
		t.Fatal("rollback stopped admission on the original queue")
	}
	waitForOutbox(t, func() bool { return first.depth.Load() == 2 })
	if other, err := NewDurableOutboxBackend(dir, eventSinkTestBackend{write: func(context.Context, []RuntimeEvent) error {
		t.Error("second outbox replayed an in-flight event")
		return nil
	}}); err == nil {
		other.Close()
		t.Fatal("allowed a second owner of the live outbox")
	}
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	// A policy can explicitly disable the sink. A failed attempt to enable
	// it again must not start replay against an unpublished destination.
	abort(nil)
	var replay []string
	next, commit, err := PrepareOutboxReload(nil, dir, eventSinkTestBackend{write: func(_ context.Context, events []RuntimeEvent) error {
		for _, ev := range events {
			replay = append(replay, ev.EventID)
		}
		return nil
	}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close(t.Context())
	commit()
	waitForOutbox(t, func() bool { return next.outbox.depth.Load() == 0 })
	if err := next.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(replay, []string{"retained", "after-abort"}) || discarded.Load() != 0 || closed.Load() != 2 {
		t.Fatalf("replay=%v discarded writes=%d aborted closes=%d", replay, discarded.Load(), closed.Load())
	}
}

func TestDurableOutboxProcessRestart(t *testing.T) {
	const childDir = "CELLGLEN_OUTBOX_TEST_DIR"
	if dir := os.Getenv(childDir); dir != "" {
		// Exit the process with an open WAL, without draining or closing either
		// worker. Only the committed outbox can carry the events across this exit.
		b, err := NewDurableOutboxBackend(dir, NewHTTPBatchBackend(os.Getenv("CELLGLEN_OUTBOX_TEST_URL"), nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		sink := NewAsyncEventSink(b, AsyncSinkOptions{BatchSize: 3, FlushInterval: time.Hour})
		for _, ev := range []RuntimeEvent{
			{Type: EventSandboxCreated, SandboxID: "first"},
			{Type: EventEgressAudit, EventID: "supplied", Egress: &EgressAuditInfo{Host: "example.test"}},
			{Type: EventSandboxDeleted, SandboxID: "last"},
		} {
			if !sink.Emit(ev) {
				t.Fatal("event rejected")
			}
		}
		waitForOutbox(t, func() bool {
			var pending int
			if err := b.db.QueryRow(`SELECT COUNT(*) FROM event_outbox WHERE attempts > 0 AND next_at > 0`).Scan(&pending); err != nil {
				t.Fatal(err)
			}
			return pending == 3
		})
		return
	}

	type request struct {
		Events []RuntimeEvent
		at     time.Time
	}
	var healthy atomic.Bool
	requests := make(chan request, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := request{at: time.Now()}
		if r.Header.Get("X-CellGlen-Outbox-Batch") == "" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("missing outbox batch header or invalid request")
		}
		select {
		case requests <- req:
		default:
			t.Error("unbounded HTTP retries")
		}
		if !healthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "state ?#")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestDurableOutboxProcessRestart$")
	cmd.Env = []string{childDir + "=" + dir, "CELLGLEN_OUTBOX_TEST_URL=" + server.URL, "GORACE=atexit_sleep_ms=0"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("outbox writer process: %v: %s", err, output)
	}
	if len(requests) != 1 {
		t.Fatalf("got %d requests before restart, want one HTTP 500", len(requests))
	}
	first := <-requests
	if events := first.Events; len(events) != 3 || events[0].SandboxID != "first" || events[2].SandboxID != "last" ||
		events[0].EventID == "" || events[2].EventID == "" || events[0].EventID == events[2].EventID || events[1].EventID != "supplied" || events[0].Time.IsZero() {
		t.Fatalf("IDs, order or timestamps lost: %+v", events)
	}
	info, err := os.Stat(filepath.Join(dir, "event-outbox.sqlite"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("outbox permissions: %v, %v", info, err)
	}
	healthy.Store(true)
	b, err := NewDurableOutboxBackend(dir, NewHTTPBatchBackend(server.URL, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var journal string
	var syncMode int
	if err := b.db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		t.Fatalf("journal_mode=%q, error=%v", journal, err)
	}
	if err := b.db.QueryRow("PRAGMA synchronous").Scan(&syncMode); err != nil || syncMode != 1 {
		t.Fatalf("synchronous=%d, error=%v", syncMode, err)
	}
	select {
	case replay := <-requests:
		if replay.at.Sub(first.at) < time.Second-time.Millisecond || !reflect.DeepEqual(first.Events, replay.Events) {
			t.Fatalf("replay changed payload or ignored backoff: first=%+v replay=%+v", first, replay)
		}
	case <-ctx.Done():
		t.Fatal("restart without a new append did not replay the failed batch")
	}
	waitForOutbox(t, func() bool { return b.depth.Load() == 0 })
	var count int
	if err := b.db.QueryRow(`SELECT COUNT(*) FROM event_outbox`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("acknowledged events still queued: %d, %v", count, err)
	}
}

func TestDurableOutboxQuarantinesCorruptRows(t *testing.T) {
	var delivered []RuntimeEvent
	b, err := NewDurableOutboxBackend(filepath.Join(t.TempDir(), "outbox"), eventSinkTestBackend{write: func(_ context.Context, events []RuntimeEvent) error {
		delivered = append(delivered, events...)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// A type error can leave a partially decoded event in the replay slot.
	if _, err := b.db.Exec(`INSERT INTO event_outbox(event_id,payload,created_at) VALUES
		('broken', '{', 0), ('first', '{"eventId":"first"}', 0),
		('partial', '{"reason":"corrupt","oomKilled":123}', 0),
		('null', 'null', 0), ('missing', '{}', 0), ('', '{"eventId":""}', 0),
		('mismatch', '{"eventId":"first"}', 0)`); err != nil {
		t.Fatal(err)
	}
	if err := b.Write(t.Context(), []RuntimeEvent{{EventID: "last"}}); err != nil {
		t.Fatal(err)
	}
	waitForOutbox(t, func() bool { return b.depth.Load() == 0 })
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if b.evicted.Load() != 6 || !reflect.DeepEqual(delivered, []RuntimeEvent{{EventID: "first"}, {EventID: "last"}}) {
		t.Fatalf("evicted=%d delivered=%+v", b.evicted.Load(), delivered)
	}
}

func TestDurableOutboxBackoffAndDeferredRows(t *testing.T) {
	var failed atomic.Bool
	b, err := NewDurableOutboxBackend(filepath.Join(t.TempDir(), "outbox"), eventSinkTestBackend{write: func(_ context.Context, events []RuntimeEvent) error {
		if !failed.Swap(true) {
			return errors.New("offline")
		}
		if len(events) != 1 || events[0].EventID != "fresh" {
			t.Errorf("retried a deferred event on append: %+v", events)
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// Mixed prior attempts must retain independent delays in a single batch.
	for _, attempt := range []int{1, 2, 9, 100} {
		id := strconv.Itoa(attempt)
		payload, err := json.Marshal(RuntimeEvent{EventID: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.db.Exec(`INSERT INTO event_outbox(event_id,payload,created_at,attempts) VALUES(?,?,0,?)`, id, payload, attempt); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().UnixMilli()
	if err := b.Write(t.Context(), []RuntimeEvent{{EventID: "0"}}); err != nil {
		t.Fatal(err)
	}
	waitForOutbox(t, func() bool {
		var deferred int
		if err := b.db.QueryRow(`SELECT COUNT(*) FROM event_outbox WHERE next_at > 0`).Scan(&deferred); err != nil {
			t.Fatal(err)
		}
		return deferred == 5
	})
	after := time.Now().UnixMilli()
	for _, tc := range []struct{ previous, minMS, maxMS int64 }{
		{0, 1000, 1250}, {1, 2000, 2500}, {2, 4000, 5000}, {9, 300000, 300000}, {100, 300000, 300000},
	} {
		var attempts, next int64
		err := b.db.QueryRow(`SELECT attempts,next_at FROM event_outbox WHERE event_id=?`, strconv.FormatInt(tc.previous, 10)).Scan(&attempts, &next)
		if err != nil || attempts != tc.previous+1 || next < before+tc.minMS || next > after+tc.maxMS {
			t.Fatalf("retry after %d failures: attempts=%d delay=%dms err=%v", tc.previous, attempts, next-before, err)
		}
	}
	// The duplicate must not reset the original deadline or replace its data.
	if err := b.Write(t.Context(), []RuntimeEvent{{EventID: "9", SandboxID: "different"}, {EventID: "fresh"}}); err != nil {
		t.Fatal(err)
	}
	waitForOutbox(t, func() bool { return b.depth.Load() == 5 })
	var remaining int
	if err := b.db.QueryRow(`SELECT COUNT(*) FROM event_outbox WHERE next_at > 0 AND event_id <> 'fresh' AND instr(payload, 'different') = 0`).Scan(&remaining); err != nil || remaining != 5 {
		t.Fatalf("ack changed earlier deferred events: count=%d error=%v", remaining, err)
	}
}

func TestDurableOutboxEvictsOldest(t *testing.T) {
	const block = 64 << 10
	for _, tc := range []struct {
		name        string
		rows, width int
		append      []RuntimeEvent
	}{
		{"count", MaxOutboxEvents, 0, []RuntimeEvent{{EventID: "a"}, {EventID: "b"}}},
		// Larger than one block in bytes but not in characters.
		{"bytes", MaxOutboxBytes / block, block, []RuntimeEvent{{EventID: "a", SandboxID: strings.Repeat("界", 24000)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewDurableOutboxBackend(filepath.Join(t.TempDir(), "outbox"), eventSinkTestBackend{write: func(ctx context.Context, _ []RuntimeEvent) error {
				<-ctx.Done()
				return ctx.Err()
			}})
			if err != nil {
				t.Fatal(err)
			}
			sink := NewAsyncEventSink(b, AsyncSinkOptions{})
			defer sink.Close(t.Context())
			var metrics REDMetrics
			metrics.SetEventSink(sink)
			// Fill exactly to the real production limit in a single SQLite statement.
			_, err = b.db.Exec(`WITH RECURSIVE seed(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seed WHERE n < ?)
				INSERT INTO event_outbox(event_id,payload,created_at,next_at)
				SELECT 'old-' || n, CAST(printf('%-*s', ?, printf('{"eventId":"old-%d"}', n)) AS BLOB), 0, ? FROM seed`,
				tc.rows, tc.width, time.Now().Add(time.Hour).UnixMilli())
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Write(t.Context(), tc.append); err != nil {
				t.Fatal(err)
			}
			var count, size, first int
			err = b.db.QueryRow(`SELECT COUNT(*),SUM(LENGTH(payload)),MIN(seq) FROM event_outbox`).Scan(&count, &size, &first)
			if err != nil || count != tc.rows+len(tc.append)-2 || count > MaxOutboxEvents || size > MaxOutboxBytes || first != 3 {
				t.Fatalf("count=%d bytes=%d first=%d error=%v", count, size, first, err)
			}
			text := renderRED(t, &metrics)
			if sampleValue(t, text, "cellglen_event_outbox_depth") != strconv.Itoa(count) || sampleValue(t, text, "cellglen_event_outbox_evicted_total") != "2" {
				t.Fatal("outbox metrics did not reflect committed eviction")
			}
		})
	}
}

func TestDurableOutboxAtomicAppendDuringDelivery(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var delivered []string
	b, err := NewDurableOutboxBackend(filepath.Join(t.TempDir(), "outbox"), eventSinkTestBackend{write: func(ctx context.Context, events []RuntimeEvent) error {
		if len(delivered) == 0 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if len(events) > 128 {
			t.Errorf("oversized delivery: %d", len(events))
		}
		for _, ev := range events {
			delivered = append(delivered, ev.EventID)
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := b.Write(ctx, []RuntimeEvent{{EventID: "rollback"}, {Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}); err == nil {
		t.Fatal("invalid timestamp did not roll back the batch")
	}
	if err := b.Write(ctx, []RuntimeEvent{{EventID: "first"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first delivery never started")
	}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			batch := make([]RuntimeEvent, 100)
			for j := range batch {
				batch[j].EventID = fmt.Sprintf("%d-%d", i, j)
			}
			if err := b.Write(ctx, batch); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := b.depth.Load(); got != 401 {
		t.Fatalf("queue depth during stalled delivery = %d, want 401", got)
	}
	close(release)
	waitForOutbox(t, func() bool { return b.depth.Load() == 0 })
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if len(delivered) != 401 || delivered[0] != "first" {
		t.Fatalf("lost or partially committed batch: %v", delivered)
	}
	for i := range 4 {
		start := slices.Index(delivered, fmt.Sprintf("%d-0", i))
		for j := range 100 {
			if start < 1 || start+j >= len(delivered) || delivered[start+j] != fmt.Sprintf("%d-%d", i, j) {
				t.Fatalf("delivery interleaved or reordered batch %d at offset %d", i, j)
			}
		}
	}
}
