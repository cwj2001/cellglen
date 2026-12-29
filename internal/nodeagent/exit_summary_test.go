package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
)

// Use the same operation-scoped handoff as Firecracker. An ID-only read
// deliberately returns a different run, including after successful teardown.
type exitLogEngine struct {
	*stateEngine
	at          time.Time
	failStart   string
	gatedID     string
	removing    *stampedeStage
	inspections atomic.Int32
}

func (e *exitLogEngine) SandboxLogs(_ context.Context, id string) diagnostics.SandboxLogs {
	e.inspections.Add(1)
	return diagnostics.SandboxLogs{SandboxID: id, SerialAt: e.at, SerialTail: []string{"kernel panic"}}
}

func (e *exitLogEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	if i.ID != e.failStart {
		return e.stateEngine.Provision(ctx, i, s)
	}
	worker.CaptureTerminalLogs(ctx, diagnostics.SandboxLogs{SandboxID: i.ID,
		Exit:     &diagnostics.VMExit{Timestamp: e.at, Reason: "exited", ExitCode: new(42)},
		SerialAt: e.at, SerialTail: []string{"no working init found"}})
	return core.LifecycleResult{}, startupDisposition{clean: true, started: true, stage: "envd health"}
}

func (e *exitLogEngine) Remove(ctx context.Context, i core.Instance) error {
	if i.ID == e.gatedID {
		if err := e.removing.enter(ctx, i.ID); err != nil {
			return err
		}
		return e.stateEngine.Remove(ctx, i)
	}
	worker.CaptureTerminalLogs(ctx, diagnostics.SandboxLogs{SandboxID: i.ID,
		Exit:     &diagnostics.VMExit{Timestamp: e.at, Reason: "stopped"},
		SerialAt: e.at.Add(-time.Second), SerialTail: []string{"ready", "power down"}})
	return e.stateEngine.Remove(ctx, i)
}

func TestExitSummaryCommittedPathsSurviveRestart(t *testing.T) {
	ctx := t.Context()
	h := batchHarness(t, 2, 4)
	failed := h.request()
	at := time.Now().UTC()
	e := &exitLogEngine{stateEngine: h.engine, at: at, failStart: failed.ID}
	h.agent.engine = e
	i, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, h.agent.Remove(ctx, i.ID))
	_, err = h.agent.Create(ctx, failed)
	var disposition *Error
	if !errors.As(err, &disposition) || !disposition.Cleaned {
		t.Fatalf("startup did not settle as cleaned: %v", err)
	}
	oom, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	obs, err := observedOOM(ctx, oom)
	mustOK(t, err)
	h.agent.sweepUnexpectedExits(ctx, &exitProbe{inspect: func(context.Context, core.Instance) (worker.UnexpectedExitObservation, error) {
		return obs, nil
	}}, "")
	if e.inspections.Load() != 0 {
		t.Fatal("terminal projection re-read the engine by sandbox ID")
	}
	// No wait for the optional write: Close must join all accepted work.
	h.stop()
	h.start()
	for _, tc := range []struct {
		id, reason, last string
		at               time.Time
	}{
		{i.ID, "stopped", "power down", at},
		{failed.ID, "exited", "no working init found", at},
		{oom.ID, "oom_killed", "power down", obs.ObservedAt},
	} {
		q := diagnostics.Query{Kind: "logs", SandboxID: tc.id, Limit: 1}
		n, err := h.client.Diagnostics(ctx, q)
		mustOK(t, err)
		got := n.Logs
		if got.State != "removed" || got.Exit == nil || got.Exit.Reason != tc.reason || !got.Exit.Timestamp.Equal(tc.at) ||
			!slices.Equal(got.SerialTail, []string{tc.last}) || got.SerialAt.IsZero() {
			t.Fatalf("%s after reopen: %+v, exit=%+v", tc.reason, got, got.Exit)
		}
		if tc.id == failed.ID && (got.Exit.ExitCode == nil || *got.Exit.ExitCode != 42) {
			t.Fatalf("lost startup exit code: %+v", got.Exit)
		}
		if tc.id == oom.ID && (!got.Exit.OOMKilled || got.Exit.Signal != 0 || got.Exit.ExitCode != nil) {
			t.Fatalf("fabricated OOM wait status: %+v", got.Exit)
		}
	}
	q := diagnostics.Query{Kind: "logs", SandboxID: i.ID, Since: at}
	n, err := h.client.Diagnostics(ctx, q)
	mustOK(t, err)
	if n.Logs.Exit == nil || len(n.Logs.SerialTail) != 0 || !n.Logs.SerialAt.IsZero() {
		t.Fatalf("serial mtime not filtered independently of exit: %+v", n.Logs)
	}
}

func TestCompactExitSummaryBoundsAndRedaction(t *testing.T) {
	now := time.Now().UTC()
	lines := []string{"panic", "fatal"}
	for range 31 {
		lines = append(lines, "kernel panic - not syncing: "+diagnosticCanary)
	}
	lines = append(lines, diagnosticCanary)
	logs := diagnostics.SandboxLogs{Exit: &diagnostics.VMExit{Reason: "signaled", Signal: 9, ExitCode: new(0)}, SerialAt: now, SerialTail: lines}
	s := compactExitSummary(logs, now)
	raw, err := s.marshal()
	mustOK(t, err)
	got, ok := decodeExitSummary(raw)
	if !ok || len(raw) > 4096 || bytes.Contains(raw, []byte(diagnosticCanary)) || got.RecordedAtUnixNano != now.UnixNano() ||
		got.Exit == nil || got.Exit.ExitCode != nil || got.Exit.Signal != 9 || !got.Exit.Timestamp.Equal(now) ||
		len(got.SerialTail) != 32 || got.SerialTail[0] != "kernel panic - not syncing" || got.SerialTail[31] != "[redacted]" {
		t.Fatalf("invalid compact projection: %s", raw)
	}
	logs.SerialAt = time.Time{}
	if len(compactExitSummary(logs, now).SerialTail) != 0 || logs.Exit.ExitCode == nil {
		t.Fatal("persisted an undated tail or mutated the source observation")
	}
	// Exercise the post-encoding bound independently of today's short phrase
	// vocabulary. Each HTML-escaped character takes six JSON bytes.
	for i := range s.SerialTail {
		s.SerialTail[i] = strings.Repeat("<", 64)
	}
	s.SerialTail[31] = "ready"
	raw, err = s.marshal()
	mustOK(t, err)
	var trimmed persistedExitSummary
	mustOK(t, json.Unmarshal(raw, &trimmed))
	if len(raw) > 4096 || len(trimmed.SerialTail) == 0 || len(trimmed.SerialTail) >= 32 || trimmed.SerialTail[len(trimmed.SerialTail)-1] != "ready" || trimmed.Exit == nil {
		t.Fatalf("did not trim oldest lines to serialized limit: bytes=%d tail=%v", len(raw), trimmed.SerialTail)
	}
}

func TestExitSummaryFIFOAndTerminalGuard(t *testing.T) {
	j := newCacheJournal(t)
	ctx := t.Context()
	const base = int64(1700000000000000000)
	// Adjacent nanoseconds cannot be distinguished by float64. Neither the
	// oldest exit timestamp nor the lexically first key is the oldest insert.
	s := persistedExitSummary{Format: 1, RecordedAtUnixNano: base + 2, Exit: &diagnostics.VMExit{Reason: "stopped", Timestamp: time.Unix(1, 0).UTC()}}
	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	for k := range 512 {
		id := fmt.Sprintf("vm-%03d", k)
		item := s
		switch k {
		case 400, 401:
			item.RecordedAtUnixNano = base + 1
			item.Exit = &diagnostics.VMExit{Reason: "stopped", Timestamp: time.Now().UTC()}
		case 500:
			item.SerialAt, item.SerialTail = time.Now().UTC(), []string{diagnosticCanary}
		}
		raw, err := item.marshal()
		mustOK(t, err)
		if k == 501 {
			raw = []byte("not json")
		}
		_, err = tx.Exec(`INSERT INTO bindings VALUES(?,'instance','{}','removed')`, id)
		mustOK(t, err)
		_, err = tx.Exec(`INSERT INTO authority VALUES(?,?)`, exitSummaryKey+id, raw)
		mustOK(t, err)
	}
	_, err = tx.Exec(`INSERT INTO bindings VALUES ('new-a','instance','{}','removed'),('new-b','instance','{}','cancelled'),
		('new-c','instance','{}','removed'),('live','instance','{}','ready'),('snap','snapshot','{}','removed')`)
	mustOK(t, err)
	mustOK(t, tx.Commit())
	empty := compactExitSummary(diagnostics.SandboxLogs{Exit: &diagnostics.VMExit{Reason: "invalid"}}, time.Now())
	mustOK(t, j.writeExitSummary(ctx, "new-a", empty))
	var stored bool
	mustOK(t, j.reader().QueryRow(`SELECT EXISTS(SELECT 1 FROM authority WHERE key='exitSummary:new-a')`).Scan(&stored))
	if stored {
		t.Fatal("empty projection displaced a retained summary")
	}
	for _, id := range []string{"missing", "live", "snap"} {
		mustOK(t, j.writeExitSummary(ctx, id, s))
	}
	var invalid int
	mustOK(t, j.db.QueryRow(`SELECT count(*) FROM authority WHERE key IN ('exitSummary:missing','exitSummary:live','exitSummary:snap')`).Scan(&invalid))
	if invalid != 0 {
		t.Fatal("summary admitted without a terminal instance")
	}
	for idx, id := range []string{"new-a", "new-b", "new-c"} {
		mustOK(t, j.writeExitSummary(ctx, id, s))
		var count, corrupt, tieA, tieB, first int
		mustOK(t, j.db.QueryRow(`SELECT count(*),sum(key IN ('exitSummary:vm-500','exitSummary:vm-501')),
			sum(key='exitSummary:vm-400'),sum(key='exitSummary:vm-401'),sum(key='exitSummary:vm-000')
			FROM authority WHERE key GLOB 'exitSummary:*'`).Scan(&count, &corrupt, &tieA, &tieB, &first))
		if count != 512 || corrupt != max(0, 1-idx) || (tieA == 0) != (idx == 2) || tieB != 1 || first != 1 {
			t.Fatalf("after %s count=%d corrupt=%d oldest ties=%d/%d first=%d", id, count, corrupt, tieA, tieB, first)
		}
	}
}

// Park the real SQLite writer inside a trigger to order competing transactions
// without sleeping or substituting an error for a failed disk allocation.
func blockExitSQL(t *testing.T, j *journal) (<-chan struct{}, func()) {
	t.Helper()
	conn, err := j.db.Conn(t.Context())
	mustOK(t, err)
	defer conn.Close()
	entered, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	mustOK(t, conn.Raw(func(raw any) error {
		return raw.(*sqlite3.SQLiteConn).RegisterFunc("wait_for_exit_test", func() int {
			close(entered)
			<-resume
			return 1
		}, false)
	}))
	return entered, release
}

func waitExitSQL(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for exit transaction")
	}
}

func waitExitWriter(t *testing.T, db *sql.DB, before int64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for db.Stats().WaitCount == before {
		if time.Now().After(deadline) {
			t.Fatal("competing transaction did not reach the sole writer")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestExitSummarySQLiteFullIsolatedFromCustodyFinalize(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, a := t.Context(), h.agent
	j := a.journal
	first, err := a.Create(ctx, h.request())
	mustOK(t, err)
	other, err := a.Create(ctx, h.request())
	mustOK(t, err)
	gate := newStampedeStage()
	unblock := sync.OnceFunc(func() { close(gate.resume) })
	defer unblock()
	a.engine = &exitLogEngine{stateEngine: h.engine, at: time.Now().UTC(), gatedID: other.ID, removing: gate}
	entered, release := blockExitSQL(t, j)
	defer release()
	_, err = j.db.Exec(`CREATE TABLE pressure(b BLOB);
		CREATE TRIGGER full_summary BEFORE INSERT ON authority WHEN NEW.key GLOB 'exitSummary:*'
		BEGIN SELECT wait_for_exit_test(); INSERT INTO pressure VALUES(zeroblob(1048576)); END`)
	mustOK(t, err)
	var pages int
	mustOK(t, j.db.QueryRow("PRAGMA page_count").Scan(&pages))
	mustOK(t, j.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages+8)).Scan(&pages))
	_, err = j.db.Exec(`INSERT INTO pressure VALUES(zeroblob(1048576))`)
	var full sqlite3.Error
	if !errors.As(err, &full) || full.Code != sqlite3.ErrFull {
		t.Fatalf("fixture did not produce real SQLITE_FULL: %v", err)
	}
	remove := func(id string) <-chan error {
		done := make(chan error, 1)
		go func() { done <- a.Remove(ctx, id) }()
		return done
	}
	otherDone := remove(other.ID)
	waitExitSQL(t, gate.entered) // admitted; only the native operation and finalize remain
	firstDone := remove(first.ID)
	waitExitSQL(t, entered)
	select {
	case err := <-firstDone:
		mustOK(t, err)
	case <-time.After(time.Second):
		t.Fatal("synchronous removal waited for optional persistence")
	}
	waits := j.db.Stats().WaitCount
	unblock()
	waitExitWriter(t, j.db, waits) // the other finalize competes with the failing INSERT
	release()
	mustOK(t, <-otherDone)
	var settled, leaked int
	mustOK(t, j.reader().QueryRow(`SELECT count(*) FROM bindings b JOIN operations o ON o.key='remove:'||b.id
		WHERE b.phase='removed' AND o.phase='done' AND NOT EXISTS (SELECT 1 FROM binding_ports p WHERE p.id=b.id)`).Scan(&settled))
	mustOK(t, j.reader().QueryRow(`SELECT count(*) FROM authority WHERE key GLOB 'exitSummary:*'`).Scan(&leaked))
	if settled != 2 || leaked != 0 {
		t.Fatalf("FULL crossed custody boundary: settled=%d summaries=%d", settled, leaked)
	}
}

func TestExitSummaryQueueFullAndSingleDrainDeadline(t *testing.T) {
	j := newCacheJournal(t)
	conn, err := j.db.Conn(t.Context())
	mustOK(t, err)
	defer conn.Close()
	w := newExitSummaryWriter(j)
	finish := sync.OnceFunc(w.close)
	defer finish()
	logs := diagnostics.SandboxLogs{SandboxID: "queued", Exit: &diagnostics.VMExit{Timestamp: time.Now(), Reason: "stopped"}}
	waits := j.db.Stats().WaitCount
	w.enqueue(logs)
	waitExitWriter(t, j.db, waits)
	done := make(chan struct{})
	go func() {
		for range 256 {
			w.enqueue(logs)
		}
		logs.SandboxID = "over-capacity"
		w.enqueue(logs)
		close(done)
	}()
	waitExitSQL(t, done)
	if len(w.queue) != 256 {
		t.Fatalf("blocked writer retained %d queued exits", len(w.queue))
	}
	start := time.Now()
	joined := make(chan struct{})
	go func() { finish(); close(joined) }()
	select {
	case <-joined:
		if time.Since(start) < 1500*time.Millisecond {
			t.Fatal("close abandoned a pending write without allowing the drain")
		}
	case <-time.After(3 * time.Second):
		conn.Close()
		t.Fatal("drain reset the deadline for queued writes")
	}
	for got := range w.queue {
		if got.SandboxID == "over-capacity" {
			t.Fatal("saturated queue replaced an accepted observation")
		}
	}
}
