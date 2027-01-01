package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/mattn/go-sqlite3"
)

func TestExitSummaryPruneWhileWriteQueued(t *testing.T) {
	j := newCacheJournal(t)
	ctx := t.Context()
	now := time.Now().UTC()
	a := &Agent{journal: j, cfg: Config{StateDir: t.TempDir()}, terminalRetention: time.Minute}
	setWallTime(a, now)
	_, err := j.db.Exec(`INSERT INTO bindings VALUES('gone','instance','{}','removed'),('live','instance','{}','ready');
		INSERT INTO authority VALUES('exitSummary:gone','{}'),('exitSummary:missing','{}'),('exitSummary:live','{}'),('unexpectedExit:gone','{}'),
			('terminalFailure:gone','{}'),('terminalFailure:missing','{}'),('terminalFailure:live','{}')`)
	mustOK(t, err)
	if n := a.pruneTerminalEntities(); n != 0 {
		t.Fatalf("GC skipped retention: %d", n)
	}
	var count int
	mustOK(t, j.db.QueryRow(`SELECT count(*) FROM authority WHERE key GLOB 'exitSummary:*'`).Scan(&count))
	if count != 1 {
		t.Fatalf("orphan sweep left %d summaries", count)
	}
	mustOK(t, j.db.QueryRow(`SELECT count(*) FROM authority WHERE key GLOB 'terminalFailure:*'`).Scan(&count))
	if count != 1 {
		t.Fatalf("orphan sweep left %d terminal failures", count)
	}
	// Abort one deletion to prove the summary and other authority were not
	// independently retired ahead of the binding commit.
	setWallTime(a, now.Add(2*time.Minute))
	// This is not the first page of the next scan. The orphan sweep must
	// not conceal a missing per-binding DELETE or a failed insertion guard.
	a.terminalCursor = "first"
	_, err = j.db.Exec(`CREATE TRIGGER reject_prune BEFORE DELETE ON bindings BEGIN SELECT RAISE(ABORT,'blocked'); END`)
	mustOK(t, err)
	if n := a.pruneTerminalEntities(); n != 0 {
		t.Fatalf("reported aborted prune: %d", n)
	}
	mustOK(t, j.db.QueryRow(`SELECT count(*) FROM authority WHERE key IN ('exitSummary:gone','unexpectedExit:gone','terminalFailure:gone')`).Scan(&count))
	if count != 3 {
		t.Fatal("rollback lost retained terminal evidence")
	}
	a.terminalCursor = "first"
	entered, release := blockExitSQL(t, j)
	defer release()
	_, err = j.db.Exec(`DROP TRIGGER reject_prune;
		CREATE TRIGGER pause_prune BEFORE DELETE ON bindings BEGIN SELECT wait_for_exit_test(); END`)
	mustOK(t, err)
	pruned := make(chan int, 1)
	go func() { pruned <- a.pruneTerminalEntities() }()
	waitExitSQL(t, entered)
	waits := j.db.Stats().WaitCount
	late := make(chan error, 1)
	go func() {
		late <- j.writeExitSummary(ctx, "gone", persistedExitSummary{Format: 1, RecordedAtUnixNano: now.UnixNano(),
			Exit: &diagnostics.VMExit{Reason: "stopped", Timestamp: now}})
	}()
	waitExitWriter(t, j.db, waits)
	release()
	if n := <-pruned; n != 1 {
		t.Fatalf("pruned %d bindings", n)
	}
	mustOK(t, <-late)
	mustOK(t, j.reader().QueryRow(`SELECT (SELECT count(*) FROM bindings WHERE id='gone') +
		(SELECT count(*) FROM authority WHERE key GLOB 'exitSummary:*' OR key GLOB 'terminalFailure:*' OR key='unexpectedExit:gone')`).Scan(&count))
	if count != 0 {
		t.Fatal("delayed summary resurrected pruned authority")
	}
}

func TestExitSummaryBusyDropsWithoutChangingCustodyTimeout(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, j := t.Context(), h.agent.journal
	i, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, h.agent.Remove(ctx, i.ID))
	other, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite")+"?_txlock=immediate")
	mustOK(t, err)
	defer other.Close()
	tx, err := other.BeginTx(ctx, nil)
	mustOK(t, err)
	defer tx.Rollback()
	now := time.Now().UTC()
	started := time.Now()
	err = j.writeExitSummary(ctx, i.ID, persistedExitSummary{Format: 1, RecordedAtUnixNano: now.UnixNano(),
		Exit: &diagnostics.VMExit{Reason: "stopped", Timestamp: now}})
	var busy sqlite3.Error
	if !errors.As(err, &busy) || busy.Code != sqlite3.ErrBusy || time.Since(started) > time.Second {
		t.Fatalf("optional write did not promptly yield a busy journal: %v", err)
	}
	mustOK(t, tx.Rollback())
	var timeout int
	mustOK(t, j.db.QueryRow("PRAGMA busy_timeout").Scan(&timeout))
	if timeout != 10000 {
		t.Fatalf("optional write left custody busy_timeout=%d", timeout)
	}
}

type inspectingLogEngine struct {
	*stateEngine
	gate *stampedeStage
	ring diagnostics.SandboxLogs
}

func (e *inspectingLogEngine) SandboxLogs(ctx context.Context, id string) diagnostics.SandboxLogs {
	_ = e.gate.enter(ctx, id)
	return diagnostics.SandboxLogs{SandboxID: id}
}

func (e *inspectingLogEngine) TerminalSandboxLogs(id string) diagnostics.SandboxLogs {
	_ = e.gate.enter(context.Background(), id)
	return e.ring
}

func TestSandboxLogsReleasesWALSnapshotBeforeInspection(t *testing.T) {
	for _, phase := range []string{"ready", "hibernated", "removed", "cancelled"} {
		t.Run(phase, func(t *testing.T) {
			h := batchHarness(t, 2, 4)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			a, j := h.agent, h.agent.journal
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			now := time.Now().UTC()
			s := persistedExitSummary{Format: 1, RecordedAtUnixNano: now.UnixNano(), SerialAt: now,
				Exit: &diagnostics.VMExit{Reason: "oom_killed", Timestamp: now, OOMKilled: true}, SerialTail: []string{"oom-kill"}}
			raw, err := s.marshal()
			mustOK(t, err)
			_, err = j.db.Exec(`UPDATE bindings SET phase=? WHERE id=?; INSERT INTO authority VALUES(?,?)`, phase, i.ID, exitSummaryKey+i.ID, raw)
			mustOK(t, err)
			gate := newStampedeStage()
			resume := sync.OnceFunc(func() { close(gate.resume) })
			defer resume()
			e := &inspectingLogEngine{stateEngine: h.engine, gate: gate, ring: diagnostics.SandboxLogs{SandboxID: i.ID}}
			a.engine = e
			q := diagnostics.Query{Kind: "logs", SandboxID: i.ID}
			stale := i.Owner
			stale.Generation++
			if got := a.diagnosticCommand(ctx, command{Operation: "diagnostics", Diagnostic: &q}, &stale); got.Code != "owner_mismatch" || got.Diagnostic != nil {
				t.Fatalf("logs bypassed generation fence: %+v", got)
			}
			j.reader().SetMaxOpenConns(1)
			writer, err := j.db.Conn(ctx)
			mustOK(t, err)
			defer writer.Close()
			// Leave a newer, uncommitted deletion on the occupied writer.
			// A WAL snapshot must still see the original terminal summary.
			_, err = writer.ExecContext(ctx, `BEGIN IMMEDIATE; DELETE FROM authority WHERE key=?`, exitSummaryKey+i.ID)
			mustOK(t, err)
			defer writer.ExecContext(context.Background(), "ROLLBACK")
			result := make(chan response, 1)
			go func() {
				result <- a.diagnosticCommand(ctx, command{Operation: "diagnostics", Diagnostic: &q}, &i.Owner)
			}()
			waitExitSQL(t, gate.entered)
			probe, stop := context.WithTimeout(ctx, time.Second)
			defer stop()
			reader, err := j.reader().Conn(probe)
			mustOK(t, err)
			_, err = reader.ExecContext(probe, "BEGIN DEFERRED; ROLLBACK")
			mustOK(t, err)
			mustOK(t, reader.Close())
			_, err = writer.ExecContext(ctx, "COMMIT")
			mustOK(t, err)
			mustOK(t, writer.Close())
			resume()
			out := <-result
			if out.Diagnostic == nil || !ValidateDiagnosticResult(q, *out.Diagnostic) {
				t.Fatalf("invalid logs response: %+v", out)
			}
			got := out.Diagnostic.Logs
			if bindingTerminal(phase) {
				if got.Exit == nil || !got.Exit.OOMKilled || !slices.Equal(got.SerialTail, []string{"oom-kill"}) {
					t.Fatalf("terminal result lost snapshot: %+v", got)
				}
			} else if got.Exit != nil || len(got.SerialTail) != 0 {
				t.Fatalf("live run inherited persisted evidence: %+v", got)
			}
		})
	}
}

func TestSandboxLogsCorruptSummaryAndRingPrecedence(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, j := t.Context(), h.agent.journal
	i, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, h.agent.Remove(ctx, i.ID))
	now := time.Now().UTC()
	s := persistedExitSummary{Format: 1, RecordedAtUnixNano: now.UnixNano(), SerialAt: now,
		Exit: &diagnostics.VMExit{Reason: "stopped", Timestamp: now}, SerialTail: []string{"ready"}}
	put := func(raw []byte) {
		t.Helper()
		_, err := j.db.Exec(`INSERT OR REPLACE INTO authority VALUES(?,?)`, exitSummaryKey+i.ID, raw)
		mustOK(t, err)
	}
	q := diagnostics.Query{Kind: "logs", SandboxID: i.ID, Limit: 1}
	for _, name := range []string{"invalid-json", "oversize", "version", "zero-age", "exit", "phrase-before-limit", "count", "undated", "exit-zone", "serial-zone"} {
		t.Run(name, func(t *testing.T) {
			bad := s
			switch name {
			case "version":
				bad.Format++
			case "zero-age":
				bad.RecordedAtUnixNano = 0
			case "exit":
				bad.Exit = &diagnostics.VMExit{Reason: "signaled", Signal: 0, Timestamp: now}
			case "phrase-before-limit":
				bad.SerialTail = []string{"kernel panic " + diagnosticCanary, "ready"}
			case "count":
				bad.SerialTail = strings.Fields(strings.Repeat("ready ", 33))
			case "undated":
				bad.SerialAt = time.Time{}
			}
			raw, err := json.Marshal(bad)
			mustOK(t, err)
			if name == "exit-zone" || name == "serial-zone" {
				field := "timestamp"
				if name == "serial-zone" {
					field = "serialAt"
				}
				stamp := `"` + field + `":"` + now.Format(time.RFC3339Nano)
				raw = []byte(strings.Replace(string(raw), stamp, strings.TrimSuffix(stamp, "Z")+"+24:00", 1))
			}
			if name == "invalid-json" {
				raw = raw[:len(raw)-1]
			} else if name == "oversize" {
				raw = append(raw, strings.Repeat(" ", 4097-len(raw))...)
			}
			put(raw)
			n, err := h.client.Diagnostics(ctx, q)
			mustOK(t, err)
			if n.Logs.State != "removed" || n.Logs.Exit != nil || !n.Logs.SerialAt.IsZero() || len(n.Logs.SerialTail) != 0 {
				t.Fatalf("corrupt summary exported evidence: %+v", n.Logs)
			}
		})
	}
	raw, err := s.marshal()
	mustOK(t, err)
	put(raw)
	gate := newStampedeStage()
	close(gate.resume)
	h.agent.engine = &inspectingLogEngine{stateEngine: h.engine, gate: gate,
		ring: diagnostics.SandboxLogs{SandboxID: i.ID, SerialAt: now, SerialTail: []string{"warning", "fatal"},
			Exit: &diagnostics.VMExit{Reason: "signaled", Signal: 15, Timestamp: now}}}
	n, err := h.client.Diagnostics(ctx, q)
	mustOK(t, err)
	if n.Logs.Exit == nil || n.Logs.Exit.Signal != 15 || !slices.Equal(n.Logs.SerialTail, []string{"fatal"}) {
		t.Fatalf("terminal ring was not preferred and filtered: %+v", n.Logs)
	}
}
