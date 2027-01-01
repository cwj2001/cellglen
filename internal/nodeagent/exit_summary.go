package nodeagent

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	terminalFailureKey = "terminalFailure:"
	exitSummaryKey     = "exitSummary:"
	exitSummaryBytes   = 4096
	exitSummaryLines   = 32
	exitSummaryLimit   = 512
	exitSummaryTimeout = 2 * time.Second
)

// Unlike the bounded, best-effort serial log cache below, this record commits
// with removal. Only the binding phase determines whether it is public.
type persistedTerminalFailure struct {
	Format        int          `json:"format"`
	PayloadSHA256 string       `json:"payloadSHA256,omitempty"`
	ErrorCode     string       `json:"errorCode"`
	Exit          *core.VMExit `json:"exit,omitempty"`
}

func writeTerminalFailureTx(tx *sql.Tx, sid string, payloadRaw []byte, obs *worker.UnexpectedExitObservation, logs *diagnostics.SandboxLogs) error {
	if len(payloadRaw) == 0 {
		return errors.New("missing terminal failure binding payload")
	}
	if logs == nil || logs.Exit == nil {
		// Apply the same wait-status normalization as native teardown, including
		// process_missing -> stopped when there is no observed wait status.
		_, logs = worker.WithTerminalLogCapture(context.Background(), sid, obs)
	}
	if logs.Exit == nil || !logs.Exit.Valid() {
		return errors.New("invalid terminal exit evidence")
	}
	rec := persistedTerminalFailure{Format: 1, PayloadSHA256: digestPayload(payloadRaw), ErrorCode: "unexpected_exit", Exit: logs.Exit}
	if obs.OOMKilled || logs.Exit.OOMKilled {
		rec.ErrorCode = "oom_killed"
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT OR REPLACE INTO authority(key,value) VALUES(?,?)", terminalFailureKey+sid, raw)
	return err
}

func decodeTerminalFailure(raw []byte, payloadSHA256 string) *persistedTerminalFailure {
	var rec persistedTerminalFailure
	if len(raw) == 0 || len(raw) > exitSummaryBytes || strictPersisted(raw, &rec) != nil ||
		rec.Format != 1 || rec.PayloadSHA256 == "" || rec.PayloadSHA256 != payloadSHA256 ||
		rec.ErrorCode != "oom_killed" && rec.ErrorCode != "unexpected_exit" ||
		rec.Exit == nil || !rec.Exit.Valid() || !validExitTime(rec.Exit.Timestamp) {
		return nil
	}
	return &rec
}

type failureReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Use the caller's transaction/snapshot. Cache-only consumers do not retain
// the original bytes, so fetch them together with the evidence on a hit.
func readTerminalFailure(ctx context.Context, db failureReader, id string, payloadRaw []byte) (*persistedTerminalFailure, error) {
	var raw []byte
	var err error
	if payloadRaw == nil {
		err = db.QueryRowContext(ctx, `SELECT `+boundedExitSummary+`, b.payload FROM authority
			JOIN bindings b ON b.id=? AND b.kind='instance' AND b.phase IN ('removed','cancelled')
			WHERE key=?`, exitSummaryBytes, id, terminalFailureKey+id).Scan(&raw, &payloadRaw)
	} else {
		err = db.QueryRowContext(ctx, `SELECT `+boundedExitSummary+` FROM authority WHERE key=?`,
			exitSummaryBytes, terminalFailureKey+id).Scan(&raw)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeTerminalFailure(raw, digestPayload(payloadRaw)), nil
}

func (a *Agent) terminalFailureLocked(ctx context.Context, i core.Instance, payloadRaw []byte) response {
	rec, err := readTerminalFailure(ctx, a.journal.reader(), i.ID, payloadRaw)
	if err != nil {
		return pending()
	}
	if rec == nil {
		return refused("not_found")
	}
	i.State, i.AccessToken, i.ErrorCode, i.Exit = "failed", "", rec.ErrorCode, rec.Exit
	d := instanceWire(i)
	return response{Code: rec.ErrorCode, Instance: &d}
}

// Only failed creates can be visible before cleanup has completed. A normal
// delete or expiry has no failure record and keeps its existing not-found path.
func (a *Agent) terminalFailureRefusalCode(ctx context.Context, db failureReader, id, phase string, i core.Instance, payloadRaw []byte) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if i.State == "queued" && (phase == "removed" || phase == "cancelling" || phase == "removing") {
		code, err := asyncFailureCode(ctx, db, id)
		if err != nil || code == "" {
			return "", false, err
		}
		return "sandbox_failed", true, nil
	}
	if phase != "removed" {
		return "", false, nil
	}
	rec, err := readTerminalFailure(ctx, db, id, payloadRaw)
	if err != nil || rec == nil {
		return "", false, err
	}
	if rec.ErrorCode == "oom_killed" {
		return "sandbox_oom_killed", true, nil
	}
	return "sandbox_failed", true, nil
}

// The caller pins the execution before releasing mu or the removal reservation.
// Never wait for the batched writer under mu. GC can retire and reuse id here.
func (a *Agent) dismissTerminalFailure(ctx context.Context, id, expectedPayloadSHA256 string) error {
	if expectedPayloadSHA256 == "" {
		return nil
	}
	return a.journal.batcher.Do(ctx, a.journal.db, func(tx *sql.Tx) error {
		var phase string
		var payload []byte
		err := tx.QueryRowContext(ctx, `SELECT phase,payload FROM bindings WHERE id=? AND kind='instance'`, id).Scan(&phase, &payload)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil || phase != "removed" || digestPayload(payload) != expectedPayloadSHA256 {
			return err
		}
		var i struct{ State string }
		if err := json.Unmarshal(payload, &i); err != nil {
			return err
		}
		if i.State != "queued" {
			rec, err := readTerminalFailure(ctx, tx, id, payload)
			if err != nil || rec == nil {
				return err
			}
		}
		// Historical payloads can have either TEXT or BLOB storage class.
		result, err := tx.ExecContext(ctx, `UPDATE bindings SET phase='cancelled'
			WHERE id=? AND kind='instance' AND phase='removed' AND CAST(payload AS BLOB)=CAST(? AS BLOB)`, id, payload)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("terminal failure dismissal did not update the pinned binding")
		}
		return nil
	})
}

type persistedExitSummary struct {
	Format             int                 `json:"format"`
	RecordedAtUnixNano int64               `json:"recordedAtUnixNano"`
	Exit               *diagnostics.VMExit `json:"exit,omitempty"`
	SerialAt           time.Time           `json:"serialAt,omitempty"`
	SerialTail         []string            `json:"serialTail,omitempty"`
}

func compactExitSummary(logs diagnostics.SandboxLogs, now time.Time) persistedExitSummary {
	s := persistedExitSummary{Format: 1, RecordedAtUnixNano: now.UnixNano()}
	if logs.Exit != nil {
		exit := *logs.Exit
		if exit.Timestamp.IsZero() {
			exit.Timestamp = now.UTC()
		}
		if exit.Signal != 0 {
			exit.ExitCode = nil
		}
		if exit.Valid() {
			s.Exit = &exit
		}
	}
	if !logs.SerialAt.IsZero() && len(logs.SerialTail) != 0 {
		s.SerialAt = logs.SerialAt
		tail := logs.SerialTail[max(0, len(logs.SerialTail)-exitSummaryLines):]
		s.SerialTail = make([]string, len(tail))
		for i, line := range tail {
			s.SerialTail[i] = diagnostics.SerialMessage(line)
		}
	}
	return s
}

func (s persistedExitSummary) marshal() ([]byte, error) {
	for {
		raw, err := json.Marshal(s)
		if err != nil || len(raw) <= exitSummaryBytes {
			return raw, err
		}
		if len(s.SerialTail) == 0 {
			return nil, errors.New("exit summary exceeds byte limit")
		}
		s.SerialTail = s.SerialTail[1:]
	}
}

// Parsing accepts some UTC offsets (notably +24:00) that JSON cannot emit.
func validExitTime(t time.Time) bool {
	var buf [len(time.RFC3339Nano)]byte
	_, err := t.AppendText(buf[:0])
	return err == nil
}

func decodeExitSummary(raw []byte) (persistedExitSummary, bool) {
	var s persistedExitSummary
	if len(raw) == 0 || len(raw) > exitSummaryBytes || strictPersisted(raw, &s) != nil ||
		s.Format != 1 || s.RecordedAtUnixNano <= 0 || s.Exit == nil && len(s.SerialTail) == 0 ||
		s.Exit != nil && (!s.Exit.Valid() || !validExitTime(s.Exit.Timestamp)) || !validExitTime(s.SerialAt) ||
		len(s.SerialTail) > exitSummaryLines || len(s.SerialTail) != 0 && s.SerialAt.IsZero() {
		return persistedExitSummary{}, false
	}
	for _, line := range s.SerialTail {
		if !diagnostics.ValidSerialMessage(line) {
			return persistedExitSummary{}, false
		}
	}
	return s, true
}

// The writer outlives the agent's request context. Its only producers are
// startup recovery and joined operations, so sealing needs no producer lock.
// A crash before the standalone commit loses diagnostics, not custody.
type exitSummaryWriter struct {
	queue  chan diagnostics.SandboxLogs
	cancel context.CancelFunc
	done   chan struct{}
}

func newExitSummaryWriter(j *journal) *exitSummaryWriter {
	ctx, cancel := context.WithCancel(context.Background())
	w := &exitSummaryWriter{queue: make(chan diagnostics.SandboxLogs, 256), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for logs := range w.queue {
			if ctx.Err() != nil {
				return
			}
			write, stop := context.WithTimeout(ctx, exitSummaryTimeout)
			err := j.writeExitSummary(write, logs.SandboxID, compactExitSummary(logs, time.Now()))
			stop()
			if err != nil {
				slog.Warn("dropping sandbox exit summary", "sandbox_id", logs.SandboxID, "err", err)
			}
		}
	}()
	return w
}

func (w *exitSummaryWriter) enqueue(logs diagnostics.SandboxLogs) {
	if w == nil || logs.Exit == nil && (logs.SerialAt.IsZero() || len(logs.SerialTail) == 0) {
		return
	}
	// Like the ring, the queue borrows only immutable worker projections.
	select {
	case w.queue <- logs:
	default:
		slog.Debug("dropping sandbox exit summary: queue full", "sandbox_id", logs.SandboxID)
	}
}

func (w *exitSummaryWriter) close() {
	if w == nil {
		return
	}
	// One absolute deadline cancels even a write already waiting for j.db.
	deadline := time.AfterFunc(exitSummaryTimeout, w.cancel)
	close(w.queue)
	<-w.done
	deadline.Stop()
	w.cancel()
}

// Never use SQLiteBatcher here. SQLITE_FULL can roll back its entire outer
// transaction, including other sandboxes' otherwise successful finalizations.
func (j *journal) writeExitSummary(ctx context.Context, id string, summary persistedExitSummary) error {
	if summary.Exit == nil && len(summary.SerialTail) == 0 {
		return nil
	}
	raw, err := summary.marshal()
	if err != nil {
		return err
	}
	conn, err := j.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// sqlite3's busy handler can sleep through context cancellation. Fail
	// fast on external locks, restoring the normal policy before pool reuse.
	defer func() {
		if _, err := conn.ExecContext(context.Background(), "PRAGMA busy_timeout="+journalBusyTimeoutMS); err != nil {
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO authority(key,value) SELECT ?,?
		WHERE EXISTS (SELECT 1 FROM bindings WHERE id=? AND kind='instance' AND phase IN ('removed','cancelled'))
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, exitSummaryKey+id, raw, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err // GC already retired this binding.
	}
	if err := trimExitSummaries(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Bound the bytes brought into Go even for a corrupt authority value.
const boundedExitSummary = `CASE WHEN length(CAST(value AS BLOB))<=? THEN value END`

func trimExitSummaries(ctx context.Context, tx *sql.Tx) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM authority WHERE key GLOB 'exitSummary:*'`).Scan(&count); err != nil || count <= exitSummaryLimit {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT key,`+boundedExitSummary+` FROM authority WHERE key GLOB 'exitSummary:*'`, exitSummaryBytes)
	if err != nil {
		return err
	}
	defer rows.Close()
	type entry struct {
		key string
		at  int64
	}
	entries := make([]entry, 0, count)
	for rows.Next() {
		var item entry
		var raw sql.RawBytes
		if err := rows.Scan(&item.key, &raw); err != nil {
			return err
		}
		// Invalid summaries sort before every valid insertion timestamp.
		if s, ok := decodeExitSummary(raw); ok {
			item.at = s.RecordedAtUnixNano
		}
		entries = append(entries, item)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.key, b.key))
	})
	for _, item := range entries[:count-exitSummaryLimit] {
		if _, err := tx.ExecContext(ctx, `DELETE FROM authority WHERE key=?`, item.key); err != nil {
			return err
		}
	}
	return nil
}
