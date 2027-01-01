package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
)

func terminalLogsFor(t *testing.T, a *Agent, id, phase string, since time.Time) *core.VMExit {
	t.Helper()
	n, err := a.Diagnostics(t.Context(), diagnostics.Query{Kind: "logs", SandboxID: id, Since: since})
	mustOK(t, err)
	if n.Sandbox == nil || n.Sandbox.Phase != phase || n.Logs == nil || n.Logs.State != phase {
		t.Fatalf("terminal logs: sandbox=%+v logs=%+v", n.Sandbox, n.Logs)
	}
	return n.Logs.Exit
}

func TestTerminalFailureSurvivesSummaryEvictionAndDismissal(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	key := "create:" + i.ID
	readPrivate := func() [3][]byte {
		t.Helper()
		var raw [3][]byte
		mustOK(t, h.agent.journal.reader().QueryRow(`SELECT b.payload,o.result FROM bindings b JOIN operations o ON b.id=o.sid WHERE o.key=?`, key).Scan(&raw[0], &raw[1]))
		var err error
		raw[2], err = h.agent.readCompletionData(key)
		mustOK(t, err)
		return raw
	}
	original := readPrivate()
	h.agent.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
	// Close joins the optional summary writer. Reopen without a native log ring.
	h.stop()
	h.start()
	a := h.agent
	failed := requireTerminalOOM(t, h.client, i.ID)
	setWallTime(a, i.ExpiresAt.Add(time.Minute))
	mustOK(t, h.client.Remove(WithInternalRemove(ctx), i.ID))
	requireTerminalOOM(t, a, i.ID)
	page, err := h.client.Instances(ctx, CatalogRequest{IncludeFailed: true})
	mustOK(t, err)
	if page.Running != 0 || len(page.Items) != 1 || page.Items[0].ErrorCode != "oom_killed" || page.Items[0].Exit == nil {
		t.Fatalf("retained failure after original TTL: running=%d items=%d", page.Running, len(page.Items))
	}
	// Use real FIFO trimming rather than simulating a cache miss by deleting the key.
	tx, err := a.journal.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	var prior []byte
	mustOK(t, tx.QueryRow("SELECT value FROM authority WHERE key=?", exitSummaryKey+i.ID).Scan(&prior))
	s, ok := decodeExitSummary(prior)
	if !ok {
		t.Fatal("missing original summary")
	}
	s.RecordedAtUnixNano++
	raw, err := s.marshal()
	mustOK(t, err)
	for k := range exitSummaryLimit {
		sid := fmt.Sprintf("later-%03d", k)
		catalogExec(t, tx, `INSERT INTO bindings VALUES(?,'instance','{}','removed')`, sid)
		catalogExec(t, tx, `INSERT INTO authority VALUES(?,?)`, exitSummaryKey+sid, raw)
	}
	mustOK(t, trimExitSummaries(ctx, tx))
	mustOK(t, tx.Commit())
	var count int
	mustOK(t, a.journal.db.QueryRow("SELECT count(*) FROM authority WHERE key=?", exitSummaryKey+i.ID).Scan(&count))
	if count != 0 {
		t.Fatal("oldest exit summary was not evicted")
	}
	for _, phase := range []string{"removed", "cancelled"} {
		if phase == "cancelled" {
			mustOK(t, h.client.Remove(ctx, i.ID))
			mustOK(t, a.Remove(ctx, i.ID))
			requireFailureDismissed(t, h.client, i.ID)
		}
		exit := terminalLogsFor(t, a, i.ID, phase, failed.Exit.Timestamp)
		if exit == nil || !exit.OOMKilled || !exit.Timestamp.Equal(failed.Exit.Timestamp) {
			t.Fatalf("%s lost OOM after FIFO eviction: %+v", phase, exit)
		}
		if got := terminalLogsFor(t, a, i.ID, phase, failed.Exit.Timestamp.Add(time.Nanosecond)); got != nil {
			t.Fatalf("%s leaked evidence before since: %+v", phase, got)
		}
	}
	for k, data := range readPrivate() {
		if !bytes.Equal(data, original[k]) || bytes.Contains(data, []byte(`"errorCode"`)) || bytes.Contains(data, []byte(`"exit"`)) {
			t.Fatalf("transient projection changed private encoding %d", k)
		}
	}
	var version int
	mustOK(t, a.journal.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 8 {
		t.Fatalf("journal version changed to %d", version)
	}
}

func TestTerminalFailureRejectsEmptyBinding(t *testing.T) {
	j := newCacheJournal(t)
	i := insertCacheBinding(t, j, "unbound")
	obs, err := observedOOM(t.Context(), i)
	mustOK(t, err)
	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	if err := writeTerminalFailureTx(tx, i.ID, nil, &obs, nil); err == nil {
		t.Fatal("accepted an exit without an execution payload")
	}
	var stored bool
	mustOK(t, tx.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", terminalFailureKey+i.ID).Scan(&stored))
	if stored {
		t.Fatal("wrote unbound terminal evidence")
	}
}

func TestTerminalFailureReadDistinguishesAbsenceAndCancellation(t *testing.T) {
	j := newCacheJournal(t)
	a := &Agent{journal: j}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, state := range []string{"running", "queued"} {
		i := core.Instance{ID: "no-record", State: state}
		if code, failed, err := a.terminalFailureRefusalCode(t.Context(), j.reader(), i.ID, "removed", i, nil); err != nil || failed || code != "" {
			t.Fatalf("%s without failure authority: %q %t %v", state, code, failed, err)
		}
		if code, failed, err := a.terminalFailureRefusalCode(ctx, j.reader(), i.ID, "removed", i, nil); !errors.Is(err, context.Canceled) || failed || code != "" {
			t.Fatalf("%s cancelled read: %q %t %v", state, code, failed, err)
		}
	}
}

func TestTerminalFailureExecutionBinding(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a, ctx := h.agent, t.Context()
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, a.Remove(ctx, i.ID))
	payload, _, err := a.journal.binding(ctx, i.ID, "instance")
	mustOK(t, err)
	obs := worker.UnexpectedExitObservation{Exited: true, ObservedAt: i.CreatedAt, Reason: "process_missing"}
	mustOK(t, a.journal.batcher.Do(ctx, a.journal.db, func(tx *sql.Tx) error {
		return writeTerminalFailureTx(tx, i.ID, payload, &obs, &diagnostics.SandboxLogs{})
	}))
	got, err := h.client.Instance(ctx, i.ID)
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "unexpected_exit" || got.ErrorCode != failure.Code || got.Exit == nil || !got.Exit.Valid() || got.Exit.Reason != "stopped" {
		t.Fatalf("missing-process projection: code=%q exit=%+v err=%v", got.ErrorCode, got.Exit, err)
	}
	for _, hash := range []string{"", digestPayload([]byte("previous execution"))} {
		rec := persistedTerminalFailure{Format: 1, PayloadSHA256: hash, ErrorCode: got.ErrorCode, Exit: got.Exit}
		raw, err := json.Marshal(rec)
		mustOK(t, err)
		catalogExec(t, a.journal.db, "UPDATE authority SET value=? WHERE key=?", raw, terminalFailureKey+i.ID)
		requireFailureDismissed(t, a, i.ID)
		if _, err := h.client.RefreshStorage(ctx, i.ID, "stale"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("stale authority changed mutation refusal: %v", err)
		}
		page, err := a.Instances(ctx, CatalogRequest{IncludeFailed: true})
		mustOK(t, err)
		if len(page.Items) != 0 || terminalLogsFor(t, a, i.ID, "removed", time.Time{}) != nil {
			t.Fatal("stale or unbound evidence appeared in catalog or logs")
		}
		mustOK(t, h.client.Remove(ctx, i.ID))
		checkCustodyProjection(t, a, i.ID, "removed", false, false)
	}
}

// Pause the first batch submission, after dismissReplayLocked has captured the
// digest and dropped mu, but before the transaction can acquire a connection.
type delayedDismissal struct {
	context.Context
	once            sync.Once
	entered, resume chan struct{}
}

func (c *delayedDismissal) Err() error {
	c.once.Do(func() {
		close(c.entered)
		select {
		case <-c.resume:
		case <-c.Context.Done():
		}
	})
	return c.Context.Err()
}

func TestTerminalFailureDelayedDismissalCannotCancelReusedSID(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := h.request()
	var err error
	req.ID, err = core.ExecutionIDForOperation(a.routeTag, false, "repeatable-create")
	mustOK(t, err)
	launch := func() core.Instance {
		t.Helper()
		_, err := a.Create(ctx, req)
		mustOK(t, err)
		a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
		return requireTerminalOOM(t, a, req.ID)
	}
	first := launch()
	a.mu.Lock()
	payload, _, err := a.journal.binding(ctx, first.ID, "instance")
	if err != nil {
		a.mu.Unlock()
		t.Fatal(err)
	}
	a.lastPruneAt = a.wallTime().Add(3 * time.Hour)
	gate := &delayedDismissal{Context: ctx, entered: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan response, 1)
	go func() { done <- a.dismissReplayLocked(gate, first.ID, payload, response{}) }()
	select {
	case <-gate.entered:
	case <-ctx.Done():
		t.Fatal("dismissal never reached writer")
	}
	if n := a.pruneTerminalEntities(); n != 0 {
		t.Fatalf("GC skipped retention: %d", n)
	}
	setWallTime(a, a.wallTime().Add(a.terminalRetentionWindow()+time.Minute))
	if n := a.pruneTerminalEntities(); n != 1 {
		t.Fatalf("GC did not collect execution A: %d", n)
	}
	a.wallNow.Store(nil)
	second := launch()
	if first.ID != second.ID || first.CreatedAt.Equal(second.CreatedAt) {
		t.Fatal("fixture did not create a distinct execution under the same SID")
	}
	close(gate.resume)
	mustOK(t, remoteError(<-done))
	if current := requireTerminalOOM(t, h.client, second.ID); !current.CreatedAt.Equal(second.CreatedAt) {
		t.Fatal("delayed DELETE changed the new execution")
	}
	mustOK(t, a.Remove(ctx, second.ID))
	requireFailureDismissed(t, h.client, second.ID)
}

func TestTerminalFailureDismissalTextPayloadAndIgnoredUpdate(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a, ctx := h.agent, t.Context()
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
	j := a.journal
	catalogExec(t, j.db, `UPDATE bindings SET payload=CAST(payload AS TEXT) WHERE id=?`, i.ID)
	var storage string
	mustOK(t, j.db.QueryRow(`SELECT typeof(payload) FROM bindings WHERE id=?`, i.ID).Scan(&storage))
	if storage != "text" {
		t.Fatalf("expected text binding, got %s", storage)
	}
	requireTerminalOOM(t, a, i.ID)
	catalogExec(t, j.db, `CREATE TEMP TRIGGER ignore_dismiss BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='cancelled' BEGIN SELECT RAISE(IGNORE); END`)
	requirePending(t, h.client.Remove(ctx, i.ID))
	requireTerminalOOM(t, a, i.ID)
	catalogExec(t, j.db, `DROP TRIGGER ignore_dismiss`)
	mustOK(t, h.client.Remove(ctx, i.ID))
	requireFailureDismissed(t, a, i.ID)
	checkCustodyProjection(t, a, i.ID, "cancelled", false, false)
	if exit := terminalLogsFor(t, a, i.ID, "cancelled", time.Time{}); exit == nil || !exit.OOMKilled {
		t.Fatalf("dismissal lost OOM evidence: %+v", exit)
	}
}

func TestTerminalFailureLegacyAsyncRemovalReplay(t *testing.T) {
	h := asyncHarness(t, 41364, 41365)
	a, ctx := h.agent, t.Context()
	a.mu.Lock()
	a.engine = &startupProbe{Engine: h.engine, err: startupDisposition{started: true}}
	a.mu.Unlock()
	q := h.request()
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	waitAutoPausePhase(t, a, i.ID, "removed")

	// v0.9.7 reboot settlement failed the pending removal along with
	// the create, despite having already proved native absence.
	key := "remove:" + i.ID
	legacy, err := json.Marshal(refused("execution_failed"))
	mustOK(t, err)
	catalogExec(t, a.journal.db, `UPDATE operations SET result=? WHERE key=? AND sid=? AND phase='done'`, legacy, key, i.ID)
	h.stop()
	h.start()
	a = h.agent
	var failure *Error
	if err := h.client.Remove(WithInternalRemove(ctx), i.ID); !errors.As(err, &failure) || failure.Code != "execution_failed" {
		t.Fatalf("internal replay changed the legacy outcome: %v", err)
	}
	if got, err := h.client.Instance(ctx, i.ID); !errors.As(err, &failure) || got.State != "failed" || got.ErrorCode != "execution_failed" {
		t.Fatalf("lost startup failure: %q/%q %v", got.State, got.ErrorCode, err)
	}

	catalogExec(t, a.journal.db, `CREATE TEMP TRIGGER block_legacy_dismiss BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='cancelled' BEGIN SELECT RAISE(ABORT,'blocked'); END`)
	requirePending(t, h.client.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "removed", false, false)
	catalogExec(t, a.journal.db, "DROP TRIGGER block_legacy_dismiss")
	mustOK(t, h.client.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "cancelled", false, false)
	requireFailureDismissed(t, h.client, i.ID)
	mustOK(t, a.Remove(ctx, i.ID))
	var recorded []byte
	mustOK(t, a.journal.reader().QueryRow("SELECT result FROM operations WHERE key=? AND phase='done'", key).Scan(&recorded))
	if !bytes.Equal(recorded, legacy) {
		t.Fatal("dismissal rewrote historical removal bytes")
	}
}

func TestTerminalFailureLegacyRemovalPreservesOtherOutcomes(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, a := t.Context(), h.agent
	for _, tc := range []struct{ phase, state, code string }{
		{"removed", "running", "execution_failed"},
		{"removing", "queued", "execution_failed"},
		{"removed", "queued", "operation_conflict"},
	} {
		i, err := a.Create(ctx, h.request())
		mustOK(t, err)
		mustOK(t, a.Remove(ctx, i.ID))
		i.State = tc.state
		catalogExec(t, a.journal.db, "UPDATE bindings SET phase=?,payload=? WHERE id=?", tc.phase, fixtureJSON(t, instanceWire(i)), i.ID)
		catalogExec(t, a.journal.db, "UPDATE operations SET result=? WHERE key=?", fixtureJSON(t, refused(tc.code)), "remove:"+i.ID)
		var failure *Error
		if err := a.Remove(ctx, i.ID); !errors.As(err, &failure) || failure.Code != tc.code {
			t.Fatalf("replay changed %s/%s/%s: %v", tc.phase, tc.state, tc.code, err)
		}
		checkCustodyProjection(t, a, i.ID, tc.phase, false, false)
	}
}

func TestTerminalFailureDismissalRequiresCommit(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a, ctx := h.agent, t.Context()
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
	catalogExec(t, a.journal.db, `CREATE TEMP TRIGGER full_dismiss BEFORE UPDATE OF phase ON bindings
		WHEN NEW.phase='cancelled' BEGIN INSERT INTO authority VALUES('pressure',zeroblob(1048576)); END`)
	var pages int
	mustOK(t, a.journal.db.QueryRow("PRAGMA page_count").Scan(&pages))
	mustOK(t, a.journal.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages+4)).Scan(&pages))
	requirePending(t, h.client.Remove(ctx, i.ID))
	requireTerminalOOM(t, a, i.ID)
	catalogExec(t, a.journal.db, `PRAGMA max_page_count=1073741823; DROP TRIGGER full_dismiss`)
	mustOK(t, h.client.Remove(ctx, i.ID))
	requireFailureDismissed(t, a, i.ID)
}

func TestTerminalFailureUserJoinsBackgroundRemoval(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	gate := newStampedeStage()
	a.mu.Lock()
	a.engine = &gatedRemovalEngine{h.engine, gate}
	a.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "") }()
	select {
	case <-gate.entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	join := &commandWaitContext{Context: ctx, waiting: make(chan struct{})}
	q := command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID}
	result := make(chan response, 1)
	go func() { result <- a.executeWithOptions(join, q, executionOptions{userRemove: true}) }()
	select {
	case <-join.waiting:
	case <-ctx.Done():
		t.Fatal("user did not join removal")
	}
	close(gate.resume)
	mustOK(t, remoteError(<-result))
	<-done
	requireFailureDismissed(t, h.client, i.ID)
	checkCustodyProjection(t, a, i.ID, "cancelled", false, false)
	if gate.calls[i.ID] != 1 {
		t.Fatalf("native cleanup attempted %d times", gate.calls[i.ID])
	}
}

func TestTerminalFailureRemovalProvenance(t *testing.T) {
	for _, mode := range []string{"cancellation", "expiry", "durable-takeover", "emergency-takeover"} {
		t.Run(mode, func(t *testing.T) {
			h := batchHarness(t, 2, 4)
			a, ctx := h.agent, t.Context()
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			if mode == "emergency-takeover" {
				restore := fillUnexpectedExitJournal(t, a)
				a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
				restore()
				a.mu.Lock()
				retained := a.pendingExits[i.ID] != nil && a.active[i.ID]
				a.mu.Unlock()
				if !retained {
					t.Fatal("expected unjournaled retry")
				}
			} else {
				h.engine.mu.Lock()
				h.engine.removeErr = true
				h.engine.mu.Unlock()
				a.sweepUnexpectedExits(ctx, &exitProbe{inspect: observedOOM}, "")
				a.mu.Lock()
				tasks, _ := a.appendCancellationsLocked(nil, "")
				a.mu.Unlock()
				if len(tasks) != 1 || tasks[0].ID != i.ID {
					t.Fatal("teardown did not leave a durable retry")
				}
				h.engine.mu.Lock()
				h.engine.removeErr = false
				h.engine.mu.Unlock()
				if mode == "cancellation" || mode == "expiry" {
					q := tasks[0]
					if mode == "expiry" {
						setWallTime(a, i.ExpiresAt)
						a.mu.Lock()
						q = a.expiryCommandLocked(i.ID)
						a.mu.Unlock()
					}
					mustOK(t, remoteError(a.executeExpiryTask(ctx, q)))
					mustOK(t, h.client.Remove(WithInternalRemove(ctx), i.ID))
					requireTerminalOOM(t, h.client, i.ID)
				}
			}
			mustOK(t, h.client.Remove(ctx, i.ID))
			requireFailureDismissed(t, a, i.ID)
			h.stop()
			h.start()
			catalogExec(t, h.agent.journal.db, "DELETE FROM authority WHERE key=?", exitSummaryKey+i.ID)
			if exit := terminalLogsFor(t, h.agent, i.ID, "cancelled", time.Time{}); exit == nil || !exit.OOMKilled {
				t.Fatalf("user removal lost durable OOM evidence: %+v", exit)
			}
		})
	}
}

func TestTerminalFailureGuardedAsyncDelete(t *testing.T) {
	h, e := guardedRemovalHarness(t)
	startRemoteSuspensionHarness(t, h, e, true)
	a, ctx := h.agent, t.Context()
	waitBalloonCapacity(t, a)
	e.provisioned = func(ctx context.Context, i core.Instance) error {
		return indeterminateStartError{startupDisposition{started: true}}
	}
	q := h.request()
	q.Async = true
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	waitAutoPausePhase(t, a, i.ID, "unknown")
	endGuardedRun(h, i.ID)
	mustOK(t, a.Remove(ctx, i.ID))
	checkCustodyProjection(t, a, i.ID, "cancelled", false, false)
	requireFailureDismissed(t, a, i.ID)
	if e.guarded.Load() != 1 || e.ordinary.Load() != 0 {
		t.Fatal("async dismissal bypassed guarded cleanup")
	}
}
