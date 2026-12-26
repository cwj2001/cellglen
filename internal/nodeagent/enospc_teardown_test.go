package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
)

type diskFullTeardownEngine struct {
	*stateEngine
	resources *worker.NodeResources
	gate      *stampedeStage
	file      string
}

func (e *diskFullTeardownEngine) Remove(ctx context.Context, i core.Instance) error {
	if err := e.gate.enter(ctx, i.ID); err != nil {
		return err
	}
	if err := e.stateEngine.Remove(ctx, i); err != nil {
		return err
	}
	if err := os.Remove(e.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return e.resources.ConfirmAbsent(i.ID, e.cfg.Home)
}

func (e *diskFullTeardownEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	if err := e.gate.enter(ctx, s.ID); err != nil {
		return err
	}
	if err := e.stateEngine.RemoveSnapshot(ctx, s); err != nil {
		return err
	}
	if err := os.Remove(e.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func TestStorageFullUnlinksBeforeJournalAndJoinsExactRemovalReplays(t *testing.T) {
	for _, tc := range []struct {
		name, operation string
		settlementFull  bool
		structuralError bool
	}{
		{"instance", "remove", false, false},
		{"snapshot", "removeSnapshot", false, false},
		{"still full after unlink", "remove", true, false},
		{"structural error retains custody", "remove", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := batchHarness(t, 2, 4)
			a := h.agent
			gate := newStampedeStage()
			resume := sync.OnceFunc(func() { close(gate.resume) })
			defer resume()
			rootFile := filepath.Join(h.cfg.Worker.Home, "rootfs.ext4")
			engine := &diskFullTeardownEngine{stateEngine: h.engine, resources: h.resources, gate: gate, file: rootFile}
			a.mu.Lock()
			a.engine = engine
			a.mu.Unlock()
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			id, remove := i.ID, a.Remove
			const charge = 64 << 20
			if tc.operation == "removeSnapshot" {
				s, err := a.Capture(ctx, i.ID, "capture-for-full-disk")
				mustOK(t, err)
				id, remove = s.ID, a.RemoveSnapshot
			} else {
				claim, err := h.resources.Acquire(ctx, i.ID, h.cfg.Worker.Home, 1000, charge)
				mustOK(t, err)
				mustOK(t, claim.Finish(true, true))
			}
			mustOK(t, os.WriteFile(rootFile, []byte("native disk contents"), 0600))
			q := command{Operation: tc.operation, Key: tc.operation + ":" + id, ID: id}
			if tc.settlementFull {
				// A real SQLite FULL at the late write, after native unlink.
				_, err := a.journal.db.Exec(`CREATE TABLE pressure(b BLOB);
					CREATE TRIGGER full_settlement BEFORE UPDATE OF phase ON bindings
					WHEN NEW.phase='removed' BEGIN INSERT INTO pressure VALUES(zeroblob(1048576)); END`)
				mustOK(t, err)
				var pages int
				mustOK(t, a.journal.db.QueryRow("PRAGMA page_count").Scan(&pages))
				mustOK(t, a.journal.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&pages))
			}
			a.mu.Lock()
			a.journal.commitAdmission = func(tx *sql.Tx) error {
				if _, err := os.Stat(rootFile); errors.Is(err, os.ErrNotExist) {
					return tx.Commit()
				} else if err != nil {
					return err
				}
				if err := tx.Rollback(); err != nil {
					return err
				}
				if tc.structuralError {
					return sqlite3.Error{Code: sqlite3.ErrCorrupt}
				}
				return sqlite3.Error{Code: sqlite3.ErrFull}
			}
			a.mu.Unlock()

			if tc.structuralError {
				requirePending(t, remove(ctx, id))
				_, err := os.Stat(rootFile)
				mustOK(t, err)
				running, err := engine.IsRunning(ctx, i)
				mustOK(t, err)
				if !running || h.resources.ObserveCapacity(ctx).CommittedMemoryBytes != charge {
					t.Fatal("structural admission error authorized native removal")
				}
				return
			}

			leader := make(chan error, 1)
			go func() { leader <- remove(ctx, id) }()
			select {
			case <-gate.entered:
			case err := <-leader:
				t.Fatalf("removal returned before unlink: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var opCount int
			mustOK(t, a.journal.reader().QueryRow("SELECT count(*) FROM operations WHERE key=?", q.Key).Scan(&opCount))
			if opCount != 0 {
				t.Fatal("removal unexpectedly needed a durable intent before native unlink")
			}
			wrong := q
			wrong.ID = h.request().ID
			if tc.operation == "removeSnapshot" {
				wrong.ID, err = a.newID(true)
				mustOK(t, err)
			}
			if got := a.execute(ctx, wrong); got.Code != "operation_conflict" {
				t.Fatalf("in-flight emergency operation key did not authenticate the replay: %+v", got)
			}
			replay := &commandWaitContext{Context: ctx, waiting: make(chan struct{})}
			follower := make(chan error, 1)
			go func() { follower <- remoteError(a.execute(replay, q)) }()
			select {
			case <-replay.waiting:
			case err := <-follower:
				t.Fatalf("exact replay returned before the in-flight unlink: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			resume()
			if tc.settlementFull {
				requirePending(t, <-leader)
				requirePending(t, <-follower)
			} else {
				mustOK(t, <-leader)
				mustOK(t, <-follower)
			}
			if _, err := os.Stat(rootFile); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("native disk contents survive teardown: %v", err)
			}
			gate.mu.Lock()
			calls := gate.calls[id]
			gate.mu.Unlock()
			if calls != 1 || h.resources.ObserveCapacity(ctx).CommittedMemoryBytes != 0 {
				t.Fatalf("native teardown ran %d times, or leaked its RAM charge", calls)
			}
			if tc.settlementFull {
				a.mu.Lock()
				_, hasPorts := a.reservedPorts[id]
				a.mu.Unlock()
				if !hasPorts {
					t.Fatal("failed settlement dropped port custody")
				}
				_, err := a.journal.db.Exec("PRAGMA max_page_count=1073741823; DROP TRIGGER full_settlement; DROP TABLE pressure")
				mustOK(t, err)
				mustOK(t, remove(ctx, id))
			}
			var bindingPhase, operationPhase string
			var raw []byte
			mustOK(t, a.journal.reader().QueryRow(`SELECT b.phase,o.phase,o.result FROM bindings b JOIN operations o ON b.id=o.sid
				WHERE b.id=? AND o.key=?`, id, q.Key).Scan(&bindingPhase, &operationPhase, &raw))
			var outcome response
			mustOK(t, json.Unmarshal(raw, &outcome))
			a.mu.Lock()
			_, hasPorts := a.reservedPorts[id]
			hasSnapshot := a.reservedSnapshots[id]
			a.mu.Unlock()
			if bindingPhase != "removed" || operationPhase != "done" || outcome.Code != "" || outcome.Pending || hasPorts || hasSnapshot {
				t.Fatalf("removal not durably settled: binding=%s operation=%s outcome=%+v ports=%t snapshot=%t", bindingPhase, operationPhase, outcome, hasPorts, hasSnapshot)
			}
		})
	}
}
