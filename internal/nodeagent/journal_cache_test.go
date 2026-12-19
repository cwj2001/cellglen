package nodeagent

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func newCacheJournal(t testing.TB) *journal {
	t.Helper()
	j, err := openJournal(Config{StateDir: filepath.Join(t.TempDir(), "journal")}, "pool")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !j.cacheClosed {
			j.close()
		}
	})
	return j
}

func insertCacheBinding(t testing.TB, j *journal, id string) core.Instance {
	t.Helper()
	policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	i := core.Instance{
		ID: id, AccessToken: randomID(), Egress: policy, State: "running",
		Owner:     core.ExecutionOwner{NodeID: "node", Incarnation: j.incarnation, Generation: 1},
		Ports:     []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 20100}},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	raw, err := json.Marshal(instanceWire(i))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.db.Exec("INSERT INTO bindings(id,kind,payload,phase) VALUES(?,'instance',?,'ready')", id, raw); err != nil {
		t.Fatal(err)
	}
	return i
}

func TestJournalCachedInstanceHitAndRollback(t *testing.T) {
	j := newCacheJournal(t)
	i := insertCacheBinding(t, j, "first")
	if got, phase, err := j.cachedInstance(i.ID); err != nil || phase != "ready" || got.AccessToken != i.AccessToken {
		t.Fatalf("cold read: phase=%q err=%v", phase, err)
	}

	// A SELECT cannot make progress while this transaction owns the only connection.
	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	hit := make(chan bool, 1)
	go func() {
		got, phase, err := j.cachedInstance(i.ID)
		hit <- err == nil && phase == "ready" && got.AccessToken == i.AccessToken
	}()
	select {
	case ok := <-hit:
		if !ok {
			t.Fatal("warm read lost the binding")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("warm read waited for SQLite")
	}

	_, err = tx.Exec("UPDATE bindings SET phase='removed' WHERE id=?", i.ID)
	mustOK(t, err)
	if len(j.byID) != 0 || len(j.idByRowID) != 0 {
		t.Fatal("uncommitted update did not evict the binding")
	}
	mustOK(t, tx.Rollback())
	if got, phase, err := j.cachedInstance(i.ID); err != nil || phase != "ready" || got.AccessToken != i.AccessToken {
		t.Fatalf("read after rollback: phase=%q err=%v", phase, err)
	}
}

func TestJournalCachedInstanceRowInvalidation(t *testing.T) {
	j := newCacheJournal(t)
	check := func(want core.Instance, phase string) {
		t.Helper()
		got, p, err := j.cachedInstance(want.ID)
		if err != nil || p != phase || got.ID != want.ID || got.AccessToken != want.AccessToken {
			t.Fatalf("binding %s: phase=%q err=%v, want current token and phase %q", want.ID, p, err, phase)
		}
	}
	resident := func(ids ...string) {
		t.Helper()
		if len(j.byID) != len(ids) || len(j.idByRowID) != len(ids) {
			t.Fatalf("cached %d bindings and %d rowids, want %v", len(j.byID), len(j.idByRowID), ids)
		}
		for _, id := range ids {
			if entry, ok := j.byID[id]; !ok || j.idByRowID[entry.rowid] != id {
				t.Fatalf("missing cache mapping for %s", id)
			}
		}
	}
	first := insertCacheBinding(t, j, "first")
	check(first, "ready")
	second := insertCacheBinding(t, j, "second")
	resident(first.ID)
	check(second, "ready")
	resident(first.ID, second.ID)

	first.AccessToken = randomID()
	_, err := j.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, instanceWire(first)), first.ID)
	mustOK(t, err)
	resident(second.ID)
	check(first, "ready")

	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	_, err = tx.Exec("UPDATE bindings SET phase='paused' WHERE id=?", second.ID)
	mustOK(t, err)
	resident(first.ID)
	_, err = tx.Exec("DELETE FROM bindings WHERE id=?", first.ID)
	mustOK(t, err)
	resident()
	mustOK(t, tx.Commit())
	check(second, "paused")
	if _, _, err := j.cachedInstance(first.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("transactional delete: %v", err)
	}
	resident(second.ID)
	_, err = j.db.Exec("DELETE FROM bindings WHERE id=?", second.ID)
	mustOK(t, err)
	if _, _, err := j.cachedInstance(second.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("direct delete: %v", err)
	}
	resident()
}

func TestJournalCachedInstanceReconnectAndClose(t *testing.T) {
	j := newCacheJournal(t)
	first := insertCacheBinding(t, j, "first")
	second := insertCacheBinding(t, j, "second")
	_, _, err := j.cachedInstance(first.ID)
	mustOK(t, err)
	// The next miss reconnects during the SELECT. Neither the old entry nor
	// the result loaded across that generation change may remain cached.
	j.db.SetMaxIdleConns(0)
	j.db.SetMaxIdleConns(1)
	_, _, err = j.cachedInstance(second.ID)
	mustOK(t, err)
	if len(j.byID) != 0 || len(j.idByRowID) != 0 {
		t.Fatal("cache survived a connection change")
	}
	_, _, err = j.cachedInstance(second.ID)
	mustOK(t, err)
	_, err = j.db.Exec("UPDATE bindings SET phase='removed' WHERE id=?", second.ID)
	mustOK(t, err)
	if _, phase, err := j.cachedInstance(second.ID); err != nil || phase != "removed" {
		t.Fatalf("replacement connection did not invalidate: phase=%q err=%v", phase, err)
	}
	mustOK(t, j.close())
	if len(j.byID) != 0 || len(j.idByRowID) != 0 {
		t.Fatal("cache survived journal close")
	}
	if _, _, err := j.cachedInstance(second.ID); err == nil {
		t.Fatal("closed journal returned a cached instance")
	}
}

func BenchmarkJournalInstance(b *testing.B) {
	j := newCacheJournal(b)
	i := insertCacheBinding(b, j, "sandbox")
	b.Run("instance", func(b *testing.B) {
		for b.Loop() {
			if _, _, err := j.instance(i.ID); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("cachedInstance", func(b *testing.B) {
		if _, _, err := j.cachedInstance(i.ID); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, _, err := j.cachedInstance(i.ID); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkGateLockedCached(b *testing.B) {
	j := newCacheJournal(b)
	i := insertCacheBinding(b, j, "sandbox")
	a := &Agent{journal: j}
	if _, _, err := j.cachedInstance(i.ID); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		a.mu.Lock()
		_, err := a.gateLocked(guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner, false)
		a.mu.Unlock()
		if err != nil {
			b.Fatal(err)
		}
	}
}
