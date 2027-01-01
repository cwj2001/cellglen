package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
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
	if got, phase, err := j.cachedInstance(t.Context(), i.ID); err != nil || phase != "ready" || got.AccessToken != i.AccessToken {
		t.Fatalf("cold read: phase=%q err=%v", phase, err)
	}

	// A SELECT cannot make progress while this transaction owns the only connection.
	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	hit := make(chan bool, 1)
	go func() {
		got, phase, err := j.cachedInstance(t.Context(), i.ID)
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
	if got, phase, err := j.cachedInstance(t.Context(), i.ID); err != nil || phase != "ready" || got.AccessToken != i.AccessToken {
		t.Fatalf("read after rollback: phase=%q err=%v", phase, err)
	}
}

func TestJournalCachedEgressSlotWaitsForWriterOutcome(t *testing.T) {
	for _, name := range []string{"commit", "rollback", "cancel"} {
		t.Run(name, func(t *testing.T) {
			j := newCacheJournal(t)
			want := egressSlotBinding{Version: 1, SandboxID: "sandbox", Receipt: domainTestReceipt("old-birth", strings.Repeat("a", 64))}
			const key = "egressSlot:12"
			if _, err := j.db.Exec("INSERT INTO authority(key,value) VALUES(?,?)", key, fixtureJSON(t, want)); err != nil {
				t.Fatal(err)
			}
			if got, ok := j.cachedEgressSlot(t.Context(), 12); !ok || got != want {
				t.Fatalf("initial slot lookup = %+v, %v; want %+v", got, ok, want)
			}
			tx, err := j.db.Begin()
			mustOK(t, err)
			defer tx.Rollback()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			type result struct {
				binding egressSlotBinding
				ok      bool
			}
			read := func() <-chan result {
				done := make(chan result, 1)
				go func() {
					binding, ok := j.cachedEgressSlot(ctx, 12)
					done <- result{binding, ok}
				}()
				return done
			}
			select {
			case hit := <-read():
				if !hit.ok || hit.binding != want {
					t.Fatalf("warm lookup = %+v; want cached slot", hit)
				}
			case <-ctx.Done():
				t.Fatal("warm lookup waited for SQLite")
			}

			_, err = tx.Exec("DELETE FROM authority WHERE key=?", key)
			mustOK(t, err)
			var raw []byte
			// During the revocation a WAL reader still sees the old receipt.
			mustOK(t, j.reader().QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", key).Scan(&raw))
			var wal egressSlotBinding
			mustOK(t, strictPersisted(raw, &wal))
			if wal != want {
				t.Fatalf("WAL did not expose the old slot: %+v", wal)
			}
			waits := j.db.Stats().WaitCount
			miss := read()
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for j.db.Stats().WaitCount == waits {
				select {
				case early := <-miss:
					t.Fatalf("cold lookup returned before writer outcome: %+v", early)
				case <-ctx.Done():
					t.Fatal("cold lookup did not reach the writer")
				case <-tick.C:
				}
			}

			if name == "cancel" {
				cancel()
				select {
				case got := <-miss:
					if got.ok {
						t.Fatal("cancelled lookup returned a revoked binding")
					}
				case <-time.After(time.Second):
					t.Fatal("cancelled lookup waited for the writer")
				}
				return
			}
			committed := name == "commit"
			if committed {
				mustOK(t, tx.Commit())
			} else {
				mustOK(t, tx.Rollback())
			}
			check := func(binding egressSlotBinding, ok bool) {
				t.Helper()
				if ok == committed || ok && binding != want {
					t.Fatalf("after writer %s: slot lookup = %+v, %v", name, binding, ok)
				}
			}
			select {
			case got := <-miss:
				check(got.binding, got.ok)
			case <-ctx.Done():
				t.Fatal("cold lookup remained blocked after the writer finished")
			}
			check(j.cachedEgressSlot(ctx, 12))
		})
	}
}

func TestJournalCachedEgressSlotRejectsMalformedAuthority(t *testing.T) {
	j := newCacheJournal(t)
	good := egressSlotBinding{Version: 1, SandboxID: "sandbox", Receipt: domainTestReceipt("birth", strings.Repeat("a", 64))}
	badVersion, badReceipt := good, good
	badVersion.Version = 2
	badReceipt.Receipt.Generation = 0
	raw := fixtureJSON(t, good)
	write := func(payload []byte) {
		t.Helper()
		_, err := j.db.Exec("INSERT INTO authority(key,value) VALUES('egressSlot:1',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", payload)
		mustOK(t, err)
	}
	write(raw)
	if _, ok := j.cachedEgressSlot(t.Context(), 1); !ok {
		t.Fatal("valid receipt was refused")
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"unknown field", []byte(string(raw[:len(raw)-1]) + `,"unexpected":0}`)},
		{"duplicate field", []byte(string(raw[:len(raw)-1]) + `,"version":1}`)},
		{"unsupported version", fixtureJSON(t, badVersion)},
		{"invalid receipt", fixtureJSON(t, badReceipt)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(tc.raw)
			if _, ok := j.cachedEgressSlot(t.Context(), 1); ok {
				t.Fatal("invalid slot authority was accepted")
			}
		})
	}
	write(raw)
	if got, ok := j.cachedEgressSlot(t.Context(), 1); !ok || got != good {
		t.Fatalf("repaired slot lookup = %+v, %v; want %+v", got, ok, good)
	}
}

func TestJournalCachedInstanceRowInvalidation(t *testing.T) {
	j := newCacheJournal(t)
	check := func(want core.Instance, phase string) {
		t.Helper()
		got, p, err := j.cachedInstance(t.Context(), want.ID)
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
	if _, _, err := j.cachedInstance(t.Context(), first.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("transactional delete: %v", err)
	}
	resident(second.ID)
	_, err = j.db.Exec("DELETE FROM bindings WHERE id=?", second.ID)
	mustOK(t, err)
	if _, _, err := j.cachedInstance(t.Context(), second.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("direct delete: %v", err)
	}
	resident()
}

func TestJournalCachedInstanceReconnectAndClose(t *testing.T) {
	j := newCacheJournal(t)
	first := insertCacheBinding(t, j, "first")
	second := insertCacheBinding(t, j, "second")
	_, _, err := j.cachedInstance(t.Context(), first.ID)
	mustOK(t, err)
	// The next miss reconnects during the SELECT. Neither the old entry nor
	// the result loaded across that generation change may remain cached.
	j.db.SetMaxIdleConns(0)
	j.db.SetMaxIdleConns(1)
	_, _, err = j.cachedInstance(t.Context(), second.ID)
	mustOK(t, err)
	if len(j.byID) != 0 || len(j.idByRowID) != 0 {
		t.Fatal("cache survived a connection change")
	}
	_, _, err = j.cachedInstance(t.Context(), second.ID)
	mustOK(t, err)
	_, err = j.db.Exec("UPDATE bindings SET phase='removed' WHERE id=?", second.ID)
	mustOK(t, err)
	if _, phase, err := j.cachedInstance(t.Context(), second.ID); err != nil || phase != "removed" {
		t.Fatalf("replacement connection did not invalidate: phase=%q err=%v", phase, err)
	}
	mustOK(t, j.close())
	if len(j.byID) != 0 || len(j.idByRowID) != 0 {
		t.Fatal("cache survived journal close")
	}
	if _, _, err := j.cachedInstance(t.Context(), second.ID); err == nil {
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
		if _, _, err := j.cachedInstance(b.Context(), i.ID); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, _, err := j.cachedInstance(b.Context(), i.ID); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkGateLockedCached(b *testing.B) {
	j := newCacheJournal(b)
	i := insertCacheBinding(b, j, "sandbox")
	a := &Agent{journal: j}
	if _, _, err := j.cachedInstance(b.Context(), i.ID); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		selected := guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}
		inst, phase, err := a.lockTrafficInstance(b.Context(), selected, i.Owner)
		if err != nil {
			b.Fatal(err)
		}
		err = a.gateLocked(b.Context(), &inst, phase, selected.GuestPort, false, false)
		a.mu.Unlock()
		if err != nil {
			b.Fatal(err)
		}
	}
}
