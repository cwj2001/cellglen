package worker

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

type stateReserveReader struct {
	*numericResources
	availBytes, freeInodes, inodes int64
}

func (r *stateReserveReader) sample(now time.Time, starting map[string]*startingRun) resourceFrame {
	f := r.numericResources.sample(now, starting)
	f.stateAvailBytes, f.stateFreeInodes, f.stateTotalInodes = r.availBytes, r.freeInodes, r.inodes
	f.stateObserved = true
	return f
}

func openStateReserveResources(t *testing.T) (*NodeResources, *stateReserveReader) {
	t.Helper()
	r := &stateReserveReader{numericResources: numericReader(), availBytes: 65 << 20, freeInodes: 1024, inodes: 4096}
	n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "state"), MemoryPoolBytes: 1 << 30}, r, time.Hour)
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, n.Close()) })
	// No real-time tick is needed: drive the same sample/publish path directly.
	n.observeSample()
	return n, r
}

func TestUnconditionalStateDirReserveFloorBlocksCreatesWithoutDiskQuota(t *testing.T) {
	n, r := openStateReserveResources(t)
	for _, tc := range []struct {
		name                      string
		avail, freeInodes, inodes int64
		accepting                 bool
	}{
		{"bytes exhausted", 32 << 20, 2048, 4096, false},
		{"inodes exhausted", 65 << 20, 1023, 4096, false},
		{"bytes exhausted without inode accounting", 32 << 20, 0, 0, false},
		{"space reclaimed without inode accounting", 65 << 20, 0, 0, true},
		{"space reclaimed", 65 << 20, 1024, 4096, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.availBytes, r.freeInodes, r.inodes = tc.avail, tc.freeInodes, tc.inodes
			n.observeSample()
			admission := n.Admission(1000, 64<<20)
			capacity := n.ObservePlacementCapacity(t.Context()).Capacity
			if admission.Accepting != tc.accepting || admission.DiskQuotaEnabled || capacity.Disk != nil {
				t.Fatalf("admission=%+v capacity=%+v", admission, capacity)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			claim, err := n.Acquire(ctx, "sandbox", "/owned/home", 1000, 64<<20)
			if tc.accepting {
				fcMust(t, err)
				fcMust(t, claim.Finish(false, false))
				if capacity.Availability != "available" {
					t.Fatalf("available space not advertised: %+v", capacity)
				}
				return
			}
			if !errors.Is(err, ErrResourceUnavailable) || !strings.Contains(err.Error(), stateReserveReason) ||
				admission.Reason != stateReserveReason || capacity.ReasonCode != "disk_limit_shrank" {
				t.Fatalf("reserve refusal not consistent: acquire=%v admission=%+v capacity=%+v", err, admission, capacity)
			}
		})
	}
}

func TestRecoverableSQLiteFullLedgerErrSelfHealsWhileCorruptionStaysLatched(t *testing.T) {
	n, r := openStateReserveResources(t)
	claim, err := n.Acquire(t.Context(), "retained", "/owned/home", 1000, 64<<20)
	fcMust(t, err)
	latch := func(err error) {
		n.mu.Lock()
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
		n.mu.Unlock()
	}
	checkClosed := func() {
		t.Helper()
		if n.Admission(1000, 64<<20).Accepting || n.ObserveCapacity(t.Context()).ReasonCode != "ledger_unavailable" {
			t.Fatal("admission reopened on an unverified ledger")
		}
	}
	probe := func() (int, error) {
		var seq int
		err := n.readHandle().QueryRow("SELECT value FROM metadata WHERE key='ledger_health_seq'").Scan(&seq)
		return seq, err
	}
	full := sqlite3.Error{Code: sqlite3.ErrFull}
	latch(full)
	r.availBytes = 32 << 20
	n.observeSample()
	checkClosed()
	r.availBytes = 65 << 20
	n.observeSample()
	checkClosed() // claim accounting is not settled yet
	if _, err := probe(); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("writer probed without a stable accounting cut: %v", err)
	}
	fcMust(t, claim.Finish(true, true))
	r.freeInodes = 1000
	n.observeSample()
	checkClosed()
	r.freeInodes = 1024
	n.observeSample()
	seq, err := probe()
	fcMust(t, err)
	if seq != 1 || !n.Admission(1000, 64<<20).Accepting || n.ObserveCapacity(t.Context()).CommittedMemoryBytes != 64<<20 {
		t.Fatalf("committed write probe did not restore admission and preserve the resident charge: seq=%d capacity=%+v", seq, n.ObserveCapacity(t.Context()))
	}

	for _, failure := range []string{"corruption then no space", "unknown runtime CPU custody"} {
		t.Run(failure, func(t *testing.T) {
			// Each structural source starts from an otherwise healthy ledger.
			n, _ := openStateReserveResources(t)
			if failure == "corruption then no space" {
				n.mu.Lock()
				n.latchLedgerErrLocked(full)
				n.latchLedgerErrLocked(sqlite3.Error{Code: sqlite3.ErrCorrupt})
				n.latchLedgerErrLocked(full)
				n.mu.Unlock()
			} else {
				claim := acquireResource(t, n, "unknown", 1000, 64<<20)
				fcMust(t, claim.Finish(true, true))
				if err := n.runtimeCPUUnknown("unknown", full); !IsStorageFullError(err) {
					t.Fatalf("expected storage error with unknown native custody: %v", err)
				}
			}
			n.observeSample()
			if n.Admission(1000, 64<<20).Accepting || n.ObserveCapacity(t.Context()).ReasonCode != "ledger_unavailable" {
				t.Fatal("structural custody error self-cleared")
			}
		})
	}
}

// Fail the connection used by a real database/sql read or write transaction,
// without depending on the duration of a SQLite lock or its busy timeout.
type ledgerProbeFailure func() error

func (f ledgerProbeFailure) Connect(context.Context) (driver.Conn, error) { return nil, f() }
func (ledgerProbeFailure) Driver() driver.Driver                          { return &sqlite3.SQLiteDriver{} }

func withLedgerProbeFailure(t *testing.T, handle **sql.DB, fail ledgerProbeFailure, probe func()) {
	t.Helper()
	healthy := *handle
	fault := sql.OpenDB(fail)
	*handle = fault
	defer func() {
		*handle = healthy
		fcMust(t, fault.Close())
	}()
	probe()
}

func latchLedgerFullForProbe(n *NodeResources) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.latchLedgerErrLocked(sqlite3.Error{Code: sqlite3.ErrFull})
	n.publishCapacityLocked()
}

func requireLedgerAdmissionFenced(t *testing.T, n *NodeResources) {
	t.Helper()
	if a, c := n.Admission(1000, 64<<20), n.ObserveCapacity(t.Context()); a.Accepting || c.ReasonCode != "ledger_unavailable" {
		t.Fatalf("unverified ledger did not fence admission: admission=%+v capacity=%+v", a, c)
	}
}

func TestObserveSampleRetriesContendedLedgerRecovery(t *testing.T) {
	busy := sqlite3.Error{Code: sqlite3.ErrBusy}
	locked := fmt.Errorf("sqlite: %w", &sqlite3.Error{Code: sqlite3.ErrLocked})
	for _, tc := range []struct {
		name   string
		err    error
		reopen bool
	}{
		{"busy", busy, true},
		{"locked", locked, true},
		{"joined contention", errors.Join(locked, busy), true},
		{"corrupt", sqlite3.Error{Code: sqlite3.ErrCorrupt}, false},
		{"not a database", sqlite3.Error{Code: sqlite3.ErrNotADB}, false},
		{"locked and corrupt", errors.Join(locked, sqlite3.Error{Code: sqlite3.ErrCorrupt}), false},
		{"other error", sqlite3.Error{Code: sqlite3.ErrIoErr}, false},
	} {
		for _, phase := range []string{"read probe", "WAL health write"} {
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				n, _ := openStateReserveResources(t)
				latchLedgerFullForProbe(n)
				handle := &n.readDB
				if phase == "WAL health write" {
					handle = &n.db
				}
				withLedgerProbeFailure(t, handle, func() error { return tc.err }, n.observeSample)
				requireLedgerAdmissionFenced(t, n)
				if tc.reopen && !IsStorageFullError(n.ledgerErr) {
					t.Fatalf("contention displaced the storage-full latch: %v", n.ledgerErr)
				}

				n.observeSample()
				if !tc.reopen {
					requireLedgerAdmissionFenced(t, n)
					return
				}
				var seq int
				fcMust(t, n.readHandle().QueryRow("SELECT value FROM metadata WHERE key='ledger_health_seq'").Scan(&seq))
				if a := n.Admission(1000, 64<<20); seq != 1 || !a.Accepting {
					t.Fatalf("healthy WAL write did not reopen admission: seq=%d admission=%+v", seq, a)
				}
			})
		}
	}
}

func TestObserveSampleContentionDoesNotClearConcurrentUnknownCustody(t *testing.T) {
	n, _ := openStateReserveResources(t)
	claim := acquireResource(t, n, "unknown", 1000, 64<<20)
	fcMust(t, claim.Finish(true, true))
	latchLedgerFullForProbe(n)

	entered, release := make(chan struct{}), make(chan struct{})
	withLedgerProbeFailure(t, &n.readDB, func() error {
		close(entered)
		<-release
		return sqlite3.Error{Code: sqlite3.ErrBusy}
	}, func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			n.observeSample()
		}()
		select {
		case <-entered:
		case <-done:
			t.Fatal("sample never reached the read probe")
		}
		cause := fmt.Errorf("unknown runtime CPU custody: %w", sqlite3.Error{Code: sqlite3.ErrFull})
		err := n.runtimeCPUUnknown("unknown", cause)
		close(release)
		<-done
		if !errors.Is(err, cause) {
			t.Fatalf("lost custody error: %v", err)
		}
	})
	requireLedgerAdmissionFenced(t, n)
	n.observeSample()
	requireLedgerAdmissionFenced(t, n)
}

func TestSQLiteBatchStorageFullPreservesCauseAndRollsBackPeers(t *testing.T) {
	db := batchDatabase(t, filepath.Join(t.TempDir(), "full.sqlite"))
	_, err := db.Exec("CREATE TABLE pressure (b BLOB)")
	fcMust(t, err)
	var pages int
	fcMust(t, db.QueryRow("PRAGMA page_count").Scan(&pages))
	fcMust(t, db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&pages))

	ctx, now := t.Context(), time.Now()
	first := &batchOp{ctx: ctx, done: make(chan error, 1), submitted: now, fn: func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO writes VALUES(42)")
		return err
	}}
	full := &batchOp{ctx: ctx, done: make(chan error, 1), submitted: now, fn: func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO pressure VALUES(zeroblob(1048576))")
		return err
	}}
	new(SQLiteBatcher).execute(db, []*batchOp{first, full})
	for _, op := range []*batchOp{first, full} {
		if err := <-op.done; !IsStorageFullError(err) {
			t.Fatalf("writer lost storage-full cause: %v", err)
		}
	}
	var count int
	fcMust(t, db.QueryRow("SELECT count(*) FROM writes").Scan(&count))
	if count != 0 {
		t.Fatal("peer transaction survived a storage-full rollback")
	}
}

func TestStorageFullErrorDoesNotHideStructuralErrors(t *testing.T) {
	full := sqlite3.Error{Code: sqlite3.ErrFull}
	for _, err := range []error{full, fmt.Errorf("wal write: %w", unix.ENOSPC), unix.EDQUOT, sqlite3.Error{Code: sqlite3.ErrIoErr, SystemErrno: unix.ENOSPC}} {
		if !IsStorageFullError(err) {
			t.Errorf("%v not classified as storage full", err)
		}
	}
	for _, err := range []error{sqlite3.Error{Code: sqlite3.ErrCorrupt, SystemErrno: unix.ENOSPC}, sqlite3.Error{Code: sqlite3.ErrIoErr}, errors.Join(full, sqlite3.Error{Code: sqlite3.ErrCorrupt})} {
		if IsStorageFullError(err) {
			t.Errorf("%v misclassified as storage full", err)
		}
	}
}
