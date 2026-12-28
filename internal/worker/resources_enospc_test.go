package worker

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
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
	return openStateReserveResourcesWithConfig(t, NodeResourceConfig{})
}

func openStateReserveResourcesWithConfig(t *testing.T, cfg NodeResourceConfig) (*NodeResources, *stateReserveReader) {
	t.Helper()
	cfg.StateDir, cfg.MemoryPoolBytes = filepath.Join(t.TempDir(), "state"), 1<<30
	r := &stateReserveReader{numericResources: numericReader(), availBytes: 65 << 20, freeInodes: 1024, inodes: 4096}
	n, err := openNodeResources(cfg, r, time.Hour)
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
	withLedgerConnector(t, handle, fail, probe)
}

func withLedgerConnector(t *testing.T, handle **sql.DB, connector driver.Connector, probe func()) {
	t.Helper()
	healthy := *handle
	fault := sql.OpenDB(connector)
	*handle = fault
	defer func() {
		*handle = healthy
		fcMust(t, fault.Close())
	}()
	probe()
}

// Inject one failure at a selected query or after a real SQLite COMMIT,
// or pause a successful query before returning its rows.
type sqliteLedgerGate struct {
	dr          sqlite3.SQLiteDriver
	dsn, prefix string
	beforeQuery func(context.Context) error
	afterQuery  func(string)
	afterCommit func() error
}

func (g *sqliteLedgerGate) Driver() driver.Driver { return &g.dr }

func (g *sqliteLedgerGate) Connect(context.Context) (driver.Conn, error) {
	conn, err := g.dr.Open(g.dsn)
	if err != nil {
		return nil, err
	}
	return &sqliteLedgerGatedConn{SQLiteConn: conn.(*sqlite3.SQLiteConn), gate: g}, nil
}

type sqliteLedgerGatedConn struct {
	*sqlite3.SQLiteConn
	gate *sqliteLedgerGate
}

func (c *sqliteLedgerGatedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.gate.beforeQuery != nil && strings.HasPrefix(query, c.gate.prefix) {
		f := c.gate.beforeQuery
		c.gate.beforeQuery = nil
		if err := f(ctx); err != nil {
			return nil, err
		}
	}
	rows, err := c.SQLiteConn.QueryContext(ctx, query, args)
	if err == nil && c.gate.afterQuery != nil {
		c.gate.afterQuery(query)
	}
	return rows, err
}

func (c *sqliteLedgerGatedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.SQLiteConn.BeginTx(ctx, opts)
	if err != nil || c.gate.afterCommit == nil {
		return tx, err
	}
	f := c.gate.afterCommit
	c.gate.afterCommit = nil
	return sqliteLedgerGatedCommit{Tx: tx, after: f}, nil
}

type sqliteLedgerGatedCommit struct {
	driver.Tx
	after func() error
}

func (tx sqliteLedgerGatedCommit) Commit() error {
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	return tx.after()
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

func requireLedgerResident(t *testing.T, n *NodeResources, sid, phase string, charge int64, reason string) {
	t.Helper()
	var gotPhase, gotReason string
	var gotCharge int64
	err := n.readHandle().QueryRow("SELECT phase,charged,reason FROM resident WHERE sid=?", sid).Scan(&gotPhase, &gotCharge, &gotReason)
	if phase == "" && errors.Is(err, sql.ErrNoRows) {
		return
	}
	fcMust(t, err)
	if gotPhase != phase || gotCharge != charge || gotReason != reason {
		t.Fatalf("resident %q: phase=%q charge=%d reason=%q; want phase=%q charge=%d reason=%q",
			sid, gotPhase, gotCharge, gotReason, phase, charge, reason)
	}
}

func requireLedgerWriterRecovered(t *testing.T, n *NodeResources, committed int64) {
	t.Helper()
	var seq int
	fcMust(t, n.readHandle().QueryRow("SELECT value FROM metadata WHERE key='ledger_health_seq'").Scan(&seq))
	if s, a := n.Status(), n.Admission(1000, 64<<20); seq != 1 || s.CommittedMemoryBytes != committed || !a.Accepting {
		t.Fatalf("writer did not reopen with settled commitment: seq=%d status=%+v admission=%+v", seq, s, a)
	}
}

func TestStartupFinishRetriesUnownedLedgerSettlement(t *testing.T) {
	const sid, owner, declared = "startup", "/owned/home", 64 << 20
	for _, tc := range []struct {
		name          string
		existing      bool
		fault         sqlite3.Error
		startupCharge int64
		wantPhase     string
	}{
		{"delete fresh reservation on busy", false, sqlite3.Error{Code: sqlite3.ErrBusy}, declared, ""},
		{"restore prior reservation on full", true, sqlite3.Error{Code: sqlite3.ErrFull}, 16 << 20, "resident"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NodeResourceConfig{}
			if tc.existing {
				cfg.MemoryPolicy, cfg.StartupMemoryPercent = MeasuredHeadroom, 25
			}
			n, _ := openStateReserveResourcesWithConfig(t, cfg)
			if tc.existing {
				prior, err := n.Acquire(t.Context(), sid, owner, 1000, declared)
				fcMust(t, err)
				fcMust(t, prior.Finish(true, true))
			}
			claim, err := n.Acquire(t.Context(), sid, owner, 1000, declared)
			fcMust(t, err)
			withLedgerProbeFailure(t, &n.db, func() error { return tc.fault }, func() {
				if err := claim.Finish(false, false); !errors.Is(err, tc.fault) {
					t.Fatalf("Finish did not report the failed settlement: %v", err)
				}
			})
			requireLedgerAdmissionFenced(t, n)
			requireLedgerResident(t, n, sid, "reserved", tc.startupCharge, "")
			if s := n.Status(); s.CommittedMemoryBytes != tc.startupCharge || s.ClaimedCPU != 0 || s.PendingMemoryBytes != 0 {
				t.Fatalf("failed cleanup did not retain only the durable debit: %+v", s)
			}

			n.observeSample()
			requireLedgerResident(t, n, sid, tc.wantPhase, 0, "")
			requireLedgerWriterRecovered(t, n, 0)
		})
	}
}

func TestStartupFinishRetriesUnknownCustodyPromotion(t *testing.T) {
	const sid, owner, declared = "unknown", "/owned/home", 64 << 20
	n, _ := openStateReserveResourcesWithConfig(t, NodeResourceConfig{
		MemoryPolicy: MeasuredHeadroom, StartupMemoryPercent: 25,
	})
	claim, err := n.Acquire(t.Context(), sid, owner, 1000, declared)
	fcMust(t, err)
	fcMust(t, claim.BeginNative())
	_ = claim.markNativeCustodyUnknown(errors.New("launcher lost the accepted birth"))
	busy := sqlite3.Error{Code: sqlite3.ErrBusy}
	withLedgerProbeFailure(t, &n.db, func() error { return busy }, func() {
		if err := claim.Finish(false, false); !errors.Is(err, busy) {
			t.Fatalf("Finish did not report the failed promotion: %v", err)
		}
		n.observeSample()
		requireLedgerAdmissionFenced(t, n)
		requireLedgerResident(t, n, sid, "native-starting", 16<<20, startupCustodyPendingReason)
		if s := n.Status(); s.CommittedMemoryBytes != declared || s.PendingMemoryBytes != 0 || s.ClaimedCPU != 0 || !n.NativeCustodyUnknown(sid) {
			t.Fatalf("unknown birth did not retain the full charge while promotion was blocked: %+v", s)
		}
	})

	n.observeSample()
	requireLedgerResident(t, n, sid, "unknown", declared, startupCustodyUnknownReason)
	requireLedgerWriterRecovered(t, n, declared)
	if !n.NativeCustodyUnknown(sid) {
		t.Fatal("writer recovery released the unknown birth's custody fence")
	}
}

func TestStartupFinishDoesNotRetryOrdinaryRetainedClaims(t *testing.T) {
	for _, ready := range []bool{false, true} {
		t.Run(fmt.Sprintf("ready=%t", ready), func(t *testing.T) {
			n, _ := openStateReserveResourcesWithConfig(t, NodeResourceConfig{
				MemoryPolicy: MeasuredHeadroom, StartupMemoryPercent: 25,
			})
			claim := acquireResource(t, n, "retained", 1000, 64<<20)
			busy := sqlite3.Error{Code: sqlite3.ErrBusy}
			withLedgerProbeFailure(t, &n.db, func() error { return busy }, func() {
				if err := claim.Finish(true, ready); !errors.Is(err, busy) {
					t.Fatalf("Finish did not report the failed settlement: %v", err)
				}
			})
			requireLedgerAdmissionFenced(t, n)

			n.observeSample()
			requireLedgerResident(t, n, claim.sid, "reserved", 16<<20, "")
			requireLedgerWriterRecovered(t, n, 16<<20)
		})
	}
}

func TestStartupFinishUnprovenSpaceFailureRemainsStructural(t *testing.T) {
	const sid, owner, declared = "startup", "/owned/home", 64 << 20
	for _, tc := range []struct {
		name      string
		existing  bool
		wantPhase string
		errno     unix.Errno
	}{
		{"delete fresh reservation", false, "", unix.ENOSPC},
		{"restore prior reservation", true, "resident", unix.ENOSPC},
		{"delete over quota", false, "", unix.EDQUOT},
		{"restore over quota", true, "resident", unix.EDQUOT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _ := openStateReserveResourcesWithConfig(t, NodeResourceConfig{
				MemoryPolicy: MeasuredHeadroom, StartupMemoryPercent: 25,
			})
			if tc.existing {
				prior, err := n.Acquire(t.Context(), sid, owner, 1000, declared)
				fcMust(t, err)
				fcMust(t, prior.Finish(true, true))
			}
			claim, err := n.Acquire(t.Context(), sid, owner, 1000, declared)
			fcMust(t, err)
			u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
			ioErr := sqlite3.Error{Code: sqlite3.ErrIoErr, SystemErrno: tc.errno}
			gate := &sqliteLedgerGate{dsn: u.String() + "?mode=rw&_busy_timeout=0&_txlock=immediate",
				afterCommit: func() error { return ioErr }}
			withLedgerConnector(t, &n.db, gate, func() {
				err := claim.Finish(false, false)
				if !errors.Is(err, ioErr) || isRetryableLedgerError(err) || !strings.Contains(err.Error(), "commit outcome is unproven") {
					t.Fatalf("post-write I/O failure lost its structural classification: %v", err)
				}
			})

			requireLedgerResident(t, n, sid, tc.wantPhase, 0, "")
			n.observeSample()
			requireLedgerAdmissionFenced(t, n)
			if s := n.Status(); claim.retryFinish || n.ledgerErrRecoverable || s.CommittedMemoryBytes != 16<<20 {
				t.Fatalf("ambiguous commit retried or refunded: retry=%t recoverable=%t status=%+v", claim.retryFinish, n.ledgerErrRecoverable, s)
			}
		})
	}
}

func TestResourceStatusReadFailureRecoversWithoutWriteLatch(t *testing.T) {
	n, _ := openStateReserveResources(t)
	claim := acquireResource(t, n, "retained", 1000, 64<<20)
	fcMust(t, claim.Finish(true, false))
	// Only the pending reasons query fails; the count and sample probes succeed.
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	readErr := errors.New("pending reasons unavailable")
	gate := &sqliteLedgerGate{dsn: u.String() + "?mode=ro", prefix: "SELECT sid,reason",
		beforeQuery: func(context.Context) error { return readErr }}
	withLedgerConnector(t, &n.readDB, gate, func() {
		if s := n.Status(); s.TrackedResidents != 1 || s.Reason != "node resource ledger unavailable" {
			t.Fatalf("Status did not report the pending-reasons failure: %+v", s)
		}
		requireLedgerAdmissionFenced(t, n)
		if n.ledgerErr != nil || n.ledgerErrSeq != 0 || !errors.Is(n.observeLedgerErr, readErr) {
			t.Fatalf("Status read contaminated write health: write=%v seq=%d observation=%v", n.ledgerErr, n.ledgerErrSeq, n.observeLedgerErr)
		}
	})
	n.observeSample()
	if s, a := n.Status(), n.Admission(1000, 64<<20); !a.Accepting || s.PendingReasons[claim.sid] != "startup-cleanup-pending" {
		t.Fatalf("healthy sample did not restore admission and reasons: status=%+v admission=%+v", s, a)
	}
}

func TestObserveSampleKeepsNewerStatusLedgerReadFailure(t *testing.T) {
	n, _ := openStateReserveResources(t)
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	readErr := errors.New("pending reasons unavailable")
	probing, resume := make(chan struct{}), make(chan struct{})
	gate := &sqliteLedgerGate{
		dsn:         u.String() + "?mode=ro",
		prefix:      "SELECT sid,reason",
		beforeQuery: func(context.Context) error { return readErr },
		afterQuery: func(query string) {
			if strings.HasPrefix(query, "SELECT pool,") {
				close(probing)
				<-resume
			}
		},
	}
	withLedgerConnector(t, &n.readDB, gate, func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			n.observeSample()
		}()
		select {
		case <-probing:
		case <-done:
			t.Fatal("sample never reached its successful read probe")
		}
		status := n.Status()
		close(resume)
		<-done
		if status.Reason != "node resource ledger unavailable" {
			t.Fatalf("Status did not report the read failure: %+v", status)
		}
		requireLedgerAdmissionFenced(t, n)
		if !errors.Is(n.observeLedgerErr, readErr) {
			t.Fatalf("older sample replaced the newer read failure: %v", n.observeLedgerErr)
		}
	})

	n.observeSample()
	if a := n.Admission(1000, 64<<20); !a.Accepting {
		t.Fatalf("fresh healthy sample did not reopen admission: %+v", a)
	}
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
