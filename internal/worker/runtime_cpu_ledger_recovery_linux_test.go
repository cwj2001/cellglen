//go:build linux

package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

type runtimeCPURecoveryReader struct{ *stateReserveReader }

func (r runtimeCPURecoveryReader) sample(now time.Time, runs map[string]*startingRun) resourceFrame {
	f := r.stateReserveReader.sample(now, runs)
	f.disk = testDiskFrame()
	return f
}

func prepareRuntimeCPURecoveryProbe(t *testing.T, n *NodeResources) {
	t.Helper()
	n.reader = runtimeCPURecoveryReader{&stateReserveReader{numericResources: numericReader(), availBytes: 1 << 30, freeInodes: 4096, inodes: 8192}}
	if n.cfg.Disk != nil {
		_, err := n.db.Exec(`CREATE TABLE disk_policy (id INTEGER PRIMARY KEY, pool_bytes INTEGER);
			INSERT INTO disk_policy VALUES(1, 4294967296); CREATE TABLE ` + diskCacheDefinition)
		fcMust(t, err)
	}
	_, err := n.db.Exec("PRAGMA busy_timeout=0")
	fcMust(t, err)
	// Establish the CPU baseline independently of the later writer probe.
	n.observeSample()
	n.observeSample()
}

func runtimeCPURequireProbeRecovery(t *testing.T, n *NodeResources) {
	t.Helper()
	n.observeSample()
	var seq int
	fcMust(t, n.db.QueryRow("SELECT value FROM metadata WHERE key='ledger_health_seq'").Scan(&seq))
	var diskBytes, diskInodes int64
	if n.cfg.Disk != nil {
		diskBytes, diskInodes = 1<<30, n.cfg.Disk.PerSandboxHostInodes
	}
	if a := n.AdmissionWithDisk(1000, 1<<30, diskBytes, diskInodes); seq != 1 || n.ledgerErr != nil || !a.Accepting {
		t.Fatalf("writer probe did not restore admission: seq=%d ledger=%v admission=%+v", seq, n.ledgerErr, a)
	}
}

func runtimeCPUPagePressure(t *testing.T, n *NodeResources, triggers string) func() {
	t.Helper()
	_, err := n.db.Exec("CREATE TABLE ledger_pressure (blob BLOB); " + triggers)
	fcMust(t, err)
	var limit, pages int
	fcMust(t, n.db.QueryRow("PRAGMA max_page_count").Scan(&limit))
	fcMust(t, n.db.QueryRow("PRAGMA page_count").Scan(&pages))
	fcMust(t, n.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&pages))
	return func() {
		t.Helper()
		fcMust(t, n.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", limit)).Scan(&limit))
	}
}

func runtimeCPULockLedger(t *testing.T, n *NodeResources, mode string) func() {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	db, err := sql.Open("sqlite3", u.String()+"?mode=rw&_busy_timeout=0&_txlock="+mode)
	fcMust(t, err)
	t.Cleanup(func() { db.Close() })
	tx, err := db.BeginTx(t.Context(), nil)
	fcMust(t, err)
	t.Cleanup(func() { tx.Rollback() })
	return func() { fcMust(t, tx.Rollback()) }
}

func TestRuntimeCPURecoveryScanFailureCannotReopenOnWriterProbe(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "interrupted")
	runtimeCPUSQLIntent(t, n, "interrupted")
	_, err := n.db.Exec("UPDATE resident SET charged=bytes/4, phase='native-starting' WHERE sid='interrupted'")
	fcMust(t, err)
	n.committed = 256 << 20
	prepareRuntimeCPURecoveryProbe(t, n)

	// An exclusive writer in rollback mode blocks even the initial run scan.
	var mode string
	fcMust(t, n.db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode))
	unlock := runtimeCPULockLedger(t, n, "exclusive")
	fcMust(t, n.recoverRuntimeCPUCustody())
	unlock()
	if !isSQLiteContentionError(n.ledgerErr) || n.ledgerErrRecoverable {
		t.Fatalf("incomplete recovery was not latched: err=%v recoverable=%t", n.ledgerErr, n.ledgerErrRecoverable)
	}
	n.observeSample()
	requireLedgerAdmissionFenced(t, n)
	if !isSQLiteContentionError(n.ledgerErr) || n.ledgerErrRecoverable || n.observeLedgerErr != nil {
		t.Fatalf("healthy probe cleared failed run recovery: ledger=%v probe=%v", n.ledgerErr, n.observeLedgerErr)
	}
}

func TestRuntimeCPURecoveryFencesOrphanedRun(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "orphan")
	runtimeCPUSQLIntent(t, n, "orphan")
	_, err := n.db.Exec("PRAGMA foreign_keys=OFF; DELETE FROM resident; PRAGMA foreign_keys=ON")
	fcMust(t, err)
	n.committed = 0
	fcMust(t, n.recoverRuntimeCPUCustody())
	if !n.NativeCustodyUnknown("orphan") || !errors.Is(n.ledgerErr, sql.ErrNoRows) || n.ledgerErrRecoverable {
		t.Fatalf("orphaned receipt did not reach custody recovery: %v", n.ledgerErr)
	}
}

func TestRuntimeCPURecoveryRetriesRetirementReceipt(t *testing.T) {
	for _, tc := range []struct {
		name string
		code sqlite3.ErrNo
	}{
		{"busy", sqlite3.ErrBusy},
		{"full", sqlite3.ErrFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim, run, child := runtimeCPUStartupTestClaim(t, 400)
			n, sid, receipt := claim.node, claim.sid, run.Receipt()
			fcMust(t, claim.Finish(true, false))
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			run.removeDir = func(int, string) error { return os.RemoveAll(child) }
			_, _, err := n.prepareRetireRuntimeCPURunForDelete(t.Context(), sid, receipt.Spec.Home)
			fcMust(t, err)
			// Model restart after unlink but before the retirement receipt
			// and reservation removal have committed.
			fcMust(t, run.Close())
			delete(n.runtimeCPU.runs, sid)
			original, err := n.readRuntimeCPURun(sid)
			fcMust(t, err)
			if original.state != "retiring" || original.receipt != receipt {
				t.Fatalf("missing original retirement marker: %+v", original)
			}
			var charge int64
			var phase, reason string
			const resident = `SELECT charged,phase,reason FROM resident WHERE sid=?`
			fcMust(t, n.db.QueryRow(resident, sid).Scan(&charge, &phase, &reason))

			var relieve func()
			if tc.code == sqlite3.ErrFull {
				relieve = runtimeCPUPagePressure(t, n, `CREATE TRIGGER full_receipt BEFORE UPDATE ON runtime_cpu_run
					WHEN NEW.state='retired' BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END`)
			} else {
				_, err := n.db.Exec("PRAGMA busy_timeout=0")
				fcMust(t, err)
				// WAL permits the original receipt and debit reads under
				// this lock, but the final receipt write cannot begin.
				relieve = runtimeCPULockLedger(t, n, "immediate")
			}
			err = n.recoverRuntimeCPUCustody()
			relieve()
			var sqliteErr sqlite3.Error
			if !errors.As(err, &sqliteErr) || sqliteErr.Code != tc.code || n.ledgerErr != nil || n.NativeCustodyUnknown(sid) {
				t.Fatalf("incomplete recovery did not return a retryable startup error: err=%v ledger=%v unknown=%t", err, n.ledgerErr, n.NativeCustodyUnknown(sid))
			}

			var rawState, encoded, afterPhase, afterReason string
			var afterCharge int64
			fcMust(t, n.db.QueryRow("SELECT state,receipt FROM runtime_cpu_run WHERE sid=?", sid).Scan(&rawState, &encoded))
			fcMust(t, n.db.QueryRow(resident, sid).Scan(&afterCharge, &afterPhase, &afterReason))
			if rawState != "intent" || encoded != original.encoded || afterCharge != charge ||
				afterPhase != phase || afterReason != reason || n.committed != charge || charge == 0 {
				t.Fatalf("failed recovery changed intent or debit: state=%q charge=%d/%d phase=%q reason=%q", rawState, afterCharge, n.committed, afterPhase, afterReason)
			}

			if tc.code == sqlite3.ErrFull {
				_, err := n.db.Exec("DROP TRIGGER full_receipt")
				fcMust(t, err)
			}
			reopened := reopenRuntimeCPUStartup(t, n, n.runtimeCPU.receipt, 400)
			record, err := reopened.readRuntimeCPURun(sid)
			fcMust(t, err)
			receipt.Configured, receipt.Retired = false, true
			if record.state != "retired" || record.receipt != receipt || reopened.committed != charge ||
				reopened.ledgerErr != nil || reopened.NativeCustodyUnknown(sid) {
				t.Fatalf("retry did not settle the original receipt without refund: record=%+v charge=%d ledger=%v", record, reopened.committed, reopened.ledgerErr)
			}
			fcMust(t, reopened.ConfirmAbsent(sid, receipt.Spec.Home))
			if reopened.committed != 0 {
				t.Fatalf("confirmed removal retained the charge: %d", reopened.committed)
			}
		})
	}
}

func TestRuntimeCPUFailedWeightRetriesOnlyUnknownCharge(t *testing.T) {
	for _, full := range []bool{true, false} {
		name := "busy"
		if full {
			name = "full"
		}
		t.Run(name, func(t *testing.T) {
			claim, run, child := runtimeCPUStartupTestClaim(t, 1200)
			n := claim.node
			prepareRuntimeCPURecoveryProbe(t, n)
			var relieve func()
			if full {
				relieve = runtimeCPUPagePressure(t, n, `CREATE TRIGGER full_unknown BEFORE UPDATE ON resident
					WHEN NEW.reason='runtime-cpu-original-custody-unknown'
					BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END;`)
			} else {
				relieve = runtimeCPULockLedger(t, n, "immediate")
			}
			err := claim.Finish(true, true)
			if !errors.Is(err, errRuntimeCPUWeightMismatch) {
				t.Fatalf("did not exercise a failed weight readback: %v", err)
			}
			check := func(durable bool) {
				t.Helper()
				if !durable {
					requireLedgerAdmissionFenced(t, n)
				} else if n.ledgerErr != nil || !n.Admission(1000, 1<<30).Accepting {
					t.Fatalf("healthy writer left node fenced: %v", n.ledgerErr)
				}
				var phase, reason string
				var charged, declared int64
				fcMust(t, n.db.QueryRow("SELECT phase,reason,charged,bytes FROM resident WHERE sid=?", claim.sid).Scan(&phase, &reason, &charged, &declared))
				if n.ledgerErrRecoverable == durable || n.committed != declared || n.ObserveCapacity(t.Context()).CommittedMemoryBytes != declared ||
					n.cpu != 0 || n.pending != 0 || n.runtimeCPU.runs[claim.sid] != run || !n.NativeCustodyUnknown(claim.sid) || n.fencedCPU != 1000 {
					t.Fatalf("lost full commitment, original custody or SID fence: %+v", n.Status())
				}
				if durable {
					if phase != "unknown" || reason != runtimeCPUCustodyUnknownReason || charged != declared || n.claims[claim.sid] != nil {
						t.Fatalf("promotion not durable: %s %s charged=%d", phase, reason, charged)
					}
				} else if charged != 256<<20 || phase != "native-starting" {
					t.Fatalf("fault did not roll back promotion: %s %s charged=%d", phase, reason, charged)
				}
			}
			check(false)
			// Restore the original boost so an accidental retry could write.
			runtimeCPUTestWrite(t, child, "cpu.weight", "1200\n")
			n.observeSample()
			check(false)
			relieve()
			n.observeSample()
			check(true)
			n.observeSample()
			check(true)
			weight, err := os.ReadFile(filepath.Join(child, "cpu.weight"))
			fcMust(t, err)
			if strings.TrimSpace(string(weight)) != "1200" {
				t.Fatalf("reconciliation retried the weight write: %q", weight)
			}
		})
	}
}

func TestRuntimeCPUFailedWeightAndChargeReopen(t *testing.T) {
	for _, tc := range []struct {
		name               string
		cgroupOK, writerOK bool
	}{
		{"recovered", true, true},
		{"charge write fails", true, false},
		{"weight mismatch", false, true},
		{"both still failing", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// An ordinary file retains the suffix of 1200 on the write of
			// 100, so Finish fails on the actual post-write readback.
			claim, run, child := runtimeCPUStartupTestClaim(t, 1200)
			first := claim.node
			first.reader = custodyRegistrationReader{numericReader()}
			claim.nativeIntent, claim.startAttempted, claim.runtimeCPUOperation = true, true, run.Receipt().Spec.OperationID
			birth := RunIdentity{PID: 1234, StartTicks: 42}
			fcMust(t, claim.Register(birth, "/pinned/native"))
			_, err := first.db.Exec(`CREATE TRIGGER reject_charge BEFORE UPDATE OF charged ON resident
				WHEN NEW.charged=NEW.bytes BEGIN SELECT RAISE(ABORT,'charge unavailable'); END`)
			fcMust(t, err)
			err = claim.Finish(true, true)
			if !errors.Is(err, errRuntimeCPUWeightMismatch) || !strings.Contains(err.Error(), "charge unavailable") || first.committed != claim.declaredMemory {
				t.Fatalf("expected both settlement failures with full RAM retained: err=%v committed=%d", err, first.committed)
			}
			var phase, reason string
			var pid, ticks, charged int64
			query := "SELECT phase,reason,pid,start_ticks,charged FROM resident WHERE sid=?"
			fcMust(t, first.db.QueryRow(query, claim.sid).Scan(&phase, &reason, &pid, &ticks, &charged))
			if phase != "native-starting" || reason != startupCustodyPendingReason || pid != int64(birth.PID) || ticks != int64(birth.StartTicks) || charged != claim.memory || charged >= claim.declaredMemory {
				t.Fatalf("lost registered interrupted startup: %s/%s birth=%d/%d charged=%d", phase, reason, pid, ticks, charged)
			}
			if tc.cgroupOK {
				runtimeCPUTestWrite(t, child, "cpu.weight", "100\n")
			}
			if tc.writerOK {
				_, err = first.db.Exec("DROP TRIGGER reject_charge")
				fcMust(t, err)
			}
			n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, 1200)
			fcMust(t, n.db.QueryRow(query, claim.sid).Scan(&phase, &reason, &pid, &ticks, &charged))
			want := claim.memory
			if tc.writerOK {
				want = claim.declaredMemory
			}
			healthy := tc.cgroupOK && tc.writerOK
			if charged != want || n.committed != claim.declaredMemory || n.ObserveCapacity(t.Context()).CommittedMemoryBytes != claim.declaredMemory ||
				(n.ledgerErr == nil) != tc.writerOK || n.NativeCustodyUnknown(claim.sid) == healthy {
				t.Fatalf("reopen weakened registered custody: charged=%d committed=%d fence=%v ledger=%v", charged, n.committed, n.indeterminateCustody, n.ledgerErr)
			}
			if !healthy {
				if !tc.writerOK {
					requireLedgerAdmissionFenced(t, n)
				} else if !n.Admission(1000, 1<<30).Accepting || n.fencedCPU != 1000 {
					t.Fatalf("weight drift fenced unrelated SIDs: %+v", n.Status())
				}
				if n.indeterminateCustody[claim.sid] != claim.declaredMemory || n.ledgerErrRecoverable {
					t.Fatalf("failed recovery retained a partial or recoverable fence: %+v", n.Status())
				}
			} else if phase != "native-starting" || reason != startupCustodyPendingReason || !n.Admission(1000, 1<<30).Accepting {
				t.Fatalf("charge repair changed the original startup or blocked admission: %s/%s %+v", phase, reason, n.Status())
			}
		})
	}
}

func TestRuntimeCPUAsyncCustodyLossSurvivesClaimFinish(t *testing.T) {
	claim, _, _ := runtimeCPURetirementClaim(t, true)
	n := claim.node
	cause := errors.New("guarded kill failed")
	if err := n.markNativeCustodyUnknown(claim.sid, cause); !IsIndeterminateCustody(err) || !errors.Is(err, cause) {
		t.Fatalf("lost guarded kill refusal: %v", err)
	}
	if err := claim.Finish(true, true); !IsIndeterminateCustody(err) {
		t.Fatalf("finish allowed ready publication after custody loss: %v", err)
	}
	if !n.AdmissionWithDisk(1000, 1<<30, claim.diskBytes, claim.diskInodes).Accepting {
		t.Fatalf("async custody loss blocked unrelated SIDs: %+v", n.Status())
	}
	var charge int64
	var reason, diskReason string
	fcMust(t, n.db.QueryRow(`SELECT charged,r.reason,d.reason FROM resident r JOIN disk_resident d USING(sid)
		WHERE sid=?`, claim.sid).Scan(&charge, &reason, &diskReason))
	if !n.NativeCustodyUnknown(claim.sid) || n.ledgerErrRecoverable || n.ledgerErr != nil || n.fencedCPU != 1000 ||
		n.committed != claim.declaredMemory || charge != n.committed || reason != runtimeCPUCustodyUnknownReason || diskReason != reason {
		t.Fatalf("finish weakened runtimeCPU custody: status=%+v charge=%d reasons=%s/%s", n.Status(), charge, reason, diskReason)
	}
}

func TestRuntimeCPUUnknownWithoutClaimKeepsChargeOnWriteFailure(t *testing.T) {
	claim, run, child := runtimeCPURetirementClaim(t, false)
	n := claim.node
	fcMust(t, claim.Finish(true, true))
	fcMust(t, os.Rename(child, child+"-original"))
	// Leave the independent reader available, but make even BEGIN fail on
	// the writer. Retirement must use the debit authenticated with the owner.
	n.readDB = n.db
	withLedgerProbeFailure(t, &n.db, func() error { return sqlite3.Error{Code: sqlite3.ErrFull} }, func() {
		for range 2 {
			err := n.ConfirmAbsent(claim.sid, run.Receipt().Spec.Home)
			writeErr, failed := errors.AsType[sqlite3.Error](err)
			if !IsIndeterminateCustody(err) || !failed || writeErr.Code != sqlite3.ErrFull ||
				n.indeterminateCustody[claim.sid] != claim.declaredMemory || n.committed != claim.declaredMemory {
				t.Fatalf("lost or double counted RAM for an unverified resident: committed=%d fence=%v err=%v", n.committed, n.indeterminateCustody, err)
			}
		}
	})
}

func TestRuntimeCPUBeginNativeTransientIntentCleansClaimAndReopens(t *testing.T) {
	for _, full := range []bool{true, false} {
		name, retryable := "busy", isSQLiteContentionError
		if full {
			name, retryable = "full", IsStorageFullError
		}
		t.Run(name, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			n.cfg.StartupMemoryPercent = 100
			runtimeCPUEnrollSQL(t, n)
			prepareRuntimeCPURecoveryProbe(t, n)
			claim, err := n.Acquire(t.Context(), "fresh", "/owned/home", 1000, 1<<30)
			fcMust(t, err)
			var relieve func()
			if full {
				relieve = runtimeCPUPagePressure(t, n, `CREATE TRIGGER full_intent BEFORE INSERT ON runtime_cpu_run
					BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END;
					CREATE TRIGGER full_cleanup BEFORE DELETE ON resident
					BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END;`)
			} else {
				relieve = runtimeCPULockLedger(t, n, "immediate")
			}
			if err := claim.BeginNative(); !retryable(err) || claim.nativeIntent || claim.runtimeCPUUnknown || !n.ledgerErrRecoverable {
				t.Fatalf("failed intent was mistaken for a group operation: err=%v ledger=%v", err, n.ledgerErr)
			}
			if err := claim.Finish(false, false); !retryable(err) {
				t.Fatalf("expected deferred no-effect cleanup, got %v", err)
			}
			n.observeSample()
			requireLedgerAdmissionFenced(t, n)
			var reservations, intents int
			const counts = `SELECT (SELECT count(*) FROM resident), (SELECT count(*) FROM runtime_cpu_run)`
			fcMust(t, n.db.QueryRow(counts).Scan(&reservations, &intents))
			if reservations != 1 || intents != 0 || n.committed != 1<<30 || n.cpu != 0 || n.pending != 0 || n.claims[claim.sid] != claim {
				t.Fatalf("failed cleanup refunded the durable promise or kept startup debits: rows=%d/%d committed=%d cpu=%d pending=%d", reservations, intents, n.committed, n.cpu, n.pending)
			}
			relieve()
			if full {
				_, err = n.db.Exec("DROP TRIGGER full_intent; DROP TRIGGER full_cleanup")
				fcMust(t, err)
			}
			runtimeCPURequireProbeRecovery(t, n)
			fcMust(t, n.db.QueryRow(counts).Scan(&reservations, &intents))
			if reservations != 0 || intents != 0 || n.committed != 0 || n.claims[claim.sid] != nil {
				t.Fatalf("retry did not settle exactly the failed claim: rows=%d/%d committed=%d", reservations, intents, n.committed)
			}
			next, err := n.Acquire(t.Context(), claim.sid, "/owned/home", 1000, 1<<30)
			fcMust(t, err)
			fcMust(t, next.Finish(false, false))
		})
	}
}

func reacquireRuntimeCPUForRetirement(t *testing.T, original *StartupClaim, run *RuntimeCPURun) *StartupClaim {
	t.Helper()
	n := original.node
	fcMust(t, original.Finish(true, true))
	_, err := n.db.Exec("UPDATE resident SET pid=?,start_ticks=1 WHERE sid=?", math.MaxInt32, original.sid)
	fcMust(t, err)
	claim, err := n.AcquireWithDisk(t.Context(), original.sid, run.Receipt().Spec.Home, 1000, 1<<30, original.diskBytes, original.diskInodes)
	fcMust(t, err)
	return claim
}

func TestRuntimeCPURetirementReceiptTransientPreservesCustodyAndCharge(t *testing.T) {
	for _, full := range []bool{true, false} {
		name, retryable := "busy", isSQLiteContentionError
		if full {
			name, retryable = "full", IsStorageFullError
		}
		t.Run(name, func(t *testing.T) {
			original, run, child := runtimeCPURetirementClaim(t, true)
			n, sid, receipt := original.node, original.sid, run.Receipt()
			prepareRuntimeCPURecoveryProbe(t, n)
			claim := reacquireRuntimeCPUForRetirement(t, original, run)
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			allowRuntimeCPURemoval(t, run, child)
			remove := run.removeDir
			var relieve func()
			if full {
				relieve = runtimeCPUPagePressure(t, n, `CREATE TRIGGER full_receipt BEFORE UPDATE ON runtime_cpu_run
					WHEN NEW.state='retired' BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END;
					CREATE TRIGGER full_promotion BEFORE UPDATE ON resident WHEN NEW.reason='runtime-cpu-retirement-pending'
					BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END;`)
			}
			unlinks := 0
			run.removeDir = func(fd int, name string) error {
				unlinks++
				if !full {
					relieve = runtimeCPULockLedger(t, n, "immediate")
				}
				return remove(fd, name)
			}
			if err := claim.BeginNative(); !retryable(err) || claim.nativeIntent || claim.runtimeCPUUnknown || !n.ledgerErrRecoverable {
				t.Fatalf("failed retirement receipt became unknown custody: err=%v ledger=%v", err, n.ledgerErr)
			}
			record, err := n.readRuntimeCPURun(sid)
			fcMust(t, err)
			if record.receipt != receipt || !run.Receipt().Retired || n.runtimeCPU.runs[sid] != run || unlinks != 1 {
				t.Fatalf("failed persistence lost original in-memory retirement: durable=%+v unlinks=%d", record, unlinks)
			}
			fcMust(t, claim.Finish(false, false))
			n.observeSample()
			requireLedgerAdmissionFenced(t, n)
			if n.cpu != 0 || n.pending != 0 || n.committed != 256<<20 || n.claims[sid] != nil {
				t.Fatalf("failed retirement released the durable forecast or retained startup resources: %+v", n.Status())
			}
			relieve()
			if full {
				_, err = n.db.Exec("DROP TRIGGER full_receipt; DROP TRIGGER full_promotion")
				fcMust(t, err)
			}
			runtimeCPURequireProbeRecovery(t, n)
			var charge int64
			var reason, diskReason string
			fcMust(t, n.db.QueryRow(`SELECT charged,r.reason,d.reason FROM resident r JOIN disk_resident d USING(sid) WHERE sid=?`, sid).Scan(&charge, &reason, &diskReason))
			if charge != 1<<30 || n.committed != charge || reason != runtimeCPURetirementPendingReason || diskReason != reason {
				t.Fatalf("writer reopened before settling the original promise: charge=%d committed=%d reasons=%q/%q", charge, n.committed, reason, diskReason)
			}
			fcMust(t, n.ConfirmAbsent(sid, receipt.Spec.Home))
			if unlinks != 1 || n.runtimeCPU.runs[sid] != nil || n.committed != 0 || n.committedDiskBytes != 0 || n.committedDiskInodes != 0 {
				t.Fatalf("retry retired twice or did not refund the original promise: unlinks=%d status=%+v", unlinks, n.Status())
			}
		})
	}
}

func TestRuntimeCPUReadContentionDoesNotLoseKnownCustody(t *testing.T) {
	for _, cutpoint := range []string{"owner", "original receipt"} {
		t.Run(cutpoint, func(t *testing.T) {
			var n *NodeResources
			var claim *StartupClaim
			var run *RuntimeCPURun
			prefix := "SELECT owner FROM resident WHERE sid="
			if cutpoint == "original receipt" {
				original, originalRun, child := runtimeCPURetirementClaim(t, false)
				n, run = original.node, originalRun
				prepareRuntimeCPURecoveryProbe(t, n)
				claim = reacquireRuntimeCPUForRetirement(t, original, run)
				runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
				allowRuntimeCPURemoval(t, run, child)
				prefix = "SELECT c.owner,c.operation,c.receipt,c.state,r.owner"
			} else {
				n = runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
				runtimeCPUEnrollSQL(t, n)
				prepareRuntimeCPURecoveryProbe(t, n)
				var err error
				claim, err = n.Acquire(t.Context(), "fresh", "/owned/home", 1000, 1<<30)
				fcMust(t, err)
			}
			var journalMode string
			fcMust(t, n.db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&journalMode))
			if journalMode != "delete" {
				t.Fatalf("exclusive lock fixture requires rollback journal, got %q", journalMode)
			}
			u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
			var unlock func()
			g := &sqliteLedgerGate{dsn: u.String() + "?mode=ro&_busy_timeout=0", prefix: prefix, beforeQuery: func(context.Context) error {
				unlock = runtimeCPULockLedger(t, n, "exclusive")
				return nil
			}}
			n.readDB = sql.OpenDB(g)
			n.readDB.SetMaxOpenConns(1)
			t.Cleanup(func() { n.readDB.Close() })
			if err := claim.BeginNative(); !isSQLiteContentionError(err) || unlock == nil || claim.nativeIntent || claim.runtimeCPUUnknown || !n.ledgerErrRecoverable {
				t.Fatalf("read contention was not retryable at %s: err=%v ledger=%v", cutpoint, err, n.ledgerErr)
			}
			unlock()
			fcMust(t, claim.Finish(false, false))
			runtimeCPURequireProbeRecovery(t, n)
			if run == nil {
				if n.committed != 0 || n.knownResidents[claim.sid] {
					t.Fatal("unsent intent kept its reservation")
				}
				return
			}
			record, err := n.readRuntimeCPURun(claim.sid)
			fcMust(t, err)
			if record.receipt != run.Receipt() || n.runtimeCPU.runs[claim.sid] != run || n.committed != 1<<30 {
				t.Fatal("failed original read lost custody or its full promise")
			}
			fcMust(t, n.ConfirmAbsent(claim.sid, record.owner))
			if n.committed != 0 || !run.Receipt().Retired {
				t.Fatal("could not retry retirement after read contention cleared")
			}
		})
	}
}

func TestRuntimeCPURetireNoSpaceRequiresProvenCustody(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		name := "retained"
		if mismatch {
			name = "mismatched"
		}
		t.Run(name, func(t *testing.T) {
			original, run, child := runtimeCPURetirementClaim(t, false)
			n := original.node
			prepareRuntimeCPURecoveryProbe(t, n)
			claim := reacquireRuntimeCPUForRetirement(t, original, run)
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			run.removeDir = func(int, string) error {
				if mismatch {
					fcMust(t, os.Rename(child, child+"-original"))
					fcMust(t, os.Mkdir(child, 0700))
				}
				return unix.ENOSPC
			}
			err := claim.BeginNative()
			if !errors.Is(err, unix.ENOSPC) || claim.nativeIntent || claim.runtimeCPUUnknown != mismatch || n.ledgerErrRecoverable == mismatch {
				t.Fatalf("Retire misclassified original custody: err=%v ledger=%v", err, n.ledgerErr)
			}
			fcMust(t, claim.Finish(false, false))
			if mismatch {
				n.observeSample()
				var reason string
				fcMust(t, n.db.QueryRow("SELECT reason FROM resident WHERE sid=?", claim.sid).Scan(&reason))
				if reason != runtimeCPUCustodyUnknownReason || run.Receipt().Retired || n.runtimeCPU.runs[claim.sid] != run || n.committed != 1<<30 {
					t.Fatalf("lost original mismatched group promise: reason=%q charge=%d", reason, n.committed)
				}
				requireLedgerAdmissionFenced(t, n)
				return
			}
			runtimeCPURequireProbeRecovery(t, n)
			allowRuntimeCPURemoval(t, run, child)
			fcMust(t, n.ConfirmAbsent(claim.sid, run.Receipt().Spec.Home))
			if n.committed != 0 || !run.Receipt().Retired {
				t.Fatal("retirement was not retryable with the original handle")
			}
		})
	}
}

func TestRuntimeCPUAmbiguousIntentFailureStaysFenced(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	prepareRuntimeCPURecoveryProbe(t, n)
	claim, err := n.Acquire(t.Context(), "fresh", "/owned/home", 1000, 1<<30)
	fcMust(t, err)
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	g := &sqliteLedgerGate{dsn: u.String() + "?mode=rw&_busy_timeout=0&_txlock=immediate&_synchronous=FULL&_foreign_keys=on",
		afterCommit: func() error { return sqlite3.Error{Code: sqlite3.ErrIoErr, SystemErrno: unix.ENOSPC} }}
	n.db = sql.OpenDB(g)
	n.db.SetMaxOpenConns(1)
	t.Cleanup(func() { n.db.Close() })
	if err := claim.BeginNative(); err == nil || !strings.Contains(err.Error(), "commit outcome is unproven") || claim.nativeIntent || !claim.runtimeCPUUnknown {
		t.Fatalf("ambiguous intent commit did not fail closed before mkdir: %v", err)
	}
	fcMust(t, claim.Finish(false, false))
	n.observeSample()
	var reason string
	var intents int
	fcMust(t, n.db.QueryRow(`SELECT reason,(SELECT count(*) FROM runtime_cpu_run) FROM resident WHERE sid=?`, claim.sid).Scan(&reason, &intents))
	if n.ledgerErrRecoverable || n.committed != 1<<30 || reason != runtimeCPUCustodyUnknownReason || intents != 1 || n.runtimeCPU.runs[claim.sid] != nil {
		t.Fatalf("ambiguous commit failure lost its fence or promise: charge=%d reason=%q intents=%d", n.committed, reason, intents)
	}
	requireLedgerAdmissionFenced(t, n)
}
