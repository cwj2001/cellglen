//go:build linux

package worker

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

func custodyTestAuthority(t *testing.T, policy MemoryPolicy) *NodeResources {
	t.Helper()
	_, path, id := runtimeCPUTestRoot(t)
	boot, err := runtimeCPUReadBootID()
	fcMust(t, err)
	r := RuntimeCPUReceipt{BootID: boot, RootPath: path, Root: id, ParentLimit: RuntimeCPULimit{400000, 100000}}
	runtimeCPUTestWrite(t, path, "cpu.max", "400000 100000\n")
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	n.runtimeCPU.root, n.runtimeCPU.receipt = runtimeCPUAuthorityRoot(t, r), r
	n.cfg.RuntimeCPU.Root, n.cfg.RuntimeCPU.ScaleByVCPU = path, true
	n.cfg.MemoryPolicy, n.cfg.StartupMemoryPercent = policy, 100
	if policy == MeasuredHeadroom {
		n.cfg.StartupMemoryPercent = 25
	}
	n.cfg.StartupCPUMilliPerVCPU = 1000
	n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}
	runtimeCPUEnrollSQL(t, n)
	n.publishCapacityLocked()
	return n
}

func TestRuntimeCPUFenceQuotaAndSignedDeficits(t *testing.T) {
	for _, tc := range []struct {
		quota, period uint64
		want          int64
	}{
		{1001, 100000, 11}, {math.MaxInt64, 1000, math.MaxInt64},
		{math.MaxInt64, 1000000, 9223372036854776}, {math.MaxUint64 - 1, math.MaxUint64, 1000},
	} {
		if got := quotaToMilli(tc.quota, tc.period); got != tc.want {
			t.Fatalf("%d/%d: %d, want %d", tc.quota, tc.period, got, tc.want)
		}
	}
	s := capacitySnapshot{freeCPU: -7, cpu: 3, fencedCPU: math.MaxInt64}
	if cpu, _ := s.prospectiveBudget(0); cpu != math.MinInt64 {
		t.Fatalf("negative CPU deficit wrapped: %d", cpu)
	}
	n := &NodeResources{runtimeCPU: &runtimeCPUResources{}}
	n.fenceCPULocked("wide", math.MaxInt64-10)
	n.fenceCPULocked("other", 2000)
	n.fenceCPULocked("other", 1000)
	if n.fencedCPU != math.MaxInt64 {
		t.Fatalf("sum overflow minted capacity: %d", n.fencedCPU)
	}
	n.refundFencedCPULocked("wide")
	if n.fencedCPU != 2000 {
		t.Fatalf("saturated refund lost the other ceiling: %d", n.fencedCPU)
	}
}

func TestRuntimeCPUFenceTransferAndPlanningQueues(t *testing.T) {
	for _, policy := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(policy), func(t *testing.T) {
			n := custodyTestAuthority(t, policy)
			const sid, owner, declared = "unborn", "/owned/home", 1 << 30
			claim, err := n.acquireWithDisk(t.Context(), sid, owner, 3, 500, declared, 0, 0, 0)
			fcMust(t, err)
			r := runtimeCPUSQLIntentWithQuota(t, n, sid, 300000)
			claim.nativeIntent, claim.runtimeCPUOperation = true, r.Spec.OperationID
			if err := claim.completeRuntimeCPUCreation(nil, unix.EMFILE, r.Spec.OperationID, ""); !IsIndeterminateCustody(err) || !errors.Is(err, unix.EMFILE) {
				t.Fatalf("creation failure lost its disposition: %v", err)
			}
			if n.ledgerErr != nil || n.committed != declared || n.cpu != 500 || n.fencedCPU != 0 || n.Admission(1, 1).AvailableCPU != 3500 {
				t.Fatalf("double charged before Finish: %+v", n.Status())
			}
			release, err := n.AcquireStartupSlot(t.Context(), 4000)
			fcMust(t, err)
			defer release()
			queued := make(chan error, 2)
			go func() {
				_, err := n.AcquireStartupSlot(t.Context(), 2000)
				queued <- err
			}()
			go func() {
				_, err := n.Acquire(t.Context(), "queued", owner, 4000, declared)
				queued <- err
			}()
			waitBatchCondition(t, func() bool { return n.capacitySnapshot.Load().waiting == 1 && n.startupSnapshot.Load().waiting == 1 })
			fcMust(t, claim.Finish(false, false))
			for range 2 {
				select {
				case err := <-queued:
					if !errors.Is(err, ErrResourceUnavailable) {
						t.Fatalf("impossible queued demand: %v", err)
					}
				case <-time.After(time.Second):
					t.Fatal("impossible CPU demand waited for queue timeout")
				}
			}
			release()
			fcMust(t, claim.Finish(false, false))
			if n.cpu != 0 || n.fencedCPU != 3000 || n.committed != declared || n.ledgerErr != nil || n.Admission(1001, declared).Accepting || !n.Admission(1000, declared).Accepting {
				t.Fatalf("wrong budget after transfer: %+v", n.Admission(1001, declared))
			}
			if _, err := n.AcquireStartupSlot(t.Context(), 1001); !errors.Is(err, ErrStartupCPUCapacity) || !errors.Is(err, ErrResourceUnavailable) {
				t.Fatalf("planning over fenced ceiling: %v", err)
			}
			if _, err := n.Acquire(t.Context(), "another", owner, 1001, declared); !errors.Is(err, ErrResourceUnavailable) {
				t.Fatalf("reservation over fenced ceiling: %v", err)
			}
			n.cfg.RuntimeCPU.ScaleByVCPU = false
			root := n.runtimeCPU.receipt
			fcMust(t, n.closeRuntimeCPU())
			fcMust(t, n.db.Close())
			fcMust(t, n.lock.Close())
			for range 2 {
				reader := numericReader()
				reader.sample(time.Now(), nil)
				reopened := &NodeResources{cfg: n.cfg, reader: reader, cadence: time.Hour,
					runtimeCPU: &runtimeCPUResources{root: runtimeCPURecoveryTestRoot(t, root), receipt: root, runs: make(map[string]*RuntimeCPURun)}}
				reopened.runtimeCPU.root.checkManagement = n.runtimeCPU.root.checkManagement
				fcMust(t, reopened.openResourceLedger())
				n = reopened
				p := n.ObservePlacementCapacity(t.Context())
				if p.Capacity.Availability != "available" || p.Capacity.AvailableCPUMilli != 1000 || p.ActiveStartupClaims != 0 || p.Capacity.ClaimedCPUMilli != 0 || n.committed != declared || n.fencedCPUMilli[sid] != 3000 {
					t.Fatalf("reopen lost original scaled ceiling or RAM: %+v", p)
				}
				if !n.NativeCustodyUnknown(sid) || n.runtimeCPU.runs[sid] != nil {
					t.Fatal("restart adopted a pending intent")
				}
				fcMust(t, n.Close())
			}
		})
	}
}

func TestRuntimeCPUStartupFenceDuringUnavailableObservation(t *testing.T) {
	n := custodyTestAuthority(t, MeasuredHeadroom)
	claim, err := n.acquireWithDisk(t.Context(), "lost", "/owned/home", 3, 500, 1<<30, 0, 0, 0)
	fcMust(t, err)
	// No retained child or captured quota yet. A failed pre-mkdir creation
	// still owns the scaled intent when its policy reader is unavailable.
	r := runtimeCPUSQLIntentWithQuota(t, n, claim.sid, 300000)
	claim.nativeIntent, claim.runtimeCPUOperation = true, r.Spec.OperationID
	withLedgerProbeFailure(t, &n.readDB, func() error { return sqlite3.Error{Code: sqlite3.ErrBusy} }, func() {
		if err := claim.MarkRuntimeCPUUnknown(unix.EIO); !IsIndeterminateCustody(err) || !n.ledgerErrRecoverable {
			t.Fatalf("native cause masked SQLite contention: %v", err)
		}
	})
	n.frame.capacity, n.frame.freeCPU = 0, 0
	fcMust(t, claim.Finish(true, false))
	if n.fencedCPU != 3000 || n.cpu != 0 {
		t.Fatalf("lost scaled reservation during unavailable frame: fenced=%d startup=%d", n.fencedCPU, n.cpu)
	}
	if _, err := n.AcquireStartupSlot(t.Context(), 1); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("zero-capacity frame yielded a planning slot: %v", err)
	}
}

func TestRuntimeCPUFenceKeepsLargestActiveCeiling(t *testing.T) {
	n := custodyTestAuthority(t, MeasuredHeadroom)
	c := acquireResource(t, n, "unconfirmed", 500, 1<<30)
	runtimeCPUSQLIntentWithQuota(t, n, c.sid, 300000)
	n.mu.Lock()
	c.runtimeCPUUnknown = true
	n.fenceCPULocked(c.sid, 3000)
	n.fenceCPULocked(c.sid, 1000)
	n.mu.Unlock()
	fcMust(t, c.Finish(true, false))
	if n.fencedCPU != 3000 || n.Admission(1001, 1<<30).Accepting {
		t.Fatalf("weaker evidence reduced the transferred ceiling: %+v", n.Admission(1001, 1<<30))
	}
}

func TestRuntimeCPURebootRetainsWorkerOnlyDisposition(t *testing.T) {
	first := custodyTestAuthority(t, MeasuredHeadroom)
	first.cfg.AllowCrashRebootRebind = true
	for _, reason := range []string{runtimeCPUCustodyUnknownReason, startupCustodyUnknownReason, startupCleanupPendingReason} {
		runtimeCPUSQLReservation(t, first, reason)
		runtimeCPUSQLIntent(t, first, reason)
		_, err := first.db.Exec("UPDATE resident SET phase='unknown',reason=? WHERE sid=?", reason, reason)
		fcMust(t, err)
	}
	root := first.runtimeCPU.receipt
	root.BootID = "12345678-1234-4234-8234-123456789abd"
	root.Root.Inode++
	n := reopenRuntimeCPUStartup(t, first, root, 0)
	for _, sid := range []string{runtimeCPUCustodyUnknownReason, startupCustodyUnknownReason} {
		if !n.RebootRetiredUnknownCustody(sid) || n.NativeCustodyUnknown(sid) || !IsIndeterminateCustody(n.beginResidentRemoval(sid, "/owned/home", true)) {
			t.Fatalf("prior worker-only custody could reach slot kill: %s", sid)
		}
		if _, err := n.Acquire(t.Context(), sid, "/owned/home", 1000, 1<<30); !IsIndeterminateCustody(err) {
			t.Fatalf("reacquisition overwrote prior unknown custody: %v", err)
		}
	}
	if n.RebootRetiredUnknownCustody(startupCleanupPendingReason) || n.ledgerErr != nil || !n.Admission(1000, 1<<30).Accepting {
		t.Fatalf("ordinary reboot recovery was fenced: %+v", n.Status())
	}
}

func TestRuntimeCPURetiringRenameIsNotAnUnlink(t *testing.T) {
	for _, action := range []string{"passive", "settle"} {
		t.Run(action, func(t *testing.T) {
			c, run, child := runtimeCPUStartupTestClaim(t, 0)
			n := c.node
			fcMust(t, c.Finish(true, true))
			_ = n.markNativeCustodyUnknown(c.sid, unix.EIO)
			_, err := n.db.Exec("UPDATE runtime_cpu_run SET state='intent' WHERE sid=?", c.sid)
			fcMust(t, err)
			runtimeCPUTestWrite(t, child, "cgroup.procs", "123\n")
			moved := child + "-moved"
			fcMust(t, os.Rename(child, moved))
			if action == "passive" {
				err = n.ProveRuntimeCPUAbsentOrEmpty(t.Context(), c.sid)
			} else {
				err = n.ConfirmAbsent(c.sid, run.Receipt().Spec.Home)
			}
			if !IsIndeterminateCustody(err) || n.ledgerErr == nil || n.ledgerErrRecoverable ||
				n.runtimeCPU.runs[c.sid] != run || run.child == nil || n.committed != c.declaredMemory || n.fencedCPU != 1000 {
				t.Fatalf("renamed original treated as retired: err=%v ledger=%v status=%+v", err, n.ledgerErr, n.Status())
			}
			_, err = os.Stat(filepath.Join(moved, "cgroup.procs"))
			fcMust(t, err)
			_, err = n.readRuntimeCPURun(c.sid)
			fcMust(t, err)
		})
	}
}

func TestRuntimeCPUFenceCheckPrecedesWriterRecovery(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  sqlite3.ErrNo
		drift bool
	}{
		{"busy", sqlite3.ErrBusy, false},
		{"full", sqlite3.ErrFull, false},
		{"quota lost during contention", sqlite3.ErrBusy, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, child := runtimeCPUStartupTestClaim(t, 1200)
			n := c.node
			prepareRuntimeCPURecoveryProbe(t, n)
			failure := sqlite3.Error{Code: tc.code}
			withLedgerProbeFailure(t, &n.readDB, func() error { return failure }, func() {
				if err := c.Finish(true, true); !IsIndeterminateCustody(err) || !errors.Is(err, failure) {
					t.Fatalf("weight and boundary failure not retained: %v", err)
				}
			})
			if !n.ledgerErrRecoverable || n.ledgerCanRecoverLocked() || len(n.pendingFenceChecks) != 1 || n.claims[c.sid] != nil {
				t.Fatalf("writer eligible before boundary verification: %v", n.ledgerErr)
			}
			// Leave both writer and ordinary sample reads healthy; fail only
			// the authority's policy query, after making a rewrite detectable.
			runtimeCPUTestWrite(t, child, "cpu.weight", "1200\n")
			u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
			g := &sqliteLedgerGate{dsn: u.String() + "?mode=ro", prefix: "SELECT sql FROM sqlite_master",
				beforeQuery: func(context.Context) error { return failure }}
			withLedgerConnector(t, &n.readDB, g, n.observeSample)
			requireLedgerAdmissionFenced(t, n)
			var probes int
			fcMust(t, n.db.QueryRow("SELECT count(*) FROM metadata WHERE key='ledger_health_seq'").Scan(&probes))
			if probes != 0 || g.beforeQuery != nil || len(n.pendingFenceChecks) != 1 {
				t.Fatalf("skipped or forgot boundary retry: probes=%d", probes)
			}
			if tc.drift {
				fcMust(t, os.Remove(filepath.Join(child, "cpu.max")))
				n.observeSample()
				requireLedgerAdmissionFenced(t, n)
				if n.ledgerErrRecoverable {
					t.Fatal("loss of hard ceiling remained transient")
				}
			} else {
				runtimeCPURequireProbeRecovery(t, n)
			}
			b, err := os.ReadFile(filepath.Join(child, "cpu.weight"))
			if err != nil || string(b) != "1200\n" || !n.NativeCustodyUnknown(c.sid) || n.fencedCPU != 1000 || len(n.pendingFenceChecks) != 0 {
				t.Fatalf("retry rewrote weight or lost custody: %q, %v, %+v", b, err, n.Status())
			}
		})
	}
}

func TestRuntimeCPUDeleteDiscardsPendingBoundaryCheck(t *testing.T) {
	c, run, child := runtimeCPUStartupTestClaim(t, 0)
	n := c.node
	prepareRuntimeCPURecoveryProbe(t, n)
	c.nativeIntent, c.runtimeCPUOperation = true, run.Receipt().Spec.OperationID
	withLedgerProbeFailure(t, &n.readDB, func() error { return sqlite3.Error{Code: sqlite3.ErrBusy} }, func() {
		if _, err := c.nativePlacement(); !IsIndeterminateCustody(err) || !n.ledgerErrRecoverable {
			t.Fatalf("transient receipt read became permanent: %v", err)
		}
	})
	fcMust(t, c.Finish(true, false))
	if len(n.pendingFenceChecks) != 1 || n.ledgerCanRecoverLocked() {
		t.Fatal("debit settlement suppressed the outstanding custody check")
	}
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
	allowRuntimeCPURemoval(t, run, child)
	fcMust(t, n.ConfirmAbsent(c.sid, run.Receipt().Spec.Home))
	runtimeCPURequireProbeRecovery(t, n)
	if len(n.pendingFenceChecks) != 0 || n.NativeCustodyUnknown(c.sid) || n.fencedCPU != 0 || n.committed != 0 {
		t.Fatal("retry resurrected settled custody")
	}
}

func TestRuntimeCPUExistingIntentRefusesSettlementLocally(t *testing.T) {
	n := custodyTestAuthority(t, MeasuredHeadroom)
	n.cfg.Disk, n.frame.disk = testDiskConfig(n.cfg.RuntimeCPU.Root), testDiskFrame()
	_, err := n.db.Exec("CREATE TABLE " + diskResidentDefinition)
	fcMust(t, err)
	const sid = "no-child-receipt"
	c, err := n.AcquireWithDisk(t.Context(), sid, "/owned/home", 500, 1<<30, 1<<30, n.cfg.Disk.PerSandboxHostInodes)
	fcMust(t, err)
	intent := runtimeCPUSQLIntent(t, n, sid)
	child := filepath.Join(intent.RootPath, intent.Spec.Name)
	fcMust(t, os.Mkdir(child, 0700))
	runtimeCPUTestWrite(t, child, "cgroup.procs", "123\n")
	// A no-effect Finish still has to honor the original durable intent.
	if err := c.Finish(false, false); !IsIndeterminateCustody(err) || !errors.Is(err, unix.EEXIST) {
		t.Fatalf("existing mkdir was not refused locally: %v", err)
	}
	requireLedgerResident(t, n, sid, "unknown", c.declaredMemory, runtimeCPUCustodyUnknownReason)
	if !n.NativeCustodyUnknown(sid) || n.ledgerErr != nil || n.committed != c.declaredMemory || n.fencedCPU != 1000 ||
		n.committedDiskBytes != c.diskBytes || n.committedDiskInodes != c.diskInodes || n.runtimeCPU.runs[sid] != nil ||
		!n.AdmissionWithDisk(500, 1<<30, c.diskBytes, c.diskInodes).Accepting {
		t.Fatalf("existing intent affected another sandbox or lost its charge: %+v", n.Status())
	}
	if b, err := os.ReadFile(filepath.Join(child, "cgroup.procs")); err != nil || string(b) != "123\n" {
		t.Fatalf("unidentified child modified: %q, %v", b, err)
	}
}

func TestRuntimeCPUFilesystemSpaceErrorIsStructural(t *testing.T) {
	for _, errno := range []unix.Errno{unix.ENOSPC, unix.EDQUOT} {
		t.Run(errno.Error(), func(t *testing.T) {
			c, _, _ := runtimeCPUStartupTestClaim(t, 0)
			n := c.node
			prepareRuntimeCPURecoveryProbe(t, n)
			fcMust(t, c.Finish(true, true))
			fault := &os.PathError{Op: "read", Path: "cpu.max", Err: errno}
			if errno == unix.ENOSPC {
				_ = n.runtimeCPUUnknown(c.sid, fault)
			} else {
				n.runtimeCPU.root.checkManagement = func(string) error { return fault }
				_ = n.markNativeCustodyUnknown(c.sid, unix.EIO)
			}
			n.observeSample()
			if !errors.Is(n.ledgerErr, errno) || n.ledgerErrRecoverable || len(n.pendingFenceChecks) != 0 {
				t.Fatalf("filesystem error treated as a retryable SQL failure: %v", n.ledgerErr)
			}
			requireLedgerAdmissionFenced(t, n)
		})
	}
}

func TestRuntimeCPUFenceCannotLoseResident(t *testing.T) {
	c, run, _ := runtimeCPUStartupTestClaim(t, 0)
	n := c.node
	fcMust(t, c.Finish(true, true))
	_, err := n.db.Exec("DELETE FROM resident WHERE sid=?", c.sid)
	fcMust(t, err)
	var notified string
	n.SetCustodyNotifier(func(sid string) { notified = sid })
	err = n.markNativeCustodyUnknown(c.sid, unix.EIO)
	if !IsIndeterminateCustody(err) || !errors.Is(n.ledgerErr, sql.ErrNoRows) || n.ledgerErrRecoverable ||
		notified != c.sid || !n.NativeCustodyUnknown(c.sid) || n.runtimeCPU.runs[c.sid] != run {
		t.Fatalf("missing live debit was treated as cleanup: err=%v ledger=%v notified=%q", err, n.ledgerErr, notified)
	}
}

func TestRuntimeCPUFailureScopeWithUnboostedRun(t *testing.T) {
	for _, stage := range []string{"placement", "finish", "lost ceiling", "policy drift"} {
		t.Run(stage, func(t *testing.T) {
			claim, run, child := runtimeCPUStartupTestClaim(t, 0)
			n := claim.node
			claim.nativeIntent, claim.runtimeCPUOperation = true, run.Receipt().Spec.OperationID
			runtimeCPUTestWrite(t, child, "cpu.weight", "300\n")
			switch stage {
			case "lost ceiling":
				fcMust(t, os.Remove(filepath.Join(child, "cpu.max")))
			case "policy drift":
				_, err := n.db.Exec("UPDATE policy SET cpu_weight=cpu_weight+1")
				fcMust(t, err)
			case "placement":
				if _, err := claim.nativePlacement(); !IsIndeterminateCustody(err) {
					t.Fatalf("placement did not fence failed readback: %v", err)
				}
			}
			if err := claim.Finish(true, true); !IsIndeterminateCustody(err) {
				t.Fatalf("published readiness despite lost custody: %v", err)
			}
			structural := stage == "lost ceiling" || stage == "policy drift"
			if !run.draining || !n.NativeCustodyUnknown(claim.sid) || (n.ledgerErr != nil) != structural || n.ledgerErrRecoverable ||
				n.Admission(1000, 1<<30).Accepting == structural || n.fencedCPU != 1000 {
				t.Fatalf("failure crossed the hard-limit boundary: ledger=%v status=%+v", n.ledgerErr, n.Status())
			}
		})
	}
}

func TestRuntimeCPUMissingRunOnReopenIsStructural(t *testing.T) {
	claim, _, _ := runtimeCPUStartupTestClaim(t, 0)
	first := claim.node
	fcMust(t, claim.Finish(true, true))
	_, err := first.db.Exec("DELETE FROM runtime_cpu_run")
	fcMust(t, err)
	n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, 0)
	if !errors.Is(n.ledgerErr, sql.ErrNoRows) || n.ledgerErrRecoverable || !n.NativeCustodyUnknown(claim.sid) || n.committed != claim.declaredMemory {
		t.Fatalf("missing same-boot receipt became recoverable: ledger=%v status=%+v", n.ledgerErr, n.Status())
	}
}

func TestRuntimeCPUAbsentRetiringChildClosesMatchedHandle(t *testing.T) {
	claim, run, child := runtimeCPUStartupTestClaim(t, 0)
	n := claim.node
	fcMust(t, claim.Finish(true, true))
	_ = n.markNativeCustodyUnknown(claim.sid, unix.EIO)
	_, err := n.db.Exec("UPDATE runtime_cpu_run SET state='intent'")
	fcMust(t, err)
	fcMust(t, os.RemoveAll(child))
	fcMust(t, n.ProveRuntimeCPUAbsentOrEmpty(t.Context(), claim.sid))
	if run.child == nil || n.fencedCPU != 1000 || n.committed != claim.declaredMemory {
		t.Fatal("read-only retirement proof consumed the retained handle or promise")
	}
	fcMust(t, n.ConfirmAbsent(claim.sid, run.Receipt().Spec.Home))
	if run.child != nil || run.root != nil || n.runtimeCPU.runs[claim.sid] != nil || n.committed != 0 || n.fencedCPU != 0 || n.ledgerErr != nil {
		t.Fatalf("interrupted unlink retained custody: %+v", n.Status())
	}
}

func TestRuntimeCPUAsyncPromotionRetryAndDelete(t *testing.T) {
	for _, fault := range []string{"busy", "full", "delete-before-retry"} {
		t.Run(fault, func(t *testing.T) {
			claim, run, child := runtimeCPURetirementClaim(t, true)
			n := claim.node
			prepareRuntimeCPURecoveryProbe(t, n)
			fcMust(t, claim.Finish(true, true))
			var relieve func()
			if fault == "busy" {
				relieve = runtimeCPULockLedger(t, n, "immediate")
			} else {
				relieve = runtimeCPUPagePressure(t, n, `CREATE TRIGGER full_promotion BEFORE UPDATE ON disk_resident
					WHEN NEW.phase='unknown' BEGIN INSERT INTO ledger_pressure VALUES(zeroblob(1048576)); END`)
			}
			marked := false
			n.SetCustodyNotifier(func(sid string) {
				marked = sid == claim.sid && n.NativeCustodyUnknown(sid) && n.fencedCPU == 1000 && n.committed == claim.declaredMemory
			})
			cause := errors.New("pager lost its accepted birth")
			if err := n.markNativeCustodyUnknown(claim.sid, cause); !IsIndeterminateCustody(err) || !errors.Is(err, cause) || !marked {
				t.Fatalf("lost independent indication: %v marked=%t", err, marked)
			}
			n.observeSample()
			var probes int
			fcMust(t, n.db.QueryRow("SELECT count(*) FROM metadata WHERE key='ledger_health_seq'").Scan(&probes))
			if probes != 0 || n.ledgerCanRecoverLocked() || !n.ledgerErrRecoverable || n.pendingCustodyPromotions[claim.sid] != runtimeCPUCustodyUnknownReason ||
				n.fencedCPU != 1000 || n.committed != claim.declaredMemory || n.committedDiskBytes != claim.diskBytes || n.committedDiskInodes != claim.diskInodes {
				t.Fatalf("premature probe or partial charge: probes=%d status=%+v ledger=%v", probes, n.Status(), n.ledgerErr)
			}
			relieve()
			if fault == "delete-before-retry" {
				runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
				allowRuntimeCPURemoval(t, run, child)
				fcMust(t, n.ConfirmAbsent(claim.sid, run.Receipt().Spec.Home))
			}
			runtimeCPURequireProbeRecovery(t, n)
			if len(n.pendingCustodyPromotions) != 0 {
				t.Fatal("settled promotion left retry work")
			}
			if fault == "delete-before-retry" {
				if n.NativeCustodyUnknown(claim.sid) || n.committed != 0 || n.fencedCPU != 0 || n.committedDiskBytes != 0 {
					t.Fatalf("stale retry resurrected a resident: %+v", n.Status())
				}
				return
			}
			requireLedgerResident(t, n, claim.sid, "unknown", claim.declaredMemory, runtimeCPUCustodyUnknownReason)
			if !n.NativeCustodyUnknown(claim.sid) || n.committed != claim.declaredMemory || n.fencedCPU != 1000 {
				t.Fatalf("replay lost or duplicated the charge: %+v", n.Status())
			}
			other, err := n.AcquireWithDisk(t.Context(), "other", "/owned/home", 500, 1<<30, claim.diskBytes, claim.diskInodes)
			fcMust(t, err)
			fcMust(t, other.Finish(false, false))
		})
	}
}

func TestRuntimeCPUAgentEvidenceRestoresMeasuredChargeAfterCrash(t *testing.T) {
	claim, _, _ := runtimeCPUStartupTestClaim(t, 0)
	n := claim.node
	fcMust(t, claim.Finish(true, true))
	prepareRuntimeCPURecoveryProbe(t, n)
	unlock := runtimeCPULockLedger(t, n, "immediate")
	var marker string
	n.SetCustodyNotifier(func(id string) { marker = id })
	if err := n.markNativeCustodyUnknown(claim.sid, unix.EIO); !IsIndeterminateCustody(err) || marker != claim.sid {
		t.Fatalf("missing pre-crash marker: %v", err)
	}
	unlock()
	reopened := reopenRuntimeCPUStartup(t, n, n.runtimeCPU.receipt, 0)
	if reopened.committed != 0 || reopened.NativeCustodyUnknown(marker) {
		t.Fatal("fixture unexpectedly persisted the failed worker promotion")
	}
	for range 2 {
		fcMust(t, reopened.RestoreCustodyFence(t.Context(), marker))
	}
	requireLedgerResident(t, reopened, marker, "unknown", claim.declaredMemory, runtimeCPUCustodyUnknownReason)
	if reopened.committed != claim.declaredMemory || reopened.fencedCPU != 1000 || reopened.ledgerErr != nil || !reopened.NativeCustodyUnknown(marker) {
		t.Fatalf("agent evidence failed to restore accounting: %+v", reopened.Status())
	}
}

func TestRuntimeCPUFenceCannotHideStructuralFailure(t *testing.T) {
	for _, failure := range []string{"quota", "missing quota", "root", "root processes", "receipt", "missing run", "missing disk", "authority", "schema"} {
		t.Run(failure, func(t *testing.T) {
			claim, run, child := runtimeCPURetirementClaim(t, true)
			n := claim.node
			fcMust(t, claim.Finish(true, true))
			var err error
			switch failure {
			case "quota":
				runtimeCPUTestWrite(t, child, "cpu.max", "200000 100000\n")
			case "missing quota":
				err = os.Remove(filepath.Join(child, "cpu.max"))
			case "root":
				runtimeCPUTestWrite(t, run.Receipt().RootPath, "cgroup.type", "threaded\n")
			case "root processes":
				runtimeCPUTestWrite(t, run.Receipt().RootPath, "cgroup.procs", "123\n")
			case "receipt":
				_, err = n.db.Exec("UPDATE runtime_cpu_run SET receipt='{}'")
			case "missing run":
				_, err = n.db.Exec("DELETE FROM runtime_cpu_run")
			case "missing disk":
				_, err = n.db.Exec("DELETE FROM disk_resident")
			case "authority":
				path := filepath.Join(n.cfg.StateDir, "authority.lock")
				fcMust(t, os.Rename(path, path+"-original"))
				err = os.WriteFile(path, nil, 0600)
			case "schema":
				_, err = n.db.Exec("ALTER TABLE runtime_cpu_run ADD COLUMN unexpected TEXT")
			}
			fcMust(t, err)
			err = n.markNativeCustodyUnknown(claim.sid, unix.EIO)
			if !IsIndeterminateCustody(err) || !n.NativeCustodyUnknown(claim.sid) || n.ledgerErr == nil || n.ledgerErrRecoverable || n.committed != claim.declaredMemory {
				t.Fatalf("structural failure was downgraded: err=%v ledger=%v status=%+v", err, n.ledgerErr, n.Status())
			}
			if failure == "missing disk" && !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("missing disk row treated as promoted: %v", err)
			}
		})
	}
}

func TestFencedSettlementRollsBackWithResident(t *testing.T) {
	n, _ := openStateReserveResources(t)
	c := acquireResource(t, n, "guarded", 500, 64<<20)
	fcMust(t, c.Finish(true, true))
	fcMust(t, n.RestoreCustodyFence(t.Context(), c.sid))
	const home = "/owned/home"
	_, err := n.db.Exec(`CREATE TRIGGER reject_removal BEFORE DELETE ON resident
		BEGIN SELECT RAISE(ABORT,'resident removal rejected'); END`)
	fcMust(t, err)
	fcMust(t, n.beginResidentRemoval(c.sid, home, false))
	defer n.endResidentRemoval(c.sid)
	if err := n.settleResidentRemoval(c.sid, home, true, false); err == nil {
		t.Fatal("expected rejected resident deletion")
	}
	var markers int
	fcMust(t, n.db.QueryRow("SELECT count(*) FROM metadata WHERE key=?", fencedSettlementKey+c.sid).Scan(&markers))
	if markers != 0 || !n.NativeCustodyUnknown(c.sid) || n.Status().TrackedResidents != 1 {
		t.Fatalf("failed deletion left a reusable completion: markers=%d status=%+v", markers, n.Status())
	}
	_, err = n.db.Exec("DROP TRIGGER reject_removal")
	fcMust(t, err)
	fcMust(t, n.settleResidentRemoval(c.sid, home, true, false))
	if settled, err := n.fencedRemovalSettled(t.Context(), c.sid, home); err != nil || !settled {
		t.Fatalf("committed proof missing: %v", err)
	}
	// A delayed failure notification is not evidence against a verified,
	// terminal removal. It must not recreate a missing reservation.
	fcMust(t, n.markNativeCustodyUnknown(c.sid, unix.EIO))
	if n.NativeCustodyUnknown(c.sid) || n.Status().TrackedResidents != 0 {
		t.Fatal("late notification revived a settled removal")
	}
}

func TestRuntimeCPURebootCannotEraseCorruptReceipt(t *testing.T) {
	n := custodyTestAuthority(t, Guaranteed)
	for _, sid := range []string{"valid", "invalid"} {
		runtimeCPUSQLReservation(t, n, sid)
		runtimeCPUSQLIntent(t, n, sid)
	}
	_, err := n.db.Exec("UPDATE runtime_cpu_run SET receipt=receipt||' ' WHERE sid='invalid'")
	fcMust(t, err)
	n.cfg.AllowCrashRebootRebind = true
	n.runtimeCPU.receipt.BootID = "12345678-1234-4234-8234-123456789abd"
	n.runtimeCPU.receipt.Root.Inode++
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); err == nil {
		t.Fatal("reboot adopted a noncanonical receipt")
	}
	var runs, markers int
	fcMust(t, n.db.QueryRow(`SELECT (SELECT COUNT(*) FROM runtime_cpu_run),
		(SELECT COUNT(*) FROM metadata WHERE key LIKE 'runtime_cpu_reboot:%')`).Scan(&runs, &markers))
	if runs != 2 || markers != 0 {
		t.Fatalf("partial reboot settlement: runs=%d markers=%d", runs, markers)
	}
}
