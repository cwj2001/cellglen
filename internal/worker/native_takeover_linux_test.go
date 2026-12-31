//go:build linux

package worker

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const (
	testStandbyID  = "sb-0123456789abcdef0123456789abcdef"
	testLogicalSID = "execution"
)

var testStandbyBirth = RunIdentity{PID: math.MaxInt32, StartTicks: 410, UID: 1001}

type nativeInventoryDriver struct {
	exitCustodyDriver
	killErr, statusErr error
	beforeKill         func()
	destination        firecracker.Status
	destinationErr     error
	checkDestination   func(string)
}

func (d *nativeInventoryDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	if id != testStandbyID {
		if d.checkDestination != nil {
			d.checkDestination(id)
		}
		return d.destination, d.destinationErr
	}
	if d.statusErr != nil {
		return firecracker.Status{}, d.statusErr
	}
	return d.exitCustodyDriver.Status(ctx, id)
}

func (d *nativeInventoryDriver) KillSlot(_ context.Context, id string, slot int) error {
	if id != testStandbyID || slot != fcFencedSlot {
		return errors.New("wrong physical removal target")
	}
	if d.beforeKill != nil {
		d.beforeKill()
	}
	d.kills++
	if d.killErr == nil {
		d.status = firecracker.Status{}
		d.entries = nil
	}
	return d.killErr
}

func nativeTestEngine(t *testing.T, n *NodeResources, home string) (*Firecracker, *nativeInventoryDriver) {
	t.Helper()
	d := &nativeInventoryDriver{}
	d.status = firecracker.Status{Run: firecracker.RunIdentity{PID: int(testStandbyBirth.PID), StartTicks: testStandbyBirth.StartTicks}, Slot: fcFencedSlot, Alive: true, AirGapped: true}
	d.entries = []firecracker.ListEntry{{ID: testStandbyID, Slot: fcFencedSlot, Run: d.status.Run, Alive: true}}
	f := &Firecracker{w: &Worker{resources: n, config: Config{Home: home, Firecracker: "/pinned/native", OperationTimeoutSeconds: 3}}, driver: d, maxSlots: 16}
	fcFencedLocalResidue(t, f, testStandbyID, true, true)
	return f, d
}

func nativeStandbyFixture(t *testing.T, policy MemoryPolicy) (*Firecracker, *nativeInventoryDriver, StandbyGeometry) {
	t.Helper()
	home := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(home), testDiskFrame(), policy)
	if policy == MeasuredHeadroom {
		n.cfg.StartupMemoryPercent = 25
	}
	g := StandbyGeometry{VCPUs: 2, MemoryBytes: 1 << 30, DiskBytes: 1 << 30, DiskInodes: 64, GuestInodes: 512}
	c, err := n.AcquireStandby(t.Context(), testStandbyID, home, g)
	fcMust(t, err)
	assertNativeState(t, n, "", nativeFilling)
	fcMust(t, c.BeginNative())
	fcMust(t, c.Register(testStandbyBirth, "/pinned/native"))
	fcMust(t, c.Finish(true, true))
	assertNativeState(t, n, "", nativeStandby)
	f, d := nativeTestEngine(t, n, home)
	return f, d, g
}

func assertNativeState(t *testing.T, n *NodeResources, logical, state string) {
	t.Helper()
	var owner, binding string
	fcMust(t, n.db.QueryRow(`SELECT COALESCE((SELECT value FROM metadata WHERE key=?),''),
		COALESCE((SELECT value FROM metadata WHERE key=?),'')`, nativeOwnerKey+testStandbyID, nativeBindingKey+testLogicalSID).Scan(&owner, &binding))
	o := n.nativeFor(testStandbyID)
	if state == "" {
		if owner != "" || binding != "" || o.NativeID != "" || n.nativeFor(testLogicalSID).NativeID != "" {
			t.Fatalf("unsettled ownership: %s %s %+v", owner, binding, o)
		}
		return
	}
	if !o.valid(n.identity) || o.State != state || o.LogicalSID != logical || owner != o.encoded() ||
		logical != "" && (binding != owner || n.nativeFor(logical) != o) || logical == "" && binding != "" {
		t.Fatalf("want logical=%q state=%q; owner=%q binding=%q index=%+v", logical, state, owner, binding, o)
	}
}

func TestStandbyReservationRetainsReadyOnRefusal(t *testing.T) {
	f, _, g := nativeStandbyFixture(t, MeasuredHeadroom)
	n, ctx := f.w.resources, t.Context()
	vm := &Standby{NativeID: testStandbyID, Geometry: g, Birth: testStandbyBirth}
	if !n.PublishStandby(testStandbyID, g) {
		t.Fatal("standby was not published")
	}
	refused := func(ctx context.Context) {
		t.Helper()
		if x, ok := n.TryReserveStandby(ctx, vm, testLogicalSID); ok || x != nil {
			x.Release()
			t.Fatal("reservation should have been refused")
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if _, ready := n.evictableStandbys[vm.NativeID]; !ready || n.claims[vm.NativeID] != nil ||
			n.claims[testLogicalSID] != nil || n.startingIdentities[vm.Birth] {
			t.Fatal("refusal consumed an identity or withdrew advisory credit")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refused(cancelled)
	func() {
		fcMust(t, n.beginResidentRemoval(testLogicalSID, f.w.config.Home, true))
		defer n.endResidentRemoval(testLogicalSID)
		refused(ctx)
	}()
	busy, err := n.AcquireWithDisk(ctx, "busy", f.w.config.Home, 3000, 64<<20, 64<<20, 4)
	fcMust(t, err)
	refused(ctx)
	fcMust(t, busy.Finish(false, false))

	x, ok := n.TryReserveStandby(ctx, vm, testLogicalSID)
	if !ok {
		t.Fatal("healthy standby unavailable after contention cleared")
	}
	defer x.Release()
	// A cold spillover queues after the pop. Re-running admission here
	// would reject the reserved transfer and strand the FIFO head.
	head, _ := queueStandbyTestForeground(t, n, f.w.config.Home, "spillover", 4000, 64<<20, 64<<20, 4)
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	take, err := f.claimStandby(ctx, vm.NativeID, testLogicalSID, g, vm.Birth, x, (*sql.Tx).Commit)
	fcMust(t, err)
	if n.OwnsAnonymousStandby(testStandbyID) || len(n.AnonymousStandbys(f.w.config.Home)) != 0 {
		t.Fatal("transferred native birth still counts as anonymous")
	}
	requireStandbyWaiting(t, head)
	fcMust(t, take.Finish(true, true))
	fcMust(t, requireStandbyGranted(t, head).Finish(false, false))
}

func TestStandbyReservationLatchesCustodyLoss(t *testing.T) {
	for _, phase := range []string{"pending", "release", "authentication", "rollback", "commit", "publication"} {
		t.Run(phase, func(t *testing.T) {
			f, d, i, tpl := standbyEngineWithPolicy(t, "", MeasuredHeadroom)
			n := f.w.resources
			vm := mustPrepareStandby(t, f, tpl)
			x := mustReserveStandby(t, f, vm, i.ID)
			loss := errors.New("lost registered birth")
			var notified string
			n.SetCustodyNotifier(func(id string) { notified = id })
			lose := func(id string) {
				t.Helper()
				err := n.markNativeCustodyUnknown(id, loss)
				if !IsIndeterminateCustody(err) || !errors.Is(err, loss) || notified != "" ||
					n.NativeCustodyUnknown(vm.NativeID) || n.NativeCustodyUnknown(i.ID) {
					t.Fatalf("tentative transfer guessed an owner: %v, notification=%q", err, notified)
				}
			}
			if phase == "pending" || phase == "release" {
				lose(vm.NativeID)
			}
			if phase == "authentication" {
				d.statusError = func(id string, _ firecracker.Status) error {
					if id == i.ID {
						lose(id)
					}
					return nil
				}
			}
			commit := func(tx *sql.Tx) error {
				switch phase {
				case "rollback":
					lose(i.ID)
					fcMust(t, tx.Rollback())
					return sql.ErrTxDone
				case "commit":
					lose(vm.NativeID)
					return tx.Commit()
				case "publication":
					fcMust(t, tx.Commit())
					// Hold the publisher's lease lock at the WAL boundary. A
					// concurrent notification must latch without waiting for it.
					x.lease.opMu.Lock()
					defer x.lease.opMu.Unlock()
					latched := make(chan bool, 1)
					go func() {
						err := n.markNativeCustodyUnknown(vm.NativeID, loss)
						latched <- errors.Is(err, loss) && x.custodyLost()
					}()
					select {
					case ok := <-latched:
						if !ok {
							t.Fatal("loss was not visible before publication")
						}
					case <-time.After(time.Second):
						t.Fatal("loss notification waited for the publishing lease")
					}
					return nil
				default:
					t.Fatal("custody loss did not prevent transfer")
					return nil
				}
			}
			committed := phase == "commit" || phase == "publication"
			if phase == "release" {
				x.Release()
			} else {
				_, err := f.provisionStandby(t.Context(), i, core.Storage{}, vm, x, commit)
				if !errors.Is(err, loss) || IsIndeterminateCustody(err) != committed ||
					errors.Is(err, ErrStandbyRejected) || errors.Is(err, ErrStandbyNotTransferred) {
					t.Fatalf("wrong logical disposition: %v", err)
				}
			}
			owner, other := vm.NativeID, i.ID
			if committed {
				owner, other = i.ID, vm.NativeID
			}
			if notified != owner || !n.NativeCustodyUnknown(owner) || n.NativeCustodyUnknown(other) ||
				d.resumes+d.stops+d.cleans+d.kills != 0 || n.committed != vm.Geometry.MemoryBytes ||
				n.activeClaims != 0 || n.cpu != 0 || n.pending != 0 || len(n.claims)+len(n.startingIdentities) != 0 {
				t.Fatalf("loss did not fence only %q: notification=%q, status=%+v", owner, notified, n.Status())
			}
			requireLedgerResident(t, n, owner, "unknown", vm.Geometry.MemoryBytes, startupCustodyUnknownReason)
			requireLedgerResident(t, n, other, "", 0, "")
		})
	}
}

func TestStandbyCommittedLossSettlesOnNotifierPanic(t *testing.T) {
	f, d, i, tpl := standbyEngineWithPolicy(t, "", MeasuredHeadroom)
	n := f.w.resources
	vm := mustPrepareStandby(t, f, tpl)
	x := mustReserveStandby(t, f, vm, i.ID)
	fault := errors.New("custody notifier panic")
	n.SetCustodyNotifier(func(string) { panic(fault) })
	func() {
		defer func() {
			if got := recover(); got != fault {
				t.Fatalf("lost original notifier panic: %v", got)
			}
		}()
		_, _ = f.provisionStandby(t.Context(), i, core.Storage{}, vm, x, func(tx *sql.Tx) error {
			fcMust(t, tx.Commit())
			_ = n.markNativeCustodyUnknown(vm.NativeID, unix.EIO)
			return nil
		})
	}()
	assertStandbyLeaseReleased(t, x)
	if d.resumes != 0 || !n.NativeCustodyUnknown(i.ID) || n.NativeCustodyUnknown(vm.NativeID) ||
		n.activeClaims != 0 || n.cpu != 0 || n.pending != 0 || n.committed != vm.Geometry.MemoryBytes ||
		len(n.claims)+len(n.starting)+len(n.startingIdentities) != 0 {
		t.Fatalf("notifier panic stranded startup or lost the committed fence: %+v", n.Status())
	}
	requireLedgerResident(t, n, i.ID, "unknown", vm.Geometry.MemoryBytes, startupCustodyUnknownReason)
}

func TestProvisionStandbyRollbackRetriesRejectedRetirementWrite(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	standby := mustPrepareStandby(t, f, tpl)
	n := f.w.resources
	reservation := mustReserveStandby(t, f, standby, i.ID)
	var unlock func()
	interruptNativeLedgerAck(t, n, func(_ driver.Conn, tx driver.Tx) error {
		fcMust(t, tx.Rollback())
		// The independent WAL reader can prove rollback. The writer cannot
		// persist nativeRetiring until this second transaction releases it.
		unlock = runtimeCPULockLedger(t, n, "immediate")
		return sql.ErrTxDone
	})
	_, err := n.db.Exec("PRAGMA busy_timeout=0")
	fcMust(t, err)

	_, err = f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, reservation)
	startup, ok := errors.AsType[*StartupError](err)
	failure, classified := errors.AsType[*standbyTransferFailure](err)
	n.mu.Lock()
	writeErr := n.ledgerErr
	n.mu.Unlock()
	if !ok || !startup.CleanupComplete() || startup.NativeStarted() || IsIndeterminateCustody(err) ||
		!classified || failure.disposition != transferRolledBack || !errors.Is(err, sql.ErrTxDone) ||
		!errors.Is(err, ErrStandbyRetirementRetry) || !isSQLiteContentionError(writeErr) ||
		errors.Is(err, ErrStandbyNotTransferred) || errors.Is(err, ErrStandbyRejected) || d.resumes != 0 || n.NativeCustodyUnknown(i.ID) {
		t.Fatalf("rejected retirement did not retain an anonymous-only continuation: %v", err)
	}
	assertStandbyRetirementPending(t, f, d, standby, nativeStandby)
	unlock()
	n.observeSample()

	// Even after contention clears, the rolled-back standby is retirement-only.
	take, err := f.ClaimStandby(t.Context(), standby.NativeID, i.ID, standby.Geometry, standby.Birth)
	if take != nil || !errors.Is(err, errNativeBinding) || n.PublishStandby(standby.NativeID, standby.Geometry) {
		t.Fatalf("pending retirement became claimable: %v", err)
	}
	fcMust(t, f.RetireStandby(t.Context(), standby))
	assertStandbyRetired(t, f, d, standby)
}

func TestStandbyRollbackReauthenticatesLiveBirth(t *testing.T) {
	f, d, g := nativeStandbyFixture(t, Guaranteed)
	n := f.w.resources
	commit := func(tx *sql.Tx) error {
		fcMust(t, tx.Rollback())
		// The ledger still proves rollback, but the occupant has changed.
		d.status.Run.StartTicks++
		return unix.ENOSPC
	}
	_, err := f.claimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth, nil, commit)
	if !IsIndeterminateCustody(err) || d.kills != 0 || !n.NativeCustodyUnknown(testStandbyID) {
		t.Fatalf("lost transfer ACK authorized a mismatched live stop: kills=%d err=%v", d.kills, err)
	}
}

func TestClaimStandbyRollbackRemovalReadFailureIsRetryable(t *testing.T) {
	f, d, g := nativeStandbyFixture(t, Guaranteed)
	n := f.w.resources
	commit := func(tx *sql.Tx) error {
		fcMust(t, tx.Rollback())
		d.statusErr = unix.EMFILE
		return unix.ENOSPC
	}
	take, err := f.claimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth, nil, commit)
	if take != nil || !errors.Is(err, ErrStandbyRetirementRetry) || !errors.Is(err, unix.EMFILE) || IsIndeterminateCustody(err) ||
		errors.Is(err, ErrStandbyNotTransferred) || d.kills != 0 || n.NativeCustodyUnknown(testStandbyID) {
		t.Fatalf("read-only rollback cleanup failure fenced direct custody: %v", err)
	}
	assertNativeState(t, n, "", nativeRetiring)
	d.statusErr = nil
	fcMust(t, f.Remove(t.Context(), core.Instance{ID: testStandbyID}))
	assertNativeState(t, n, "", "")
}

func TestClaimStandbyTransfersExactCustody(t *testing.T) {
	for _, policy := range []MemoryPolicy{MeasuredHeadroom, Guaranteed} {
		t.Run(string(policy), func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, policy)
			n, ctx := f.w.resources, t.Context()
			before, err := os.Stat(f.netPath(testStandbyID))
			fcMust(t, err)
			_, err = n.db.Exec(`INSERT INTO metadata VALUES(?, 'previous');`, fencedSettlementKey+testLogicalSID)
			fcMust(t, err)
			_, err = n.db.Exec(`UPDATE disk_resident SET allocated_bytes=12345,allocated_inodes=3`)
			fcMust(t, err)
			var fks int
			fcMust(t, n.db.QueryRow("PRAGMA foreign_keys").Scan(&fks))
			if fks != 1 {
				t.Fatal("test requires FK enforcement")
			}
			take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			assertNativeState(t, n, testLogicalSID, nativeClaiming)
			var forecast, steady int64
			if policy == MeasuredHeadroom {
				forecast = 256 << 20
			} else {
				steady = g.MemoryBytes
			}
			if n.cpu != 2000 || n.activeClaims != 1 || n.pending != forecast || n.committed != forecast+steady || n.pendingDiskBytes != 0 || n.committedDiskBytes != g.DiskBytes ||
				n.claims[testStandbyID] != nil || n.claims[testLogicalSID] != take.lease || n.knownResidents[testStandbyID] || !n.knownResidents[testLogicalSID] ||
				n.starting[testLogicalSID].identity != testStandbyBirth || !n.startingIdentities[testStandbyBirth] {
				t.Fatalf("invalid takeover accounting: %+v", n.Status())
			}
			var exact bool
			fcMust(t, n.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM resident r JOIN disk_resident d ON d.sid=r.sid
				WHERE r.sid=? AND r.owner=d.owner AND r.pid=? AND r.start_ticks=? AND r.uid=? AND r.exe_dev=1 AND r.exe_ino=2
				AND d.allocated_bytes=12345 AND d.allocated_inodes=3 AND d.guest_inodes=512)
				AND NOT EXISTS(SELECT 1 FROM resident WHERE sid=?) AND NOT EXISTS(SELECT 1 FROM metadata WHERE key=?)`,
				testLogicalSID, testStandbyBirth.PID, testStandbyBirth.StartTicks, testStandbyBirth.UID, testStandbyID, fencedSettlementKey+testLogicalSID).Scan(&exact))
			if !exact {
				t.Fatal("transfer lost the registered birth or disk accounting")
			}
			if err := f.Remove(ctx, core.Instance{ID: testLogicalSID}); err == nil || d.kills != 0 {
				t.Fatal("teardown raced activation")
			}
			if err := f.Remove(ctx, core.Instance{ID: testStandbyID}); err == nil || d.kills != 0 {
				t.Fatal("former owner killed a consumed standby")
			}
			fcMust(t, take.Finish(true, true))
			fcMust(t, take.Finish(false, false))
			assertNativeState(t, n, testLogicalSID, nativeClaimed)
			if len(n.claims)+len(n.starting)+len(n.startingIdentities) != 0 || n.cpu != 0 || n.pending != 0 || n.committed != steady {
				t.Fatalf("lease not settled: %+v", n.Status())
			}
			if _, err := f.ClaimStandby(ctx, testStandbyID, "other", g, testStandbyBirth); err == nil {
				t.Fatal("consumed twice")
			}
			ids, err := f.RunningIDs(ctx)
			fcMust(t, err)
			alive, err := f.IsRunning(ctx, core.Instance{ID: testLogicalSID})
			fcMust(t, err)
			if !alive || len(ids) != 1 || !ids[testLogicalSID] {
				t.Fatalf("inventory: %v", ids)
			}
			fcMust(t, f.ReserveBuildSlots(14, 16))
			index, err := f.slotForInstance(testLogicalSID)
			fcMust(t, err)
			after, err := os.Stat(f.netPath(testLogicalSID))
			fcMust(t, err)
			if !os.SameFile(before, after) || index != fcFencedSlot || f.netUsed[index] != testStandbyID || f.netByID[testLogicalSID] != 0 {
				t.Fatal("network record was renamed, copied or indexed logically")
			}
			d.beforeKill = func() { assertNativeState(t, n, testLogicalSID, nativeRetiring) }
			fcMust(t, f.Remove(ctx, core.Instance{ID: testLogicalSID}))
			assertNativeState(t, n, "", "")
			retained, err := n.HasResponsibility()
			fcMust(t, err)
			if retained || len(f.netUsed)+len(f.retiringNet) != 0 || d.kills != 1 {
				t.Fatal("teardown leaked custody")
			}
		})
	}
}

func runtimeCPUStandbyFixture(t *testing.T) (*Firecracker, *RuntimeCPURun, StandbyGeometry) {
	t.Helper()
	n := custodyTestAuthority(t, MeasuredHeadroom)
	n.reader = custodyRegistrationReader{numericReader()}
	home := t.TempDir()
	n.cfg.Disk, n.frame.disk = testDiskConfig(home), testDiskFrame()
	_, err := n.db.Exec("CREATE TABLE " + diskResidentDefinition)
	fcMust(t, err)
	c, group, _ := runtimeCPURetirementClaimForSID(t, n, testStandbyID)
	fcBindRuntimeCPUFencedHome(t, c, &group.receipt, home, firecracker.RunIdentity{})
	_, err = n.db.Exec("UPDATE disk_resident SET owner=? WHERE sid=?", home, c.sid)
	fcMust(t, err)
	c.runtimeCPUOperation, c.nativeIntent, c.startAttempted = group.receipt.Spec.OperationID, true, true
	fcMust(t, c.Register(testStandbyBirth, "/pinned/native"))
	fcMust(t, c.Finish(true, true))
	o := nativeOwner{NativeID: testStandbyID, State: nativeStandby, Home: home, PoolUUID: n.identity, VCPUs: 1}
	fcMust(t, singleTransaction(t.Context(), n.db, func(tx *sql.Tx) error { return changeNative(tx, nativeOwner{}, o) }, nil))
	fcMust(t, n.loadNativeBindings(t.Context()))
	f, _ := nativeTestEngine(t, n, home)
	g := StandbyGeometry{VCPUs: 1, MemoryBytes: 1 << 30, DiskBytes: 1 << 30, DiskInodes: n.cfg.Disk.PerSandboxHostInodes}
	return f, group, g
}

func TestStandbyRollbackFencesSourceCPUBeforeFIFOGrant(t *testing.T) {
	f, group, g := runtimeCPUStandbyFixture(t)
	n := f.w.resources
	var head <-chan standbyAdmissionResult
	commit := func(tx *sql.Tx) error {
		fcMust(t, tx.Rollback())
		// A four-core waiter fits only if the startup debit disappears
		// before the original one-core runtime ceiling replaces it.
		head, _ = queueStandbyTestForeground(t, n, f.w.config.Home, "waiting", 4000, 64<<20, 64<<20, 4)
		waitBatchCondition(t, func() bool { return n.capacitySnapshot.Load().waiting == 1 })
		_ = n.markNativeCustodyUnknown(testLogicalSID, unix.EIO)
		return sql.ErrTxDone
	}
	take, err := f.claimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth, nil, commit)
	if take != nil || !errors.Is(err, unix.EIO) || head == nil {
		t.Fatalf("expected rollback with lost custody: %v", err)
	}
	result := <-head
	if result.claim != nil {
		fcMust(t, result.claim.Finish(false, false))
		t.Fatal("FIFO granted CPU still owned by the fenced source")
	}
	if !errors.Is(result.err, ErrStartupCPUCapacity) || n.fencedCPUMilli[testStandbyID] != group.Receipt().Spec.Limit.milli() ||
		n.fencedCPUMilli[testLogicalSID] != 0 || n.fencedCPU != 1000 || n.cpu != 0 {
		t.Fatalf("incorrect CPU handoff: waiter=%v fences=%v", result.err, n.fencedCPUMilli)
	}
}

func TestClaimStandbyTransfersOriginalRuntimeCPUHandle(t *testing.T) {
	f, group, g := runtimeCPUStandbyFixture(t)
	n := f.w.resources
	original := group.Receipt()
	_, err := n.db.Exec("CREATE TEMP TRIGGER skip_cpu BEFORE UPDATE ON runtime_cpu_run BEGIN SELECT RAISE(IGNORE); END")
	fcMust(t, err)
	if _, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing CPU transfer accepted: %v", err)
	}
	if n.runtimeCPU.runs[testStandbyID] != group || n.runtimeCPU.runs[testLogicalSID] != nil {
		t.Fatal("failed SQL transfer moved the handle")
	}
	_, err = n.db.Exec("DROP TRIGGER skip_cpu")
	fcMust(t, err)
	take, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth)
	fcMust(t, err)
	record, err := n.readRuntimeCPURun(testLogicalSID)
	fcMust(t, err)
	if record.receipt != original || n.runtimeCPU.runs[testLogicalSID] != group || n.runtimeCPU.runs[testStandbyID] != nil || n.starting[testLogicalSID].runtimeCPU != group {
		t.Fatal("cgroup receipt or pinned directory changed during transfer")
	}
	fcMust(t, take.Finish(true, true))
	if group.Receipt() != original || n.runtimeCPU.runs[testLogicalSID] != group {
		t.Fatal("settlement retired or replaced the pinned cgroup")
	}
}

func TestClaimStandbyExcludesBothIDsUntilReadback(t *testing.T) {
	for _, outcome := range []string{"commit", "rollback", "unreadable"} {
		t.Run(outcome, func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, MeasuredHeadroom)
			n := f.w.resources
			d.beforeKill = func() {
				sid := testLogicalSID
				if outcome == "rollback" {
					sid = testStandbyID
				}
				if !n.knownResidents[sid] || n.nativeFor(testStandbyID).sid() != sid {
					t.Fatal("cleanup used the wrong side of commit")
				}
			}
			commit := func(tx *sql.Tx) error {
				if outcome == "rollback" {
					fcMust(t, tx.Rollback())
				} else {
					fcMust(t, tx.Commit())
				}
				for _, sid := range []string{testStandbyID, testLogicalSID} {
					if err := n.beginResidentRemoval(sid, f.w.config.Home, true); err == nil {
						t.Fatal("exclusion released before readback", sid)
					}
				}
				if outcome == "unreadable" {
					fcMust(t, n.readDB.Close())
				}
				return unix.ENOSPC
			}
			take, err := f.claimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth, nil, commit)
			if take != nil || !errors.Is(err, errLedgerCommitUnproven) {
				t.Fatalf("ambiguous commit authorized activation: %v", err)
			}
			if errors.Is(err, ErrStandbyNotTransferred) != (outcome == "rollback") {
				t.Fatalf("unsafe fallback disposition after %s: %v", outcome, err)
			}
			if outcome == "unreadable" {
				if !IsIndeterminateCustody(err) || d.kills != 0 || n.claims[testStandbyID] == nil || n.claims[testStandbyID] != n.claims[testLogicalSID] || n.ledgerErr == nil || n.ledgerErrRecoverable || n.AdmissionWithDisk(1, 1, 1, 1).Accepting {
					t.Fatalf("inconclusive outcome lost exclusion: %v", err)
				}
				return
			}
			if d.kills != 1 || len(n.knownResidents)+len(n.claims)+len(n.startingIdentities) != 0 || n.committed != 0 || n.cpu != 0 {
				t.Fatalf("readback did not settle: %+v", n.Status())
			}
			assertNativeState(t, n, "", "")
		})
	}
}

func TestClaimStandbyRequiresHelperOnlyDestinationAbsent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status firecracker.Status
		err    error
	}{
		{"reserved-slot", firecracker.Status{Slot: 5}, nil},
		{"live", firecracker.Status{Slot: 6, Alive: true, Run: fcFencedBirth}, nil},
		{"partial-status", firecracker.Status{Run: fcFencedBirth}, nil},
		{"inconclusive", firecracker.Status{}, unix.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, MeasuredHeadroom)
			n := f.w.resources
			d.destination, d.destinationErr = tc.status, tc.err
			checked := false
			d.checkDestination = func(id string) {
				checked = true
				if id != testLogicalSID {
					t.Fatal("wrong destination", id)
				}
				for _, sid := range []string{testLogicalSID, testStandbyID} {
					if err := n.beginResidentRemoval(sid, f.w.config.Home, true); err == nil {
						n.endResidentRemoval(sid)
						t.Fatalf("missing exclusion during destination proof for %s", sid)
					}
				}
			}
			if take, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth); !checked || err == nil || take != nil || d.kills != 0 {
				t.Fatalf("destination conflict did not stop transfer: checked=%v take=%v err=%v", checked, take, err)
			}
			assertNativeState(t, n, "", nativeStandby)
			requireLedgerResident(t, n, testStandbyID, "resident", 0, "")
			requireLedgerResident(t, n, testLogicalSID, "", 0, "")
			if n.pending != 0 || n.cpu != 0 || n.committed != 0 || len(n.claims)+len(n.startingIdentities) != 0 {
				t.Fatal("refused claim leaked a reservation")
			}
		})
	}
}

func TestClaimStandbyRejectsConflictingCustody(t *testing.T) {
	for _, conflict := range []string{"memory", "disk", "guest-inodes", "vcpus", "birth", "helper", "owner", "resident", "reserved", "retiring", "fenced", "reboot", "source-fenced", "source-failed", "source-retiring"} {
		t.Run(conflict, func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, Guaranteed)
			n, birth := f.w.resources, testStandbyBirth
			var err error
			switch conflict {
			case "memory":
				g.MemoryBytes /= 2
			case "disk":
				g.DiskBytes /= 2
			case "guest-inodes":
				g.GuestInodes++
			case "vcpus":
				g.VCPUs++
			case "birth":
				birth.StartTicks++
			case "helper":
				d.status.Run.PID--
			case "owner":
				_, err = n.db.Exec("UPDATE resident SET owner='/other'")
			case "resident":
				_, err = n.db.Exec("INSERT INTO resident(sid,bytes,charged,phase,owner) VALUES(?,1,1,'resident',?)", testLogicalSID, f.w.config.Home)
			case "reserved":
				_, err = n.AcquireWithDisk(t.Context(), testLogicalSID, f.w.config.Home, 1000, g.MemoryBytes, g.DiskBytes, g.DiskInodes)
			case "retiring":
				err = n.beginResidentRemoval(testLogicalSID, f.w.config.Home, true)
				defer n.endResidentRemoval(testLogicalSID)
			case "fenced":
				n.indeterminateCustody = map[string]int64{testLogicalSID: 0}
			case "reboot":
				_, err = n.db.Exec("INSERT INTO metadata VALUES(?,?)", runtimeCPURebootKey+testLogicalSID, f.w.config.Home)
			case "source-fenced":
				err = n.RestoreCustodyFence(t.Context(), testStandbyID)
			case "source-failed":
				_, err = n.db.Exec("UPDATE resident SET phase='unknown',reason=?", startupCleanupPendingReason)
			case "source-retiring":
				f.retiringNet = map[string]int{testStandbyID: fcFencedSlot}
			}
			fcMust(t, err)
			take, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, birth)
			if failure, ok := errors.AsType[*standbyTransferFailure](err); !ok || failure.disposition != transferNotAttempted || take != nil || d.kills != 0 {
				t.Fatalf("conflict was not a pre-transfer refusal: %v", err)
			}
			assertNativeState(t, n, "", nativeStandby)
			if !n.knownResidents[testStandbyID] || n.claims[testStandbyID] != nil {
				t.Fatal("lost source")
			}
		})
	}
}

func TestClaimStandbyRollsBackEveryTransferWrite(t *testing.T) {
	for _, trigger := range []string{"DELETE ON metadata WHEN OLD.key LIKE 'fenced_settled:%'", "INSERT ON resident", "UPDATE ON disk_resident", "DELETE ON resident", "INSERT ON metadata", "UPDATE ON metadata"} {
		t.Run(trigger, func(t *testing.T) {
			f, _, g := nativeStandbyFixture(t, MeasuredHeadroom)
			n := f.w.resources
			_, err := n.db.Exec("INSERT INTO metadata VALUES(?, 'prior')", fencedSettlementKey+testLogicalSID)
			fcMust(t, err)
			_, err = n.db.Exec("CREATE TEMP TRIGGER skipped BEFORE " + trigger + " BEGIN SELECT RAISE(IGNORE); END")
			fcMust(t, err)
			if _, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth); err == nil {
				t.Fatal("zero-row transfer committed")
			}
			assertNativeState(t, n, "", nativeStandby)
			var intact bool
			fcMust(t, n.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM disk_resident JOIN resident USING(sid) WHERE sid=?)
				AND NOT EXISTS(SELECT 1 FROM resident WHERE sid=?) AND EXISTS(SELECT 1 FROM metadata WHERE key=? AND value='prior')`, testStandbyID, testLogicalSID, fencedSettlementKey+testLogicalSID).Scan(&intact))
			if !intact || n.committed != 0 || n.pending != 0 || n.cpu != 0 || len(n.claims) != 0 {
				t.Fatal("partial transfer survived rollback")
			}
		})
	}
}

func TestTakeoverFinishRetriesAndFences(t *testing.T) {
	for _, fault := range []string{"retry", "fence", "rollback-owner"} {
		t.Run(fault, func(t *testing.T) {
			f, _, g := nativeStandbyFixture(t, MeasuredHeadroom)
			n := f.w.resources
			take, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			switch fault {
			case "retry":
				withLedgerProbeFailure(t, &n.db, func() error { return unix.ENOSPC }, func() {
					if err := take.Finish(true, true); !IsStorageFullError(err) {
						t.Fatalf("lost storage failure: %v", err)
					}
				})
				assertNativeState(t, n, testLogicalSID, nativeClaiming)
				if n.claims[testLogicalSID] == nil || n.cpu != 0 {
					t.Fatal("failed settlement lost exclusion or leaked CPU")
				}
				n.retryPendingLedgerSettlements()
				assertNativeState(t, n, testLogicalSID, nativeClaimed)
				if n.committed != 0 || len(n.claims) != 0 || n.activeClaims != 0 {
					t.Fatal("retry debited twice")
				}
			case "fence":
				_ = n.markNativeCustodyUnknown(testLogicalSID, unix.EIO)
				if err := take.Finish(true, true); !IsIndeterminateCustody(err) {
					t.Fatalf("fenced activation returned success: %v", err)
				}
				assertNativeState(t, n, testLogicalSID, nativeClaiming)
				if n.committed != g.MemoryBytes || n.cpu != 0 || !n.NativeCustodyUnknown(testLogicalSID) {
					t.Fatal("lost fence accounting")
				}
			case "rollback-owner":
				_, err := n.db.Exec(`CREATE TEMP TRIGGER skipped BEFORE UPDATE ON metadata WHEN OLD.key LIKE 'native_owner:%' BEGIN SELECT RAISE(IGNORE); END`)
				fcMust(t, err)
				if err := take.Finish(true, true); err == nil {
					t.Fatal("acknowledged incomplete owner pair")
				}
				assertNativeState(t, n, testLogicalSID, nativeClaiming)
				requireLedgerResident(t, n, testLogicalSID, "resident", 256<<20, "")
			}
		})
	}
}
