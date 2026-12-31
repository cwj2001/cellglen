//go:build linux

package worker

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Interrupt the acknowledgement at the driver boundary, after the real
// callback and all SQLite writes. Keep the independent WAL reader untouched.
type nativeLedgerAckConnector struct {
	driver driver.Driver
	dsn    string
	ack    func(driver.Conn, driver.Tx) error
}

func (d *nativeLedgerAckConnector) Driver() driver.Driver { return d.driver }
func (d *nativeLedgerAckConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := d.driver.Open(d.dsn)
	if err != nil {
		return nil, err
	}
	return &nativeLedgerAckConn{Conn: conn, connector: d}, nil
}

type nativeLedgerAckConn struct {
	driver.Conn
	connector *nativeLedgerAckConnector
}

func (c *nativeLedgerAckConn) Begin() (driver.Tx, error) {
	tx, err := c.Conn.Begin()
	if err != nil {
		return nil, err
	}
	return &nativeLedgerAckTx{Tx: tx, conn: c}, nil
}

type nativeLedgerAckTx struct {
	driver.Tx
	conn *nativeLedgerAckConn
}

func (tx *nativeLedgerAckTx) Commit() error {
	if ack := tx.conn.connector.ack; ack != nil {
		tx.conn.connector.ack = nil
		return ack(tx.conn.Conn, tx.Tx)
	}
	return tx.Tx.Commit()
}

func interruptNativeLedgerAck(t *testing.T, n *NodeResources, ack func(driver.Conn, driver.Tx) error) {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	db := sql.OpenDB(&nativeLedgerAckConnector{
		driver: n.db.Driver(), dsn: u.String() + "?_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on&_busy_timeout=10000&_txlock=immediate",
		ack: ack,
	})
	db.SetMaxOpenConns(1)
	fcMust(t, n.db.Close())
	n.db = db
}

func TestNativeAdmissionAuthenticatesUnacknowledgedReservation(t *testing.T) {
	for _, state := range []string{nativeFilling, nativeRewinding} {
		for _, outcome := range []struct{ name, damage string }{
			{name: "committed"}, {name: "rolled-back"}, {name: "unreadable"},
			{name: "wrong-owner-pair", damage: `UPDATE metadata SET value='foreign' WHERE key LIKE 'native_owner:%'`},
			{name: "wrong-binding", damage: `INSERT OR REPLACE INTO metadata(key,value)
				SELECT 'native_binding:'||sid,'foreign' FROM resident WHERE phase='reserved'`},
			{name: "missing-resident-with-foreign-owner", damage: `DELETE FROM resident WHERE phase='reserved';
				UPDATE metadata SET value='foreign' WHERE key LIKE 'native_owner:%'`},
			{name: "wrong-RAM-debit", damage: `UPDATE resident SET charged=0 WHERE phase='reserved'`},
			{name: "wrong-disk-bytes", damage: `UPDATE disk_resident SET disk_bytes=disk_bytes-1 WHERE phase='reserved'`},
			{name: "wrong-host-inodes", damage: `UPDATE disk_resident SET disk_inodes=disk_inodes-1 WHERE phase='reserved'`},
			{name: "wrong-guest-inodes", damage: `UPDATE disk_resident SET guest_inodes=guest_inodes-1 WHERE phase='reserved'`},
			{name: "wrong-allocated-debit", damage: `UPDATE disk_resident SET allocated_bytes=1, allocated_inodes=1 WHERE phase='reserved'`},
		} {
			t.Run(state+"/"+outcome.name, func(t *testing.T) {
				var n *NodeResources
				var home string
				sid := testStandbyID
				g := StandbyGeometry{VCPUs: 2, MemoryBytes: 1 << 30, DiskBytes: 1 << 30, DiskInodes: 64, GuestInodes: 512}
				if state == nativeRewinding {
					f, _, geometry := startAliasedRewind(t)
					n, home, sid, g = f.w.resources, f.w.config.Home, testLogicalSID, geometry
				} else {
					home = t.TempDir()
					n, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(home), testDiskFrame(), Guaranteed)
				}
				other, err := n.AcquireWithDisk(t.Context(), "unrelated", home, 1000, 64<<20, 64<<20, 3)
				fcMust(t, err)
				fcMust(t, other.Finish(true, true))
				interruptNativeLedgerAck(t, n, func(conn driver.Conn, tx driver.Tx) error {
					if outcome.damage != "" {
						_, err := conn.(driver.ExecerContext).ExecContext(t.Context(), outcome.damage, nil)
						fcMust(t, err)
					}
					if outcome.name == "rolled-back" {
						fcMust(t, tx.Rollback())
					} else {
						fcMust(t, tx.Commit())
					}
					if err := n.beginResidentRemoval(sid, home, true); err == nil {
						n.endResidentRemoval(sid)
						t.Fatal("removal slipped through before WAL readback")
					}
					if outcome.name == "unreadable" {
						fcMust(t, n.readDB.Close())
					}
					return unix.ENOSPC
				})
				var claim *StartupClaim
				if state == nativeFilling {
					claim, err = n.AcquireStandby(t.Context(), testStandbyID, home, g)
				} else {
					claim, err = n.acquireRun(t.Context(), n.nativeFor(sid), sid, home, g.VCPUs,
						n.StartupCPUDemand(g.VCPUs), g.MemoryBytes, g.DiskBytes, 0, g.DiskInodes, g.GuestInodes)
				}
				if claim != nil || !errors.Is(err, unix.ENOSPC) || !errors.Is(err, errLedgerCommitUnproven) {
					t.Fatalf("lost acknowledgement authorized a claim or discarded its cause: %v", err)
				}
				s := n.Status()
				if outcome.name == "unreadable" || outcome.damage != "" {
					if !IsIndeterminateCustody(err) || n.claims[sid] == nil || n.ledgerErrRecoverable || n.AdmissionWithDisk(1, 1, 1, 1).Accepting ||
						s.CommittedMemoryBytes != g.MemoryBytes+(64<<20) || s.CommittedDiskBytes != g.DiskBytes+(64<<20) || s.CommittedDiskInodes != g.DiskInodes+3 || s.ClaimedCPU != n.StartupCPUDemand(g.VCPUs) {
						t.Fatalf("inconclusive reservation released exclusion or debits: %+v, %v", s, err)
					}
					return
				}
				if IsIndeterminateCustody(err) || n.claims[sid] != nil || s.CommittedMemoryBytes != 64<<20 || s.CommittedDiskBytes != 64<<20 || s.CommittedDiskInodes != 3 ||
					s.PendingMemoryBytes != 0 || s.PendingDiskBytes != 0 || s.PendingDiskInodes != 0 || s.ClaimedCPU != 0 {
					t.Fatalf("conclusive reservation did not settle exactly its own debits: %+v, %v", s, err)
				}
				requireLedgerResident(t, n, sid, "", 0, "")
				if state == nativeFilling {
					assertNativeState(t, n, "", "")
				} else {
					assertNativeState(t, n, testLogicalSID, nativeRewinding)
				}
			})
		}
	}
}

func TestNativeAdmissionRetainsCustodyWhenAbandonmentCannotSettle(t *testing.T) {
	f, _, g := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	interruptNativeLedgerAck(t, n, func(conn driver.Conn, tx driver.Tx) error {
		_, err := conn.(driver.ExecerContext).ExecContext(t.Context(), `CREATE TEMP TRIGGER skip_abandonment
			BEFORE DELETE ON resident BEGIN SELECT RAISE(ABORT,'refused abandonment'); END`, nil)
		fcMust(t, err)
		fcMust(t, tx.Commit())
		cancel()
		return nil
	})
	c, err := n.acquireRun(ctx, n.nativeFor(testLogicalSID), testLogicalSID, home, g.VCPUs,
		n.StartupCPUDemand(g.VCPUs), g.MemoryBytes, g.DiskBytes, 0, g.DiskInodes, g.GuestInodes)
	s := n.Status()
	if c != nil || !IsIndeterminateCustody(err) || !errors.Is(err, context.Canceled) || n.claims[testLogicalSID] == nil ||
		n.AdmissionWithDisk(1, 1, 1, 1).Accepting || s.CommittedMemoryBytes != g.MemoryBytes ||
		s.CommittedDiskBytes != g.DiskBytes || s.CommittedDiskInodes != g.DiskInodes {
		t.Fatalf("failed abandonment let teardown follow cancellation: %+v, %v", s, err)
	}
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
}

func TestNativeRewindSourceSettlementCanReplay(t *testing.T) {
	f, _, _ := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	other, err := n.AcquireWithDisk(t.Context(), "unrelated", home, 1000, 64<<20, 64<<20, 3)
	fcMust(t, err)
	fcMust(t, other.Finish(true, true))
	fcMust(t, n.beginResidentRemoval(testLogicalSID, home, true))
	defer n.endResidentRemoval(testLogicalSID)
	for range 2 {
		fcMust(t, n.settleResidentRemoval(testLogicalSID, home, false, true))
	}
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
	s := n.Status()
	if s.CommittedMemoryBytes != 64<<20 || s.CommittedDiskBytes != 64<<20 || s.CommittedDiskInodes != 3 || n.ledgerErr != nil {
		t.Fatalf("replay released unrelated custody or fenced admissions: %+v, %v", s, n.ledgerErr)
	}
}

func TestRetireOrphanAliasRejectsConcurrentRemoval(t *testing.T) {
	f, _, _ := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	fcMust(t, os.Remove(f.netPath(testLogicalSID)))
	fcMust(t, n.beginResidentRemoval(testLogicalSID, home, true))
	defer n.endResidentRemoval(testLogicalSID)
	done := make(chan error, 1)
	go func() { done <- n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home) }()
	if err := <-done; !errors.Is(err, errNativeBinding) {
		t.Fatalf("another removal's guard authorized orphan retirement: %v", err)
	}
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
	if n.ledgerErr != nil {
		t.Fatalf("overlapping removals poisoned ledger: %v", n.ledgerErr)
	}
	fcMust(t, n.settleResidentRemoval(testLogicalSID, home, false, false))
	assertNativeState(t, n, "", "")
}

func TestRetireOrphanAliasRejectsSecondRetirementDuringSync(t *testing.T) {
	f, _, _ := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	fcMust(t, os.Remove(f.netPath(testLogicalSID)))
	syncing, proceed := make(chan struct{}), make(chan struct{}, 1)
	defer close(proceed)
	var once sync.Once
	n.nativeSync = func(dir *os.File) error {
		once.Do(func() {
			close(syncing)
			<-proceed
		})
		return dir.Sync()
	}
	retire := func() <-chan error {
		done := make(chan error, 1)
		go func() { done <- n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home) }()
		return done
	}
	first := retire()
	select {
	case <-syncing:
	case err := <-first:
		t.Fatalf("retirement settled before proof of durable cleanup: %v", err)
	}
	select {
	case err := <-retire():
		if !errors.Is(err, errNativeBinding) {
			t.Fatalf("second retirement did not reject the held guard: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second retirement tried to join the held guard")
	}
	proceed <- struct{}{}
	fcMust(t, <-first)
	assertNativeState(t, n, "", "")
	if n.ledgerErr != nil {
		t.Fatalf("overlapping orphan retirement poisoned ledger: %v", n.ledgerErr)
	}
}

func TestRetireOrphanAliasRejectsStalePairWithoutFencingLedger(t *testing.T) {
	f, _, _ := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	fcMust(t, os.Remove(f.netPath(testLogicalSID)))
	_, err := n.db.Exec(`DELETE FROM metadata WHERE key=?`, nativeBindingKey+testLogicalSID)
	fcMust(t, err)
	if err := n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home); !errors.Is(err, errNativeBinding) ||
		n.ledgerErr != nil || !n.AdmissionWithDisk(1, 1, 1, 1).Accepting {
		t.Fatalf("stale binding did not fail locally: retirement=%v ledger=%v", err, n.ledgerErr)
	}
	if got := n.nativeFor(testLogicalSID); got.State != nativeRewinding {
		t.Fatalf("stale retirement dropped in-memory custody: %+v", got)
	}
}

func TestRetireOrphanAliasLatchesCancellationAfterWriting(t *testing.T) {
	f, _, _ := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	fcMust(t, os.Remove(f.netPath(testLogicalSID)))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	interruptNativeLedgerAck(t, n, func(_ driver.Conn, tx driver.Tx) error {
		fcMust(t, tx.Rollback())
		cancel()
		return unix.ENOSPC
	})
	if err := n.RetireOrphanAlias(ctx, testLogicalSID, testStandbyID, home); !errors.Is(err, errLedgerCommitUnproven) || !errors.Is(n.ledgerErr, errLedgerCommitUnproven) || n.AdmissionWithDisk(1, 1, 1, 1).Accepting {
		t.Fatalf("cancelled caller hid a lost write acknowledgement: retirement=%v ledger=%v", err, n.ledgerErr)
	}
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
}

func TestRetireOrphanAliasRequiresMaterializedSnapshotAbsence(t *testing.T) {
	f, _, _ := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	fcMust(t, os.Remove(f.netPath(testLogicalSID)))
	path := f.materializedSnapshotDir(testLogicalSID)
	fcMust(t, os.MkdirAll(path, 0700))
	if err := n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home); !IsIndeterminateCustody(err) {
		t.Fatalf("retirement bypassed materialized snapshot custody: %v", err)
	}
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
	fcMust(t, os.Remove(path))
	fcMust(t, n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home))
	assertNativeState(t, n, "", "")
}

func TestNativeRemovalSyncRefusalRetainsCustody(t *testing.T) {
	for _, orphan := range []bool{false, true} {
		name := "resident"
		if orphan {
			name = "orphan"
		}
		t.Run(name, func(t *testing.T) {
			f, _, g := startAliasedRewind(t)
			n, home := f.w.resources, f.w.config.Home
			var claim *StartupClaim
			if !orphan {
				claim = reserveReplacement(t, f, g)
			}
			before := n.Status()
			syncErr := errors.New("directory sync refused")
			n.nativeSync = func(*os.File) error { return syncErr }
			if orphan {
				fcMust(t, os.Remove(f.netPath(testLogicalSID)))
				if err := n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home); !errors.Is(err, syncErr) {
					t.Fatalf("orphan retirement bypassed durable directory sync: %v", err)
				}
			} else {
				// A claim rollback has no native effect and must not depend on sync.
				fcMust(t, claim.Finish(false, false))
				n.nativeSync = nil
				claim = reserveReplacement(t, f, g)
				fcMust(t, claim.BeginNative())
				birth := testStandbyBirth
				birth.StartTicks++
				fcMust(t, claim.Register(birth, f.w.config.Firecracker))
				fcMust(t, claim.Finish(true, true))
				n.nativeSync = func(*os.File) error { return syncErr }
				fcMust(t, n.beginResidentRemoval(testLogicalSID, home, true))
				defer n.endResidentRemoval(testLogicalSID)
				if err := n.settleResidentRemoval(testLogicalSID, home, false, true); !errors.Is(err, syncErr) {
					t.Fatalf("resident retirement bypassed durable directory sync: %v", err)
				}
				assertNativeState(t, n, testLogicalSID, nativeClaimed)
			}
			after := n.Status()
			if n.ledgerErr != nil || after.CommittedMemoryBytes != before.CommittedMemoryBytes || after.CommittedDiskBytes != before.CommittedDiskBytes || after.CommittedDiskInodes != before.CommittedDiskInodes {
				t.Fatalf("sync refusal settled custody or fenced SQLite: before=%+v after=%+v ledger=%v", before, after, n.ledgerErr)
			}
			n.nativeSync = nil
			if orphan {
				assertNativeState(t, n, testLogicalSID, nativeRewinding)
				fcMust(t, n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home))
				assertNativeState(t, n, "", "")
			} else {
				fcMust(t, n.settleResidentRemoval(testLogicalSID, home, false, true))
				assertNativeState(t, n, testLogicalSID, nativeRewinding)
			}
		})
	}
}

func TestDiskPolicyTighteningRequiresNativeDrain(t *testing.T) {
	for _, limit := range []struct {
		name    string
		tighten func(*DiskQuotaConfig)
	}{
		{"rootfs-bytes", func(p *DiskQuotaConfig) { p.MaxSandboxDiskBytes /= 2 }},
		{"guest-inodes", func(p *DiskQuotaConfig) { p.MaxSandboxInodes /= 2 }},
		{"host-inodes", func(p *DiskQuotaConfig) { p.PerSandboxHostInodes /= 2 }},
	} {
		t.Run(limit.name, func(t *testing.T) {
			f, _, _ := startAliasedRewind(t)
			n, home := f.w.resources, f.w.config.Home
			fcMust(t, os.Remove(f.netPath(testLogicalSID)))
			old := n.cfg
			next := old
			next.Disk = cloneDiskQuotaConfig(old.Disk)
			limit.tighten(next.Disk)
			fcMust(t, n.Close())
			if reopened, err := openNodeResources(next, newDiskNumericReader(testDiskFrame()), time.Hour); err == nil {
				reopened.Close()
				t.Fatal("tightened disk policy around an orphan native alias")
			} else if !strings.Contains(err.Error(), "per-sandbox disk/inode limits") {
				t.Fatalf("unexpected reopen error: %v", err)
			}
			n, _ = openDiskNumeric(t, old.StateDir, old.Disk, testDiskFrame(), old.MemoryPolicy)
			fcMust(t, n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home))
			fcMust(t, n.Close())
			reopened, err := openNodeResources(next, newDiskNumericReader(testDiskFrame()), time.Hour)
			fcMust(t, err)
			defer reopened.Close()
			if actual, _ := reopened.DiskQuota(); actual != *next.Disk {
				t.Fatalf("drained pool did not accept tighter disk limits: %+v", actual)
			}
		})
	}
}
