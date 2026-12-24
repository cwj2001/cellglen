//go:build linux

package worker

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestResourcePoliciesCommitTogether(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	n.cfg.Disk = testDiskConfig(t.TempDir())
	monitor, frame, err := openDiskDomainMonitor(n.cfg.Disk.Root, n.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.close()
	n.disk = &diskQuotaResources{monitor: monitor, rootID: monitor.rootID, stateID: monitor.stateID, sameFS: monitor.sameFS}
	n.reader = newDiskNumericReader(testDiskFrame())
	apply := func() error {
		return n.withPolicyTx(func(tx *sql.Tx) error { return n.prepareResourcePolicies(tx, frame) })
	}
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`INSERT INTO disk_cache(key,kind,owner,bytes,inodes,allocated_bytes,allocated_inodes,phase)
		VALUES('retained','template',?,1024,8,0,0,'unknown')`, n.cfg.Disk.Root); err != nil {
		t.Fatal(err)
	}
	originalRoot := n.runtimeCPU.receipt
	check := func(root RuntimeCPUReceipt, pool int64, weight uint64, bytes, inodes int64) {
		t.Helper()
		wantRoot, err := runtimeCPUEncodeReceipt(root)
		fcMust(t, err)
		var gotPool, gotBytes, gotInodes int64
		var gotWeight uint64
		var gotRoot string
		err = n.db.QueryRow(`SELECT cpu_root_receipt,pool,cpu_weight,pool_bytes,cache_budget_inodes FROM policy CROSS JOIN disk_policy`).
			Scan(&gotRoot, &gotPool, &gotWeight, &gotBytes, &gotInodes)
		if err != nil || gotRoot != wantRoot || gotPool != pool || gotWeight != weight || gotBytes != bytes || gotInodes != inodes {
			t.Fatalf("persisted root/memory/CPU/disk/cache = %s/%d/%d/%d/%d: %v", gotRoot, gotPool, gotWeight, gotBytes, gotInodes, err)
		}
	}
	n.cfg.MemoryPoolBytes = 4 << 30
	n.cfg.RuntimeCPU.Weight = 200
	n.runtimeCPU.receipt.ParentLimit.QuotaUS = 600000
	n.cfg.Disk.PoolBytes = 2 << 30
	n.cfg.Disk.CacheBudgetInodes = 7
	if err := apply(); err == nil || !strings.Contains(err.Error(), "retaining all cache reservations") {
		t.Fatalf("expected retained-cache rejection: %v", err)
	}
	check(originalRoot, 8<<30, 100, 4<<30, 64)
	n.cfg.Disk.CacheBudgetInodes = 8
	n.cfg.MemoryPoolBytes = 1 << 60
	if err := apply(); err == nil || !strings.Contains(err.Error(), "current total memory limit") {
		t.Fatalf("expected memory rejection: %v", err)
	}
	check(originalRoot, 8<<30, 100, 4<<30, 64)
	n.cfg.MemoryPoolBytes = 4 << 30
	n.cfg.RuntimeCPU.Weight = 10001
	if err := apply(); err == nil || !strings.Contains(err.Error(), "kernel bounds") {
		t.Fatalf("expected CPU rejection: %v", err)
	}
	check(originalRoot, 8<<30, 100, 4<<30, 64)
	n.cfg.RuntimeCPU.Weight = 200
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	check(n.runtimeCPU.receipt, 4<<30, 200, 2<<30, 8)
}

func TestRuntimeCPUReopenPolicyChangesRequireDrainedAuthority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reboot bool
		parent RuntimeCPULimit
		child  RuntimeCPULimit
	}{
		{name: "reboot", reboot: true},
		{name: "configure", child: RuntimeCPULimit{150000, 125000}},
		{name: "reboot and configure", reboot: true, child: RuntimeCPULimit{150000, 125000}},
		{name: "same boot parent expansion", parent: RuntimeCPULimit{600000, 100000}},
		{name: "same boot expansion and higher ceiling", parent: RuntimeCPULimit{900000, 150000}, child: RuntimeCPULimit{750000, 150000}},
		{name: "reboot and parent expansion", reboot: true, parent: RuntimeCPULimit{600000, 100000}},
		{name: "same boot parent shrink", parent: RuntimeCPULimit{150000, 100000}},
		{name: "same boot shrink and lower ceiling", parent: RuntimeCPULimit{150000, 200000}, child: RuntimeCPULimit{75000, 100000}},
	} {
		for _, custody := range []string{"drained", "resident", "active CPU run", "runtime CPU orphan", "disk orphan"} {
			t.Run(tc.name+"/"+custody, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "node")
				first := runtimeCPUSQLAuthority(t, dir)
				runtimeCPUEnrollSQL(t, first)
				var activeReceipt string
				if custody == "active CPU run" {
					runtimeCPUSQLReservation(t, first, "active")
					r := runtimeCPUSQLIntent(t, first, "active")
					intent, err := runtimeCPUEncodeReceipt(r)
					fcMust(t, err)
					r.Created, r.Configured = true, true
					r.Child = RuntimeCPUDirectoryIdentity{Device: 20, Inode: 31}
					fcMust(t, first.persistRuntimeCPUReceipt(t.Context(), "active", r.Spec.OperationID, intent, r, "configured"))
					activeReceipt, err = runtimeCPUEncodeReceipt(r)
					fcMust(t, err)
				} else {
					seedPolicyChangeCustody(t, first, custody)
				}
				before := first.runtimeCPU.receipt
				oldPolicy := *first.cfg.RuntimeCPU
				if err := first.db.Close(); err != nil {
					t.Fatal(err)
				}

				n := runtimeCPUSQLAuthority(t, dir)
				if tc.reboot {
					n.runtimeCPU.receipt.BootID = "87654321-1234-4234-8234-123456789abc"
					n.runtimeCPU.receipt.Root = RuntimeCPUDirectoryIdentity{Device: 21, Inode: 31}
				}
				if tc.parent != (RuntimeCPULimit{}) {
					n.runtimeCPU.receipt.ParentLimit = tc.parent
				}
				if tc.child != (RuntimeCPULimit{}) {
					n.cfg.RuntimeCPU.QuotaUS, n.cfg.RuntimeCPU.PeriodUS, n.cfg.RuntimeCPU.Weight = tc.child.QuotaUS, tc.child.PeriodUS, 200
				}
				wantRoot, wantPolicy := before, oldPolicy
				err := n.withPolicyTx(n.prepareRuntimeCPUPolicy)
				if custody == "drained" {
					if err != nil {
						t.Fatal(err)
					}
					wantRoot, wantPolicy = n.runtimeCPU.receipt, *n.cfg.RuntimeCPU
				} else if !errors.Is(err, errRuntimeCPUPolicyMismatch) {
					t.Fatalf("reopen with retained custody: %v", err)
				}

				wantEncoded, err := runtimeCPUEncodeReceipt(wantRoot)
				if err != nil {
					t.Fatal(err)
				}
				var gotRoot, gotAuthority, mode string
				var pool int64
				got := RuntimeCPUConfig{Root: oldPolicy.Root}
				err = n.db.QueryRow(`SELECT cpu_root_receipt,cpu_authority_receipt,cpu_quota_us,cpu_period_us,cpu_weight,memory_mode,pool FROM policy WHERE id=1`).
					Scan(&gotRoot, &gotAuthority, &got.QuotaUS, &got.PeriodUS, &got.Weight, &mode, &pool)
				if err != nil || gotRoot != wantEncoded || got != wantPolicy || gotAuthority != first.runtimeCPU.authority ||
					n.Identity() != first.Identity() || mode != string(Guaranteed) || pool != 8<<30 {
					t.Fatalf("stored policy or authority changed unexpectedly: config=%+v memory=%s/%d err=%v", got, mode, pool, err)
				}
				switch custody {
				case "drained":
					fcMust(t, n.verifyRuntimeCPUPolicy())
				case "active CPU run":
					var receipt, state string
					var charged int64
					fcMust(t, n.db.QueryRow(`SELECT c.receipt,c.state,r.charged FROM runtime_cpu_run c
						JOIN resident r ON r.sid=c.sid WHERE c.sid='active'`).Scan(&receipt, &state, &charged))
					if receipt != activeReceipt || state != "configured" || charged != 1<<30 {
						t.Fatal("refused reconfiguration altered active CPU custody")
					}
				}
			})
		}
	}
}

func TestRuntimeCPUDrainedReconfigurationChecksEachLimit(t *testing.T) {
	for _, tc := range []struct {
		name, wantError string
		change          func(*RuntimeCPUConfig)
	}{
		{name: "quota", change: func(p *RuntimeCPUConfig) { p.QuotaUS = 200000 }},
		{name: "period", change: func(p *RuntimeCPUConfig) { p.PeriodUS = 125000 }},
		{name: "weight", change: func(p *RuntimeCPUConfig) { p.Weight = 200 }},
		{name: "quota above parent", change: func(p *RuntimeCPUConfig) { p.QuotaUS = 400001 }, wantError: "parent capacity"},
		{name: "period below kernel bounds", change: func(p *RuntimeCPUConfig) { p.PeriodUS = 999 }, wantError: "kernel bounds"},
		{name: "weight above kernel bounds", change: func(p *RuntimeCPUConfig) { p.Weight = 10001 }, wantError: "kernel bounds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			runtimeCPUEnrollSQL(t, n)
			old := *n.cfg.RuntimeCPU
			tc.change(n.cfg.RuntimeCPU)
			err := n.withPolicyTx(n.prepareRuntimeCPUPolicy)
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("invalid CPU ceiling got %v", err)
				}
				*n.cfg.RuntimeCPU = old
			}
			if err := n.verifyRuntimeCPUPolicy(); err != nil {
				t.Fatalf("stored CPU policy does not match the accepted config: %v", err)
			}
		})
	}
}

func TestRuntimeCPUDrainedRestartRejectsParentShrinkBelowCeiling(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	first := runtimeCPUSQLAuthority(t, dir)
	runtimeCPUEnrollSQL(t, first)
	fcMust(t, first.db.Close())

	n := runtimeCPUSQLAuthority(t, dir)
	// The parent quota numerically exceeds the child's, but its longer
	// period makes it a shrink to less than one CPU.
	n.runtimeCPU.receipt.ParentLimit = RuntimeCPULimit{150000, 200000}
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); err == nil || !strings.Contains(err.Error(), "parent capacity") {
		t.Fatalf("reopened with a parent too small for the current ceiling: %v", err)
	}
	n.runtimeCPU.receipt = first.runtimeCPU.receipt
	fcMust(t, n.verifyRuntimeCPUPolicy())
}

func TestRuntimeCPUReconfigurationRefusesChangedAuthorityIdentity(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	if _, err := n.db.Exec("UPDATE policy SET cpu_authority_receipt='other' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	n.cfg.RuntimeCPU.Weight++
	n.runtimeCPU.receipt.ParentLimit.QuotaUS++
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); !errors.Is(err, errRuntimeCPUPolicyMismatch) {
		t.Fatalf("reconfiguration with a changed database/lock receipt: %v", err)
	}
	var authority string
	var weight uint64
	err := n.db.QueryRow("SELECT cpu_authority_receipt,cpu_weight FROM policy WHERE id=1").Scan(&authority, &weight)
	if err != nil || authority != "other" || weight != 100 {
		t.Fatalf("rejected change rewrote authority or weight: %q/%d, %v", authority, weight, err)
	}
}

func TestRuntimeCPULiveCustodyCheckDoesNotRepairChangedCeiling(t *testing.T) {
	for _, column := range []string{"cpu_weight", "cpu_root_receipt"} {
		t.Run(column, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			runtimeCPUEnrollSQL(t, n)
			changed := "200"
			if column == "cpu_root_receipt" {
				r := n.runtimeCPU.receipt
				r.ParentLimit.QuotaUS = 600000
				var err error
				changed, err = runtimeCPUEncodeReceipt(r)
				fcMust(t, err)
			}
			_, err := n.db.Exec("UPDATE policy SET "+column+"=? WHERE id=1", changed)
			fcMust(t, err)
			if retained, err := n.HasResponsibility(); !retained || !errors.Is(err, errRuntimeCPUPolicyMismatch) {
				t.Fatalf("live authority accepted changed CPU policy: retained=%t err=%v", retained, err)
			}
			var stored string
			fcMust(t, n.db.QueryRow("SELECT "+column+" FROM policy WHERE id=1").Scan(&stored))
			if stored != changed {
				t.Fatalf("live authority rewrote changed CPU policy: %q", stored)
			}
		})
	}
}
