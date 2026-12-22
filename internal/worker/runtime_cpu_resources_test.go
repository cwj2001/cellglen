//go:build linux

package worker

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeCPUReopenPolicyChangesRequireDrainedAuthority(t *testing.T) {
	for _, tc := range []struct {
		name              string
		reboot, configure bool
	}{
		{name: "reboot", reboot: true},
		{name: "configure", configure: true},
		{name: "reboot and configure", reboot: true, configure: true},
	} {
		for _, custody := range []string{"drained", "resident", "runtime CPU orphan", "disk orphan"} {
			t.Run(tc.name+"/"+custody, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "node")
				first := runtimeCPUSQLAuthority(t, dir)
				runtimeCPUEnrollSQL(t, first)
				seedPolicyChangeCustody(t, first, custody)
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
				if tc.configure {
					n.cfg.RuntimeCPU.QuotaUS, n.cfg.RuntimeCPU.PeriodUS, n.cfg.RuntimeCPU.Weight = 150000, 125000, 200
				}
				wantRoot, wantPolicy := before, oldPolicy
				err := n.prepareRuntimeCPUPolicy()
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
				if custody == "drained" {
					if err := n.verifyRuntimeCPUPolicy(); err != nil {
						t.Fatalf("reconfigured policy failed strict verification: %v", err)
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
			err := n.prepareRuntimeCPUPolicy()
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

func TestRuntimeCPUReconfigurationRefusesChangedAuthorityIdentity(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	if _, err := n.db.Exec("UPDATE policy SET cpu_authority_receipt='other' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	n.cfg.RuntimeCPU.Weight++
	if err := n.prepareRuntimeCPUPolicy(); !errors.Is(err, errRuntimeCPUPolicyMismatch) {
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
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	if _, err := n.db.Exec("UPDATE policy SET cpu_weight=200 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if retained, err := n.HasResponsibility(); !retained || !errors.Is(err, errRuntimeCPUPolicyMismatch) {
		t.Fatalf("live authority accepted changed CPU ceiling: retained=%t err=%v", retained, err)
	}
	var weight uint64
	if err := n.db.QueryRow("SELECT cpu_weight FROM policy WHERE id=1").Scan(&weight); err != nil || weight != 200 {
		t.Fatalf("live authority rewrote changed CPU ceiling: %d, %v", weight, err)
	}
}
