//go:build linux

package worker

import (
	"path/filepath"
	"testing"
)

func TestRuntimeCPURebootRequiresDrainedAuthority(t *testing.T) {
	for _, custody := range []string{"drained", "resident", "run", "changed policy"} {
		t.Run(custody, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			runtimeCPUEnrollSQL(t, n)
			want, err := runtimeCPUEncodeReceipt(n.runtimeCPU.receipt)
			if err != nil {
				t.Fatal(err)
			}
			switch custody {
			case "resident":
				runtimeCPUSQLReservation(t, n, "reserved")
			case "run":
				// Simulate orphaned custody even though normal deletes cascade.
				if _, err := n.db.Exec(`PRAGMA foreign_keys=OFF; INSERT INTO runtime_cpu_run VALUES ('orphan','home','op','{}','intent')`); err != nil {
					t.Fatal(err)
				}
			case "changed policy":
				n.cfg.RuntimeCPU.Weight++
			}
			n.runtimeCPU.receipt.BootID = "87654321-1234-4234-8234-123456789abc"
			n.runtimeCPU.receipt.Root.Inode++
			err = n.prepareRuntimeCPUPolicy()
			if (err == nil) != (custody == "drained") {
				t.Fatalf("reopen with %s: %v", custody, err)
			}
			if custody == "drained" {
				want, err = runtimeCPUEncodeReceipt(n.runtimeCPU.receipt)
				if err != nil {
					t.Fatal(err)
				}
			}
			var got string
			if err := n.db.QueryRow("SELECT cpu_root_receipt FROM policy").Scan(&got); err != nil || got != want {
				t.Fatalf("stored receipt: %q, want %q: %v", got, want, err)
			}
		})
	}
}
