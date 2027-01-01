package worker

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Exercise existing lifecycle fixtures with their real resident, but with the
// physical files, slot and two durable keys of a consumed native run.
func bindTestAlias(t *testing.T, f *Firecracker, logicalSID, nativeID string) {
	t.Helper()
	n := f.w.resources
	o := nativeOwner{NativeID: nativeID, LogicalSID: logicalSID, State: nativeClaimed, PoolUUID: n.identity, Home: f.w.config.Home, VCPUs: 1}
	if !o.valid(n.identity) {
		t.Fatal("invalid test alias", o)
	}
	for _, path := range []func(string) string{f.vmDir, f.materializedSnapshotDir, f.netPath} {
		if err := os.Rename(path(logicalSID), path(nativeID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	f.netMu.Lock()
	if slot := f.netByID[logicalSID]; slot != 0 {
		delete(f.netByID, logicalSID)
		f.netByID[nativeID] = slot
		if f.netUsed[slot] == logicalSID {
			f.netUsed[slot] = nativeID
		}
	}
	if v, ok := f.vsocks[logicalSID]; ok {
		delete(f.vsocks, logicalSID)
		f.vsocks[nativeID] = v
	}
	f.netMu.Unlock()
	fcMust(t, singleTransaction(context.Background(), n.db, func(tx *sql.Tx) error {
		return changeNative(tx, nativeOwner{}, o)
	}, nil))
	fcMust(t, n.loadNativeBindings(t.Context()))
}

func TestNativeAuditStartupSkipsAnonymousNetwork(t *testing.T) {
	f, _, instance, _ := fcSuspensionFixture(t)
	const (
		nativeID  = "sb-11111111111111111111111111111111"
		anonymous = "sb-22222222222222222222222222222222"
	)
	f.w.config.Helper = "/helper"
	fcMust(t, os.MkdirAll(filepath.Dir(f.netPath(instance.ID)), 0700))
	receipt := firecracker.NetworkReceipt{Birth: "transferred-birth"}
	fcMust(t, f.writeNetwork(instance.ID, fcNetwork{Index: 1, Namespace: "cgvm-1", Receipt: receipt}))
	fcMust(t, f.writeNetwork(anonymous, fcNetwork{Index: 2, Namespace: "cgvm-2"}))
	bindTestAlias(t, f, instance.ID, nativeID)

	if got := f.NativeIDFor("unbound"); got != "unbound" {
		t.Fatalf("unaliased native ID = %q", got)
	}
	var calls atomic.Int32
	fcMust(t, f.SetEgressAuditObserver(func(_ context.Context, helper, id string, slot int, r firecracker.NetworkReceipt) error {
		calls.Add(1)
		if helper != "/helper" || id != instance.ID || f.NativeIDFor(id) != nativeID || slot != 1 || r != receipt {
			t.Errorf("startup observation lost custody: helper=%q id=%q slot=%d receipt=%+v", helper, id, slot, r)
		}
		return nil
	}, nil))
	if got := calls.Load(); got != 1 {
		t.Fatalf("startup issued %d attachments, want one logical tenant and no anonymous standby", got)
	}
}
