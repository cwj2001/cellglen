package worker

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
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
