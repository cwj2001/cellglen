package worker

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPoolIdentityPersistsWithoutChangingPromisesOrPolicyDrain(t *testing.T) {
	for _, mode := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(mode), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "node")
			n := openNumeric(t, dir, mode, 2<<30, numericReader())
			identity := n.Identity()
			if identity == "" || identity != n.Identity() {
				t.Fatal("pool identity missing or unstable within one authority")
			}
			other := openNumeric(t, filepath.Join(t.TempDir(), "other-node"), mode, 2<<30, numericReader())
			if other.Identity() == identity {
				t.Fatal("independent persistent pools share an identity")
			}
			ready := acquireResource(t, n, "ready", 1000, 1<<30)
			finishResource(t, ready, true, true)
			unknown := acquireResource(t, n, "unknown", 1000, 1<<30)
			finishResource(t, unknown, true, false)
			before := n.Status()
			if err := n.Close(); err != nil {
				t.Fatal(err)
			}
			recovered := openNumeric(t, dir, mode, 0, numericReader())
			if recovered.Identity() != identity {
				t.Fatal("authority restart changed pool identity")
			}
			after := recovered.Status()
			if after.MemoryPoolBytes != before.MemoryPoolBytes || after.CommittedMemoryBytes != before.CommittedMemoryBytes || after.TrackedResidents != 2 || after.PendingReasons["unknown"] != "startup-cleanup-pending" {
				t.Fatalf("identity reopen changed retained promises: before=%+v after=%+v", before, after)
			}
			if err := recovered.Close(); err != nil {
				t.Fatal(err)
			}
			nextMode := Guaranteed
			if mode == Guaranteed {
				nextMode = MeasuredHeadroom
			}
			if changed, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPolicy: nextMode}, numericReader(), 5*time.Millisecond); err == nil {
				changed.Close()
				t.Fatal("pool identity allowed a policy change before full tracked drain")
			}
			draining := openNumeric(t, dir, mode, 0, numericReader())
			if draining.Identity() != identity {
				t.Fatal("rejected policy change replaced pool identity")
			}
			for _, sid := range []string{"ready", "unknown"} {
				if err := draining.ConfirmAbsent(sid, "/owned/home"); err != nil {
					t.Fatal(err)
				}
			}
			if err := draining.Close(); err != nil {
				t.Fatal(err)
			}
			changed := openNumeric(t, dir, nextMode, 0, numericReader())
			if changed.Identity() != identity || changed.Status().TrackedResidents != 0 || changed.Status().CommittedMemoryBytes != 0 {
				t.Fatal("drained policy change reset identity or restored removed promises")
			}
		})
	}
}
