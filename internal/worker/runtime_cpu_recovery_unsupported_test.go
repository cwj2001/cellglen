//go:build !linux

package worker

import (
	"errors"
	"testing"
)

func TestRuntimeCPURecoveryUnsupportedPlatformFailsClosed(t *testing.T) {
	run, err := (&RuntimeCPURoot{}).RecoverRun(RuntimeCPUReceipt{Created: true, Configured: true})
	if run != nil || !errors.Is(err, ErrRuntimeCPUUnsupported) {
		t.Fatalf("unsupported recovery advertised custody: run=%v err=%v", run, err)
	}
	run, err = (&RuntimeCPURoot{}).recoverRun(RuntimeCPUReceipt{Created: true, Configured: true, Spec: RuntimeCPURunSpec{Weight: 100, StartupWeight: 400}}, true)
	if run != nil || !errors.Is(err, ErrRuntimeCPUUnsupported) {
		t.Fatalf("unsupported startup recovery advertised custody: run=%v err=%v", run, err)
	}
	stub := &RuntimeCPURun{}
	if stub.IsStartupBoosted() || !errors.Is(stub.SettleSteadyWeight(), ErrRuntimeCPUUnsupported) {
		t.Fatal("unsupported platform advertised startup weight control")
	}
}
