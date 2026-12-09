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
}
