//go:build !linux

package worker

import (
	"context"
	"os/exec"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

// RuntimeCPURoot is unavailable outside Linux; it never represents a successful
// emulated containment domain.
type RuntimeCPURoot struct{}

// RuntimeCPURun cannot be constructed successfully on this platform.
type RuntimeCPURun struct{}

func OpenRuntimeCPURoot(string) (*RuntimeCPURoot, error) {
	return nil, ErrRuntimeCPUUnsupported
}

func (r *RuntimeCPURoot) CreateRun(spec RuntimeCPURunSpec) (*RuntimeCPURun, error) {
	return r.createRun(spec, nil)
}

func (*RuntimeCPURoot) createRun(RuntimeCPURunSpec, *phasetrace.Recorder) (*RuntimeCPURun, error) {
	return nil, ErrRuntimeCPUUnsupported
}

func (r *RuntimeCPURoot) RecoverRun(receipt RuntimeCPUReceipt) (*RuntimeCPURun, error) {
	return r.recoverRun(receipt, false)
}

func (*RuntimeCPURoot) recoverRun(RuntimeCPUReceipt, bool) (*RuntimeCPURun, error) {
	return nil, ErrRuntimeCPUUnsupported
}

func (*RuntimeCPURoot) verifyRoot() error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURoot) openOriginalForRetirement(RuntimeCPUReceipt) (*RuntimeCPURun, error) {
	return nil, ErrRuntimeCPUUnsupported
}

func (*RuntimeCPURoot) proveIntentAbsent(RuntimeCPUReceipt) error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURoot) Receipt() RuntimeCPUReceipt { return RuntimeCPUReceipt{} }

func (*RuntimeCPURoot) Close() error { return ErrRuntimeCPUUnsupported }

func (*NodeResources) WorkloadOOMKillCount() (uint64, bool) { return 0, false }

func (*RuntimeCPURun) Receipt() RuntimeCPUReceipt { return RuntimeCPUReceipt{} }

func (*RuntimeCPURun) IsStartupBoosted() bool { return false }

func (*RuntimeCPURun) SettleSteadyWeight() error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) settleWeight(bool) error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) ApplyDiskIO(DeviceID, DiskIOLimits) error { return ErrRuntimeIOUnsupported }

func (*RuntimeCPURun) Start(*exec.Cmd) error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) Placement() (RuntimeCPUPlacement, error) {
	return RuntimeCPUPlacement{}, ErrRuntimeCPUUnsupported
}

func (*RuntimeCPURun) Status() (RuntimeCPUStatus, error) {
	return RuntimeCPUStatus{}, ErrRuntimeCPUUnsupported
}

func (*RuntimeCPURun) Retire() error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) verifyRetirementCustody() error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) verifyRetirementUnlinked() error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) proveEmpty() error { return ErrRuntimeCPUUnsupported }

// No run can be created or recovered on this platform.
func (*RuntimeCPURun) drain() {}

func (*RuntimeCPURun) Close() error { return ErrRuntimeCPUUnsupported }

func (*RuntimeCPURun) memoryBytes(RuntimeCPUReceipt) (uint64, bool) { return 0, false }

func (*RuntimeCPURun) sampleSandboxCgroup(context.Context, RuntimeCPUReceipt) (SandboxCgroupMetrics, bool, error) {
	return SandboxCgroupMetrics{}, false, ErrRuntimeCPUUnsupported
}
