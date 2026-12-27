package worker

import (
	"context"
	"database/sql"
	"errors"
)

var errSandboxCgroupSamplerBusy = errors.New("sandbox cgroup sampler contended with a run operation")

// SandboxCgroupIO is the sum of the original group's I/O statistics over devices.
type SandboxCgroupIO struct {
	ReadBytes, WriteBytes, ReadOps, WriteOps uint64
}

// SandboxCgroupMetrics is a host-only observation. A nil field means the
// controller or a usable interval baseline was unavailable.
type SandboxCgroupMetrics struct {
	CPUUsageUS, CPUAccountedUS, CPUThrottledUS uint64
	CPUUsageDeltaUS                            *uint64
	CPUThrottledRatio                          *float64
	MemoryCurrentBytes, MemoryPeakBytes        *uint64
	PIDsCurrent                                *uint64
	IO, IODelta                                *SandboxCgroupIO
}

// SandboxCgroupMetricsEnabled reports whether this resource authority retains
// original delegated runtimeCPU custody. It does not discover cgroups.
func (n *NodeResources) SandboxCgroupMetricsEnabled() bool { return n != nil && n.runtimeCPU != nil }

// SampleSandboxCgroup reads only the retained original handle for this SID and
// native home, and checks it against the existing durable custody receipt. A
// normal race with termination or replacement produces no sample, never a
// fallback path lookup. Measurements do not participate in admission decisions.
func (n *NodeResources) SampleSandboxCgroup(ctx context.Context, sid, home string) (SandboxCgroupMetrics, bool, error) {
	run, receipt, err := n.sandboxRun(ctx, sid, home)
	if run == nil {
		return SandboxCgroupMetrics{}, false, err
	}
	return run.sampleSandboxCgroup(ctx, receipt)
}

// SandboxMemoryBytes observes the original run without consuming the interval
// baselines owned by the telemetry sampler. Missing counters are not zero RSS.
func (n *NodeResources) SandboxMemoryBytes(ctx context.Context, sid, home string) (uint64, bool) {
	run, receipt, _ := n.sandboxRun(ctx, sid, home)
	if run == nil {
		return 0, false
	}
	return run.memoryBytes(receipt)
}

func (n *NodeResources) sandboxRun(ctx context.Context, sid, home string) (*RuntimeCPURun, RuntimeCPUReceipt, error) {
	if !n.SandboxCgroupMetricsEnabled() {
		return nil, RuntimeCPUReceipt{}, nil
	}
	if !n.mu.TryLock() {
		return nil, RuntimeCPUReceipt{}, errSandboxCgroupSamplerBusy
	}
	return n.sandboxRunLocked(ctx, sid, home)
}

// Exit attribution is a one-shot read before retirement, not a skippable
// telemetry interval. Wait for the original handle even under admission load.
func (n *NodeResources) sandboxRunBlocking(ctx context.Context, sid, home string) (*RuntimeCPURun, RuntimeCPUReceipt, error) {
	if !n.SandboxCgroupMetricsEnabled() {
		return nil, RuntimeCPUReceipt{}, nil
	}
	n.mu.Lock()
	return n.sandboxRunLocked(ctx, sid, home)
}

// Consumes n.mu. Never enter a run lock or read its receipt under n.mu.
func (n *NodeResources) sandboxRunLocked(ctx context.Context, sid, home string) (*RuntimeCPURun, RuntimeCPUReceipt, error) {
	if err := n.beginWorkLocked(); err != nil {
		n.mu.Unlock()
		return nil, RuntimeCPUReceipt{}, err
	}
	run := n.runtimeCPU.runs[sid]
	n.mu.Unlock()
	// Release n.inflight as soon as the SQLite lookup finishes so a stalled
	// host cgroupfs read cannot block NodeResources.Close() indefinitely;
	// run.sampleSandboxCgroup coordinates with run.Close() via r.mu and dup'd FDs.
	record, err := func() (runtimeCPUResourceRun, error) {
		defer n.inflight.Done()
		if run == nil {
			return runtimeCPUResourceRun{}, sql.ErrNoRows
		}
		return n.readRuntimeCPURunContext(ctx, sid)
	}()
	if errors.Is(err, sql.ErrNoRows) {
		return nil, RuntimeCPUReceipt{}, nil
	}
	if err != nil {
		return nil, RuntimeCPUReceipt{}, err
	}
	if record.owner != home || record.state != "configured" {
		return nil, RuntimeCPUReceipt{}, nil
	}
	return run, record.receipt, nil
}
