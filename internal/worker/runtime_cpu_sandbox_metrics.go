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
	if !n.SandboxCgroupMetricsEnabled() {
		return SandboxCgroupMetrics{}, false, nil
	}
	if !n.mu.TryLock() {
		return SandboxCgroupMetrics{}, false, errSandboxCgroupSamplerBusy
	}
	if err := n.beginWorkLocked(); err != nil {
		n.mu.Unlock()
		return SandboxCgroupMetrics{}, false, err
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
		return SandboxCgroupMetrics{}, false, nil
	}
	if err != nil {
		return SandboxCgroupMetrics{}, false, err
	}
	if record.owner != home || record.state != "configured" {
		return SandboxCgroupMetrics{}, false, nil
	}
	return run.sampleSandboxCgroup(ctx, record.receipt)
}
