//go:build linux

package worker

import (
	"context"
	"errors"
	"math/bits"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

type sandboxCgroupCounters struct {
	usage, periods, throttled uint64
	io                        SandboxCgroupIO
	hasIO                     bool
}

func (r *RuntimeCPURun) sampleSandboxCgroup(ctx context.Context, receipt RuntimeCPUReceipt) (SandboxCgroupMetrics, bool, error) {
	if !r.telemetrySampling.CompareAndSwap(false, true) {
		return SandboxCgroupMetrics{}, false, errSandboxCgroupSamplerBusy
	}
	defer r.telemetrySampling.Store(false)
	pinned, err := r.pinSandboxCgroup(receipt)
	if err != nil || pinned == nil {
		return SandboxCgroupMetrics{}, false, err
	}
	defer pinned.root.Close()
	defer pinned.child.Close()
	sample, current, populated, err := pinned.readSandboxCgroup(ctx)

	// The sampler never holds the run lock over reads, and neither waits for
	// an in-flight lifecycle operation nor installs a baseline after retirement.
	if !r.mu.TryLock() {
		return SandboxCgroupMetrics{}, false, errSandboxCgroupSamplerBusy
	}
	defer r.mu.Unlock()
	if r.draining || r.receipt != receipt || r.child == nil {
		return SandboxCgroupMetrics{}, false, nil
	}
	if err != nil {
		return SandboxCgroupMetrics{}, false, err
	}
	if !populated {
		r.telemetryPrevious = nil
		return SandboxCgroupMetrics{}, false, nil
	}
	if err := ctx.Err(); err != nil {
		return SandboxCgroupMetrics{}, false, err
	}
	// CPU accounting begins at the observed lifetime value (or reset value)
	// to keep the aggregate monotonic. The stream reports interval deltas only
	// when there is a valid earlier measurement from this same native run.
	sample.CPUAccountedUS = current.usage
	if prev := r.telemetryPrevious; prev != nil {
		if current.usage >= prev.usage {
			delta := current.usage - prev.usage
			sample.CPUUsageDeltaUS = &delta
			sample.CPUAccountedUS = delta
		}
		if current.periods > prev.periods && current.throttled >= prev.throttled {
			ratio := min(1, float64(current.throttled-prev.throttled)/float64(current.periods-prev.periods))
			sample.CPUThrottledRatio = &ratio
		}
		if prev.hasIO && current.hasIO {
			sample.IODelta = sandboxCgroupIODelta(current.io, prev.io)
		}
		*prev = current
	} else {
		r.telemetryPrevious = &current
	}
	return sample, true, nil
}

func (r *RuntimeCPURun) pinSandboxCgroup(receipt RuntimeCPUReceipt) (*RuntimeCPURun, error) {
	if !r.mu.TryLock() {
		return nil, errSandboxCgroupSamplerBusy
	}
	defer r.mu.Unlock()
	if r.draining || r.receipt != receipt || !receipt.Configured || receipt.Retired || r.root == nil || r.child == nil {
		return nil, nil
	}
	// Duplicate the existing descriptors, not the paths. Only these pinned
	// originals are read after dropping the lock, so rmdir/Close never wait for
	// telemetry I/O or let a replacement directory become a sampling target.
	root, err := unix.FcntlInt(r.root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	child, err := unix.FcntlInt(r.child.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		unix.Close(root)
		return nil, err
	}
	return &RuntimeCPURun{root: os.NewFile(uintptr(root), "runtime CPU root"), child: os.NewFile(uintptr(child), "runtime CPU child"), receipt: receipt}, nil
}

func (r *RuntimeCPURun) memoryBytes(receipt RuntimeCPUReceipt) (uint64, bool) {
	pinned, err := r.pinSandboxCgroup(receipt)
	if err != nil || pinned == nil {
		return 0, false
	}
	defer pinned.root.Close()
	defer pinned.child.Close()
	if pinned.verify() != nil {
		return 0, false
	}
	for _, name := range []string{"memory.current", "memory.anon"} {
		if raw, err := runtimeCPUReadAt(pinned.child, name); err == nil {
			if value, err := runtimeCPUUint(strings.TrimSpace(raw)); err == nil {
				return value, true
			}
		}
	}
	// Stock cgroup v2 reports anonymous memory as "anon" in memory.stat.
	return memoryCounter(pinned.child, "memory.stat", "anon")
}

func memoryCounter(dir *os.File, name, key string) (uint64, bool) {
	raw, err := runtimeCPUReadAt(dir, name)
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if value, ok := strings.CutPrefix(line, key+" "); ok {
			n, err := runtimeCPUUint(strings.TrimSpace(value))
			return n, err == nil
		}
	}
	return 0, false
}

func (r *RuntimeCPURun) readSandboxCgroup(ctx context.Context) (sample SandboxCgroupMetrics, counters sandboxCgroupCounters, populated bool, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	if err = r.verify(); err != nil {
		return
	}
	if populated, err = sandboxCgroupPopulated(r.child); err != nil || !populated {
		return
	}
	var raw string
	if raw, err = runtimeCPUReadAt(r.child, "cpu.stat"); err != nil {
		return
	}
	var cpu map[string]uint64
	if cpu, err = runtimeCPUParseCounters(raw); err != nil {
		return
	}
	for _, key := range [...]string{"usage_usec", "nr_periods", "nr_throttled", "throttled_usec"} {
		if _, ok := cpu[key]; !ok {
			err = errors.New("sandbox cgroup cpu.stat is missing a required counter")
			return
		}
	}
	sample.CPUUsageUS, sample.CPUThrottledUS = cpu["usage_usec"], cpu["throttled_usec"]
	counters.usage, counters.periods, counters.throttled = cpu["usage_usec"], cpu["nr_periods"], cpu["nr_throttled"]
	for _, file := range [...]struct {
		name string
		dst  **uint64
	}{{"memory.current", &sample.MemoryCurrentBytes}, {"memory.peak", &sample.MemoryPeakBytes}, {"pids.current", &sample.PIDsCurrent}} {
		if err = ctx.Err(); err != nil {
			return
		}
		if raw, err = runtimeCPUReadAt(r.child, file.name); errors.Is(err, unix.ENOENT) {
			continue // The controller/file need not be delegated on every node.
		} else if err != nil {
			return
		}
		var value uint64
		if value, err = runtimeCPUUint(strings.TrimSpace(raw)); err != nil {
			return
		}
		*file.dst = &value
	}
	if err = ctx.Err(); err != nil {
		return
	}
	if raw, err = runtimeCPUReadAt(r.child, "io.stat"); err == nil {
		if counters.io, err = parseSandboxCgroupIO(raw); err != nil {
			return
		}
		counters.hasIO = true
		io := counters.io
		sample.IO = &io
	} else if !errors.Is(err, unix.ENOENT) {
		return
	}
	if err = r.verify(); err != nil {
		return
	}
	populated, err = sandboxCgroupPopulated(r.child)
	return
}

func sandboxCgroupPopulated(dir *os.File) (bool, error) {
	raw, err := runtimeCPUReadAt(dir, "cgroup.events")
	if err != nil {
		return false, err
	}
	counters, err := runtimeCPUParseCounters(raw)
	v, ok := counters["populated"]
	if err != nil || !ok || v > 1 {
		return false, errors.New("invalid sandbox cgroup population")
	}
	return v == 1, nil
}

func parseSandboxCgroupIO(raw string) (SandboxCgroupIO, error) {
	var total SandboxCgroupIO
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return total, nil
	}
	devices := make(map[DeviceID]struct{})
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return total, errors.New("invalid sandbox io.stat fields")
		}
		device, err := ParseDeviceID(fields[0])
		if err != nil {
			return total, errors.New("invalid sandbox io.stat device")
		}
		if _, exists := devices[device]; exists {
			return total, errors.New("duplicate sandbox io.stat device")
		}
		devices[device] = struct{}{}
		var seen uint8
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			v, err := runtimeCPUUint(value)
			if !ok || key == "" || err != nil {
				return total, errors.New("invalid sandbox io.stat counter")
			}
			var dst *uint64
			var bit uint8
			switch key {
			case "rbytes":
				dst, bit = &total.ReadBytes, 1
			case "wbytes":
				dst, bit = &total.WriteBytes, 2
			case "rios":
				dst, bit = &total.ReadOps, 4
			case "wios":
				dst, bit = &total.WriteOps, 8
			default:
				continue
			}
			if seen&bit != 0 {
				return total, errors.New("duplicate sandbox io.stat counter")
			}
			seen |= bit
			var overflow uint64
			*dst, overflow = bits.Add64(*dst, v, 0)
			if overflow != 0 {
				return total, errors.New("sandbox io.stat total overflows")
			}
		}
		if seen != 15 {
			return total, errors.New("sandbox io.stat is missing a required counter")
		}
	}
	return total, nil
}

func sandboxCgroupIODelta(now, prev SandboxCgroupIO) *SandboxCgroupIO {
	if now.ReadBytes < prev.ReadBytes || now.WriteBytes < prev.WriteBytes || now.ReadOps < prev.ReadOps || now.WriteOps < prev.WriteOps {
		return nil
	}
	return &SandboxCgroupIO{now.ReadBytes - prev.ReadBytes, now.WriteBytes - prev.WriteBytes, now.ReadOps - prev.ReadOps, now.WriteOps - prev.WriteOps}
}
