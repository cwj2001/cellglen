//go:build linux

package worker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

func writeSandboxCgroupCPU(t *testing.T, child string, usage, periods, throttled uint64) {
	t.Helper()
	runtimeCPUTestWrite(t, child, "cpu.stat", fmt.Sprintf("usage_usec %d\nuser_usec %d\nsystem_usec 0\nnr_periods %d\nnr_throttled %d\nthrottled_usec 71\n", usage, usage, periods, throttled))
}

func TestSandboxCgroupMetricsUseOnlyLiveRunDeltas(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	receipt := run.Receipt()
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
	runtimeCPUTestWrite(t, child, "memory.current", "1048576\n")
	runtimeCPUTestWrite(t, child, "memory.peak", "2097152\n")
	runtimeCPUTestWrite(t, child, "pids.current", "7\n")
	runtimeCPUTestWrite(t, child, "io.stat", "8:0 rbytes=20 wbytes=90 rios=3 wios=2 dbytes=0 dios=0\n8:16 wios=4 rios=7 wbytes=10 rbytes=30\n")
	first, live, err := run.sampleSandboxCgroup(t.Context(), receipt)
	if err != nil || !live {
		t.Fatalf("first live sample: %v %v", live, err)
	}
	if first.CPUUsageUS != 901 || first.CPUAccountedUS != 901 || first.CPUThrottledUS != 71 || first.CPUUsageDeltaUS != nil || first.CPUThrottledRatio != nil || first.IODelta != nil {
		t.Fatalf("first sample fabricated an interval or lost initial CPU accounting: %+v", first)
	}
	if first.MemoryCurrentBytes == nil || *first.MemoryCurrentBytes != 1048576 || first.MemoryPeakBytes == nil || *first.MemoryPeakBytes != 2097152 || first.PIDsCurrent == nil || *first.PIDsCurrent != 7 || first.IO == nil || *first.IO != (SandboxCgroupIO{50, 100, 10, 6}) {
		t.Fatalf("host measurements incorrect: %+v", first)
	}
	writeSandboxCgroupCPU(t, child, 1501, 52, 5)
	runtimeCPUTestWrite(t, child, "io.stat", "8:0 rbytes=80 wbytes=100 rios=5 wios=2\n8:16 wios=4 rios=7 wbytes=11 rbytes=31\n")
	next, live, err := run.sampleSandboxCgroup(t.Context(), receipt)
	if err != nil || !live || next.CPUAccountedUS != 600 || next.CPUUsageDeltaUS == nil || *next.CPUUsageDeltaUS != 600 || next.CPUThrottledRatio == nil || *next.CPUThrottledRatio != .2 || next.IODelta == nil || *next.IODelta != (SandboxCgroupIO{61, 11, 2, 0}) {
		t.Fatalf("incorrect interval observation: %+v, %v %v", next, live, err)
	}
	writeSandboxCgroupCPU(t, child, 17, 3, 1)
	runtimeCPUTestWrite(t, child, "io.stat", "")
	reset, live, err := run.sampleSandboxCgroup(t.Context(), receipt)
	if err != nil || !live || reset.CPUAccountedUS != 17 || reset.CPUUsageDeltaUS != nil || reset.CPUThrottledRatio != nil || reset.IODelta != nil {
		t.Fatalf("counter reset manufactured an interval: %+v, %v %v", reset, live, err)
	}
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\nfrozen 0\n")
	if _, live, err := run.sampleSandboxCgroup(t.Context(), receipt); err != nil || live {
		t.Fatalf("sampled exited process: %v %v", live, err)
	}
	if run.telemetryPrevious != nil {
		t.Fatal("empty native run retained its previous counters")
	}
}

func TestSandboxCgroupMetricsFencesBaselineAtRetirement(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	receipt := run.Receipt()
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
	if _, live, err := run.sampleSandboxCgroup(t.Context(), receipt); err != nil || !live {
		t.Fatalf("expected live sample: %v %v", live, err)
	}
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\nfrozen 0\n")
	// A fixture's regular files prevent rmdir. Fencing and disposal are
	// required at the native-absence cutpoint even if removal cannot settle.
	if err := run.Retire(); err == nil {
		t.Fatal("test directory unexpectedly removed")
	}
	if run.telemetryPrevious != nil {
		t.Fatal("retirement failure retained the exited run's baseline")
	}
	if _, live, err := run.sampleSandboxCgroup(t.Context(), receipt); err != nil || live {
		t.Fatalf("sampled a fenced run: %v %v", live, err)
	}
}

func TestSandboxCgroupMetricsRequireOriginalCustody(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	receipt := run.Receipt()
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
	changed := receipt
	changed.Spec.OperationID = "wrong-operation"
	if _, live, err := run.sampleSandboxCgroup(t.Context(), changed); err != nil || live {
		t.Fatalf("sample admitted mismatched operation: %v %v", live, err)
	}
	if first, live, err := run.sampleSandboxCgroup(t.Context(), receipt); err != nil || !live || first.MemoryCurrentBytes != nil || first.IO != nil || first.PIDsCurrent != nil {
		t.Fatalf("omitted controllers fabricated zero readings or suppressed CPU: %+v, %v %v", first, live, err)
	}
	if err := os.Rename(child, child+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
	writeSandboxCgroupCPU(t, child, 9999999, 1, 1)
	if _, live, err := run.sampleSandboxCgroup(t.Context(), receipt); err == nil || live {
		t.Fatalf("sample did not reject the lookalike original path: %v %v", live, err)
	}
}

func TestSandboxCgroupMetricsRequireResidentLedgerAndNativeHome(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	root, path, rootID := runtimeCPUTestRoot(t)
	n.cfg.RuntimeCPU.Root = path
	n.runtimeCPU.receipt.RootPath, n.runtimeCPU.receipt.Root = path, rootID
	runtimeCPUEnrollSQL(t, n)
	const sid = "sandbox-owner-test"
	runtimeCPUSQLReservation(t, n, sid)
	intent := runtimeCPUSQLIntent(t, n, sid)
	childPath := filepath.Join(path, intent.Spec.Name)
	if err := os.Mkdir(childPath, 0700); err != nil {
		t.Fatal(err)
	}
	child, err := runtimeCPUOpenDirectory(childPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Close() })
	childID, err := runtimeCPUIdentity(child)
	if err != nil {
		t.Fatal(err)
	}
	receipt := intent
	receipt.Created, receipt.Configured, receipt.Child = true, true, childID
	run := &RuntimeCPURun{receipt: receipt, root: root, child: child}
	n.runtimeCPU.runs[sid] = run
	runtimeCPUTestWrite(t, childPath, "cgroup.events", "populated 1\nfrozen 0\n")
	writeSandboxCgroupCPU(t, childPath, 42, 1, 0)
	if _, live, err := n.SampleSandboxCgroup(t.Context(), sid, intent.Spec.Home); err != nil || live {
		t.Fatalf("sampled before Configured receipt was persisted: %v %v", live, err)
	}
	encoded, err := runtimeCPUEncodeReceipt(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.persistRuntimeCPUReceipt(t.Context(), sid, intent.Spec.OperationID, encoded, receipt, "configured"); err != nil {
		t.Fatal(err)
	}
	if _, live, err := n.SampleSandboxCgroup(t.Context(), sid, "/someone/else"); err != nil || live {
		t.Fatalf("sampled another native home: %v %v", live, err)
	}
	run.mu.Lock()
	_, live, err := n.SampleSandboxCgroup(t.Context(), sid, intent.Spec.Home)
	run.mu.Unlock()
	if err == nil || live {
		t.Fatalf("did not skip a concurrent run operation: %v %v", live, err)
	}
	got, live, err := n.SampleSandboxCgroup(t.Context(), sid, intent.Spec.Home)
	if err != nil || !live || got.CPUUsageUS != 42 {
		t.Fatalf("failed to observe authenticated original receipt: %+v, %v %v", got, live, err)
	}
}

func TestSandboxCgroupMetricsFencesResourceClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
		runtimeCPUEnrollSQL(t, n)
		const sid = "sandbox-close-test"
		runtimeCPUSQLReservation(t, n, sid)
		intent := runtimeCPUSQLIntent(t, n, sid)
		n.runtimeCPU.runs[sid] = &RuntimeCPURun{receipt: intent}
		close(n.stopped) // The fixture does not run the observer.

		// Keep the sampler waiting for its real ledger read while Close starts.
		db := n.readHandle()
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		waits := db.Stats().WaitCount
		sampled := make(chan error, 1)
		go func() {
			_, _, err := n.SampleSandboxCgroup(t.Context(), sid, intent.Spec.Home)
			sampled <- err
		}()
		synctest.Wait()
		if db.Stats().WaitCount == waits {
			t.Fatal("sampler did not reach the ledger read")
		}

		closed := make(chan error, 1)
		go func() { closed <- n.Close() }()
		<-n.stop
		synctest.Wait()
		select {
		case err := <-closed:
			t.Fatalf("authority closed before the admitted sampler finished: %v", err)
		default:
		}
		if _, live, err := n.SampleSandboxCgroup(t.Context(), sid, intent.Spec.Home); live || !errors.Is(err, errResourcesClosed) {
			t.Fatalf("closing authority admitted another sample: live=%v, err=%v", live, err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-sampled; err != nil {
			t.Fatalf("shutdown interrupted the admitted sample's ledger read: %v", err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	})
}

func TestSandboxCgroupMetricsRejectMalformedAndAliasedControls(t *testing.T) {
	for name, raw := range map[string]string{
		"cpu.stat":       "usage_usec 1\nusage_usec 2\n",
		"memory.current": "18446744073709551616\n",
		"memory.peak":    "-1\n",
		"pids.current":   "3 4\n",
		"io.stat":        "8:0 rbytes=18446744073709551615 wbytes=0 rios=0 wios=0\n8:1 rbytes=1 wbytes=0 rios=0 wios=0\n",
	} {
		t.Run(name, func(t *testing.T) {
			run, _, child := runtimeCPUTestObservation(t)
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
			runtimeCPUTestWrite(t, child, name, raw)
			if _, live, err := run.sampleSandboxCgroup(t.Context(), run.Receipt()); err == nil || live {
				t.Fatalf("malformed control observed as healthy: %v %v", live, err)
			}
		})
	}
	run, root, child := runtimeCPUTestObservation(t)
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
	runtimeCPUTestWrite(t, root, "unrelated", "314159\n")
	if err := os.Symlink(filepath.Join(root, "unrelated"), filepath.Join(child, "memory.current")); err != nil {
		t.Fatal(err)
	}
	if _, live, err := run.sampleSandboxCgroup(t.Context(), run.Receipt()); err == nil || live {
		t.Fatalf("accepted a control from an arbitrary location: %v %v", live, err)
	}
}
