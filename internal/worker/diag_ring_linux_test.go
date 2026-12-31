//go:build linux

package worker

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestJailTailBoundedRedactedAndRetained(t *testing.T) {
	f := &Firecracker{jailStateDir: t.TempDir()}
	dir := filepath.Join(f.jailStateDir, "vms", "vm")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := "kernel panic\n" + strings.Repeat("x", diagnostics.MaxSerialBytes) + "\nENV=private\ncg_ph_private\nfatal error: Bearer private\nreboot: Power down\n"
	if err := os.WriteFile(filepath.Join(dir, "serial.log"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	err = firecracker.RecordVMExit(file, unix.WaitStatus(unix.SIGKILL), time.Now())
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	logs := f.SandboxLogs(t.Context(), "vm")
	if logs.Exit == nil || logs.Exit.Signal != 9 || logs.Exit.OOMKilled || logs.Exit.ExitCode != nil || !slices.Equal(logs.SerialTail, []string{"[redacted]", "[redacted]", "[redacted]", "fatal error", "reboot: power down"}) {
		t.Fatalf("unexpected signal or unsafe serial output: %+v", logs)
	}
	f.diagnostics.record(t.Context(), f.readVMLogs(t.Context(), "vm", true), true)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	got := f.TerminalSandboxLogs("vm")
	got.Filter(time.Time{}, 1)
	if got.Exit == nil || !slices.Equal(got.SerialTail, []string{"reboot: power down"}) {
		t.Fatalf("post-exit tail: %+v", got)
	}
	got.Filter(time.Now().Add(time.Hour), 5)
	if got.Exit != nil || len(got.SerialTail) != 0 {
		t.Fatal("since included old observations")
	}
	if f.diagnostics.recent("vm", logs.Exit.Timestamp.Add(vmLogTTL)).Exit != nil {
		t.Fatal("post-exit data outlived TTL")
	}
}

// Reset just before ReadAt, after the caller took its size snapshot.
type resettingSerialReader struct {
	*os.File
	resets []string
	eof    error
	reads  int
	t      *testing.T
}

func (r *resettingSerialReader) ReadAt(p []byte, off int64) (int, error) {
	if r.reads < len(r.resets) {
		fcMust(r.t, r.Truncate(0))
		_, err := r.WriteAt([]byte(r.resets[r.reads]), 0)
		fcMust(r.t, err)
	}
	r.reads++
	n, err := r.File.ReadAt(p, off)
	if err == io.EOF {
		err = r.eof
	}
	return n, err
}

func TestSerialTailRetriesAfterCompaction(t *testing.T) {
	for _, tc := range []struct {
		name  string
		eof   error
		reset []string
		want  string
	}{
		{"EOF", io.EOF, []string{"fresh panic\n"}, "fresh panic\n"},
		{"unexpected EOF", io.ErrUnexpectedEOF, []string{"fresh panic\n"}, "fresh panic\n"},
		{"second reset", io.EOF, []string{"fresh panic\n", "x"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "serial-*")
			fcMust(t, err)
			defer file.Close()
			fcMust(t, file.Truncate(2*diagnostics.MaxSerialBytes))
			info, err := file.Stat()
			fcMust(t, err)
			reader := &resettingSerialReader{File: file, resets: tc.reset, eof: tc.eof, t: t}
			raw, fresh := readVMSerialTail(reader, info)
			if string(raw) != tc.want || fresh.Size() != int64(len(tc.reset[0])) || reader.reads != 2 {
				t.Fatalf("tail=%q size=%d reads=%d; want tail=%q from one re-stat and retry", raw, fresh.Size(), reader.reads, tc.want)
			}
		})
	}
}

type unlinkSerialDriver struct {
	*fcCycleDriver
	path string
}

func (d *unlinkSerialDriver) Kill(ctx context.Context, id string) error {
	if err := os.Remove(d.path); err != nil {
		return err
	}
	return d.fcCycleDriver.Kill(ctx, id)
}

type lostKillAckDriver struct{ *unlinkSerialDriver }

func (d *lostKillAckDriver) KillSlot(ctx context.Context, id string, _ int) error {
	if d.process == nil {
		return nil
	}
	if err := d.Kill(ctx, id); err != nil {
		return err
	}
	return unix.EIO
}

type retainedJailDriver struct {
	*fcRewindDriver
	beforeSpawn func()
}

func (d *retainedJailDriver) Restore(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	d.beforeSpawn()
	return d.fcRewindDriver.Restore(ctx, id, s, disk, n, p)
}

func TestTerminalCaptureIsolatedAcrossRewindAndWake(t *testing.T) {
	for _, mode := range []string{"rewind", "wake"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, d, i := fcCycleFixture(t)
			f.jailStateDir = t.TempDir()
			path := filepath.Join(f.jailStateDir, "vms", i.ID, "serial.log")
			fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
			fcMust(t, os.WriteFile(path, []byte("kernel panic\n"), 0600))
			old := d.run
			d.setPage(0, 1)
			if mode == "rewind" {
				s := fcCycleSnapshot(i, "step")
				_, _, err := f.CaptureStepInPlace(ctx, i, s.ID)
				fcMust(t, err)
				noOpen := watchRootfsOpens(t, path)
				f.driver = &retainedJailDriver{&fcRewindDriver{fcCycleDriver: d}, func() {
					// The helper has stopped the old process, but replacement
					// spawn has not yet unlinked the old jail.
					if got := f.SandboxLogs(ctx, i.ID); got.Exit != nil || len(got.SerialTail) != 0 || !got.SerialAt.IsZero() {
						t.Fatalf("exposed the retired jail during rewind: %+v", got)
					}
					noOpen()
					fcMust(t, os.Remove(path))
				}}
				fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, s))
			} else {
				f.driver = &unlinkSerialDriver{d, path}
				s, intent := fcHibernate(t, f, i, "sleep")
				f.driver = d
				fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, s, intent))
			}
			if got := f.SandboxLogs(ctx, i.ID); d.run == old || got.Exit != nil || len(got.SerialTail) != 0 {
				t.Fatalf("new run without serial inherited old evidence: %+v", got)
			}
			if got := f.TerminalSandboxLogs(i.ID); got.Exit != nil || len(got.SerialTail) != 0 {
				t.Fatalf("stale terminal ring after replacement: %+v", got)
			}
			fcMust(t, os.WriteFile(path, []byte("ready token=private\n"), 0600))
			if got := f.SandboxLogs(ctx, i.ID); got.Exit != nil || !slices.Equal(got.SerialTail, []string{"ready"}) {
				t.Fatalf("mixed runs: %+v", got)
			}
			f.driver = &unlinkSerialDriver{d, path}
			remove, capture := WithTerminalLogCapture(ctx, i.ID, &UnexpectedExitObservation{Exited: true, OOMKilled: true})
			fcMust(t, f.Remove(remove, i))
			for _, got := range []diagnostics.SandboxLogs{*capture, f.TerminalSandboxLogs(i.ID)} {
				if got.Exit == nil || !got.Exit.OOMKilled || got.Exit.Signal != 0 || got.Exit.ExitCode != nil ||
					got.Exit.Timestamp.IsZero() || got.SerialAt.IsZero() || !slices.Equal(got.SerialTail, []string{"ready"}) {
					t.Fatalf("lost pre-unlink result or invented wait status: %+v, exit=%+v", got, got.Exit)
				}
			}
			// Missing native files do not authorize an ID-only fallback.
			i.Owner.Generation++
			retry, empty := WithTerminalLogCapture(ctx, i.ID, nil)
			f.driver = d
			fcMust(t, f.Remove(retry, i))
			if empty.Exit != nil || len(empty.SerialTail) != 0 {
				t.Fatalf("retry captured another removal's logs: %+v", empty)
			}
		})
	}
}

func TestTerminalCaptureSurvivesPostKillFailure(t *testing.T) {
	for _, mode := range []string{"unexpected", "fenced", "lost-kill-ack"} {
		t.Run(mode, func(t *testing.T) {
			f, d, i := fcCycleFixture(t)
			f.jailStateDir = t.TempDir()
			path := filepath.Join(f.jailStateDir, "vms", i.ID, "serial.log")
			fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
			fcMust(t, os.WriteFile(path, []byte("fatal error: private\n"), 0600))
			file, err := os.Open(path)
			fcMust(t, err)
			fcMust(t, firecracker.RecordVMExit(file, unix.WaitStatus(unix.SIGKILL), time.Now()))
			fcMust(t, file.Close())
			driver := &unlinkSerialDriver{d, path}
			helper := f.w.config.Helper
			if mode == "lost-kill-ack" {
				f.driver = &lostKillAckDriver{driver}
			} else {
				f.driver = driver
				f.w.config.Helper = filepath.Join(t.TempDir(), "unavailable")
			}
			ctx := t.Context()
			obs := &UnexpectedExitObservation{Exited: true, OOMKilled: true, ObservedAt: time.Now().UTC()}
			if mode == "unexpected" {
				ctx, _ = WithTerminalLogCapture(ctx, i.ID, obs)
			}
			if err := f.Remove(ctx, i); err == nil || d.process != nil {
				t.Fatalf("expected post-kill failure: %v", err)
			}
			if mode == "lost-kill-ack" {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("serial still available on retry: %v", err)
				}
				if got := f.TerminalSandboxLogs(i.ID); got.Exit != nil || len(got.SerialTail) != 0 {
					t.Fatalf("unconfirmed kill published a terminal entry: %+v", got)
				}
			} else {
				f.driver, f.w.config.Helper = d, helper
			}
			if mode == "unexpected" {
				obs = &UnexpectedExitObservation{Exited: true, Reason: "process_missing"}
			}
			retry, capture := WithTerminalLogCapture(t.Context(), i.ID, obs)
			fcMust(t, f.Remove(retry, i))
			for _, got := range []diagnostics.SandboxLogs{*capture, f.TerminalSandboxLogs(i.ID)} {
				if got.Exit == nil || !got.Exit.Valid() || !got.Exit.OOMKilled || got.Exit.Signal != 9 ||
					got.SerialAt.IsZero() || !slices.Equal(got.SerialTail, []string{"fatal error"}) {
					t.Fatalf("retry lost authenticated evidence: %+v, exit=%+v", got, got.Exit)
				}
			}
		})
	}
}

func TestTerminalCaptureCombinesWaitAndOOM(t *testing.T) {
	for _, cgroupAtKill := range []bool{true, false} {
		at := time.Now().UTC()
		obs := &UnexpectedExitObservation{Exited: true, ObservedAt: at, Signal: 9, ExitCode: new(0)}
		last := &diagnostics.VMExit{Timestamp: at, Reason: "oom_killed", OOMKilled: true}
		if !cgroupAtKill {
			obs.OOMKilled, obs.Signal, obs.ExitCode = true, 0, nil
			last = &diagnostics.VMExit{Timestamp: at, Reason: "signaled", Signal: 9}
		}
		ctx, result := WithTerminalLogCapture(t.Context(), "vm", obs)
		CaptureTerminalLogs(ctx, diagnostics.SandboxLogs{SandboxID: "vm", Exit: last})
		if e := result.Exit; e == nil || !e.Valid() || e.Reason != "oom_killed" || e.Signal != 9 || e.ExitCode != nil {
			t.Fatalf("lost complementary exit evidence: %+v", e)
		}
	}
}

func TestDiagnosticRingEvictsOldest(t *testing.T) {
	var ring diagRing
	now := time.Now()
	for n := range maxRetained + 1 {
		ring.record(t.Context(), vmLogRecord{SandboxLogs: diagnostics.SandboxLogs{SandboxID: fmt.Sprint(n), Exit: &diagnostics.VMExit{Timestamp: now, Reason: "stopped"}}}, true)
	}
	if ring.recent("0", now).Exit != nil || ring.recent("1", now).Exit == nil || ring.recent(fmt.Sprint(maxRetained), now).Exit == nil {
		t.Fatal("retention did not evict exactly the oldest VM")
	}
}

func TestOOMDiagnosticsWaitForResourceCustody(t *testing.T) {
	claim, run, child := runtimeCPURetirementClaim(t, false)
	n := claim.node
	fcMust(t, claim.Finish(true, true))
	f := &Firecracker{jailStateDir: t.TempDir(), w: &Worker{resources: n, config: Config{Home: run.Receipt().Spec.Home}}}
	dir := filepath.Join(f.jailStateDir, "vms", claim.sid)
	fcMust(t, os.MkdirAll(dir, 0700))
	runtimeCPUTestWrite(t, dir, "serial.log", "kernel panic\n")
	runtimeCPUTestWrite(t, child, "memory.events", "oom 1\noom_kill 1\n")
	n.mu.Lock()
	got := make(chan vmLogRecord, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		got <- f.readVMLogs(t.Context(), claim.sid, true)
	}()
	<-started
	select {
	case early := <-got:
		n.mu.Unlock()
		t.Fatalf("diagnostics skipped contended custody: %+v", early.Exit)
	case <-time.After(10 * time.Millisecond):
		n.mu.Unlock()
	}
	logs := <-got
	if logs.Exit == nil || logs.Exit.Timestamp.IsZero() || !logs.Exit.OOMKilled || logs.Exit.Reason != "oom_killed" ||
		logs.Exit.Signal != 0 || logs.Exit.ExitCode != nil || !slices.Equal(logs.SerialTail, []string{"kernel panic"}) {
		t.Fatalf("lost OOM without a helper wait status: %+v, exit=%+v", logs, logs.Exit)
	}
	f.diagnostics.record(t.Context(), logs, true)
	fcMust(t, os.Remove(filepath.Join(child, "memory.events")))
	// A second teardown still sees the serial inode, but not the cgroup.
	f.diagnostics.record(t.Context(), f.readVMLogs(t.Context(), claim.sid, true), true)
	if saved := f.TerminalSandboxLogs(claim.sid); saved.Exit == nil || !saved.Exit.OOMKilled || saved.Exit.Signal != 0 {
		t.Fatalf("ring lost the OOM observation: %+v", saved)
	}
	// A rewind replaces the inode, even if the log contents and mtime match.
	path := filepath.Join(dir, "serial.log")
	fcMust(t, os.Rename(path, path+".previous"))
	runtimeCPUTestWrite(t, dir, "serial.log", "kernel panic\n")
	fcMust(t, os.Chtimes(path, logs.SerialAt, logs.SerialAt))
	f.diagnostics.record(t.Context(), f.readVMLogs(t.Context(), claim.sid, true), true)
	fcMust(t, os.RemoveAll(dir))
	if saved := f.TerminalSandboxLogs(claim.sid); saved.Exit == nil || saved.Exit.Reason != "stopped" || saved.Exit.OOMKilled {
		t.Fatalf("a replacement inherited the previous run's OOM: %+v", saved.Exit)
	}
}

func TestLiveLogsDiscardReadAcrossReplacement(t *testing.T) {
	claim, run, child := runtimeCPURetirementClaim(t, false)
	n := claim.node
	fcMust(t, claim.Finish(true, true))
	f := &Firecracker{jailStateDir: t.TempDir(), w: &Worker{resources: n, config: Config{Home: run.Receipt().Spec.Home}}}
	dir := filepath.Join(f.jailStateDir, "vms", claim.sid)
	fcMust(t, os.MkdirAll(dir, 0700))
	runtimeCPUTestWrite(t, dir, "serial.log", "kernel panic\n")
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	fcMust(t, err)
	defer unix.Close(fd)
	_, err = unix.InotifyAddWatch(fd, filepath.Join(dir, "serial.log"), unix.IN_OPEN)
	fcMust(t, err)

	// Let the reader pin the old serial before it can acquire cgroup custody.
	n.mu.Lock()
	got := make(chan diagnostics.SandboxLogs, 1)
	go func() { got <- f.SandboxLogs(t.Context(), claim.sid) }()
	opened, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 2000)
	finish := f.diagnostics.enter(claim.sid, true)
	runtimeCPUTestWrite(t, child, "memory.events", "oom 1\noom_kill 1\n")
	finish()
	n.mu.Unlock()
	fcMust(t, err)
	if logs := <-got; opened != 1 || logs.Exit != nil || !logs.SerialAt.IsZero() || len(logs.SerialTail) != 0 {
		t.Fatalf("inspection crossed the run boundary: opened=%d logs=%+v", opened, logs)
	}
}

func TestFirecrackerAliasedDiagnosticsCombinePhysicalAndLogicalEvidence(t *testing.T) {
	claim, run, child := runtimeCPURetirementClaim(t, false)
	fcMust(t, claim.Finish(true, true))
	f := &Firecracker{jailStateDir: t.TempDir(), w: &Worker{resources: claim.node, config: Config{Home: run.Receipt().Spec.Home}}}
	const nativeID = "sb-33333333333333333333333333333333"
	bindTestAlias(t, f, claim.sid, nativeID)
	dir := filepath.Join(f.jailStateDir, "vms", nativeID)
	fcMust(t, os.MkdirAll(dir, 0700))
	path := filepath.Join(dir, "serial.log")
	runtimeCPUTestWrite(t, dir, "serial.log", "kernel panic\n")
	file, err := os.Open(path)
	fcMust(t, err)
	fcMust(t, firecracker.RecordVMExit(file, unix.WaitStatus(unix.SIGKILL), time.Now()))
	fcMust(t, file.Close())
	runtimeCPUTestWrite(t, child, "memory.events", "oom 1\noom_kill 1\n")

	exit := f.readVMExitMetadata(t.Context(), claim.sid)
	if exit == nil || exit.Signal != 9 || !exit.OOMKilled {
		t.Fatalf("exit metadata failed to combine physical wait status and logical cgroup: %+v", exit)
	}
	got := f.SandboxLogs(t.Context(), claim.sid)
	if got.SandboxID != claim.sid || got.Exit == nil || got.Exit.Signal != 9 ||
		!got.Exit.OOMKilled || !slices.Equal(got.SerialTail, []string{"kernel panic"}) {
		t.Fatalf("wrong live diagnostics: %+v", got)
	}
	f.diagnostics.record(t.Context(), f.readVMLogs(t.Context(), claim.sid, true), true)
	fcMust(t, os.Remove(path))
	saved := f.TerminalSandboxLogs(claim.sid)
	if saved.SandboxID != claim.sid || saved.Exit == nil || !saved.Exit.OOMKilled || !slices.Equal(saved.SerialTail, got.SerialTail) {
		t.Fatalf("terminal logs weren't retained under the logical ID: %+v", saved)
	}
	if native := f.TerminalSandboxLogs(nativeID); native.Exit != nil || len(native.SerialTail) != 0 {
		t.Fatalf("terminal diagnostics were keyed under the native ID: %+v", native)
	}
}

func TestWorkloadOOMKillCountPinnedRoot(t *testing.T) {
	root, path, id := runtimeCPUTestRoot(t)
	n := &NodeResources{}
	if count, ok := n.WorkloadOOMKillCount(); ok || count != 0 {
		t.Fatal("undelegated node fabricated OOM observations")
	}
	n.runtimeCPU = &runtimeCPUResources{root: &RuntimeCPURoot{dir: root, id: id, path: path}}
	if _, ok := n.WorkloadOOMKillCount(); ok {
		t.Fatal("missing controller reported zero")
	}
	for _, tc := range []struct {
		raw   string
		count uint64
		ok    bool
	}{
		{"oom 3\noom_group_kill 2\n", 0, false},
		{"oom_kill 18446744073709551616\n", 0, false},
		{"oom_kill 0\n", 0, true},
		{"oom 12\noom_kill 7\noom_group_kill 2\n", 7, true},
	} {
		runtimeCPUTestWrite(t, path, "memory.events", tc.raw)
		if count, ok := n.WorkloadOOMKillCount(); count != tc.count || ok != tc.ok {
			t.Fatalf("memory.events %q: %d, %v", tc.raw, count, ok)
		}
	}
	fcMust(t, os.Rename(path, path+".pinned"))
	t.Cleanup(func() { os.RemoveAll(path + ".pinned") })
	fcMust(t, os.Mkdir(path, 0700))
	runtimeCPUTestWrite(t, path, "memory.events", "oom_kill 99\n")
	if count, ok := n.WorkloadOOMKillCount(); !ok || count != 7 {
		t.Fatalf("followed replacement root: %d, %v", count, ok)
	}
	fcMust(t, n.runtimeCPU.root.Close())
	if _, ok := n.WorkloadOOMKillCount(); ok {
		t.Fatal("closed root still reported counters")
	}
}

func TestVMExitOOMRequiresOriginalMemoryEvents(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	receipt := run.Receipt()
	runtimeCPUTestWrite(t, child, "memory.events", "oom 2\noom_kill 0\n")
	if run.oomKilled(receipt) {
		t.Fatal("OOM pressure alone is not a kill")
	}
	runtimeCPUTestWrite(t, child, "memory.events", "oom 2\noom_kill 1\n")
	if !run.oomKilled(receipt) {
		t.Fatal("missed OOM kill")
	}
}
