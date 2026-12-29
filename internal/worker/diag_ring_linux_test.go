//go:build linux

package worker

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
	f.diagnostics.record(f.readVMLogs(t.Context(), "vm", true))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	got := f.SandboxLogs(t.Context(), "vm")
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

func TestDiagnosticRingEvictsOldest(t *testing.T) {
	var ring diagRing
	now := time.Now()
	for n := range maxRetained + 1 {
		ring.record(vmLogRecord{SandboxLogs: diagnostics.SandboxLogs{SandboxID: fmt.Sprint(n), Exit: &diagnostics.VMExit{Timestamp: now, Reason: "stopped"}}})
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
	f.diagnostics.record(logs)
	fcMust(t, os.Remove(filepath.Join(child, "memory.events")))
	// A second teardown still sees the serial inode, but not the cgroup.
	f.diagnostics.record(f.readVMLogs(t.Context(), claim.sid, true))
	if saved := f.SandboxLogs(t.Context(), claim.sid); saved.Exit == nil || !saved.Exit.OOMKilled || saved.Exit.Signal != 0 {
		t.Fatalf("ring lost the OOM observation: %+v", saved)
	}
	// A rewind replaces the inode, even if the log contents and mtime match.
	path := filepath.Join(dir, "serial.log")
	fcMust(t, os.Rename(path, path+".previous"))
	runtimeCPUTestWrite(t, dir, "serial.log", "kernel panic\n")
	fcMust(t, os.Chtimes(path, logs.SerialAt, logs.SerialAt))
	f.diagnostics.record(f.readVMLogs(t.Context(), claim.sid, true))
	fcMust(t, os.RemoveAll(dir))
	if saved := f.SandboxLogs(t.Context(), claim.sid); saved.Exit == nil || saved.Exit.Reason != "stopped" || saved.Exit.OOMKilled {
		t.Fatalf("a replacement inherited the previous run's OOM: %+v", saved.Exit)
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
