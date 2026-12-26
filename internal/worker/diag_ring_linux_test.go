//go:build linux

package worker

import (
	"fmt"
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
	f.diagnostics.record(logs)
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

func TestDiagnosticRingEvictsOldest(t *testing.T) {
	var ring diagRing
	now := time.Now()
	for n := range maxRetained + 1 {
		ring.record(diagnostics.SandboxLogs{SandboxID: fmt.Sprint(n), Exit: &diagnostics.VMExit{Timestamp: now, Reason: "stopped"}})
	}
	if ring.recent("0", now).Exit != nil || ring.recent("1", now).Exit == nil || ring.recent(fmt.Sprint(maxRetained), now).Exit == nil {
		t.Fatal("retention did not evict exactly the oldest VM")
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
