package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestReapVMRecordsOriginalWaitStatus(t *testing.T) {
	for _, tc := range []struct {
		command string
		want    unix.WaitStatus
	}{{"exit 7", 7 << 8}, {"kill -TERM $$", unix.WaitStatus(unix.SIGTERM)}} {
		dir := t.TempDir()
		path := filepath.Join(dir, "serial.log")
		serial, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", tc.command)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		child := detachedChild{pid: cmd.Process.Pid, serial: serial}
		if err := cmd.Process.Release(); err != nil {
			t.Fatal(err)
		}
		if !child.wait(0) {
			t.Fatal("child not reaped")
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		status, at, ok := firecracker.VMExit(file)
		file.Close()
		if !ok || at.IsZero() || status != tc.want {
			t.Fatalf("%q wait status = %v, %v, %t", tc.command, status, at, ok)
		}
	}
}
