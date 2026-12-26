//go:build linux

package worker

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func (r *RuntimeCPURun) oomKilled(receipt RuntimeCPUReceipt) bool {
	pinned, err := r.pinSandboxCgroup(receipt)
	if err != nil || pinned == nil {
		return false
	}
	defer pinned.root.Close()
	defer pinned.child.Close()
	if pinned.verify() != nil {
		return false
	}
	kills, ok := memoryCounter(pinned.child, "memory.events", "oom_kill")
	return ok && kills != 0
}

func (f *Firecracker) readVMLogs(ctx context.Context, id string, stopping bool) diagnostics.SandboxLogs {
	logs := diagnostics.SandboxLogs{SandboxID: id}
	if !identifier.MatchString(id) || f.jailStateDir == "" {
		return logs
	}
	// Pin one run's serial inode across the status and tail reads. The jail
	// only grants traversal to the node, not permission to list the directory.
	path := filepath.Join(f.jailStateDir, "vms", id, "serial.log")
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return logs
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return logs
	}
	if status, at, ok := firecracker.VMExit(file); ok {
		switch {
		case status.Signaled():
			logs.Exit = &diagnostics.VMExit{Timestamp: at, Signal: int(status.Signal()), Reason: "signaled"}
		case status.Exited():
			logs.Exit = &diagnostics.VMExit{Timestamp: at, ExitCode: new(status.ExitStatus()), Reason: "exited"}
		}
	}
	if stopping && logs.Exit == nil {
		logs.Exit = &diagnostics.VMExit{Timestamp: time.Now().UTC(), Reason: "stopped"}
	}
	if logs.Exit != nil && f.w != nil {
		run, receipt, _ := f.w.resources.sandboxRun(ctx, id, f.w.config.Home)
		if run != nil && run.oomKilled(receipt) {
			logs.Exit.OOMKilled, logs.Exit.Reason = true, "oom_killed"
		}
	}
	logs.SerialAt = info.ModTime().UTC()
	raw := make([]byte, min(diagnostics.MaxSerialBytes, info.Size()))
	if _, err := file.ReadAt(raw, info.Size()-int64(len(raw))); err != nil {
		return logs
	}
	for len(raw) != 0 && len(logs.SerialTail) < diagnostics.MaxLimit {
		i := bytes.LastIndexByte(raw, '\n')
		line := bytes.TrimSpace(raw[i+1:])
		if len(line) != 0 {
			logs.SerialTail = append(logs.SerialTail, diagnostics.SerialMessage(string(line)))
		}
		raw = raw[:max(i, 0)]
	}
	slices.Reverse(logs.SerialTail)
	return logs
}
