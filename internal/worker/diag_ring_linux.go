//go:build linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func (r *RuntimeCPURun) oomKilled(receipt RuntimeCPUReceipt) bool {
	// Unlike periodic telemetry, this is the last chance to read the group.
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.draining || r.receipt != receipt || !receipt.Configured || r.verify() != nil {
		return false
	}
	kills, ok := memoryCounter(r.child, "memory.events", "oom_kill")
	return ok && kills != 0
}

func (f *Firecracker) openVMSerial(nativeID string) (*os.File, os.FileInfo) {
	if f.jailStateDir == "" {
		return nil, nil
	}
	// Pin one run's serial inode across the status and tail reads. The jail
	// only grants traversal to the node, not permission to list the directory.
	path := filepath.Join(f.jailStateDir, "vms", nativeID, "serial.log")
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, nil
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, nil
	}
	return file, info
}

func (f *Firecracker) readVMExitMetadata(ctx context.Context, id string) *diagnostics.VMExit {
	file, _ := f.openVMSerial(f.resolveRunBinding(id).nativeID)
	if file != nil {
		defer file.Close()
	}
	return f.vmExit(ctx, id, file)
}

func (f *Firecracker) vmExit(ctx context.Context, id string, file *os.File) *diagnostics.VMExit {
	var exit *diagnostics.VMExit
	if file != nil {
		if status, at, ok := firecracker.VMExit(file); ok {
			switch {
			case status.Signaled():
				exit = &diagnostics.VMExit{Timestamp: at, Signal: int(status.Signal()), Reason: "signaled"}
			case status.Exited():
				exit = &diagnostics.VMExit{Timestamp: at, ExitCode: new(status.ExitStatus()), Reason: "exited"}
			}
		}
	}
	if f.w != nil {
		run, receipt, _ := f.w.resources.sandboxRunBlocking(ctx, id, f.w.config.Home)
		if run != nil && run.oomKilled(receipt) {
			if exit == nil {
				exit = &diagnostics.VMExit{Timestamp: time.Now().UTC()}
			}
			exit.OOMKilled, exit.Reason = true, "oom_killed"
		}
	}
	return exit
}

func (f *Firecracker) readVMLogs(ctx context.Context, id string, stopping bool) vmLogRecord {
	logs := vmLogRecord{SandboxLogs: diagnostics.SandboxLogs{SandboxID: id}}
	if !identifier.MatchString(id) {
		return logs
	}
	file, info := f.openVMSerial(f.resolveRunBinding(id).nativeID)
	logs.Exit = f.vmExit(ctx, id, file)
	if file == nil {
		return logs
	}
	defer file.Close()
	if stopping && logs.Exit == nil {
		logs.Exit = &diagnostics.VMExit{Timestamp: time.Now().UTC(), Reason: "stopped"}
	}
	raw, info := readVMSerialTail(file, info)
	logs.serial = info
	logs.SerialAt = info.ModTime().UTC()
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

type vmSerialReader interface {
	Stat() (os.FileInfo, error)
	ReadAt([]byte, int64) (int, error)
}

func readVMSerialTail(file vmSerialReader, info os.FileInfo) ([]byte, os.FileInfo) {
	var raw []byte
	for attempt := 0; ; attempt++ {
		size := min(diagnostics.MaxSerialBytes, info.Size())
		if size == 0 {
			return nil, info
		}
		if int64(cap(raw)) < size {
			raw = make([]byte, size)
		} else {
			raw = raw[:size]
		}
		_, err := file.ReadAt(raw, info.Size()-size)
		if err == nil {
			return raw, info
		}
		if attempt != 0 || !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, info
		}
		// Compaction can move EOF below the read offset. Re-stat the same
		// pinned inode once, rather than giving up or following a new run.
		fresh, err := file.Stat()
		if err != nil {
			return nil, info
		}
		info = fresh
	}
}
