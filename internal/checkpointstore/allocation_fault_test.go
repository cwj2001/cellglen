//go:build linux

package checkpointstore

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const allocationFaultHelperEnv = "MVM_CHECKPOINT_ALLOCATION_FAULT_HELPER"
const allocationFaultEstablished = "kernel-syscall-denial-established"

// This is a KERNEL SYSCALL-DENIAL fault, not real filesystem exhaustion proof.
// Only a fresh, test-owned process receives the tightening seccomp filter.
func TestMaterializeAllocationSyscallDenial(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestMaterializeAllocationSyscallDenialHelper$", "-test.v", "-test.timeout=30s")
	cmd.Env = []string{allocationFaultHelperEnv + "=1"}
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated allocation-denial helper failed: %v\n%s", err, output)
	}
	if !bytes.Contains(output, []byte(allocationFaultEstablished)) {
		t.Skipf("kernel syscall-denial fault NOT ESTABLISHED in helper:\n%s", output)
	}
	t.Log("KERNEL SYSCALL-DENIAL fault established; not real filesystem exhaustion proof")
}

func TestMaterializeAllocationSyscallDenialHelper(t *testing.T) {
	if os.Getenv(allocationFaultHelperEnv) != "1" {
		t.Skip("runs only in the isolated allocation-denial helper process")
	}
	var auditArch uint32
	switch runtime.GOARCH {
	case "amd64":
		auditArch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		auditArch = unix.AUDIT_ARCH_AARCH64
	default:
		t.Skipf("kernel syscall-denial fault NOT ESTABLISHED: unsupported native architecture %s", runtime.GOARCH)
	}
	f := newS3Fixture(t)
	f.config.PreallocateMaterializedArchive = true
	store := f.open(t)
	data := bytes.Repeat([]byte("modest-full-archive"), 4096)
	r, err := store.Publish(context.Background(), "allocation-denied", privateArchive(t, data), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	parent := privateDestination(t)
	requireArchiveAllocation(t, parent, int64(len(data))+1)
	callerPath := filepath.Join(parent, "caller-owned")
	callerData := []byte("must survive failed materialization")
	if err := os.WriteFile(callerPath, callerData, 0600); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.archiveGets = 0
	f.mu.Unlock()

	// seccomp_data starts with nr (offset 0) and arch (offset 4). Deny only
	// this native architecture's fallocate; every other syscall is allowed.
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: auditArch, Jf: 3},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_FALLOCATE), Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSPC)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// The filter is thread-scoped. Keep Materialize on this OS thread even
	// across network waits; when this goroutine exits Go discards the still-
	// locked thread. No filter or process limit reaches the parent test runner.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Skipf("kernel syscall-denial fault NOT ESTABLISHED: no-new-privileges unavailable: %v", err)
	}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
		t.Skipf("kernel syscall-denial fault NOT ESTABLISHED: seccomp filter unavailable: %v", err)
	}
	runtime.KeepAlive(filter)
	runtime.KeepAlive(program)
	// ENOSPC instead of EBADF proves the kernel filter is active without
	// touching any file or consuming storage.
	if err := unix.Fallocate(-1, unix.FALLOC_FL_KEEP_SIZE, 0, 1); err != unix.ENOSPC {
		t.Fatalf("kernel fallocate denial was not installed: %v", err)
	}
	bundle, err := store.Materialize(context.Background(), r, parent)
	if bundle != nil {
		bundle.Close()
		t.Fatal("allocation failure returned a bundle")
	}
	if err != ErrArchiveAllocation {
		t.Fatalf("allocation failure was not the exact safe sentinel: %v", err)
	}
	f.mu.Lock()
	gets := f.archiveGets
	f.mu.Unlock()
	if gets != 0 {
		t.Fatalf("archive GET preceded successful allocation: GETs=%d", gets)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 1 || entries[0].Name() != "caller-owned" {
		t.Fatalf("allocation failure abandoned owned staging or removed caller content: entries=%v err=%v", entries, err)
	}
	got, err := os.ReadFile(callerPath)
	if err != nil || !bytes.Equal(got, callerData) {
		t.Fatalf("allocation failure changed caller content: %v", err)
	}
	t.Log(allocationFaultEstablished)
}
