//go:build linux

package worker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDemotionMemoryUsesOriginalCgroup(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	receipt := run.Receipt()
	runtimeCPUTestWrite(t, child, "memory.stat", "file 123\nanon 3145728\n")
	if bytes, ok := run.memoryBytes(receipt); !ok || bytes != 3<<20 {
		t.Fatalf("anonymous fallback = %d, %t", bytes, ok)
	}
	runtimeCPUTestWrite(t, child, "memory.anon", "2097152\n")
	if bytes, ok := run.memoryBytes(receipt); !ok || bytes != 2<<20 {
		t.Fatalf("memory.anon fallback = %d, %t", bytes, ok)
	}
	runtimeCPUTestWrite(t, child, "memory.current", "4194304\n")
	if bytes, ok := run.memoryBytes(receipt); !ok || bytes != 4<<20 {
		t.Fatalf("memory.current = %d, %t", bytes, ok)
	}
	if err := os.Rename(child, child+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	runtimeCPUTestWrite(t, child, "memory.current", "777\n")
	if _, ok := run.memoryBytes(receipt); ok {
		t.Fatal("accepted measurements after original cgroup was replaced")
	}
}

func TestDemotionStorageChargesAllocatedBlocks(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "vms", "sb-1")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rootfs.ext4")
	if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 128<<20); err != nil {
		t.Fatal(err)
	}
	if n, ok := SandboxLocalBytes(home, "sb-1", ""); !ok || n <= 0 || n >= (128<<20) {
		t.Fatalf("sparse rootfs = %d, %t", n, ok)
	}
	if _, ok := SandboxLocalBytes(home, "sb-1", "missing"); ok {
		t.Fatal("missing local capture counted as a live VM")
	}
	snap := filepath.Join(home, "snapshots", "snap-1")
	if err := os.MkdirAll(snap, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "disk.zst"), make([]byte, 65536), 0600); err != nil {
		t.Fatal(err)
	}
	if n, ok := SandboxLocalBytes(home, "sb-1", "snap-1"); !ok || n < 65536 {
		t.Fatalf("private capture allocation = %d, %t", n, ok)
	}
}
