package worker

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFirecrackerConfigFields(t *testing.T) {
	good := Config{Firecracker: "/opt/firecracker", Kernel: "/opt/vmlinux", Helper: "/opt/vmm-helper", Home: "/var/lib/cellglen/fc", TemplateDir: "/opt/template", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 60}
	if e := ValidateConfigFields(good); e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		name   string
		change func(*Config)
	}{
		{"binary", func(c *Config) { c.Firecracker = "firecracker" }},
		{"kernel", func(c *Config) { c.Kernel = "" }},
		{"helper", func(c *Config) { c.Helper = "/opt/../vmm-helper" }},
		{"home", func(c *Config) { c.Home = "/" }},
		{"template", func(c *Config) { c.TemplateDir = "" }},
		{"cpu", func(c *Config) { c.CPUCount = 0 }},
		{"memory", func(c *Config) { c.MemoryMB = 127 }},
		{"disk", func(c *Config) { c.DiskSizeMB = 0 }},
		{"timeout", func(c *Config) { c.OperationTimeoutSeconds = 3601 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := good
			test.change(&bad)
			if ValidateConfigFields(bad) == nil {
				t.Fatal("accepted invalid FC configuration")
			}
		})
	}
}
func TestFirecrackerSnapshotReference(t *testing.T) {
	for _, id := range []string{"snap1", "snapshot-a_b", "0"} {
		got, e := fcSnapshotID("platform-" + id + ":capture")
		if e != nil || got != id {
			t.Fatalf("%q: %q, %v", id, got, e)
		}
	}
	for _, ref := range []string{"", "platform-:capture", "platform-a:other", "a:capture", "platform-../a:capture", "platform-a:capture:extra", "platform-a/b:capture"} {
		if _, e := fcSnapshotID(ref); e == nil {
			t.Fatalf("accepted %q", ref)
		}
	}
}

func TestFirecrackerReflinkSupportsCoWAndSparseFallback(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // a cold clone must not depend on cp
	checkDir := func(t *testing.T, dir string) {
		t.Helper()
		src := filepath.Join(dir, "src.ext4")
		dst := filepath.Join(dir, "dst.ext4")
		f, err := os.OpenFile(src, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		const totalSize = 16 << 20
		if err := f.Truncate(totalSize); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		head := bytes.Repeat([]byte("A"), 4096)
		tail := bytes.Repeat([]byte("Z"), 4096)
		if _, err := f.WriteAt(head, 0); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if _, err := f.WriteAt(tail, totalSize-4096); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		var before, after unix.Rusage
		fcMust(t, unix.Getrusage(unix.RUSAGE_CHILDREN, &before))
		if err := reflink(context.Background(), src, dst); err != nil {
			t.Fatalf("reflink(%s) failed: %v", dir, err)
		}
		fcMust(t, unix.Getrusage(unix.RUSAGE_CHILDREN, &after))
		if before.Utime != after.Utime || before.Stime != after.Stime {
			t.Fatal("disk clone ran a subprocess")
		}
		dstInfo, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if dstInfo.Size() != totalSize {
			t.Fatalf("dst logical size = %d, want %d", dstInfo.Size(), totalSize)
		}
		if st, ok := dstInfo.Sys().(*syscall.Stat_t); ok && st.Blocks*512 >= totalSize/2 {
			t.Fatalf("dst copy was not sparse: blocks=%d (%d bytes) for logical %d", st.Blocks, st.Blocks*512, totalSize)
		}
		got, err := os.Open(dst)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Close()
		buf := make([]byte, 4096)
		if _, err := got.ReadAt(buf, 0); err != nil || !bytes.Equal(buf, head) {
			t.Fatalf("dst head mismatch: err=%v", err)
		}
		if _, err := got.ReadAt(buf, totalSize-4096); err != nil || !bytes.Equal(buf, tail) {
			t.Fatalf("dst tail mismatch: err=%v", err)
		}
	}

	t.Run("default-tempdir", func(t *testing.T) {
		checkDir(t, t.TempDir())
	})
	// Exercise non-reflink tmpfs fallback when /dev/shm is available.
	if shmDir, err := os.MkdirTemp("/dev/shm", "cellglen-sparse-test-*"); err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(shmDir) })
		t.Run("tmpfs-non-reflink-sparse-fallback", func(t *testing.T) {
			checkDir(t, shmDir)
		})
	}
}
