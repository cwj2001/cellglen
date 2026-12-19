package firecracker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCloneFileSparseAndIndependent(t *testing.T) {
	const size = 8 << 20
	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	in, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	if err = in.Truncate(size); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int64{0, size / 2} {
		if _, err = in.WriteAt([]byte("data"), off); err != nil {
			t.Fatal(err)
		}
	}
	if err = in.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir) // no cp or other copy utility
	for _, tc := range []struct {
		name     string
		fallback error
	}{
		{"FICLONE", nil}, {"unsupported", unix.EOPNOTSUPP}, {"cross-device", unix.EXDEV},
		{"not-ioctl", unix.ENOTTY}, {"invalid-ioctl", unix.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(dir, tc.name)
			var cache RootfsCache
			calls := 0
			err := cache.clone(t.Context(), src, dst, 0600, VerifiedRootfs{}, func(out, in int) error {
				calls++
				if tc.fallback != nil {
					return tc.fallback
				}
				return unix.IoctlFileClone(out, in)
			})
			if err != nil || calls != 1 {
				t.Fatalf("clone calls=%d error=%v", calls, err)
			}
			var st unix.Stat_t
			if err = unix.Stat(dst, &st); err != nil || st.Size != size || st.Blocks*512 >= size/2 || st.Mode&0777 != 0600 {
				t.Fatalf("sparse clone: %+v err=%v", st, err)
			}
			out, err := os.OpenFile(dst, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			var buf [4]byte
			for off, want := range map[int64]string{0: "data", size / 2: "data", size - 4: "\x00\x00\x00\x00"} {
				if _, err := out.ReadAt(buf[:], off); err != nil || string(buf[:]) != want {
					t.Fatalf("offset %d: %q, %v", off, buf, err)
				}
			}
			if _, err = out.WriteAt([]byte("edit"), 0); err != nil {
				t.Fatal(err)
			}
			original, err := os.Open(src)
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			if _, err = original.ReadAt(buf[:], 0); err != nil || string(buf[:]) != "data" {
				t.Fatalf("write leaked into source: %q, %v", buf, err)
			}
		})
	}
}

func TestCloneFileErrorsAndCleanup(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "target")
	var cache RootfsCache
	if err := os.WriteFile(src, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{unix.EIO, context.Canceled} {
		ctx, cancel := context.WithCancel(t.Context())
		err := cache.clone(ctx, src, dst, 0600, VerifiedRootfs{}, func(out, in int) error {
			if _, err := unix.Write(out, []byte("partial")); err != nil {
				return err
			}
			if want == context.Canceled {
				cancel()
				return unix.EXDEV
			}
			return want
		})
		cancel()
		if !errors.Is(err, want) {
			t.Fatalf("clone error %v, want %v", err, want)
		}
		if _, err = os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatalf("left partial disk: %v", err)
		}
	}
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := cache.Clone(t.Context(), src, dst, 0600, VerifiedRootfs{}); !os.IsExist(err) {
		t.Fatalf("clobbered an existing destination: %v", err)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, []byte("source")) {
		t.Fatalf("existing destination changed: %q, %v", b, err)
	}
	for _, bad := range []string{dst, dir} {
		if err := cache.Clone(t.Context(), bad, filepath.Join(dir, "unsafe"), 0600, VerifiedRootfs{}); err == nil {
			t.Fatal("accepted nonregular source", bad)
		}
	}
	if err := os.Truncate(src, 0); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := cache.Clone(t.Context(), src, empty, 0600, VerifiedRootfs{}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(empty); err != nil || info.Size() != 0 {
		t.Fatalf("empty file: %v %v", info, err)
	}
}

func TestDriverMaterializesVerifiedRootfsWithoutCP(t *testing.T) {
	d := testDriver(t)
	bin := filepath.Dir(d.Helper)
	for name, script := range map[string]string{
		"cp": "#!/bin/sh\nexit 99\n",
		"helper": `#!/bin/sh
case $1 in
spawn) cat >/dev/null; printf '{"PID":123,"StartTicks":456}';;
boot) exit 0;;
*) exit 1;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(HelperDaemonSocketEnv, "off")
	const size = 4 << 20
	src := filepath.Join(t.TempDir(), "template")
	writeSyntheticExt4(t, src, size, 1024, 1024, 1024, 1024, 2)
	d.DiskLimits = RootfsLimits{MaxDiskBytes: size, MaxInodes: 1024}
	for _, id := range []string{"one", "two"} {
		run, err := d.Boot(t.Context(), id, Machine{VCPUs: 1, MemoryMiB: 128}, src, Network{Namespace: "cgvm-1"}, Placement{}, "")
		if err != nil || run.PID != 123 {
			t.Fatalf("boot from template: %+v, %v", run, err)
		}
		g, err := InspectRootfsExt4(filepath.Join(d.Root, "vms", id, "rootfs.ext4"))
		if err != nil || g.RawBytes != size || g.InodesCount != 1024 {
			t.Fatalf("bad cloned image: %+v, %v", g, err)
		}
	}
}

func TestDriverVerifiedCloneChecksStampAndCurrentLimits(t *testing.T) {
	const size = 4 << 20
	src := filepath.Join(t.TempDir(), "template")
	writeSyntheticExt4(t, src, size, 1024, 1024, 1024, 1024, 2)
	d := testDriver(t)
	d.DiskLimits = RootfsLimits{MaxDiskBytes: size, MaxInodes: 1024}
	var templates RootfsCache
	verified, err := templates.Verify(src, size, d.DiskLimits)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(d.Root, "clone")
	if err = d.CloneRootfs(t.Context(), src, dst, verified); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size   int64
		limits RootfsLimits
		want   string
	}{
		{size + 1, d.DiskLimits, "raw device length"},
		{size, RootfsLimits{MaxDiskBytes: size - 1}, "disk limit"},
		{size, RootfsLimits{MaxInodes: 1023}, "inode limit"},
	} {
		if _, err := d.rootfs.Verify(dst, tc.size, tc.limits); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("cached quota: got %v, want %s", err, tc.want)
		}
	}
	if err := os.WriteFile(dst, make([]byte, 2048), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(dst, size); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dst, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.rootfs.Verify(dst, size, d.DiskLimits); err == nil || !strings.Contains(err.Error(), "not ext4") {
		t.Fatalf("trusted modified clone: %v", err)
	}
	if err := os.Rename(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := d.CloneRootfs(t.Context(), src, dst, verified); err == nil || !strings.Contains(err.Error(), "changed before clone") {
		t.Fatalf("transferred proof across source replacement: %v", err)
	}
	if _, err := templates.Verify(src, size, d.DiskLimits); err == nil || !strings.Contains(err.Error(), "not ext4") {
		t.Fatalf("trusted replaced template: %v", err)
	}
}
