//go:build linux

package worker

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// Ordinary files exercise the control protocol, not kernel enforcement. The
// resolver uses real directories and sysfs-style symlinks, but no block nodes.
func diskIOTestWrite(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func diskIOTestContents(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("read %s: got %q, %v; want %q", path, data, err, want)
	}
}

func diskIOTestResolver(t *testing.T, dev DeviceID) (diskIOResolver, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "storage pool", "sandbox")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r := diskIOResolver{
		stat: func(path string, st *unix.Stat_t) error {
			if path == dir {
				*st = unix.Stat_t{Mode: unix.S_IFDIR, Dev: unix.Mkdev(dev.Major, dev.Minor)}
				return nil
			}
			return unix.Stat(path, st)
		},
		readFile: diskIOReadFile, evalSymlinks: filepath.EvalSymlinks,
		mountInfoPath: filepath.Join(root, "mountinfo"), sysfsRoot: filepath.Join(root, "sys"),
	}
	diskIOTestWrite(t, r.mountInfoPath, fmt.Sprintf("10 1 %s / / rw - ext4 /dev/disk rw\n", dev))
	return r, dir
}

func diskIOTestBlock(t *testing.T, r diskIOResolver, name string, id DeviceID, partition bool) string {
	t.Helper()
	dir := filepath.Join(r.sysfsRoot, "devices", "pci", "block", name)
	links := filepath.Join(r.sysfsRoot, "dev", "block")
	for _, path := range []string{dir, links} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	diskIOTestWrite(t, filepath.Join(dir, "dev"), id.String()+"\n")
	if partition {
		diskIOTestWrite(t, filepath.Join(dir, "partition"), "1\n")
	}
	if err := os.Symlink(dir, filepath.Join(links, id.String())); err != nil {
		t.Fatal(err)
	}
	return dir
}

func diskIOTestUnsupported(t *testing.T, r diskIOResolver, dir, reason string) {
	t.Helper()
	if got, err := r.resolve(dir); !got.IsZero() || !errors.Is(err, ErrUnsupportedBackingDevice) {
		t.Fatalf("%s: got %s, %v; want unsupported backing device", reason, got, err)
	}
}

func TestResolveBackingBlockDeviceDisks(t *testing.T) {
	for _, tc := range []struct {
		disk, part string
		dev, want  DeviceID
		marker     bool
	}{
		{"nvme0n1", "nvme0n1p1", DeviceID{259, 1}, DeviceID{259, 0}, true},
		{"vda", "vda1", DeviceID{252, 1}, DeviceID{252, 0}, true},
		{"sda", "sda2", DeviceID{8, 2}, DeviceID{8, 0}, true},
		{"sdb", "sdb3", DeviceID{8, 19}, DeviceID{8, 16}, false},
		{"dm-0", "", DeviceID{253, 0}, DeviceID{253, 0}, false},
		{"nvme0n1", "", DeviceID{259, 0}, DeviceID{259, 0}, false},
		{"vda", "", DeviceID{252, 0}, DeviceID{252, 0}, false},
		{"sda", "", DeviceID{8, 0}, DeviceID{8, 0}, false},
	} {
		r, dir := diskIOTestResolver(t, tc.dev)
		diskIOTestBlock(t, r, tc.disk, tc.want, false)
		if tc.part != "" {
			diskIOTestBlock(t, r, filepath.Join(tc.disk, tc.part), tc.dev, tc.marker)
		}
		got, err := r.resolve(dir + "/./")
		if err != nil || got != tc.want {
			t.Errorf("%s/%s: got %s, %v; want %s", tc.disk, tc.part, got, err, tc.want)
		}
	}
}

func TestResolveBackingBlockDeviceCharacterParent(t *testing.T) {
	dev := DeviceID{259, 0}
	r, dir := diskIOTestResolver(t, dev)
	namespace := diskIOTestBlock(t, r, "nvme0/nvme0n1", dev, false)
	controller := filepath.Dir(namespace)
	diskIOTestWrite(t, filepath.Join(controller, "dev"), "241:0\n")
	chars := filepath.Join(r.sysfsRoot, "dev", "char")
	if err := os.Mkdir(chars, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(controller, filepath.Join(chars, "241:0")); err != nil {
		t.Fatal(err)
	}
	if got, err := r.resolve(dir); err != nil || got != dev {
		t.Fatalf("NVMe namespace resolved to %s, %v; want %s", got, err, dev)
	}
}

func TestResolveBackingBlockDeviceInvalidSysfs(t *testing.T) {
	dev := DeviceID{8, 1}
	r, dir := diskIOTestResolver(t, dev)
	diskIOTestUnsupported(t, r, dir, "missing sysfs block entry")
	part := diskIOTestBlock(t, r, "sda/sda1", dev, true)
	parent := filepath.Join(filepath.Dir(part), "dev")
	diskIOTestUnsupported(t, r, dir, "partition without parent dev")
	for _, value := range []string{"", "bad\n", "0:0\n", "8:0\nextra", "8:1\n", "8:0\n"} {
		diskIOTestWrite(t, parent, value)
		diskIOTestUnsupported(t, r, dir, "corrupt or unregistered parent: "+value)
	}
	diskIOTestBlock(t, r, "sda", DeviceID{8, 0}, false)
	for _, value := range []string{"0:0\n", "invalid\n", "8:2\n"} {
		diskIOTestWrite(t, filepath.Join(part, "dev"), value)
		diskIOTestUnsupported(t, r, dir, "bad partition identity: "+value)
	}
	if err := os.Remove(filepath.Join(part, "dev")); err != nil {
		t.Fatal(err)
	}
	diskIOTestUnsupported(t, r, dir, "missing partition dev")
}

func TestResolveBackingBlockDeviceVirtualFilesystems(t *testing.T) {
	// Even a plausible nonzero dev and a matching sysfs entry must not
	// override the filesystem type of the covering mount.
	dev := DeviceID{7, 0}
	r, dir := diskIOTestResolver(t, dev)
	diskIOTestBlock(t, r, "loop0", dev, false)
	for _, kind := range []string{
		"tmpfs", "ramfs", "devtmpfs", "overlay", "overlayfs", "proc", "sysfs", "cgroup", "cgroup2",
		"nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs", "autofs", "mqueue", "hugetlbfs", "debugfs",
		"tracefs", "securityfs", "pstore", "bpf", "configfs", "fuse", "fuse.sshfs", "fusectl", "pipefs",
		"sockfs", "nsfs", "rpc_pipefs",
	} {
		diskIOTestWrite(t, r.mountInfoPath, "10 1 7:0 / / rw - "+kind+" /dev/loop0 rw\n")
		diskIOTestUnsupported(t, r, dir, kind)
	}
	diskIOTestWrite(t, r.mountInfoPath, "10 1 7:0 / / ro - squashfs /dev/loop0 ro\n")
	if got, err := r.resolve(dir); err != nil || got != dev {
		t.Fatalf("block-backed squashfs: got %s, %v; want %s", got, err, dev)
	}
}

func TestResolveBackingBlockDeviceAnonymousMount(t *testing.T) {
	r, dir := diskIOTestResolver(t, DeviceID{0, 45})
	diskIOTestBlock(t, r, "nvme0n1", DeviceID{259, 0}, false)
	diskIOTestBlock(t, r, "nvme0n1/nvme0n1p1", DeviceID{259, 1}, true)
	alias := filepath.Join(filepath.Dir(r.mountInfoPath), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	point := strings.ReplaceAll(filepath.Dir(dir), " ", `\040`)
	// The root shares st_dev, and /sand is a string prefix but not an ancestor.
	info := "1 0 0:45 / / rw - overlay overlay rw\n" +
		"2 1 0:45 /subvol " + point + " rw shared:12 master:1 - btrfs /dev/test\\040disk rw\n" +
		"3 2 0:45 / " + point + "/sand rw - tmpfs tmpfs rw\n"
	diskIOTestWrite(t, r.mountInfoPath, info)
	stat := r.stat
	node := unix.Stat_t{Mode: unix.S_IFBLK, Rdev: unix.Mkdev(259, 1)}
	r.stat = func(path string, st *unix.Stat_t) error {
		if path == "/dev/test disk" {
			*st = node
			return nil
		}
		return stat(path, st)
	}
	if got, err := r.resolve(alias); err != nil || got != (DeviceID{259, 0}) {
		t.Fatalf("anonymous btrfs through symlink: got %s, %v; want 259:0", got, err)
	}
	for _, kind := range []string{"tmpfs", "overlay", "nfs4", "fuse.example"} {
		diskIOTestWrite(t, r.mountInfoPath, strings.Replace(info, "btrfs", kind, 1))
		diskIOTestUnsupported(t, r, dir, kind+" with block source")
	}
	for _, source := range []string{"none", "pool/dataset", "/dev/../dev/test\\040disk"} {
		diskIOTestWrite(t, r.mountInfoPath, strings.Replace(info, `/dev/test\040disk`, source, 1))
		diskIOTestUnsupported(t, r, dir, source)
	}
	diskIOTestWrite(t, r.mountInfoPath, info)
	for _, mode := range []uint32{unix.S_IFREG, unix.S_IFDIR, unix.S_IFCHR} {
		node.Mode = mode
		diskIOTestUnsupported(t, r, dir, "non-block node")
	}
	node = unix.Stat_t{Mode: unix.S_IFBLK, Rdev: unix.Mkdev(0, 45)}
	diskIOTestUnsupported(t, r, dir, "anonymous block node")
}

func TestResolveBackingBlockDeviceInvalidPathsAndMounts(t *testing.T) {
	dev := DeviceID{8, 0}
	r, dir := diskIOTestResolver(t, dev)
	for _, path := range []string{"", dir + "\x00", dir + "/missing", r.mountInfoPath} {
		if got, err := ResolveBackingBlockDevice(path); err == nil || !got.IsZero() {
			t.Errorf("invalid directory %q: got %s, %v", path, got, err)
		}
	}
	diskIOTestBlock(t, r, "sda", dev, false)
	point := strings.ReplaceAll(dir, " ", `\040`)
	for _, content := range []string{
		"", "invalid", "1 0 8:0 / / rw ext4 /dev/sda rw", "1 0 8:0 / / rw - ext4",
		"1 0 8:0 / /elsewhere rw - ext4 /dev/sda rw",
		"1 0 8:0 / / rw - ext4 /dev/sda rw\n2 1 0:3 / " + point + " rw - tmpfs tmpfs rw\n",
	} {
		diskIOTestWrite(t, r.mountInfoPath, content)
		diskIOTestUnsupported(t, r, dir, content)
	}
	if err := os.Remove(r.mountInfoPath); err != nil {
		t.Fatal(err)
	}
	diskIOTestUnsupported(t, r, dir, "missing mountinfo")
}

func TestDiskIODeviceID(t *testing.T) {
	if !(DeviceID{}).IsZero() || (DeviceID{Minor: 1}).IsZero() {
		t.Fatal("only 0:0 is the zero device")
	}
	for _, dev := range []DeviceID{{259, 0}, {8, 0}, {253, 0}, {1, 1}, {math.MaxUint32, math.MaxUint32}} {
		if got, err := ParseDeviceID(dev.String()); err != nil || got != dev || got.IsZero() {
			t.Errorf("parse %s: got %s, %v", dev, got, err)
		}
	}
	for _, s := range []string{
		"", ":", "1", "1:", ":1", "0:0", "0:45", "1:2:3", " 8:0", "8:0\n", "8: 0", "8 :0",
		"x8:0", "+8:0", "8:+0", "-8:0", "8:-1", "８:0", "8:０", "0x8:0", "8:1_0", "4294967296:0", "1:4294967296",
	} {
		if got, err := ParseDeviceID(s); !errors.Is(err, ErrInvalidDiskIOLimits) || !got.IsZero() {
			t.Errorf("invalid %q: got %s, %v", s, got, err)
		}
	}
}

func TestDiskIOFormatAndParse(t *testing.T) {
	dev := DeviceID{259, 0}
	for _, tc := range []struct {
		limits DiskIOLimits
		line   string
	}{
		{DiskIOLimits{1024, 2048, 30, 40}, "259:0 rbps=1024 wbps=2048 riops=30 wiops=40\n"},
		{DiskIOLimits{WriteBPS: 4096, WriteIOPS: 5}, "259:0 rbps=max wbps=4096 riops=max wiops=5\n"},
		{DiskIOLimits{ReadBPS: 1}, "259:0 rbps=1 wbps=max riops=max wiops=max\n"},
		{DiskIOLimits{ReadIOPS: 1}, "259:0 rbps=max wbps=max riops=1 wiops=max\n"},
		{DiskIOLimits{math.MaxInt64, math.MaxInt64, math.MaxUint32, math.MaxUint32},
			"259:0 rbps=9223372036854775807 wbps=9223372036854775807 riops=4294967295 wiops=4294967295\n"},
	} {
		line, err := FormatIOMax(dev, tc.limits)
		if err != nil || line != tc.line {
			t.Errorf("format %+v: got %q, %v; want %q", tc.limits, line, err, tc.line)
		}
		entries, err := ParseIOMax(tc.line)
		if err != nil || len(entries) != 1 || entries[dev] != tc.limits {
			t.Errorf("parse %q: got %v, %v; want %+v", tc.line, entries, err, tc.limits)
		}
	}
	clear, err := FormatIOMaxClear(dev)
	if err != nil || clear != "259:0 rbps=max wbps=max riops=max wiops=max\n" {
		t.Fatalf("clear: got %q, %v", clear, err)
	}
	entries, err := ParseIOMax("\n8:0\twiops=4 riops=3 wbps=2 rbps=1\n \n" + clear)
	if err != nil || len(entries) != 2 || entries[DeviceID{8, 0}] != (DiskIOLimits{1, 2, 3, 4}) {
		t.Fatalf("multi-device readback: %v, %v", entries, err)
	}
	if limits, exists := entries[dev]; !exists || !limits.IsZero() {
		t.Fatalf("missing or nonzero cleared entry: %v", entries)
	}
	for _, empty := range []string{"", "\n \t\r\n"} {
		if entries, err := ParseIOMax(empty); err != nil || entries == nil || len(entries) != 0 {
			t.Errorf("empty io.max: %v, %v", entries, err)
		}
	}
}

func TestDiskIOValidation(t *testing.T) {
	for _, limits := range []DiskIOLimits{
		{}, {ReadBPS: math.MaxInt64 + 1}, {WriteBPS: math.MaxInt64 + 1},
		{ReadIOPS: math.MaxUint32 + 1}, {WriteIOPS: math.MaxUint32 + 1},
	} {
		if err := limits.Validate(); !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("validate %+v: %v", limits, err)
		}
		if line, err := FormatIOMax(DeviceID{8, 0}, limits); line != "" || !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("format invalid limits %+v: %q, %v", limits, line, err)
		}
	}
	for _, dev := range []DeviceID{{}, {0, 45}} {
		if err := dev.Validate(); !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("validate %s: %v", dev, err)
		}
		if line, err := FormatIOMax(dev, DiskIOLimits{ReadBPS: 1}); line != "" || !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("format invalid device %s: %q, %v", dev, line, err)
		}
		if line, err := FormatIOMaxClear(dev); line != "" || !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("clear invalid device %s: %q, %v", dev, line, err)
		}
	}
}

func TestDiskIOParseRejectsAmbiguousReadback(t *testing.T) {
	const valid = "8:0 rbps=1 wbps=2 riops=3 wiops=4\n"
	for _, content := range []string{
		"garbage", "8:0", "8:0 rbps=1 wbps=2 riops=3", valid + valid,
		valid + "08:00 rbps=max wbps=max riops=max wiops=max", valid + "broken",
		"0:3 rbps=1 wbps=2 riops=3 wiops=4", "8:-1 rbps=1 wbps=2 riops=3 wiops=4",
		"8:0 rbps=1 wbps=2 riops=3 wiops=4 extra=5", "8:0 rbps=max rbps=max riops=3 wiops=4",
		"8:0 rbps=1 wbps=2 riops=3 iops=4", "8:0 rbps=1 wbps=2 riops=3 wiops",
		"8:0 rbps=1 wbps=9223372036854775808 riops=3 wiops=4", "8:0 rbps=1 wbps=2 riops=3 wiops=4294967296",
	} {
		if entries, err := ParseIOMax(content); !errors.Is(err, ErrInvalidDiskIOLimits) || entries != nil {
			t.Errorf("invalid io.max %q: %v, %v", content, entries, err)
		}
	}
	for _, value := range []string{"", "0", "00", "-1", "+1", "1.5", "1_2", "１", "MAX", "max=2", "9223372036854775808", "18446744073709551616"} {
		content := "8:0 rbps=" + value + " wbps=max riops=max wiops=max"
		if _, err := ParseIOMax(content); !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("invalid rbps %q: %v", value, err)
		}
	}
}

func diskIOTestCgroup(t *testing.T) (int, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	diskIOTestWrite(t, filepath.Join(dir, "cgroup.controllers"), "cpu\tio memory\n")
	diskIOTestWrite(t, filepath.Join(dir, "io.max"), "")
	owner, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close() })
	return int(owner.Fd()), dir
}

func TestDiskIOApplyVerifyClear(t *testing.T) {
	fd, dir := diskIOTestCgroup(t)
	moved := dir + "-original"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "io.max")
	diskIOTestWrite(t, replacement, "not the pinned group")
	path := filepath.Join(moved, "io.max")
	dev := DeviceID{8, 0}
	for _, tc := range []struct {
		limits DiskIOLimits
		line   string
	}{
		{DiskIOLimits{123456789, 987654321, 10000, 20000}, "8:0 rbps=123456789 wbps=987654321 riops=10000 wiops=20000\n"},
		{DiskIOLimits{WriteBPS: 2048, WriteIOPS: 10}, "8:0 rbps=max wbps=2048 riops=max wiops=10\n"},
		{DiskIOLimits{ReadIOPS: 1}, "8:0 rbps=max wbps=max riops=1 wiops=max\n"},
	} {
		if err := ApplyDiskIOLimits(fd, dev, tc.limits); err != nil {
			t.Fatalf("apply %+v: %v", tc.limits, err)
		}
		diskIOTestContents(t, path, tc.line)
		if err := VerifyDiskIOLimits(fd, dev, tc.limits); err != nil {
			t.Fatalf("verify %+v: %v", tc.limits, err)
		}
		if err := ClearDiskIOLimits(fd, dev); err != nil {
			t.Fatalf("clear %+v: %v", tc.limits, err)
		}
		diskIOTestContents(t, path, "8:0 rbps=max wbps=max riops=max wiops=max\n")
		if err := VerifyDiskIOLimits(fd, dev, tc.limits); !errors.Is(err, ErrDiskIOReadbackMismatch) {
			t.Fatalf("verified stale rule after clear: %v", err)
		}
	}
	diskIOTestContents(t, replacement, "not the pinned group")
}

func TestRuntimeCPURunDiskIOCustody(t *testing.T) {
	limits := DiskIOLimits{WriteBPS: 4096}
	dev := DeviceID{Major: 8, Minor: 1}
	for _, tc := range []struct {
		state string
		fence func(*RuntimeCPURun) error
	}{
		{"draining", func(r *RuntimeCPURun) error { r.draining = true; return nil }},
		{"retired", func(r *RuntimeCPURun) error { r.receipt.Retired = true; return nil }},
		{"closed", (*RuntimeCPURun).Close},
	} {
		t.Run(tc.state, func(t *testing.T) {
			run, _, child := runtimeCPUTestObservation(t)
			path := filepath.Join(child, "io.max")
			diskIOTestWrite(t, filepath.Join(child, "cgroup.controllers"), "cpu io\n")
			diskIOTestWrite(t, path, "")
			if err := run.ApplyDiskIO(dev, limits); err != nil {
				t.Fatal(err)
			}
			// A different but valid observed value must fail verification.
			const changed = "8:1 rbps=max wbps=2048 riops=max wiops=max\n"
			diskIOTestWrite(t, path, changed)
			if err := VerifyDiskIOLimits(int(run.child.Fd()), dev, limits); !errors.Is(err, ErrDiskIOReadbackMismatch) {
				t.Fatalf("changed limit passed verification: %v", err)
			}
			if err := tc.fence(run); err != nil {
				t.Fatal(err)
			}
			if err := run.ApplyDiskIO(dev, limits); err == nil {
				t.Fatal("applied limits without live group custody")
			}
			diskIOTestContents(t, path, changed)
		})
	}
}

func TestDiskIOReadback(t *testing.T) {
	fd, dir := diskIOTestCgroup(t)
	path := filepath.Join(dir, "io.max")
	dev := DeviceID{8, 0}
	limits := DiskIOLimits{WriteBPS: 1024}
	const active = "8:0 rbps=max wbps=1024 riops=max wiops=max\n"
	const other = "8:16 rbps=1 wbps=max riops=max wiops=max\n"
	diskIOTestWrite(t, path, other+active)
	if err := VerifyDiskIOLimits(fd, dev, limits); err != nil {
		t.Fatal(err)
	}
	if err := diskIOVerifyReadback(fd, dev, DiskIOLimits{}); !errors.Is(err, ErrDiskIOReadbackMismatch) {
		t.Fatalf("clear accepted a remaining limit: %v", err)
	}
	for _, value := range []string{
		strings.Replace(active, "1024", "1025", 1), strings.Replace(active, "riops=max", "riops=1", 1),
		active + "broken\n", active + active, "", other,
	} {
		diskIOTestWrite(t, path, value)
		if err := VerifyDiskIOLimits(fd, dev, limits); !errors.Is(err, ErrDiskIOReadbackMismatch) {
			t.Errorf("unexpected readback %q: %v", value, err)
		}
	}
	if err := ApplyDiskIOLimits(fd, dev, limits); err != nil {
		t.Fatal(err)
	}
	if err := ClearDiskIOLimits(fd, dev); err != nil {
		t.Fatal(err)
	}
	// Model the kernel deleting this device's line, with and without other
	// rules, and exercise the same readback as ClearDiskIOLimits.
	for _, removed := range []string{"", other} {
		diskIOTestWrite(t, path, removed)
		if err := diskIOVerifyReadback(fd, dev, DiskIOLimits{}); err != nil {
			t.Errorf("removed device, remaining %q: %v", removed, err)
		}
	}
}

func diskIOTestRejectControls(t *testing.T, fd int, reason string, want error) {
	t.Helper()
	dev := DeviceID{8, 0}
	limits := DiskIOLimits{ReadBPS: 1}
	for _, op := range []struct {
		name string
		err  error
	}{
		{"apply", ApplyDiskIOLimits(fd, dev, limits)},
		{"verify", VerifyDiskIOLimits(fd, dev, limits)},
		{"clear", ClearDiskIOLimits(fd, dev)},
	} {
		if op.err == nil || (want != nil && !errors.Is(op.err, want)) {
			t.Errorf("%s with %s: got %v, want rejection (%v)", op.name, reason, op.err, want)
		}
	}
}

func TestDiskIORejectsUnsafeControlFiles(t *testing.T) {
	for _, name := range []string{"io.max", "cgroup.controllers"} {
		fd, dir := diskIOTestCgroup(t)
		path := filepath.Join(dir, name)
		target := path + "-target"
		original := "cpu io memory\n"
		if name == "io.max" {
			original = "8:0 rbps=1 wbps=max riops=max wiops=max\n"
		}
		diskIOTestWrite(t, path, original)
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		diskIOTestRejectControls(t, fd, "missing "+name, ErrDiskIOControllerUnavailable)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		diskIOTestRejectControls(t, fd, "symlink "+name, ErrDiskIOControllerUnavailable)
		diskIOTestContents(t, target, original)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(path, 0600); err != nil {
			t.Fatal(err)
		}
		diskIOTestRejectControls(t, fd, "FIFO "+name, ErrDiskIOControllerUnavailable)
	}
}

func TestDiskIOControllerAndReadBounds(t *testing.T) {
	fd, dir := diskIOTestCgroup(t)
	controllers := filepath.Join(dir, "cgroup.controllers")
	path := filepath.Join(dir, "io.max")
	const active = "8:0 rbps=1 wbps=max riops=max wiops=max\n"
	diskIOTestWrite(t, path, active)
	for _, value := range []string{"", "cpu memory\n", "iops bio io.stat\n", "io" + strings.Repeat(" ", (64<<10)-1)} {
		diskIOTestWrite(t, controllers, value)
		diskIOTestRejectControls(t, fd, "unavailable io controller", ErrDiskIOControllerUnavailable)
		diskIOTestContents(t, path, active)
	}
	diskIOTestWrite(t, controllers, "io"+strings.Repeat(" ", (64<<10)-2))
	bounded := active + strings.Repeat(" ", (64<<10)-len(active))
	diskIOTestWrite(t, path, bounded)
	if err := VerifyDiskIOLimits(fd, DeviceID{8, 0}, DiskIOLimits{ReadBPS: 1}); err != nil {
		t.Fatalf("at 64 KiB: %v", err)
	}
	diskIOTestWrite(t, path, bounded+" ")
	if err := VerifyDiskIOLimits(fd, DeviceID{8, 0}, DiskIOLimits{ReadBPS: 1}); !errors.Is(err, ErrDiskIOControllerUnavailable) {
		t.Fatalf("over 64 KiB: %v", err)
	}
}

func TestDiskIORejectsInvalidRequests(t *testing.T) {
	fd, dir := diskIOTestCgroup(t)
	path := filepath.Join(dir, "io.max")
	diskIOTestWrite(t, path, "unchanged")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, bad := range []int{-1, unix.AT_FDCWD, math.MaxInt32, int(file.Fd())} {
		diskIOTestRejectControls(t, bad, fmt.Sprintf("fd %d", bad), nil)
	}
	dev := DeviceID{8, 0}
	limits := DiskIOLimits{ReadBPS: 1}
	for _, err := range []error{
		ApplyDiskIOLimits(fd, DeviceID{}, limits), VerifyDiskIOLimits(fd, DeviceID{}, limits), ClearDiskIOLimits(fd, DeviceID{}),
		ApplyDiskIOLimits(fd, dev, DiskIOLimits{}), VerifyDiskIOLimits(fd, dev, DiskIOLimits{}),
		ApplyDiskIOLimits(fd, dev, DiskIOLimits{WriteIOPS: math.MaxUint32 + 1}),
		VerifyDiskIOLimits(fd, dev, DiskIOLimits{ReadBPS: math.MaxInt64 + 1}),
	} {
		if !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("invalid request: got %v, want ErrInvalidDiskIOLimits", err)
		}
	}
	diskIOTestContents(t, path, "unchanged")
}

func TestDiskIOConcurrent(t *testing.T) {
	dev := DeviceID{8, 0}
	limits := DiskIOLimits{ReadBPS: 1024, WriteIOPS: 42}
	r, dir := diskIOTestResolver(t, DeviceID{8, 1})
	diskIOTestBlock(t, r, "sda", dev, false)
	diskIOTestBlock(t, r, "sda/sda1", DeviceID{8, 1}, true)
	fd, _ := diskIOTestCgroup(t)
	if err := ApplyDiskIOLimits(fd, dev, limits); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := ResolveBackingBlockDevice("/proc/self"); !errors.Is(err, ErrUnsupportedBackingDevice) {
				t.Errorf("procfs: %v", err)
			}
			for range 8 {
				got, err := r.resolve(dir)
				if err != nil || got != dev {
					t.Errorf("resolve: %s, %v", got, err)
					return
				}
				line, err := FormatIOMax(got, limits)
				if err != nil {
					t.Error(err)
					return
				}
				entries, err := ParseIOMax(line)
				if err != nil || entries[dev] != limits {
					t.Errorf("parse %q: %v, %v", line, entries, err)
					return
				}
				if err := VerifyDiskIOLimits(fd, dev, limits); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}
