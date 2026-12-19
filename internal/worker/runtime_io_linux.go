//go:build linux

package worker

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	diskIOReadLimit      = 64 << 10
	diskIOMountInfoLimit = 16 << 20
)

// ResolveBackingBlockDevice identifies the whole block device to address in
// io.max. A mount source alone is not evidence of a usable block device.
func ResolveBackingBlockDevice(dirPath string) (DeviceID, error) {
	r := diskIOResolver{
		stat: unix.Stat, readFile: diskIOReadFile, evalSymlinks: filepath.EvalSymlinks,
		mountInfoPath: "/proc/self/mountinfo", sysfsRoot: "/sys",
	}
	return r.resolve(dirPath)
}

type diskIOResolver struct {
	stat          func(string, *unix.Stat_t) error
	readFile      func(string, int64) (string, error)
	evalSymlinks  func(string) (string, error)
	mountInfoPath string
	sysfsRoot     string
}

func (r diskIOResolver) resolve(dirPath string) (DeviceID, error) {
	if dirPath == "" || strings.ContainsRune(dirPath, 0) {
		return DeviceID{}, errors.New("invalid disk I/O storage directory")
	}
	// Resolve links before cleaning away any .. components. Abs also cleans
	// the result and gives us the namespace path used by mountinfo.
	dir, err := r.evalSymlinks(dirPath)
	if err != nil {
		return DeviceID{}, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return DeviceID{}, err
	}
	var st unix.Stat_t
	if err := r.stat(dir, &st); err != nil {
		return DeviceID{}, fmt.Errorf("stat disk I/O storage directory: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return DeviceID{}, fmt.Errorf("disk I/O storage path: %w", unix.ENOTDIR)
	}
	dev := DeviceID{Major: unix.Major(uint64(st.Dev)), Minor: unix.Minor(uint64(st.Dev))}
	info, err := r.readFile(r.mountInfoPath, diskIOMountInfoLimit)
	if err != nil {
		return DeviceID{}, fmt.Errorf("%w: read mountinfo: %w", ErrUnsupportedBackingDevice, err)
	}
	source, err := diskIOMountSource(info, dir, dev)
	if err != nil {
		return DeviceID{}, fmt.Errorf("%w: %w", ErrUnsupportedBackingDevice, err)
	}
	if dev.Major == 0 {
		// Some filesystems (notably btrfs) report anonymous st_dev values.
		// Only a verified block node can supply the missing device identity.
		if !strings.HasPrefix(source, "/dev/") || filepath.Clean(source) != source {
			return DeviceID{}, fmt.Errorf("%w: anonymous mount without device source", ErrUnsupportedBackingDevice)
		}
		if err := r.stat(source, &st); err != nil {
			return DeviceID{}, fmt.Errorf("%w: stat mount source: %w", ErrUnsupportedBackingDevice, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFBLK || unix.Major(uint64(st.Rdev)) == 0 {
			return DeviceID{}, fmt.Errorf("%w: mount source is not a block device", ErrUnsupportedBackingDevice)
		}
		dev = DeviceID{Major: unix.Major(uint64(st.Rdev)), Minor: unix.Minor(uint64(st.Rdev))}
	}
	disk, err := r.wholeDisk(dev)
	if err != nil {
		return DeviceID{}, fmt.Errorf("%w: sysfs block device %s: %w", ErrUnsupportedBackingDevice, dev, err)
	}
	return disk, nil
}

var diskIOMountEscapes = strings.NewReplacer(
	`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`, `\043`, "#",
)

func diskIOMountSource(info, dir string, dev DeviceID) (string, error) {
	// Check both the most specific covering mount and st_dev. In particular,
	// never fall back to a parent mount when the nested device disagrees.
	want := dev.String()
	longest := 0
	var match string
	for line := range strings.SplitSeq(info, "\n") {
		if line == "" {
			continue
		}
		left, right, ok := strings.Cut(line, " - ") // skip optional propagation tags
		fields := strings.Split(left, " ")
		if !ok || len(fields) < 6 || !strings.HasPrefix(fields[4], "/") {
			return "", errors.New("malformed mountinfo record")
		}
		point := diskIOMountEscapes.Replace(fields[4])
		if len(point) < longest || (point != "/" && dir != point && !strings.HasPrefix(dir, point+"/")) {
			continue
		}
		if len(point) > longest {
			longest = len(point)
			match = ""
		}
		if fields[2] == want {
			match = right
		}
	}
	fields := strings.Fields(match)
	if len(fields) < 3 {
		return "", fmt.Errorf("no matching mountinfo for %s", dev)
	}
	kind, _, _ := strings.Cut(fields[0], ".")
	switch kind {
	case "tmpfs", "ramfs", "devtmpfs", "devpts", "rootfs", "overlay", "overlayfs", "aufs", "unionfs",
		"proc", "sysfs", "cgroup", "cgroup2", "nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "9p",
		"virtiofs", "autofs", "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore", "bpf",
		"configfs", "fuse", "fuseblk", "fusectl", "pipefs", "sockfs", "nsfs", "rpc_pipefs":
		return "", fmt.Errorf("non-block filesystem %s", fields[0])
	}
	return diskIOMountEscapes.Replace(fields[1]), nil
}

func (r diskIOResolver) sysDevice(dir string) (DeviceID, error) {
	data, err := r.readFile(filepath.Join(dir, "dev"), diskIOReadLimit)
	if err != nil {
		return DeviceID{}, err
	}
	return ParseDeviceID(strings.TrimSuffix(data, "\n"))
}

func (r diskIOResolver) wholeDisk(dev DeviceID) (DeviceID, error) {
	// Resolve /sys/dev/block/M:m before taking its parent. Joining ".." to
	// the symlink would lexically discard M:m and inspect the wrong directory.
	block := filepath.Join(r.sysfsRoot, "dev", "block")
	path, err := r.evalSymlinks(filepath.Join(block, dev.String()))
	if err != nil {
		return DeviceID{}, err
	}
	id, err := r.sysDevice(path)
	if err != nil {
		return DeviceID{}, err
	}
	if id != dev {
		return DeviceID{}, fmt.Errorf("unexpected device identity %s", id)
	}
	var st unix.Stat_t
	err = r.stat(filepath.Join(path, "partition"), &st)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return DeviceID{}, err
	}
	partition := err == nil
	parent := filepath.Dir(path)
	disk, err := r.sysDevice(parent)
	if !partition && errors.Is(err, os.ErrNotExist) {
		return dev, nil
	}
	if err != nil {
		return DeviceID{}, fmt.Errorf("read parent device: %w", err)
	}
	if !partition {
		// A whole NVMe namespace can have a character-device controller as
		// its parent. Never substitute that controller's dev for a block ID.
		char, err := r.evalSymlinks(filepath.Join(r.sysfsRoot, "dev", "char", disk.String()))
		if err == nil && char == parent {
			return dev, nil
		}
	}
	resolved, err := r.evalSymlinks(filepath.Join(block, disk.String()))
	if err != nil {
		return DeviceID{}, fmt.Errorf("resolve parent block device: %w", err)
	}
	if resolved != parent {
		return DeviceID{}, errors.New("parent block device identity mismatch")
	}
	return disk, nil
}

func diskIOReadFile(path string, limit int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return diskIOReadBounded(file, limit)
}

func diskIOReadBounded(reader io.Reader, limit int64) (string, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", errors.New("disk I/O observation exceeds read bound")
	}
	return string(data), nil
}

// ApplyDiskIOLimits writes and verifies one complete device rule. The caller
// retains custody of the pinned cgroup-v2 directory FD and must serialize
// configuration changes. A failed readback does not undo a successful write.
func ApplyDiskIOLimits(cgroupDirFD int, dev DeviceID, limits DiskIOLimits) error {
	if err := diskIOCheckController(cgroupDirFD); err != nil {
		return err
	}
	line, err := FormatIOMax(dev, limits)
	if err != nil {
		return err
	}
	if err := diskIOWriteMax(cgroupDirFD, line); err != nil {
		return err
	}
	return VerifyDiskIOLimits(cgroupDirFD, dev, limits)
}

// VerifyDiskIOLimits requires an exact match, including all unlimited fields.
func VerifyDiskIOLimits(cgroupDirFD int, dev DeviceID, expected DiskIOLimits) error {
	if err := diskIOCheckController(cgroupDirFD); err != nil {
		return err
	}
	if err := dev.Validate(); err != nil {
		return err
	}
	if err := expected.Validate(); err != nil {
		return err
	}
	return diskIOVerifyReadback(cgroupDirFD, dev, expected)
}

// ClearDiskIOLimits removes one device's ceilings and verifies their absence.
func ClearDiskIOLimits(cgroupDirFD int, dev DeviceID) error {
	if err := diskIOCheckController(cgroupDirFD); err != nil {
		return err
	}
	line, err := FormatIOMaxClear(dev)
	if err != nil {
		return err
	}
	if err := diskIOWriteMax(cgroupDirFD, line); err != nil {
		return err
	}
	return diskIOVerifyReadback(cgroupDirFD, dev, DiskIOLimits{})
}

func diskIOCheckController(dirFD int) error {
	if dirFD < 0 {
		return errors.New("invalid disk I/O cgroup descriptor")
	}
	var st unix.Stat_t
	if err := unix.Fstat(dirFD, &st); err != nil {
		return fmt.Errorf("stat disk I/O cgroup: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("disk I/O cgroup descriptor is not a directory")
	}
	controllers, err := diskIOReadAt(dirFD, "cgroup.controllers")
	if err != nil {
		return err
	}
	for controller := range strings.FieldsSeq(controllers) {
		if controller == "io" {
			return nil
		}
	}
	return fmt.Errorf("%w: io not in cgroup.controllers", ErrDiskIOControllerUnavailable)
}

func diskIOOpenAt(dirFD int, name string, mode int) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, mode|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %w", ErrDiskIOControllerUnavailable, name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: stat %s: %w", ErrDiskIOControllerUnavailable, name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrDiskIOControllerUnavailable, name)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func diskIOReadAt(dirFD int, name string) (string, error) {
	file, err := diskIOOpenAt(dirFD, name, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer file.Close()
	value, err := diskIOReadBounded(file, diskIOReadLimit)
	if err != nil {
		return "", fmt.Errorf("%w: read %s: %w", ErrDiskIOControllerUnavailable, name, err)
	}
	return value, nil
}

func diskIOWriteMax(dirFD int, line string) error {
	file, err := diskIOOpenAt(dirFD, "io.max", unix.O_RDWR)
	if err != nil {
		return err
	}
	defer file.Close()
	fd := int(file.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return fmt.Errorf("stat io.max filesystem: %w", err)
	}
	// kernfs consumes a single command, not a replacement file. Ordinary
	// files used in module tests need truncation to avoid stale suffixes.
	if uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		if err := unix.Ftruncate(fd, 0); err != nil {
			return fmt.Errorf("truncate io.max: %w", err)
		}
	}
	n, err := io.WriteString(file, line)
	if err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			return fmt.Errorf("%w: write io.max: %w", ErrRuntimeIOUnsupported, err)
		}
		return fmt.Errorf("write io.max: %w", err)
	}
	if n != len(line) {
		return io.ErrShortWrite
	}
	return nil
}

func diskIOVerifyReadback(dirFD int, dev DeviceID, expected DiskIOLimits) error {
	content, err := diskIOReadAt(dirFD, "io.max")
	if err != nil {
		return err
	}
	entries, err := ParseIOMax(content)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDiskIOReadbackMismatch, err)
	}
	// The kernel may omit a cleared device. A missing map entry compares
	// equal to all-max, which only ClearDiskIOLimits can request here.
	if got := entries[dev]; got != expected {
		return fmt.Errorf("%w for %s: got %+v, want %+v", ErrDiskIOReadbackMismatch, dev, got, expected)
	}
	return nil
}
