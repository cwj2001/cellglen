// Package hostboot establishes the provisioned Linux KVM host prerequisites.
package hostboot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const ConfigPath = "/etc/cellglen/host-boot.json"

const stateMountFlags = unix.ST_NOSUID | unix.ST_NOEXEC

// Config is installed by host setup and consumed by the privileged helper.
type Config struct {
	Version       int    `json:"version"`
	ParentQuotaUS uint64 `json:"parentQuotaUS"`
	PeriodUS      uint64 `json:"periodUS"`
}

func (c Config) valid() bool {
	return c.Version == 1 && c.ParentQuotaUS >= 1000 && c.ParentQuotaUS <= 1<<63-1 &&
		c.PeriodUS >= 1000 && c.PeriodUS <= 1000000
}

func ReadConfig(path string) (Config, error) {
	raw, err := readRootFile(path, 4096)
	if err != nil {
		return Config{}, err
	}
	return decodeConfig(raw)
}

func decodeConfig(raw []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || !c.valid() || dec.Decode(new(any)) != io.EOF {
		return Config{}, errors.New("invalid host boot configuration")
	}
	return c, nil
}

func ReadPolicy(path string) (firecracker.JailConfig, error) {
	raw, err := readRootFile(path, firecracker.NetworkInputLimit)
	if err != nil {
		return firecracker.JailConfig{}, err
	}
	return firecracker.DecodeJailConfig(raw)
}

// CheckPolicyParent ensures a root caller can safely open the policy lock
// before reading the policy it protects.
func CheckPolicyParent(path string) error {
	dir, err := rootFileParent(path)
	if err != nil {
		return err
	}
	return dir.Close()
}

func rootFileParent(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("expected canonical absolute file path")
	}
	return rootDirectory(filepath.Dir(path), false)
}

func readRootFile(path string, limit int64) ([]byte, error) {
	dir, err := rootFileParent(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := filepath.Base(path)
	// Check metadata before opening for read: a FIFO or device is not policy.
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !protected(st, 0) || st.Nlink != 1 || st.Size > limit {
		return nil, fmt.Errorf("unsafe root configuration %s", path)
	}
	f, err := openAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := stat(f)
	if err != nil || actual.Dev != st.Dev || actual.Ino != st.Ino || actual.Mode != st.Mode ||
		!protected(actual, 0) || actual.Nlink != 1 || actual.Size > limit {
		return nil, fmt.Errorf("root configuration changed: %s", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("root configuration exceeds size limit: %s", path)
	}
	return raw, nil
}

func openAt(parent *os.File, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", filepath.Join(parent.Name(), name), err)
	}
	return os.NewFile(uintptr(fd), filepath.Join(parent.Name(), name)), nil
}

func stat(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &st)
	return st, err
}

func protected(st unix.Stat_t, owner uint32) bool {
	return st.Uid == owner && st.Mode&0022 == 0
}

func rootDirectory(path string, create bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("expected canonical absolute directory path")
	}
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for component := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			break
		}
		next, _, err := directoryAt(dir, component, unix.O_PATH, create, 0755)
		dir.Close()
		if err != nil {
			return nil, err
		}
		if st, err := stat(next); err != nil || !protected(st, 0) {
			next.Close()
			return nil, fmt.Errorf("unsafe root directory %s", next.Name())
		}
		dir = next
	}
	return dir, nil
}

func directoryAt(parent *os.File, name string, flags int, create bool, mode uint32) (*os.File, bool, error) {
	dir, err := openAt(parent, name, unix.O_DIRECTORY|flags)
	if !create || !errors.Is(err, os.ErrNotExist) {
		return dir, false, err
	}
	err = unix.Mkdirat(int(parent.Fd()), name, mode)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, false, fmt.Errorf("mkdir %s: %w", filepath.Join(parent.Name(), name), err)
	}
	made := err == nil
	if !made {
		dir, err = openAt(parent, name, unix.O_DIRECTORY|flags)
		return dir, false, err
	}
	// Set the requested mode on a newly created, pinned directory even if
	// the caller's umask is 0077 (as in the systemd service).
	dir, err = openAt(parent, name, unix.O_DIRECTORY|unix.O_RDONLY)
	if err != nil {
		return nil, false, err
	}
	if _, err := requireOwnerMode(dir, mode); err != nil {
		dir.Close()
		return nil, false, err
	}
	return dir, true, nil
}

func requireOwnerMode(dir *os.File, mode uint32) (bool, error) {
	st, err := stat(dir)
	if err != nil {
		return false, err
	}
	if !protected(st, 0) {
		return false, fmt.Errorf("unsafe root directory %s", dir.Name())
	}
	if st.Gid == 0 && st.Mode&07777 == mode {
		return false, nil
	}
	if st.Gid != 0 {
		if err := dir.Chown(0, 0); err != nil {
			return false, err
		}
	}
	return true, unix.Fchmod(int(dir.Fd()), mode)
}

// CheckKVM verifies character device identity without depending on a shell.
// The service user's verification opens the actual device for R/W without
// issuing any operations, so inaccessible devices or missing KVM fail startup.
func CheckKVM(requireAccess bool) error {
	flags := unix.O_PATH
	if requireAccess {
		flags = unix.O_RDWR | unix.O_NONBLOCK
	}
	fd, err := unix.Open("/dev/kvm", flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/kvm: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return errors.New("/dev/kvm is not a character device")
	}
	return nil
}

// Verify never writes files or changes kernel state.
func Verify(c firecracker.JailConfig, uid int) error {
	if uid <= 0 || uid != c.NodeUID {
		return errors.New("boot verification must run as the configured node UID")
	}
	if err := CheckKVM(true); err != nil {
		return err
	}
	state, err := rootDirectory(c.StateDir, false)
	if err != nil {
		return err
	}
	defer state.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(state.Fd()), &fs); err != nil {
		return err
	}
	if fs.Flags&stateMountFlags != stateMountFlags {
		return fmt.Errorf("%s is missing the nosuid,noexec mount flags", c.StateDir)
	}
	parent, err := rootDirectory(filepath.Dir(c.CgroupRoot), false)
	if err != nil {
		return err
	}
	defer parent.Close()
	cg, _, err := directoryAt(parent, filepath.Base(c.CgroupRoot), unix.O_PATH, false, 0)
	if err != nil {
		return err
	}
	defer cg.Close()
	if err := checkCgroupFS(cg); err != nil {
		return err
	}
	if st, err := stat(cg); err != nil || !protected(st, uint32(uid)) {
		return fmt.Errorf("%s must be delegated to node UID %d", c.CgroupRoot, uid)
	}
	return nil
}

func fdPath(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

func mountID(f *os.File) (uint64, error) {
	var st unix.Statx_t
	err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st)
	if err == nil && st.Mask&unix.STATX_MNT_ID == 0 {
		err = errors.New("mount identity unavailable")
	}
	return st.Mnt_id, err
}

func stateBindNeeded(parentMount, targetMount uint64, source, target unix.Stat_t) (bool, error) {
	if targetMount == parentMount {
		return true, nil
	}
	if target.Dev != source.Dev || target.Ino != source.Ino {
		return false, errors.New("mounted from an unexpected source")
	}
	return false, nil
}

// PrepareState never covers an existing unrelated mount or a populated
// unmounted directory. The backing directory stays on disk across reboots.
func PrepareState(path string) (bool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return false, errors.New("expected canonical absolute VMM state path")
	}
	parent, err := rootDirectory(filepath.Dir(path), true)
	if err != nil {
		return false, err
	}
	defer parent.Close()
	base := filepath.Base(path)
	private, privateMade, err := directoryAt(parent, base+"-private", unix.O_RDONLY, true, 0700)
	if err != nil {
		return false, err
	}
	defer private.Close()
	privateChanged, err := requireOwnerMode(private, 0700)
	if err != nil {
		return false, err
	}
	source, sourceMade, err := directoryAt(private, "state", unix.O_RDONLY, true, 0711)
	if err != nil {
		return false, err
	}
	defer source.Close()
	target, targetMade, err := directoryAt(parent, base, unix.O_RDONLY, true, 0711)
	if err != nil {
		return false, err
	}
	defer func() { _ = target.Close() }()

	src, err := stat(source)
	if err != nil {
		return false, err
	}
	dst, err := stat(target)
	if err != nil {
		return false, err
	}
	if !protected(src, 0) || !protected(dst, 0) {
		return false, errors.New("unsafe VMM state directory")
	}
	parentMount, err := mountID(parent)
	if err != nil {
		return false, err
	}
	targetMount, err := mountID(target)
	if err != nil {
		return false, err
	}
	bindNeeded, err := stateBindNeeded(parentMount, targetMount, src, dst)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	changed := privateMade || privateChanged || sourceMade || targetMade
	stateChanged, err := requireOwnerMode(source, 0711)
	if err != nil {
		return false, err
	}
	changed = changed || stateChanged
	if bindNeeded {
		if _, err := target.Readdirnames(1); err != io.EOF {
			if err != nil {
				return false, err
			}
			return false, fmt.Errorf("refusing to hide existing data at %s", path)
		}
		if _, err := requireOwnerMode(target, 0711); err != nil {
			return false, err
		}
		if err := unix.Mount(fdPath(source), fdPath(target), "", unix.MS_BIND, ""); err != nil {
			return false, fmt.Errorf("bind mount %s: %w", path, err)
		}
		reopened, err := openAt(parent, base, unix.O_DIRECTORY|unix.O_RDONLY)
		if err != nil {
			return false, errors.Join(err, unix.Unmount(path, unix.MNT_DETACH))
		}
		_ = target.Close()
		target = reopened
	}
	var fs unix.Statfs_t
	err = unix.Fstatfs(int(target.Fd()), &fs)
	if err == nil && fs.Flags&stateMountFlags != stateMountFlags {
		flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_NOSUID | unix.MS_NOEXEC)
		flags |= uintptr(fs.Flags & (unix.ST_RDONLY | unix.ST_NODEV | unix.ST_NOATIME | unix.ST_NODIRATIME))
		if fs.Flags&unix.ST_RELATIME != 0 {
			flags |= unix.MS_RELATIME
		}
		err = unix.Mount("", fdPath(target), "", flags, "")
		if err == nil {
			changed = true
			err = unix.Fstatfs(int(target.Fd()), &fs)
		}
	}
	if err == nil && fs.Flags&stateMountFlags != stateMountFlags {
		err = errors.New("nosuid,noexec bind mount flags not applied")
	}
	if err != nil {
		if bindNeeded {
			err = errors.Join(err, unix.Unmount(path, unix.MNT_DETACH))
		}
		return false, err
	}
	return changed || bindNeeded, nil
}

func checkCgroupFS(dir *os.File) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("not a cgroup v2 directory: %s", dir.Name())
	}
	return nil
}

func updateControl(dir *os.File, name, value string, matches func(string) bool) (bool, error) {
	f, err := openAt(dir, name, unix.O_RDWR|unix.O_NONBLOCK)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := checkCgroupFS(f); err != nil {
		return false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil || matches(string(data)) {
		return false, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	_, err = io.WriteString(f, value+"\n")
	return err == nil, err
}

func enableCPU(dir *os.File) (bool, error) {
	return updateControl(dir, "cgroup.subtree_control", "+cpu", func(value string) bool {
		for field := range strings.FieldsSeq(value) {
			if field == "cpu" {
				return true
			}
		}
		return false
	})
}

// PrepareCgroup restores the CPU hierarchy lost on reboot without touching
// workload child cgroups or reading any node-owned data directories.
func PrepareCgroup(path string, nodeUID, nodeGID int, c Config) (bool, error) {
	const base = "/sys/fs/cgroup"
	rel, ok := strings.CutPrefix(path, base+"/")
	if !ok || rel == "" || filepath.Clean(path) != path || nodeUID <= 0 || nodeGID <= 0 || !c.valid() {
		return false, errors.New("invalid cgroup delegation configuration")
	}
	dir, err := rootDirectory(base, false)
	if err != nil {
		return false, err
	}
	defer func() { _ = dir.Close() }()
	if err := checkCgroupFS(dir); err != nil {
		return false, err
	}
	changed := false
	for rel != "" {
		cpuChanged, err := enableCPU(dir)
		if err != nil {
			return false, fmt.Errorf("enable CPU controller in %s: %w", dir.Name(), err)
		}
		name, rest, _ := strings.Cut(rel, "/")
		next, made, err := directoryAt(dir, name, unix.O_RDONLY, true, 0755)
		if err != nil {
			return false, err
		}
		dir.Close()
		dir, rel = next, rest
		if err := checkCgroupFS(dir); err != nil {
			return false, err
		}
		st, err := stat(dir)
		if err != nil {
			return false, err
		}
		if !protected(st, 0) && (rel != "" || !protected(st, uint32(nodeUID))) {
			return false, fmt.Errorf("unsafe cgroup directory %s", dir.Name())
		}
		changed = changed || cpuChanged || made
	}
	subChanged, err := enableCPU(dir)
	if err != nil {
		return false, err
	}
	maxLine := fmt.Sprintf("%d %d", c.ParentQuotaUS, c.PeriodUS)
	limitChanged, err := updateControl(dir, "cpu.max", maxLine, func(value string) bool {
		return strings.TrimSpace(value) == maxLine
	})
	if err != nil {
		return false, err
	}
	st, err := stat(dir)
	if err != nil {
		return false, err
	}
	if st.Uid != uint32(nodeUID) || st.Gid != uint32(nodeGID) {
		return true, dir.Chown(nodeUID, nodeGID)
	}
	return changed || subChanged || limitChanged, nil
}
