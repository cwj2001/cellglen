// Package hostboot establishes the provisioned Linux KVM host prerequisites.
package hostboot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const ConfigPath = "/etc/cellglen/host-boot.json"

const stateMountFlags = unix.ST_NOSUID | unix.ST_NOEXEC

// Config is installed by host setup and consumed by the privileged helper.
type Config struct {
	Version               int    `json:"version"`
	ParentQuotaUS         uint64 `json:"parentQuotaUS"`
	PeriodUS              uint64 `json:"periodUS"`
	ParentMemoryMaxBytes  uint64 `json:"parentMemoryMaxBytes,omitempty"`
	ParentMemoryHighBytes uint64 `json:"parentMemoryHighBytes,omitempty"`
	ParentMemoryUnlimited bool   `json:"parentMemoryUnlimited,omitempty"`
}

func (c Config) valid() bool { return c.validate(4096) == nil }

// Validate checks the limits against both the on-disk format and this host's page size.
func (c Config) Validate() error { return c.validate(uint64(os.Getpagesize())) }

// Linux renders PAGE_COUNTER_MAX pages as "max", not as a finite limit.
func unlimitedMemoryBytes(pageSize uint64) uint64 {
	if pageSize == 0 {
		return 0
	}
	return math.MaxInt64 / pageSize * pageSize
}

func (c Config) validate(pageSize uint64) error {
	if c.Version != 1 || c.ParentQuotaUS < 1000 || c.ParentQuotaUS > math.MaxInt64 ||
		c.PeriodUS < 1000 || c.PeriodUS > 1000000 {
		return errors.New("invalid host boot CPU configuration")
	}
	sentinel := unlimitedMemoryBytes(pageSize)
	if sentinel == 0 {
		return errors.New("invalid host page size")
	}
	maxBytes, highBytes := c.ParentMemoryMaxBytes, c.ParentMemoryHighBytes
	if c.ParentMemoryUnlimited && (maxBytes != 0 || highBytes != 0) {
		return errors.New("unlimited workload memory cannot be combined with finite limits")
	}
	if maxBytes == 0 {
		if highBytes != 0 {
			return errors.New("workload memory.high requires a finite memory.max")
		}
		return nil
	}
	if maxBytes < 256<<20 || maxBytes >= sentinel || maxBytes%4096 != 0 || maxBytes%pageSize != 0 {
		return fmt.Errorf("workload memory.max must be between 256 MiB and %d bytes and aligned to 4096 bytes and the host page size (%d bytes)", sentinel-pageSize, pageSize)
	}
	if highBytes != 0 && (highBytes < 128<<20 || highBytes >= maxBytes || highBytes%4096 != 0 || highBytes%pageSize != 0) {
		return fmt.Errorf("workload memory.high must be at least 128 MiB, below memory.max, and aligned to 4096 bytes and the host page size (%d bytes)", pageSize)
	}
	return nil
}

// ReadMemInfo reads physical RAM and swap in bytes. Kernels built without
// swap support can omit SwapTotal, but a missing MemTotal is never safe.
func ReadMemInfo(readFile func(string) ([]byte, error)) (memTotalBytes, swapTotalBytes uint64, err error) {
	const path = "/proc/meminfo"
	raw, err := readFile(path)
	if err != nil {
		return 0, 0, fmt.Errorf("read %s: %w", path, err)
	}
	var sawSwap bool
	for line := range bytes.Lines(raw) {
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		swap := bytes.Equal(name, []byte("SwapTotal"))
		if !swap && !bytes.Equal(name, []byte("MemTotal")) {
			continue
		}
		if swap && sawSwap || !swap && memTotalBytes != 0 {
			return 0, 0, fmt.Errorf("duplicate %s in %s", name, path)
		}
		fields := bytes.Fields(value)
		if len(fields) != 2 || !bytes.Equal(fields[1], []byte("kB")) {
			return 0, 0, fmt.Errorf("invalid %s in %s", name, path)
		}
		kb, err := strconv.ParseUint(string(fields[0]), 10, 64)
		if err != nil || kb > math.MaxUint64/1024 || (!swap && kb == 0) {
			return 0, 0, fmt.Errorf("invalid %s in %s", name, path)
		}
		if swap {
			sawSwap = true
			swapTotalBytes = kb * 1024
		} else {
			memTotalBytes = kb * 1024
		}
	}
	if memTotalBytes == 0 {
		return 0, 0, errors.New("missing MemTotal in /proc/meminfo")
	}
	return memTotalBytes, swapTotalBytes, nil
}

// ReadMemTotal returns the kernel's MemTotal in bytes.
func ReadMemTotal(readFile func(string) ([]byte, error)) (uint64, error) {
	total, _, err := ReadMemInfo(readFile)
	return total, err
}

// ComputeNodeParentMemoryLimits reserves physical host headroom before sizing
// the workload cgroup. Small development hosts retain their existing limits.
func ComputeNodeParentMemoryLimits(memTotalBytes, swapTotalBytes, memoryPoolBytes, pageSize uint64) (maxBytes, highBytes uint64) {
	sentinel := unlimitedMemoryBytes(pageSize)
	if memTotalBytes < 5<<30 || sentinel <= pageSize {
		return 0, 0
	}
	reserve := min(max(memTotalBytes/10, 1<<30), 3<<30)
	reserve = (reserve + pageSize - 1) / pageSize * pageSize
	if reserve >= memTotalBytes {
		return 0, 0
	}
	maxBytes = min(memTotalBytes-reserve, sentinel-pageSize) / pageSize * pageSize
	if maxBytes < 256<<20 {
		return 0, 0
	}
	// Without swap, reclaim at a shared high threshold can stall every VM.
	if swapTotalBytes == 0 {
		return maxBytes, 0
	}
	highTarget := max(memoryPoolBytes, percent(maxBytes, 95))
	highBytes = min(maxBytes-(256<<20), highTarget) / pageSize * pageSize
	return maxBytes, highBytes
}

// percent computes floor(value * ratio / 100) without overflowing (ratio <= 100).
func percent(value, ratio uint64) uint64 {
	return value/100*ratio + value%100*ratio/100
}

// ParseFiniteMemoryMax accepts a positive byte count, not the kernel's "max" sentinel.
func ParseFiniteMemoryMax(raw string) (uint64, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 63)
	return n, err == nil && n > 0 && n < unlimitedMemoryBytes(uint64(os.Getpagesize()))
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
	return VerifyWithConfig(c, uid, ConfigPath)
}

// VerifyWithConfig checks delegation and the installed boot limits without
// changing kernel state. A previous delegation can outlive a failed preparation.
func VerifyWithConfig(c firecracker.JailConfig, uid int, bootConfigPath string) error {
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
	cg, _, err := directoryAt(parent, filepath.Base(c.CgroupRoot), unix.O_RDONLY, false, 0)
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
	return controlsAt(cg).verifyInstalledLimits(bootConfigPath, ReadConfig)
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

type cgroupControls struct {
	read  func(name string) (string, error)
	write func(name, value string) error
}

func controlsAt(dir *os.File) cgroupControls {
	open := func(name string, mode int) (*os.File, error) {
		f, err := openAt(dir, name, mode|unix.O_NONBLOCK)
		if err != nil {
			return nil, err
		}
		if err := checkCgroupFS(f); err != nil {
			f.Close()
			return nil, err
		}
		return f, nil
	}
	return cgroupControls{
		read: func(name string) (string, error) {
			f, err := open(name, unix.O_RDONLY)
			if err != nil {
				return "", err
			}
			defer f.Close()
			data, err := io.ReadAll(io.LimitReader(f, 4096))
			return strings.TrimSpace(string(data)), err
		},
		write: func(name, value string) error {
			// O_NONBLOCK avoids synchronous reclaim for memory.max and
			// memory.high on supporting kernels, but cannot prevent OOM.
			f, err := open(name, unix.O_WRONLY)
			if err != nil {
				return err
			}
			_, err = io.WriteString(f, value+"\n")
			return errors.Join(err, f.Close())
		},
	}
}

func containsController(controllers, name string) bool {
	for controller := range strings.FieldsSeq(controllers) {
		if controller == name {
			return true
		}
	}
	return false
}

func (fs cgroupControls) enableControllers(requireMemory bool) (changed, memoryActive bool, err error) {
	available, err := fs.read("cgroup.controllers")
	if err != nil {
		return false, false, err
	}
	memoryActive = containsController(available, "memory")
	if requireMemory && !memoryActive {
		return false, false, errors.New("memory controller is unavailable")
	}
	const subtree = "cgroup.subtree_control"
	enabled, err := fs.read(subtree)
	if err != nil {
		return false, false, err
	}
	if !containsController(enabled, "cpu") {
		if err := fs.write(subtree, "+cpu"); err != nil {
			return false, false, fmt.Errorf("enable CPU controller: %w", err)
		}
		changed = true
	}
	if memoryActive && !containsController(enabled, "memory") {
		if err := fs.write(subtree, "+memory"); err != nil {
			return changed, false, fmt.Errorf("enable memory controller: %w", err)
		}
		changed = true
	}
	return changed, memoryActive, nil
}

func (fs cgroupControls) verifyValue(name, want string) error {
	got, err := fs.read(name)
	if err != nil {
		return fmt.Errorf("%s: expected %q: %w", name, want, err)
	}
	if got != want {
		return fmt.Errorf("%s: wanted %q, got %q", name, want, got)
	}
	return nil
}

func (fs cgroupControls) writeVerified(name, value string) (bool, error) {
	if err := fs.write(name, value); err != nil {
		return false, fmt.Errorf("write %s: %w", name, err)
	}
	if err := fs.verifyValue(name, value); err != nil {
		return true, fmt.Errorf("read back %w", err)
	}
	return true, nil
}

func (c Config) cpuMax() string {
	return fmt.Sprintf("%d %d", c.ParentQuotaUS, c.PeriodUS)
}

func (c Config) managesMemory() bool {
	return c.ParentMemoryUnlimited || c.ParentMemoryMaxBytes != 0
}

// For managed limits, zero means clear a previously installed finite value.
func memoryLimitValue(bytes uint64) string {
	if bytes == 0 {
		return "max"
	}
	return strconv.FormatUint(bytes, 10)
}

func (fs cgroupControls) verifyInstalledLimits(path string, readConfig func(string) (Config, error)) error {
	c, err := readConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // Hosts provisioned before boot configuration was persisted.
	}
	if err != nil {
		return fmt.Errorf("read host boot config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if err := fs.verifyValue("cpu.max", c.cpuMax()); err != nil {
		return err
	}
	controllers, err := fs.read("cgroup.controllers")
	if err != nil {
		return fmt.Errorf("read cgroup.controllers: %w", err)
	}
	memoryActive := containsController(controllers, "memory")
	if !memoryActive && c.ParentMemoryMaxBytes != 0 {
		return errors.New("memory controller is unavailable")
	}
	if err := fs.verifyValue("memory.oom.group", "0"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !c.managesMemory() {
		return nil
	}
	if err := fs.verifyValue("memory.max", memoryLimitValue(c.ParentMemoryMaxBytes)); err != nil {
		// Explicit opt-out needs no memory controls on a CPU-only hierarchy.
		// If memory.max is exposed, both limits must actually be unlimited.
		if !memoryActive && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return fs.verifyValue("memory.high", memoryLimitValue(c.ParentMemoryHighBytes))
}

func (fs cgroupControls) checkLiveMemoryReduction(currentMax string, newMax uint64) error {
	if currentMax != "max" {
		old, ok := ParseFiniteMemoryMax(currentMax)
		if !ok {
			return fmt.Errorf("invalid current memory.max %q", currentMax)
		}
		if newMax >= old {
			return nil
		}
	}
	raw, err := fs.read("memory.current")
	if err != nil {
		return fmt.Errorf("read memory.current before lowering memory.max: %w", err)
	}
	current, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid memory.current %q", raw)
	}
	// A charge at or above the positive threshold already proves population,
	// even if every charge is in child cgroups or remains after an exit.
	if current >= percent(newMax, 90) {
		return fmt.Errorf("refusing to lower memory.max to %d with %d bytes charged; drain the node or explicitly pass --force-memory-limit", newMax, current)
	}
	return nil
}

func (fs cgroupControls) prepareMemory(c Config, memoryActive bool, opts PrepareCgroupOptions) (changed bool, err error) {
	var maxValue, oldMax string
	if memoryActive && c.managesMemory() {
		maxValue = memoryLimitValue(c.ParentMemoryMaxBytes)
		oldMax, err = fs.read("memory.max")
		if err != nil {
			return false, fmt.Errorf("read memory.max: %w", err)
		}
		if maxValue != oldMax && !c.ParentMemoryUnlimited && !opts.AllowUnsafeLiveReduction {
			if err := fs.checkLiveMemoryReduction(oldMax, c.ParentMemoryMaxBytes); err != nil {
				return false, err
			}
		}
	}

	// Disable grouping before applying a limit that could trigger reclaim/OOM.
	group, err := fs.read("memory.oom.group")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read memory.oom.group: %w", err)
	}
	if err == nil && group != "0" {
		changed, err = fs.writeVerified("memory.oom.group", "0")
		if err != nil {
			return changed, err
		}
	}
	if maxValue == "" {
		return changed, nil
	}
	if maxValue != oldMax {
		written, err := fs.writeVerified("memory.max", maxValue)
		changed = changed || written
		if err != nil {
			return changed, err
		}
	}
	highValue := memoryLimitValue(c.ParentMemoryHighBytes)
	oldHigh, err := fs.read("memory.high")
	if err != nil {
		return changed, fmt.Errorf("read memory.high: %w", err)
	}
	if oldHigh == highValue {
		return changed, nil
	}
	written, err := fs.writeVerified("memory.high", highValue)
	return changed || written, err
}

// PrepareCgroupOptions controls a direct administrator's live application of limits.
type PrepareCgroupOptions struct {
	AllowUnsafeLiveReduction bool
}

// PrepareCgroup restores the CPU and memory hierarchy lost on reboot with
// the live memory reduction guard enabled.
func PrepareCgroup(path string, nodeUID, nodeGID int, c Config) (bool, error) {
	return PrepareCgroupWithOptions(path, nodeUID, nodeGID, c, PrepareCgroupOptions{})
}

// PrepareCgroupWithOptions applies host-managed limits without touching
// workload child cgroups or reading any node-owned data directories.
func PrepareCgroupWithOptions(path string, nodeUID, nodeGID int, c Config, opts PrepareCgroupOptions) (bool, error) {
	const base = "/sys/fs/cgroup"
	rel, ok := strings.CutPrefix(path, base+"/")
	if !ok || rel == "" || filepath.Clean(path) != path || nodeUID <= 0 || nodeGID <= 0 {
		return false, errors.New("invalid cgroup delegation configuration")
	}
	if err := c.Validate(); err != nil {
		return false, err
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
	for {
		controls := controlsAt(dir)
		subChanged, memoryActive, err := controls.enableControllers(c.ParentMemoryMaxBytes > 0)
		changed = changed || subChanged
		if err != nil {
			return changed, fmt.Errorf("delegate controllers in %s: %w", dir.Name(), err)
		}
		if rel == "" {
			memChanged, err := controls.prepareMemory(c, memoryActive, opts)
			changed = changed || memChanged
			if err != nil {
				return changed, fmt.Errorf("configure workload memory in %s: %w", dir.Name(), err)
			}
			maxLine := c.cpuMax()
			old, err := controls.read("cpu.max")
			if err != nil {
				return changed, err
			}
			if old != maxLine {
				if err := controls.write("cpu.max", maxLine); err != nil {
					return changed, err
				}
				changed = true
			}
			break
		}
		name, rest, _ := strings.Cut(rel, "/")
		next, made, err := directoryAt(dir, name, unix.O_RDONLY, true, 0755)
		if err != nil {
			return changed, err
		}
		dir.Close()
		dir, rel = next, rest
		changed = changed || made
		if err := checkCgroupFS(dir); err != nil {
			return changed, err
		}
		st, err := stat(dir)
		if err != nil {
			return changed, err
		}
		if !protected(st, 0) && (rel != "" || !protected(st, uint32(nodeUID))) {
			return changed, fmt.Errorf("unsafe cgroup directory %s", dir.Name())
		}
	}
	st, err := stat(dir)
	if err != nil {
		return changed, err
	}
	if st.Uid != uint32(nodeUID) || st.Gid != uint32(nodeGID) {
		err := dir.Chown(nodeUID, nodeGID)
		return changed || err == nil, err
	}
	return changed, nil
}
