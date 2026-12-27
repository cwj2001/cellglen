package main

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const jailBinary = "/firecracker"

// Sources are detached bind mounts cloned from validated, pinned descriptors in
// the parent. Inherited ordinary f_path mounts belong to the old namespace and
// Linux refuses MS_BIND from them after CLONE_NEWNS. open_tree + move_mount
// preserves descriptor authority without ever re-resolving a node/VMM path.
type jailSpec struct {
	ID, RootPath                                                string
	Root, Out, Disk, Binary, Kernel, Backend, State, NetNS, UID int
	Devices                                                     [4]int
	Placeholders, VolumeImages                                  [firecracker.MaxVolumeSlots]int
	UFFD                                                        bool
	ReadOnlyDrives                                              [firecracker.MaxReadOnlyDrives]int `json:",omitzero"`
	SharedFSSock                                                int                                `json:",omitempty"`
	Vsock                                                       bool                               `json:",omitempty"`
	AirGapped                                                   bool                               `json:",omitempty"`
	DevDir                                                      bool                               `json:",omitempty"` // Devices[0] is the entire private tree.
	OOMScoreAdj                                                 int
}

func fdPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }
func cloneMount(source *os.File, readOnly bool) (*os.File, error) {
	fd, err := unix.OpenTree(int(source.Fd()), "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH)
	if err != nil {
		return nil, fmt.Errorf("clone pinned mount %s: %w", source.Name(), err)
	}
	f := os.NewFile(uintptr(fd), "mount")
	attr := unix.MountAttr{Propagation: unix.MS_PRIVATE}
	if readOnly {
		attr.Attr_set = unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV
	}
	// A detached clone initially inherits shared propagation. Privatize it
	// before attaching anything, or child mounts could propagate to the host.
	err = unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &attr)
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func attachMount(source, target int) error {
	return unix.MoveMount(source, "", target, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
}

func mountJailFile(root *os.File, source int, name string) error {
	target, err := beneath(root, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDONLY, 0600)
	if err != nil {
		return err
	}
	defer target.Close()
	if err := attachMount(source, int(target.Fd())); err != nil {
		return fmt.Errorf("attach %s: %w", name, err)
	}
	return nil
}

func (s jailSpec) mountRestore(root *os.File) error {
	if err := mountJailFile(root, s.State, "restore/snapshot.state"); err != nil {
		return err
	}
	target := "restore/snapshot.mem"
	if s.UFFD {
		// move_mount requires matching directory-ness, not matching file
		// types. Cover just the placeholder, never the API socket directory.
		target = firecracker.JailUFFDSock[1:]
	}
	return mountJailFile(root, s.Backend, target)
}

// Keep this order compatible with the native jailer's descriptor header.
var jailDevices = [...]string{"/dev/kvm", "/dev/net/tun", "/dev/null", "/dev/urandom"}

func (s jailSpec) cloneFlags() uintptr {
	flags := uintptr(unix.CLONE_NEWNS | unix.CLONE_NEWPID)
	if s.AirGapped && s.NetNS == -1 {
		flags |= unix.CLONE_NEWNET
	}
	return flags
}

// Both the JSON child and the VMMJ encoder enforce the same fd contract.
func (s jailSpec) validateDescriptors() error {
	valid := func(fd int) bool { return fd >= 4 && fd <= math.MaxInt32 }
	if !valid(s.Root) || !valid(s.Out) || !valid(s.Binary) || !valid(s.Disk) {
		return errors.New("invalid inherited jail fd")
	}
	if !valid(s.Kernel) && (s.State == 0 || s.Kernel != 0) {
		return errors.New("invalid inherited kernel fd")
	}
	if s.State == 0 {
		if s.Backend != 0 || s.UFFD {
			return errors.New("invalid cold boot descriptors")
		}
	} else if !valid(s.State) || !valid(s.Backend) {
		return errors.New("invalid jail restore descriptors")
	}
	if s.SharedFSSock != 0 && (!s.Vsock || !valid(s.SharedFSSock)) {
		return errors.New("invalid inherited sharedfs socket fd")
	}
	if s.AirGapped && (!s.Vsock || s.Devices[1] != 0) {
		return errors.New("invalid air-gapped jail network descriptors")
	}
	if !valid(s.NetNS) && !(s.AirGapped && s.NetNS == -1) {
		return errors.New("invalid inherited network namespace fd")
	}
	for i, fd := range s.Devices {
		if s.DevDir && i != 0 || s.AirGapped && i == 1 {
			if fd != 0 {
				return errors.New("unexpected inherited device fd")
			}
		} else if !valid(fd) {
			return errors.New("invalid inherited device fd")
		}
	}
	return nil
}

func (s jailSpec) mountDevices(root *os.File) error {
	if err := unix.Mkdirat(int(root.Fd()), "dev", 0755); err != nil {
		return err
	}
	if s.DevDir {
		if s.AirGapped {
			// Reject a swapped template, even if the header omits the TUN fd.
			var st unix.Stat_t
			if unix.Fstatat(s.Devices[0], "net", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
				return errors.New("unexpected network devices in air-gapped jail")
			}
		}
		target, err := beneath(root, "dev", unix.O_PATH|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		defer target.Close()
		return attachMount(s.Devices[0], int(target.Fd()))
	}
	if !s.AirGapped {
		if err := unix.Mkdirat(int(root.Fd()), "dev/net", 0755); err != nil {
			return err
		}
	}
	for i, path := range jailDevices {
		if s.Devices[i] != 0 {
			if err := mountJailFile(root, s.Devices[i], path[1:]); err != nil {
				return err
			}
		}
	}
	return nil
}

func setJailOOMScoreAdj(score int) error {
	var self [2]byte
	n, err := unix.Readlink("/proc/self", self[:])
	if err != nil || n != 1 || self[0] != '1' {
		return errors.New("private proc does not identify the jail as PID 1")
	}
	// Host CAP_SYS_RESOURCE is required to set the floor, not merely the score.
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return fmt.Errorf("read jail capabilities: %w", err)
	}
	if caps[0].Effective&(1<<unix.CAP_SYS_RESOURCE) == 0 {
		return errors.New("setting jail oom_score_adj floor requires CAP_SYS_RESOURCE")
	}

	const path = "/proc/1/oom_score_adj"
	const flags = unix.O_CLOEXEC | unix.O_NOFOLLOW
	var value [8]byte
	want := append(strconv.AppendInt(value[:0], int64(score), 10), '\n')
	fd, err := unix.Open(path, unix.O_WRONLY|flags, 0)
	if err != nil {
		return fmt.Errorf("open oom_score_adj for write: %w", err)
	}
	for {
		n, err = unix.Write(fd, want)
		if err != unix.EINTR {
			break
		}
	}
	if err = errors.Join(err, unix.Close(fd)); err != nil {
		return fmt.Errorf("write/close oom_score_adj: %w", err)
	}
	if n != len(want) {
		return errors.New("short oom_score_adj write")
	}
	fd, err = unix.Open(path, unix.O_RDONLY|flags, 0)
	if err != nil {
		return fmt.Errorf("open oom_score_adj for readback: %w", err)
	}
	var actual [8]byte
	for {
		n, err = unix.Read(fd, actual[:])
		if err != unix.EINTR {
			break
		}
	}
	if err = errors.Join(err, unix.Close(fd)); err != nil {
		return fmt.Errorf("read/close oom_score_adj: %w", err)
	}
	if !bytes.Equal(actual[:n], want) {
		return fmt.Errorf("oom_score_adj readback %q, want %q", actual[:n], want)
	}
	return nil
}

func enterJail(s jailSpec) error {
	runtime.LockOSThread()
	if err := s.validateDescriptors(); err != nil {
		return err
	}
	if s.OOMScoreAdj < 0 || s.OOMScoreAdj > 1000 {
		return errors.New("invalid jail oom_score_adj")
	}
	if s.NetNS != -1 {
		if err := unix.Setns(s.NetNS, unix.CLONE_NEWNET); err != nil {
			return err
		}
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	inherited := os.NewFile(uintptr(s.Root), "inherited-root")
	root, err := absolute(s.RootPath, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	// Only the configured fresh destination is reopened in this namespace; its
	// identity must match the root mount pinned by spawn. No source uses a path.
	before, err := statFile(inherited)
	if err != nil {
		root.Close()
		return err
	}
	target, err := statFile(root)
	if err != nil || before.Dev != target.Dev || before.Ino != target.Ino {
		root.Close()
		return errors.New("jail root identity changed")
	}
	err = attachMount(s.Root, int(root.Fd()))
	root.Close()
	if err != nil {
		return fmt.Errorf("attach jail root: %w", err)
	}
	root, err = absolute(s.RootPath, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer root.Close()
	rootFD := int(root.Fd())
	if err := s.mountDevices(root); err != nil {
		return err
	}
	for _, d := range []struct {
		name string
		mode uint32
		uid  int
	}{{"run", 0711, s.UID}, {"proc", 0555, 0}} {
		if err = unix.Mkdirat(rootFD, d.name, d.mode); err != nil {
			return err
		}
		f, e := beneath(root, d.name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		if d.uid != 0 {
			e = f.Chown(d.uid, d.uid)
		}
		f.Close()
		if e != nil {
			return e
		}
	}
	if err := mountJailFile(root, s.Binary, "firecracker"); err != nil {
		return err
	}
	if s.State == 0 {
		if err := mountJailFile(root, s.Kernel, "kernel"); err != nil {
			return err
		}
	}
	if err := mountJailFile(root, s.Disk, "rootfs.ext4"); err != nil {
		return err
	}
	if s.Placeholders[0] != 0 {
		for _, dir := range []string{"volumes", "attachments"} {
			if err := unix.Mkdirat(rootFD, dir, 0755); err != nil {
				return err
			}
		}
		for i, source := range s.Placeholders {
			if source == 0 {
				break
			}
			if err := mountJailFile(root, source, firecracker.JailVolumePlaceholder(i)[1:]); err != nil {
				return err
			}
			if image := s.VolumeImages[i]; image != 0 {
				if err := mountJailFile(root, image, firecracker.JailVolumeImage(i)[1:]); err != nil {
					return err
				}
			}
		}
	}
	if s.ReadOnlyDrives[0] != 0 {
		if err := unix.Mkdirat(rootFD, "shared", 0755); err != nil {
			return err
		}
		for i, source := range s.ReadOnlyDrives {
			if source == 0 {
				break
			}
			if err := mountJailFile(root, source, firecracker.JailReadOnlyDrive(i)[1:]); err != nil {
				return err
			}
		}
	}
	if s.Vsock {
		dir, err := mkdir(root, firecracker.JailVsockDir[1:], 0700, s.UID, s.UID)
		if err != nil {
			return err
		}
		dir.Close()
		if s.SharedFSSock != 0 {
			if err := mountJailFile(root, s.SharedFSSock, firecracker.JailSharedFSSock[1:]); err != nil {
				return err
			}
		}
	}
	out, err := mkdir(root, "out", 0700, 0, 0)
	if err != nil {
		return err
	}
	err = attachMount(s.Out, int(out.Fd()))
	out.Close()
	if err != nil {
		return fmt.Errorf("attach out: %w", err)
	}
	if s.State != 0 {
		if err := unix.Mkdirat(rootFD, "restore", 0755); err != nil {
			return err
		}
		if err := s.mountRestore(root); err != nil {
			return err
		}
	}
	proc, err := beneath(root, "proc", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	err = unix.Mount("proc", fdPath(int(proc.Fd())), "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	proc.Close()
	if err != nil {
		return err
	}
	if err = unix.Chdir(fdPath(rootFD)); err != nil {
		return err
	}
	if err = unix.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err = unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return err
	}
	if err = unix.Chdir("/"); err != nil {
		return err
	}
	if err = unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return err
	}
	for _, l := range []struct {
		r   int
		cur uint64
	}{{unix.RLIMIT_NOFILE, 256}, {unix.RLIMIT_CORE, 0}} {
		if err = unix.Setrlimit(l.r, &unix.Rlimit{Cur: l.cur, Max: l.cur}); err != nil {
			return err
		}
	}
	if err = setJailOOMScoreAdj(s.OOMScoreAdj); err != nil {
		return err
	}
	if err = syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err = syscall.Setgid(s.UID); err != nil {
		return err
	}
	if err = syscall.Setuid(s.UID); err != nil {
		return err
	}
	if err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if s.AirGapped && s.NetNS != -1 {
		attr := unix.LandlockRulesetAttr{Scoped: unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET}
		fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
		if errno != 0 {
			return errno
		}
		if _, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
			return errno
		}
		if err := unix.Close(int(fd)); err != nil {
			return err
		}
	}
	return syscall.Exec(jailBinary, []string{jailBinary, "--api-sock", "/run/api.sock", "--id", s.ID}, []string{"PATH=/"})
}
