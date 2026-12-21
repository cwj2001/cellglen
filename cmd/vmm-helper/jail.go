package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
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
	Vsock                                                       bool                               `json:",omitempty"`
	AirGapped                                                   bool                               `json:",omitempty"`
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

func (s jailSpec) validateNetwork() error {
	if s.AirGapped {
		if !s.Vsock || s.Devices[1] != 0 {
			return errors.New("invalid air-gapped jail network descriptors")
		}
		if s.NetNS == -1 {
			return nil
		}
	}
	if s.NetNS < 4 {
		return errors.New("invalid inherited network namespace fd")
	}
	return nil
}

func enterJail(s jailSpec) error {
	runtime.LockOSThread()
	if err := s.validateNetwork(); err != nil {
		return err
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
	for _, d := range []struct {
		name string
		mode uint32
		uid  int
	}{{"dev", 0755, 0}, {"restore", 0755, 0}, {"run", 0711, s.UID}, {"proc", 0555, 0}} {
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
	if !s.AirGapped {
		if err := unix.Mkdirat(rootFD, "dev/net", 0755); err != nil {
			return err
		}
	}
	for i, path := range jailDevices {
		if s.AirGapped && path == "/dev/net/tun" {
			continue
		}
		if err := mountJailFile(root, s.Devices[i], path[1:]); err != nil {
			return err
		}
	}
	for _, e := range []struct {
		source int
		name   string
	}{{s.Binary, "firecracker"}, {s.Kernel, "kernel"}, {s.Disk, "rootfs.ext4"}} {
		if err := mountJailFile(root, e.source, e.name); err != nil {
			return err
		}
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
