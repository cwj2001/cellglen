package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// Owned once by the daemon, never by an individual policy generation. The
// zero value is the one-shot helper: clone both private namespaces directly.
type jailNamespaces struct {
	emptyNet *os.File
	launch   chan func()
	dev      chan devClone
}

func (ns *jailNamespaces) close() {
	if ns.launch != nil {
		close(ns.launch)
	}
	if ns.dev != nil {
		close(ns.dev)
	}
	if ns.emptyNet != nil {
		ns.emptyNet.Close()
	}
}

func canShareEmptyNet() bool {
	// Even with lo down, a netns shares abstract Unix sockets. Only share
	// when the jailer can isolate them with a fresh Landlock ABI v6 scope.
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	return errno == 0 && abi >= 6
}

func newEmptyNetNS() (*os.File, error) {
	var ns *os.File
	err := onDisposableThread(func() error {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			return err
		}
		links, err := net.Interfaces()
		if err != nil {
			return err
		}
		if len(links) != 1 || links[0].Name != "lo" || links[0].Flags&net.FlagUp != 0 {
			return errors.New("unexpected links in empty jail namespace")
		}
		ns, err = os.Open("/proc/thread-self/ns/net")
		return err
	})
	return ns, err
}

func jailLauncherCount(procs int) int {
	return min(16, max(min(4, procs), procs/2))
}

func (ns *jailNamespaces) init() error {
	if canShareEmptyNet() {
		var err error
		ns.emptyNet, err = newEmptyNetNS()
		if err != nil {
			return err
		}
	}
	// Reuse a small number of launch threads, not one per VM. Joining an
	// existing mount namespace would require granting CAP_SYS_CHROOT.
	ns.launch = make(chan func())
	ready := make(chan error)
	for range jailLauncherCount(runtime.GOMAXPROCS(0)) {
		go func() {
			runtime.LockOSThread()
			err := prepareJailMounts()
			ready <- err
			if err == nil {
				for launch := range ns.launch {
					launch()
				}
			}
		}()
		if err := <-ready; err != nil {
			ns.close()
			return err
		}
	}
	ns.dev = startDevTemplates(jailDevices)
	return nil
}

type devClone struct {
	airGapped bool
	reply     chan *os.File
}

// OPEN_TREE_CLONE requires the source mount to belong to the calling
// thread's namespace. Keep the templates in one private launcher thread,
// separate from cmd.Start so CLONE_NEWNS never copies either template.
func startDevTemplates(sources [4]string) chan devClone {
	ready := make(chan chan devClone)
	go func() {
		runtime.LockOSThread()
		root, err := privateDevRoot()
		if err != nil {
			ready <- nil
			return
		}
		defer root.Close()
		networked := buildDevTemplate(root, "networked", false, sources)
		isolated := buildDevTemplate(root, "isolated", true, sources)
		if networked == nil && isolated == nil {
			ready <- nil
			return
		}
		if networked != nil {
			defer networked.Close()
		}
		if isolated != nil {
			defer isolated.Close()
		}
		// Read-only does not prevent O_RDWR on character devices. NODEV would.
		attr := unix.MountAttr{Propagation: unix.MS_PRIVATE, Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID}
		if unix.MountSetattr(int(root.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &attr) != nil {
			ready <- nil
			return
		}
		requests := make(chan devClone)
		ready <- requests
		for req := range requests {
			dir := networked
			if req.airGapped {
				dir = isolated
			}
			var tree *os.File
			if dir != nil {
				fd, err := unix.OpenTree(int(dir.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
				if err == nil {
					tree = os.NewFile(uintptr(fd), "jail-dev")
				}
			}
			req.reply <- tree
		}
	}()
	return <-ready
}

// Cover only the private launcher's already hidden netns directory. No
// template names or mounts are ever created on a host filesystem.
func privateDevRoot() (*os.File, error) {
	if err := prepareJailMounts(); err != nil {
		return nil, err
	}
	target, err := openNetnsDir()
	if err != nil {
		return nil, err
	}
	defer target.Close()
	fs, err := unix.Fsopen("tmpfs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fs)
	if err := unix.FsconfigSetString(fs, "mode", "0700"); err != nil {
		return nil, err
	}
	if err := unix.FsconfigCreate(fs); err != nil {
		return nil, err
	}
	fd, err := unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NOEXEC)
	if err != nil {
		return nil, err
	}
	if err := attachMount(fd, int(target.Fd())); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "jail-dev-templates"), nil
}

func buildDevTemplate(root *os.File, name string, airGapped bool, sources [4]string) *os.File {
	dir, err := mkdir(root, name, 0755, 0, 0)
	if err != nil {
		return nil
	}
	if !airGapped {
		err = unix.Mkdirat(int(dir.Fd()), "net", 0755)
	}
	if err == nil {
		err = cloneJailDevices(airGapped, sources, func(i int, mount *os.File) error {
			defer mount.Close()
			return mountJailFile(dir, int(mount.Fd()), jailDevices[i][len("/dev/"):])
		})
	}
	if err != nil {
		dir.Close()
		return nil // Never publish an incomplete subtree.
	}
	return dir
}

func cloneJailDevices(airGapped bool, sources [4]string, take func(int, *os.File) error) error {
	for i, path := range sources {
		if airGapped && jailDevices[i] == "/dev/net/tun" {
			continue
		}
		device, err := absolute(path, unix.O_PATH)
		if err != nil {
			return err
		}
		st, err := statFile(device)
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
			device.Close()
			return errors.New("invalid jail character device")
		}
		mount, err := cloneMount(device, false)
		device.Close()
		if err != nil {
			return err
		}
		if err := take(i, mount); err != nil {
			return err
		}
	}
	return nil
}

func (ns jailNamespaces) stageDevices(s *jailSpec, sources [4]string, inherit func(*os.File) int) error {
	if ns.dev != nil {
		reply := make(chan *os.File)
		ns.dev <- devClone{s.AirGapped, reply}
		if tree := <-reply; tree != nil {
			s.DevDir, s.Devices[0] = true, inherit(tree)
			return nil
		}
	}
	// One-shot helper, unavailable template or unsupported recursive clone.
	return cloneJailDevices(s.AirGapped, sources, func(i int, mount *os.File) error {
		s.Devices[i] = inherit(mount)
		return nil
	})
}

// Linux copies even unbindable mounts on CLONE_NEWNS. Seed a private launch
// view before warming, detach pre-existing slot mounts there, and keep future
// mounts out. Never change propagation or remove names in the host's /run.
func prepareJailMounts() error {
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return err
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	// A recursive bind over a populated directory hides the original slot
	// mounts without releasing them. Peel off all such layers in this copy.
	var dir *os.File
	for {
		var err error
		dir, err = openNetnsDir()
		if err != nil {
			return err
		}
		err = unix.Unmount(fdPath(int(dir.Fd())), unix.MNT_DETACH)
		if err == unix.EINVAL { // plain directory, possibly with slot mounts
			break
		}
		dir.Close()
		if err != nil {
			return err
		}
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "cgvm-") {
			continue
		}
		f, err := beneath(dir, name, unix.O_PATH, 0)
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return err
		}
		err = unix.Unmount(fdPath(int(f.Fd())), unix.MNT_DETACH)
		f.Close()
		if err != nil && err != unix.EINVAL {
			return err
		}
	}
	path := fdPath(int(dir.Fd()))
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	return unix.Mount("", netnsDir, "", unix.MS_UNBINDABLE, "")
}

func (ns jailNamespaces) start(cmd *exec.Cmd) error {
	if ns.launch == nil {
		return cmd.Start()
	}
	done := make(chan error, 1)
	ns.launch <- func() { done <- cmd.Start() }
	return <-done
}
