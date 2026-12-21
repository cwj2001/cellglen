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
}

func (ns *jailNamespaces) close() {
	if ns.launch != nil {
		close(ns.launch)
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
	for range min(4, runtime.GOMAXPROCS(0)) {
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
	return nil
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
