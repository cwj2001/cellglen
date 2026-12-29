package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Keep the child alive until the test has observed the exact wait owner.
func startReaperChild(t *testing.T) (*exec.Cmd, io.WriteCloser) {
	t.Helper()
	cmd := exec.Command("cat")
	in, err := cmd.StdinPipe()
	uffdMust(t, err)
	uffdMust(t, cmd.Start())
	t.Cleanup(func() {
		_ = in.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	})
	return cmd, in
}

func TestPidfdSpuriousReadinessHandsOffOnlyThatChild(t *testing.T) {
	r, err := newPidfdReaper()
	uffdMust(t, err)
	defer r.Close()
	cmd, release := startReaperChild(t)
	other, releaseOther := startReaperChild(t)
	log, err := os.CreateTemp(t.TempDir(), "serial-")
	uffdMust(t, err)
	reader, err := os.Open(log.Name())
	uffdMust(t, err)
	defer reader.Close()
	r.watch(detachedChild{pid: cmd.Process.Pid, serial: log})
	r.Watch(other.Process.Pid)
	r.mu.Lock()
	fd := -1
	for pfd, child := range r.byFD {
		if child.pid == cmd.Process.Pid {
			fd = pfd
		}
	}
	r.mu.Unlock()
	if fd < 0 {
		t.Fatal("missing live child watch")
	}
	// Simulate EPOLLIN before a wait status exists. A duplicate event
	// must not create another waiter or retire the other child's watch.
	r.reapFD(fd)
	r.reapFD(fd)
	r.mu.Lock()
	_, armed := r.byFD[fd]
	remaining := len(r.byFD)
	r.mu.Unlock()
	if armed || remaining != 1 {
		t.Fatalf("spurious watch still armed=%t, remaining=%d", armed, remaining)
	}
	r.Close()
	uffdMust(t, release.Close())
	waitForNetwork(t, func() bool { return errors.Is(unix.Kill(cmd.Process.Pid, 0), unix.ESRCH) })
	waitForNetwork(t, func() bool { _, err := log.Stat(); return errors.Is(err, os.ErrClosed) })
	status, _, ok := firecracker.VMExit(reader)
	if !ok || !status.Exited() || status.ExitStatus() != 0 {
		t.Fatalf("handoff lost wait status: %v, recorded=%t", status, ok)
	}
	uffdMust(t, releaseOther.Close())
	uffdMust(t, other.Wait()) // No fallback waiter stole this status after Close.
}

func TestFatalEpollWaitStopsDaemonWithoutTakingLiveChildren(t *testing.T) {
	// Start the loop with an invalid epoll descriptor, not by closing a
	// descriptor concurrently with a real blocked epoll_wait on another M.
	r := &pidfdReaper{epfd: -1, wakefd: -1, byFD: make(map[int]detachedChild),
		done: make(chan struct{}), fatal: make(chan error, 1)}
	var children []*exec.Cmd
	var inputs []io.WriteCloser
	for range 3 {
		cmd, input := startReaperChild(t)
		pfd, err := unix.PidfdOpen(cmd.Process.Pid, unix.PIDFD_NONBLOCK)
		uffdMust(t, err)
		r.byFD[pfd] = detachedChild{pid: cmd.Process.Pid}
		children, inputs = append(children, cmd), append(inputs, input)
	}
	sock := filepath.Join(shortSocketDir(t), "reaper.sock")
	ln, dev, ino, err := bindDaemonSocket(sock, nonRootTestDaemonID(os.Getegid()), false)
	uffdMust(t, err)
	defer unlinkOwnedSocket(sock, dev, ino)
	defer ln.Close()
	d := newDaemonServer(sock, "", r)
	stopped := make(chan error, 1)
	go func() { stopped <- d.serve(t.Context(), ln) }()
	go r.loop()
	defer r.Close()
	select {
	case err := <-stopped:
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("fatal wait not propagated: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daemon kept accepting after epoll_wait failed")
	}
	late, err := os.CreateTemp(t.TempDir(), "late-")
	uffdMust(t, err)
	r.watch(detachedChild{pid: children[0].Process.Pid, serial: late})
	if _, err := late.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("accepted a new watch after fatal error: %v", err)
	}
	r.Close()
	for i, cmd := range children {
		uffdMust(t, inputs[i].Close())
		uffdMust(t, cmd.Wait()) // All children survived, no bulk blocking waiters.
	}
}
