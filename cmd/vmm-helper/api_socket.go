package main

import (
	"errors"
	"os"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

var errAPISocketExit = errors.New("VMM exited before creating API socket; inspect serial.log")
var errAPISocketTimeout = errors.New("VMM control socket timeout")

func waitAPISocket(root *os.File, run firecracker.RunIdentity, deadline time.Time) (*os.File, error) {
	return waitAPISocketWithInotify(root, run, deadline, unix.InotifyInit1, unix.InotifyAddWatch)
}

// Notifications are wakeups, never proof. Watch the pinned parent before
// looking for run, then watch run before looking for the socket. Rechecking
// after every event (including IN_Q_OVERFLOW) also covers both creation races.
func waitAPISocketWithInotify(root *os.File, run firecracker.RunIdentity, deadline time.Time,
	inotifyInit func(int) (int, error), inotifyAddWatch func(int, string, uint32) (int, error),
) (*os.File, error) {
	pidfd, err := unix.PidfdOpen(run.PID, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil, errAPISocketExit
	}
	if err != nil {
		return nil, err
	}
	defer unix.Close(pidfd)
	if alive, err := live(run); err != nil || !alive {
		return nil, errAPISocketExit
	}
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	defer unix.Close(epfd)
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, pidfd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(pidfd)}); err != nil {
		return nil, err
	}

	// A spawn burst can exhaust the UID's instance or watch limit.
	// With infd == -1, poll only the path; pidfd still wakes epoll on exit.
	infd, err := inotifyInit(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		if !inotifyExhausted(err) {
			return nil, err
		}
		infd = -1
	}
	closeInotify := func() {
		if infd >= 0 {
			// Closing the sole descriptor also removes it from epoll.
			unix.Close(infd)
			infd = -1
		}
	}
	defer closeInotify()
	watch := func(dir *os.File) error {
		_, err := inotifyAddWatch(infd, fdPath(int(dir.Fd())), unix.IN_ONLYDIR|unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF)
		if inotifyExhausted(err) {
			closeInotify()
			return nil
		}
		return err
	}
	if infd >= 0 {
		if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, infd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(infd)}); err != nil {
			return nil, err
		}
		if err := watch(root); err != nil {
			return nil, err
		}
	}
	var events [2]unix.EpollEvent
	var buf [4096]byte
	for time.Now().Before(deadline) {
		var err error
		if infd >= 0 {
			var dir *os.File
			dir, err = beneath(root, "run", unix.O_PATH|unix.O_DIRECTORY, 0)
			if err == nil {
				err = watch(dir)
				dir.Close()
			}
		}
		if err == nil {
			sock, openErr := beneath(root, "run/api.sock", unix.O_PATH, 0)
			if openErr == nil {
				st, statErr := statFile(sock)
				if statErr == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK {
					return sock, nil
				}
				sock.Close()
				return nil, errors.Join(errors.New("invalid VMM control socket"), statErr)
			}
			err = openErr
		}
		if !errors.Is(err, unix.ENOENT) {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		if infd < 0 {
			remaining = min(remaining, time.Millisecond)
		}
		n, err := unix.EpollWait(epfd, events[:], int((remaining+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, event := range events[:n] {
			if event.Fd == int32(pidfd) {
				return nil, errAPISocketExit
			}
			// A bounded read is sufficient with level-triggered epoll.
			if _, err := unix.Read(infd, buf[:]); err != nil && err != unix.EAGAIN && err != unix.EINTR {
				return nil, err
			}
		}
	}
	return nil, errAPISocketTimeout
}

func inotifyExhausted(err error) bool {
	return errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENOSPC)
}
