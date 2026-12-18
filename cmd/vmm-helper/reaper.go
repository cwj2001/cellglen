package main

import (
	"encoding/binary"
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// pidfdReaper reaps detached long-lived children (jailed VMMs and proxies)
// spawned by `vmm-helper daemon` using a single epoll loop over pidfds.
//
// Why not `go cmd.Wait()`? Each blocking wait4(2) pins an OS thread (M), which
// would explode to thousands of OS threads at high sandbox density.
// Why not `SIGCHLD` + `wait4(-1)`? That would steal exit statuses from
// short-lived `exec.Command("nft"|"ip"|"capture-copy").Run()` calls.
// Tracking exact detached PIDs via pidfd + epoll uses 1 OS thread total for
// 32,767 VMs, reaps immediately on full thread-group exit, and leaves live VMs
// untouched (reparented to PID 1) when the daemon shuts down.
type pidfdReaper struct {
	epfd   int
	wakefd int

	mu        sync.Mutex
	closed    bool
	byFD      map[int]int
	closeOnce sync.Once

	done chan struct{}
}

func fallbackReap(pid int) {
	go func() {
		for {
			var ws unix.WaitStatus
			_, werr := unix.Wait4(pid, &ws, 0, nil)
			if !errors.Is(werr, unix.EINTR) {
				return
			}
		}
	}()
}

func newPidfdReaper() (*pidfdReaper, error) {
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	wakefd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(epfd)
		return nil, err
	}
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, wakefd, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(wakefd),
	}); err != nil {
		_ = unix.Close(wakefd)
		_ = unix.Close(epfd)
		return nil, err
	}
	r := &pidfdReaper{
		epfd:   epfd,
		wakefd: wakefd,
		byFD:   make(map[int]int),
		done:   make(chan struct{}),
	}
	go r.loop()
	return r, nil
}

// Watch registers a detached child PID spawned by this process to be reaped
// asynchronously as soon as its whole thread group exits.
func (r *pidfdReaper) Watch(pid int) {
	if r == nil || pid <= 0 {
		return
	}
	pfd, err := unix.PidfdOpen(pid, unix.PIDFD_NONBLOCK)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EINVAL) {
			// Child may already be reaped or invalid; try one non-blocking reap just in case.
			var ws unix.WaitStatus
			_, _ = unix.Wait4(pid, &ws, unix.WNOHANG, nil)
			return
		}
		// Transient resource error (e.g. EMFILE/ENFILE/ENOSYS): fall back to
		// targeted blocking reap so this child never lingers as a zombie.
		fallbackReap(pid)
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = unix.Close(pfd)
		return
	}
	r.byFD[pfd] = pid
	err = unix.EpollCtl(r.epfd, unix.EPOLL_CTL_ADD, pfd, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(pfd),
	})
	if err != nil {
		delete(r.byFD, pfd)
		r.mu.Unlock()
		_ = unix.Close(pfd)
		// Fallback reap for this specific child without leaking a zombie.
		fallbackReap(pid)
		return
	}
	r.mu.Unlock()
}

func (r *pidfdReaper) loop() {
	defer close(r.done)
	events := make([]unix.EpollEvent, 64)
	for {
		n, err := unix.EpollWait(r.epfd, events, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			r.mu.Lock()
			r.closed = true
			for pfd := range r.byFD {
				_ = unix.Close(pfd)
				delete(r.byFD, pfd)
			}
			r.mu.Unlock()
			return
		}
		for i := range n {
			fd := int(events[i].Fd)
			if fd == r.wakefd {
				var buf [8]byte
				_, _ = unix.Read(r.wakefd, buf[:])
				r.mu.Lock()
				closed := r.closed
				r.mu.Unlock()
				if closed {
					return
				}
				continue
			}
			r.reapFD(fd)
		}
	}
}

func (r *pidfdReaper) reapFD(pfd int) {
	r.mu.Lock()
	pid, ok := r.byFD[pfd]
	r.mu.Unlock()
	if !ok {
		return
	}
	for {
		var ws unix.WaitStatus
		wpid, err := unix.Wait4(pid, &ws, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if wpid == 0 && err == nil {
			// Process has not yet transitioned to reapable state; keep watching.
			return
		}
		break
	}
	r.mu.Lock()
	if _, still := r.byFD[pfd]; still {
		delete(r.byFD, pfd)
		_ = unix.EpollCtl(r.epfd, unix.EPOLL_CTL_DEL, pfd, nil)
		_ = unix.Close(pfd)
	}
	r.mu.Unlock()
}

// Close stops the reaper loop and closes all tracked pidfds without signaling
// any live children (the kernel reparents live VMs to PID 1 on daemon exit).
func (r *pidfdReaper) Close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		r.mu.Lock()
		if !r.closed {
			r.closed = true
			var one [8]byte
			binary.NativeEndian.PutUint64(one[:], 1)
			_, _ = unix.Write(r.wakefd, one[:])
		}
		r.mu.Unlock()

		<-r.done

		r.mu.Lock()
		for pfd := range r.byFD {
			_ = unix.Close(pfd)
			delete(r.byFD, pfd)
		}
		r.mu.Unlock()
		_ = unix.Close(r.wakefd)
		_ = unix.Close(r.epfd)
	})
}
