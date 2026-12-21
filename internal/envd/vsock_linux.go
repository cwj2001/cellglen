// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	DefaultVsockPort uint32 = 49983
	VsockCIDAny      uint32 = 0xffffffff
	VsockPortAny     uint32 = 0xffffffff
)

var (
	ErrVsockUnsupported = errors.New("vsock unsupported")
	ErrInvalidVsockPort = errors.New("invalid vsock port")
)

type VsockAddr struct {
	CID  uint32
	Port uint32
}

func (VsockAddr) Network() string  { return "vsock" }
func (a VsockAddr) String() string { return fmt.Sprintf("%d:%d", a.CID, a.Port) }

func IsVsockUnsupported(err error) bool {
	return errors.Is(err, ErrVsockUnsupported) || errors.Is(err, unix.EAFNOSUPPORT) ||
		errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO)
}

func vsockError(op string, err error) error {
	if IsVsockUnsupported(err) {
		return fmt.Errorf("%s: %w: %w", op, ErrVsockUnsupported, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func ProbeVsockDevice(devPath string) (uint32, error) {
	if devPath == "" {
		devPath = "/dev/vsock"
	}
	fd, err := unix.Open(devPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("open %s: %w: %w", devPath, ErrVsockUnsupported, err)
		}
		return 0, vsockError("open "+devPath, err)
	}
	defer unix.Close(fd)
	cid, err := unix.IoctlGetUint32(fd, unix.IOCTL_VM_SOCKETS_GET_LOCAL_CID)
	if err != nil {
		return 0, vsockError("get local vsock CID", err)
	}
	return cid, nil
}

func ListenVsock(port uint32) (net.Listener, error) {
	return ListenVsockCID(VsockCIDAny, port)
}

func ListenVsockCID(cid, port uint32) (net.Listener, error) {
	return listenVsockWith(cid, port, unix.Socket)
}

const vsockFlags = unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC

func listenVsockWith(cid, port uint32, socket func(int, int, int) (int, error)) (net.Listener, error) {
	if port == 0 {
		return nil, ErrInvalidVsockPort
	}
	fd, err := socket(unix.AF_VSOCK, unix.SOCK_STREAM|vsockFlags, 0)
	if err != nil {
		return nil, vsockError("vsock socket", err)
	}
	if err = unix.Bind(fd, &unix.SockaddrVM{CID: cid, Port: port}); err == nil {
		err = unix.Listen(fd, 128)
	}
	if err != nil {
		unix.Close(fd)
		return nil, vsockError("listen vsock", err)
	}
	addr, err := localVsockAddr(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "vsock-listener")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &vsockListener{file: file, raw: raw, addr: addr}, nil
}

func localVsockAddr(fd int) (VsockAddr, error) {
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return VsockAddr{}, vsockError("vsock getsockname", err)
	}
	vm := sa.(*unix.SockaddrVM)
	return VsockAddr{vm.CID, vm.Port}, nil
}

// TryListenVsock distinguishes a missing transport from a broken binding.
func TryListenVsock(port uint32) (net.Listener, bool, error) {
	return tryListenVsockWith(port, ListenVsock)
}

func tryListenVsockWith(port uint32, listen func(uint32) (net.Listener, error)) (net.Listener, bool, error) {
	ln, err := listen(port)
	if IsVsockUnsupported(err) {
		return nil, false, nil
	}
	return ln, err == nil, err
}

func ListenVsockOrFallback(port uint32, fallback func() (net.Listener, error)) (net.Listener, bool, error) {
	return listenVsockOrFallbackWith(port, TryListenVsock, fallback)
}

func listenVsockOrFallbackWith(port uint32, try func(uint32) (net.Listener, bool, error), fallback func() (net.Listener, error)) (net.Listener, bool, error) {
	ln, ok, err := try(port)
	if ok || err != nil {
		return ln, ok, err
	}
	if fallback == nil {
		return nil, false, ErrVsockUnsupported
	}
	ln, err = fallback()
	return ln, false, err
}

type vsockListener struct {
	file   *os.File
	raw    syscall.RawConn
	addr   VsockAddr
	closed atomic.Bool
}

func (l *vsockListener) Addr() net.Addr { return l.addr }

func (l *vsockListener) Close() error {
	l.closed.Store(true)
	return l.file.Close()
}

func (l *vsockListener) Accept() (net.Conn, error) {
	var fd int
	var peer unix.Sockaddr
	var err error
	// Read pins the descriptor through accept4 and parks on the runtime
	// poller on EAGAIN. Closing the file wakes all waiting readers.
	pollErr := l.raw.Read(func(s uintptr) bool {
		for {
			fd, peer, err = unix.Accept4(int(s), vsockFlags)
			if err != unix.EINTR {
				return err != unix.EAGAIN // also EWOULDBLOCK on Linux
			}
		}
	})
	if pollErr != nil {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		return nil, pollErr
	}
	if err != nil {
		return nil, os.NewSyscallError("accept4", err)
	}
	local, err := localVsockAddr(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	vm := peer.(*unix.SockaddrVM)
	return &vsockConn{File: os.NewFile(uintptr(fd), "vsock"), local: local, remote: VsockAddr{vm.CID, vm.Port}}, nil
}

type vsockConn struct {
	*os.File
	local, remote VsockAddr
}

func unwrapPathErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return pe.Err
	}
	return err
}

func (c *vsockConn) Read(p []byte) (int, error) {
	n, err := c.File.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, &net.OpError{Op: "read", Net: "vsock", Source: c.local, Addr: c.remote, Err: unwrapPathErr(err)}
	}
	return n, err
}

func (c *vsockConn) Write(p []byte) (int, error) {
	n, err := c.File.Write(p)
	if err != nil {
		return n, &net.OpError{Op: "write", Net: "vsock", Source: c.local, Addr: c.remote, Err: unwrapPathErr(err)}
	}
	return n, err
}

func (c *vsockConn) LocalAddr() net.Addr  { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr { return c.remote }
func (c *vsockConn) CloseWrite() error    { return c.shutdown(unix.SHUT_WR) }
func (c *vsockConn) CloseRead() error     { return c.shutdown(unix.SHUT_RD) }

func (c *vsockConn) shutdown(how int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := raw.Control(func(fd uintptr) { opErr = unix.Shutdown(int(fd), how) }); err != nil {
		return err
	}
	return opErr
}
