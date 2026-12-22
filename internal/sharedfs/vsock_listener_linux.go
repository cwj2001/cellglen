//go:build linux

package sharedfs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// ServeSandbox binds the guest-to-host stream endpoint. The context must
// span the VM lifetime, not just the HTTP request starting it.
func (m *Manager) ServeSandbox(ctx context.Context, sandboxID, socketPath string, specs []firecracker.SharedDirMountSpec) (*Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := m.newServerLocked(sandboxID, specs, true)
	if err != nil {
		return nil, err
	}
	ln, cleanup, err := listenSocket(socketPath)
	if err != nil {
		return nil, errors.Join(err, m.removeServerLocked(s))
	}
	s.mu.Lock()
	s.closeListener = cleanup
	s.acceptDone = make(chan struct{})
	s.stopCancel = context.AfterFunc(ctx, func() { s.Close() })
	s.mu.Unlock()
	go s.accept(ln)
	return s, nil
}

func (s *Server) accept(ln net.Listener) {
	defer s.Close()
	defer close(s.acceptDone)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// Reserve the slot before spawning anything, even for idle peers.
		if err := s.admit(conn); err != nil {
			conn.Close()
			continue
		}
		go s.run(conn)
	}
}

// Keep the directory descriptor until unlink. This both avoids sun_path's
// short length limit and prevents cleanup following a replacement parent.
func listenSocket(p string) (*net.UnixListener, func() error, error) {
	if !canonical(p) {
		return nil, nil, unix.EINVAL
	}
	dir, err := pinDir(filepath.Dir(p))
	if err != nil {
		return nil, nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(dir, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		unix.Close(dir)
		if err == nil {
			err = unix.EACCES
		}
		return nil, nil, err
	}
	name := filepath.Base(p)
	short := fmt.Sprintf("/proc/self/fd/%d/%s", dir, name)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: short, Net: "unix"})
	if err != nil {
		unix.Close(dir)
		return nil, nil, err
	}
	ln.SetUnlinkOnClose(false)
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		ln.Close()
		unix.Close(dir)
		if err == nil {
			err = unix.EINVAL
		}
		return nil, nil, err
	}
	cleanup := func() error {
		closeErr := ln.Close()
		var current unix.Stat_t
		err := unix.Fstatat(dir, name, &current, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil && st.Ino == current.Ino && st.Dev == current.Dev {
			err = unix.Unlinkat(dir, name, 0)
		}
		if errors.Is(err, unix.ENOENT) {
			err = nil
		}
		return errors.Join(closeErr, err, unix.Close(dir))
	}
	if err := unix.Fchmodat(dir, name, 0600, 0); err != nil {
		return nil, nil, errors.Join(err, cleanup())
	}
	return ln, cleanup, nil
}
