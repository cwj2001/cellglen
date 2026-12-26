// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// The guest initiates this connection. There is no text handshake and no
// DNS, TCP, or network-namespace fallback, even on a guest with a NIC.
func dialSharedFS(ctx context.Context) (net.Conn, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|vsockFlags, 0)
	if err != nil {
		return nil, vsockError("sharedfs socket", err)
	}
	peer := VsockAddr{CID: firecracker.VsockHostCID, Port: firecracker.SharedFSVsockPort}
	err = unix.Connect(fd, &unix.SockaddrVM{CID: peer.CID, Port: peer.Port})
	if err == unix.EINPROGRESS {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if err = ctx.Err(); err != nil {
				break
			}
			if time.Now().After(deadline) {
				err = unix.ETIMEDOUT
				break
			}
			var n int
			n, err = unix.Poll(poll, 100)
			if err == unix.EINTR || (err == nil && n == 0) {
				continue
			}
			if err == nil {
				var code int
				code, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
				if err == nil && code != 0 {
					err = syscall.Errno(code)
				}
			}
			break
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, vsockError("connect sharedfs", err)
	}
	local, err := localVsockAddr(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &vsockConn{File: os.NewFile(uintptr(fd), "sharedfs-vsock"), local: local, remote: peer}, nil
}

// Pin the destination without crossing a guest-created symlink (including
// an alias of /etc or /proc). mkdirat receives only validated components.
func sharedMountpoint(p string) (int, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, err
	}
	how := unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS}
	for component := range strings.SplitSeq(p[1:], "/") {
		next, err := unix.Openat2(fd, component, &how)
		if err == unix.ENOENT {
			if err = unix.Mkdirat(fd, component, 0755); err == nil || err == unix.EEXIST {
				next, err = unix.Openat2(fd, component, &how)
			}
		}
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

type sharedFuseMount struct {
	spec   firecracker.SharedDirMountSpec
	dial   func(context.Context) (net.Conn, error)
	dev    *os.File
	fs     *sharedFuse
	client *sharedfs.Client // changed only by the bootstrap/close holder of initLock
	done   chan struct{}
}

func (m *sharedFuseMount) openClient(ctx context.Context) (*sharedfs.Client, bool, error) {
	conn, err := m.dial(ctx)
	if err != nil {
		return nil, false, err
	}
	client := sharedfs.NewClient(conn)
	stop := context.AfterFunc(ctx, func() { client.Close() })
	ro, err := client.Hello(m.spec.GrantKey())
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		client.Close()
		return nil, false, err
	}
	return client, ro || m.spec.ReadOnly, nil
}

func mountSharedFS(ctx context.Context, spec firecracker.SharedDirMountSpec) (sharedMount, error) {
	m := &sharedFuseMount{spec: spec, dial: dialSharedFS}
	client, ro, err := m.openClient(ctx)
	if err != nil {
		return nil, err
	}
	target, err := sharedMountpoint(spec.GuestPath)
	if err != nil {
		client.Close()
		return nil, err
	}
	defer unix.Close(target)
	fd, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		client.Close()
		return nil, err
	}
	flags := uintptr(unix.MS_NODEV | unix.MS_NOSUID)
	if ro {
		flags |= unix.MS_RDONLY
	}
	opts := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,max_read=%d", fd, sharedfs.MaxIOSize)
	guestPath := fmt.Sprintf("/proc/self/fd/%d", target)
	if err := unix.Mount("cellglen-sharedfs", guestPath, "fuse.cellglen-sharedfs", flags, opts); err != nil {
		unix.Close(fd)
		client.Close()
		return nil, err
	}
	fs := newSharedFuse(client, ro)
	m.dev, m.fs, m.client, m.done = os.NewFile(uintptr(fd), "fuse"), fs, client, make(chan struct{})
	go func() {
		defer close(m.done)
		defer m.dev.Close()
		fs.serve(m.dev)
		fs.mu.Lock()
		fs.stopped = true
		fs.client.Close()
		fs.mu.Unlock()
	}()
	return m, nil
}

func (m *sharedFuseMount) reconnect(ctx context.Context) error {
	client, ro, err := m.openClient(ctx)
	if err != nil {
		return err
	}
	if ro != m.fs.readOnly {
		client.Close()
		return unix.EACCES
	}
	m.client.Close() // interrupt any RPC on the old stream before taking fs.mu
	if err := m.fs.replaceClient(client); err != nil {
		client.Close()
		return err
	}
	m.client = client
	return nil
}

func (m *sharedFuseMount) Close() error {
	m.client.Close() // also interrupts an in-flight RPC
	err := unix.Unmount(m.spec.GuestPath, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW)
	m.dev.Close()
	<-m.done
	if err == unix.ENOENT || err == unix.EINVAL {
		return nil
	}
	return err
}

// Linux uapi/linux/fuse.h. All offsets below are fixed ABI offsets, not Go
// struct layouts. Negotiate 7.12 through 7.31, without writeback or readdirplus.
const (
	fuseLookup      = 1
	fuseForget      = 2
	fuseGetattr     = 3
	fuseSetattr     = 4
	fuseReadlink    = 5
	fuseSymlink     = 6
	fuseMkdir       = 9
	fuseUnlink      = 10
	fuseRmdir       = 11
	fuseRename      = 12
	fuseOpen        = 14
	fuseRead        = 15
	fuseWrite       = 16
	fuseStatfs      = 17
	fuseRelease     = 18
	fuseFsync       = 20
	fuseFlush       = 25
	fuseInit        = 26
	fuseOpendir     = 27
	fuseReaddir     = 28
	fuseReleasedir  = 29
	fuseFsyncdir    = 30
	fuseAccess      = 34
	fuseCreate      = 35
	fuseDestroy     = 38
	fuseBatchForget = 42
	fuseRename2     = 45

	fuseInHeader  = 40
	fuseOutHeader = 16
	fuseMinor     = 31
	fuseRoot      = 1
)

var fuseABI = binary.NativeEndian

type fuseNode struct {
	id, ino     uint64
	refs, opens uint64
	path        string // empty after unlink or replacement; handles remain usable
}

type fuseHandle struct {
	node   *fuseNode
	remote uint64
}

// One kernel reader owns the RPC stream between rebinds. Kernel-facing IDs
// are never reused, even when a new host connection reuses its handle IDs.
type sharedFuse struct {
	mu                    sync.Mutex
	client                *sharedfs.Client
	readOnly, initialized bool
	stopped               bool
	next, nextHandle      uint64
	nodes                 map[uint64]*fuseNode
	paths                 map[string]*fuseNode
	handles               map[uint64]fuseHandle
}

func newSharedFuse(client *sharedfs.Client, ro bool) *sharedFuse {
	root := &fuseNode{id: fuseRoot, path: "."}
	return &sharedFuse{client: client, readOnly: ro, next: fuseRoot,
		nodes: map[uint64]*fuseNode{fuseRoot: root}, paths: map[string]*fuseNode{".": root}, handles: make(map[uint64]fuseHandle)}
}

func (fs *sharedFuse) replaceClient(client *sharedfs.Client) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.stopped {
		return net.ErrClosed
	}
	for _, h := range fs.handles {
		h.node.opens--
		fs.forget(h.node.id, 0)
	}
	clear(fs.handles)
	fs.client = client
	return nil
}

func (fs *sharedFuse) remember(path string, ino uint64) *fuseNode {
	n := fs.paths[path]
	if n != nil && n.ino != ino {
		fs.move(path, "", false)
		n = nil
	}
	if n == nil {
		fs.next++
		n = &fuseNode{id: fs.next, ino: ino, path: path}
		fs.nodes[n.id], fs.paths[path] = n, n
	}
	n.refs++
	return n
}

func (fs *sharedFuse) forget(id, count uint64) {
	n := fs.nodes[id]
	if n == nil || id == fuseRoot {
		return
	}
	n.refs -= min(n.refs, count)
	if n.refs == 0 && n.opens == 0 {
		delete(fs.nodes, id)
		delete(fs.paths, n.path)
	}
}

// Update cached descendants too. Overwritten nodes lose their path, not
// their open handles. Reinsert only after removing all old keys.
func (fs *sharedFuse) move(from, to string, exchange bool) {
	if from == to {
		return
	}
	var moved []*fuseNode
	for p, n := range fs.paths {
		var next string
		switch {
		case p == from || strings.HasPrefix(p, from+"/"):
			if to != "" {
				next = to + p[len(from):]
			}
		case to != "" && (p == to || strings.HasPrefix(p, to+"/")):
			if exchange {
				next = from + p[len(to):]
			}
		default:
			continue
		}
		delete(fs.paths, p)
		n.path = next
		if next != "" {
			moved = append(moved, n)
		}
	}
	for _, n := range moved {
		fs.paths[n.path] = n
	}
}

func (fs *sharedFuse) child(parent uint64, name []byte) (string, error) {
	n := fs.nodes[parent]
	if n == nil || n.path == "" {
		return "", unix.ESTALE
	}
	if len(name) < 2 || name[len(name)-1] != 0 {
		return "", unix.EINVAL
	}
	name = name[:len(name)-1]
	if len(name) > 255 {
		return "", unix.ENAMETOOLONG
	}
	if bytes.ContainsAny(name, "/\\\x00") || string(name) == "." || string(name) == ".." {
		return "", unix.EINVAL
	}
	if n.path == "." {
		return string(name), nil
	}
	return n.path + "/" + string(name), nil
}

// /dev/fuse preserves message boundaries. A reply (header and body) must be
// one write. Direct I/O and zero cache lifetimes keep other sandboxes' changes
// visible; failed operations are never retried on a replacement stream.
func (fs *sharedFuse) serve(dev io.ReadWriter) error {
	in := make([]byte, sharedfs.MaxIOSize+4096)
	out := make([]byte, fuseOutHeader+sharedfs.MaxIOSize)
	for {
		n, err := dev.Read(in)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n < fuseInHeader {
			return unix.EPROTO
		}
		fs.mu.Lock()
		reply, done := fs.dispatch(in[:n], out)
		fs.mu.Unlock()
		if len(reply) != 0 {
			written, err := dev.Write(reply)
			if errors.Is(err, unix.ENOENT) {
				if len(reply) > fuseOutHeader {
					fs.interrupted(fuseABI.Uint32(in[4:]), reply[fuseOutHeader:])
				}
				continue
			}
			if err != nil {
				return err
			}
			if written != len(reply) {
				return io.ErrShortWrite
			}
		}
		if done {
			return nil
		}
	}
}

// The kernel will not send RELEASE or FORGET for an interrupted reply. Use
// its kernel-facing IDs: a concurrent rebind may already have retired the
// handle, and a new stream can reuse the remote ID.
func (fs *sharedFuse) interrupted(op uint32, body []byte) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	switch op {
	case fuseOpen, fuseOpendir:
		_ = fs.release(fuseABI.Uint64(body))
	case fuseCreate:
		_ = fs.release(fuseABI.Uint64(body[128:]))
		fallthrough
	case fuseLookup, fuseMkdir, fuseSymlink:
		fs.forget(fuseABI.Uint64(body), 1)
	}
}

func (fs *sharedFuse) release(key uint64) error {
	h, ok := fs.handles[key]
	if !ok {
		return unix.EBADF
	}
	delete(fs.handles, key)
	h.node.opens--
	fs.forget(h.node.id, 0)
	return fs.client.Release(h.remote)
}

func (fs *sharedFuse) dispatch(in, out []byte) ([]byte, bool) {
	if len(in) < fuseInHeader {
		return nil, true
	}
	op := fuseABI.Uint32(in[4:])
	id := fuseABI.Uint64(in[16:])
	inBody := in[fuseInHeader:]
	var size int
	var err error
	switch {
	case int(fuseABI.Uint32(in)) != len(in):
		err = unix.EINVAL
	case op == fuseForget:
		if len(inBody) == 8 {
			fs.forget(id, fuseABI.Uint64(inBody))
		}
		return nil, false
	case op == fuseBatchForget:
		if len(inBody) >= 8 && uint64(fuseABI.Uint32(inBody))*16 == uint64(len(inBody)-8) {
			for p := inBody[8:]; len(p) > 0; p = p[16:] {
				fs.forget(fuseABI.Uint64(p), fuseABI.Uint64(p[8:]))
			}
		}
		return nil, false
	case op == fuseDestroy:
	case op == fuseInit && !fs.initialized:
		size, err = fs.init(inBody, out[fuseOutHeader:])
	case !fs.initialized || op == fuseInit:
		err = unix.EPROTO
	default:
		size, err = fs.operation(op, id, inBody, out[fuseOutHeader:])
	}
	var status uint32
	if err != nil {
		var code syscall.Errno
		if !errors.As(err, &code) || code == 0 || code > 4095 {
			code = unix.EIO
		}
		status = -uint32(code)
		size = 0
	}
	fuseABI.PutUint32(out, uint32(fuseOutHeader+size))
	fuseABI.PutUint32(out[4:], status)
	copy(out[8:16], in[8:16])
	return out[:fuseOutHeader+size], op == fuseDestroy
}

func (fs *sharedFuse) init(in, out []byte) (int, error) {
	if len(in) < 8 {
		return 0, unix.EPROTO
	}
	major, minor := fuseABI.Uint32(in), min(fuseMinor, fuseABI.Uint32(in[4:]))
	clear(out[:64])
	fuseABI.PutUint32(out, 7)
	if major > 7 {
		fuseABI.PutUint32(out[4:], fuseMinor)
		return 8, nil
	}
	if major != 7 || minor < 12 || len(in) < 16 {
		return 0, unix.EPROTO
	}
	const bigWrites, atomicTrunc, maxPages = 1 << 5, 1 << 3, 1 << 22
	flags := fuseABI.Uint32(in[12:]) & (bigWrites | atomicTrunc | maxPages)
	if minor < 28 {
		flags &^= maxPages
	}
	fuseABI.PutUint32(out[4:], minor)
	fuseABI.PutUint32(out[8:], min(sharedfs.MaxIOSize, fuseABI.Uint32(in[8:])))
	fuseABI.PutUint32(out[12:], flags)
	fuseABI.PutUint16(out[16:], 16)
	fuseABI.PutUint16(out[18:], 12)
	fuseABI.PutUint32(out[20:], sharedfs.MaxIOSize)
	fs.initialized = true
	if minor < 23 {
		return 24, nil
	}
	fuseABI.PutUint32(out[24:], 1)
	if flags&maxPages != 0 {
		fuseABI.PutUint16(out[28:], uint16(sharedfs.MaxIOSize/os.Getpagesize()))
	}
	return 64, nil
}

func putFuseAttr(out []byte, a sharedfs.Attr) {
	clear(out[:88])
	fuseABI.PutUint64(out, a.Ino)
	fuseABI.PutUint64(out[8:], uint64(a.Size))
	fuseABI.PutUint64(out[16:], uint64(a.Blocks))
	for i, ns := range [...]int64{a.Atime, a.Mtime, a.Ctime} {
		ts := unix.NsecToTimespec(ns)
		fuseABI.PutUint64(out[24+8*i:], uint64(ts.Sec))
		fuseABI.PutUint32(out[48+4*i:], uint32(ts.Nsec))
	}
	fuseABI.PutUint32(out[60:], a.Mode)
	fuseABI.PutUint32(out[64:], a.Nlink)
	fuseABI.PutUint32(out[80:], a.BlockSize)
}

func (fs *sharedFuse) entry(out []byte, path string, a sharedfs.Attr) *fuseNode {
	n := fs.remember(path, a.Ino)
	clear(out[:40])
	fuseABI.PutUint64(out, n.id)
	putFuseAttr(out[40:], a)
	return n
}

func (fs *sharedFuse) opened(out []byte, n *fuseNode, h uint64, dir bool) {
	n.opens++
	fs.nextHandle++
	fs.handles[fs.nextHandle] = fuseHandle{node: n, remote: h}
	clear(out[:16])
	fuseABI.PutUint64(out, fs.nextHandle)
	if !dir {
		fuseABI.PutUint32(out[8:], 1)
	} // FOPEN_DIRECT_IO
}

func fuseOpenFlags(flags uint32) (uint32, error) {
	// On 64-bit Linux x/sys exposes O_LARGEFILE as zero, but FUSE can
	// still supply the kernel bit (amd64 0x8000, arm64 0x20000). Each
	// value is O_NOFOLLOW on the other ABI. Neither belongs on the wire.
	const local = unix.O_NOATIME | unix.O_LARGEFILE | unix.O_DIRECT | unix.O_NONBLOCK |
		unix.O_CLOEXEC | unix.O_NOFOLLOW | 0x8000 | 0x20000
	flags &^= local
	var wire uint32
	switch flags & unix.O_ACCMODE {
	case unix.O_RDONLY:
		wire = sharedfs.OpenFlagRdOnly
	case unix.O_WRONLY:
		wire = sharedfs.OpenFlagWrOnly
	case unix.O_RDWR:
		wire = sharedfs.OpenFlagRdWr
	default:
		return 0, unix.EINVAL
	}
	flags &^= unix.O_ACCMODE
	// O_SYNC includes O_DSYNC on Linux. Consume full flags first.
	for _, pair := range [...]struct{ linux, csfs uint32 }{
		{unix.O_SYNC, sharedfs.OpenFlagSync},
		{unix.O_DSYNC, sharedfs.OpenFlagDSync},
		{unix.O_APPEND, sharedfs.OpenFlagAppend},
		{unix.O_TRUNC, sharedfs.OpenFlagTrunc},
		{unix.O_CREAT, sharedfs.OpenFlagCreate},
		{unix.O_EXCL, sharedfs.OpenFlagExcl},
		{unix.O_DIRECTORY, sharedfs.OpenFlagDirectory},
	} {
		if flags&pair.linux == pair.linux {
			wire |= pair.csfs
			flags &^= pair.linux
		}
	}
	if flags != 0 { // Includes O_PATH, which cannot yield an I/O handle.
		return 0, unix.EINVAL
	}
	return wire, nil
}

func (fs *sharedFuse) operation(op uint32, id uint64, in, out []byte) (int, error) {
	n := fs.nodes[id]
	if fs.readOnly {
		switch op {
		case fuseSetattr, fuseWrite, fuseCreate, fuseMkdir, fuseSymlink, fuseUnlink, fuseRmdir, fuseRename, fuseRename2:
			return 0, unix.EROFS
		}
	}
	switch op {
	case fuseLookup, fuseCreate, fuseMkdir, fuseUnlink, fuseRmdir:
		off := 0
		if op == fuseCreate {
			off = 16
		} else if op == fuseMkdir {
			off = 8
		}
		if len(in) <= off {
			return 0, unix.EINVAL
		}
		p, err := fs.child(id, in[off:])
		if err != nil {
			return 0, err
		}
		var a sharedfs.Attr
		var h uint64
		switch op {
		case fuseLookup:
			a, err = fs.client.Lookup(p)
		case fuseCreate:
			flags, flagErr := fuseOpenFlags(fuseABI.Uint32(in))
			if flagErr != nil {
				return 0, flagErr
			}
			h, a, err = fs.client.Create(p, flags, fuseABI.Uint32(in[4:]))
		case fuseMkdir:
			a, err = fs.client.Mkdir(p, fuseABI.Uint32(in))
		default:
			if op == fuseUnlink {
				err = fs.client.Unlink(p)
			} else {
				err = fs.client.Rmdir(p)
			}
			if err == nil {
				fs.move(p, "", false)
			}
			return 0, err
		}
		if err != nil {
			return 0, err
		}
		child := fs.entry(out, p, a)
		if op == fuseCreate {
			fs.opened(out[128:], child, h, false)
			return 144, nil
		}
		return 128, nil
	case fuseSymlink:
		// The kernel sends name\0target\0 and expects a fuse_entry_out.
		end := bytes.IndexByte(in, 0)
		if end < 0 || len(in)-end < 3 || in[len(in)-1] != 0 {
			return 0, unix.EINVAL
		}
		target := in[end+1 : len(in)-1]
		if bytes.IndexByte(target, 0) >= 0 {
			return 0, unix.EINVAL
		}
		p, err := fs.child(id, in[:end+1])
		if err != nil {
			return 0, err
		}
		if len(target) > sharedfs.MaxPathSize {
			return 0, unix.ENAMETOOLONG
		}
		a, err := fs.client.Symlink(p, string(target))
		if err != nil {
			return 0, err
		}
		fs.entry(out, p, a)
		return 128, nil
	case fuseReadlink:
		if len(in) != 0 {
			return 0, unix.EINVAL
		}
		if n == nil || n.path == "" {
			return 0, unix.ESTALE
		}
		target, err := fs.client.Readlink(n.path, n.ino)
		if err != nil {
			return 0, err
		}
		// The kernel adds its own terminator in the last byte of the page.
		if len(target) >= os.Getpagesize() {
			return 0, unix.EPROTO
		}
		return copy(out, target), nil
	case fuseRename, fuseRename2:
		return 0, fs.rename(op, id, in)
	case fuseGetattr, fuseSetattr:
		return fs.attributes(op, n, in, out)
	case fuseOpen, fuseOpendir:
		if len(in) != 8 {
			return 0, unix.EINVAL
		}
		if n == nil || n.path == "" {
			return 0, unix.ESTALE
		}
		flags, err := fuseOpenFlags(fuseABI.Uint32(in))
		if err != nil {
			return 0, err
		}
		if fs.readOnly && flags&(sharedfs.OpenFlagAccessMode|sharedfs.OpenFlagTrunc|sharedfs.OpenFlagAppend|sharedfs.OpenFlagCreate) != 0 {
			return 0, unix.EROFS
		}
		if op == fuseOpendir {
			flags = sharedfs.OpenFlagDirectory | sharedfs.OpenFlagRdOnly
		}
		h, err := fs.client.Open(n.path, flags, n.ino)
		if err != nil {
			return 0, err
		}
		fs.opened(out, n, h, op == fuseOpendir)
		return 16, nil
	case fuseRead, fuseReaddir, fuseWrite, fuseFlush, fuseFsync, fuseFsyncdir, fuseRelease, fuseReleasedir:
		if len(in) < 8 {
			return 0, unix.EINVAL
		}
		key := fuseABI.Uint64(in)
		handle := fs.handles[key]
		if n == nil || handle.node != n {
			return 0, unix.EBADF
		}
		h := handle.remote
		switch op {
		case fuseRelease, fuseReleasedir:
			if len(in) != 24 {
				return 0, unix.EINVAL
			}
			return 0, fs.release(key)
		case fuseFlush:
			if len(in) != 24 {
				return 0, unix.EINVAL
			}
			// There is no guest writeback cache or deferred write error.
			return 0, nil
		case fuseFsync, fuseFsyncdir:
			if len(in) != 16 {
				return 0, unix.EINVAL
			}
			return 0, fs.client.Fsync(h)
		}
		if len(in) < 40 {
			return 0, unix.EINVAL
		}
		off, size := int64(fuseABI.Uint64(in[8:])), fuseABI.Uint32(in[16:])
		if size > sharedfs.MaxIOSize || off < 0 {
			return 0, unix.EINVAL
		}
		if op == fuseWrite {
			if int(size) != len(in)-40 {
				return 0, unix.EINVAL
			}
			written, err := fs.client.Write(h, off, in[40:])
			fuseABI.PutUint64(out, 0)
			fuseABI.PutUint32(out, written)
			return 8, err
		}
		if len(in) != 40 {
			return 0, unix.EINVAL
		}
		if op == fuseReaddir {
			return fs.readdir(h, off, size, out)
		}
		data, err := fs.client.Read(h, off, size)
		return copy(out, data), err
	case fuseStatfs:
		st, err := fs.client.Statfs()
		if err != nil {
			return 0, err
		}
		clear(out[:80])
		const block = 4096
		fuseABI.PutUint64(out, (uint64(st.Bytes)+block-1)/block)
		fuseABI.PutUint64(out[8:], uint64(st.FreeBytes)/block)
		fuseABI.PutUint64(out[16:], uint64(st.FreeBytes)/block)
		fuseABI.PutUint64(out[24:], uint64(st.Inodes))
		fuseABI.PutUint64(out[32:], uint64(st.FreeInodes))
		fuseABI.PutUint32(out[40:], block)
		fuseABI.PutUint32(out[44:], 255)
		fuseABI.PutUint32(out[48:], block)
		return 80, nil
	case fuseAccess:
		if len(in) != 8 {
			return 0, unix.EINVAL
		}
		if n == nil || n.path == "" {
			return 0, unix.ESTALE
		}
		mask := fuseABI.Uint32(in)
		if mask&unix.W_OK != 0 && fs.readOnly {
			return 0, unix.EROFS
		}
		a, err := fs.client.Getattr(n.path, 0)
		if err != nil {
			return 0, err
		}
		if mask&unix.X_OK != 0 && a.Mode&0111 == 0 {
			return 0, unix.EACCES
		}
		return 0, nil
	default:
		return 0, unix.ENOSYS
	}
}

func (fs *sharedFuse) attributes(op uint32, n *fuseNode, in, out []byte) (int, error) {
	if n == nil {
		return 0, unix.ESTALE
	}
	var h uint64
	var changes sharedfs.Changes
	if op == fuseGetattr {
		if len(in) != 16 {
			return 0, unix.EINVAL
		}
		if fuseABI.Uint32(in)&1 != 0 {
			h = fuseABI.Uint64(in[8:])
		}
	} else {
		if len(in) != 88 {
			return 0, unix.EINVAL
		}
		valid := fuseABI.Uint32(in)
		if valid&(1<<6) != 0 {
			h = fuseABI.Uint64(in[8:])
		}
		// FH, LOCKOWNER and KILL_SUIDGID are local to the FUSE ABI.
		changes.Valid = valid &^ (1<<6 | 1<<9 | 1<<11)
		changes.Size = int64(fuseABI.Uint64(in[16:]))
		changes.Mode = fuseABI.Uint32(in[68:])
		for i, dest := range []*int64{&changes.Atime, &changes.Mtime} {
			if valid&(sharedfs.SetAtime<<i) == 0 {
				continue
			}
			ns := fuseABI.Uint32(in[56+i*4:])
			if ns >= 1e9 {
				return 0, unix.EINVAL
			}
			*dest = time.Unix(int64(fuseABI.Uint64(in[32+i*8:])), int64(ns)).UnixNano()
		}
	}
	if h != 0 {
		handle := fs.handles[h]
		if handle.node != n {
			return 0, unix.EBADF
		}
		h = handle.remote
	}
	if h == 0 && n.path == "" {
		return 0, unix.ESTALE
	}
	var a sharedfs.Attr
	var err error
	if op == fuseSetattr {
		a, err = fs.client.Setattr(n.path, h, changes, n.ino)
	} else {
		a, err = fs.client.Getattr(n.path, h)
	}
	if err != nil {
		return 0, err
	}
	if n.ino != 0 && a.Ino != n.ino {
		return 0, unix.ESTALE
	}
	clear(out[:16])
	putFuseAttr(out[16:], a)
	return 104, nil
}

func (fs *sharedFuse) rename(op uint32, id uint64, in []byte) error {
	off := 8
	if op == fuseRename2 {
		off = 16
	}
	if len(in) <= off {
		return unix.EINVAL
	}
	var flags uint32
	if op == fuseRename2 {
		flags = fuseABI.Uint32(in[8:])
	}
	end := bytes.IndexByte(in[off:], 0)
	if end < 0 {
		return unix.EINVAL
	}
	from, err := fs.child(id, in[off:off+end+1])
	if err != nil {
		return err
	}
	to, err := fs.child(fuseABI.Uint64(in), in[off+end+1:])
	if err != nil {
		return err
	}
	if err := fs.client.Rename(from, to, flags); err != nil {
		return err
	}
	fs.move(from, to, flags == unix.RENAME_EXCHANGE)
	return nil
}

func (fs *sharedFuse) readdir(h uint64, offset int64, size uint32, out []byte) (int, error) {
	entries, err := fs.client.Readdir(h, offset, size)
	if err != nil {
		return 0, err
	}
	used := 0
	for _, e := range entries {
		length := (24 + len(e.Name) + 7) &^ 7
		if used+length > int(size) {
			break
		}
		p := out[used : used+length]
		fuseABI.PutUint64(p, e.Ino)
		fuseABI.PutUint64(p[8:], e.Offset)
		fuseABI.PutUint32(p[16:], uint32(len(e.Name)))
		fuseABI.PutUint32(p[20:], e.Type)
		copy(p[24:], e.Name)
		clear(p[24+len(e.Name):])
		used += length
	}
	return used, nil
}
