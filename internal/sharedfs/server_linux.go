//go:build linux

package sharedfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"time"

	"golang.org/x/sys/unix"
)

const noLinks = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// Only trusted, canonical configuration paths are absolute. Never fall back
// to openat on kernels without openat2, including during the initial scan.
func pinDir(p string) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, p, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: noLinks,
	})
}

func pinExport(c ExportConfig) (*export, error) {
	root, err := pinDir(c.HostPath)
	if err != nil {
		return nil, err
	}
	e := &export{root: root, cfg: c, quota: QuotaTracker{maxBytes: c.MaxBytes, maxInodes: c.MaxInodes, open: make(map[uint64]int)}}
	if err := e.scan(".", 0); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *export) close() error { return unix.Close(e.root) }

// Every guest path starts at the pinned root, even for descendants found
// while scanning. Disallow nested mounts as well as symlinks and magic links.
func (e *export) openAt(p string, flags int, mode uint32) (int, error) {
	if !validPath(p) {
		return -1, unix.EINVAL
	}
	return unix.Openat2(e.root, p, &unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC), Mode: uint64(mode & 0777),
		Resolve: unix.RESOLVE_BENEATH | noLinks | unix.RESOLVE_NO_XDEV,
	})
}

// mkdirat/unlinkat/renameat2 have no resolve flags. Pin their parent with
// openat2 and give the *at syscall only a single, non-special leaf component.
func (e *export) parent(p string) (int, string, error) {
	if !validPath(p) || p == "." {
		return -1, "", unix.EINVAL
	}
	fd, err := e.openAt(path.Dir(p), unix.O_PATH|unix.O_DIRECTORY, 0)
	return fd, path.Base(p), err
}

func (e *export) scan(dir string, depth int) error {
	if depth > 128 {
		return unix.EOVERFLOW
	}
	fd, err := e.openAt(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), dir)
	defer f.Close()
	for {
		names, err := f.Readdirnames(128)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			p := name
			if dir != "." {
				p = dir + "/" + name
			}
			// O_PATH|O_NOFOLLOW counts a symlink itself, never its target.
			child, err := e.openAt(p, unix.O_PATH|unix.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			var st unix.Stat_t
			err = unix.Fstat(child, &st)
			unix.Close(child)
			if err != nil {
				return err
			}
			if err := e.quota.scanEntry(fileBytes(&st), e.cfg.ReadOnly); err != nil {
				return err
			}
			if st.Mode&unix.S_IFMT == unix.S_IFDIR {
				if err := e.scan(p, depth+1); err != nil {
					return err
				}
			}
		}
	}
}

func fileBytes(st *unix.Stat_t) int64 {
	if st.Mode&unix.S_IFMT == unix.S_IFREG {
		return st.Size
	}
	return 0
}

func statFD(fd int) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return st, err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		// An existing hard link could alias a file outside the export.
		if st.Nlink > 1 {
			return st, unix.EPERM
		}
	case unix.S_IFDIR:
	default:
		return st, unix.EPERM
	}
	return st, nil
}

func (e *export) stat(p string) (unix.Stat_t, error) {
	fd, err := e.openAt(p, unix.O_PATH, 0)
	if err != nil {
		return unix.Stat_t{}, err
	}
	defer unix.Close(fd)
	return statFD(fd)
}

func attr(st *unix.Stat_t) Attr {
	return Attr{Ino: st.Ino, Size: st.Size, Blocks: st.Blocks, Mode: st.Mode &^ 07000,
		Nlink: uint32(st.Nlink), BlockSize: uint32(st.Blksize),
		Atime: st.Atim.Nano(), Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano()}
}

// Check the type with O_PATH before opening for I/O. O_TRUNC is never sent
// to the kernel here: only truncate a verified regular file under the quota lock.
func (e *export) openExisting(p string, flags int, expected *unix.Stat_t) (int, error) {
	fd, err := e.openAt(p, flags|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	st, err := statFD(fd)
	if err == nil && (expected.Ino != st.Ino || expected.Dev != st.Dev) {
		err = unix.ESTALE
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

type handle struct {
	fd         int
	ino        uint64
	appendMode bool
}

// A connection chooses exactly one grant in Hello. Handles are local to
// this stream and can never refer to a file from another grant or session.
type stream struct {
	grant
	server  *Server
	handles map[uint64]handle
	next    uint64
}

func (s *Server) serve(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	c := stream{server: s, handles: make(map[uint64]handle)}
	defer func() {
		if c.export != nil {
			c.quota.mu.Lock()
			defer c.quota.mu.Unlock()
			for h := range c.handles {
				c.release(h)
			}
		}
	}()
	for {
		op, d, err := readFrame(conn)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if d.err != nil {
			return unix.EPROTO
		}
		r, err := decodeRequest(op, d)
		b := frame(op)
		if err == nil {
			switch {
			case c.export == nil:
				g, ok := s.grants[r.path]
				if op != opHello || !ok {
					err = unix.EACCES
					break
				}
				c.grant = g
				if g.readOnly {
					b.u32(1)
				} else {
					b.u32(0)
				}
				if err := conn.SetDeadline(time.Time{}); err != nil {
					return err
				}
			case op == opHello:
				err = unix.EALREADY
			default:
				c.quota.mu.Lock()
				err = c.dispatch(r, &b)
				c.quota.mu.Unlock()
			}
		}
		if err != nil {
			b = b[:headerSize]
			order.PutUint32(b[12:], uint32(errno(err)))
		}
		if err := b.send(conn); err != nil {
			return err
		}
		if c.export == nil {
			return unix.EACCES
		}
	}
}

func (c *stream) dispatch(r request, b *message) error {
	if c.readOnly {
		switch r.op {
		case opCreate, opMkdir, opUnlink, opRmdir, opRename, opWrite, opSetattr:
			return unix.EROFS
		case opOpen:
			if r.flags&(unix.O_ACCMODE|unix.O_TRUNC|unix.O_CREAT|unix.O_APPEND) != 0 {
				return unix.EROFS
			}
		}
	}
	h, ok := c.handles[r.handle]
	if !ok && (r.handle != 0 || r.op == opRead || r.op == opWrite || r.op == opReaddir || r.op == opFsync || r.op == opRelease) {
		return unix.EBADF
	}
	switch r.op {
	case opLookup, opGetattr, opSetattr:
		var st unix.Stat_t
		var err error
		if ok {
			st, err = statFD(h.fd)
		} else {
			st, err = c.stat(r.path)
		}
		if err != nil {
			return err
		}
		if r.op == opSetattr {
			st, err = c.setattr(r, h, st)
			if err != nil {
				return err
			}
		}
		b.fixed(attr(&st))
	case opOpen, opCreate:
		return c.open(r, b)
	case opRead:
		buf := make(message, headerSize+int(r.size))
		copy(buf, *b)
		n, err := unix.Pread(h.fd, buf[headerSize:], r.offset)
		if err != nil {
			return err
		}
		*b = buf[:headerSize+n]
	case opReaddir:
		return readDir(h.fd, r.offset, r.size, b)
	case opWrite:
		st, err := statFD(h.fd)
		if err != nil {
			return err
		}
		if h.appendMode {
			r.offset = st.Size
		}
		if r.size > 0 {
			growth := r.offset - st.Size + int64(r.size)
			if err := c.quota.check(max(0, growth), 0); err != nil {
				return err
			}
		}
		n, err := unix.Pwrite(h.fd, r.data, r.offset)
		if err != nil {
			return err
		}
		if n > 0 {
			c.quota.resize(st.Size, max(st.Size, r.offset+int64(n)))
		}
		b.u32(uint32(n))
	case opMkdir:
		if typ := r.mode & unix.S_IFMT; typ != 0 && typ != unix.S_IFDIR {
			return unix.EPERM
		}
		fd, name, err := c.parent(r.path)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := c.quota.check(0, 1); err != nil {
			return err
		}
		if err := unix.Mkdirat(fd, name, r.mode&0777); err != nil {
			return err
		}
		c.quota.inodes++
		st, err := c.stat(r.path)
		if err != nil {
			return err
		}
		b.fixed(attr(&st))
	case opUnlink, opRmdir, opRename:
		return c.changeName(r)
	case opFsync:
		return unix.Fsync(h.fd)
	case opStatfs:
		b.fixed(c.quota.statfs())
	case opRelease:
		return c.release(r.handle)
	default:
		return unix.ENOSYS
	}
	return nil
}

func (c *stream) open(r request, b *message) error {
	const allowed = unix.O_ACCMODE | unix.O_APPEND | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_TRUNC | unix.O_SYNC | unix.O_DSYNC | 0x8000 // Linux O_LARGEFILE
	flags := r.flags
	create := r.op == opCreate
	if create {
		if typ := r.mode & unix.S_IFMT; typ != 0 && typ != unix.S_IFREG {
			return unix.EPERM
		}
		if flags&unix.O_DIRECTORY != 0 {
			return unix.EINVAL
		}
		flags &^= unix.O_CREAT | unix.O_EXCL
	}
	if flags&^allowed != 0 || flags&unix.O_ACCMODE == unix.O_ACCMODE || (flags&unix.O_TRUNC != 0 && flags&unix.O_ACCMODE == unix.O_RDONLY) {
		return unix.EINVAL
	}
	if c.server.files.Add(1) > int64(c.server.maxFiles) {
		c.server.files.Add(-1)
		return unix.EMFILE
	}
	registered := false
	defer func() {
		if !registered {
			c.server.files.Add(-1)
		}
	}()
	openFlags := int(flags & (unix.O_ACCMODE | unix.O_DIRECTORY | unix.O_SYNC | unix.O_DSYNC))
	st, err := c.stat(r.path)
	var fd int
	switch {
	case create && errors.Is(err, unix.ENOENT):
		if err := c.quota.check(0, 1); err != nil {
			return err
		}
		fd, err = c.openAt(r.path, openFlags|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, r.mode)
		if err != nil {
			return err
		}
		c.quota.inodes++
		st, err = statFD(fd)
	case err != nil:
		return err
	case create && r.flags&unix.O_EXCL != 0:
		return unix.EEXIST
	case st.Mode&unix.S_IFMT == unix.S_IFDIR && flags&unix.O_DIRECTORY == 0:
		return unix.EISDIR
	default:
		fd, err = c.openExisting(r.path, openFlags, &st)
		if err != nil {
			return err
		}
		if flags&unix.O_TRUNC != 0 {
			err = c.truncate(fd, st.Size, 0)
			if err == nil {
				st, err = statFD(fd)
			}
		}
	}
	if err != nil {
		unix.Close(fd)
		return err
	}
	c.next++
	c.handles[c.next] = handle{fd: fd, ino: st.Ino, appendMode: flags&unix.O_APPEND != 0}
	c.quota.open[st.Ino]++
	registered = true
	b.u64(c.next)
	if create {
		b.fixed(attr(&st))
	}
	return nil
}

func (c *stream) release(id uint64) error {
	h := c.handles[id]
	delete(c.handles, id)
	c.server.files.Add(-1)
	q := &c.quota
	q.open[h.ino]--
	if q.open[h.ino] == 0 {
		delete(q.open, h.ino)
		if st, err := statFD(h.fd); err == nil && st.Nlink == 0 {
			q.remove(st.Ino, fileBytes(&st))
		}
	}
	return unix.Close(h.fd)
}

func (c *stream) truncate(fd int, old, size int64) error {
	if size < 0 {
		return unix.EINVAL
	}
	if err := c.quota.check(max(0, size-old), 0); err != nil {
		return err
	}
	if err := unix.Ftruncate(fd, size); err != nil {
		return err
	}
	c.quota.resize(old, size)
	return nil
}

func (c *stream) setattr(r request, h handle, st unix.Stat_t) (unix.Stat_t, error) {
	v := r.changes
	if v.Valid&^validChanges != 0 {
		return st, unix.EPERM
	}
	fd := h.fd
	if r.handle == 0 {
		flags := unix.O_RDONLY
		if v.Valid&SetSize != 0 {
			flags = unix.O_WRONLY
		}
		var err error
		fd, err = c.openExisting(r.path, flags, &st)
		if err != nil {
			return st, err
		}
		defer unix.Close(fd)
	}
	if v.Valid&SetSize != 0 {
		if err := c.truncate(fd, st.Size, v.Size); err != nil {
			return st, err
		}
	}
	if v.Valid&SetMode != 0 {
		if err := unix.Fchmod(fd, v.Mode&0777); err != nil {
			return st, err
		}
	}
	if v.Valid&(SetAtime|SetMtime|SetAtimeNow|SetMtimeNow) != 0 {
		ts := func(bit, now uint32, ns int64) unix.Timespec {
			if v.Valid&now != 0 {
				return unix.Timespec{Nsec: unix.UTIME_NOW}
			}
			if v.Valid&bit == 0 {
				return unix.Timespec{Nsec: unix.UTIME_OMIT}
			}
			return unix.NsecToTimespec(ns)
		}
		times := []unix.Timespec{ts(SetAtime, SetAtimeNow, v.Atime), ts(SetMtime, SetMtimeNow, v.Mtime)}
		if err := unix.UtimesNanoAt(fd, "", times, unix.AT_EMPTY_PATH); err != nil {
			return st, err
		}
	}
	return statFD(fd)
}

func (c *stream) changeName(r request) error {
	parent, name, err := c.parent(r.path)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	st, err := c.stat(r.path)
	if err != nil {
		return err
	}
	if r.op != opRename {
		flags := 0
		if r.op == opRmdir {
			flags = unix.AT_REMOVEDIR
		}
		if err := unix.Unlinkat(parent, name, flags); err != nil {
			return err
		}
		c.quota.remove(st.Ino, fileBytes(&st))
		return nil
	}
	if r.flags != 0 && r.flags != unix.RENAME_NOREPLACE && r.flags != unix.RENAME_EXCHANGE {
		return unix.EINVAL
	}
	to, leaf, err := c.parent(r.target)
	if err != nil {
		return err
	}
	defer unix.Close(to)
	replaced, statErr := c.stat(r.target)
	if statErr != nil && !errors.Is(statErr, unix.ENOENT) {
		return statErr
	}
	if err := unix.Renameat2(parent, name, to, leaf, uint(r.flags)); err != nil {
		return err
	}
	if statErr == nil && st.Ino != replaced.Ino && r.flags != unix.RENAME_EXCHANGE {
		c.quota.remove(replaced.Ino, fileBytes(&replaced))
	}
	return nil
}

// Use getdents64 cookies, not slice indexes. Re-opened directory streams and
// short FUSE reply buffers can resume at the last entry actually delivered.
func readDir(fd int, offset int64, size uint32, b *message) error {
	if size == 0 {
		return nil
	}
	if _, err := unix.Seek(fd, offset, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, max(4096, int(size)))
	for {
		n, err := unix.Getdents(fd, buf)
		if err != nil || n == 0 {
			return err
		}
		for p := buf[:n]; len(p) > 0; {
			if len(p) < 20 {
				return unix.EIO
			}
			length := int(binary.NativeEndian.Uint16(p[16:]))
			if length < 20 || length > len(p) {
				return unix.EIO
			}
			entry := p[:length]
			p = p[length:]
			typ := entry[18]
			if typ != unix.DT_REG && typ != unix.DT_DIR && typ != unix.DT_UNKNOWN {
				continue
			}
			end := bytes.IndexByte(entry[19:], 0)
			if end <= 0 || end > 255 {
				return unix.EIO
			}
			if len(*b)-headerSize+22+end > MaxIOSize {
				return nil
			}
			b.u64(binary.NativeEndian.Uint64(entry))
			b.u64(binary.NativeEndian.Uint64(entry[8:]))
			b.u32(uint32(typ))
			b.text(string(entry[19 : 19+end]))
		}
		if len(*b) > headerSize {
			return nil
		}
	}
}
