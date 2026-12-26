//go:build linux

package sharedfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const noLinks = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

const maxDirDepth = firecracker.MaxSharedDirDepth // The export root is depth zero.

// Only trusted, canonical configuration paths are absolute. Never fall back
// to openat on kernels without openat2, including during the initial scan.
func pinDir(p string) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, p, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: noLinks,
	})
}

func pinExport(c ExportConfig, check func(*export) error) (*export, error) {
	root, err := pinDir(c.HostPath)
	if err != nil {
		return nil, err
	}
	e := &export{root: root, cfg: c}
	if err := check(e); err != nil {
		return nil, errors.Join(err, e.close())
	}
	if e.quota == nil {
		e.quota = &QuotaTracker{maxBytes: c.MaxBytes, maxInodes: c.MaxInodes, external: c.QuotaMode == "external"}
	}
	if !c.ReadOnly {
		e.quota.open = make(map[uint64]int)
		if e.quota.external {
			return e, nil
		}
		tree := grant{export: e, root: e.root}
		if err := tree.scan(".", 0, 0, true); err != nil {
			return nil, errors.Join(err, e.close())
		}
	}
	return e, nil
}

func (e *export) close() error { return unix.Close(e.root) }

func (e *export) pinGrant(subPath string, readOnly bool) (grant, error) {
	g := grant{export: e, root: e.root, readOnly: readOnly || e.cfg.ReadOnly}
	if subPath == "" {
		return g, nil
	}
	fd, err := unix.Openat2(e.root, subPath, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: beneath | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return grant{}, err
	}
	g.root, g.depth, g.prefixLen = fd, dirDepth(subPath), len(subPath)+1
	return g, nil
}

func (g grant) close() error {
	if g.root == g.export.root {
		return nil
	}
	return unix.Close(g.root)
}

func (e *export) checkOverlap(other *export, retiring bool) error {
	if e.cfg.ReadOnly && other.cfg.ReadOnly && other.quota.open == nil && e.quota == nil {
		return nil
	}
	var a, b unix.Statx_t
	for _, root := range []struct {
		fd int
		st *unix.Statx_t
	}{{e.root, &a}, {other.root, &b}} {
		if err := unix.Statx(root.fd, "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_MNT_ID, root.st); err != nil {
			return err
		}
	}

	sameDevice := a.Dev_major == b.Dev_major && a.Dev_minor == b.Dev_minor
	if sameDevice && a.Mask&b.Mask&unix.STATX_INO != 0 && a.Ino == b.Ino {
		// A newly read-only view still holds files open on the writable
		// tree. Share accounting until both views have released them.
		if retiring && e.cfg.ReadOnly && other.quota.open != nil && (e.quota == nil || e.quota == other.quota) {
			e.quota = other.quota
			return nil
		}
		return fmt.Errorf("overlaps sharedfs export %q: %w", other.cfg.Name, unix.EBUSY)
	}
	if pathsOverlap(e.cfg.HostPath, other.cfg.HostPath) ||
		sameDevice && (a.Mask&b.Mask&unix.STATX_MNT_ID == 0 || a.Mnt_id != b.Mnt_id) {
		// Across mounts on the same filesystem, configured paths cannot
		// rule out overlapping bind mount aliases.
		return fmt.Errorf("overlaps sharedfs export %q: %w", other.cfg.Name, unix.EBUSY)
	}

	// Compare the trusted pins' current paths as well, in case a host
	// directory has moved since its grant was issued. Never open these paths.
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", e.root))
	if err != nil {
		return err
	}
	q, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", other.root))
	if err != nil {
		return err
	}
	if pathsOverlap(p, q) {
		return fmt.Errorf("overlaps sharedfs export %q: %w", other.cfg.Name, unix.EBUSY)
	}
	return nil
}

// Strict pin for scans, individual link-walk steps and reopens. Never let
// a concurrently substituted symlink redirect an already checked path.
func (g *grant) openAt(p string, flags int, mode uint32) (int, error) {
	if !validPath(p) {
		return -1, unix.EINVAL
	}
	if p != "." && g.prefixLen+len(p) >= MaxPathSize {
		return -1, unix.ENAMETOOLONG
	}
	// Files can be one component deeper than the deepest directory.
	if depth := g.depth + dirDepth(p); depth > maxDirDepth+1 || depth > maxDirDepth && flags&unix.O_DIRECTORY != 0 {
		return -1, unix.EOVERFLOW
	}
	return unix.Openat2(g.root, p, &unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC), Mode: uint64(mode & 0777),
		Resolve: beneath | unix.RESOLVE_NO_SYMLINKS,
	})
}

// Return the pinned parent and the resolved grant-relative child path. Pass
// only its final, non-special component to *at calls without resolve flags.
func (g *grant) parent(p string) (int, string, error) {
	if g.prefixLen+len(p) >= MaxPathSize {
		return -1, "", unix.ENAMETOOLONG
	}
	if !validPath(p) || p == "." {
		return -1, "", unix.EINVAL
	}
	dir := path.Dir(p)
	fd, err := g.openAt(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err == unix.ELOOP {
		e, resolveErr := g.lookup(dir, true, 0)
		if resolveErr != nil {
			return -1, "", resolveErr
		}
		p = path.Join(e.path, path.Base(p))
		if g.prefixLen+len(p) >= MaxPathSize {
			return -1, "", unix.ENAMETOOLONG
		}
		fd, err = g.openAt(e.path, unix.O_PATH|unix.O_DIRECTORY, 0)
	}
	return fd, p, err
}

// Scan existing names at their prospective depth and path length. A rename
// preflight must not count the subtree a second time against the export.
func (g *grant) scan(dir string, depth, pathDelta int, account bool) error {
	if depth > maxDirDepth {
		return unix.EOVERFLOW
	}
	fd, err := g.openAt(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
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
			if g.prefixLen+len(p)+pathDelta >= MaxPathSize {
				return unix.ENAMETOOLONG
			}
			// O_PATH|O_NOFOLLOW counts a symlink itself, never its target.
			child, err := g.openAt(p, unix.O_PATH|unix.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			var st unix.Stat_t
			err = unix.Fstat(child, &st)
			unix.Close(child)
			if err != nil {
				return err
			}
			if account {
				if err := g.quota.scanEntry(fileBytes(&st)); err != nil {
					return err
				}
			}
			if st.Mode&unix.S_IFMT == unix.S_IFDIR {
				if err := g.scan(p, depth+1, pathDelta, account); err != nil {
					return err
				}
			}
		}
	}
}

func dirDepth(p string) int {
	if p == "." {
		return 0
	}
	return strings.Count(p, "/") + 1
}

func (g *grant) checkMove(src entry, to string) error {
	if src.target != "" {
		return g.checkTarget(to, src.target)
	}
	if src.st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil
	}
	from := src.path
	depth, growth := dirDepth(to), len(to)-len(from)
	if depth <= dirDepth(from) && growth <= 0 {
		return nil
	}
	return g.scan(from, g.depth+depth, growth, false)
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
	case unix.S_IFREG, unix.S_IFLNK:
		// An existing hard link could alias a file outside the grant.
		if st.Nlink > 1 {
			return st, unix.EPERM
		}
	case unix.S_IFDIR:
	default:
		return st, unix.EPERM
	}
	return st, nil
}

func attr(st *unix.Stat_t) Attr {
	return Attr{Ino: st.Ino, Size: st.Size, Blocks: st.Blocks, Mode: st.Mode &^ 07000,
		Nlink: uint32(st.Nlink), BlockSize: uint32(st.Blksize),
		Atime: st.Atim.Nano(), Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano()}
}

// lookup checked the guest inode on an O_PATH fd. Recheck that identity on
// the I/O fd itself before any mutation, including truncation, or publication.
func (g *grant) openExisting(p string, flags int, expected *unix.Stat_t) (int, error) {
	fd, err := g.openAt(p, flags|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_NOFOLLOW, 0)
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
	*expected = st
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
	handles map[uint64]handle
	next    uint64
}

func (s *Server) serve(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	c := stream{handles: make(map[uint64]handle)}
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
		case opCreate, opMkdir, opSymlink, opUnlink, opRmdir, opRename, opWrite, opSetattr:
			return unix.EROFS
		case opOpen:
			if r.flags&(OpenFlagAccessMode|OpenFlagTrunc|OpenFlagCreate|OpenFlagAppend) != 0 {
				return unix.EROFS
			}
		}
	}
	h, ok := c.handles[r.handle]
	if !ok && (r.handle != 0 || r.op == opRead || r.op == opWrite || r.op == opReaddir || r.op == opFsync || r.op == opRelease) {
		return unix.EBADF
	}
	switch r.op {
	case opSymlink:
		return c.symlink(r, b)
	case opReadlink:
		e, err := c.lookup(r.path, false, r.ExpectedInode)
		if err != nil {
			return err
		}
		if e.target == "" {
			return unix.EINVAL
		}
		b.text(e.target)
	case opLookup, opGetattr, opSetattr:
		var st unix.Stat_t
		var err error
		if ok {
			st, err = statFD(h.fd)
		} else {
			var e entry
			e, err = c.lookup(r.path, r.op == opSetattr, r.ExpectedInode)
			r.path, st = e.path, e.st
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
			c.quota.charge(max(0, r.offset+int64(n)-st.Size), 0)
		}
		b.u32(uint32(n))
	case opMkdir:
		if typ := r.mode & unix.S_IFMT; typ != 0 && typ != unix.S_IFDIR {
			return unix.EPERM
		}
		fd, p, err := c.parent(r.path)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := c.quota.check(0, 1); err != nil {
			return err
		}
		if c.depth+dirDepth(p) > maxDirDepth {
			return unix.EOVERFLOW
		}
		if err := unix.Mkdirat(fd, path.Base(p), r.mode&0777); err != nil {
			return err
		}
		c.quota.charge(0, 1)
		e, err := c.lstat(p)
		if err != nil {
			return err
		}
		b.fixed(attr(&e.st))
	case opUnlink, opRmdir, opRename:
		return c.changeName(r)
	case opFsync:
		return unix.Fsync(h.fd)
	case opStatfs:
		if c.cfg.QuotaMode == "external" {
			return c.storageStats(b)
		}
		b.fixed(c.quota.statfs(c.readOnly))
	case opRelease:
		return c.release(r.handle)
	default:
		return unix.ENOSYS
	}
	return nil
}

// Report storage capacity for a delegated quota rather than the unused local
// limits. Clamp large network filesystem counters to the signed wire fields.
func (g *grant) storageStats(b *message) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(g.root, &fs); err != nil {
		return err
	}
	if fs.Frsize <= 0 {
		return unix.EIO
	}
	block := uint64(fs.Frsize)
	capacity := func(blocks uint64) int64 {
		if blocks > math.MaxInt64/block {
			return math.MaxInt64
		}
		return int64(blocks * block)
	}
	stats := StatFS{Bytes: capacity(fs.Blocks), Inodes: int64(min(fs.Files, math.MaxInt64))}
	if !g.readOnly {
		stats.FreeBytes = capacity(fs.Bavail)
		stats.FreeInodes = int64(min(fs.Ffree, math.MaxInt64))
	}
	b.fixed(stats)
	return nil
}

// Creation, truncation and append are separate transactions under quota.mu.
// In particular, never pass O_TRUNC to openat2, even for unchecked opens.
func hostOpenFlags(flags uint32, create bool) (int, error) {
	allowed := OpenFlagAccessMode | OpenFlagAppend | OpenFlagTrunc | OpenFlagSync | OpenFlagDSync
	if create {
		allowed |= OpenFlagCreate | OpenFlagExcl
	} else {
		allowed |= OpenFlagDirectory
	}
	if flags&^allowed != 0 {
		return 0, unix.EINVAL
	}
	var host int
	switch flags & OpenFlagAccessMode {
	case OpenFlagRdOnly:
		if flags&OpenFlagTrunc != 0 {
			return 0, unix.EINVAL
		}
		host = unix.O_RDONLY
	case OpenFlagWrOnly:
		host = unix.O_WRONLY
	case OpenFlagRdWr:
		host = unix.O_RDWR
	default:
		return 0, unix.EINVAL
	}
	if flags&OpenFlagDirectory != 0 {
		host |= unix.O_DIRECTORY
	}
	if flags&OpenFlagSync != 0 {
		host |= unix.O_SYNC
	}
	if flags&OpenFlagDSync != 0 {
		host |= unix.O_DSYNC
	}
	return host, nil
}

func (c *stream) open(r request, b *message) error {
	create := r.op == opCreate
	if typ := r.mode & unix.S_IFMT; create && typ != 0 && typ != unix.S_IFREG {
		return unix.EPERM
	}
	openFlags, err := hostOpenFlags(r.flags, create)
	if err != nil {
		return err
	}
	// Compare the tree's shared count against this grant's original policy.
	// The quota lock reserves the slot until publication.
	if c.quota.openFiles >= c.cfg.MaxOpenFiles {
		return unix.EMFILE
	}
	e, err := c.lookup(r.path, !create || r.flags&OpenFlagExcl == 0, r.ExpectedInode)
	st := e.st
	var fd int
	switch {
	case create && errors.Is(err, unix.ENOENT) && e.path != "":
		if err := c.quota.check(0, 1); err != nil {
			return err
		}
		fd, err = c.openAt(e.path, openFlags|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, r.mode)
		if err != nil {
			return err
		}
		c.quota.charge(0, 1)
		st, err = statFD(fd)
	case err != nil:
		return err
	case create && r.flags&OpenFlagExcl != 0:
		return unix.EEXIST
	case st.Mode&unix.S_IFMT == unix.S_IFDIR && r.flags&OpenFlagDirectory == 0:
		return unix.EISDIR
	default:
		fd, err = c.openExisting(e.path, openFlags, &st)
		if err != nil {
			return err
		}
		if r.flags&OpenFlagTrunc != 0 {
			err = c.truncate(fd, st.Size, 0)
			if err == nil && create {
				st, err = statFD(fd)
			}
		}
	}
	if err != nil {
		unix.Close(fd)
		return err
	}
	c.next++
	c.handles[c.next] = handle{fd: fd, ino: st.Ino, appendMode: r.flags&OpenFlagAppend != 0}
	if c.quota.open != nil && !c.quota.external {
		c.quota.open[st.Ino]++
	}
	c.quota.openFiles++
	b.u64(c.next)
	if create {
		b.fixed(attr(&st))
	}
	return nil
}

func (c *stream) release(id uint64) error {
	h := c.handles[id]
	delete(c.handles, id)
	q := c.quota
	q.openFiles--
	if q.open != nil && !q.external {
		q.open[h.ino]--
		if q.open[h.ino] == 0 {
			delete(q.open, h.ino)
			if st, err := statFD(h.fd); err == nil && st.Nlink == 0 {
				q.remove(st.Ino, fileBytes(&st))
			}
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
	c.quota.charge(size-old, 0)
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
	parent, from, err := c.parent(r.path)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	src, err := c.lstat(from)
	if err != nil {
		return err
	}
	if r.op != opRename {
		flags := 0
		if r.op == opRmdir {
			flags = unix.AT_REMOVEDIR
		}
		if err := unix.Unlinkat(parent, path.Base(from), flags); err != nil {
			return err
		}
		c.quota.remove(src.st.Ino, fileBytes(&src.st))
		return nil
	}
	if r.flags != 0 && r.flags != unix.RENAME_NOREPLACE && r.flags != unix.RENAME_EXCHANGE {
		return unix.EINVAL
	}
	dest, to, err := c.parent(r.target)
	if err != nil {
		return err
	}
	defer unix.Close(dest)
	replaced, statErr := c.lstat(to)
	if statErr != nil && !errors.Is(statErr, unix.ENOENT) {
		return statErr
	}
	if err := c.checkMove(src, to); err != nil {
		return err
	}
	if r.flags == unix.RENAME_EXCHANGE {
		if statErr != nil {
			return statErr
		}
		if err := c.checkMove(replaced, from); err != nil {
			return err
		}
	}
	if err := unix.Renameat2(parent, path.Base(from), dest, path.Base(to), uint(r.flags)); err != nil {
		return err
	}
	if statErr == nil && src.st.Ino != replaced.st.Ino && r.flags != unix.RENAME_EXCHANGE {
		c.quota.remove(replaced.st.Ino, fileBytes(&replaced.st))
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
			if typ != unix.DT_REG && typ != unix.DT_DIR && typ != unix.DT_LNK && typ != unix.DT_UNKNOWN {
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
