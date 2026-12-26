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
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const noLinks = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

const maxDirDepth = firecracker.MaxSharedDirDepth // The export root is depth zero.

const (
	ownerDirMode  = 0700
	ownerFileMode = 0600
)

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
	e := &export{root: root, cfg: c, pread: unix.Pread, pwrite: unix.Pwrite}
	if err := check(e); err != nil {
		return nil, errors.Join(err, e.close())
	}
	if e.quota == nil {
		e.quota = &QuotaTracker{maxBytes: c.MaxBytes, maxInodes: c.MaxInodes, external: c.QuotaMode == "external"}
	}
	if !c.ReadOnly {
		e.quota.open = make(map[uint64]*openInode)
		if e.quota.external {
			return e, nil
		}
		tree := grant{export: e, root: e.root}
		if err := tree.scan(e.root, ".", "", 0, true); err != nil {
			return nil, errors.Join(err, e.close())
		}
	}
	return e, nil
}

func (e *export) close() error { return unix.Close(e.root) }

func (e *export) pinGrant(subPath string, readOnly bool) (*grant, error) {
	g := &grant{export: e, root: e.root, readOnly: readOnly || e.cfg.ReadOnly}
	if subPath == "" {
		return g, nil
	}
	e.quota.mu.Lock()
	defer e.quota.mu.Unlock()
	fd, err := unix.Openat2(e.root, subPath, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: beneath | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	g.root, g.depth, g.prefix = fd, dirDepth(subPath), subPath+"/"
	if e.quota.scopes == nil {
		e.quota.scopes = make(map[*grant]struct{})
	}
	e.quota.scopes[g] = struct{}{}
	return g, nil
}

func (g *grant) close() error {
	if g.root == g.export.root {
		return nil
	}
	g.quota.mu.Lock()
	delete(g.quota.scopes, g)
	g.quota.mu.Unlock()
	return unix.Close(g.root)
}

// An ancestor grant can move a directory that another sandbox has pinned.
// Adjust only its export-wide path budget; the fd remains its sole authority.
func (g *grant) moveScopes(from, to string, exchange bool) {
	if len(g.quota.scopes) == 0 {
		return
	}
	from, to = g.prefix+from+"/", g.prefix+to+"/"
	for pin := range g.quota.scopes {
		switch {
		case strings.HasPrefix(pin.prefix, from):
			pin.prefix = to + pin.prefix[len(from):]
		case exchange && strings.HasPrefix(pin.prefix, to):
			pin.prefix = from + pin.prefix[len(to):]
		default:
			continue
		}
		pin.depth = strings.Count(pin.prefix, "/")
	}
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
	if p != "." && len(g.prefix)+len(p) >= MaxPathSize {
		return -1, unix.ENAMETOOLONG
	}
	// Files can be one component deeper than the deepest directory.
	if depth := g.depth + dirDepth(p); depth > maxDirDepth+1 || depth > maxDirDepth && flags&unix.O_DIRECTORY != 0 {
		return -1, unix.EOVERFLOW
	}
	return openPinned(g.root, p, flags, mode)
}

func openPinned(parent int, p string, flags int, mode uint32) (int, error) {
	return unix.Openat2(parent, p, &unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC), Mode: uint64(mode & 0777),
		Resolve: beneath | unix.RESOLVE_NO_SYMLINKS,
	})
}

// Return the pinned parent and the resolved grant-relative child path. Pass
// only its final, non-special component to *at calls without resolve flags.
func (g *grant) parent(p string) (int, string, error) {
	if len(g.prefix)+len(p) >= MaxPathSize {
		return -1, "", unix.ENAMETOOLONG
	}
	if !validPath(p) || p == "." {
		return -1, "", unix.EINVAL
	}
	dir := path.Dir(p)
	fd, err := g.openAt(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err == unix.ELOOP {
		e, resolveErr := g.lookup(dir, followLink, 0)
		if resolveErr != nil {
			return -1, "", resolveErr
		}
		p = path.Join(e.path, path.Base(p))
		if len(g.prefix)+len(p) >= MaxPathSize {
			return -1, "", unix.ENAMETOOLONG
		}
		fd, err = g.openAt(e.path, unix.O_PATH|unix.O_DIRECTORY, 0)
	}
	return fd, p, err
}

// Walk the source by pinned dirfds. At startup charge each entry once; on
// rename check the prospective grant-relative prefix without charging again.
func (g *grant) scan(parent int, dir, dstPrefix string, depth int, account bool) error {
	if depth > maxDirDepth {
		return unix.EOVERFLOW
	}
	fd, err := openPinned(parent, dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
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
			if len(g.prefix)+len(dstPrefix)+len(name) >= MaxPathSize {
				return unix.ENAMETOOLONG
			}
			if !validPath(name) {
				return unix.EINVAL
			}
			child, err := openPinned(fd, name, unix.O_PATH|unix.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			var st unix.Stat_t
			err = unix.Fstat(child, &st)
			var target string
			if err == nil && !account && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				target, err = readLinkFD(child)
			}
			unix.Close(child)
			if err != nil {
				return err
			}
			if account {
				if err := g.quota.scanEntry(fileBytes(&st)); err != nil {
					return err
				}
			}
			if target != "" {
				if err := g.checkTarget(dstPrefix+name, target); err != nil {
					return err
				}
			}
			if st.Mode&unix.S_IFMT == unix.S_IFDIR {
				if err := g.scan(fd, name, dstPrefix+name+"/", depth+1, account); err != nil {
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
	return g.scan(g.root, src.path, to+"/", g.depth+dirDepth(to), false)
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
	inFlight   sync.WaitGroup
	dirMu      sync.Mutex // Seek and getdents share the directory cursor.
}

// A connection chooses exactly one grant in Hello. Handles are local to
// this stream and can never refer to a file from another grant or session.
type stream struct {
	*grant
	handles map[uint64]*handle
	next    uint64
}

func (s *Server) serve(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	c := stream{handles: make(map[uint64]*handle)}
	defer c.closeHandles()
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
			case c.grant == nil:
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
				err = c.dispatch(r, &b)
			}
		}
		if err != nil {
			b = b[:headerSize]
			order.PutUint32(b[12:], uint32(errno(err)))
		}
		if err := b.send(conn); err != nil {
			return err
		}
		if c.grant == nil {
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
	switch r.op {
	case opRead, opWrite, opReaddir, opFsync:
		return c.handleIO(r, b)
	case opRelease:
		return c.release(r.handle)
	case opStatfs:
		if c.cfg.QuotaMode == "external" {
			return c.storageStats(b)
		}
	}
	c.quota.mu.Lock()
	defer c.quota.mu.Unlock()
	switch r.op {
	case opSymlink:
		return c.symlink(r, b)
	case opReadlink:
		e, err := c.lookup(r.path, inspectLink, r.ExpectedInode)
		if err != nil {
			return err
		}
		if e.target == "" {
			return unix.EINVAL
		}
		b.text(e.target)
	case opLookup, opGetattr, opSetattr:
		e, err := c.target(r)
		if err != nil {
			return err
		}
		if r.op == opSetattr {
			r.path = e.path
			e.st, err = c.setattr(r, e.st)
			if err != nil {
				return err
			}
		}
		b.fixed(attr(&e.st))
	case opOpen, opCreate:
		return c.open(r, b)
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
		name := path.Base(p)
		if err := unix.Mkdirat(fd, name, r.mode&0777|ownerDirMode); err != nil {
			return err
		}
		c.quota.charge(0, 1)
		dir, err := openPinned(fd, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer unix.Close(dir)
		st, err := statFD(dir)
		if err != nil {
			return err
		}
		if st.Mode&ownerDirMode != ownerDirMode {
			// The host umask (or an inherited ACL) can mask owner bits.
			// Use the pin even if permissions prevent opening an I/O fd;
			// fchmodat with AT_EMPTY_PATH requires a newer Linux kernel.
			if err := unix.Chmod(fmt.Sprintf("/proc/self/fd/%d", dir), st.Mode&07777|ownerDirMode); err != nil {
				return err
			}
			st, err = statFD(dir)
			if err != nil {
				return err
			}
		}
		b.fixed(attr(&st))
	case opUnlink, opRmdir, opRename:
		return c.changeName(r)
	case opStatfs:
		b.fixed(c.quota.statfs(c.readOnly))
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

// Never pass O_TRUNC to openat2, even for unchecked opens. The checked fd
// must participate in the same size transaction as outstanding writes.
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
	if flags&OpenFlagAppend != 0 {
		// Linux pwrite honors O_APPEND. In particular this also serializes
		// appends on externally managed exports at the filesystem.
		host |= unix.O_APPEND
	}
	if flags&OpenFlagSync != 0 {
		host |= unix.O_SYNC
	}
	if flags&OpenFlagDSync != 0 {
		host |= unix.O_DSYNC
	}
	return host, nil
}

// Resolve under the namespace lock, revalidating both the name and expected
// inode if a conflicting size transaction made us drop it. No side effects
// (including allocating an open slot) have happened at this point.
func (c *stream) target(r request) (entry, error) {
	mode := inspectLink
	switch r.op {
	case opOpen:
		mode = followLink
	case opCreate:
		if r.flags&OpenFlagExcl == 0 {
			mode = followLink
		}
	case opSetattr:
		// FUSE identifies the inode itself. Only unchecked path-based
		// chmod/truncate retain the original follow-by-name semantics.
		mode = linkMetadata
		if r.ExpectedInode == 0 && r.changes.Valid&(SetMode|SetSize) != 0 {
			mode = followLink
		}
	}
	resize := r.flags&OpenFlagTrunc != 0 || r.changes.Valid&SetSize != 0
	for {
		// A wait drops the lock, so check both limits again on retry.
		if r.op == opOpen || r.op == opCreate {
			if err := c.quota.checkOpen(c.sandboxID, c.cfg.MaxOpenFiles); err != nil {
				return entry{}, err
			}
		}
		var e entry
		var err error
		if r.handle == 0 {
			e, err = c.lookup(r.path, mode, r.ExpectedInode)
		} else {
			h := c.handles[r.handle]
			if h == nil {
				return entry{}, unix.EBADF
			}
			e.st, err = statFD(h.fd)
		}
		if err != nil || !resize || !c.quota.waitWriter(e.st.Ino) {
			return e, err
		}
	}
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
	e, err := c.target(r)
	st := e.st
	var fd int
	switch {
	case create && errors.Is(err, unix.ENOENT) && e.path != "":
		if err := c.quota.check(0, 1); err != nil {
			return err
		}
		fd, err = c.openAt(e.path, openFlags|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, r.mode|ownerFileMode)
		if err != nil {
			return err
		}
		c.quota.charge(0, 1)
		st, err = statFD(fd)
		if err == nil && st.Mode&ownerFileMode != ownerFileMode {
			// Restore only the owner floor after the host umask or ACL.
			if err = unix.Fchmod(fd, st.Mode&0777|ownerFileMode); err == nil {
				st, err = statFD(fd)
			}
		}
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
	c.handles[c.next] = &handle{fd: fd, ino: st.Ino, appendMode: r.flags&OpenFlagAppend != 0}
	if c.quota.open != nil && !c.quota.external {
		f := c.quota.open[st.Ino]
		if f == nil {
			f = &openInode{}
			c.quota.open[st.Ino] = f
		}
		f.refs++
	}
	c.quota.opened(c.sandboxID)
	b.u64(c.next)
	if create {
		b.fixed(attr(&st))
	}
	return nil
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

func changeTimes(v Changes) []unix.Timespec {
	ts := func(bit, now uint32, ns int64) unix.Timespec {
		if v.Valid&now != 0 {
			return unix.Timespec{Nsec: unix.UTIME_NOW}
		}
		if v.Valid&bit == 0 {
			return unix.Timespec{Nsec: unix.UTIME_OMIT}
		}
		return unix.NsecToTimespec(ns)
	}
	return []unix.Timespec{ts(SetAtime, SetAtimeNow, v.Atime), ts(SetMtime, SetMtimeNow, v.Mtime)}
}

func (g *grant) setattrLink(p string, expected unix.Stat_t, v Changes) (unix.Stat_t, error) {
	if v.Valid&(SetMode|SetSize) != 0 {
		return expected, unix.EOPNOTSUPP
	}
	parent, p, err := g.parent(p)
	if err != nil {
		return expected, err
	}
	defer unix.Close(parent)
	base := path.Base(p)
	var st unix.Stat_t
	stat := func() error {
		if err := unix.Fstatat(parent, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Dev != expected.Dev || st.Ino != expected.Ino || st.Mode&unix.S_IFMT != unix.S_IFLNK || st.Nlink != 1 {
			return unix.ESTALE
		}
		return nil
	}
	if err := stat(); err != nil {
		return st, err
	}
	if err := unix.UtimesNanoAt(parent, base, changeTimes(v), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, err
	}
	err = stat()
	return st, err
}

func (c *stream) setattr(r request, st unix.Stat_t) (unix.Stat_t, error) {
	v := r.changes
	if v.Valid&^validChanges != 0 {
		return st, unix.EPERM
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return c.setattrLink(r.path, st, v)
	}
	var fd int
	if r.handle != 0 {
		fd = c.handles[r.handle].fd
	} else {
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
		minimum := uint32(ownerFileMode)
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			minimum = ownerDirMode
		}
		if err := unix.Fchmod(fd, v.Mode&0777|minimum); err != nil {
			return st, err
		}
	}
	if v.Valid&(SetAtime|SetMtime|SetAtimeNow|SetMtimeNow) != 0 {
		if err := unix.UtimesNanoAt(fd, "", changeTimes(v), unix.AT_EMPTY_PATH); err != nil {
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
	src, err := c.lstat(from, r.op == opRename)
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
	replaced, statErr := c.lstat(to, r.flags == unix.RENAME_EXCHANGE)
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
	if src.st.Mode&unix.S_IFMT == unix.S_IFDIR || replaced.st.Mode&unix.S_IFMT == unix.S_IFDIR {
		c.moveScopes(from, to, r.flags == unix.RENAME_EXCHANGE)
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
