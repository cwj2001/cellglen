// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

var errInvalidFileTarget = errors.New("target is not a regular, singly linked file")

// Keep the resolved parent open throughout the write. Neither a replaced parent
// nor a changed symlink can redirect the commit or the temporary-file cleanup.
type atomicFile struct {
	dir, file *os.File
	leaf, tmp string
	old       unix.Stat_t
	exists    bool
	mode      fs.FileMode
	uid, gid  int
	acl       []byte
}

func newAtomicFile(path string, followLeaf bool, mode fs.FileMode, uid, gid uint32) (*atomicFile, error) {
	a, err := prepareAtomicFile(path, followLeaf, mode, uid, gid)
	if err != nil {
		return nil, err
	}
	if err := a.stage(); err != nil {
		a.cleanup()
		return nil, err
	}
	return a, nil
}

func prepareAtomicFile(path string, followLeaf bool, mode fs.FileMode, uid, gid uint32) (*atomicFile, error) {
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	parent, leaf := filepath.Split(path)
	if leaf == "" {
		return nil, errInvalidFileTarget
	}
	dir, err := unix.Open(parent, dirFlags, 0)
	if err != nil {
		return nil, err
	}
	var old unix.Stat_t
	var exists bool
	for hops := 0; ; hops++ {
		err = unix.Fstatat(dir, leaf, &old, unix.AT_SYMLINK_NOFOLLOW)
		exists = err == nil
		if !exists || old.Mode&unix.S_IFMT != unix.S_IFLNK || !followLeaf {
			break
		}
		if hops == 40 {
			err = unix.ELOOP
			break
		}
		var target [unix.PathMax]byte
		n, linkErr := unix.Readlinkat(dir, leaf, target[:])
		if linkErr != nil {
			err = linkErr
			break
		}
		parent, leaf = filepath.Split(string(target[:n]))
		if leaf == "" {
			err = errInvalidFileTarget
			break
		}
		if parent != "" {
			var next int
			next, err = unix.Openat(dir, parent, dirFlags, 0)
			if err != nil {
				break
			}
			_ = unix.Close(dir)
			dir = next
		}
	}
	if err != nil && (exists || !errors.Is(err, unix.ENOENT)) {
		_ = unix.Close(dir)
		return nil, err
	}
	a := &atomicFile{dir: os.NewFile(uintptr(dir), parent), leaf: leaf, old: old, exists: exists, mode: mode, uid: int(uid), gid: int(gid)}
	if err := a.prepare(followLeaf); err != nil {
		a.cleanup()
		return nil, err
	}
	return a, nil
}

func (a *atomicFile) prepare(followLeaf bool) error {
	dir := int(a.dir.Fd())
	if a.exists {
		switch a.old.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			// A Move replaces the link itself, just like a same-device rename.
			if followLeaf {
				return errInvalidFileTarget
			}
		case unix.S_IFREG:
			if a.old.Nlink != 1 {
				return errInvalidFileTarget
			}
			if err := unix.Faccessat(dir, a.leaf, unix.W_OK, unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			a.mode = fs.FileMode(a.old.Mode & 0o777)
			if a.old.Mode&unix.S_ISVTX != 0 {
				a.mode |= fs.ModeSticky
			}
			// Never propagate set-id bits or file capabilities onto new contents.
			a.uid, a.gid = int(a.old.Uid), int(a.old.Gid)
			acl, err := a.readACL(dir)
			if err != nil {
				return err
			}
			a.acl = acl
		default:
			return errInvalidFileTarget
		}
	}
	return nil
}

func (a *atomicFile) stage() error {
	dir := int(a.dir.Fd())
	perm := uint32(0o600)
	newFile := !a.exists || a.old.Mode&unix.S_IFMT == unix.S_IFLNK
	if newFile {
		perm = uint32(a.mode.Perm())
	}
	// An unnamed same-directory inode leaves nothing behind if envd crashes
	// during streaming. Some filesystems only support named temporaries.
	name := "."
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_TMPFILE|unix.O_CLOEXEC, perm)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EISDIR) || errors.Is(err, unix.ENOENT) {
		if newFile {
			// Capture the kernel-applied umask/default ACL using an empty inode.
			// The actual named staging file must never be born world-readable.
			mode, err := probeFileMode(dir, perm)
			if err != nil {
				return err
			}
			a.mode = mode
			newFile = false
		}
		name = ".cellglen-write-" + rand.Text()
		fd, err = unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if err == nil {
			a.tmp = name
		}
	}
	if err != nil {
		return err
	}
	a.file = os.NewFile(uintptr(fd), name)
	if newFile {
		info, err := a.file.Stat()
		if err != nil {
			return err
		}
		a.mode = info.Mode().Perm()
		return a.file.Chmod(0o600)
	}
	return nil
}

func probeFileMode(dir int, perm uint32) (fs.FileMode, error) {
	name := ".cellglen-write-" + rand.Text()
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, perm)
	if err != nil {
		return 0, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	return fs.FileMode(st.Mode & 0o777), errors.Join(err, unix.Unlinkat(dir, name, 0), unix.Close(fd))
}

const fileAccessACL = "system.posix_acl_access"

func (a *atomicFile) openExisting(dir int) (int, error) {
	fd, err := unix.Openat(dir, a.leaf, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil && !a.matchesTarget(&st) {
		err = errInvalidFileTarget
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (a *atomicFile) readACL(dir int) ([]byte, error) {
	fd, err := a.openExisting(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	// An O_PATH descriptor pins the inode but cannot be passed to fgetxattr.
	path := fdPath(fd)
	n, err := unix.Getxattr(path, fileAccessACL, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil, nil
	}
	if err != nil || n == 0 {
		return nil, err
	}
	buf := make([]byte, n)
	n, err = unix.Getxattr(path, fileAccessACL, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (a *atomicFile) composeMetadata() (map[string]string, error) {
	if !a.exists {
		return nil, nil
	}
	fd, err := a.openExisting(int(a.dir.Fd()))
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return readE2BMetadata(fdPath(fd)), nil
}

func fdPath(fd int) string {
	return "/proc/self/fd/" + strconv.Itoa(fd)
}

func openRegularFile(path string, nofollow bool) (*os.File, error) {
	flags := unix.O_PATH | unix.O_CLOEXEC
	if nofollow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Open(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errInvalidFileTarget
	}
	return os.Open(fdPath(fd))
}

func (a *atomicFile) matchesTarget(st *unix.Stat_t) bool {
	return st.Dev == a.old.Dev && st.Ino == a.old.Ino && st.Mode == a.old.Mode &&
		st.Nlink == a.old.Nlink && st.Uid == a.old.Uid && st.Gid == a.old.Gid
}

func (a *atomicFile) cleanup() {
	_ = a.file.Close() // os.File.Close is safe on a nil or already closed file.
	if a.tmp != "" {
		_ = unix.Unlinkat(int(a.dir.Fd()), a.tmp, 0)
	}
	_ = a.dir.Close()
}

func (a *atomicFile) publish(meta map[string]string) error {
	return a.publishWithOwnership(meta, os.Geteuid() == 0, (*os.File).Chown, unix.Fstatfs)
}

func (a *atomicFile) publishWithOwnership(meta map[string]string, chownNew bool, chown func(*os.File, int, int) error, fstatfs func(int, *unix.Statfs_t) error) error {
	f := a.file
	fd, dir := int(f.Fd()), int(a.dir.Fd())
	replacingRegular := a.exists && a.old.Mode&unix.S_IFMT == unix.S_IFREG
	if chownNew || replacingRegular {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if int(st.Uid) != a.uid || int(st.Gid) != a.gid {
			if err := chown(f, a.uid, a.gid); err != nil {
				// Shared FUSE mounts may expose fixed ownership and reject chown.
				// Only new regular files can use the mount's fixed owner.
				if replacingRegular || !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.ENOTSUP) {
					return err
				}
				var mount unix.Statfs_t
				if fstatfs(fd, &mount) != nil || mount.Type != unix.FUSE_SUPER_MAGIC {
					return err
				}
			}
		}
	}
	if err := f.Chmod(a.mode); err != nil {
		return err
	}
	if len(a.acl) != 0 {
		if err := unix.Fsetxattr(fd, fileAccessACL, a.acl, 0); err != nil {
			return err
		}
	} else if replacingRegular {
		// The parent default ACL is for new files, not replacements.
		if err := unix.Fremovexattr(fd, fileAccessACL); err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
			return err
		}
	}
	for k, v := range meta {
		if err := unix.Fsetxattr(fd, xattrNamespacePrefix+k, []byte(v), 0); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	var staged, entry unix.Stat_t
	if err := unix.Fstat(fd, &staged); err != nil {
		return err
	}
	if a.tmp == "" {
		name := ".cellglen-write-" + rand.Text()
		if err := unix.Linkat(unix.AT_FDCWD, fdPath(fd), dir, name, unix.AT_SYMLINK_FOLLOW); err != nil {
			return err
		}
		a.tmp = name
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Fstatat(dir, a.tmp, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if entry.Dev != staged.Dev || entry.Ino != staged.Ino || entry.Nlink != 1 {
		return errInvalidFileTarget
	}
	var err error
	if a.exists {
		if err = unix.Fstatat(dir, a.leaf, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if !a.matchesTarget(&entry) {
			return errInvalidFileTarget
		}
		err = unix.Renameat(dir, a.tmp, dir, a.leaf)
	} else {
		err = unix.Renameat2(dir, a.tmp, dir, a.leaf, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return err
	}
	a.tmp = ""
	return a.dir.Sync()
}
