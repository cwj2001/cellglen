package checkpointstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Walk every component with NOFOLLOW; neither the basename nor an ancestor may
// redirect a host-only credential/archive path through a symlink.
func openPath(path string, directory bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrPrivatePath
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrPrivatePath
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		if i < len(parts)-1 || directory {
			flags |= syscall.O_DIRECTORY
		}
		next, openErr := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if openErr != nil {
			return nil, ErrPrivatePath
		}
		fd = next
	}
	file := os.NewFile(uintptr(fd), "checkpoint-private")
	if !privateFile(file, directory) {
		file.Close()
		return nil, ErrPrivatePath
	}
	return file, nil
}

func privateFile(file *os.File, directory bool) bool {
	info, err := file.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return false
	}
	if directory {
		return info.IsDir() && info.Mode().Perm() == 0700
	}
	return info.Mode().IsRegular() && stat.Nlink == 1 && info.Mode().Perm() == 0600
}

func readPrivate(path string, max int64) ([]byte, error) {
	file, err := openPath(path, false)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || int64(len(data)) > max || !privateFile(file, false) {
		return nil, ErrPrivatePath
	}
	return data, nil
}

func trustedPublicDir(fd int) bool {
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil {
		return false
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return false
	}
	if stat.Mode&0022 != 0 && stat.Mode&syscall.S_ISVTX == 0 {
		return false
	}
	return true
}

func publicCertFile(file *os.File) bool {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return false
	}
	return stat.Uid == 0 || int(stat.Uid) == os.Geteuid()
}

// readPublicCert reads a public CA bundle without following symlinks on any
// path component. Unlike readPrivate, it allows 0644/root-owned trust files
// (such as /etc/ssl/certs/*) while still refusing symlinks, hardlinks, foreign
// ownership, and group/world-writable directories or files.
func readPublicCert(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrPrivatePath
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrPrivatePath
	}
	if !trustedPublicDir(fd) {
		syscall.Close(fd)
		return nil, ErrPrivatePath
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		isDir := i < len(parts)-1
		if isDir {
			flags |= syscall.O_DIRECTORY
		}
		next, openErr := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if openErr != nil {
			return nil, ErrPrivatePath
		}
		if isDir && !trustedPublicDir(next) {
			syscall.Close(next)
			return nil, ErrPrivatePath
		}
		fd = next
	}
	file := os.NewFile(uintptr(fd), "checkpoint-public-cert")
	defer file.Close()
	if !publicCertFile(file) {
		return nil, ErrPrivatePath
	}
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || int64(len(data)) > max || !publicCertFile(file) {
		return nil, ErrPrivatePath
	}
	return data, nil
}

func newStage(parentPath string) (*Bundle, error) {
	parent, err := openPath(parentPath, true)
	if err != nil {
		return nil, err
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		parent.Close()
		return nil, ErrPrivatePath
	}
	name := "checkpoint-" + hex.EncodeToString(random[:])
	if syscall.Mkdirat(int(parent.Fd()), name, 0700) != nil {
		parent.Close()
		return nil, ErrPrivatePath
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR)
		parent.Close()
		return nil, ErrPrivatePath
	}
	bundle := &Bundle{parent: parent, stage: os.NewFile(uintptr(fd), "checkpoint-stage"), stageName: name}
	if !privateFile(bundle.stage, true) {
		bundle.Close()
		return nil, ErrPrivatePath
	}
	fd, err = syscall.Openat(int(bundle.stage.Fd()), "archive.bin", syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		bundle.Close()
		return nil, ErrPrivatePath
	}
	bundle.archive = os.NewFile(uintptr(fd), "checkpoint-archive")
	bundle.archivePath = filepath.Join(parentPath, name, "archive.bin")
	if !privateFile(bundle.archive, false) {
		bundle.Close()
		return nil, ErrPrivatePath
	}
	return bundle, nil
}

// Allocate only on the already-held writable staging inode. KEEP_SIZE leaves
// logical EOF untouched; filesystems may round the allocation to whole blocks.
func (b *Bundle) allocateArchive(ctx context.Context, length int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := unix.Fallocate(int(b.archive.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, length)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		return ErrArchiveAllocation
	}
	return nil
}

// Replace the writable staging handle with a read-only handle to the same
// verified inode, keeping the original FD held throughout the comparison.
func (b *Bundle) sealArchive() error {
	fd, err := syscall.Openat(int(b.stage.Fd()), "archive.bin", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return ErrPrivatePath
	}
	reader := os.NewFile(uintptr(fd), "checkpoint-archive")
	before, beforeErr := b.archive.Stat()
	after, afterErr := reader.Stat()
	if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) || !privateFile(reader, false) {
		reader.Close()
		return ErrPrivatePath
	}
	if err := b.archive.Close(); err != nil {
		reader.Close()
		return ErrPrivatePath
	}
	b.archive = reader
	return nil
}

// Close is idempotent. FD-relative unlink never recursively follows a replaced
// pathname or removes caller content, even if staging has been renamed.
func (b *Bundle) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return b.closeErr
	}
	b.closed = true
	var errs []error
	if b.stage != nil {
		if b.archive != nil {
			fd, err := syscall.Openat(int(b.stage.Fd()), "archive.bin", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
			if err == nil {
				current := os.NewFile(uintptr(fd), "checkpoint-archive-check")
				a, ea := current.Stat()
				z, ez := b.archive.Stat()
				if ea == nil && ez == nil && os.SameFile(a, z) {
					if err := syscall.Unlinkat(int(b.stage.Fd()), "archive.bin"); err != nil {
						errs = append(errs, ErrPrivatePath)
					}
				} else {
					errs = append(errs, ErrPrivatePath)
				}
				current.Close()
			} else if !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, ErrPrivatePath)
			}
		}
		if b.parent != nil {
			// Rmdir is FD-relative, with an inode comparison first. It never
			// recursively deletes entries introduced by another owner.
			fd, err := syscall.Openat(int(b.parent.Fd()), b.stageName, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err == nil {
				current := os.NewFile(uintptr(fd), "checkpoint-stage-check")
				a, ea := current.Stat()
				z, ez := b.stage.Stat()
				if ea == nil && ez == nil && os.SameFile(a, z) {
					if err := unix.Unlinkat(int(b.parent.Fd()), b.stageName, unix.AT_REMOVEDIR); err != nil {
						errs = append(errs, ErrPrivatePath)
					}
				} else {
					errs = append(errs, ErrPrivatePath)
				}
				current.Close()
			} else if !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, ErrPrivatePath)
			}
			errs = append(errs, b.parent.Sync())
		}
		errs = append(errs, b.stage.Close())
	}
	if b.archive != nil {
		errs = append(errs, b.archive.Close())
	}
	if b.parent != nil {
		errs = append(errs, b.parent.Close())
	}
	b.closeErr = errors.Join(errs...)
	return b.closeErr
}
