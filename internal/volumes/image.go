package volumes

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Walk one component at a time. An Lstat check followed by an absolute open
// alone would still allow replacement of a parent with a symlink in between.
func openHostDir(path string, create bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 {
		return nil, invalid("host directory")
	}
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for name := range strings.SplitSeq(path[1:], "/") {
		if name == "" {
			continue
		}
		next, err := openDirAt(dir, name, create)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func openDirAt(dir *os.File, name string, create bool) (*os.File, error) {
	const flags = unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_RDONLY
	parent := int(dir.Fd())
	fd, err := unix.Openat(parent, name, flags, 0)
	if create && errors.Is(err, unix.ENOENT) {
		if err = unix.Mkdirat(parent, name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
		fd, err = unix.Openat(parent, name, flags, 0)
	}
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		return nil, invalid("symlink or non-directory in host path")
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name)), nil
}

// All names passed to the *at helpers are single, validated path components.
func openRegular(dir *os.File, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if errors.Is(err, unix.ELOOP) {
		return nil, invalid("symlink at host file")
	}
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return nil, invalid("expected owned, single-link regular file")
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name)), nil
}

func tempFile(dir *os.File) (*os.File, error) {
	return openRegular(dir, ".tmp-"+rand.Text(), os.O_CREATE|os.O_EXCL|os.O_RDWR)
}

func discardTemp(dir, f *os.File) {
	f.Close()
	unix.Unlinkat(int(dir.Fd()), filepath.Base(f.Name()), 0)
}

func formatImage(ctx context.Context, f *os.File, size int64, skip bool, binary string) error {
	if err := f.Truncate(size); err != nil {
		return err
	}
	if skip {
		return ctx.Err()
	}
	if binary == "" {
		for _, name := range []string{"mkfs.ext4", "mke2fs", "/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4", "/usr/sbin/mke2fs", "/sbin/mke2fs"} {
			if p, err := exec.LookPath(name); err == nil {
				binary = p
				break
			}
		}
		if binary == "" {
			return errors.New("mkfs.ext4 or mke2fs required to format volume")
		}
	}
	// Give mkfs the already-open image, not an attacker-replaceable pathname.
	cmd := exec.CommandContext(ctx, binary, "-t", "ext4", "-F", "-q", "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{f}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("format ext4: %w: %s", err, out)
	}
	return nil
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type imageReader interface {
	io.ReaderAt
	io.Seeker
	Stat() (os.FileInfo, error)
}

// walkImage hashes the complete logical image, including holes, but presents
// only nonzero blocks to the visitor. The slice is reused after each call.
func walkImage(ctx context.Context, f imageReader, size, blockSize int64, visit func(index int64, raw []byte) error) (string, error) {
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() != size {
		return "", fmt.Errorf("%w: unexpected image size", ErrCorrupt)
	}
	hash := sha256.New()
	buf := make([]byte, min(size, blockSize))
	var zeros []byte
	if visit != nil {
		zeros = make([]byte, len(buf))
	}
	var data, end int64
	for off := int64(0); off < size; off += blockSize {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		block := buf[:min(blockSize, size-off)]
		if visit != nil && off >= end {
			data, end, err = nextImageExtent(f, off, size)
			if err != nil {
				return "", err
			}
		}
		// A hole contributes to the whole-image digest, but needs no read.
		// Read any block intersecting data in full, including both edges.
		if off+int64(len(block)) <= data {
			hash.Write(zeros[:len(block)])
			continue
		}
		if _, err := f.ReadAt(block, off); err != nil {
			return "", err
		}
		hash.Write(block)
		if visit != nil && !bytes.Equal(block, zeros[:len(block)]) {
			if err := visit(off/blockSize, block); err != nil {
				return "", err
			}
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func cloneImage(ctx context.Context, dst, src *os.File, size int64) (string, error) {
	if unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())) == nil {
		return walkImage(ctx, dst, size, mib, nil)
	}
	if err := dst.Truncate(size); err != nil {
		return "", err
	}
	return walkImage(ctx, src, size, 64*1024, func(index int64, b []byte) error {
		_, err := dst.WriteAt(b, index*64*1024)
		return err
	})
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: oversized data", ErrCorrupt)
	}
	return data, nil
}
