package checkpointstore

import (
	"context"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// ArchiveReader is an opaque, held-inode borrow for synchronous Go archive
// inspection. It exposes neither a raw descriptor nor a pathname.
type ArchiveReader interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// NewArchiveReader borrows a private held inode for synchronous Go inspection.
// It duplicates the held descriptor, not its pathname, and performs every raw
// custody check here. The returned borrow exposes neither descriptor nor path.
func NewArchiveReader(file *os.File) (ArchiveReader, error) {
	var stat unix.Stat_t
	if file == nil || unix.Fstat(int(file.Fd()), &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || stat.Size < 1 {
		return nil, ErrPrivatePath
	}
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, ErrPrivatePath
	}
	reader := &archiveReader{file: os.NewFile(uintptr(fd), "checkpoint-go-reader"), size: stat.Size}
	var held unix.Stat_t
	if unix.Fstat(fd, &held) != nil || held.Dev != stat.Dev || held.Ino != stat.Ino || held.Size != stat.Size || held.Mode != stat.Mode || held.Uid != stat.Uid || held.Nlink != 1 {
		reader.Close()
		return nil, ErrPrivatePath
	}
	return reader, nil
}

type archiveReader struct {
	file *os.File
	size int64
	once sync.Once
	err  error
}

func (r *archiveReader) Size() int64                             { return r.size }
func (r *archiveReader) ReadAt(p []byte, off int64) (int, error) { return r.file.ReadAt(p, off) }
func (r *archiveReader) Close() error {
	r.once.Do(func() { r.err = r.file.Close() })
	return r.err
}

// checkEnvelope borrows a held inode synchronously; ReadAt leaves the upload
// or materialization offset alone.
func checkEnvelope(ctx context.Context, file *os.File, size int64, want string) error {
	magic, _, _, err := ReadArchiveEnvelope(ctx, &archiveReader{file: file, size: size})
	if err != nil || magic != want {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrCorrupt
	}
	return nil
}

func (b *Bundle) IsIncremental() bool { return b.incremental || b.baseArchive != nil }

// OpenReader returns an independently owned Go-only borrow.
func (b *Bundle) OpenReader(ctx context.Context) (ArchiveReader, error) {
	return b.openReader(ctx, b.archive)
}

// OpenBaseReader borrows the verified full archive of an incremental bundle.
func (b *Bundle) OpenBaseReader(ctx context.Context) (ArchiveReader, error) {
	return b.openReader(ctx, b.baseArchive)
}

func (b *Bundle) openReader(ctx context.Context, file *os.File) (ArchiveReader, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.closed {
		return nil, os.ErrClosed
	}
	if file == nil {
		return nil, ErrInvalid
	}
	return NewArchiveReader(file)
}

// NativeArchive returns the materialized archive file while the bundle is open.
func (b *Bundle) NativeArchive() (*os.File, error) {
	return b.heldFile(b.archive)
}

// BaseArchive returns the full base file while the incremental bundle is open.
func (b *Bundle) BaseArchive() (*os.File, error) {
	return b.heldFile(b.baseArchive)
}

func (b *Bundle) heldFile(file *os.File) (*os.File, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, os.ErrClosed
	}
	if file == nil {
		return nil, ErrInvalid
	}
	return file, nil
}

func (b *Bundle) CoalesceToDir(ctx context.Context, destDir string, opts CoalesceOptions) ([]byte, error) {
	base, err := b.OpenBaseReader(ctx)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	diff, err := b.OpenReader(ctx)
	if err != nil {
		return nil, err
	}
	defer diff.Close()
	return CoalesceArchivesToDir(ctx, base, diff, destDir, opts)
}

func (b *Bundle) CoalesceFromBaseDir(ctx context.Context, baseDir, destDir string, opts CoalesceOptions) ([]byte, error) {
	if !b.IsIncremental() {
		return nil, ErrInvalid
	}
	diff, err := b.OpenReader(ctx)
	if err != nil {
		return nil, err
	}
	defer diff.Close()
	return CoalesceFromBaseDir(ctx, baseDir, diff, destDir, opts)
}
