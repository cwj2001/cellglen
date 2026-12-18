package checkpointstore

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const archiveMaxCloneSize = 1 << 40

// sparseDataRange returns the next page-aligned data range, clipped at size.
// EOF and a wholly sparse remainder are both represented by [size, size).
func sparseDataRange(file *os.File, pos, size int64) (int64, int64, error) {
	fd := int(file.Fd())
	data, err := unix.Seek(fd, pos, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) {
		return size, size, nil
	}
	if err != nil {
		return 0, 0, err
	}
	if data >= size {
		return size, size, nil
	}
	hole, err := unix.Seek(fd, data, unix.SEEK_HOLE)
	if err != nil {
		return 0, 0, err
	}
	if data < pos || hole <= data {
		return 0, 0, fmt.Errorf("%w: invalid sparse file layout", ErrCorrupt)
	}
	hole = min(hole, size)
	if tail := hole % SparsePageSize; tail != 0 {
		hole += min(SparsePageSize-tail, size-hole)
	}
	return data - data%SparsePageSize, hole, nil
}

// CopySparseExtents copies size logical bytes into dst, preserving holes.
// src and dst must be distinct files; sparse seeking changes src's offset.
func CopySparseExtents(ctx context.Context, src, dst *os.File, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if size < 0 {
		return fmt.Errorf("%w: negative sparse copy size", ErrInvalid)
	}
	// EINVAL from FICLONERANGE can also mean overlapping inodes or a
	// source shorter than the requested range. Neither is a safe fallback.
	source, err := src.Stat()
	if err != nil {
		return err
	}
	target, err := dst.Stat()
	if err != nil {
		return err
	}
	if source.Size() < size || os.SameFile(source, target) {
		return fmt.Errorf("%w: invalid sparse copy range", ErrInvalid)
	}
	if err := dst.Truncate(0); err != nil {
		return err
	}
	// Pre-size before writing to avoid speculative allocation past EOF.
	if err := dst.Truncate(size); err != nil {
		return err
	}
	var buf []byte
	for pos := int64(0); pos < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		start, end, err := sparseDataRange(src, pos, size)
		if err != nil {
			return err
		}
		if start == size {
			break
		}
		if buf == nil {
			buf = make([]byte, min(size, archiveBufferBytes))
		}
		for pos = start; pos < end; {
			if err := ctx.Err(); err != nil {
				return err
			}
			chunk := buf[:min(int64(len(buf)), end-pos)]
			if _, err = src.ReadAt(chunk, pos); err != nil {
				return err
			}
			if _, err = dst.WriteAt(chunk, pos); err != nil {
				return err
			}
			pos += int64(len(chunk))
		}
	}
	return ctx.Err()
}

// CloneFileCoW clones size bytes into a fresh destination file.
func CloneFileCoW(ctx context.Context, src, dst *os.File, size int64) error {
	return CloneFileCoWWith(ctx, src, dst, size, unix.IoctlFileCloneRange)
}

// CloneFileCoWWith is CloneFileCoW with a supplied FICLONERANGE operation.
func CloneFileCoWWith(ctx context.Context, src, dst *os.File, size int64, clone func(int, *unix.FileCloneRange) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if size < 1 || size > archiveMaxCloneSize {
		return fmt.Errorf("%w: invalid clone size", ErrInvalid)
	}
	err := clone(int(dst.Fd()), &unix.FileCloneRange{Src_fd: int64(src.Fd()), Src_length: uint64(size)})
	switch err {
	case unix.EXDEV, unix.EOPNOTSUPP, unix.ENOTTY, unix.EINVAL:
		return CopySparseExtents(ctx, src, dst, size)
	case nil:
		return ctx.Err()
	default:
		return err
	}
}

func openArchiveSource(path string) (*os.File, int64, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	return regularArchiveSource(file)
}

func regularArchiveSource(file *os.File) (*os.File, int64, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 {
		file.Close()
		if err != nil {
			return nil, 0, err
		}
		return nil, 0, fmt.Errorf("%w: invalid source member", ErrInvalid)
	}
	return file, info.Size(), nil
}
