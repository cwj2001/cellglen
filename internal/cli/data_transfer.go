package cli

import (
	"context"
	"io"
	"net/http"
	"os"
	"strconv"

	"github.com/cwj2001/cellglen/internal/envd"
	"golang.org/x/sys/unix"
)

func openRegularUploadFile(path string) (*os.File, error) {
	// Inspect a pinned inode before opening it for reading, so a FIFO or
	// device cannot block or gain side effects even during a rename race.
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, hintErr("cannot open upload file (symlinks are not followed): " + safePathForDiag(path))
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, hintErr("upload path must be a regular file: " + safePathForDiag(path))
	}
	f, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return nil, hintErr("cannot read upload file: " + safePathForDiag(path))
	}
	return f, nil
}

func openUploadDirectory(path string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, hintErr("cannot open upload directory (symlinks are not followed): " + safePathForDiag(path))
	}
	return os.NewFile(uintptr(fd), path), nil
}

// setFileUpload uses only the extent seen before dispatch, so a concurrent
// append cannot extend the request. The caller owns the source file.
func setFileUpload(d *dataCommand, f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	d.contentLength = info.Size()
	d.requestBody = http.NoBody
	if d.contentLength > 0 {
		d.requestBody = io.NewSectionReader(f, 0, d.contentLength)
	}
	return nil
}

// streamTarUpload takes ownership of dir. A receiver that stops consuming
// early closes the pipe, which unblocks the archive producer.
func streamTarUpload(ctx context.Context, dir *os.File) (*io.PipeReader, <-chan error) {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		defer dir.Close()
		err := envd.WriteTarArchive(ctx, pw, dir, envd.TarExtractLimits{})
		done <- err
		_ = pw.CloseWithError(err)
	}()
	return pr, done
}
