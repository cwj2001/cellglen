// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// WriteTarArchive streams the contents of an open directory using the same
// entry, path, and size limits as ExtractTarArchive. A failed stream is never
// finalized, so the receiver cannot mistake a partial tree for success.
func WriteTarArchive(ctx context.Context, w io.Writer, source *os.File, limits TarExtractLimits) error {
	limits, err := limits.withDefaults()
	if err != nil {
		return err
	}
	a := tarArchiveWriter{
		ctx: ctx, tw: tar.NewWriter(&boundedTarWriter{w: w, remaining: limits.streamByteLimit()}),
		limits: limits, remaining: limits.MaxTotalBytes,
	}
	if err := a.walk(source, ""); err != nil {
		return err
	}
	for name, target := range a.links {
		if err := checkTarLinkChain(int(source.Fd()), name, target, a.links); err != nil {
			return fmt.Errorf("tar symlink %q: %w", name, err)
		}
	}
	return a.tw.Close()
}

type boundedTarWriter struct {
	w         io.Writer
	remaining int64
}

func (w *boundedTarWriter) Write(p []byte) (int, error) {
	if int64(len(p)) >= w.remaining {
		return 0, errTarStreamLimit
	}
	n, err := w.w.Write(p)
	w.remaining -= int64(n)
	return n, err
}

type tarArchiveWriter struct {
	ctx       context.Context
	tw        *tar.Writer
	limits    TarExtractLimits
	remaining int64
	count     int
	links     map[string]string
	copyBuf   []byte
}

func (a *tarArchiveWriter) walk(dir *os.File, prefix string) error {
	for {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		entries, err := dir.ReadDir(32)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if a.count >= a.limits.MaxFiles {
				return fmt.Errorf("%w: too many tar entries", errTarLimit)
			}
			a.count++
			name := prefix + entry.Name()
			if err := a.entry(int(dir.Fd()), entry.Name(), name); err != nil {
				return fmt.Errorf("archive %q: %w", name, err)
			}
		}
	}
}

func (a *tarArchiveWriter) entry(parent int, leaf, name string) error {
	// Pin the inode without opening a device or following a symlink. Open
	// the same inode for reading only after its actual type was checked.
	fd, err := unix.Openat(parent, leaf, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	hdr := tar.Header{Name: name, Mode: int64(st.Mode & 0o777), ModTime: time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		hdr.Typeflag, hdr.Size = tar.TypeReg, st.Size
		if hdr.Size < 0 || hdr.Size > min(a.limits.MaxFileBytes, a.remaining) {
			return fmt.Errorf("%w: tar entry exceeds byte limit", errTarLimit)
		}
		a.remaining -= hdr.Size
	case unix.S_IFDIR:
		hdr.Typeflag = tar.TypeDir
	case unix.S_IFLNK:
		hdr.Typeflag = tar.TypeSymlink
		var buf [unix.PathMax]byte
		n, err := unix.Readlinkat(fd, "", buf[:])
		if err != nil {
			return err
		}
		hdr.Linkname = string(buf[:n])
	default:
		return errors.New("unsupported tar entry type")
	}
	if _, err := tarEntryName(&hdr, a.limits.MaxPathDepth); err != nil {
		return err
	}
	if hdr.Typeflag == tar.TypeSymlink {
		if a.links == nil {
			a.links = make(map[string]string)
		}
		a.links[name] = hdr.Linkname
		return a.tw.WriteHeader(&hdr)
	}
	f, err := os.Open(fdPath(fd))
	if err != nil {
		return err
	}
	defer f.Close()
	if err := a.tw.WriteHeader(&hdr); err != nil {
		return err
	}
	if hdr.Typeflag == tar.TypeDir {
		return a.walk(f, name+"/")
	}
	if hdr.Size == 0 {
		return nil
	}
	if a.copyBuf == nil {
		a.copyBuf = make([]byte, 32<<10)
	}
	n, err := io.CopyBuffer(a.tw, io.LimitReader(f, hdr.Size), a.copyBuf)
	if err == nil && n != hdr.Size {
		return io.ErrUnexpectedEOF
	}
	return err
}

const tarDownloadErrorTrailer = "X-Cellglen-Tar-Error"

type tarDownloadResponse struct {
	http.ResponseWriter
	useGzip bool
	started bool
}

func (w *tarDownloadResponse) Write(p []byte) (int, error) {
	if !w.started {
		w.started = true
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Set("Trailer", tarDownloadErrorTrailer)
		if w.useGzip {
			w.Header().Set("Content-Encoding", "gzip")
		}
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) handleTarDownload(w http.ResponseWriter, r *http.Request, path string, useGzip bool) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: tarDirFlags, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			writeJSONError(w, http.StatusNotFound, "directory does not exist")
		case errors.Is(err, os.ErrPermission):
			writeJSONError(w, http.StatusForbidden, "permission denied")
		case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
			writeJSONError(w, http.StatusBadRequest, "path is not a directory or contains a symlink")
		default:
			writeJSONError(w, http.StatusInternalServerError, "cannot open directory")
		}
		return
	}
	dir := os.NewFile(uintptr(fd), path)
	defer dir.Close()

	res := &tarDownloadResponse{ResponseWriter: w, useGzip: useGzip}
	var dst io.Writer = res
	var gz *gzip.Writer
	if useGzip {
		gz = gzip.NewWriter(dst)
		dst = gz
	}
	err = WriteTarArchive(r.Context(), dst, dir, s.cfg.TarExtractLimits)
	if err == nil && gz != nil {
		err = gz.Close()
	}
	if err == nil {
		return
	}
	message, status := "cannot archive directory", http.StatusBadRequest
	if errors.Is(err, errTarLimit) {
		message, status = "tar download exceeds archive limits", http.StatusRequestEntityTooLarge
	}
	if res.started {
		// There is no status change after bytes are sent. Leave the tar
		// unfinished and report the error to clients that read trailers.
		w.Header().Set(tarDownloadErrorTrailer, message)
		return
	}
	writeJSONError(w, status, message)
}
