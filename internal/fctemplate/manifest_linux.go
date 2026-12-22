package fctemplate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Use the raw fstat timestamps: Mtim is FileInfo.ModTime with nanosecond
// precision, and Ctim also detects writes followed by restoring the mtime.
type artifactStamp struct {
	dev, ino     uint64
	size         int64
	mtime, ctime unix.Timespec
	unsettled    bool
}

func stampOf(st *unix.Stat_t) artifactStamp {
	return artifactStamp{dev: st.Dev, ino: st.Ino, size: st.Size, mtime: st.Mtim, ctime: st.Ctim}
}

func statArtifact(f *os.File) (artifactStamp, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return artifactStamp{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size < 1 {
		return artifactStamp{}, fmt.Errorf("invalid template artifact %s", f.Name())
	}
	return stampOf(&st), nil
}

func (s artifactStamp) matches(path string) bool {
	if s.unsettled {
		return false
	}
	var st unix.Stat_t
	return unix.Lstat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && stampOf(&st) == s
}

// As with the worker digest cache, don't trust a stamp while a subsequent
// write can get the same coarse kernel timestamp. Settle build inputs before
// hashing and new outputs before publication, never on ordinary validation.
func (s *artifactStamp) settle(ctx context.Context) error {
	const minAge = 25 * time.Millisecond
	age := time.Since(time.Unix(s.ctime.Unix()))
	if age < 0 {
		s.unsettled = true
		return nil
	}
	if age < minAge {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(minAge - age):
		}
	}
	return nil
}

// The bytes preceding [data, end) are a hole. Only SEEK_DATA can prove a
// trailing hole via ENXIO; an error seeking its end must not hide any data.
func nextDataRange(f io.Seeker, pos, size int64) (data, end int64, err error) {
	data, err = f.Seek(pos, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) {
		return size, size, nil
	}
	if err == nil {
		end, err = f.Seek(data, unix.SEEK_HOLE)
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return pos, size, nil
	}
	if err != nil {
		return 0, 0, err
	}
	if data < pos || end <= data || end > size {
		return 0, 0, errors.New("invalid template artifact sparse extent")
	}
	return data, end, nil
}
