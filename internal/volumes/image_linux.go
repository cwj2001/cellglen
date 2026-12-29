package volumes

import (
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

// Only SEEK_DATA can prove a trailing hole. If either seek is unsupported,
// treat the entire remaining suffix as data and resume positional reads.
func nextImageExtent(f io.Seeker, off, size int64) (data, end int64, err error) {
	data, err = f.Seek(off, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) {
		return size, size, nil
	}
	if err == nil {
		end, err = f.Seek(data, unix.SEEK_HOLE)
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return off, size, nil
	}
	if err != nil {
		return 0, 0, err
	}
	if data < off || end <= data || end > size {
		return 0, 0, ErrCorrupt
	}
	return data, end, nil
}
