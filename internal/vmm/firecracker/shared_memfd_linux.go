//go:build linux

package firecracker

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"

	"golang.org/x/sys/unix"
)

// CreateSealedMemfd creates a writable memfd with a permanently fixed size.
func CreateSealedMemfd(name string, sizeBytes int64) (*os.File, error) {
	if name == "" {
		return nil, errors.New("create memfd: empty name")
	}
	if sizeBytes <= 0 {
		return nil, fmt.Errorf("create memfd %q: invalid size %d", name, sizeBytes)
	}
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, fmt.Errorf("create memfd %q: %w", name, err)
	}
	if err := unix.Ftruncate(fd, sizeBytes); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("size memfd %q to %d bytes: %w", name, sizeBytes, err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("seal memfd %q: %w", name, err)
	}
	return os.NewFile(uintptr(fd), "memfd:"+name), nil
}

// SnapshotLoadSharedMemfdPayload requests a private guest memfd from Firecracker v1.19+.
func SnapshotLoadSharedMemfdPayload(uffdPath string) map[string]any {
	payload := SnapshotLoadPayload(MemBackendUffd, uffdPath)
	payload["mem_backend"].(map[string]string)["backend_type"] = "SharedMemfd"
	return payload
}

// StreamDirtyRangesFromMemfd emits dirty pages in offset order from an LSB-first bitmap.
// Each page is valid only during its callback.
func StreamDirtyRangesFromMemfd(memfd io.ReaderAt, dirtyBitmap []byte, pageSize int, emit func(offset int64, page []byte) error) error {
	if memfd == nil || emit == nil {
		return errors.New("stream dirty pages: nil reader or callback")
	}
	if pageSize <= 0 || pageSize&(pageSize-1) != 0 {
		return fmt.Errorf("stream dirty pages: invalid page size %d", pageSize)
	}
	size := int64(pageSize)
	if int64(len(dirtyBitmap)) > math.MaxInt64/8/size {
		return errors.New("memfd dirty bitmap overflows byte offsets")
	}
	const maxRead = 1 << 20
	pages := int64(len(dirtyBitmap)) * 8
	maxPages := max(1, maxRead/size)
	var buf []byte
	for page := int64(0); page < pages; {
		b := dirtyBitmap[page/8] >> (page % 8)
		if b == 0 {
			page += 8 - page%8
			continue
		}
		page += int64(bits.TrailingZeros8(b))
		end := page + 1
		for end < pages && end-page < maxPages && dirtyBitmap[end/8]&(1<<(end%8)) != 0 {
			end++
		}
		if buf == nil {
			buf = make([]byte, min(pages-page, maxPages)*size)
		}
		off := page * size
		chunk := buf[:(end-page)*size]
		n, err := memfd.ReadAt(chunk, off)
		if err != nil && err != io.EOF {
			return fmt.Errorf("read memfd at offset %d: %w", off, err)
		}
		if n != len(chunk) {
			return fmt.Errorf("read memfd at offset %d: %w", off, io.ErrUnexpectedEOF)
		}
		for i := 0; i < len(chunk); i += pageSize {
			if err := emit(off+int64(i), chunk[i:i+pageSize:i+pageSize]); err != nil {
				return err
			}
		}
		page = end
	}
	return nil
}
