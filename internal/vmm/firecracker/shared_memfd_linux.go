//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const SharedMemfdEnv = "CELLGLEN_FC_SHARED_MEMFD"

// Only the banner identifies the VMM. Later lines list snapshot versions.
var firecrackerBanner = regexp.MustCompile(`^(?:Firecracker\s+)?v?([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

type firecrackerVersionStamp struct {
	dev, ino uint64
	size     int64
	mtime    unix.Timespec
}

type firecrackerVersionEntry struct {
	mu     sync.Mutex
	stamp  firecrackerVersionStamp
	banner string
}

var firecrackerVersions sync.Map // binary path -> *firecrackerVersionEntry

// ProbeFirecrackerVersion runs --version once per installed binary. Serialize
// cold probes for the same path, without blocking other installations.
func ProbeFirecrackerVersion(ctx context.Context, binaryPath string) (string, error) {
	v, ok := firecrackerVersions.Load(binaryPath)
	if !ok {
		v, _ = firecrackerVersions.LoadOrStore(binaryPath, new(firecrackerVersionEntry))
	}
	entry := v.(*firecrackerVersionEntry)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Stat(binaryPath, &st); err != nil {
		return "", fmt.Errorf("stat Firecracker binary: %w", err)
	}
	stamp := firecrackerVersionStamp{st.Dev, st.Ino, st.Size, st.Mtim}
	if stamp == entry.stamp {
		return entry.banner, nil
	}
	out, err := exec.CommandContext(ctx, binaryPath, "--version").Output()
	if err != nil {
		return "", fmt.Errorf("probe Firecracker version: %w", err)
	}
	entry.stamp, entry.banner = stamp, strings.TrimSpace(string(out))
	return entry.banner, nil
}

// ResolveSharedMemfd probes only when requested. The probe returns the output
// of the configured binary's --version, or the running driver's equivalent.
func ResolveSharedMemfd(raw string, probe func() (string, error)) (bool, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", "off":
		return false, nil
	case "auto", "on":
	default:
		return false, fmt.Errorf("invalid %s %q (want off, auto or on)", SharedMemfdEnv, raw)
	}
	var banner string
	err := errors.New("version probe unavailable")
	if probe != nil {
		banner, err = probe()
	}
	if err == nil {
		line, _, _ := strings.Cut(strings.TrimSpace(banner), "\n")
		if m := firecrackerBanner.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			major, e1 := strconv.ParseUint(m[1], 10, 32)
			minor, e2 := strconv.ParseUint(m[2], 10, 32)
			patch, e3 := strconv.ParseUint(m[3], 10, 32)
			if e1 == nil && e2 == nil && e3 == nil && (major > 1 ||
				major == 1 && (minor > 19 || minor == 19 && (patch > 0 || m[4] == ""))) {
				return true, nil
			}
		}
		err = fmt.Errorf("unsupported version %q", line)
	}
	if mode == "auto" {
		return false, nil
	}
	return false, fmt.Errorf("%s=on requires Firecracker >= 1.19.0: %w", SharedMemfdEnv, err)
}

// ValidateSharedMemfd checks the received descriptor, not a path in the jail.
// Size seals must be in place before checking the immutable logical length.
func ValidateSharedMemfd(file *os.File, size int64) error {
	const required = unix.F_SEAL_GROW | unix.F_SEAL_SHRINK
	seals, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || seals&required != required {
		return errors.New("Firecracker SharedMemfd requires a size-sealed descriptor")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || size <= 0 || info.Size() != size {
		return errors.New("invalid Firecracker SharedMemfd logical size")
	}
	return nil
}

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
	// Before Linux 6.4 khugepaged can collapse unpopulated shmem holes
	// behind the pager's back. Never opt this backend into transparent THP.
	delete(payload, "huge_pages")
	return payload
}

// The FCSDC1 writer repeatedly streams one window in physical priority order.
var dirtyWindowBuffers = sync.Pool{New: func() any { return new([64 << 10]byte) }}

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
			n := min(pages-page, maxPages) * size
			if n <= 64<<10 {
				window := dirtyWindowBuffers.Get().(*[64 << 10]byte)
				defer dirtyWindowBuffers.Put(window)
				buf = window[:n]
			} else {
				buf = make([]byte, n)
			}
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
