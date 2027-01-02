//go:build linux

package firecracker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the socket inode is bound into the jail, never its host directory.
const (
	UFFDSocketName = "uffd.sock"
	JailUFFDSock   = "/run/" + UFFDSocketName
)

type MemBackend string

const (
	MemBackendFile   MemBackend = "file"
	MemBackendUffd   MemBackend = "uffd"
	MemBackendAuto   MemBackend = "auto"
	MemBackendHybrid MemBackend = "hybrid"
	MemBackendEnv               = "CELLGLEN_FC_MEM_BACKEND"
)

// SnapshotLoadPayload builds the Firecracker v1.17+ (including v1.19) request for a resolved backend.
func SnapshotLoadPayload(backend MemBackend, uffdPath string) map[string]any {
	kind, path := "File", jailMem
	if backend == MemBackendUffd {
		kind, path = "Uffd", uffdPath
		if path == "" {
			path = JailUFFDSock
		}
	}
	return map[string]any{
		"snapshot_path":     jailState,
		"mem_backend":       map[string]string{"backend_type": kind, "backend_path": path},
		"track_dirty_pages": true,
		"resume_vm":         true,
		"network_overrides": []map[string]string{{"iface_id": "eth0", "host_dev_name": "tap0"}},
	}
}

func ProbeUserfaultFD() error {
	// Deliberately omit UFFD_USER_MODE_ONLY: KVM faults from kernel mode.
	fd, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, unix.O_CLOEXEC|unix.O_NONBLOCK, 0, 0)
	if errno != 0 {
		return errno
	}
	return unix.Close(int(fd))
}

// ParseMemBackend parses a backend setting without probing the host.
func ParseMemBackend(raw string) (MemBackend, error) {
	mode := MemBackend(strings.ToLower(strings.TrimSpace(raw)))
	switch mode {
	case "":
		return MemBackendFile, nil
	case MemBackendFile, MemBackendUffd, MemBackendAuto, MemBackendHybrid:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid %s %q", MemBackendEnv, raw)
	}
}

// ResolveMemBackend falls back only for known availability/policy failures in
// auto and hybrid modes. A capable hybrid worker chooses a backend per restore.
func ResolveMemBackend(raw string, probe func() error) (MemBackend, string, error) {
	mode, err := ParseMemBackend(raw)
	if err != nil || mode == MemBackendFile {
		return mode, "", err
	}
	if probe == nil {
		probe = ProbeUserfaultFD
	}
	if err := probe(); err != nil {
		if mode != MemBackendUffd && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS)) {
			return MemBackendFile, err.Error(), nil
		}
		return "", "", fmt.Errorf("Firecracker userfaultfd probe: %w", err)
	}
	if mode == MemBackendAuto {
		mode = MemBackendUffd
	}
	return mode, "", nil
}

// MemBackendSetting uses a nonblank environment override, otherwise the
// configured mode. An explicit file override can still disable paging.
func MemBackendSetting(configured string) string {
	if override := os.Getenv(MemBackendEnv); strings.TrimSpace(override) != "" {
		return override
	}
	return configured
}

func ResolveMemBackendFromEnv() (MemBackend, string, error) {
	return ResolveMemBackend(MemBackendSetting(""), nil)
}

// linux/userfaultfd.h. UNREGISTER and WAKE are _IOR, not _IOW.
const (
	UFFD_API                     = 0xaa
	UFFDIO_REGISTER_MODE_MISSING = 1
	UFFDIO_API                   = 0xc018aa3f
	UFFDIO_REGISTER              = 0xc020aa00
	UFFDIO_UNREGISTER            = 0x8010aa01
	UFFDIO_WAKE                  = 0x8010aa02
	UFFDIO_COPY                  = 0xc028aa03
	UFFDIO_ZEROPAGE              = 0xc020aa04
	UFFD_EVENT_PAGEFAULT         = 0x12
	UFFD_EVENT_FORK              = 0x13
	UFFD_EVENT_REMAP             = 0x14
	UFFD_EVENT_REMOVE            = 0x15
	UFFD_EVENT_UNMAP             = 0x16
)

type uffdMsg struct {
	event     uint8
	reserved1 uint8
	reserved2 uint16
	reserved3 uint32
	arg       [3]uint64
}

func (m uffdMsg) pagefaultFlags() uint64        { return m.arg[0] }
func (m uffdMsg) pagefaultAddress() uint64      { return m.arg[1] }
func (m uffdMsg) removeRange() (uint64, uint64) { return m.arg[0], m.arg[1] }

type uffdioRange struct{ start, len uint64 }
type uffdioAPI struct{ api, features, ioctls uint64 }
type uffdioRegister struct {
	r            uffdioRange
	mode, ioctls uint64
}
type uffdioCopy struct {
	dst, src, len, mode uint64
	copy                int64
}
type uffdioZeropage struct {
	r        uffdioRange
	mode     uint64
	zeropage int64
}

// UFFDMemoryMapping is sent by Firecracker with the registered userfaultfd.
type UFFDMemoryMapping struct {
	BaseHostVirtAddr uint64 `json:"base_host_virt_addr"`
	Size             uint64 `json:"size"`
	Offset           uint64 `json:"offset"`
	PageSize         uint64 `json:"page_size,omitempty"`
	// Firecracker 1.17 sends both fields in bytes despite the legacy name.
	PageSizeKiB uint64 `json:"page_size_kib,omitempty"`
}

type uffdRegion struct {
	base, end, offset, pageSize uint64
	loaded, removed             []uint64
}

func uffdRegions(mappings []UFFDMemoryMapping, size int64) ([]uffdRegion, error) {
	if len(mappings) == 0 || size <= 0 {
		return nil, errors.New("empty UFFD mapping or backing")
	}
	sort.Slice(mappings, func(i, j int) bool { return mappings[i].BaseHostVirtAddr < mappings[j].BaseHostVirtAddr })
	regions := make([]uffdRegion, len(mappings))
	for i, m := range mappings {
		page := m.PageSize
		if page == 0 {
			page = m.PageSizeKiB
		} else if m.PageSizeKiB != 0 && m.PageSizeKiB != page {
			return nil, errors.New("conflicting UFFD page sizes")
		}
		if page == 0 {
			page = uint64(os.Getpagesize())
		}
		if page < uint64(os.Getpagesize()) || page > 1<<30 || page&(page-1) != 0 || m.BaseHostVirtAddr%page != 0 || m.Size == 0 || m.Size%page != 0 || m.Offset%page != 0 {
			return nil, fmt.Errorf("invalid UFFD mapping alignment at region %d", i)
		}
		if m.Size > math.MaxUint64-m.BaseHostVirtAddr || m.Offset > uint64(size) || m.Size > uint64(size)-m.Offset {
			return nil, fmt.Errorf("UFFD mapping %d overflows address space or backing", i)
		}
		if i > 0 && m.BaseHostVirtAddr < regions[i-1].end {
			return nil, errors.New("overlapping UFFD mappings")
		}
		regions[i] = uffdRegion{base: m.BaseHostVirtAddr, end: m.BaseHostVirtAddr + m.Size, offset: m.Offset, pageSize: page}
	}
	for i := range regions {
		r := &regions[i]
		r.loaded = make([]uint64, ((r.end-r.base)/r.pageSize+63)/64)
		r.removed = make([]uint64, len(r.loaded))
	}
	return regions, nil
}

func (r *uffdRegion) has(page uint64) bool { return r.loaded[page/64]&(1<<(page%64)) != 0 }

func (r *uffdRegion) isRemoved(page uint64) bool { return r.removed[page/64]&(1<<(page%64)) != 0 }

// Batch only missing pages with the same backing source as the fault.
func (r *uffdRegion) batchPages(idx, limit uint64, removed bool) uint64 {
	for next := idx + 1; next < idx+limit; next += 64 - next%64 {
		word := next / 64
		stop := r.removed[word]
		if removed {
			stop = ^stop
		}
		stop = (stop | r.loaded[word]) >> (next % 64)
		if stop != 0 {
			return min(limit, next-idx+uint64(bits.TrailingZeros64(stop)))
		}
	}
	return limit
}

func (r *uffdRegion) invalidate(start, end uint64, removed bool) {
	start, end = max(start, r.base), min(end, r.end)
	if start >= end {
		return
	}
	first, last := (start-r.base)/r.pageSize, (end-1-r.base)/r.pageSize
	for word := first / 64; word <= last/64; word++ {
		lo, hi := max(first, word*64)%64, min(last, word*64+63)%64
		mask := (math.MaxUint64 << lo) & (uint64(math.MaxUint64) >> (63 - hi))
		r.loaded[word] &^= mask
		if removed {
			r.removed[word] |= mask
		} else {
			r.removed[word] &^= mask
		}
	}
}

// UFFDBacking is immutable for the lifetime of its handler.
type UFFDBacking interface {
	Size() int64
	// PlanBatch returns a nonempty, page-aligned prefix of the aligned
	// window. An allZero prefix can be served without calling ReadAt.
	PlanBatch(offset, maxLen, pageSize int64) (batchLen int64, allZero bool, err error)
	ReadAt(dst []byte, offset int64) error
	Close() error
}

// UFFDRemoteBacking keeps network waits out of local demand admission.
type UFFDRemoteBacking interface {
	IsRemoteBacking() bool
}

// UFFDFastBacking can serve a read on the poller. A miss returns false, nil
// and the worker will overwrite the entire destination with ReadAt.
type UFFDFastBacking interface {
	TryReadAt(dst []byte, offset int64) (ok bool, err error)
}

type SparseFileUFFDBacking struct {
	file      *os.File
	size      int64
	closeFile bool
	// Alternating data starts and ends, in bytes (not guest pages).
	boundaries []int64
}

func OpenSparseFileUFFDBacking(path string) (*SparseFileUFFDBacking, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
		f.Close()
		return nil, errors.Join(errors.New("UFFD backing must be a nonempty regular file"), err)
	}
	b, err := NewSparseFileUFFDBacking(f, st.Size(), true)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return b, nil
}

// NewSparseFileUFFDBacking indexes an immutable, pinned file before handing
// it to the poller. Only this scan moves the file position. The caller keeps
// ownership on error; on success closeFile determines who closes the file.
func NewSparseFileUFFDBacking(f *os.File, size int64, closeFile bool) (*SparseFileUFFDBacking, error) {
	fd := int(f.Fd())
	boundaries, err := uffdSparseBoundaries(size, func(off int64, whence int) (int64, error) {
		return unix.Seek(fd, off, whence)
	})
	if err != nil {
		return nil, err
	}
	return NewSparseFileUFFDBackingWithBoundaries(f, size, closeFile, boundaries), nil
}

// NewSparseFileUFFDBackingWithBoundaries borrows an index from Boundaries
// for the same immutable file. A nil index describes an entirely sparse file.
func NewSparseFileUFFDBackingWithBoundaries(f *os.File, size int64, closeFile bool, boundaries []int64) *SparseFileUFFDBacking {
	return &SparseFileUFFDBacking{file: f, size: size, closeFile: closeFile, boundaries: boundaries}
}

// Boundaries returns the shared sparse index. Callers must not modify it.
func (b *SparseFileUFFDBacking) Boundaries() []int64 { return b.boundaries }

func uffdSparseBoundaries(size int64, seek func(int64, int) (int64, error)) ([]int64, error) {
	var boundaries []int64
	for pos := int64(0); pos < size; {
		start, err := seek(pos, unix.SEEK_DATA)
		if err == unix.ENXIO {
			break // trailing hole, possibly the entire file
		}
		var end int64
		if err == nil {
			end, err = seek(start, unix.SEEK_HOLE)
		}
		if err == unix.EINVAL || err == unix.ENOTSUP {
			// Discard even a partial index. Unsupported seeks prove no holes.
			return []int64{0, size}, nil
		}
		if err != nil {
			return nil, err
		}
		if start < pos || end <= start || end > size {
			return nil, errors.New("invalid sparse UFFD extent")
		}
		boundaries = append(boundaries, start, end)
		pos = end
	}
	return boundaries, nil
}

func (b *SparseFileUFFDBacking) Size() int64 { return b.size }
func (b *SparseFileUFFDBacking) Close() error {
	if b.closeFile {
		return b.file.Close()
	}
	return nil
}

func validUFFDWindow(size, off, n, page int64) bool {
	return page > 0 && off >= 0 && off%page == 0 && n >= page && n%page == 0 && n <= size-off
}

func (b *SparseFileUFFDBacking) PlanBatch(off, n, page int64) (int64, bool, error) {
	if !validUFFDWindow(b.size, off, n, page) {
		return 0, false, errors.New("invalid sparse UFFD window")
	}
	i := sort.Search(len(b.boundaries), func(i int) bool { return b.boundaries[i] > off })
	if i == len(b.boundaries) {
		return n, true, nil
	}
	boundary, hole := b.boundaries[i], i%2 == 0
	// A filesystem block boundary can fall inside a (huge) page. Read that
	// page rather than rounding a hole up and silently losing its data.
	if boundary-off < page {
		return page, false, nil
	}
	return min(n, (boundary-off)/page*page), hole, nil
}

func (b *SparseFileUFFDBacking) ReadAt(dst []byte, off int64) error {
	if off < 0 || int64(len(dst)) > b.size-off {
		return io.ErrUnexpectedEOF
	}
	_, err := b.file.ReadAt(dst, off)
	return err
}

func isAllZero(buf []byte) bool {
	for len(buf) >= 8 {
		if binary.NativeEndian.Uint64(buf) != 0 {
			return false
		}
		buf = buf[8:]
	}
	for _, b := range buf {
		if b != 0 {
			return false
		}
	}
	return true
}

// Keep explicitly written zero pages on the zeropage path, even when the
// filesystem or diff encoder grouped them with adjacent nonzero pages.
func uffdPageRun(data []byte, page int64) (int64, bool) {
	zero := isAllZero(data[:page])
	n := page
	for n < int64(len(data)) && isAllZero(data[n:n+page]) == zero {
		n += page
	}
	return n, zero
}

type OverlayExtent struct {
	Offset int64
	Data   []byte
}

// OverlayRange selects the overlay even where its file has a hole: a dirty
// zero page must mask the original bytes, not fall through to the base.
type OverlayRange struct {
	Offset, Length int64
}

func (r OverlayRange) end() int64 { return r.Offset + r.Length }

type OverlayUFFDBacking struct {
	base      UFFDBacking
	ranges    []OverlayRange
	file      *SparseFileUFFDBacking
	extents   []OverlayExtent // only for the borrowed, in-memory constructor
	closeBase bool
}

// NewOverlayUFFDBacking borrows the sorted extents and their immutable bytes.
// Neither the contents nor the sparse layout of base are copied or modified.
func NewOverlayUFFDBacking(base UFFDBacking, extents []OverlayExtent, closeBase bool) (*OverlayUFFDBacking, error) {
	ranges := make([]OverlayRange, len(extents))
	for i, e := range extents {
		ranges[i] = OverlayRange{e.Offset, int64(len(e.Data))}
	}
	b := &OverlayUFFDBacking{base: base, ranges: ranges, extents: extents, closeBase: closeBase}
	return b.validate()
}

// NewFileOverlayUFFDBacking takes ownership of both files on success. Only
// the sorted dirty ranges are kept in memory; the file uses guest offsets.
func NewFileOverlayUFFDBacking(base UFFDBacking, file *os.File, ranges []OverlayRange) (*OverlayUFFDBacking, error) {
	st, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || base == nil || st.Size() != base.Size() {
		return nil, errors.New("invalid UFFD overlay file")
	}
	indexed, err := NewSparseFileUFFDBacking(file, st.Size(), true)
	if err != nil {
		return nil, err
	}
	b := &OverlayUFFDBacking{base: base, ranges: ranges, file: indexed, closeBase: true}
	return b.validate()
}

func (b *OverlayUFFDBacking) validate() (*OverlayUFFDBacking, error) {
	if b.base == nil || b.base.Size() <= 0 {
		return nil, errors.New("invalid UFFD overlay base")
	}
	page := int64(os.Getpagesize())
	var end int64
	for _, r := range b.ranges {
		if r.Offset < end || r.Offset%page != 0 || r.Length <= 0 || r.Length%page != 0 || r.Length > b.Size()-r.Offset {
			return nil, errors.New("invalid or overlapping UFFD overlay extent")
		}
		end = r.end()
	}
	return b, nil
}

func (b *OverlayUFFDBacking) Size() int64 { return b.base.Size() }
func (b *OverlayUFFDBacking) Close() error {
	if b.file != nil {
		return errors.Join(b.file.Close(), b.base.Close())
	}
	if b.closeBase {
		return b.base.Close()
	}
	return nil
}

// span returns one contiguous source: either a backing or borrowed bytes.
func (b *OverlayUFFDBacking) span(off, n int64) (UFFDBacking, []byte, int64) {
	i := sort.Search(len(b.ranges), func(i int) bool { return b.ranges[i].end() > off })
	if i == len(b.ranges) {
		return b.base, nil, n
	}
	r := b.ranges[i]
	if off < r.Offset {
		return b.base, nil, min(n, r.Offset-off)
	}
	n = min(n, r.end()-off)
	if b.file != nil {
		return b.file, nil, n
	}
	return nil, b.extents[i].Data[off-r.Offset : off-r.Offset+n], n
}

func (b *OverlayUFFDBacking) PlanBatch(off, n, page int64) (int64, bool, error) {
	if !validUFFDWindow(b.Size(), off, n, page) {
		return 0, false, errors.New("invalid overlay UFFD window")
	}
	source, data, n := b.span(off, n)
	if n < page {
		return page, false, nil // ReadAt composes a huge page across sources
	}
	n -= n % page
	if source != nil {
		return source.PlanBatch(off, n, page)
	}
	n, zero := uffdPageRun(data[:n], page)
	return n, zero, nil
}

func (b *OverlayUFFDBacking) ReadAt(dst []byte, off int64) error {
	_, err := b.readAt(dst, off, false)
	return err
}

func (b *OverlayUFFDBacking) TryReadAt(dst []byte, off int64) (bool, error) {
	return b.readAt(dst, off, true)
}

func (b *OverlayUFFDBacking) readAt(dst []byte, off int64, inline bool) (bool, error) {
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return true, io.ErrUnexpectedEOF
	}
	for len(dst) > 0 {
		source, data, n := b.span(off, int64(len(dst)))
		if data != nil {
			copy(dst[:n], data)
		} else if inline {
			fast, ok := source.(UFFDFastBacking)
			if !ok {
				return false, nil
			}
			if ok, err := fast.TryReadAt(dst[:n], off); !ok || err != nil {
				return ok, err
			}
		} else if err := source.ReadAt(dst[:n], off); err != nil {
			return true, err
		}
		off, dst = off+n, dst[n:]
	}
	return true, nil
}

// Only the ioctl boundary is replaceable. Tests exercise the real socket,
// descriptor handoff, epoll, cancellation and message decoding.
type uffdOps interface {
	copy(fd int, addr uint64, data []byte) (int64, error)
	zero(fd int, addr, length uint64) (int64, error)
	wake(fd int, addr, length uint64) error
}

type linuxUFFDOps struct{}

func uffdIoctl(fd int, request uintptr, arg unsafe.Pointer) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

func (linuxUFFDOps) copy(fd int, addr uint64, data []byte) (int64, error) {
	arg := uffdioCopy{dst: addr, src: uint64(uintptr(unsafe.Pointer(&data[0]))), len: uint64(len(data))}
	err := uffdIoctl(fd, UFFDIO_COPY, unsafe.Pointer(&arg))
	runtime.KeepAlive(data)
	return arg.copy, err
}

func (linuxUFFDOps) zero(fd int, addr, length uint64) (int64, error) {
	arg := uffdioZeropage{r: uffdioRange{addr, length}}
	err := uffdIoctl(fd, UFFDIO_ZEROPAGE, unsafe.Pointer(&arg))
	return arg.zeropage, err
}

func (linuxUFFDOps) wake(fd int, addr, length uint64) error {
	return uffdIoctl(fd, UFFDIO_WAKE, unsafe.Pointer(&uffdioRange{addr, length}))
}

type UFFDStats struct {
	Faults, PagesServed, PagesCopied, PagesZeroed              uint64
	CopyIoctls, ZeroIoctls, PrefetchPages, EExistCount, Errors uint64
	PrefillPages, PrefillIoctls                                uint64
}

type uffdCounters struct {
	faults, pagesCopied, pagesZeroed                           atomic.Uint64
	copyIoctls, zeroIoctls, prefetchPages, eexistCount, errors atomic.Uint64
	prefillPages, prefillIoctls                                atomic.Uint64
}

// UFFDOptions configures the handler before the listener is published.
// The zero value accepts only a single userfaultfd and closes an idle poller.
type UFFDOptions struct {
	// KeepPollerWarm reuses an idle shard's descriptors while another
	// opted-in handler is registered. The last one closes all idle shards.
	KeepPollerWarm   bool
	PrefillMaxBytes  int64 // Zero disables; negative selects UFFDDefaultPrefillMaxBytes.
	DefaultCopyBytes int   // Backing-specific COPY window; does not limit ZEROPAGE.
}

type UFFDHandler struct {
	path             string
	prefetch         int
	prefetchExplicit bool
	timeout          time.Duration
	ops              uffdOps
	stats            uffdCounters
	ready, done      chan struct{}
	closing          atomic.Bool
	id               uint64
	poller           *uffdPoller
	err              error // published by closing done

	// Only the poller writes these. Its fault lookups need no lock.
	regionsMu sync.Mutex
	regions   []uffdRegion

	// Serialize post-spawn registration with teardown, without holding the
	// shard lock while checking the process identity in /proc.
	watchMu sync.Mutex
	pidFD   int
	process RunIdentity
}

type UFFDOption func(*UFFDHandler)

const uffdMaxZeroBatch = 2 << 20

func WithUFFDPrefetchBytes(n int) UFFDOption {
	return func(h *UFFDHandler) {
		h.prefetch = min(max(os.Getpagesize(), n), uffdMaxZeroBatch)
		h.prefetchExplicit = true
	}
}

func WithUFFDHandshakeTimeout(d time.Duration) UFFDOption {
	return func(h *UFFDHandler) { h.timeout = d }
}

// WithUFFDProcess watches a VMM whose identity is known before listen.
func WithUFFDProcess(run RunIdentity) UFFDOption {
	return func(h *UFFDHandler) { h.process = run }
}

// WithUFFDPidFD stops the handler when the VM exits, even during the
// handshake. NewUFFDHandler duplicates the descriptor; the caller retains it.
func WithUFFDPidFD(pidfd int) UFFDOption {
	return func(h *UFFDHandler) { h.pidFD = pidfd }
}

func withUFFDOps(ops uffdOps) UFFDOption {
	return func(h *UFFDHandler) { h.ops = ops }
}

func (h *UFFDHandler) Stats() UFFDStats {
	s := &h.stats
	copied, zeroed := s.pagesCopied.Load(), s.pagesZeroed.Load()
	return UFFDStats{
		Faults: s.faults.Load(), PagesServed: copied + zeroed, PagesCopied: copied, PagesZeroed: zeroed,
		CopyIoctls: s.copyIoctls.Load(), ZeroIoctls: s.zeroIoctls.Load(), PrefetchPages: s.prefetchPages.Load(),
		EExistCount: s.eexistCount.Load(), Errors: s.errors.Load(),
		PrefillPages: s.prefillPages.Load(), PrefillIoctls: s.prefillIoctls.Load(),
	}
}

// RemovedRanges returns the balloon-discarded intervals in backing order.
// Guest writes after a discard are accounted for by the dirty snapshot.
func (h *UFFDHandler) RemovedRanges() []OverlayRange {
	var ranges []OverlayRange
	h.regionsMu.Lock()
	for i := range h.regions {
		r := &h.regions[i]
		for j, word := range r.removed {
			for word != 0 {
				lo := bits.TrailingZeros64(word)
				n := bits.TrailingZeros64(^(word >> lo))
				off := int64(r.offset + uint64(j*64+lo)*r.pageSize)
				length := int64(uint64(n) * r.pageSize)
				if k := len(ranges); k > 0 && ranges[k-1].end() == off {
					ranges[k-1].Length += length
				} else {
					ranges = append(ranges, OverlayRange{off, length})
				}
				word &^= (uint64(1)<<n - 1) << lo
			}
		}
	}
	h.regionsMu.Unlock()
	// Host mappings need not follow backing order, or even be disjoint there.
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].Offset < ranges[j].Offset })
	out := ranges[:0]
	for _, r := range ranges {
		if n := len(out); n > 0 && out[n-1].end() >= r.Offset {
			last := &out[n-1]
			last.Length = max(last.end(), r.end()) - last.Offset
		} else {
			out = append(out, r)
		}
	}
	return out
}

func (h *UFFDHandler) SocketPath() string     { return h.path }
func (h *UFFDHandler) Ready() <-chan struct{} { return h.ready }
func (h *UFFDHandler) Done() <-chan struct{}  { return h.done }
func (h *UFFDHandler) Err() error {
	select {
	case <-h.done:
		return h.err
	default:
		return nil
	}
}

// Pin the thread group before checking start ticks. A missing or replaced
// process is a normal exit (-1, nil), not a pager failure.
func openUFFDProcess(run RunIdentity) (int, error) {
	fd, err := unix.PidfdOpen(run.PID, 0)
	if errors.Is(err, unix.ESRCH) {
		return -1, nil
	}
	if err != nil {
		return -1, err
	}
	var exited bool
	if run.StartTicks != 0 {
		var actual RunIdentity
		var alive bool
		actual, alive, err = pinnedProcessIdentity(run.PID, fd)
		exited = !alive || actual != run
	} else {
		exited, err = pollGroupExit(fd, 0)
	}
	if err != nil || exited {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// WatchProcess attaches the VMM returned by the helper to this session.
func (h *UFFDHandler) WatchProcess(run RunIdentity) error {
	h.watchMu.Lock()
	defer h.watchMu.Unlock()
	if h.closing.Load() {
		return nil // Done/Err publish the terminal result
	}
	if h.pidFD >= 0 || run.PID <= 0 {
		return errors.New("invalid or duplicate UFFD process watch")
	}
	fd, err := openUFFDProcess(run)
	if err != nil {
		return err
	}
	if fd < 0 {
		h.stop()
		return nil
	}
	if err := h.poller.watch(fd, h.id<<1|1); err != nil {
		unix.Close(fd)
		return err
	}
	h.pidFD, h.process = fd, run
	return nil
}

// ActiveFor also covers the interval between listener registration and the
// helper returning the new run's identity.
func (h *UFFDHandler) ActiveFor(run RunIdentity) bool {
	h.watchMu.Lock()
	defer h.watchMu.Unlock()
	return !h.closing.Load() && (h.process.PID == 0 || h.process == run)
}

func (h *UFFDHandler) stop() {
	if !h.closing.Swap(true) {
		p := h.poller
		p.mu.Lock()
		l := p.sessions[h.id]
		if l != nil {
			p.waiting[l] = struct{}{}
			p.signal()
		}
		p.mu.Unlock()
	}
}

func (h *UFFDHandler) Close() error {
	h.stop()
	<-h.done
	return h.err
}

var (
	uffdPollerPool = make([]uffdPoller, min(max(runtime.NumCPU(), 2), 32))
	uffdNextID     atomic.Uint64
	errUFFDStopped = errors.New("UFFD stopped")
	errUFFDRetry   = errors.New("retry UFFD ioctl")

	// Acquire before a shard's mu when both are needed. Only opted-in
	// registrations and finishes change the count.
	uffdWarmMu    sync.Mutex
	uffdWarmUsers int
)

// A slot runs only while it has sessions. mu serializes registration,
// cancellation and teardown, never backing I/O or fault handling.
type uffdPoller struct {
	mu              sync.Mutex
	epollFD, wakeFD int
	open            bool // an opted-in shard can keep its descriptors while idle
	sessions        map[uint64]*uffdSession
	waiting         map[*uffdSession]struct{} // handshakes and pending closes
	retries         map[*uffdSession]struct{} // poller only

	workers            int
	localWorkersActive atomic.Int32
	queue              []*uffdSession
	remoteWorkers      int
	remoteQueue        []*uffdSession
	completed          map[*uffdSession]error
	prefilling         map[*uffdSession]struct{} // poller only
	sealPending        bool                      // protected by mu; consumed on eventfd wake
}

func uffdActivePollerShards() int {
	active := 0
	for i := range uffdPollerPool {
		p := &uffdPollerPool[i]
		p.mu.Lock()
		if len(p.sessions) != 0 {
			active++
		}
		p.mu.Unlock()
	}
	return active
}

// epoll data is a lifetime token, not an fd number. An event already copied
// into a batch cannot address a new session after close and fd reuse. Zero
// denotes the wake fd; the low bit distinguishes the optional process watch.
func (p *uffdPoller) watch(fd int, token uint64) error {
	return unix.EpollCtl(p.epollFD, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{
		Events: unix.EPOLLIN, Fd: int32(token), Pad: int32(token >> 32),
	})
}

func (p *uffdPoller) unwatch(fd int) {
	// Explicitly delete before close: the sender can still hold another
	// reference to the same open file description.
	_ = unix.EpollCtl(p.epollFD, unix.EPOLL_CTL_DEL, fd, nil)
}

func (p *uffdPoller) signal() {
	var one [8]byte
	binary.NativeEndian.PutUint64(one[:], 1)
	for {
		if _, err := unix.Write(p.wakeFD, one[:]); err != unix.EINTR {
			return // EAGAIN also means the eventfd is already readable
		}
	}
}

func (p *uffdPoller) start() error {
	var err error
	p.epollFD, err = unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	p.wakeFD, err = unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		unix.Close(p.epollFD)
		return err
	}
	if err = p.watch(p.wakeFD, 0); err != nil {
		p.stop()
		return err
	}
	p.open = true
	if p.sessions == nil {
		p.sessions = make(map[uint64]*uffdSession)
		p.waiting = make(map[*uffdSession]struct{})
		p.retries = make(map[*uffdSession]struct{})
		p.completed = make(map[*uffdSession]error)
		p.prefilling = make(map[*uffdSession]struct{})
	}
	return nil
}

func (p *uffdPoller) stop() {
	unix.Close(p.wakeFD)
	unix.Close(p.epollFD)
	p.open = false
}

func (p *uffdPoller) register(l *uffdSession) error {
	if l.options.KeepPollerWarm {
		uffdWarmMu.Lock()
		defer uffdWarmMu.Unlock()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cold := !p.open
	if cold {
		if err := p.start(); err != nil {
			return err
		}
	}
	err := p.watch(l.fd, l.id<<1)
	if err == nil && l.pidFD >= 0 {
		if err = p.watch(l.pidFD, l.id<<1|1); err != nil {
			p.unwatch(l.fd)
		}
	}
	if err != nil {
		if cold {
			p.stop()
		}
		return err
	}
	first := len(p.sessions) == 0
	if l.options.KeepPollerWarm {
		uffdWarmUsers++
	}
	l.deadline = time.Now().Add(l.timeout)
	p.sessions[l.id] = l
	p.waiting[l] = struct{}{}
	if first {
		go p.run()
	} else {
		p.signal() // the new handler may have an earlier deadline
	}
	return nil
}

type uffdPhase uint8

const (
	uffdPhaseListen uffdPhase = iota
	uffdPhaseHandshake
	uffdPhaseServing
	uffdPhaseClosed
)

// The poller owns fault state. A read worker borrows only the backing and
// scratch buffer until it publishes completion under the shard lock.
type uffdSession struct {
	*UFFDHandler
	backing        UFFDBacking
	socket         os.FileInfo
	phase          uffdPhase
	fd             int // listener, then accepted connection, then userfaultfd
	received       int // userfaultfd pending a complete mapping
	options        UFFDOptions
	deadline       time.Time
	partial        []byte
	scratch        []byte
	messages       [uffdFaultsPerTurn]uffdMsg
	pending        []uffdPendingFault
	pendingHead    int
	retry          uffdRetry
	prefill        uffdPrefillState
	reading        []byte // borrowed from scratch until the worker hands it back
	readOff        int64
	muted, peerEOF bool
}

// NewUFFDHandler starts an ordinary single-descriptor Uffd listener.
func NewUFFDHandler(sockPath string, backing UFFDBacking, opts ...UFFDOption) (*UFFDHandler, error) {
	return StartUFFDHandler(sockPath, backing, UFFDOptions{}, opts...)
}

// StartUFFDHandler takes ownership of backing on success. The caller must
// provide a private parent directory; never replace an existing socket.
func StartUFFDHandler(sockPath string, backing UFFDBacking, options UFFDOptions, opts ...UFFDOption) (*UFFDHandler, error) {
	if backing == nil || backing.Size() <= 0 || sockPath == "" || sockPath[0] == '@' || strings.IndexByte(sockPath, 0) >= 0 {
		return nil, errors.New("invalid UFFD socket path or backing")
	}
	h := &UFFDHandler{path: sockPath, prefetch: uffdDefaultPrefetch, timeout: 15 * time.Second, ops: linuxUFFDOps{},
		ready: make(chan struct{}), done: make(chan struct{}), pidFD: -1}
	if options.DefaultCopyBytes > 0 {
		h.prefetch = min(max(os.Getpagesize(), options.DefaultCopyBytes), uffdMaxZeroBatch)
	}
	for _, opt := range opts {
		opt(h)
	}
	if h.process.PID != 0 {
		if h.pidFD >= 0 {
			return nil, errors.New("duplicate UFFD process watch")
		}
		fd, err := openUFFDProcess(h.process)
		if err != nil {
			return nil, err
		}
		h.pidFD = fd
		if fd < 0 {
			h.closing.Store(true) // register already queues the session for the poller
		}
	} else if h.pidFD >= 0 {
		fd, err := unix.FcntlInt(uintptr(h.pidFD), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		h.pidFD = fd
	}
	l := &uffdSession{UFFDHandler: h, backing: backing, options: options, fd: -1, received: -1}
	if err := l.listen(); err != nil {
		return nil, errors.Join(err, l.cleanup())
	}
	h.id = uffdNextID.Add(1)
	h.poller = &uffdPollerPool[h.id%uint64(len(uffdPollerPool))]
	if err := h.poller.register(l); err != nil {
		return nil, errors.Join(err, l.cleanup())
	}
	return h, nil
}

func (l *uffdSession) listen() error {
	var err error
	l.fd, err = unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	// Pin the private parent before bind, even for short paths. This also
	// keeps long VM identifiers and Homes out of sun_path.
	dir, err := openUFFDDir(filepath.Dir(l.path))
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	path := fmt.Sprintf("/proc/self/fd/%d/%s", dir, filepath.Base(l.path))
	if err = unix.Bind(l.fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	l.socket, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	return unix.Listen(l.fd, 1)
}

func (l *uffdSession) cleanup() error {
	var err error
	for _, fd := range [...]int{l.fd, l.received, l.pidFD} {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
	}
	if l.socket != nil {
		st, e := os.Lstat(l.path)
		if e == nil && os.SameFile(st, l.socket) {
			e = unix.Unlink(l.path)
		}
		if !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// Once finish returns true the old poller must exit without touching the
// slot: another registration can already be running a new generation. The
// final opted-in handler closes idle descriptors before publishing done.
func (p *uffdPoller) finish(l *uffdSession, err error) bool {
	l.closing.Store(true)
	p.unwatch(l.fd)
	// Drain any WatchProcess that saw the session open. No later watch can
	// install a pidfd, so cleanup and last-user shard teardown are now safe.
	l.watchMu.Lock()
	if l.pidFD >= 0 {
		p.unwatch(l.pidFD)
	}
	l.watchMu.Unlock()
	delete(p.retries, l)
	l.stopPrefill()
	keepWarm := err == errUFFDStopped && l.options.KeepPollerWarm
	if err == errUFFDStopped {
		err = nil
	}
	l.err = errors.Join(err, l.cleanup())
	if l.reading != nil {
		if b, ok := l.backing.(interface{ CancelReads() }); ok {
			b.CancelReads()
		}
	}
	if l.options.KeepPollerWarm {
		uffdWarmMu.Lock()
		uffdWarmUsers--
	}
	p.mu.Lock()
	delete(p.waiting, l)
	delete(p.sessions, l.id)
	_, completed := p.completed[l]
	delete(p.completed, l)
	running := l.reading != nil && !completed
	if running {
		if i := slices.Index(p.queue, l); i >= 0 {
			p.queue = slices.Delete(p.queue, i, i+1)
			running = false
		} else if i := slices.Index(p.remoteQueue, l); i >= 0 {
			p.remoteQueue = slices.Delete(p.remoteQueue, i, i+1)
			running = false
		}
	}
	last := len(p.sessions) == 0
	if last && (!keepWarm || uffdWarmUsers == 0) {
		p.stop()
	}
	p.mu.Unlock()
	if l.options.KeepPollerWarm {
		if uffdWarmUsers == 0 {
			for i := range uffdPollerPool {
				idle := &uffdPollerPool[i]
				idle.mu.Lock()
				if idle.open && len(idle.sessions) == 0 {
					idle.stop()
				}
				idle.mu.Unlock()
			}
		}
		uffdWarmMu.Unlock()
	}
	if !running {
		if _, async := l.backing.(UFFDReadySource); async {
			// Joining an in-flight prefetch can wait on disk. Done still
			// closes only after the backing and its producer have exited.
			go l.complete()
		} else {
			l.complete()
		}
	}
	return last
}

func (l *uffdSession) complete() {
	l.err = errors.Join(l.err, l.backing.Close())
	if l.err != nil {
		l.stats.errors.Add(1)
	}
	close(l.done)
	if l.phase != uffdPhaseServing {
		close(l.ready)
	}
	l.phase = uffdPhaseClosed
}

// Classify once per request. Hydration may finish while a remote request is
// queued; it must still leave by the same lane, never borrowing a local slot.
func (p *uffdPoller) lane(remote bool) (*int, *[]*uffdSession) {
	if remote {
		return &p.remoteWorkers, &p.remoteQueue
	}
	return &p.workers, &p.queue
}

func (p *uffdPoller) queueRead(l *uffdSession) {
	b, ok := l.backing.(UFFDRemoteBacking)
	remote := ok && b.IsRemoteBacking()
	p.mu.Lock()
	defer p.mu.Unlock()
	workers, queue := p.lane(remote)
	if *workers < 4 {
		*workers++
		if !remote {
			p.localWorkersActive.Store(int32(*workers))
		}
		go p.readWorker(l, remote)
	} else {
		*queue = append(*queue, l)
	}
}

func (l *uffdSession) readDemand(remote bool) error {
	if !remote {
		AcquireUFFDDemand()
		defer ReleaseUFFDDemand()
	}
	return l.backing.ReadAt(l.reading, l.readOff)
}

func (p *uffdPoller) readWorker(l *uffdSession, remote bool) {
	workers, queue := p.lane(remote)
	for {
		err := l.readDemand(remote)
		p.mu.Lock()
		if p.sessions[l.id] == l {
			p.completed[l] = err
			p.signal()
		} else {
			// Detached while reading. The shard may already have restarted.
			p.mu.Unlock()
			l.complete()
			p.mu.Lock()
		}
		if len(*queue) == 0 {
			*workers--
			if !remote {
				p.localWorkersActive.Store(int32(*workers))
			}
			p.mu.Unlock()
			return
		}
		l, (*queue)[0] = (*queue)[0], nil
		*queue = (*queue)[1:]
		p.mu.Unlock()
	}
}

// Established VMs don't participate in deadline scans. The original
// deadline spans both accept and all fragments of the stream handshake.
func (p *uffdPoller) next() (int, *uffdSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ms := -1
	for l := range p.waiting {
		left := time.Until(l.deadline)
		if l.closing.Load() || left <= 0 {
			return 0, l
		}
		wait := int(min((left-1).Milliseconds()+1, math.MaxInt32))
		if ms < 0 || wait < ms {
			ms = wait
		}
	}
	return ms, nil
}

func (l *uffdSession) stopReason() error {
	if l.closing.Load() {
		return errUFFDStopped
	}
	return fmt.Errorf("UFFD handshake: %w", os.ErrDeadlineExceeded)
}

func (p *uffdPoller) run() {
	var events [64]unix.EpollEvent
	var mapping [64<<10 + 1]byte
	yielded, prefillYield := false, false
	for {
		ms, expired := p.next()
		if expired != nil {
			if p.finish(expired, expired.stopReason()) {
				return
			}
		}
		if yielded || prefillYield {
			ms = 0 // Give arriving faults priority before any more speculative work.
		}
		var n int
		var err error
		if ms != 0 && len(p.prefilling) != 0 && len(p.retries) == 0 && UFFDDemandActive() {
			n, err = p.waitPrefill(events[:], ms)
		} else {
			if ms != 0 && (len(p.retries) != 0 || len(p.prefilling) != 0) {
				ms = 1 // Back off on EAGAIN without delaying new input.
			}
			n, err = unix.EpollWait(p.epollFD, events[:], ms)
		}
		if err == unix.EINTR {
			continue
		}
		yielded, prefillYield = false, false
		if err != nil {
			// Failure of the shared wait affects every registered descriptor.
			for {
				p.mu.Lock()
				var failed *uffdSession
				for _, failed = range p.sessions {
					break
				}
				p.mu.Unlock()
				if p.finish(failed, err) {
					return
				}
			}
		}
		// Process exits take priority over input from the same batch. A
		// queued fault from a dead VM must not trigger a supervisor fence.
		exits := 0
		for i, event := range events[:n] {
			if event.Fd&1 != 0 {
				events[i], events[exits] = events[exits], event
				exits++
			}
		}
		for _, event := range events[:n] {
			token := uint64(uint32(event.Fd)) | uint64(uint32(event.Pad))<<32
			if token == 0 {
				var buf [8]byte
				_, _ = unix.Read(p.wakeFD, buf[:])
				p.mu.Lock()
				for l, err := range p.completed {
					l.reading = nil
					l.retry.fromRead, l.retry.readErr = true, err
					p.retries[l] = struct{}{}
					delete(p.completed, l)
				}
				seal := p.sealPending
				p.sealPending = false
				p.mu.Unlock()
				// Cancellation is control work, not speculation. Drain all
				// sealed sessions even during retries or node-wide demand.
				if seal {
					for l := range p.prefilling {
						if l.prefill.sealed.Load() {
							l.stopPrefill()
						}
					}
				}
				continue
			}
			p.mu.Lock()
			l := p.sessions[token>>1]
			p.mu.Unlock()
			if l == nil {
				continue // stale event for a completed session
			}
			_, retrying := p.retries[l]
			switch {
			case token&1 != 0 || l.closing.Load():
				err = errUFFDStopped
			case l.phase != uffdPhaseServing && time.Until(l.deadline) <= 0:
				err = l.stopReason()
			case retrying:
				continue // drain input and retry once below
			default:
				err = l.handle(event.Events, mapping[:])
			}
			if err == errUFFDRetry {
				p.retries[l] = struct{}{}
			} else if err != nil && p.finish(l, err) {
				return
			}
		}
		for l := range p.retries {
			err := l.drain()
			if err == errUFFDRetry {
				yielded = yielded || l.retry.length == 0
				continue
			}
			delete(p.retries, l)
			if err != nil && p.finish(l, err) {
				return
			}
		}
		if len(p.prefilling) == 0 || len(p.retries) != 0 {
			continue
		}
		// A full input read may leave more messages on the descriptor.
		// Require an empty epoll turn, including after receiving mappings.
		for l := range p.prefilling {
			if l.prefill.sealed.Load() || l.closing.Load() || l.peerEOF {
				l.stopPrefill()
				continue
			}
			if l.hasPending() || p.localWorkersActive.Load() != 0 || UFFDDemandActive() {
				break
			}
			if n != 0 {
				prefillYield = true
				break
			}
			prefillYield, err = l.prefillTurn()
			if err == errUFFDRetry {
				p.retries[l] = struct{}{}
			} else if err != nil && p.finish(l, err) {
				return
			}
			break // at most one speculative COPY between epoll turns
		}
	}
}

func (l *uffdSession) advance(fd int, phase uffdPhase) error {
	l.poller.unwatch(l.fd)
	unix.Close(l.fd)
	l.fd = fd
	if err := l.poller.watch(fd, l.id<<1); err != nil {
		return err
	}
	l.phase = phase
	return nil
}

func (l *uffdSession) handle(events uint32, buf []byte) error {
	switch l.phase {
	case uffdPhaseListen:
		fd, _, err := unix.Accept4(l.fd, unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
		if err == unix.EINTR || err == unix.EAGAIN {
			return nil
		}
		if err != nil {
			return err
		}
		return l.advance(fd, uffdPhaseHandshake)
	case uffdPhaseHandshake:
		return l.receiveMappings(buf)
	case uffdPhaseServing:
		// Drain messages queued ahead of HUP, even during a slow read.
		if events&unix.EPOLLIN != 0 {
			return l.drain()
		}
		return l.endInput()
	default:
		panic("event for closed UFFD session")
	}
}

// Account for every installed descriptor even on truncation or malformed
// input. MSG_CMSG_CLOEXEC prevents inheritance between recvmsg and validation.
func (l *uffdSession) receiveRights(oob []byte) error {
	if len(oob) == 0 && l.received >= 0 {
		return nil // continuation of a fragmented mapping, not another handoff
	}
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return err
	}
	for _, msg := range messages {
		fds, e := unix.ParseUnixRights(&msg)
		if e != nil {
			err = e
			continue
		}
		if len(messages) != 1 || len(fds) != 1 || l.received >= 0 {
			for _, fd := range fds {
				unix.Close(fd)
			}
			err = errors.New("UFFD handshake requires exactly one descriptor in one handoff")
			continue
		}
		l.received = fds[0] // Session cleanup owns the descriptor from here.
	}
	if err == nil && l.received < 0 {
		return errors.New("missing UFFD descriptor")
	}
	return err
}

func (l *uffdSession) receiveMappings(buf []byte) error {
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := unix.Recvmsg(l.fd, buf[len(l.partial):], oob, unix.MSG_CMSG_CLOEXEC)
	if err == unix.EAGAIN || err == unix.EINTR {
		return nil
	}
	if err != nil {
		return err
	}
	if err = l.receiveRights(oob[:oobn]); err != nil {
		return err
	}
	used := len(l.partial) + n
	if n == 0 || used == len(buf) || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return errors.New("truncated or oversized UFFD handshake")
	}
	// Borrow the shard buffer for the common single-recvmsg case.
	copy(buf, l.partial)
	var mappings []UFFDMemoryMapping
	dec := json.NewDecoder(bytes.NewReader(buf[:used]))
	err = dec.Decode(&mappings)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		l.partial = append(l.partial, buf[len(l.partial):used]...)
		return nil
	}
	if err != nil || len(bytes.TrimSpace(buf[dec.InputOffset():used])) != 0 {
		return errors.New("invalid UFFD mapping JSON")
	}
	l.partial = nil
	regions, err := uffdRegions(mappings, l.backing.Size())
	if err != nil {
		return err
	}
	l.regionsMu.Lock()
	l.regions = regions
	l.regionsMu.Unlock()
	if err := unix.SetNonblock(l.received, true); err != nil {
		return err
	}
	fd := l.received
	l.received = -1
	if err := l.advance(fd, uffdPhaseServing); err != nil {
		return err
	}
	l.startPrefill()
	p := l.poller
	p.mu.Lock()
	if !l.closing.Load() {
		delete(p.waiting, l)
	}
	p.mu.Unlock()
	close(l.ready)
	return nil
}

const uffdFaultsPerTurn = 16

type uffdPendingFault struct {
	addr    uint64
	removed bool
}

// Keep the unfilled window across both async reads and ioctl retries.
// Invalidation can shrink or cancel it without touching the worker's buffer.
type uffdRetry struct {
	region         *uffdRegion // nil for WAKE
	idx, addr      uint64
	length, done   int64
	data           []byte // may retain an evicted immutable chunk through COPY retries
	zero, fromRead bool
	readErr        error
}

func (l *uffdSession) hasPending() bool {
	return l.reading != nil || l.retry.length != 0 || l.pendingHead < len(l.pending)
}

func (l *uffdSession) enqueueFault(addr uint64) {
	if len(l.pending) == cap(l.pending) && l.pendingHead != 0 {
		l.pending = l.pending[:copy(l.pending, l.pending[l.pendingHead:])]
		l.pendingHead = 0
	}
	l.pending = append(l.pending, uffdPendingFault{addr: addr})
}

func (l *uffdSession) endInput() error {
	l.peerEOF = true
	l.poller.unwatch(l.fd)
	return l.resumeFaults()
}

func (l *uffdSession) drain() error {
	if l.closing.Load() {
		return errUFFDStopped
	}
	if l.peerEOF {
		return l.resumeFaults()
	}
	if l.muted {
		// After a completed read, drain invalidations behind the buffered
		// faults before installing the result or reporting a stale error.
		if err := l.poller.watch(l.fd, l.id<<1); err != nil {
			return err
		}
		l.muted = false
	}
	// Balloon inflation can hold mmap_changing until we read REMOVE. Drain
	// one batch per turn, deferring faults without overwriting a stalled COPY.
	const msgSize = int(unsafe.Sizeof(uffdMsg{}))
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&l.messages[0])), unsafe.Sizeof(l.messages))
	if l.reading != nil {
		const maxPending = 256
		queued := len(l.pending) - l.pendingHead
		if queued >= maxPending {
			// DEL also suppresses level-triggered HUP until the read returns.
			l.poller.unwatch(l.fd)
			l.muted = true
			return nil
		}
		buf = buf[:min(len(buf), (maxPending-queued)*msgSize)]
	}
	n, err := unix.Read(l.fd, buf)
	if err == unix.EINTR {
		if l.reading != nil {
			return nil
		}
		return errUFFDRetry
	}
	if err == unix.EAGAIN {
		return l.resumeFaults()
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return l.endInput()
	}
	if n%msgSize != 0 {
		return errors.New("short UFFD event")
	}
	for _, msg := range l.messages[:n/msgSize] {
		if l.closing.Load() {
			return errUFFDStopped
		}
		switch msg.event {
		case UFFD_EVENT_PAGEFAULT:
			l.stats.faults.Add(1)
			addr := msg.pagefaultAddress()
			if l.hasPending() {
				l.enqueueFault(addr)
			} else if err := l.fault(addr, false); err != nil && err != errUFFDRetry {
				if l.closing.Load() {
					return errUFFDStopped
				}
				return err
			}
		case UFFD_EVENT_REMOVE, UFFD_EVENT_UNMAP:
			l.invalidate(msg)
		default:
			return fmt.Errorf("unsupported UFFD event %#x", msg.event)
		}
	}
	if l.reading == nil && l.hasPending() {
		return errUFFDRetry
	}
	return nil
}

func (l *uffdSession) invalidate(msg uffdMsg) {
	start, end := msg.removeRange()
	// UNMAP cancels faults; REMOVE keeps the mapping but discards its data.
	unmap := msg.event == UFFD_EVENT_UNMAP
	if unmap && (l.prefill.profile != nil || l.prefill.source != nil) {
		// UNMAP invalidates the mapping itself. Only a subsequent demand
		// fault can vouch for the new mapping, not the old startup plan.
		l.stopPrefill()
	}
	l.regionsMu.Lock()
	for i := range l.regions {
		l.regions[i].invalidate(start, end, !unmap)
	}
	l.regionsMu.Unlock()
	keep := l.pending[:0]
	for _, f := range l.pending[l.pendingHead:] {
		if start <= f.addr && f.addr < end {
			if unmap {
				continue
			}
			f.removed = true
		}
		keep = append(keep, f)
	}
	l.pending, l.pendingHead = keep, 0
	r := &l.retry
	if r.length == 0 || end <= r.addr+uint64(r.done) || start >= r.addr+uint64(r.length) {
		return
	}
	// Drop overlapping prefetch, retaining only an outstanding demand page.
	if r.done != 0 {
		*r = uffdRetry{}
		return
	}
	if r.region != nil {
		r.length = int64(r.region.pageSize)
	}
	if start < r.addr+uint64(r.length) {
		if unmap {
			*r = uffdRetry{}
		} else {
			r.zero, r.data = true, nil
		}
	}
}

func (l *uffdSession) resumeFaults() error {
	if l.reading != nil {
		return nil
	}
	if r := l.retry; r.length != 0 {
		var err error
		if r.region == nil {
			// A REMOVE since WAKE failed makes this a missing page again.
			err = l.fault(r.addr, r.zero)
		} else {
			if r.fromRead && !r.zero {
				if r.readErr != nil {
					return r.readErr
				}
				r.data = l.scratch[:r.length]
				r.length, r.zero = uffdPageRun(r.data, int64(r.region.pageSize))
			}
			err = l.populate(r.region, r.idx, r.addr, r.length, r.zero, r.done, r.data)
		}
		if err != nil {
			return err
		}
		l.retry = uffdRetry{}
	}
	limit := min(len(l.pending), l.pendingHead+uffdFaultsPerTurn)
	for l.pendingHead < limit {
		if l.closing.Load() {
			return errUFFDStopped
		}
		f := l.pending[l.pendingHead]
		l.pendingHead++
		if err := l.fault(f.addr, f.removed); err != nil || l.reading != nil {
			if l.closing.Load() {
				return errUFFDStopped
			}
			return err
		}
	}
	if l.pendingHead < len(l.pending) {
		return errUFFDRetry
	}
	l.pending, l.pendingHead = l.pending[:0], 0
	if l.peerEOF {
		return errUFFDStopped
	}
	return nil
}

func (l *uffdSession) buffer(n int64) []byte {
	if int64(len(l.scratch)) < n {
		// UFFDIO_COPY needs a host-page aligned source, even for huge guests.
		align := os.Getpagesize()
		buf := make([]byte, max(int(n), min(l.prefetch, uffdDefaultPrefetch))+align-1)
		start := -uintptr(unsafe.Pointer(&buf[0])) & uintptr(align-1)
		l.scratch = buf[start:]
	}
	return l.scratch[:n]
}

func (l *uffdSession) inlineRead(off, n int64) ([]byte, error) {
	// Hydrated range data can still require a local disk read. Let the
	// worker lane decide whether this request also needs the network.
	if _, ranged := l.backing.(UFFDRemoteBacking); ranged {
		return nil, nil
	}
	if hot, ok := l.backing.(interface{ hotChunks() uffdHotChunks }); ok {
		chunks := hot.hotChunks()
		view, ok := chunks.window(off, n)
		if !ok {
			return nil, nil
		}
		if view != nil && uintptr(unsafe.Pointer(unsafe.SliceData(view)))%uintptr(os.Getpagesize()) == 0 {
			return view, nil
		}
		buf := l.buffer(n)
		if view != nil {
			copy(buf, view)
		} else {
			chunks.copyAt(buf, off)
		}
		return buf, nil
	}
	if fast, ok := l.backing.(UFFDFastBacking); ok {
		buf := l.buffer(n)
		if ok, err := fast.TryReadAt(buf, off); ok || err != nil {
			return buf, err
		}
	}
	return nil, nil
}

func (l *uffdSession) fault(addr uint64, removed bool) error {
	i := sort.Search(len(l.regions), func(i int) bool { return l.regions[i].end > addr })
	if i == len(l.regions) || addr < l.regions[i].base {
		return fmt.Errorf("UFFD fault outside mappings: %#x", addr)
	}
	r := &l.regions[i]
	page := r.pageSize
	addr &^= page - 1
	idx := (addr - r.base) / page
	if r.has(idx) {
		return l.wake(addr, page)
	}
	removed = removed || r.isRemoved(idx)
	zeroBatch := uint64(uffdMaxZeroBatch)
	if l.prefetchExplicit {
		zeroBatch = uint64(l.prefetch)
	}
	limit := min(max(1, zeroBatch/page), (r.end-addr)/page)
	window := int64(r.batchPages(idx, limit, removed) * page)
	if removed {
		return l.populate(r, idx, addr, window, true, 0, nil)
	}
	off := int64(r.offset + (addr - r.base))
	n, zero, err := l.backing.PlanBatch(off, window, int64(page))
	if err != nil {
		return err
	}
	if n <= 0 || n > window || n%int64(page) != 0 {
		return errors.New("invalid UFFD batch length")
	}
	var data []byte
	if !zero {
		n = min(n, l.copyBatchBytes(int64(page)))
		data, err = l.inlineRead(off, n)
		if err != nil {
			return err
		}
		if data == nil {
			l.retry = uffdRetry{region: r, idx: idx, addr: addr, length: n}
			l.reading, l.readOff = l.buffer(n), off
			l.poller.queueRead(l)
			return nil
		}
		n, zero = uffdPageRun(data, int64(page))
	}
	return l.populate(r, idx, addr, n, zero, 0, data)
}

func (l *uffdSession) wake(addr, page uint64) error {
	err := l.ops.wake(l.fd, addr, page)
	switch err {
	case unix.EINTR, unix.EAGAIN:
		l.retry = uffdRetry{addr: addr, length: int64(page)}
		return errUFFDRetry
	case unix.ESRCH, unix.EBADF:
		return errUFFDStopped
	default:
		return err
	}
}

func (l *uffdSession) copyBatchBytes(page int64) int64 {
	return max(page, int64(l.prefetch)/page*page)
}

func (l *uffdSession) populate(r *uffdRegion, idx, addr uint64, length int64, zero bool, done int64, data []byte) error {
	page := int64(r.pageSize)
	if zero {
		data = nil
	}
	for !l.closing.Load() {
		var count int64
		var err error
		if zero {
			l.stats.zeroIoctls.Add(1)
			count, err = l.ops.zero(l.fd, addr+uint64(done), uint64(length-done))
		} else {
			l.stats.copyIoctls.Add(1)
			count, err = l.ops.copy(l.fd, addr+uint64(done), data[done:length])
		}
		// The kernel can report a completed prefix alongside errno. Never
		// mark the rest of the speculative window as resident.
		if count > 0 {
			if count > length-done || count%page != 0 {
				return errors.New("invalid UFFD ioctl progress")
			}
			pages := uint64(count / page)
			for p := idx + uint64(done/page); p < idx+uint64((done+count)/page); p++ {
				r.loaded[p/64] |= 1 << (p % 64)
			}
			if zero {
				l.stats.pagesZeroed.Add(pages)
			} else {
				l.stats.pagesCopied.Add(pages)
			}
			if done == 0 {
				pages--
			}
			l.stats.prefetchPages.Add(pages)
			done += count
		}
		switch err {
		case nil:
			if count <= 0 {
				return errors.New("UFFD ioctl made no progress")
			}
		case unix.EINTR, unix.EAGAIN:
			// Retry only the suffix, after draining any queued invalidations.
			if done < length {
				l.retry = uffdRetry{region: r, idx: idx, addr: addr, length: length, done: done, zero: zero, data: data}
				return errUFFDRetry
			}
		case unix.EEXIST:
			l.stats.eexistCount.Add(1)
			if done != 0 {
				return nil
			}
			if length > page {
				length = page // a later prefetched page may be the one present
				continue
			}
			r.loaded[idx/64] |= 1 << (idx % 64)
			return l.wake(addr, r.pageSize)
		case unix.ESRCH, unix.EBADF:
			return errUFFDStopped
		case unix.EINVAL, unix.ENOTSUP:
			// Don't turn a speculative zero window into private resident RAM.
			if !zero {
				return err
			}
			length = min(length, l.copyBatchBytes(page))
			if done >= length {
				return nil
			}
			data = l.buffer(length)
			clear(data[done:])
			zero = false
		default:
			return err
		}
		if done == length {
			return nil
		}
	}
	return errUFFDStopped
}

func openUFFDDir(path string) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
}

// ValidateVMSocket checks the pinned UFFD or shared directory listener and its
// parent. The helper must run this independently of any node preflight.
func ValidateVMSocket(dir, sock *unix.Stat_t, nodeUID int) error {
	if sock.Mode&unix.S_IFMT != unix.S_IFSOCK || sock.Nlink != 1 || int(sock.Uid) != nodeUID {
		return errors.New("VM input must be a node-owned single-link socket")
	}
	if dir.Mode&unix.S_IFMT != unix.S_IFDIR || int(dir.Uid) != nodeUID || dir.Mode&0022 != 0 {
		return errors.New("VM directory must be node-owned and not writable by others")
	}
	return nil
}

func checkUFFDSocket(vmDir string, nodeUID int) error {
	dir, err := openUFFDDir(vmDir)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, UFFDSocketName, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var parent, sock unix.Stat_t
	if err = unix.Fstat(dir, &parent); err != nil {
		return err
	}
	if err = unix.Fstat(fd, &sock); err != nil {
		return err
	}
	return ValidateVMSocket(&parent, &sock, nodeUID)
}

func (d *Driver) UFFDSocketPath(id string) (string, error) {
	v, err := d.vm(id)
	if err != nil {
		return "", err
	}
	return filepath.Join(v.Dir, UFFDSocketName), nil
}

// StartUFFD takes ownership of backing on success, independently of the
// helper-owned Boot and Restore paths.
func (d *Driver) StartUFFD(id string, backing UFFDBacking, opts ...UFFDOption) (*UFFDHandler, string, error) {
	path, err := d.UFFDSocketPath(id)
	if err != nil {
		return nil, "", err
	}
	d.uffdMu.Lock()
	defer d.uffdMu.Unlock()
	if old := d.uffdHandlers[id]; old != nil {
		select {
		case <-old.done:
		default:
			return nil, "", errors.New("UFFD handler already active")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, "", err
	}
	h, err := NewUFFDHandler(path, backing, opts...)
	if err != nil {
		return nil, "", err
	}
	if d.uffdHandlers == nil {
		d.uffdHandlers = make(map[string]*UFFDHandler)
	}
	d.uffdHandlers[id] = h
	return h, path, nil
}

func (d *Driver) UFFDHandler(id string) *UFFDHandler {
	d.uffdMu.Lock()
	defer d.uffdMu.Unlock()
	return d.uffdHandlers[id]
}

func (d *Driver) CloseUFFD(id string) error {
	d.uffdMu.Lock()
	h := d.uffdHandlers[id]
	delete(d.uffdHandlers, id)
	d.uffdMu.Unlock()
	if h != nil {
		return h.Close()
	}
	return nil
}

func (d *Driver) CloseAllUFFD() error {
	d.uffdMu.Lock()
	handlers := d.uffdHandlers
	d.uffdHandlers = nil
	d.uffdMu.Unlock()
	var err error
	for _, h := range handlers {
		err = errors.Join(err, h.Close())
	}
	return err
}
