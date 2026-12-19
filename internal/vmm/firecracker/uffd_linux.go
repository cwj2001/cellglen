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
	"os"
	"path/filepath"
	"runtime"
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
	MemBackendFile MemBackend = "file"
	MemBackendUffd MemBackend = "uffd"
	MemBackendAuto MemBackend = "auto"
	MemBackendEnv             = "CELLGLEN_FC_MEM_BACKEND"
)

// SnapshotLoadPayload builds the Firecracker v1.17.0 request for a resolved backend.
func SnapshotLoadPayload(backend MemBackend, uffdPath string) map[string]any {
	kind, path := "File", jailMem
	if backend == MemBackendUffd {
		kind, path = "Uffd", uffdPath
		if path == "" {
			path = JailUFFDSock
		}
	}
	return map[string]any{
		"snapshot_path":         jailState,
		"mem_backend":           map[string]string{"backend_type": kind, "backend_path": path},
		"enable_diff_snapshots": true,
		"resume_vm":             true,
		"network_overrides":     []map[string]string{{"iface_id": "eth0", "host_dev_name": "tap0"}},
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

// ResolveMemBackend falls back only for known availability/policy failures in
// auto mode. Don't conceal resource exhaustion or an invalid configuration.
func ResolveMemBackend(raw string, probe func() error) (MemBackend, string, error) {
	mode := MemBackend(strings.ToLower(strings.TrimSpace(raw)))
	switch mode {
	case "", MemBackendFile:
		return MemBackendFile, "", nil
	case MemBackendUffd, MemBackendAuto:
		if probe == nil {
			probe = ProbeUserfaultFD
		}
		if err := probe(); err != nil {
			if mode == MemBackendAuto && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS)) {
				return MemBackendFile, err.Error(), nil
			}
			return "", "", fmt.Errorf("Firecracker userfaultfd probe: %w", err)
		}
		return MemBackendUffd, "", nil
	default:
		return "", "", fmt.Errorf("invalid %s %q", MemBackendEnv, raw)
	}
}

func ResolveMemBackendFromEnv() (MemBackend, string, error) {
	return ResolveMemBackend(os.Getenv(MemBackendEnv), nil)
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
	loaded                      []uint64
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
	}
	return regions, nil
}

func (r *uffdRegion) has(page uint64) bool { return r.loaded[page/64]&(1<<(page%64)) != 0 }

func (r *uffdRegion) invalidate(start, end uint64) {
	start, end = max(start, r.base), min(end, r.end)
	if start >= end {
		return
	}
	first, last := (start-r.base)/r.pageSize, (end-1-r.base)/r.pageSize
	for word := first / 64; word <= last/64; word++ {
		lo, hi := max(first, word*64)%64, min(last, word*64+63)%64
		r.loaded[word] &^= (math.MaxUint64 << lo) & (uint64(math.MaxUint64) >> (63 - hi))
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

type SparseFileUFFDBacking struct {
	file      *os.File
	size      int64
	closeFile bool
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
	return NewSparseFileUFFDBacking(f, st.Size(), true), nil
}

// NewSparseFileUFFDBacking wraps an already verified, pinned file. SEEK_DATA
// and SEEK_HOLE change its seek position; all data reads use pread.
func NewSparseFileUFFDBacking(f *os.File, size int64, closeFile bool) *SparseFileUFFDBacking {
	return &SparseFileUFFDBacking{file: f, size: size, closeFile: closeFile}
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
	fd := int(b.file.Fd())
	boundary, err := unix.Seek(fd, off, unix.SEEK_DATA)
	if err == unix.ENXIO {
		return n, true, nil // no more data through EOF
	}
	hole := boundary > off
	if err == nil && !hole {
		boundary, err = unix.Seek(fd, off, unix.SEEK_HOLE)
	}
	if err == unix.EINVAL || err == unix.ENOTSUP {
		return n, false, nil // lack of sparse-seek support is never evidence of a hole
	}
	if err != nil {
		return 0, false, err
	}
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
	b := &OverlayUFFDBacking{base: base, ranges: ranges, file: NewSparseFileUFFDBacking(file, st.Size(), true), closeBase: true}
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
	if off < 0 || int64(len(dst)) > b.Size()-off {
		return io.ErrUnexpectedEOF
	}
	for len(dst) > 0 {
		source, data, n := b.span(off, int64(len(dst)))
		if data != nil {
			copy(dst[:n], data)
		} else if err := source.ReadAt(dst[:n], off); err != nil {
			return err
		}
		off, dst = off+n, dst[n:]
	}
	return nil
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
}

type uffdCounters struct {
	faults, pagesCopied, pagesZeroed                           atomic.Uint64
	copyIoctls, zeroIoctls, prefetchPages, eexistCount, errors atomic.Uint64
}

type UFFDHandler struct {
	path        string
	prefetch    int
	timeout     time.Duration
	ops         uffdOps
	stats       uffdCounters
	ready, done chan struct{}
	closing     atomic.Bool
	stopOnce    sync.Once
	eventFD     int
	err         error // published by closing done

	// Serialize post-spawn epoll registration with descriptor teardown.
	watchMu sync.Mutex
	epollFD int
	pidFD   int
	process RunIdentity
}

type UFFDOption func(*UFFDHandler)

func WithUFFDPrefetchBytes(n int) UFFDOption {
	return func(h *UFFDHandler) { h.prefetch = min(max(os.Getpagesize(), n), 2<<20) }
}

func WithUFFDHandshakeTimeout(d time.Duration) UFFDOption {
	return func(h *UFFDHandler) { h.timeout = d }
}

// WithUFFDProcess watches a VMM whose identity is known before listen.
func WithUFFDProcess(run RunIdentity) UFFDOption {
	return func(h *UFFDHandler) { h.process = run }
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
	}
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

// A distinct epoll tag lets the loop recognize an exit without reading
// pidFD concurrently with a post-spawn WatchProcess.
const uffdProcessExit = -1

// WatchProcess pins the thread group before checking start ticks. A missing
// or replaced process is a normal exit, not a pager failure.
func (h *UFFDHandler) WatchProcess(run RunIdentity) error {
	h.watchMu.Lock()
	defer h.watchMu.Unlock()
	if h.closing.Load() {
		return nil // Done/Err publish the terminal result
	}
	if h.pidFD >= 0 || run.PID <= 0 {
		return errors.New("invalid or duplicate UFFD process watch")
	}
	fd, err := unix.PidfdOpen(run.PID, 0)
	if errors.Is(err, unix.ESRCH) {
		h.stop()
		return nil
	}
	if err != nil {
		return err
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
	if err == nil && !exited {
		err = unix.EpollCtl(h.epollFD, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{Fd: uffdProcessExit, Events: unix.EPOLLIN})
	}
	if err != nil || exited {
		unix.Close(fd)
		if err == nil {
			h.stop()
		}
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
	h.stopOnce.Do(func() {
		h.closing.Store(true)
		var one [8]byte
		binary.NativeEndian.PutUint64(one[:], 1)
		for {
			if _, err := unix.Write(h.eventFD, one[:]); err != unix.EINTR {
				break // EAGAIN also means the eventfd is already readable
			}
		}
	})
}

func (h *UFFDHandler) Close() error {
	h.stop()
	<-h.done
	return h.err
}

// Keep the backing and paging state off the public handle so a dead VM
// cannot retain its overlay.
type uffdLoop struct {
	*UFFDHandler
	backing                  UFFDBacking
	socket                   os.FileInfo
	listenFD, connFD, uffdFD int
	regions                  []uffdRegion
	scratch                  []byte
}

// NewUFFDHandler takes ownership of backing on success. The caller must
// provide a private parent directory; never replace an existing socket.
func NewUFFDHandler(sockPath string, backing UFFDBacking, opts ...UFFDOption) (*UFFDHandler, error) {
	if backing == nil || backing.Size() <= 0 || sockPath == "" || sockPath[0] == '@' || strings.IndexByte(sockPath, 0) >= 0 {
		return nil, errors.New("invalid UFFD socket path or backing")
	}
	h := &UFFDHandler{path: sockPath, prefetch: 64 << 10, timeout: 15 * time.Second, ops: linuxUFFDOps{},
		ready: make(chan struct{}), done: make(chan struct{}), eventFD: -1, epollFD: -1, pidFD: -1}
	for _, opt := range opts {
		opt(h)
	}
	l := &uffdLoop{UFFDHandler: h, backing: backing, listenFD: -1, connFD: -1, uffdFD: -1}
	if err := l.listen(); err != nil {
		return nil, errors.Join(err, l.cleanup())
	}
	if h.process.PID != 0 {
		if err := h.WatchProcess(h.process); err != nil {
			return nil, errors.Join(err, l.cleanup())
		}
	}
	go l.run()
	return h, nil
}

func (l *uffdLoop) listen() error {
	var err error
	l.listenFD, err = unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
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
	if err = unix.Bind(l.listenFD, &unix.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	l.socket, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	if err = unix.Listen(l.listenFD, 1); err != nil {
		return err
	}
	l.eventFD, err = unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return err
	}
	l.epollFD, err = unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	if err = l.watch(l.eventFD); err != nil {
		return err
	}
	return l.watch(l.listenFD)
}

func (l *uffdLoop) watch(fd int) error {
	return unix.EpollCtl(l.epollFD, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{Fd: int32(fd), Events: unix.EPOLLIN})
}

func (l *uffdLoop) cleanup() error {
	var err error
	l.watchMu.Lock()
	for _, fd := range [...]int{l.uffdFD, l.connFD, l.listenFD, l.pidFD, l.epollFD, l.eventFD} {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
	}
	l.watchMu.Unlock()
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

var errUFFDStopped = errors.New("UFFD stopped")

func (l *uffdLoop) run() {
	var err error
	defer func() {
		// Synchronize with any eventfd writer before closing the descriptor:
		// a subsequent Close must never write to a recycled fd number.
		l.stopOnce.Do(func() { l.closing.Store(true) })
		if err == errUFFDStopped {
			err = nil
		}
		l.err = errors.Join(err, l.cleanup(), l.backing.Close())
		if l.err != nil {
			l.stats.errors.Add(1)
		}
		close(l.done)
		select {
		case <-l.ready:
		default:
			close(l.ready)
		}
	}()
	if err = l.handshake(time.Now().Add(l.timeout)); err != nil {
		return
	}
	close(l.ready)
	for {
		var events uint32
		events, err = l.wait(time.Time{})
		if err != nil {
			return
		}
		if events&unix.EPOLLIN != 0 {
			if err = l.drain(); err != nil {
				return
			}
		}
		if events&(unix.EPOLLHUP|unix.EPOLLERR) != 0 {
			return
		}
	}
}

// Each phase watches one input, the cancellation eventfd and an optional
// pidfd. Give exit priority even if an input is also ready.
func (l *uffdLoop) wait(deadline time.Time) (uint32, error) {
	var events [3]unix.EpollEvent
	for !l.closing.Load() {
		ms := -1
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				return 0, fmt.Errorf("UFFD handshake: %w", os.ErrDeadlineExceeded)
			}
			ms = int(min(left.Milliseconds()+1, math.MaxInt32))
		}
		n, err := unix.EpollWait(l.epollFD, events[:], ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		for _, e := range events[:n] {
			if e.Fd == uffdProcessExit || int(e.Fd) == l.eventFD || l.closing.Load() {
				return 0, errUFFDStopped
			}
		}
		if n > 0 {
			return events[0].Events, nil
		}
	}
	return 0, errUFFDStopped
}

func (l *uffdLoop) handshake(deadline time.Time) error {
	for {
		if _, err := l.wait(deadline); err != nil {
			return err
		}
		fd, _, err := unix.Accept4(l.listenFD, unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return err
		}
		l.connFD = fd
		unix.Close(l.listenFD) // closing the last reference removes it from epoll
		l.listenFD = -1
		break
	}
	if err := l.watch(l.connFD); err != nil {
		return err
	}
	if err := l.receiveMappings(deadline); err != nil {
		return err
	}
	unix.Close(l.connFD)
	l.connFD = -1
	if err := unix.SetNonblock(l.uffdFD, true); err != nil {
		return err
	}
	return l.watch(l.uffdFD)
}

// Account for every installed descriptor even on truncation or malformed
// input. MSG_CMSG_CLOEXEC prevents inheritance between recvmsg and validation.
func (l *uffdLoop) receiveRights(oob []byte) error {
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
		for _, fd := range fds {
			if l.uffdFD >= 0 {
				unix.Close(fd)
				err = errors.New("multiple UFFD descriptors")
			} else {
				l.uffdFD = fd
			}
		}
	}
	if l.uffdFD < 0 {
		return errors.New("missing UFFD descriptor")
	}
	return err
}

func (l *uffdLoop) receiveMappings(deadline time.Time) error {
	const limit = 64 << 10
	buf, oob := make([]byte, limit+1), make([]byte, unix.CmsgSpace(4*2))
	used := 0
	for {
		if _, err := l.wait(deadline); err != nil {
			return err
		}
		n, oobn, flags, _, err := unix.Recvmsg(l.connFD, buf[used:], oob, unix.MSG_CMSG_CLOEXEC)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if err = l.receiveRights(oob[:oobn]); err != nil {
			return err
		}
		used += n
		if n == 0 || used > limit || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			return errors.New("truncated or oversized UFFD handshake")
		}
		var mappings []UFFDMemoryMapping
		dec := json.NewDecoder(bytes.NewReader(buf[:used]))
		err = dec.Decode(&mappings)
		if err == io.ErrUnexpectedEOF || err == io.EOF {
			continue // SOCK_STREAM can split a single sendmsg across reads
		}
		if err != nil || len(bytes.TrimSpace(buf[dec.InputOffset():used])) != 0 {
			return errors.New("invalid UFFD mapping JSON")
		}
		l.regions, err = uffdRegions(mappings, l.backing.Size())
		return err
	}
}

func (l *uffdLoop) drain() error {
	var messages [16]uffdMsg
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&messages[0])), unsafe.Sizeof(messages))
	for !l.closing.Load() {
		n, err := unix.Read(l.uffdFD, buf)
		switch err {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			return nil
		case nil:
		default:
			return err
		}
		if n == 0 {
			return errUFFDStopped
		}
		const msgSize = int(unsafe.Sizeof(uffdMsg{}))
		if n%msgSize != 0 {
			return errors.New("short UFFD event")
		}
		for _, msg := range messages[:n/msgSize] {
			switch msg.event {
			case UFFD_EVENT_PAGEFAULT:
				l.stats.faults.Add(1)
				if err := l.fault(msg.pagefaultAddress()); err != nil {
					return err
				}
			case UFFD_EVENT_REMOVE, UFFD_EVENT_UNMAP:
				for i := range l.regions {
					l.regions[i].invalidate(msg.removeRange())
				}
			default:
				return fmt.Errorf("unsupported UFFD event %#x", msg.event)
			}
		}
	}
	return errUFFDStopped
}

func (l *uffdLoop) buffer(n int64) []byte {
	if int64(len(l.scratch)) < n {
		// UFFDIO_COPY needs a host-page aligned source, even for huge guests.
		align := os.Getpagesize()
		buf := make([]byte, max(int(n), l.prefetch)+align-1)
		start := -uintptr(unsafe.Pointer(&buf[0])) & uintptr(align-1)
		l.scratch = buf[start:]
	}
	return l.scratch[:n]
}

func (l *uffdLoop) fault(addr uint64) error {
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
	limit := min(max(1, uint64(l.prefetch)/page), (r.end-addr)/page)
	pages := uint64(1)
	for pages < limit && !r.has(idx+pages) {
		pages++
	}
	off, window := int64(r.offset+(addr-r.base)), int64(pages*page)
	n, zero, err := l.backing.PlanBatch(off, window, int64(page))
	if err != nil {
		return err
	}
	if n <= 0 || n > window || n%int64(page) != 0 {
		return errors.New("invalid UFFD batch length")
	}
	if !zero {
		buf := l.buffer(n)
		if err := l.backing.ReadAt(buf, off); err != nil {
			return err
		}
		n, zero = uffdPageRun(buf, int64(page))
	}
	return l.populate(r, idx, addr, n, zero)
}

func (l *uffdLoop) wake(addr, page uint64) error {
	for !l.closing.Load() {
		err := l.ops.wake(l.uffdFD, addr, page)
		switch err {
		case unix.EINTR, unix.EAGAIN:
			continue
		case unix.ESRCH, unix.EBADF:
			return errUFFDStopped
		default:
			return err
		}
	}
	return errUFFDStopped
}

func (l *uffdLoop) populate(r *uffdRegion, idx, addr uint64, length int64, zero bool) error {
	page := int64(r.pageSize)
	var done int64
	for !l.closing.Load() {
		var count int64
		var err error
		if zero {
			l.stats.zeroIoctls.Add(1)
			count, err = l.ops.zero(l.uffdFD, addr+uint64(done), uint64(length-done))
		} else {
			l.stats.copyIoctls.Add(1)
			count, err = l.ops.copy(l.uffdFD, addr+uint64(done), l.scratch[done:length])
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
			// Retry only the suffix; a short copy normally returns EAGAIN.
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
			// hugetlbfs may lack UFFDIO_ZEROPAGE. Copy actual zeroes instead.
			if !zero || page <= int64(os.Getpagesize()) {
				return err
			}
			clear(l.buffer(length))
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

// ValidateUFFDSocket is shared by the node preflight and the helper. Each
// side must stat its own pinned descriptors; the node's check grants no trust.
func ValidateUFFDSocket(dir, sock *unix.Stat_t, nodeUID int) error {
	if sock.Mode&unix.S_IFMT != unix.S_IFSOCK || sock.Nlink != 1 || int(sock.Uid) != nodeUID {
		return errors.New("UFFD input must be a node-owned single-link socket")
	}
	if dir.Mode&unix.S_IFMT != unix.S_IFDIR || int(dir.Uid) != nodeUID || dir.Mode&0022 != 0 {
		return errors.New("UFFD VM directory must be node-owned and not writable by others")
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
	return ValidateUFFDSocket(&parent, &sock, nodeUID)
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
