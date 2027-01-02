//go:build linux

package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func fcUFFDFDCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	fcMust(t, err)
	return len(entries)
}

func (f *Firecracker) startUFFD(id string, backing firecracker.UFFDBacking) (*firecracker.UFFDHandler, string, error) {
	return f.listenUFFD(id, id, backing, firecracker.UFFDOptions{})
}

func fcUFFDAttach(t *testing.T, h *firecracker.UFFDHandler, fd int, addr, size uint64) {
	t.Helper()
	dir, err := unix.Open(filepath.Dir(h.SocketPath()), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	fcMust(t, err)
	defer unix.Close(dir)
	conn, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	fcMust(t, err)
	defer unix.Close(conn)
	fcMust(t, unix.Connect(conn, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/uffd.sock", dir)}))
	body, err := json.Marshal([]firecracker.UFFDMemoryMapping{{BaseHostVirtAddr: addr, Size: size}})
	fcMust(t, err)
	fcMust(t, unix.Sendmsg(conn, body, unix.UnixRights(fd), nil, unix.MSG_NOSIGNAL))
	select {
	case <-h.Ready():
		fcMust(t, h.Err())
	case <-time.After(3 * time.Second):
		t.Fatal("UFFD handshake stalled")
	}
}

const fcUFFDAddr = uint64(0x10000000)

func fcUFFDPair(t *testing.T, h *firecracker.UFFDHandler, size int64) int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	fcMust(t, err)
	defer unix.Close(pair[0])
	fcUFFDAttach(t, h, pair[0], fcUFFDAddr, uint64(size))
	return pair[1]
}

func fcUFFDEncodeDiff(t testing.TB, base, current string, size int64) fcHibernationPayload {
	t.Helper()
	b, err := openFCImage(base, os.O_RDONLY, size)
	fcMust(t, err)
	defer b.Close()
	in, err := openFCImage(current, os.O_RDONLY, size)
	fcMust(t, err)
	defer in.Close()
	p, err := encodeFCPayload(filepath.Dir(current), "mem.diff.zst", func(w io.Writer, p *fcHibernationPayload) error {
		return encodeDiffFile(t.Context(), w, p, in, b, true)
	})
	fcMust(t, err)
	return p
}

func fcTestPinnedMemOverlay(t *testing.T, source, vmDir string, m *fcHibernationMetadata, base *fcVerifiedBase) (firecracker.UFFDBacking, error) {
	t.Helper()
	overlay, err := fcOpenUFFDOverlay(t.Context(), source, m, base)
	fcMust(t, err)
	defer overlay.close()
	return new(Firecracker).pinMemOverlay(t.Context(), vmDir, overlay)
}

// A socketpair isn't a kernel UFFD: the real ioctl must fail with ENOTTY.
// Even on hosts without userfaultfd, exercise the handler's choice of ioctl
// and the exact bytes it read from the worker's decoded backing. Successful
// kernel fault resolution is exercised separately below.
type fcUFFDReadTrace struct {
	firecracker.UFFDBacking
	data   []byte
	offset int64
}

func (b *fcUFFDReadTrace) ReadAt(dst []byte, off int64) error {
	if err := b.UFFDBacking.ReadAt(dst, off); err != nil {
		return err
	}
	b.data, b.offset = bytes.Clone(dst), off
	return nil
}

func fcUFFDCheckDispatch(t *testing.T, backing firecracker.UFFDBacking, off int64, want []byte, zero bool) {
	t.Helper()
	trace := &fcUFFDReadTrace{UFFDBacking: backing}
	h, err := firecracker.NewUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), trace, firecracker.WithUFFDPrefetchBytes(fcSparsePageSize))
	fcMust(t, err)
	defer h.Close()
	peer := fcUFFDPair(t, h, backing.Size())
	defer unix.Close(peer)
	var msg [32]byte
	msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr+uint64(off)+5)
	_, err = unix.Write(peer, msg[:])
	fcMust(t, err)
	p := []unix.PollFd{{Fd: int32(peer), Events: unix.POLLIN}}
	_, err = unix.Poll(p, 3000)
	fcMust(t, err)
	if err = h.Close(); !errors.Is(err, unix.ENOTTY) {
		t.Fatalf("non-UFFD accepted: %v", err)
	}
	stats := h.Stats()
	if stats.PagesServed != 0 || stats.Faults != 1 || stats.Errors != 1 {
		t.Fatalf("bad descriptor counted as serviced: %+v", stats)
	}
	if zero {
		if stats.ZeroIoctls != 1 || stats.CopyIoctls != 0 || trace.data != nil {
			t.Fatalf("zero override read through to base: %+v", stats)
		}
	} else if stats.CopyIoctls != 1 || stats.ZeroIoctls != 0 || trace.offset != off || !bytes.Equal(trace.data, want) {
		t.Fatalf("wrong UFFD copy at %d: %+v", off, stats)
	}
}

func TestFCUFFDZstdOverlay(t *testing.T) {
	const page = fcSparsePageSize
	const size = 8 * page
	dir := t.TempDir()
	base, current := filepath.Join(dir, "snapshot.mem"), filepath.Join(dir, "dirty.mem")
	fcSparseDisk(t, base, size)
	fcSparseDisk(t, current, size)
	for _, i := range []int{0, 1, 2, 4, 7} {
		fcPut(t, base, int64(i*page), bytes.Repeat([]byte{byte(i + 1)}, page))
	}
	fcMust(t, os.Chmod(base, 0400))
	original := fcBytes(t, base)
	st, err := os.Stat(base)
	fcMust(t, err)
	want := bytes.Clone(original)
	// The first two dirty pages form one stream extent. The second extent
	// reuses the decoder's buffer and must not overwrite the first.
	for i, v := range map[int]byte{1: 0xd1, 2: 0, 4: 0xd4} {
		data := bytes.Repeat([]byte{v}, page)
		fcPut(t, current, int64(i*page), data)
		copy(want[i*page:], data)
	}
	payload := fcUFFDEncodeDiff(t, base, current, size)
	diff := filepath.Join(dir, payload.File)
	if payload.DataBytes != 3*page || payload.ExtentCount != 2 {
		t.Fatalf("bad sparse fixture: %+v", payload)
	}
	open := func(t *testing.T) firecracker.UFFDBacking {
		b, err := fcBuildOverlayMemBacking(t.Context(), base, diff, payload, size)
		fcMust(t, err)
		return b
	}
	before := fcUFFDFDCount(t)
	b := open(t)
	if got := fcUFFDFDCount(t); got != before+2 {
		t.Fatalf("expected pinned base and overlay descriptors: %d -> %d", before, got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "uffd.overlay")); !os.IsNotExist(err) {
		t.Fatalf("overlay not unlinked: %v", err)
	}
	buf := make([]byte, size)
	fcMust(t, b.ReadAt(buf, 0))
	if !bytes.Equal(buf, want) {
		t.Fatal("dirty/zero/clean composition or decoder ownership is wrong")
	}
	for _, i := range []int{0, 1, 2, 4} {
		n, zero, err := b.PlanBatch(int64(i*page), int64(size-i*page), page)
		if err != nil || n != page || zero != (i == 2) {
			t.Fatalf("page %d planned %d, zero=%t, err=%v", i, n, zero, err)
		}
	}
	fcMust(t, b.Close())
	for _, i := range []int{0, 1, 2, 4, 7} {
		fcUFFDCheckDispatch(t, open(t), int64(i*page), want[i*page:(i+1)*page], i == 2)
	}
	bad := payload
	bad.PayloadSHA256 = strings.Repeat("a", 64)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx context.Context
		p   fcHibernationPayload
		n   int64
	}{{t.Context(), payload, size + page}, {t.Context(), bad, size}, {ctx, payload, size}} {
		if b, err := fcBuildOverlayMemBacking(tc.ctx, base, diff, tc.p, tc.n); err == nil || b != nil {
			t.Fatalf("accepted invalid overlay: %v", err)
		}
	}
	mem, err := openFCImage(base, os.O_RDONLY, size)
	fcMust(t, err)
	vmDir := t.TempDir()
	m := &fcHibernationMetadata{MemPayload: bad, MemLogicalBytes: size}
	if b, err := fcTestPinnedMemOverlay(t, dir, vmDir, m, &fcVerifiedBase{mem: mem}); err == nil || b != nil {
		t.Fatalf("accepted corrupt pinned overlay: %v", err)
	}
	fcMust(t, mem.Close())
	if names, err := os.ReadDir(vmDir); err != nil || len(names) != 0 {
		t.Fatalf("failed decode retained partial VM files: %v, %v", names, err)
	}
	if got := fcUFFDFDCount(t); got != before {
		t.Fatalf("base or overlay fd leak: %d -> %d", before, got)
	}
	after, err := os.Stat(base)
	fcMust(t, err)
	entries, err := os.ReadDir(dir)
	fcMust(t, err)
	if len(entries) != 3 || !os.SameFile(st, after) || !st.ModTime().Equal(after.ModTime()) || !bytes.Equal(original, fcBytes(t, base)) {
		t.Fatal("base was changed or materialized")
	}
	t.Run("kernel", func(t *testing.T) {
		fcRequireKernelUFFD(t)
		h, err := firecracker.NewUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), open(t), firecracker.WithUFFDPrefetchBytes(page))
		fcMust(t, err)
		defer h.Close()
		fcUFFDFaultKernel(t, h, want)
		fcMust(t, h.Close())
		if stats := h.Stats(); stats.PagesCopied != 4 || stats.PagesZeroed != 4 || stats.Errors != 0 {
			t.Fatalf("real overlay stats: %+v", stats)
		}
	})
}

func fcOpenTestChunks(t *testing.T, base, path string, p fcHibernationPayload, size int64, opts ...fcChunkOption) *ChunkIndexedUFFDBacking {
	t.Helper()
	file, err := os.Open(path)
	fcMust(t, err)
	b, err := fcBuildSparseMemBacking(base)
	fcMust(t, err)
	backing, err := NewChunkIndexedUFFDBacking(b, file, p, size, opts...)
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, backing.Close()) })
	return backing
}

// Unlike a directory listing, IN_CREATE also catches an immediately unlinked
// overlay. Watch both the source directory and the VM's private directory.
func fcWatchCreations(t *testing.T, dirs ...string) func() []string {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	fcMust(t, err)
	t.Cleanup(func() { unix.Close(fd) })
	for _, dir := range dirs {
		_, err := unix.InotifyAddWatch(fd, dir, unix.IN_CREATE)
		fcMust(t, err)
	}
	return func() []string {
		var buf [4096]byte
		var names []string
		for {
			n, err := unix.Read(fd, buf[:])
			if errors.Is(err, unix.EAGAIN) {
				return names
			}
			fcMust(t, err)
			for data := buf[:n]; len(data) > 0; {
				size := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(data[12:]))
				names = append(names, string(bytes.TrimRight(data[unix.SizeofInotifyEvent:size], "\x00")))
				data = data[size:]
			}
		}
	}
}

func TestFCUFFDChunkAdmissionCannotFallBackToDecodedOverlay(t *testing.T) {
	base, path, p, _ := fcTestChunkWire(t)
	mem, err := openFCImage(base, os.O_RDONLY, fcChunkTestSize)
	fcMust(t, err)
	defer mem.Close()
	m := &fcHibernationMetadata{Mode: fcHibernationModeDiff, MemPayload: p, MemLogicalBytes: fcChunkTestSize}
	overlay, err := fcOpenUFFDOverlay(t.Context(), filepath.Dir(path), m, &fcVerifiedBase{mem: mem})
	fcMust(t, err)
	defer overlay.close()

	// Change the magic to a zstd frame after admission without changing size.
	// A fresh format probe would create an uncharged overlay before failing.
	fcMust(t, os.Chmod(path, 0600))
	fcPut(t, path, 0, []byte{0x28, 0xb5, 0x2f, 0xfd})
	vmDir := t.TempDir()
	created := fcWatchCreations(t, vmDir)
	if b, err := new(Firecracker).pinMemOverlay(t.Context(), vmDir, overlay); err == nil || b != nil {
		t.Fatalf("accepted changed chunk stream: %v", err)
	}
	if names := created(); len(names) != 0 {
		t.Fatalf("changed chunk stream created VM files: %v", names)
	}
}

func fcCheckChunkBatches(t *testing.T, b firecracker.UFFDBacking, want []byte) {
	t.Helper()
	const page = fcSparsePageSize
	buf := make([]byte, 1<<20)
	for off := int64(0); off < int64(len(want)); {
		maxLen := min(int64(len(buf)), int64(len(want))-off)
		n, zero, err := b.PlanBatch(off, maxLen, page)
		if err != nil || n < page || n%page != 0 || n > maxLen {
			t.Fatalf("plan at %d: %d, zero=%t, err=%v", off, n, zero, err)
		}
		fcMust(t, b.ReadAt(buf[:n], off))
		if !bytes.Equal(buf[:n], want[off:off+n]) || zero && !bytes.Equal(buf[:n], fcZeroChunk[:n]) {
			t.Fatalf("wrong batch at [%d,%d), zero=%t", off, off+n, zero)
		}
		off += n
	}
}

func fcCheckUFFDColdBaseRead(t *testing.T, b firecracker.UFFDBacking, off int64, want []byte) {
	t.Helper()
	const page = fcSparsePageSize
	n, zero, err := b.PlanBatch(off, page, page)
	if err != nil || n != page || zero {
		t.Fatalf("base data at %d: plan=%d zero=%t err=%v", off, n, zero, err)
	}
	sentinel := bytes.Repeat([]byte{0xff}, page)
	buf := bytes.Clone(sentinel)
	if fast, ok := b.(firecracker.UFFDFastBacking); ok {
		if hit, err := fast.TryReadAt(buf, off); hit || err != nil || !bytes.Equal(buf, sentinel) {
			t.Fatalf("base was read inline at %d: hit=%t err=%v", off, hit, err)
		}
	}
	fcMust(t, b.ReadAt(buf, off))
	if !bytes.Equal(buf, want) {
		t.Fatalf("worker read returned wrong base bytes at %d", off)
	}
}

func fcReplaceHibernation(t *testing.T, dir string, m *fcHibernationMetadata) {
	t.Helper()
	path := filepath.Join(dir, fcHibernationMetaName)
	fcMust(t, os.Remove(path))
	fcMust(t, writeFCJSON(path, m))
}

func TestFCUFFDLayeredOverlayRestore(t *testing.T) {
	const page, size = fcSparsePageSize, 5 * fcSparsePageSize
	ctx := t.Context()
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}, driver: &fcAbsentDriver{}}
	dir := func(id string) string { return filepath.Join(f.Config().Home, "snapshots", id) }
	fcMust(t, os.MkdirAll(dir("base"), 0700))
	mem, root := filepath.Join(dir("base"), "snapshot.mem"), filepath.Join(dir("base"), "rootfs.ext4")
	raw := bytes.Repeat([]byte{0xba}, size)
	fcMust(t, os.WriteFile(mem, raw, 0600))
	fcSparseDisk(t, root, page)
	base := fcTestBase(t, dir("base"))
	// Encode only the specified changes relative to the common template.
	layer := func(id, parent string, first int, values ...byte) *fcHibernationMetadata {
		t.Helper()
		image := bytes.Clone(raw)
		for i, value := range values {
			copy(image[(first+i)*page:], bytes.Repeat([]byte{value}, page))
		}
		fcMust(t, os.Mkdir(dir(id), 0700))
		fcMust(t, os.WriteFile(filepath.Join(dir(id), "snapshot.mem"), image, 0600))
		m := fcTestEncode(t, dir(id), fcHibernationSource{rootfs: root, base: base})
		if parent != "" {
			m.ParentSnapshotID = parent
			fcReplaceHibernation(t, dir(id), m)
		}
		return m
	}
	parent := layer("parent", "", 0, 0x51, 0x52, 0x53)
	child := layer("child", "parent", 0, 0x63, 0)
	want := bytes.Clone(raw)
	copy(want, bytes.Repeat([]byte{0x63}, page))
	clear(want[page : 2*page])
	copy(want[2*page:], bytes.Repeat([]byte{0x53}, page))
	diffs := []LayeredDiffSource{
		{Path: filepath.Join(dir("child"), child.MemPayload.File), Payload: child.MemPayload},
		{Path: filepath.Join(dir("parent"), parent.MemPayload.File), Payload: parent.MemPayload},
	}
	fcMust(t, child.prove(ctx, dir("child")))
	out := t.TempDir()
	fcMust(t, child.materialize(ctx, dir("child"), base, fcMaterialization{memDir: out, rootfsDir: out}))
	fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)

	pin := func(id string, m *fcHibernationMetadata) firecracker.UFFDBacking {
		t.Helper()
		vm := t.TempDir()
		b, err := fcTestPinnedMemOverlay(t, dir(id), vm, m, base)
		fcMust(t, err)
		t.Cleanup(func() { fcMust(t, b.Close()) })
		if id == "child" {
			fcAssertImage(t, filepath.Join(vm, fcParentMemName), fcBytes(t, diffs[0].Path), 0400)
			fcAssertImage(t, filepath.Join(vm, "parent-mem-1.diff.zst"), fcBytes(t, diffs[1].Path), 0400)
		}
		return b
	}
	// A configured worker must share across single- and multi-layer pagers,
	// independently of other workers using the process default.
	f.SharedChunkCache = NewSharedChunkCache(1 << 20)
	for _, id := range []string{"parent", "child"} {
		m := parent
		if id == "child" {
			m = child
		}
		o, err := fcOpenUFFDOverlay(ctx, dir(id), m, base)
		fcMust(t, err)
		b, err := f.pinMemOverlay(ctx, t.TempDir(), o)
		o.close()
		fcMust(t, err)
		_, _, err = f.startUFFD(id, b)
		fcMust(t, err)
		data := make([]byte, page)
		fcMust(t, b.ReadAt(data, 2*page))
		if got := f.sealHotChunkHint(id); !slices.Equal(got, []uint64{0}) {
			t.Fatalf("%s: missing inherited demand: %v", id, got)
		}
		if id == "parent" {
			fcMust(t, f.closeUFFD(id))
		} else {
			fcMust(t, f.CloseUFFD())
		}
		if f.sealHotChunkHint(id) != nil {
			t.Fatalf("%s: closed handler retained hints", id)
		}
		if !bytes.Equal(data, want[2*page:3*page]) {
			t.Fatalf("%s: wrong inherited page", id)
		}
	}
	if c := f.SharedChunkCache; c.Misses() == 0 || c.Hits() == 0 || c.Bytes() > 1<<20 {
		t.Fatalf("configured cache: %d misses, %d hits, %d bytes", c.Misses(), c.Hits(), c.Bytes())
	}
	first := pin("child", child)
	if _, ok := first.(*LayeredChunkUFFDBacking); !ok {
		t.Fatalf("layered pin returned %T", first)
	}
	fcCheckChunkBatches(t, first, want)
	fcMust(t, first.Close())
	// A second branch and the direct builder must not read compressed data
	// again, even though the two VM directories own distinct cloned files.
	direct, err := fcBuildLayeredOverlayMemBacking(ctx, mem, diffs, size)
	fcMust(t, err)
	defer direct.Close()
	for _, backing := range []firecracker.UFFDBacking{pin("child", child), direct} {
		b, ok := backing.(*LayeredChunkUFFDBacking)
		if !ok {
			t.Fatalf("layered restore returned %T", backing)
		}
		fcCheckUFFDColdBaseRead(t, b, 4*page, raw[4*page:])
		buf := make([]byte, page)
		if hit, err := b.TryReadAt(buf, 2*page); !hit || err != nil || !bytes.Equal(buf, want[2*page:3*page]) {
			t.Fatalf("inherited S3-FIFO hit: hit=%t err=%v", hit, err)
		}
		fcCheckChunkBatches(t, b, want)
		if s := b.Stats(); s.SharedCacheHits < 2 || s.CompressedBytesRead != 0 || s.SharedCacheMisses != 0 {
			t.Fatalf("branch did not reuse both verified layers: %+v", s)
		}
		fcMust(t, b.Close())
	}
	single, err := fcBuildLayeredOverlayMemBacking(ctx, mem, diffs[1:], size)
	fcMust(t, err)
	defer single.Close()
	for _, backing := range []firecracker.UFFDBacking{pin("parent", parent), single} {
		b, ok := backing.(*ChunkIndexedUFFDBacking)
		if !ok {
			t.Fatalf("single-layer fast path returned %T", backing)
		}
		fcCheckUFFDColdBaseRead(t, b, 4*page, raw[4*page:])
		buf := make([]byte, page)
		fcMust(t, b.ReadAt(buf, 2*page))
		clear(buf)
		if hit, err := b.TryReadAt(buf, 2*page); !hit || err != nil || !bytes.Equal(buf, want[2*page:3*page]) {
			t.Fatalf("resident diff chunk: hit=%t err=%v", hit, err)
		}
		fcMust(t, b.Close())
	}

	t.Run("rollback", func(t *testing.T) {
		vm := t.TempDir()
		existing := filepath.Join(vm, "parent-mem-1.diff.zst")
		fcMust(t, os.WriteFile(existing, []byte("unrelated"), 0600))
		before := fcUFFDFDCount(t)
		if b, err := fcTestPinnedMemOverlay(t, dir("child"), vm, child, base); b != nil || !errors.Is(err, os.ErrExist) {
			t.Fatalf("pinned over existing ancestor: %T, %v", b, err)
		}
		if _, err := os.Stat(filepath.Join(vm, fcParentMemName)); !os.IsNotExist(err) || fcUFFDFDCount(t) != before {
			t.Fatal("partial pin leaked a file or descriptor")
		}
		fcAssertImage(t, existing, []byte("unrelated"), 0600)
	})

	t.Run("depth and retention", func(t *testing.T) {
		layer("third", "child", 3, 0x73)
		fourth := layer("fourth", "third", 3, 0x84)
		want := bytes.Clone(want)
		copy(want[3*page:], bytes.Repeat([]byte{0x84}, page))
		fcMust(t, fourth.prove(ctx, dir("fourth")))
		fcCheckChunkBatches(t, pin("fourth", fourth), want)
		out := t.TempDir()
		fcMust(t, fourth.materialize(ctx, dir("fourth"), base, fcMaterialization{memDir: out, rootfsDir: out}))
		fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)
		for _, id := range []string{"base", "parent", "child", "third", "other"} {
			fcAssertBacking(t, f, core.Instance{ID: "guest"}, "fourth", id, id != "other")
		}
		fifth := layer("fifth", "fourth", 4, 0x95)
		if o, err := fcOpenUFFDOverlay(ctx, dir("fifth"), fifth, base); err == nil || o != nil || fifth.prove(ctx, dir("fifth")) == nil {
			t.Fatal("accepted five memory diffs")
		}
	})

	for _, id := range []string{"../other", child.BaseSnapshotID} {
		bad := *child
		bad.ParentSnapshotID = id
		if bad.validate() == nil {
			t.Fatalf("accepted invalid parent %q", id)
		}
	}
	asFull := func(p *fcHibernationMetadata) {
		p.Mode, p.fcSnapshotBase = fcHibernationModeFull, fcSnapshotBase{}
		p.MemPayload.File, p.RootfsPayload.File = "mem.full.zst", "rootfs.full.zst"
	}
	full := *child
	asFull(&full)
	if full.validate() == nil {
		t.Fatal("standalone hibernation accepted a parent")
	}
	for name, mutate := range map[string]func(*fcHibernationMetadata){
		"cycle":  func(p *fcHibernationMetadata) { p.ParentSnapshotID = "child" },
		"base":   func(p *fcHibernationMetadata) { p.BaseRootfsSHA256 = strings.Repeat("a", 64) },
		"size":   func(p *fcHibernationMetadata) { p.BaseMemBytes += page; p.MemLogicalBytes += page },
		"digest": func(p *fcHibernationMetadata) { p.MemPayload.CompressedSHA256 = strings.Repeat("b", 64) },
		"full":   asFull,
	} {
		t.Run(name, func(t *testing.T) {
			p := *parent
			mutate(&p)
			fcReplaceHibernation(t, dir("parent"), &p)
			defer fcReplaceHibernation(t, dir("parent"), parent)
			if o, err := fcOpenUFFDOverlay(ctx, dir("child"), child, base); err == nil || o != nil || child.prove(ctx, dir("child")) == nil {
				t.Fatal("accepted invalid ancestor")
			}
		})
	}

	t.Run("incomplete", func(t *testing.T) {
		path := filepath.Join(dir("parent"), "complete")
		fcMust(t, os.Remove(path))
		defer func() { fcMust(t, writeSynced(path)) }()
		if o, err := fcOpenUFFDOverlay(ctx, dir("child"), child, base); err == nil || o != nil || child.prove(ctx, dir("child")) == nil {
			t.Fatal("accepted unpublished parent")
		}
	})
	t.Run("legacy layer", func(t *testing.T) {
		fcMust(t, os.Mkdir(dir("legacy"), 0700))
		path := filepath.Join(dir("legacy"), "dirty")
		fcMust(t, os.WriteFile(path, want, 0600))
		legacy := *parent
		legacy.MemPayload = fcUFFDEncodeDiff(t, mem, path, size)
		fcMust(t, writeFCJSON(filepath.Join(dir("legacy"), fcHibernationMetaName), legacy))
		fcMust(t, writeSynced(filepath.Join(dir("legacy"), "complete")))
		head := *child
		head.ParentSnapshotID = "legacy"
		if o, err := fcOpenUFFDOverlay(ctx, dir("child"), &head, base); err == nil || o != nil {
			t.Fatal("accepted legacy ancestor")
		}
		legacy.ParentSnapshotID = "parent"
		if o, err := fcOpenUFFDOverlay(ctx, dir("legacy"), &legacy, base); err == nil || o != nil {
			t.Fatal("accepted legacy head")
		}
		mixed := []LayeredDiffSource{diffs[0], {Path: filepath.Join(dir("legacy"), legacy.MemPayload.File), Payload: legacy.MemPayload}}
		for _, sources := range [][]LayeredDiffSource{nil, mixed, make([]LayeredDiffSource, fcMaxUFFDDiffLayers+1)} {
			if b, err := fcBuildLayeredOverlayMemBacking(ctx, mem, sources, size); err == nil || b != nil {
				t.Fatalf("accepted invalid stack of %d layers", len(sources))
			}
		}
	})
}

func TestFCUFFDChunkParityAndRebase(t *testing.T) {
	for _, size := range []int64{32 << 20, 256 << 20} {
		t.Run(fmt.Sprintf("%dMiB", size>>20), func(t *testing.T) {
			const page = fcSparsePageSize
			baseDir, dir, vmDir := t.TempDir(), t.TempDir(), t.TempDir()
			mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
			dirty := filepath.Join(dir, "snapshot.mem")
			fcSparseDisk(t, mem, size)
			fcSparseDisk(t, root, 4*page)
			fcSparseDisk(t, dirty, size)
			want := make([]byte, size)
			put := func(path string, off int64, data []byte) {
				fcPut(t, path, off, data)
				copy(want[off:], data)
			}
			put(mem, 0, bytes.Repeat([]byte{0x81}, 3*page))
			put(mem, 4<<20, bytes.Repeat([]byte{0xde}, 1<<20+page))
			put(mem, size-2*page, bytes.Repeat([]byte{0xa2}, page))
			base := fcTestBase(t, baseDir)
			put(dirty, page, make([]byte, 2*page))
			rng := rand.NewChaCha8([32]byte{23, 71})
			random := make([]byte, 1<<20)
			rng.Read(random)
			put(dirty, 3*page, random)
			put(dirty, 3*page+1<<20, bytes.Repeat([]byte{0x3c}, 2<<20))
			put(dirty, 4<<20, make([]byte, 1<<20+page))
			for off := int64(7 << 20); off < size; off += 3 << 20 {
				rng.Read(random[:page])
				put(dirty, off, random[:page])
			}
			put(dirty, size-page, bytes.Repeat([]byte{0x9a}, page))
			m := fcTestEncode(t, dir, fcHibernationSource{base: base, dirtyRAM: true, rootfs: root})
			diff := filepath.Join(dir, m.MemPayload.File)
			materialize := func(dir string, m *fcHibernationMetadata) {
				out := t.TempDir()
				fcMust(t, m.materialize(t.Context(), dir, base, fcMaterialization{memDir: out, rootfsDir: out, keepParent: true}))
				fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)
				fcMust(t, fcVerifyFileSHA256(t.Context(), filepath.Join(out, fcParentMemName), m.MemPayload.CompressedBytes, m.MemPayload.CompressedSHA256))
			}
			materialize(dir, m)
			created := fcWatchCreations(t, dir, vmDir)
			before := fcUFFDFDCount(t)
			open := func() firecracker.UFFDBacking {
				b, err := fcBuildOverlayMemBacking(t.Context(), mem, diff, m.MemPayload, size)
				fcMust(t, err)
				if _, ok := b.(*ChunkIndexedUFFDBacking); !ok {
					t.Fatalf("unexpected overlay backing %T", b)
				}
				return b
			}
			b := open()
			fcCheckChunkBatches(t, b, want)
			fcMust(t, b.Close())
			for _, off := range []int64{0, page, 3 * page, 3*page + 1<<20, 4 << 20, size - page} {
				fcUFFDCheckDispatch(t, open(), off, want[off:off+page], off == page || off == 4<<20)
			}
			t.Run("kernel", func(t *testing.T) {
				fcRequireKernelUFFD(t)
				h, err := firecracker.NewUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), open(), firecracker.WithUFFDPrefetchBytes(1<<20))
				fcMust(t, err)
				defer h.Close()
				fcUFFDFaultKernel(t, h, want)
				fcMust(t, h.Close())
			})
			direct := fcOpenTestChunks(t, mem, diff, m.MemPayload, size, withChunkPrefetchBudget(0))
			fcMust(t, direct.Close())
			bad := *m
			bad.MemPayload.PayloadSHA256 = strings.Repeat("0", 64)
			if b, err := fcTestPinnedMemOverlay(t, dir, vmDir, &bad, base); b != nil || err == nil {
				t.Fatal("pinned corrupt index")
			}
			if names := created(); len(names) != 0 {
				t.Fatalf("unexpected file creation before valid pin: %v", names)
			}
			if files, err := os.ReadDir(vmDir); err != nil || len(files) != 0 {
				t.Fatalf("failed pin left files: %v, %v", files, err)
			}
			pinned, err := fcTestPinnedMemOverlay(t, dir, vmDir, m, base)
			fcMust(t, err)
			if names := created(); len(names) != 1 || names[0] != fcParentMemName {
				t.Fatalf("pin created %v, want only %s", names, fcParentMemName)
			}
			if got := fcUFFDFDCount(t); got != before+2 {
				t.Fatalf("expected just the base and parent descriptors: %d -> %d", before, got)
			}
			parent := filepath.Join(vmDir, fcParentMemName)
			fcAssertImage(t, parent, fcBytes(t, diff), 0400)
			fcMust(t, os.RemoveAll(dir))
			fcCheckChunkBatches(t, pinned, want)
			fcMust(t, pinned.Close())
			if got := fcUFFDFDCount(t); got != before {
				t.Fatalf("pinned overlay FD leak: %d -> %d", before, got)
			}

			// Rebase after removing the source. New dirty zeroes beat the
			// parent, while untouched dirty zeroes still mask the template.
			next := t.TempDir()
			dirty = filepath.Join(next, "snapshot.mem")
			fcSparseDisk(t, dirty, size)
			put(dirty, 3*page, make([]byte, page))
			put(dirty, 4<<20+page, bytes.Repeat([]byte{0xcd}, page))
			put(dirty, size-2*page, make([]byte, page))
			second := fcTestEncode(t, next, fcHibernationSource{base: base, dirtyRAM: true, rootfs: root, parentMemDiffPath: parent, parent: &m.MemPayload})
			materialize(next, second)
			b, err = fcBuildOverlayMemBacking(t.Context(), mem, filepath.Join(next, second.MemPayload.File), second.MemPayload, size)
			fcMust(t, err)
			fcCheckChunkBatches(t, b, want)
			fcMust(t, b.Close())
		})
	}
}

func TestFCUFFDLegacyFCSDF1CustodyAndFileRestore(t *testing.T) {
	const page, size = fcSparsePageSize, 8 * fcSparsePageSize
	dir, baseDir, vm := t.TempDir(), t.TempDir(), t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	dirty := filepath.Join(dir, "dirty")
	for _, path := range []string{mem, root, dirty} {
		fcSparseDisk(t, path, size)
	}
	fcPut(t, mem, 0, bytes.Repeat([]byte{0x9b}, 3*page))
	fcPut(t, dirty, page, make([]byte, page))
	fcPut(t, dirty, 2*page, bytes.Repeat([]byte{0x53}, page))
	want := fcBytes(t, mem)
	copy(want[page:], fcBytes(t, dirty)[page:])
	base := fcTestBase(t, baseDir)
	m := &fcHibernationMetadata{
		Schema: fcHibernationSchema, Mode: fcHibernationModeDiff, fcSnapshotBase: base.fcSnapshotBase,
		MemLogicalBytes: size, RootfsLogicalBytes: size, StateLogicalBytes: 5,
		MemPayload: fcUFFDEncodeDiff(t, mem, dirty, size),
	}
	var err error
	m.RootfsPayload, err = encodeFCPayload(dir, "rootfs.diff.zst", func(w io.Writer, p *fcHibernationPayload) error {
		return encodeDiffFile(t.Context(), w, p, base.rootfs, base.rootfs, false)
	})
	fcMust(t, err)
	m.StatePayload, err = encodeFCPayload(dir, "snapshot.state.zst", func(w io.Writer, p *fcHibernationPayload) error {
		p.DataBytes = 5
		_, err := io.WriteString(w, "state")
		return err
	})
	fcMust(t, err)
	path := filepath.Join(dir, m.MemPayload.File)
	wire := fcBytes(t, path)
	if !bytes.HasPrefix(wire, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		t.Fatal("fixture is not a legacy zstd frame")
	}
	out := t.TempDir()
	fcMust(t, fcMaterializeRestore(t.Context(), dir, m, base, fcMaterialization{memDir: out, rootfsDir: out, keepParent: true}, firecracker.MemBackendFile))
	fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)
	fcAssertImage(t, filepath.Join(out, fcParentMemName), wire, 0600)
	b, err := fcBuildOverlayMemBacking(t.Context(), mem, path, m.MemPayload, size)
	fcMust(t, err)
	fcCheckUFFDColdBaseRead(t, b, 0, want[:page])
	fcCheckChunkBatches(t, b, want)
	fcMust(t, b.Close())
	created := fcWatchCreations(t, vm)
	b, err = fcTestPinnedMemOverlay(t, dir, vm, m, base)
	fcMust(t, err)
	if names := created(); len(names) != 2 || !slices.Contains(names, fcParentMemName) || !slices.Contains(names, "uffd.overlay") {
		t.Fatalf("legacy restore did not create the parent and decoded overlay: %v", names)
	}
	fcMust(t, os.RemoveAll(dir))
	fcMust(t, os.Remove(mem))
	fcMust(t, base.mem.Close())
	fcCheckUFFDColdBaseRead(t, b, 0, want[:page])
	fcCheckChunkBatches(t, b, want)
	fcMust(t, b.Close())
	fcAssertImage(t, filepath.Join(vm, fcParentMemName), wire, 0600)
}

func TestFCUFFDChunkTryReadAt(t *testing.T) {
	base, path, p, want := fcTestChunkWire(t)
	for _, shared := range []*SharedChunkCache{nil, NewSharedChunkCache(1 << 20)} {
		b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withChunkPrefetchBudget(0), withSharedChunkCache(shared))
		buf := make([]byte, len(want))
		if ok, err := b.TryReadAt(buf, 0); ok || err != nil || b.Stats() != (UFFDStats{}) {
			t.Fatalf("cold read not deferred: ok=%t err=%v stats=%+v", ok, err, b.Stats())
		}
		const off = 2 * fcDiffChunkSize
		if ok, err := b.TryReadAt(buf[off:3*fcDiffChunkSize], off); ok || err != nil {
			t.Fatalf("disk extent served inline: ok=%t err=%v", ok, err)
		}
		fcMust(t, b.ReadAt(buf, 0))
		if !bytes.Equal(buf, want) {
			t.Fatal("worker read did not compose the full window")
		}
		clear(buf)
		if ok, err := b.TryReadAt(buf, 0); ok || err != nil {
			t.Fatalf("raw chunk served inline: ok=%t err=%v", ok, err)
		}
		if ok, err := b.TryReadAt(buf[fcDiffChunkSize:off], fcDiffChunkSize); !ok || err != nil || !bytes.Equal(buf[fcDiffChunkSize:off], want[fcDiffChunkSize:off]) || b.Stats().FaultCount != 2 {
			t.Fatalf("resident read: ok=%t err=%v stats=%+v", ok, err, b.Stats())
		}
	}
}

type fcTestFastBase struct {
	firecracker.UFFDBacking
	reads, tries int
	fastErr      error
}

func (b *fcTestFastBase) ReadAt(dst []byte, off int64) error {
	b.reads++
	return b.UFFDBacking.ReadAt(dst, off)
}

func (b *fcTestFastBase) TryReadAt(dst []byte, off int64) (bool, error) {
	b.tries++
	if b.fastErr != nil {
		return false, b.fastErr
	}
	if b.reads == 0 {
		return false, nil
	}
	return true, b.UFFDBacking.ReadAt(dst, off)
}

func TestFCUFFDChunkTryReadAtBaseFallback(t *testing.T) {
	base, path, p, want := fcTestChunkWire(t)
	baseBacking, err := fcBuildSparseMemBacking(base)
	fcMust(t, err)
	fastBase := &fcTestFastBase{UFFDBacking: baseBacking}
	file, err := os.Open(path)
	if err != nil {
		fcMust(t, errors.Join(err, fastBase.Close()))
	}
	b, err := NewChunkIndexedUFFDBacking(fastBase, file, p, fcChunkTestSize, withChunkPrefetchBudget(0))
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, b.Close()) })

	// Cross a zero run, a base gap, a diff chunk and another base gap.
	// Warm just the diff so only the base can force a worker read.
	const off = 2 * fcDiffChunkSize
	buf := make([]byte, len(want)-off)
	fcMust(t, b.ReadAt(buf[:fcSparsePageSize], 3*fcDiffChunkSize))
	before := b.Stats()
	if ok, err := b.TryReadAt(buf, off); ok || err != nil || fastBase.reads != 0 || fastBase.tries != 1 || b.Stats() != before {
		t.Fatalf("cold base: ok=%t err=%v reads=%d tries=%d stats=%+v", ok, err, fastBase.reads, fastBase.tries, b.Stats())
	}
	fcMust(t, b.ReadAt(buf, off)) // Same full-buffer read as readWorker.
	if !bytes.Equal(buf, want[off:]) || fastBase.reads != 2 || fastBase.tries != 1 || b.Stats().FaultCount != before.FaultCount+1 {
		t.Fatalf("worker fallback: reads=%d tries=%d stats=%+v", fastBase.reads, fastBase.tries, b.Stats())
	}
	for i := range buf {
		buf[i] = 0xff
	}
	if ok, err := b.TryReadAt(buf, off); !ok || err != nil || !bytes.Equal(buf, want[off:]) ||
		fastBase.reads != 2 || fastBase.tries != 3 || b.Stats().FaultCount != before.FaultCount+2 {
		t.Fatalf("hot base: ok=%t err=%v reads=%d tries=%d stats=%+v", ok, err, fastBase.reads, fastBase.tries, b.Stats())
	}
	fastBase.fastErr = errors.New("fast base read failed")
	if ok, err := b.TryReadAt(buf, off); ok || !errors.Is(err, fastBase.fastErr) || fastBase.reads != 2 || fastBase.tries != 4 {
		t.Fatalf("base error: ok=%t err=%v reads=%d tries=%d", ok, err, fastBase.reads, fastBase.tries)
	}
}

func TestFCUFFDChunkWindows(t *testing.T) {
	const chunk, page = 64 << 10, fcSparsePageSize
	base, path, p, want := fcTestChunkWire(t)
	b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withChunkPrefetchBudget(0))
	for _, v := range [][3]int64{
		{0, page, 0}, {0, page, -1}, {-page, page, page}, {1, page, page},
		{0, page - 1, page}, {0, page + 1, page}, {fcChunkTestSize, page, page}, {0, 1 << 62, page},
	} {
		if _, _, err := b.PlanBatch(v[0], v[1], v[2]); err == nil {
			t.Fatalf("accepted invalid window %v", v)
		}
	}
	for _, off := range []int64{-1, fcChunkTestSize - page + 1, 1 << 62} {
		if err := b.ReadAt(make([]byte, page), off); err == nil {
			t.Fatalf("accepted out-of-range read at %d", off)
		}
	}
	for _, tc := range []struct {
		off, window, page, n int64
		zero                 bool
	}{
		{page, 2 * chunk, page, 2*chunk - page, false},
		{chunk, 2 * chunk, page, chunk, false},
		{2 * chunk, chunk, page, 2 * page, true},
		{2 * chunk, chunk, 4 * page, 4 * page, false},
		{0, fcChunkTestSize, 2 * chunk, 2 * chunk, false},
		{2*chunk + 3*page, chunk, page, chunk - 3*page, true},
		{3 * chunk, chunk, chunk, chunk, false},
	} {
		n, zero, err := b.PlanBatch(tc.off, tc.window, tc.page)
		if err != nil || n != tc.n || zero != tc.zero {
			t.Fatalf("plan %+v: n=%d zero=%t err=%v", tc, n, zero, err)
		}
	}
	buf := bytes.Repeat([]byte{0xff}, len(want)-3)
	fcMust(t, b.ReadAt(buf, 2))
	if !bytes.Equal(buf, want[2:len(want)-1]) {
		t.Fatal("unaligned read crossing raw, zstd, zero and base differed")
	}
	fcMust(t, b.Close())
	if err := b.ReadAt(buf, 2); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed backing read: %v", err)
	}
}

// Encode the page number in every dirty page so random reads check both
// decompression and cache key selection. The benchmark adds 50% entropy.
func fcDenseDirtyMemory(t testing.TB, size int64, entropy bool) (string, string) {
	t.Helper()
	dir := t.TempDir()
	base, dirty := filepath.Join(dir, "base"), filepath.Join(dir, "dirty")
	f, err := os.Create(base)
	fcMust(t, err)
	fcMust(t, f.Truncate(size))
	fcMust(t, f.Close())
	f, err = os.Create(dirty)
	fcMust(t, err)
	rng := rand.NewChaCha8([32]byte{42})
	block := bytes.Repeat([]byte{0x3c}, 1<<20)
	for off := int64(0); off < size; off += int64(len(block)) {
		if entropy {
			rng.Read(block[:len(block)/2])
		}
		for n := 0; n < len(block); n += fcSparsePageSize {
			binary.LittleEndian.PutUint64(block[n:], uint64(off+int64(n))/fcSparsePageSize+1)
		}
		_, err = f.Write(block)
		fcMust(t, err)
	}
	fcMust(t, f.Close())
	return base, dirty
}

func TestFCUFFDChunkCacheAndPrefetch256M(t *testing.T) {
	const size, chunk, page = 256 << 20, 64 << 10, fcSparsePageSize
	base, dirty := fcDenseDirtyMemory(t, size, false)
	p := fcTestEncodeChunks(t, base, dirty, size)
	if p.DataBytes != size || p.ExtentCount != 1 {
		t.Fatalf("not a fully dirty image: %+v", p)
	}
	path := filepath.Join(filepath.Dir(dirty), p.File)
	before, goroutines := fcUFFDFDCount(t), runtime.NumGoroutine()
	open := func(opts ...fcChunkOption) *ChunkIndexedUFFDBacking {
		return fcOpenTestChunks(t, base, path, p, size, opts...)
	}
	read := func(b *ChunkIndexedUFFDBacking, buf []byte, off int64) error {
		if err := b.ReadAt(buf, off); err != nil {
			return err
		}
		if binary.LittleEndian.Uint64(buf) != uint64(off/page+1) || buf[page-1] != 0x3c {
			return fmt.Errorf("wrong page at %d", off)
		}
		return nil
	}
	b := open()
	b.wg.Wait()
	if b.cachedBytes != 2<<20 {
		t.Fatalf("prefetch warmed %d bytes", b.cachedBytes)
	}
	buf := make([]byte, page)
	rng := rand.New(rand.NewPCG(52, 20))
	for _, i := range rng.Perm(size / chunk) {
		off := int64(i*chunk + rng.IntN(chunk/page)*page)
		fcMust(t, read(b, buf, off))
		if b.cachedBytes > 4<<20 || b.cachedBytes != len(b.cache)*chunk {
			t.Fatalf("cache after fault at %d: %d bytes, %d entries", off, b.cachedBytes, len(b.cache))
		}
	}
	fcMust(t, b.Close())
	if b.cachedBytes != 0 || len(b.cache) != 0 || b.lru.Len() != 0 {
		t.Fatal("close retained cached chunks")
	}

	// Race demand reads with prefetch (including duplicate misses) and
	// exercise cancellation immediately after startup.
	b = open()
	var wg sync.WaitGroup
	for j := range 4 {
		wg.Go(func() {
			buf := make([]byte, page)
			for i := range 96 {
				if err := read(b, buf, int64(i*chunk+j*page)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	fcMust(t, b.Close())
	for range 8 {
		fcMust(t, open().Close())
	}

	small := open(withChunkCacheMaxBytes(2*chunk), withChunkPrefetchBudget(8*chunk))
	small.wg.Wait()
	if small.cachedBytes != 2*chunk {
		t.Fatalf("prefetch exceeded the custom cache budget: %d", small.cachedBytes)
	}
	fcMust(t, read(small, buf, 0))       // promote chunk 0 over chunk 1
	fcMust(t, read(small, buf, 2*chunk)) // evict chunk 1
	noCache := open(withChunkCacheMaxBytes(page))
	fcMust(t, read(noCache, buf, 0))
	if noCache.cachedBytes != 0 {
		t.Fatal("cached a chunk larger than the cap")
	}
	// A cached spatial neighbor must still work without any file reads.
	fcMust(t, os.Chmod(path, 0600))
	fcMust(t, os.Truncate(path, 32))
	fcMust(t, read(small, buf, page))
	fcMust(t, read(small, buf, 2*chunk+page))
	if small.ReadAt(buf, chunk) == nil || noCache.ReadAt(buf, page) == nil {
		t.Fatal("evicted or uncached chunk survived a short pread")
	}
	fcMust(t, small.Close())
	fcMust(t, noCache.Close())
	if got := fcUFFDFDCount(t); got != before {
		t.Fatalf("chunk pager leaked descriptors: %d -> %d", before, got)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for runtime.NumGoroutine() > goroutines && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if got := runtime.NumGoroutine(); got > goroutines {
		t.Fatalf("chunk pager leaked goroutines: %d -> %d", goroutines, got)
	}
}

// Re-sign mutations so a stale hash cannot conceal a missing structural or
// per-chunk check. Use the original table location even for forged offsets.
func fcSealTestChunks(wire []byte, indexOff int, p *fcHibernationPayload) {
	h := sha256.New()
	h.Write(wire[:32])
	h.Write(wire[indexOff : len(wire)-88])
	sum := h.Sum(nil)
	copy(wire[len(wire)-48:], sum)
	p.PayloadSHA256 = fmt.Sprintf("%x", sum)
	p.CompressedSHA256 = digestBytes(wire)
	p.CompressedBytes = int64(len(wire))
}

func TestFCChunkMalformedIndexBothReaders(t *testing.T) {
	const chunk, page = 64 << 10, fcSparsePageSize
	base, path, good, _ := fcTestChunkWire(t)
	fcMust(t, os.Chmod(path, 0600))
	original := fcBytes(t, path)
	le := binary.LittleEndian
	footer := len(original) - 88
	index := int(le.Uint64(original[footer:]))
	zero := index + 2*32
	put32 := func(at int, n uint32) func([]byte) { return func(w []byte) { le.PutUint32(w[at:], n) } }
	put64 := func(at int, n uint64) func([]byte) { return func(w []byte) { le.PutUint64(w[at:], n) } }
	for _, tc := range []struct {
		name   string
		change func([]byte)
	}{
		{"header size", put64(8, fcChunkTestSize+page)},
		{"chunk size zero", put32(16, 0)},
		{"chunk size unaligned", put32(16, chunk+1)},
		{"chunk size too large", put32(16, 257<<10)},
		{"header flags", put32(20, 1)},
		{"reserved", put64(24, 1)},
		{"footer magic", put64(footer+80, 0)},
		{"footer flags", put64(footer+72, 1)},
		{"footer logical size", put64(footer+16, 1)},
		{"index underflow", put64(footer, 31)},
		{"index overflow", put64(footer, ^uint64(0))},
		{"chunk count overflow", put64(footer+8, 1<<63)},
		{"incorrect count", put64(footer+8, 3)},
		{"noncontiguous offset", put64(index+32+8, chunk+33)},
		{"overlapping payloads", put64(index+32+8, chunk+31)},
		{"overlapping guest ranges", put64(index+32, chunk-page)},
		{"unsorted guest ranges", put64(index+3*32, 0)},
		{"unaligned offset", put64(index+3*32, 3*chunk+1)},
		{"unaligned length", put32(index+3*32+20, page-1)},
		{"guest overflow", put64(index+3*32, ^uint64(page-1))},
		{"past guest end", put64(index+3*32, fcChunkTestSize)},
		{"empty chunk", put32(index+20, 0)},
		{"oversized chunk", put32(index+3*32+20, chunk+page)},
		{"exceeds declared chunk size", put32(16, chunk-page)},
		{"invalid kind", put32(index+24, 3)},
		{"entry flags", put32(index+24, 0x102)},
		{"short raw", put32(index+16, chunk-1)},
		{"empty zstd", put32(index+32+16, 0)},
		{"expanded zstd", put32(index+32+16, chunk)},
		{"zero run offset", put64(zero+8, 32)},
		{"zero run payload", put32(zero+16, 1)},
		{"zero run checksum", put32(zero+28, 1)},
		{"zero run oversized", put32(zero+20, 1<<30+page)},
		{"footer data bytes", put64(footer+32, uint64(good.DataBytes+page))},
		{"footer extents", put64(footer+24, 3)},
		{"wrong DataBytes", put64(footer+32, uint64(good.DataBytes+page))},
		{"wrong ExtentCount", put64(footer+24, 3)},
		{"indexSHA256", nil}, {"PayloadSHA256", nil}, {"truncated", nil},
		{"trailing bytes", nil}, {"unindexed data", nil}, {"short file", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, p := bytes.Clone(original), good
			if tc.change != nil {
				tc.change(wire)
			}
			fcSealTestChunks(wire, index, &p)
			switch tc.name {
			case "wrong DataBytes":
				p.DataBytes += page
			case "wrong ExtentCount":
				p.ExtentCount++
			case "indexSHA256":
				wire[footer+40] ^= 1
			case "PayloadSHA256":
				p.PayloadSHA256 = strings.Repeat("1", 64)
			case "truncated":
				wire = wire[:len(wire)-1]
				p.CompressedBytes--
			case "short file":
				wire = wire[:len(wire)-1]
			case "trailing bytes":
				wire = append(wire, 0)
				p.CompressedBytes++
			case "unindexed data":
				wire = append(wire[:index:index], append([]byte{0}, wire[index:]...)...)
				le.PutUint64(wire[footer+1:], uint64(index+1))
				fcSealTestChunks(wire, index+1, &p)
			}
			p.CompressedSHA256 = digestBytes(wire)
			fcMust(t, os.WriteFile(path, wire, 0600))
			before := fcUFFDFDCount(t)
			b, err := fcBuildSparseMemBacking(base)
			fcMust(t, err)
			file, err := os.Open(path)
			fcMust(t, err)
			if got, err := NewChunkIndexedUFFDBacking(b, file, p, fcChunkTestSize); err == nil || got != nil {
				t.Fatalf("UFFD accepted malformed index: %v", err)
			}
			err = decodeFCPayload(t.Context(), path, p, fcChunkTestSize, nil, func(int64, []byte) error {
				t.Fatal("applied bytes before validating the whole index")
				return nil
			})
			if err == nil {
				t.Fatal("file restore accepted malformed index")
			}
			if got := fcUFFDFDCount(t); got != before {
				t.Fatalf("failed open leaked descriptors: %d -> %d", before, got)
			}
		})
	}
}

func TestFCChunkCorruptDataBothReaders(t *testing.T) {
	const chunk = 64 << 10
	base, path, good, _ := fcTestChunkWire(t)
	fcMust(t, os.Chmod(path, 0600))
	original := fcBytes(t, path)
	index := int(binary.LittleEndian.Uint64(original[len(original)-88:]))
	for _, tc := range []struct {
		name       string
		at, faulty int
	}{
		{"raw byte", 32 + 100, 0},
		{"zstd frame", 32 + chunk, 1},
		{"zstd checksum", index + 32 + 28, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, p := bytes.Clone(original), good
			wire[tc.at] ^= 0xff
			fcSealTestChunks(wire, index, &p)
			fcMust(t, os.WriteFile(path, wire, 0600))
			b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withReadyPrefill)
			b.wg.Wait()
			if len(b.cache) != 0 || len(b.ready) != tc.faulty {
				t.Fatalf("prefetch cached corrupt bytes or read past corruption: %d entries", len(b.cache))
			}
			off := int64(tc.faulty * chunk)
			buf := bytes.Repeat([]byte{0x7a}, fcSparsePageSize)
			if b.ReadAt(buf, off) == nil || !bytes.Equal(buf, bytes.Repeat([]byte{0x7a}, len(buf))) {
				t.Fatal("foreground read returned corrupt bytes")
			}
			fcMust(t, b.Close())
			err := decodeFCPayload(t.Context(), path, p, fcChunkTestSize, nil, func(pos int64, data []byte) error {
				if pos+int64(len(data)) > off {
					t.Fatal("file restore delivered corrupt bytes")
				}
				return nil
			})
			if err == nil {
				t.Fatal("file restore ignored chunk corruption")
			}
		})
	}
}

func TestFCChunkAdjacentZeroRuns(t *testing.T) {
	const chunk, page = 64 << 10, fcSparsePageSize
	base, path, p, _ := fcTestChunkWire(t)
	wire := fcBytes(t, path)
	le := binary.LittleEndian
	index := int(le.Uint64(wire[len(wire)-88:]))
	zero := index + 2*32
	// Split a two-page zero run into two consecutive entries.
	le.PutUint32(wire[zero+20:], page)
	second := bytes.Clone(wire[zero : zero+32])
	le.PutUint64(second, 2*chunk+page)
	wire = append(wire[:zero+32:zero+32], append(second, wire[zero+32:]...)...)
	le.PutUint64(wire[len(wire)-80:], 5)
	fcSealTestChunks(wire, index, &p)
	fcMust(t, os.Chmod(path, 0600))
	fcMust(t, os.WriteFile(path, wire, 0600))
	b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withChunkPrefetchBudget(0))
	fcMust(t, os.Truncate(path, 0))
	n, allZero, err := b.PlanBatch(2*chunk, chunk, page)
	if n != 2*page || !allZero || err != nil {
		t.Fatalf("adjacent zero batch: %d %t %v", n, allZero, err)
	}
	buf := bytes.Repeat([]byte{0x88}, 2*page)
	fcMust(t, b.ReadAt(buf, 2*chunk))
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatal("zero pages leaked base data")
	}
}

func BenchmarkFCUFFDOpenOverlay128M(b *testing.B) {
	const size = 128 << 20
	basePath, dirty := fcDenseDirtyMemory(b, size, true)
	dir := filepath.Dir(dirty)
	legacy := fcUFFDEncodeDiff(b, basePath, dirty, size)
	legacyPath := filepath.Join(dir, "legacy.zst")
	fcMust(b, os.Rename(filepath.Join(dir, legacy.File), legacyPath))
	indexed := fcTestEncodeChunks(b, basePath, dirty, size)
	indexedPath := filepath.Join(dir, indexed.File)
	if legacy.DataBytes != size || indexed.DataBytes != size {
		b.Fatalf("not a 128 MiB dirty diff: %d / %d", legacy.DataBytes, indexed.DataBytes)
	}
	for _, tc := range []struct {
		name string
		p    fcHibernationPayload
		open func(firecracker.UFFDBacking) (firecracker.UFFDBacking, error)
	}{
		{"legacy_FCSDF1", legacy, func(base firecracker.UFFDBacking) (firecracker.UFFDBacking, error) {
			return fcDecodeMemOverlay(b.Context(), base, legacyPath, dir, legacy, size, nil)
		}},
		{"chunk_indexed_FCSDC1", indexed, func(base firecracker.UFFDBacking) (firecracker.UFFDBacking, error) {
			f, err := os.Open(indexedPath)
			if err != nil {
				return nil, errors.Join(err, base.Close())
			}
			return NewChunkIndexedUFFDBacking(base, f, indexed, size)
		}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				base, err := fcBuildSparseMemBacking(basePath)
				if err != nil {
					b.Fatal(err)
				}
				overlay, err := tc.open(base)
				b.StopTimer() // measure startup, not cancellation/descriptor teardown
				fcMust(b, err)
				fcMust(b, overlay.Close())
				b.StartTimer()
			}
			b.ReportMetric(float64(tc.p.CompressedBytes), "compressed_B")
		})
	}
}

func TestFCUFFDResolveMemBackend(t *testing.T) {
	for _, tc := range []struct {
		raw       string
		probe     error
		supported bool
		want      firecracker.MemBackend
		fallback  bool
	}{
		{"", unix.EPERM, false, firecracker.MemBackendFile, false},
		{"auto", unix.EPERM, true, firecracker.MemBackendFile, true},
		{"auto", unix.EACCES, true, firecracker.MemBackendFile, true},
		{"auto", unix.ENOSYS, true, firecracker.MemBackendFile, true},
		{"auto", nil, true, firecracker.MemBackendUffd, false},
		{" AUTO ", nil, false, firecracker.MemBackendFile, true},
		{"uffd", nil, true, firecracker.MemBackendUffd, false},
		{"uffd", unix.EPERM, true, "", false}, {"uffd", unix.ENOSYS, true, "", false},
		{"uffd", nil, false, "", false}, {"invalid", nil, true, "", false},
	} {
		f := &Firecracker{driver: &fcAbsentDriver{}}
		if tc.supported {
			f.driver = &fcUFFDTestDriver{}
		}
		f.uffd.envLookup = func() string { return tc.raw }
		f.uffd.probe = func() error { return tc.probe }
		for range 2 {
			got, err := f.resolveMemBackend()
			if got != tc.want || (err != nil) != (tc.want == "") || f.uffd.fallbackLogged.Load() != tc.fallback {
				t.Errorf("%q probe=%v, supported=%t: got %q %v", tc.raw, tc.probe, tc.supported, got, err)
			}
		}
		if f.UsesUFFDMemoryBackend() != (tc.want == firecracker.MemBackendUffd) {
			t.Errorf("%q probe=%v, supported=%t: wrong UFFD admission capability", tc.raw, tc.probe, tc.supported)
		}
	}
}

type fcUFFDFence struct {
	id   string
	slot int
	run  firecracker.RunIdentity
}

// Exercise page faults and failure cleanup without a jailed VMM.
type fcUFFDTestDriver struct {
	fcAbsentDriver
	t           *testing.T
	f           *Firecracker
	h           *firecracker.UFFDHandler
	input       fcSnapshot
	preSpawn    bool
	failure     error
	killErr     error
	guardErr    error
	killCalls   int
	slotKills   int
	status      func(context.Context, string) (firecracker.Status, error)
	fenced      chan fcUFFDFence
	noHandshake func()
	peer        int
	kernelImage []byte
	calls       int
}

func (d *fcUFFDTestDriver) RestoreWithUFFD(_ context.Context, id string, s fcSnapshot, disk string, n fcNetwork, _ RuntimeCPUPlacement, sock string) (fcRun, error) {
	t := d.t
	d.calls++
	d.h, d.input = d.f.uffdHandler(id), s
	if d.h == nil || sock != filepath.Join(d.f.vmDir(id), "uffd.sock") || d.h.SocketPath() != sock || disk != filepath.Join(d.f.vmDir(id), "rootfs.ext4") || n.TapName != "tap0" {
		t.Fatalf("bad UFFD restore arguments: %s %s %+v", sock, disk, n)
	}
	st, err := os.Lstat(sock)
	fcMust(t, err)
	if st.Mode() != os.ModeSocket|0600 {
		t.Fatalf("non-private UFFD socket: %v", st.Mode())
	}
	if _, err = os.Stat(s.State); err != nil {
		t.Fatal(err)
	}
	if d.preSpawn {
		return fcRun{}, d.failure
	}
	if d.noHandshake != nil {
		d.noHandshake()
	} else if d.kernelImage != nil {
		fcUFFDFaultKernel(t, d.h, d.kernelImage)
	} else {
		d.peer = fcUFFDPair(t, d.h, d.f.validatedTemplate.SnapshotMemBytes)
	}
	counters, err := readProcessCounters(uint32(os.Getpid()))
	return fcRun{PID: os.Getpid(), StartTicks: counters.start}, errors.Join(err, d.failure)
}

func (d *fcUFFDTestDriver) State(context.Context, string) (string, error) { return "Running", nil }
func (d *fcUFFDTestDriver) Kill(ctx context.Context, id string) error {
	d.killCalls++
	if d.killErr != nil {
		return d.killErr
	}
	if d.peer >= 0 {
		fcMust(d.t, unix.Close(d.peer))
		d.peer = -1
	}
	return d.fcAbsentDriver.Kill(ctx, id)
}

func (d *fcUFFDTestDriver) KillSlot(ctx context.Context, id string, _ int) error {
	d.slotKills++
	return d.Kill(ctx, id)
}

func (d *fcUFFDTestDriver) KillUFFDRun(_ context.Context, id string, slot int, run firecracker.RunIdentity) error {
	d.fenced <- fcUFFDFence{id, slot, run}
	return d.guardErr
}

func (d *fcUFFDTestDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	if d.status != nil {
		return d.status(ctx, id)
	}
	return firecracker.Status{}, nil
}

func (d *fcUFFDTestDriver) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return nil, nil
}

func fcUseUFFDTestDriver(t *testing.T, f *Firecracker) *fcUFFDTestDriver {
	t.Helper()
	d := &fcUFFDTestDriver{t: t, f: f, peer: -1, fenced: make(chan fcUFFDFence, 1)}
	f.driver = d
	f.uffd.envLookup = func() string { return "uffd" }
	f.uffd.probe = func() error { return nil }
	f.uffd.uffdOpts = []firecracker.UFFDOption{firecracker.WithUFFDPrefetchBytes(fcSparsePageSize)}
	t.Cleanup(func() {
		_ = f.CloseUFFD()
		if d.peer >= 0 {
			unix.Close(d.peer)
		}
	})
	return d
}

func fcAssertUnprovenBirth(t *testing.T, f *Firecracker, i core.Instance, err error) {
	t.Helper()
	var startup *StartupError
	if !errors.As(err, &startup) || !startup.NativeStarted() || !startup.IndeterminateCustody() || startup.CleanupComplete() {
		t.Fatalf("unproven birth lost its startup disposition: %v", err)
	}
	if st := f.w.resources.Status(); !f.w.resources.NativeCustodyUnknown(i.ID) ||
		st.CommittedMemoryBytes != int64(i.MemoryMB)<<20 || st.CommittedDiskBytes == 0 {
		t.Fatalf("unproven birth lost its resource fence: %+v", st)
	}
	if err := f.Remove(t.Context(), i); !IsIndeterminateCustody(err) {
		t.Fatalf("explicit rollback bypassed the birth fence: %v", err)
	}
	for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID)} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("unproven birth lost %s: %v", path, err)
		}
	}
}

func TestFCUFFDStartAndRemove(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "")
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	d := fcUseUFFDTestDriver(t, f)
	before, goroutines := fcUFFDFDCount(t), runtime.NumGoroutine()
	for _, failure := range []error{nil, errors.New("restore refused")} {
		d.preSpawn, d.failure = failure != nil, failure
		calls := d.calls
		_, err := f.Provision(t.Context(), i, core.Storage{})
		if d.calls != calls+1 || d.h == nil {
			t.Fatalf("UFFD restore not dispatched once: %v", err)
		}
		if failure != nil {
			var startup *StartupError
			if !errors.Is(err, failure) || !errors.As(err, &startup) || !startup.CleanupComplete() {
				t.Fatalf("failed restore cleanup: %v", err)
			}
		} else {
			fcMust(t, err)
			if d.h != f.uffdHandler(i.ID) || d.input.Mem != filepath.Join(f.template, "snapshot.mem") {
				t.Fatal("wrong sparse restore or handler not retained")
			}
			fcMust(t, f.Remove(t.Context(), i))
		}
		if f.uffdHandler(i.ID) != nil {
			t.Fatal("UFFD registration retained")
		}
		if _, err = os.Lstat(d.h.SocketPath()); !os.IsNotExist(err) {
			t.Fatalf("UFFD socket retained: %v", err)
		}
		if _, err = os.Lstat(f.vmDir(i.ID)); !os.IsNotExist(err) {
			t.Fatalf("VM directory retained: %v", err)
		}
		fcMust(t, d.h.Close())
		if got := fcUFFDFDCount(t); got > before {
			t.Fatalf("fd leak: %d -> %d", before, got)
		}
		deadline := time.Now().Add(500 * time.Millisecond)
		for runtime.NumGoroutine() > goroutines && time.Now().Before(deadline) {
			runtime.Gosched()
		}
		if runtime.NumGoroutine() > goroutines {
			t.Fatal("worker leaked goroutines")
		}
		select {
		case got := <-d.fenced:
			t.Fatalf("normal teardown triggered fatal termination: %+v", got)
		default:
		}
	}
}

func TestFCUFFDRecoveryFencesOnlyOrphans(t *testing.T) {
	home := t.TempDir()
	logPath := filepath.Join(home, "kill.log")
	t.Setenv("PATH", home)
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("FC_KILL_LOG", logPath)
	t.Setenv("FC_FAIL_KILL", "")
	fcMust(t, os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
shift 2
case "$1" in
list) printf '%s' "$FC_LIST";;
status) printf '%s' "$FC_STATUS";;
kill) printf '%s\n' "$*" >> "$FC_KILL_LOG"; [ -z "$FC_FAIL_KILL" ];;
*) exit 1;;
esac
`), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, driver: fcDriverAdapter{&firecracker.Driver{Root: home, Helper: "/helper"}}}
	defer f.CloseUFFD()
	self, _, err := firecracker.ProcessIdentity(os.Getpid())
	fcMust(t, err)
	path := filepath.Join(home, "base.mem")
	fcSparseDisk(t, path, fcSparsePageSize)
	b, err := fcBuildSparseMemBacking(path)
	fcMust(t, err)
	h, _, err := f.startUFFD("local", b)
	fcMust(t, err)
	peer := fcUFFDPair(t, h, b.Size())
	defer unix.Close(peer)
	fcMust(t, h.WatchProcess(self))
	// Even an apparent match of the pager PID is not a local handler.
	orphan := firecracker.ListEntry{ID: "orphan", Alive: true, UFFD: true, Slot: 1, Run: firecracker.RunIdentity{PID: 101, StartTicks: 202}, Pager: self}
	entries := []firecracker.ListEntry{
		orphan,
		{ID: "file", Alive: true, Slot: 2},
		{ID: "local", Alive: true, UFFD: true, Slot: 3, Run: self, Pager: self},
		{ID: "dead", UFFD: true, Slot: 4},
	}
	data, err := json.Marshal(entries)
	fcMust(t, err)
	t.Setenv("FC_LIST", string(data))
	ids, err := f.RunningIDs(t.Context())
	fcMust(t, err)
	if len(ids) != 2 || !ids["file"] || !ids["local"] {
		t.Fatalf("wrong recovery inventory: %v", ids)
	}
	status := func(e firecracker.ListEntry) (bool, error) {
		data, err := json.Marshal(e)
		fcMust(t, err)
		t.Setenv("FC_STATUS", string(data))
		return f.IsRunning(t.Context(), core.Instance{ID: e.ID})
	}
	for _, e := range entries {
		e.Pager = firecracker.RunIdentity{} // sudo mode
		alive, err := status(e)
		fcMust(t, err)
		if alive != ids[e.ID] {
			t.Fatalf("status and inventory disagree for %s", e.ID)
		}
	}
	const want = "kill --id orphan --slot 1 --pid 101 --start-ticks 202\n"
	if got := string(fcBytes(t, logPath)); got != want+want {
		t.Fatalf("unexpected recovery kills: %q", got)
	}
	stale := entries[2]
	stale.Pager.StartTicks++
	if alive, err := status(stale); err != nil || alive {
		t.Fatalf("accepted mismatched pager identity: %t, %v", alive, err)
	}
	t.Setenv("FC_FAIL_KILL", "1")
	if alive, err := status(orphan); err == nil || alive {
		t.Fatalf("failed fence was not surfaced: %t, %v", alive, err)
	}
	if ids, err := f.RunningIDs(t.Context()); err == nil || ids["orphan"] {
		t.Fatalf("inventory hid fence failure: %v, %v", ids, err)
	}
}

func TestFCUFFDFailedRemoveKeepsPager(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	d := fcUseUFFDTestDriver(t, f)
	_, err := f.Provision(t.Context(), i, core.Storage{})
	fcMust(t, err)
	d.killErr = errors.New("kill failed")
	if err := f.Remove(t.Context(), i); !errors.Is(err, d.killErr) {
		t.Fatalf("lost kill failure: %v", err)
	}
	if f.uffdHandler(i.ID) != d.h {
		t.Fatal("failed kill discarded handler")
	}
	select {
	case <-d.h.Done():
		t.Fatalf("failed kill stopped pager: %v", d.h.Err())
	default:
	}
	d.killErr = nil
	fcMust(t, f.Remove(t.Context(), i))
}

func TestFCUFFDFailedRollbackStillSupervisesPager(t *testing.T) {
	for _, cause := range []error{errors.New("lost boot ack"), context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			f, _, i := fcCycleFixture(t)
			fcMust(t, f.Remove(t.Context(), i))
			d := fcUseUFFDTestDriver(t, f)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if cause == context.Canceled {
				d.noHandshake = cancel
			} else {
				d.failure = cause
			}
			_, err := f.Provision(ctx, i, core.Storage{})
			if !errors.Is(err, cause) || f.uffdHandler(i.ID) != d.h {
				t.Fatalf("restore did not retain the unconfirmed run: %v", err)
			}
			fcAssertUnprovenBirth(t, f, i, err)
			if d.killCalls != 0 || d.slotKills != 0 {
				t.Fatal("unproven run received an unguarded kill")
			}
			run, _, err := firecracker.ProcessIdentity(os.Getpid())
			fcMust(t, err)
			other := run
			other.StartTicks++
			if !d.h.ActiveFor(run) || d.h.ActiveFor(other) {
				t.Fatal("pager is not watching the dispatched VMM")
			}
			if d.peer < 0 {
				d.peer = fcUFFDPair(t, d.h, f.validatedTemplate.SnapshotMemBytes)
			}
			var msg [32]byte
			msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
			binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
			_, err = unix.Write(d.peer, msg[:]) // socketpair rejects the paging ioctl
			fcMust(t, err)
			select {
			case got := <-d.fenced:
				if got != (fcUFFDFence{i.ID, f.netByID[i.ID], run}) || d.h.Err() == nil {
					t.Fatalf("wrong fatal pager fence: %+v, %v", got, d.h.Err())
				}
			case <-time.After(3 * time.Second):
				t.Fatal("failed pager left the dispatched VMM running")
			}
		})
	}
}

func TestFCUFFDStartupFailuresRequireBirthProof(t *testing.T) {
	for _, fault := range []string{"watch", "inactive", "handshake timeout", "timeout with guarded kill", "canceled with dead birth", "canceled with different birth"} {
		t.Run(fault, func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			f, _, i := fcCycleFixture(t)
			fcMust(t, f.Remove(t.Context(), i))
			d := fcUseUFFDTestDriver(t, f)
			run, _, err := firecracker.ProcessIdentity(os.Getpid())
			fcMust(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := ""
			switch fault {
			case "watch":
				d.noHandshake = func() { fcMust(t, d.h.WatchProcess(run)) }
				want = "watch UFFD VMM: invalid or duplicate"
			case "inactive":
				d.noHandshake = func() { fcMust(t, d.h.Close()) }
				want = "UFFD stopped during restore"
			case "handshake timeout", "timeout with guarded kill":
				f.uffd.uffdOpts = []firecracker.UFFDOption{firecracker.WithUFFDHandshakeTimeout(100 * time.Millisecond)}
				d.noHandshake = func() {}
				if fault == "handshake timeout" {
					d.guardErr = errors.New("guarded kill refused")
				}
			default:
				d.noHandshake = cancel
				d.status = func(proofCtx context.Context, id string) (firecracker.Status, error) {
					if proofCtx.Err() != nil || id != i.ID {
						t.Fatalf("proof used a canceled context or wrong ID: %q, %v", id, proofCtx.Err())
					}
					if _, ok := proofCtx.Deadline(); !ok {
						t.Fatal("custody proof has no deadline")
					}
					return firecracker.Status{Slot: f.netByID[id], Run: run}, nil
				}
				if fault == "canceled with different birth" {
					run.StartTicks++
				}
			}
			_, err = f.Provision(ctx, i, core.Storage{})
			switch fault {
			case "canceled with dead birth", "timeout with guarded kill":
				cause := context.Canceled
				if fault == "timeout with guarded kill" {
					cause = os.ErrDeadlineExceeded
					if len(d.fenced) != 1 {
						t.Fatal("missing guarded kill for failed pager")
					}
				}
				var startup *StartupError
				if !errors.Is(err, cause) || !errors.As(err, &startup) || !startup.CleanupComplete() ||
					startup.IndeterminateCustody() || f.w.resources.NativeCustodyUnknown(i.ID) || d.slotKills != 1 {
					t.Fatalf("exact dead birth did not authorize rollback: %v", err)
				}
				if f.uffdHandler(i.ID) != nil {
					t.Fatal("rollback retained the pager")
				}
				return
			case "canceled with different birth":
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("lost startup cancellation: %v", err)
				}
			case "handshake timeout":
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("lost handshake timeout: %v", err)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("lost %s failure: %v", fault, err)
				}
			}
			fcAssertUnprovenBirth(t, f, i, err)
			if d.killCalls != 0 || d.slotKills != 0 {
				t.Fatal("unproven run received an unguarded kill")
			}
		})
	}
}

func TestFCUFFDPostHandshakeKillFailureFencesRewind(t *testing.T) {
	for _, stage := range []string{"before-thaw", "resident"} {
		t.Run(stage, func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			f, source, i, snap, network := fcRewindFixture(t, false)
			d := fcUseUFFDTestDriver(t, f)
			f.driver = struct {
				*fcUFFDTestDriver
				fcRewindStopper
			}{d, source}
			d.guardErr = errors.New("guarded kill refused")
			n := f.w.resources
			n.cfg.MemoryPolicy, n.cfg.StartupMemoryPercent = MeasuredHeadroom, 25
			declared := int64(i.MemoryMB) << 20
			run, _, err := firecracker.ProcessIdentity(os.Getpid())
			fcMust(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			failPager := func(wantCharge int64) {
				t.Helper()
				if !d.input.Rewind || !d.h.ActiveFor(run) || n.Status().CommittedMemoryBytes != wantCharge {
					t.Fatalf("expected a registered rewind pager with charge %d: %+v", wantCharge, n.Status())
				}
				var msg [32]byte
				msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
				binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
				_, err := unix.Write(d.peer, msg[:]) // The socketpair rejects the real paging ioctl.
				fcMust(t, err)
				select {
				case got := <-d.fenced:
					if got != (fcUFFDFence{i.ID, network.Index, run}) || d.h.Err() == nil {
						t.Fatalf("wrong post-handshake fence: %+v, %v", got, d.h.Err())
					}
				case <-time.After(3 * time.Second):
					t.Fatal("failed pager did not attempt a guarded kill")
				}
			}
			if stage == "before-thaw" {
				f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != "/health" {
						t.Fatalf("unexpected guest request before thaw: %s", r.URL.Path)
					}
					failPager(declared / 4)
					cancel()
					return nil, context.Canceled
				})
				err = f.RestoreStepInPlace(ctx, i, core.Storage{}, snap)
				fcAssertUnprovenBirth(t, f, i, err)
			} else {
				fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, snap))
				failPager(0)
				if err := f.Remove(ctx, i); !IsIndeterminateCustody(err) {
					t.Fatalf("resident rollback bypassed the pager fence: %v", err)
				}
			}
			var charge int64
			var phase, reason string
			fcMust(t, n.db.QueryRow("SELECT charged,phase,reason FROM resident WHERE sid=?", i.ID).Scan(&charge, &phase, &reason))
			if !n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != declared || charge != declared ||
				phase != "unknown" || reason != startupCustodyUnknownReason || d.slotKills != 0 || d.killCalls != 0 {
				t.Fatalf("unsafe pager cleanup: status=%+v row=%d/%s/%s slotKills=%d kills=%d", n.Status(), charge, phase, reason, d.slotKills, d.killCalls)
			}
		})
	}
}

type fcUFFDReadError struct{ firecracker.UFFDBacking }

func (fcUFFDReadError) ReadAt([]byte, int64) error { return unix.EIO }

func TestFCUFFDSupervisor(t *testing.T) {
	for _, failure := range []bool{true, false} {
		t.Run(map[bool]string{true: "read-error", false: "vmm-exit"}[failure], func(t *testing.T) {
			f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir(), OperationTimeoutSeconds: 2}}}
			d := fcUseUFFDTestDriver(t, f)
			cmd := exec.Command("cat")
			stdin, err := cmd.StdinPipe()
			fcMust(t, err)
			fcMust(t, cmd.Start())
			defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
			run, _, err := firecracker.ProcessIdentity(cmd.Process.Pid)
			fcMust(t, err)
			path := filepath.Join(t.TempDir(), "snapshot.mem")
			fcMust(t, os.WriteFile(path, bytes.Repeat([]byte{7}, fcSparsePageSize), 0600))
			b, err := fcBuildSparseMemBacking(path)
			fcMust(t, err)
			h, _, err := f.startUFFD("vm", fcUFFDReadError{b})
			fcMust(t, err)
			peer := fcUFFDPair(t, h, b.Size())
			defer unix.Close(peer)
			fcMust(t, h.WatchProcess(run))
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.superviseUFFD(d, "vm", 7, run, h)
			}()
			if failure {
				var msg [32]byte
				msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
				binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
				_, err = unix.Write(peer, msg[:])
				fcMust(t, err)
			} else {
				fcMust(t, stdin.Close())
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("supervisor did not exit")
			}
			if f.uffdHandler("vm") != nil {
				t.Fatal("supervisor retained dead handler")
			}
			if failure {
				if !errors.Is(h.Err(), unix.EIO) {
					t.Fatalf("lost backing error: %v", h.Err())
				}
				select {
				case got := <-d.fenced:
					if got != (fcUFFDFence{"vm", 7, run}) {
						t.Fatalf("fenced wrong run: %+v", got)
					}
				default:
					t.Fatal("failed pager left VMM running")
				}
			} else if h.Err() != nil || len(d.fenced) != 0 {
				t.Fatalf("normal VMM exit treated as pager failure: %v", h.Err())
			}
		})
	}
}

func TestFCWaitUFFDFenceWaitsBeforeFencingChannelAllocated(t *testing.T) {
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir(), OperationTimeoutSeconds: 2}}}
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	fcMust(t, os.WriteFile(path, bytes.Repeat([]byte{7}, fcSparsePageSize), 0600))
	b, err := fcBuildSparseMemBacking(path)
	fcMust(t, err)
	h, _, err := f.startUFFD("vm-race", fcUFFDReadError{b})
	fcMust(t, err)
	peer := fcUFFDPair(t, h, b.Size())
	defer unix.Close(peer)
	supervised := make(chan struct{})
	f.uffd.mu.Lock()
	reg := f.uffd.handlers["vm-race"]
	reg.supervised = supervised
	f.uffd.handlers["vm-race"] = reg
	f.uffd.mu.Unlock()
	// Trigger pager failure without starting superviseUFFD yet so reg.fencing is still nil.
	var msg [32]byte
	msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
	_, err = unix.Write(peer, msg[:])
	fcMust(t, err)
	select {
	case <-h.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("pager did not exit on read error")
	}
	if h.Err() == nil {
		t.Fatal("expected pager error")
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- f.waitUFFDFence(t.Context(), "vm-race") }()
	select {
	case err := <-waitDone:
		t.Fatalf("waitUFFDFence returned before supervisor finished fencing: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(supervised)
	select {
	case err := <-waitDone:
		fcMust(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("waitUFFDFence did not unblock after supervisor finished")
	}
}

func TestFCUFFDCompactRestoreDoesNotMaterializeRAM(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "")
	f, cycle, i := fcCycleFixture(t)
	cycle.setPage(0, 0)
	cycle.setPage(3, 0x74)
	want := bytes.Clone(cycle.ram)
	disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
	fcPut(t, disk, 3<<20, []byte("keep disk diff"))
	wantDisk := fcBytes(t, disk)
	s, resume := fcHibernate(t, f, i, "uffd-diff")
	source := filepath.Join(f.Config().Home, "snapshots", s.ID)
	m, err := readFCHibernation(source)
	fcMust(t, err)
	wire := fcBytes(t, filepath.Join(source, m.MemPayload.File))
	if m.Mode != fcHibernationModeDiff || m.MemPayload.DataBytes == 0 || !bytes.HasPrefix(wire, []byte(fcChunkStreamMagic)) {
		t.Fatal("expected a nonempty FCSDC1 capture")
	}
	d := fcUseUFFDTestDriver(t, f)
	if err := firecracker.ProbeUserfaultFD(); err == nil {
		d.kernelImage = want
	}
	fcMust(t, f.RestoreSuspended(t.Context(), i, core.Storage{}, s, resume))
	status := f.w.resources.Status()
	wantBytes := SandboxDiskDemand(i.DiskSizeMB) + m.StateLogicalBytes + m.MemPayload.CompressedBytes
	if status.CommittedMemoryBytes != int64(i.MemoryMB)<<20 || status.CommittedDiskBytes != wantBytes || status.CommittedDiskInodes != f.w.resources.SandboxHostInodeDemand()+3 {
		t.Fatalf("incorrect FCSDC1 admission: %+v", status)
	}
	if _, err := os.Lstat(filepath.Join(f.materializedSnapshotDir(i.ID), "snapshot.mem")); !os.IsNotExist(err) || d.input.Mem != "" {
		t.Fatalf("unexpected RAM file: input=%q, stat=%v", d.input.Mem, err)
	}
	fcAssertImage(t, d.input.State, []byte("captured state"), firecracker.RestoreInputMode)
	fcAssertImage(t, disk, wantDisk, 0600)
	fcAssertImage(t, filepath.Join(f.vmDir(i.ID), fcParentMemName), wire, 0400)
	origin, err := f.readVMOrigin(i.ID)
	fcMust(t, err)
	if !origin.DetachedBacking || origin.ParentMemPayload == nil || *origin.ParentMemPayload != m.MemPayload || origin.BaseSnapshotID != m.BaseSnapshotID {
		t.Fatalf("missing diff custody: %+v", origin)
	}
	fcMust(t, f.RemoveSnapshot(t.Context(), s))
	fcMust(t, f.Remove(t.Context(), i))
	if d.kernelImage != nil {
		if stats := d.h.Stats(); stats.PagesCopied != 1 || stats.PagesZeroed != uint64(len(want)/fcSparsePageSize-1) || stats.Errors != 0 {
			t.Fatalf("wrong compact page-in stats: %+v", stats)
		}
	}
}

func TestFCCompactRestoreDiskQuota(t *testing.T) {
	for _, tc := range []struct {
		name, mode            string
		uffd, legacy, layered bool
		inodes                int64
	}{
		{"file/diff", fcHibernationModeDiff, false, false, false, 4},
		{"file/full", fcHibernationModeFull, false, false, false, 3},
		{"uffd/diff/FCSDC1", fcHibernationModeDiff, true, false, false, 3},
		{"uffd/diff/layered", fcHibernationModeDiff, true, false, true, 4},
		{"uffd/diff/FCSDF1", fcHibernationModeDiff, true, true, false, 4},
		{"uffd/full", fcHibernationModeFull, true, false, false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			f, cycle, i := fcCycleFixture(t)
			cycle.setPage(3, 0x74)
			wantRAM := cycle.ram
			if tc.mode == fcHibernationModeFull {
				fcMust(t, os.Rename(f.template, f.template+".offline"))
			}
			snap, _ := fcHibernate(t, f, i, "quota")
			source := filepath.Join(f.Config().Home, "snapshots", snap.ID)
			m, err := readFCHibernation(source)
			fcMust(t, err)
			if m == nil || m.Mode != tc.mode {
				t.Fatalf("expected %s capture, got %+v", tc.mode, m)
			}
			if tc.legacy {
				// Re-encode the same guest RAM with the pre-FCSDC1 writer.
				raw := filepath.Join(source, "snapshot.mem")
				fcMust(t, os.WriteFile(raw, wantRAM, 0600))
				fcMust(t, os.Remove(filepath.Join(source, m.MemPayload.File)))
				m.MemPayload = fcUFFDEncodeDiff(t, filepath.Join(f.template, "snapshot.mem"), raw, m.MemLogicalBytes)
				fcMust(t, os.Remove(raw))
				fcReplaceHibernation(t, source, m)
			}
			var ancestorBytes int64
			if tc.layered {
				m.ParentSnapshotID = "quota-parent"
				dir := filepath.Join(filepath.Dir(source), m.ParentSnapshotID)
				fcMust(t, os.Mkdir(dir, 0700))
				raw := filepath.Join(dir, "snapshot.mem")
				fcSparseDisk(t, raw, m.MemLogicalBytes)
				fcPut(t, raw, fcSparsePageSize, []byte("inherited"))
				p := fcTestEncode(t, dir, fcHibernationSource{base: fcTestBase(t, f.template), rootfs: filepath.Join(f.template, "rootfs.ext4"), dirtyRAM: true})
				ancestorBytes = p.MemPayload.CompressedBytes
				fcReplaceHibernation(t, source, m)
				evidence, archive := fcExport(t, f, snap)
				if _, ok, err := f.DiffBaseSnapshotID(t.Context(), snap, evidence); err != nil || ok {
					t.Fatalf("layered head offered as a standalone diff: %t, %v", ok, err)
				}
				if err := f.ExportDiffCheckpoint(t.Context(), snap, evidence, archive+"-diff"); err == nil {
					t.Fatal("exported a layered head without its parent")
				}
			}
			if tc.mode == fcHibernationModeDiff && (m.MemPayload.DataBytes == 0 || m.MemPayload.DataBytes >= m.MemLogicalBytes) {
				t.Fatalf("expected a partial memory diff, got %+v", m.MemPayload)
			}
			i.ID, i.AccessToken = "clone", strings.Repeat("b", 64)
			setFailures := func(boot, kill error) { cycle.restoreErr, cycle.killErr = boot, kill }
			if tc.uffd {
				d := fcUseUFFDTestDriver(t, f)
				setFailures = func(boot, kill error) { d.preSpawn, d.failure, d.killErr = boot != nil, boot, kill }
			}

			cfg := testDiskConfig(f.Config().Home)
			cfg.MaxSandboxDiskBytes = SandboxDiskDemand(i.DiskSizeMB)
			cfg.InodePool = cfg.PerSandboxHostInodes + tc.inodes
			cfg.PoolBytes = cfg.MaxSandboxDiskBytes + m.StateLogicalBytes
			wantMem := !tc.uffd || tc.mode == fcHibernationModeFull
			if wantMem {
				cfg.PoolBytes += m.MemLogicalBytes
			} else if tc.legacy {
				cfg.PoolBytes += m.MemPayload.DataBytes
			}
			if tc.mode == fcHibernationModeDiff {
				cfg.PoolBytes += m.MemPayload.CompressedBytes + ancestorBytes
			}
			// A persisted pool cannot shrink. Give each admission boundary its
			// own ledger, then reopen the exact-fit ledger to exercise recovery.
			open := func(state string, policy *DiskQuotaConfig) {
				t.Helper()
				fcMust(t, f.w.resources.Close())
				f.w.resources, _ = openDiskNumeric(t, filepath.Join(state, "resources"), policy, testDiskFrame(), Guaranteed)
			}
			mat := f.materializedSnapshotDir(i.ID)
			for _, short := range []struct{ bytes, inodes int64 }{{1, 0}, {0, 1}} {
				tight := *cfg
				tight.PoolBytes -= short.bytes
				tight.InodePool -= short.inodes
				open(t.TempDir(), &tight)
				_, err := f.Restore(t.Context(), i, core.Storage{}, snap)
				var startup *StartupError
				if !errors.Is(err, ErrResourceUnavailable) || !errors.As(err, &startup) || startup.NativeStarted() || !startup.CleanupComplete() {
					t.Fatalf("short %+v: expected pre-native refusal, got %v", short, err)
				}
				for _, path := range []string{f.netPath(i.ID), f.vmDir(i.ID), mat} {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatalf("short %+v: unexpected restore artifact %s: %v", short, path, err)
					}
				}
				if st := f.w.resources.Status(); st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 {
					t.Fatalf("refused restore retained quota: %+v", st)
				}
			}

			state := t.TempDir()
			open(state, cfg)
			f.auditAttach = func(context.Context, string, string, int, firecracker.NetworkReceipt) error {
				if st := f.w.resources.Status(); st.PendingDiskBytes != cfg.PoolBytes || st.PendingDiskInodes != cfg.InodePool {
					t.Errorf("incomplete reservation at network setup: %+v", st)
				}
				return nil
			}
			assertHeld := func(phase string) {
				t.Helper()
				var got string
				var bytes, inodes int64
				fcMust(t, f.w.resources.db.QueryRow("SELECT phase,disk_bytes,disk_inodes FROM disk_resident WHERE sid=?", i.ID).Scan(&got, &bytes, &inodes))
				if got != phase || bytes != cfg.PoolBytes || inodes != cfg.InodePool {
					t.Fatalf("disk custody = %s %d/%d, want %s %d/%d", got, bytes, inodes, phase, cfg.PoolBytes, cfg.InodePool)
				}
				if st := f.w.resources.Status(); st.CommittedDiskBytes != bytes || st.CommittedDiskInodes != inodes || st.PendingDiskBytes != 0 || st.PendingDiskInodes != 0 {
					t.Fatalf("%s reservation not retained: %+v", phase, st)
				}
			}
			for _, phase := range []string{"unknown", "resident"} {
				boot, kill := errors.New("boot failed"), errors.New("rollback failed")
				if phase == "unknown" {
					setFailures(boot, kill)
				}
				_, err := f.Restore(t.Context(), i, core.Storage{}, snap)
				setFailures(nil, nil)
				if phase == "unknown" {
					var startup *StartupError
					if !errors.Is(err, boot) || !errors.Is(err, kill) || !errors.As(err, &startup) || startup.CleanupComplete() {
						t.Fatalf("expected failed boot and rollback, got %v", err)
					}
				} else {
					fcMust(t, err)
				}
				fcAssertImage(t, filepath.Join(mat, "snapshot.state"), []byte("captured state"), firecracker.RestoreInputMode)
				mem := filepath.Join(mat, "snapshot.mem")
				if wantMem {
					fcAssertImage(t, mem, wantRAM, firecracker.RestoreInputMode)
				} else if _, err := os.Lstat(mem); !os.IsNotExist(err) {
					t.Fatalf("unexpected snapshot.mem in %s custody: %v", phase, err)
				}
				parent := filepath.Join(f.vmDir(i.ID), fcParentMemName)
				if tc.mode == fcHibernationModeDiff {
					fcMust(t, fcVerifyFileSHA256(t.Context(), parent, m.MemPayload.CompressedBytes, m.MemPayload.CompressedSHA256))
					if tc.layered {
						origin, err := f.readVMOrigin(i.ID)
						fcMust(t, err)
						if !origin.DirtyBitmapReset {
							t.Fatal("next capture would omit inherited pages")
						}
					}
				} else if _, err := os.Lstat(parent); !os.IsNotExist(err) {
					t.Fatalf("unexpected retained parent in %s custody: %v", phase, err)
				}
				assertHeld(phase)
				open(state, cfg)
				assertHeld(phase)
				fcMust(t, f.Remove(t.Context(), i))
				fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
				if st := f.w.resources.Status(); st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 {
					t.Fatalf("removal did not release %s reservation: %+v", phase, st)
				}
			}
		})
	}
}

func TestFCUFFDUnsupportedDriverAndProbe(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "")
	f, d, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	f.uffd.probe = func() error { return nil }
	for _, raw := range []string{"invalid", " UFFD "} {
		t.Setenv(firecracker.MemBackendEnv, raw)
		_, err := f.Provision(t.Context(), i, core.Storage{})
		var startup *StartupError
		if !errors.As(err, &startup) || startup.NativeStarted() || !startup.CleanupComplete() || d.process != nil {
			t.Fatalf("%q did not fail before side effects: %v", raw, err)
		}
		if raw != "invalid" && !strings.Contains(err.Error(), "Firecracker UFFD restore requires helper/driver UFFD support") {
			t.Fatalf("unclear refusal: %v", err)
		}
	}
	f.uffd.probe = func() error { return unix.EPERM }
	if _, err := f.Provision(t.Context(), i, core.Storage{}); !errors.Is(err, unix.EPERM) {
		t.Fatalf("probe failure: %v", err)
	}
	t.Setenv(firecracker.MemBackendEnv, "auto")
	for _, probe := range []error{nil, unix.ENOSYS} {
		f.uffd.probe = func() error { return probe }
		_, err := f.Provision(t.Context(), i, core.Storage{})
		fcMust(t, err)
		if d.process == nil || !bytes.Equal(d.ram, fcBytes(t, filepath.Join(f.template, "snapshot.mem"))) || f.uffdHandler(i.ID) != nil {
			t.Fatal("auto did not use File restore")
		}
		fcMust(t, f.Remove(t.Context(), i))
	}
}

// Keep the production adapter, driver, backing selection and handler. Only
// the privileged helper is replaced; the fixture already supplies networking.
func fcWiredRestoreDriver(t *testing.T, f *Firecracker) string {
	t.Helper()
	home := f.Config().Home
	helper := filepath.Join(t.TempDir(), "helper")
	counters, err := readProcessCounters(uint32(os.Getpid()))
	fcMust(t, err)
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("FC_TEST_HOME", home)
	t.Setenv("FC_TEST_RUN", fmt.Sprintf(`{"PID":%d,"StartTicks":%d}`, os.Getpid(), counters.start))
	t.Setenv("FC_TEST_FAIL_BOOT", "")
	t.Setenv("FC_TEST_SPAWN_FAILURE", "")
	t.Setenv("FC_TEST_SPAWN_REJECTION", firecracker.SpawnRejectionProof)
	t.Setenv("FC_TEST_VMM_PID", "")
	fcMust(t, os.WriteFile(helper, []byte(`#!/bin/sh
set -eu
vmm_ticks() { awk '{print $22}' "/proc/$FC_TEST_VMM_PID/stat"; }
case "$1" in
status) printf '{"slot":%s}' "${5:-0}";;
spawn)
	printf '%s\n' "$*" >> "$FC_TEST_HOME/restore.log"
	body="$(cat)"
	if [ "${6:-}" = --snapshot ]; then
		[ "$body" = '{}' ]
		[ -f "$FC_TEST_HOME/snapshots/$7/snapshot.state" ]
		if [ "${8:-}" = --uffd ]; then
			[ -S "$FC_TEST_HOME/vms/$3/uffd.sock" ]
		else
			[ ! -e "$FC_TEST_HOME/vms/$3/uffd.sock" ]
			[ -f "$FC_TEST_HOME/snapshots/$7/snapshot.mem" ]
		fi
	else
		[ -n "$body" ]
		[ ! -e "$FC_TEST_HOME/vms/$3/uffd.sock" ]
	fi
	case "$FC_TEST_SPAWN_FAILURE" in
	lost) echo 'lost spawn ack' >&2; exit 1;;
	rejected) printf '%s' "$FC_TEST_SPAWN_REJECTION"; echo 'spawn refused' >&2; exit 1;;
	esac
	if [ -n "$FC_TEST_VMM_PID" ]; then
		[ "$8" = --uffd ]
		printf '{"PID":%s,"StartTicks":%s}' "$FC_TEST_VMM_PID" "$(vmm_ticks)"
	else
		printf '%s' "$FC_TEST_RUN"
	fi;;
boot)
	printf '%s\n' "$*" >> "$FC_TEST_HOME/restore.log"
	[ -z "$FC_TEST_FAIL_BOOT" ] || { echo 'lost boot ack' >&2; exit 1; };;
kill)
	printf '%s\n' "$*" >> "$FC_TEST_HOME/restore.log"
	if [ -n "$FC_TEST_VMM_PID" ]; then
		[ "$#" = 9 ] || { echo 'rollback refused' >&2; exit 1; }
		[ "$6" = --pid ] && [ "$7" = "$FC_TEST_VMM_PID" ] || exit 1
		[ "$8" = --start-ticks ] && [ "$9" = "$(vmm_ticks)" ] || exit 1
		kill -KILL "$FC_TEST_VMM_PID"
	fi;;
clean) exit 0;;
*) exit 1;;
esac
`), 0700))
	f.maxSlots = 1
	f.driver = fcDriverAdapter{&firecracker.Driver{Root: home, Helper: helper}}
	t.Cleanup(func() { _ = f.CloseUFFD() })
	return filepath.Join(home, "restore.log")
}

// The shell helper has no Firecracker process to pass SCM_RIGHTS. Complete
// that part of the real handshake before returning from the test driver.
type fcWiredUFFDDriver struct {
	fcDriverAdapter
	connect func(string)
}

func (d fcWiredUFFDDriver) RestoreWithUFFD(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement, sock string) (fcRun, error) {
	run, err := d.fcDriverAdapter.RestoreWithUFFD(ctx, id, s, disk, n, p, sock)
	if run.PID > 0 { // A dispatched VMM can connect even if boot loses its ACK.
		d.connect(id)
	}
	return run, err
}

func TestFCWiredRestoreBackends(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		probe      error
		uffd       bool
	}{
		{"file", "file", nil, false},
		{"uffd", "uffd", nil, true},
		{"auto-available", "auto", nil, true},
		{"auto-denied", "auto", unix.EPERM, false},
		{"auto-unavailable", "auto", unix.ENOSYS, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			f, cycle, i := fcCycleFixture(t)
			cycle.setPage(3, 0x74)
			wantDiff := bytes.Clone(cycle.ram)
			snap, _ := fcHibernate(t, f, i, "wired")
			commands := fcWiredRestoreDriver(t, f)
			var want []byte
			if tc.uffd {
				f.driver = fcWiredUFFDDriver{f.driver.(fcDriverAdapter), func(id string) {
					h := f.uffdHandler(id)
					if firecracker.ProbeUserfaultFD() == nil {
						fcUFFDFaultKernel(t, h, want)
					} else {
						peer := fcUFFDPair(t, h, int64(len(want)))
						t.Cleanup(func() { unix.Close(peer) })
					}
				}}
			}
			t.Setenv(firecracker.MemBackendEnv, tc.mode)
			f.uffd.probe = func() error {
				if tc.mode == "file" {
					t.Fatal("explicit file restore probed userfaultfd")
				}
				return tc.probe
			}
			var logs bytes.Buffer
			previous := log.Writer()
			defer log.SetOutput(previous)
			log.SetOutput(&logs)
			var prefillEvidence []string
			for _, diff := range []bool{false, true} {
				fcMust(t, os.WriteFile(commands, nil, 0600))
				dir := f.template
				want = fcBytes(t, filepath.Join(dir, "snapshot.mem"))
				var err error
				if diff {
					i.ID, i.AccessToken = "clone", strings.Repeat("b", 64)
					dir, want = f.materializedSnapshotDir(i.ID), wantDiff
					_, err = f.Restore(t.Context(), i, core.Storage{}, snap)
				} else {
					_, err = f.Provision(t.Context(), i, core.Storage{})
				}
				fcMust(t, err)
				suffix := ""
				h := f.uffdHandler(i.ID)
				if tc.uffd {
					suffix = " --uffd"
					if h == nil {
						t.Fatal("missing worker listener")
					}
				} else if h != nil {
					t.Fatal("file restore retained a handler")
				}
				if tc.uffd {
					st := h.Stats()
					prefillEvidence = append(prefillEvidence, fmt.Sprintf(" uffd_prefill_pages=%d uffd_prefill_ioctls=%d", st.PrefillPages, st.PrefillIoctls))
				}
				mem := filepath.Join(dir, "snapshot.mem")
				if diff && tc.uffd {
					if _, err := os.Lstat(mem); !os.IsNotExist(err) {
						t.Fatalf("overlay restore materialized RAM: %v", err)
					}
				} else if !bytes.Equal(fcBytes(t, mem), want) {
					t.Fatal("incorrect file-backed RAM")
				}
				expected := fmt.Sprintf("spawn --id %s --slot 1 --snapshot %s%s\nboot --id %s --slot 1 --mode load\n", i.ID, filepath.Base(dir), suffix, i.ID)
				if got := string(fcBytes(t, commands)); got != expected {
					t.Fatalf("unexpected helper commands:\n%s\nwant:\n%s", got, expected)
				}
				fcMust(t, f.Remove(t.Context(), i))
				if _, err := os.Lstat(f.vmDir(i.ID)); !os.IsNotExist(err) || f.uffdHandler(i.ID) != nil {
					t.Fatalf("retained handler or VM directory after remove: %v", err)
				}
			}
			log.SetOutput(previous)
			startups := 0
			for line := range strings.SplitSeq(logs.String(), "\n") {
				if !strings.Contains(line, "firecracker_startup ") {
					continue
				}
				if tc.uffd {
					if startups >= len(prefillEvidence) || !strings.Contains(line, " uffd_faults=") || !strings.Contains(line, prefillEvidence[startups]) {
						t.Fatalf("incorrect UFFD prefill evidence: %q, want %v", line, prefillEvidence)
					}
				} else if strings.Contains(line, " uffd_prefill_") {
					t.Fatalf("file-backed startup logged UFFD prefill: %q", line)
				}
				startups++
			}
			if startups != 2 {
				t.Fatalf("logged %d startups, want 2: %s", startups, logs.String())
			}
			expected := 0
			if tc.probe != nil {
				expected = 1
			}
			if count := strings.Count(logs.String(), "firecracker_mem_backend requested=auto selected=file"); count != expected {
				t.Fatalf("fallback logged %d times, want %d: %s", count, expected, logs.String())
			}
		})
	}
}

func TestFCWiredAutoDoesNotRetryDispatchedRestore(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	commands := fcWiredRestoreDriver(t, f)
	t.Setenv(firecracker.MemBackendEnv, "auto")
	t.Setenv("FC_TEST_FAIL_BOOT", "1")
	f.uffd.probe = func() error { return nil }
	_, err := f.Provision(t.Context(), i, core.Storage{})
	fcAssertUnprovenBirth(t, f, i, err)
	got := string(fcBytes(t, commands))
	want := fmt.Sprintf("spawn --id %s --slot 1 --snapshot %s --uffd\nboot --id %s --slot 1 --mode load\n", i.ID, filepath.Base(f.template), i.ID)
	if got != want || f.uffdHandler(i.ID) == nil {
		t.Fatalf("unexpected retry, teardown or fallback after dispatch: %s", got)
	}
}

func TestFCWiredStartupPreservesUnprovenBirth(t *testing.T) {
	for _, tc := range []struct{ mode, failure string }{
		{"file", "lost spawn"},
		{"uffd", "lost spawn"},
		{"cold", "lost spawn"},
		{"file", "lost boot"},
		{"cold", "lost boot"},
		{"uffd", "proven rejection"},
	} {
		t.Run(tc.mode+"/"+tc.failure, func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			f, _, i := fcCycleFixture(t)
			fcMust(t, f.Remove(t.Context(), i))
			commands := fcWiredRestoreDriver(t, f)
			suffix, bootMode := " --snapshot "+filepath.Base(f.template), "load"
			switch tc.mode {
			case "uffd":
				t.Setenv(firecracker.MemBackendEnv, "uffd")
				f.uffd.probe = func() error { return nil }
				suffix += " --uffd"
			case "cold":
				f.validatedTemplate.Init, f.validatedTemplate.Vsock = fctemplate.OCIInit, true
				i.Ports = []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}
				suffix, bootMode = "", "cold"
			}
			want := fmt.Sprintf("spawn --id %s --slot 1%s\n", i.ID, suffix)
			var lostSpawn bool
			switch tc.failure {
			case "lost boot":
				t.Setenv("FC_TEST_FAIL_BOOT", "1")
				want += fmt.Sprintf("boot --id %s --slot 1 --mode %s\n", i.ID, bootMode)
			case "lost spawn":
				lostSpawn = true
				t.Setenv("FC_TEST_SPAWN_FAILURE", "lost")
			case "proven rejection":
				t.Setenv("FC_TEST_SPAWN_FAILURE", "rejected")
				want += fmt.Sprintf("kill --id %s --slot 1\n", i.ID)
			}
			_, err := f.Provision(t.Context(), i, core.Storage{})
			if err == nil || firecracker.SpawnACKLost(err) != lostSpawn {
				t.Fatalf("unexpected spawn disposition: %v", err)
			}
			if tc.failure == "proven rejection" {
				var startup *StartupError
				if !errors.As(err, &startup) || !startup.CleanupComplete() || startup.IndeterminateCustody() ||
					f.w.resources.NativeCustodyUnknown(i.ID) || f.uffdHandler(i.ID) != nil {
					t.Fatalf("proven rejection did not roll back: %v", err)
				}
			} else {
				fcAssertUnprovenBirth(t, f, i, err)
				if tc.mode == "uffd" && f.uffdHandler(i.ID) == nil {
					t.Fatal("lost spawn ACK retired the pager")
				}
			}
			if got := string(fcBytes(t, commands)); got != want {
				t.Fatalf("helper commands:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestFCWiredFailedRollbackFencesSpawnedRun(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	commands := fcWiredRestoreDriver(t, f)

	// Keep the VMM substitute a direct child so the test can reap it even
	// when the helper fails. The spawn helper reads its own kernel receipt.
	cmd := exec.Command("cat")
	stdin, err := cmd.StdinPipe()
	fcMust(t, err)
	fcMust(t, cmd.Start())
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		<-exited
	})
	run, alive, err := firecracker.ProcessIdentity(cmd.Process.Pid)
	fcMust(t, err)
	if !alive || run.PID == os.Getpid() || run.StartTicks == 0 {
		t.Fatalf("invalid VMM fixture: %+v alive=%t", run, alive)
	}
	t.Setenv("FC_TEST_VMM_PID", fmt.Sprint(run.PID))
	t.Setenv("FC_TEST_FAIL_BOOT", "1")
	t.Setenv(firecracker.MemBackendEnv, "auto")
	f.uffd.probe = func() error { return nil }
	peer := -1
	f.driver = fcWiredUFFDDriver{f.driver.(fcDriverAdapter), func(id string) {
		peer = fcUFFDPair(t, f.uffdHandler(id), f.validatedTemplate.SnapshotMemBytes)
		t.Cleanup(func() { unix.Close(peer) })
	}}
	_, err = f.Provision(t.Context(), i, core.Storage{})
	fcAssertUnprovenBirth(t, f, i, err)
	if !strings.Contains(err.Error(), "lost boot ack") {
		t.Fatalf("lost the boot error: %v", err)
	}
	before := fmt.Sprintf("spawn --id %s --slot 1 --snapshot %s --uffd\nboot --id %s --slot 1 --mode load\n", i.ID, filepath.Base(f.template), i.ID)
	if got := string(fcBytes(t, commands)); got != before {
		t.Fatalf("unexpected dispatch or unguarded kill:\n%s\nwant:\n%s", got, before)
	}
	h := f.uffdHandler(i.ID)
	other := run
	other.StartTicks++
	current, alive, err := firecracker.ProcessIdentity(run.PID)
	fcMust(t, err)
	if !alive || current != run || h == nil || !h.ActiveFor(run) || h.ActiveFor(other) {
		t.Fatalf("pager did not retain exact live run %+v after failed boot", run)
	}

	var fault [32]byte
	fault[0] = firecracker.UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(fault[16:], fcUFFDAddr)
	_, err = unix.Write(peer, fault[:]) // socketpair cannot service a UFFD ioctl
	fcMust(t, err)
	select {
	case <-exited:
		if !errors.Is(h.Err(), unix.ENOTTY) || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("fatal pager did not fence the VMM: pager=%v process=%v", h.Err(), cmd.ProcessState)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("VMM survived fatal fault: pager=%v commands=%s", h.Err(), fcBytes(t, commands))
	}
	// Reaping the VMM may beat the helper's ACK. Only that ACK lets the
	// supervisor relinquish the failed pager.
	waitBatchCondition(t, func() bool { return f.uffdHandler(i.ID) == nil })
	want := before + fmt.Sprintf("kill --id %s --slot 1 --pid %d --start-ticks %d\n", i.ID, run.PID, run.StartTicks)
	if got := string(fcBytes(t, commands)); got != want {
		t.Fatalf("unexpected guarded fence:\n%s\nwant:\n%s", got, want)
	}
}

func TestFCCaptureHibernationRetainsOrdinaryUFFDWakeOrder(t *testing.T) {
	ctx := t.Context()
	f, cycle, i := fcCycleFixtureWithRAM(t, fcChunkTestSize)
	base, path, payload, _ := fcTestChunkWire(t)
	pager := fcOpenTestChunks(t, base, path, payload, fcChunkTestSize, withHotChunkRecorder(new(HotChunkHint)))
	_, _, err := f.startUFFD(i.ID, pager)
	fcMust(t, err)
	defer f.closeUFFD(i.ID)
	buf := make([]byte, fcSparsePageSize)
	fcMust(t, pager.ReadAt(buf, 3*fcDiffChunkSize))
	fcMust(t, pager.ReadAt(buf, fcDiffChunkSize))
	for chunk := range 4 {
		cycle.setPage(chunk*fcDiffChunkSize/fcSparsePageSize, byte(chunk+1))
	}
	fcMust(t, cycle.Pause(ctx, i.ID))
	dir := t.TempDir()
	fcMust(t, f.captureHibernation(ctx, i, dir, nil))
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	out := fcOpenTestChunks(t, filepath.Join(f.template, "snapshot.mem"), filepath.Join(dir, m.MemPayload.File), m.MemPayload, fcChunkTestSize)
	if got, want := out.layers[0].physical, []uint32{3, 1, 0, 2}; !slices.Equal(got, want) {
		t.Fatalf("FCSDC1 physical order %v, want %v", got, want)
	}
	fcCheckChunkBatches(t, out, cycle.ram)
}

// Hold an admitted shared filesystem stream open at the point StopSandbox
// revokes its transport, after the server has begun shutting down.
type fcUFFDShutdownConn struct {
	net.Conn
	reading  chan struct{}
	closing  chan struct{}
	resume   <-chan struct{}
	readOnce sync.Once
	stopOnce sync.Once
}

func (c *fcUFFDShutdownConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() { close(c.reading) })
	return c.Conn.Read(p)
}

func (c *fcUFFDShutdownConn) Close() error {
	c.stopOnce.Do(func() { close(c.closing) })
	<-c.resume
	return c.Conn.Close()
}

func TestFCUFFDRetirementDoesNotBlockOtherIDs(t *testing.T) {
	f, _, i, _ := fcSuspensionFixture(t)
	const nativeID = "sb-55555555555555555555555555555555"
	bindTestAlias(t, f, i.ID, nativeID)
	fcMust(t, f.ReloadSharedFS(sharedfs.Config{Enabled: true,
		Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", t.TempDir())},
	}))
	defer f.CloseSharedFS()
	defer f.CloseUFFD()

	mem := filepath.Join(t.TempDir(), "snapshot.mem")
	fcSparseDisk(t, mem, fcSparsePageSize)
	listen := func(id, sid string) (*firecracker.UFFDHandler, error) {
		b, err := fcBuildSparseMemBacking(mem)
		if err != nil {
			return nil, err
		}
		h, _, err := f.listenUFFD(id, sid, b, firecracker.UFFDOptions{})
		if err != nil {
			err = errors.Join(err, b.Close())
		}
		return h, err
	}
	h, err := listen(nativeID, i.ID)
	fcMust(t, err)
	path, err := f.SharedFSUDSPath(i.ID)
	fcMust(t, err)
	mounts := []firecracker.SharedDirMountSpec{{Name: "docs", GuestPath: "/mnt/shared", ReadOnly: true}}
	server, err := f.sharedFS.Load().ServeSandbox(t.Context(), i.ID, path, mounts)
	fcMust(t, err)

	peer, client := net.Pipe()
	defer client.Close()
	resume := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	conn := &fcUFFDShutdownConn{Conn: peer, reading: make(chan struct{}), closing: make(chan struct{}), resume: resume}
	go server.ServeConn(conn)
	wait := func(done <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("waiting for %s", what)
		}
	}
	await := func(done <-chan error, what string) {
		t.Helper()
		select {
		case err := <-done:
			fcMust(t, err)
		case <-time.After(3 * time.Second):
			t.Fatalf("waiting for %s", what)
		}
	}
	wait(conn.reading, "the admitted shared filesystem stream")
	fcMust(t, h.Close())
	forgotten := make(chan bool, 1)
	go func() { forgotten <- f.forgetUFFD(nativeID, h) }()
	wait(conn.closing, "shared filesystem shutdown")

	registered := make(chan error, 1)
	var unrelated *firecracker.UFFDHandler
	go func() {
		var err error
		unrelated, err = listen("unrelated", "unrelated")
		registered <- err
	}()
	await(registered, "an unrelated pager registration during shared filesystem shutdown")

	closedAll := make(chan error, 1)
	go func() { closedAll <- f.CloseUFFD() }()
	wait(unrelated.Done(), "close-all to retire the unrelated pager")
	closedOne := make(chan error, 1)
	go func() { closedOne <- f.closeUFFD(nativeID) }()

	checked := make(chan error, 1)
	go func() {
		if _, err := listen(nativeID, i.ID); err == nil {
			checked <- errors.New("reused the native ID while its old shared filesystem was stopping")
			return
		}
		if f.forgetUFFD(nativeID, h) || f.uffdRemovalReady(nativeID) {
			checked <- errors.New("retiring pager lost its exclusive shutdown guard")
			return
		}
		killErr := errors.New("ordinary kill ran during pager retirement")
		if err := f.dispatchVMRemoval(i.ID, func() error { return killErr }); !errors.Is(err, errIndeterminateCustody) {
			checked <- fmt.Errorf("dispatch during pager retirement: %v", err)
			return
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := f.waitUFFDFence(ctx, nativeID); !errors.Is(err, context.Canceled) || !errors.Is(err, errIndeterminateCustody) {
			checked <- fmt.Errorf("fence wait ignored retirement: %v", err)
			return
		}
		checked <- nil
	}()
	await(checked, "same-ID checks during retirement")

	unblock()
	select {
	case ok := <-forgotten:
		if !ok {
			t.Fatal("the original pager did not finish retirement")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pager did not finish retirement after shared filesystem shutdown")
	}
	await(closedOne, "the same-ID close")
	await(closedAll, "close-all")
	replacement, err := listen(nativeID, i.ID)
	fcMust(t, err)
	fcMust(t, f.startSharedFSForVM(t.Context(), i.ID, mounts))
	if f.forgetUFFD(nativeID, h) || f.uffdHandler(nativeID) != replacement || !f.sharedFSActive(i.ID) {
		t.Fatal("stale retirement disturbed the replacement pager or listener")
	}
}

func TestFCUFFDCloseAll(t *testing.T) {
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
	defer f.CloseUFFD()
	mem := filepath.Join(t.TempDir(), "snapshot.mem")
	fcSparseDisk(t, mem, fcSparsePageSize)
	before := fcUFFDFDCount(t)
	for _, id := range []string{"one", "two"} {
		b, err := fcBuildSparseMemBacking(mem)
		fcMust(t, err)
		h, _, err := f.startUFFD(id, b)
		fcMust(t, err)
		if _, _, err = f.startUFFD(id, b); err == nil {
			t.Fatal("duplicate manager registration accepted")
		}
		peer := fcUFFDPair(t, h, b.Size())
		fcMust(t, unix.Close(peer))
	}
	fcMust(t, f.CloseUFFD())
	fcMust(t, f.CloseUFFD())
	for _, id := range []string{"one", "two"} {
		if _, err := os.Lstat(filepath.Join(f.vmDir(id), "uffd.sock")); !os.IsNotExist(err) || f.uffdHandler(id) != nil {
			t.Fatalf("retained UFFD for %s", id)
		}
	}
	if got := fcUFFDFDCount(t); got != before {
		t.Fatalf("fd leak: %d -> %d", before, got)
	}
}

func fcRequireKernelUFFD(t *testing.T) {
	t.Helper()
	if err := firecracker.ProbeUserfaultFD(); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("kernel-mode userfaultfd unavailable: %v", err)
		}
		t.Fatal(err)
	}
}

// Register a real missing-page region as Firecracker would, then read it on
// another goroutine. The worker never needs access to the private ioctl seam.
func fcUFFDFaultKernel(t *testing.T, h *firecracker.UFFDHandler, want []byte) {
	t.Helper()
	fd, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, unix.O_CLOEXEC|unix.O_NONBLOCK, 0, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	fcUFFDFaultFD(t, h, want, fd, 5*time.Second)
}

func fcUFFDFaultFD(t *testing.T, h *firecracker.UFFDHandler, want []byte, fd uintptr, timeout time.Duration) {
	t.Helper()
	defer unix.Close(int(fd))
	mem, err := unix.Mmap(-1, 0, len(want), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	fcMust(t, err)
	defer unix.Munmap(mem)
	ioctl := func(request uintptr, arg unsafe.Pointer) {
		t.Helper()
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, request, uintptr(arg))
		if errno != 0 {
			t.Fatal(errno)
		}
	}
	api := [3]uint64{firecracker.UFFD_API}
	ioctl(firecracker.UFFDIO_API, unsafe.Pointer(&api))
	addr := uint64(uintptr(unsafe.Pointer(&mem[0])))
	reg := [4]uint64{addr, uint64(len(mem)), firecracker.UFFDIO_REGISTER_MODE_MISSING}
	ioctl(firecracker.UFFDIO_REGISTER, unsafe.Pointer(&reg))
	fcUFFDAttach(t, h, int(fd), addr, uint64(len(mem)))
	result := make(chan bool, 1)
	go func() {
		// Fault in Go code, not the non-preemptible assembly in bytes.Equal.
		// A GC safepoint may be needed by the pager to resolve this very fault.
		for off := 0; off < len(mem); off += os.Getpagesize() {
			if mem[off] != want[off] {
				result <- false
				return
			}
		}
		result <- bytes.Equal(mem, want)
	}()
	select {
	case match := <-result:
		ioctl(firecracker.UFFDIO_UNREGISTER, unsafe.Pointer(&reg))
		if !match {
			t.Fatal("live UFFD memory differs from expected image")
		}
	case <-time.After(timeout):
		ioctl(firecracker.UFFDIO_UNREGISTER, unsafe.Pointer(&reg))
		<-result
		t.Fatalf("live UFFD fault stalled: %v", h.Err())
	}
}
