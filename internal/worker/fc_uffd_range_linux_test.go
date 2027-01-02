//go:build linux

package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type fcRangeObject []byte

func (obj fcRangeObject) HeadObject(context.Context, string) (int64, string, error) {
	return int64(len(obj)), "pinned", nil
}

func (obj fcRangeObject) GetObjectRange(ctx context.Context, _ string, off, n int64, etag string) ([]byte, error) {
	if etag != "pinned" {
		return nil, checkpointstore.ErrETagMismatch
	}
	if off < 0 || n <= 0 || n > int64(len(obj))-off {
		return nil, io.ErrUnexpectedEOF
	}
	return bytes.Clone(obj[off : off+n]), ctx.Err()
}

// Stream the segments without materializing a second copy of logical RAM.
func fcRangeWire(t *testing.T, segments [][]byte, chunkSize uint32, opts checkpointstore.EncodeRangeChunkOptions) []byte {
	t.Helper()
	var data bytes.Buffer
	var size int64
	readers := make([]io.Reader, len(segments))
	for i, part := range segments {
		readers[i] = bytes.NewReader(part)
		size += int64(len(part))
	}
	_, _, err := checkpointstore.EncodeRangeChunkedWriter(t.Context(), io.MultiReader(readers...), &data, size, chunkSize, opts)
	fcMust(t, err)
	return data.Bytes()
}

func fcRangeReader(t *testing.T, data []byte) *checkpointstore.RangeChunkReader {
	t.Helper()
	r, err := checkpointstore.OpenRangeChunkReader(t.Context(), fcRangeObject(data), "uffd/ram", checkpointstore.RangeChunkReaderOptions{InitialTailReadBytes: checkpointstore.RangeChunkFooterSize})
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, r.Close()) })
	return r
}

func fcRangeV2Reader(t *testing.T, data []byte, sha, indexSHA256 string, logicalSize int64) *checkpointstore.RangeChunkReader {
	t.Helper()
	ref := checkpointstore.RangeRestoreRef{FormatVersion: 2, IndexSHA256: indexSHA256}
	ref.RangeObject.Bytes, ref.RangeObject.SHA256 = int64(len(data)), sha
	r, err := checkpointstore.OpenRangeChunkV2(t.Context(), fcRangeObject(data), "uffd2/ram", checkpointstore.RangeChunkReaderOptions{
		InitialTailReadBytes: checkpointstore.RangeChunkFooterSize,
	}, &ref, logicalSize)
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, r.Close()) })
	return r
}

func TestEncodeMemoryToRangeChunkFile(t *testing.T) {
	const chunk = fcSparsePageSize
	const size = 2*chunk + 4
	dir := t.TempDir()
	mem, err := os.CreateTemp(dir, "mem")
	fcMust(t, err)
	defer mem.Close()
	_, err = mem.Write(bytes.Repeat([]byte{0x5a}, chunk))
	fcMust(t, err)
	// Leave a sparse chunk before the short tail and a byte beyond logical size.
	_, err = mem.WriteAt([]byte("tail!"), 2*chunk)
	fcMust(t, err)
	dst, err := os.CreateTemp(dir, "range")
	fcMust(t, err)
	defer dst.Close()
	fcMust(t, os.Remove(dst.Name()))
	n, sha, indexSHA256, err := EncodeMemoryToRangeChunkFile(t.Context(), mem, dst, size, chunk)
	fcMust(t, err)
	_, err = dst.Seek(0, io.SeekStart)
	fcMust(t, err)
	got, err := io.ReadAll(dst)
	fcMust(t, err)
	if n != int64(len(got)) || sha != digestBytes(got) {
		t.Fatalf("encoded %d bytes (file %d), sha=%s; want %s", n, len(got), sha, digestBytes(got))
	}
	reader := fcRangeV2Reader(t, got, sha, indexSHA256, size)
	parts, err := reader.ReadChunks(t.Context(), []int{0, 1, 2})
	fcMust(t, err)
	if reader.LogicalSize() != size || !bytes.Equal(parts[0], bytes.Repeat([]byte{0x5a}, chunk)) || !bytes.Equal(parts[1], make([]byte, chunk)) || string(parts[2]) != "tail" {
		t.Fatal("encoded image did not preserve page contents, sparse gap and bounded tail")
	}
	if off, err := mem.Seek(0, io.SeekCurrent); err != nil || off != chunk {
		t.Fatalf("encoder moved the borrowed file offset: %d, %v", off, err)
	}
}

func TestEncodeMemoryToRangeChunkFileInvalid(t *testing.T) {
	dir := t.TempDir()
	mem, err := os.CreateTemp(dir, "mem")
	fcMust(t, err)
	defer mem.Close()
	fcMust(t, mem.Truncate(1))
	dst, err := os.CreateTemp(dir, "range")
	fcMust(t, err)
	defer dst.Close()
	folder, err := os.Open(dir)
	fcMust(t, err)
	defer folder.Close()
	for _, tc := range []struct {
		mem, dst *os.File
		size     int64
		chunk    uint32
	}{
		{nil, dst, 1, 1},
		{mem, nil, 1, 1},
		{mem, dst, 0, 1},
		{mem, dst, fcDiffMaxLogicalBytes + 1, 1},
		{mem, dst, 1, 0},
		{folder, dst, 1, 1},
		{mem, dst, 2, 1},
	} {
		if _, _, _, err := EncodeMemoryToRangeChunkFile(t.Context(), tc.mem, tc.dst, tc.size, tc.chunk); !errors.Is(err, checkpointstore.ErrInvalid) {
			t.Errorf("%+v: got %v, want ErrInvalid", tc, err)
		}
	}
}

func TestRangeChunkUFFDBacking(t *testing.T) {
	const page, chunk = fcSparsePageSize, 2 * fcSparsePageSize
	want := make([]byte, 5*page)
	copy(want, bytes.Repeat([]byte{0x5a}, chunk))
	copy(want[4*page:], bytes.Repeat([]byte{0x3b}, page))
	file, err := os.CreateTemp(t.TempDir(), "mem")
	fcMust(t, err)
	defer file.Close()
	_, err = file.Write(want)
	fcMust(t, err)
	dst, err := os.CreateTemp(t.TempDir(), "range")
	fcMust(t, err)
	defer dst.Close()
	size, sha, indexSHA256, err := EncodeMemoryToRangeChunkFile(t.Context(), file, dst, int64(len(want)), chunk)
	fcMust(t, err)
	data, err := io.ReadAll(io.NewSectionReader(dst, 0, size))
	fcMust(t, err)
	if off, err := file.Seek(0, io.SeekCurrent); err != nil || off != int64(len(want)) {
		t.Fatalf("encoder moved the borrowed file offset: %d, %v", off, err)
	}
	recorder := phasetrace.NewRecorder("fault", 32)
	ctx, cancel := context.WithCancel(phasetrace.WithRecorder(t.Context(), recorder))
	reader := fcRangeV2Reader(t, data, sha, indexSHA256, int64(len(want)))
	if entry, ok := reader.ChunkEntry(0); !ok || entry.Flags != checkpointstore.RangeChunkFlagZstd {
		t.Fatalf("expected compressed first chunk: %+v", entry)
	}
	base, err := firecracker.NewSparseFileUFFDBacking(file, int64(len(want)), true)
	fcMust(t, err)
	b, err := NewRangeChunkUFFDBacking(ctx, reader, base, true)
	cancel() // A page fault is independent of the short-lived startup request.
	fcMust(t, err)
	before := reader.Stats().RangeRequests
	n, zero, err := b.PlanBatch(chunk, 3*page, page)
	fcMust(t, err)
	if n != chunk || !zero || reader.Stats().RangeRequests != before {
		t.Fatalf("sparse plan = %d, %v, requests = %+v", n, zero, reader.Stats())
	}
	n, zero, err = b.PlanBatch(page, 4*page, page)
	fcMust(t, err)
	if n != page || zero {
		t.Fatalf("data plan crossed a chunk boundary: %d, %t", n, zero)
	}
	fcCheckChunkBatches(t, b, want)
	buf := make([]byte, len(want)-2)
	fcMust(t, b.ReadAt(buf, 1))
	if !bytes.Equal(buf, want[1:len(want)-1]) || reader.Stats().RangeRequests != before+2 {
		t.Fatalf("unaligned cross-chunk read or cache reuse failed: %+v", reader.Stats())
	}
	if _, ok := recorder.Breakdown()["uffd/range_read"]; !ok {
		t.Fatal("remote page fault not traced")
	}
	for _, bad := range [][3]int64{{-1, page, page}, {1, page, page}, {0, page + 1, page}, {0, page, 0}, {4 * page, chunk, page}} {
		if _, _, err := b.PlanBatch(bad[0], bad[1], bad[2]); err == nil {
			t.Fatalf("accepted invalid window: %v", bad)
		}
	}
	if err = b.ReadAt(buf, 3); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("out of bounds read: %v", err)
	}
	fcMust(t, b.Close())
	fcMust(t, b.Close())
	if _, err = reader.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("reader survived close: %v", err)
	}
	if err = b.ReadAt(buf, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed backing read: %v", err)
	}
	fcMust(t, base.ReadAt(buf, 0))
	owned, err := NewRangeChunkUFFDBacking(t.Context(), fcRangeV2Reader(t, data, sha, indexSHA256, int64(len(want))), base, false)
	fcMust(t, err)
	fcMust(t, owned.Close())
	if err := base.ReadAt(buf, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("owned base survived close: %v", err)
	}
}

func TestRangeChunkV2UFFDRejectsUnauthenticatedRAM(t *testing.T) {
	const page = fcSparsePageSize
	mem, err := os.CreateTemp(t.TempDir(), "mem")
	fcMust(t, err)
	defer mem.Close()
	first := bytes.Repeat([]byte{0x51}, page)
	_, err = mem.Write(first)
	fcMust(t, err)
	_, err = mem.Write(bytes.Repeat([]byte{0x42}, page))
	fcMust(t, err)
	dst, err := os.CreateTemp(t.TempDir(), "range")
	fcMust(t, err)
	defer dst.Close()
	size, _, _, err := EncodeMemoryToRangeChunkFile(t.Context(), mem, dst, 2*page, page)
	fcMust(t, err)
	data, err := io.ReadAll(io.NewSectionReader(dst, 0, size))
	fcMust(t, err)
	footer := data[len(data)-checkpointstore.RangeChunkFooterSize:]
	indexAt := binary.LittleEndian.Uint64(footer[32:])
	tableAt := indexAt + binary.LittleEndian.Uint64(footer[40:])
	// All CRCs remain valid, but the signed digest for the second
	// logical chunk now describes different bytes.
	copy(data[tableAt+sha256.Size:], data[tableAt:tableAt+sha256.Size])
	sha, indexSHA256 := digestBytes(data), digestBytes(data[indexAt:])
	socketPath := filepath.Join(t.TempDir(), "uffd.sock")

	t.Run("demand fault never copies bad bytes", func(t *testing.T) {
		r := fcRangeV2Reader(t, data, sha, indexSHA256, 2*page)
		b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false)
		fcMust(t, err)
		defer b.Close()
		h, err := firecracker.NewUFFDHandler(socketPath, b)
		fcMust(t, err)
		defer h.Close()
		peer := fcUFFDPair(t, h, 2*page)
		defer unix.Close(peer)
		var msg [32]byte
		msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
		binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr+page)
		_, err = unix.Write(peer, msg[:])
		fcMust(t, err)
		select {
		case <-h.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("pager did not reject the corrupt fault")
		}
		if stats := h.Stats(); !errors.Is(h.Err(), checkpointstore.ErrCorrupt) || stats.Faults != 1 || stats.CopyIoctls != 0 {
			t.Fatalf("unauthenticated fault reached COPY or failed for another reason: %v, %+v", h.Err(), stats)
		}
	})
	t.Run("hydration never publishes a corrupt batch", func(t *testing.T) {
		r := fcRangeV2Reader(t, data, sha, indexSHA256, 2*page)
		b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false, WithRangeHydrationDir(t.TempDir()))
		fcMust(t, err)
		defer b.Close()
		done := make(chan struct{})
		go func() {
			b.hydrateWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("hydration did not stop on authentication failure")
		}
		if stats := b.HydrationStats(); stats.BackgroundErrors != 1 || stats.HydratedChunks != 0 || stats.HydratedBytes != 0 || stats.FullyHydrated {
			t.Fatalf("hydrator published data from a rejected batch: %+v", stats)
		}
		buf := make([]byte, page)
		if ok, err := b.TryReadAt(buf, page); ok || err != nil {
			t.Fatalf("unauthenticated chunk became available on disk: %t, %v", ok, err)
		}
		fcMust(t, b.ReadAt(buf, 0))
		if !bytes.Equal(buf, first) {
			t.Fatal("valid chunk not available on demand after hydration failure")
		}
		if err := b.ReadAt(buf, page); !errors.Is(err, checkpointstore.ErrCorrupt) {
			t.Fatalf("demand read after failed hydration did not reject bad bytes: %v", err)
		}
	})
}

type fcBlockedRangeObject struct {
	fcRangeObject
	entered chan context.Context
	release chan struct{}
}

func (obj fcBlockedRangeObject) GetObjectRange(ctx context.Context, key string, off, n int64, etag string) ([]byte, error) {
	if off != 0 { // Index and footer reads are not page faults.
		return obj.fcRangeObject.GetObjectRange(ctx, key, off, n, etag)
	}
	obj.entered <- ctx
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-obj.release:
		return nil, context.Canceled
	}
}

func TestRangeChunkUFFDHandlerCloseCancelsRead(t *testing.T) {
	const page = fcSparsePageSize
	data := fcRangeWire(t, [][]byte{bytes.Repeat([]byte{1}, page)}, page, checkpointstore.EncodeRangeChunkOptions{})
	obj := fcBlockedRangeObject{fcRangeObject(data), make(chan context.Context, 1), make(chan struct{})}
	r, err := checkpointstore.OpenRangeChunkReader(t.Context(), obj, "uffd/ram", checkpointstore.RangeChunkReaderOptions{InitialTailReadBytes: checkpointstore.RangeChunkFooterSize})
	fcMust(t, err)
	defer r.Close()
	b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false)
	fcMust(t, err)
	defer b.Close()
	h, err := firecracker.NewUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), b)
	fcMust(t, err)
	defer func() {
		close(obj.release)
		_ = h.Close()
	}()
	peer := fcUFFDPair(t, h, page)
	defer unix.Close(peer)
	var msg [32]byte
	msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
	_, err = unix.Write(peer, msg[:])
	fcMust(t, err)

	var readCtx context.Context
	select {
	case readCtx = <-obj.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("fault did not reach the blocked object read")
	}
	if deadline, ok := readCtx.Deadline(); !ok || time.Until(deadline) > rangeChunkFaultAttemptTimeout {
		t.Fatalf("remote fault read is not bounded: %v", deadline)
	}
	closed := make(chan error, 1)
	go func() { closed <- h.Close() }()
	select {
	case err = <-closed:
		fcMust(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("closing the handler waited for the blocked fault")
	}
	if err := readCtx.Err(); !errors.Is(err, context.Canceled) {
		t.Fatalf("pending fault was not canceled by teardown: %v", err)
	}
	if _, err := r.ReadChunk(readCtx, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("teardown did not close the range reader: %v", err)
	}
}

func TestRangeChunkUFFDShortInteriorChunks(t *testing.T) {
	const page = fcSparsePageSize
	want := append(make([]byte, page/2), bytes.Repeat([]byte{17}, page+page/2)...)
	data := fcRangeWire(t, [][]byte{want}, page/2, checkpointstore.EncodeRangeChunkOptions{SparseZeros: true})
	// A legal v1 object can advertise a larger maximum than its interior
	// chunks. Preserve the actual index; only the footer checksum changes.
	footer := data[len(data)-checkpointstore.RangeChunkFooterSize:]
	binary.LittleEndian.PutUint32(footer[16:], page)
	binary.LittleEndian.PutUint32(footer[len(footer)-4:], crc32.Checksum(footer[:len(footer)-4], crc32.MakeTable(crc32.Castagnoli)))
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	fcSparseDisk(t, path, page)
	wrong, err := firecracker.OpenSparseFileUFFDBacking(path)
	fcMust(t, err)
	defer wrong.Close()
	if _, err = NewRangeChunkUFFDBacking(t.Context(), fcRangeReader(t, data), wrong, true); err == nil {
		t.Fatal("accepted mismatched base")
	}
	b, err := NewRangeChunkUFFDBacking(t.Context(), fcRangeReader(t, data), nil, false)
	fcMust(t, err)
	fcCheckChunkBatches(t, b, want)
	fcMust(t, b.Close())
	data[0] ^= 1
	bad, err := NewRangeChunkUFFDBacking(t.Context(), fcRangeReader(t, data), nil, false)
	fcMust(t, err)
	defer bad.Close()
	if err := bad.ReadAt(make([]byte, page), 0); !errors.Is(err, checkpointstore.ErrCorrupt) {
		t.Fatalf("corrupt remote RAM did not fail closed: %v", err)
	}
}

type fcFaultRangeObject struct {
	fcRangeObject
	payloadEnd int64
	onPayload  func(context.Context, int64, int64) error
}

func (obj *fcFaultRangeObject) GetObjectRange(ctx context.Context, key string, off, n int64, etag string) ([]byte, error) {
	if off < obj.payloadEnd && obj.onPayload != nil {
		if err := obj.onPayload(ctx, off, n); err != nil {
			return nil, err
		}
	}
	return obj.fcRangeObject.GetObjectRange(ctx, key, off, n, etag)
}

func fcNewFaultRangeObject(t *testing.T, chunks [][]byte, chunkSize uint32) *fcFaultRangeObject {
	t.Helper()
	data := fcRangeWire(t, chunks, chunkSize, checkpointstore.EncodeRangeChunkOptions{SparseZeros: true})
	footer := data[len(data)-checkpointstore.RangeChunkFooterSize:]
	return &fcFaultRangeObject{
		fcRangeObject: fcRangeObject(data),
		payloadEnd:    int64(binary.LittleEndian.Uint64(footer[32:])),
	}
}

func fcOpenFaultRangeReader(t *testing.T, obj *fcFaultRangeObject) *checkpointstore.RangeChunkReader {
	t.Helper()
	r, err := checkpointstore.OpenRangeChunkReader(t.Context(), obj, "uffd/ram", checkpointstore.RangeChunkReaderOptions{
		InitialTailReadBytes: checkpointstore.RangeChunkFooterSize,
		MaxRetries:           1,
		RetryBaseBackoff:     time.Millisecond,
	})
	fcMust(t, err)
	t.Cleanup(func() { fcMust(t, r.Close()) })
	return r
}

func TestRangeUFFDSurvivesTransientS3OutageAndHydratesSparseDisk(t *testing.T) {
	const page = fcSparsePageSize
	t.Run("live handler across a twelve-second outage", func(t *testing.T) {
		const outage = 12 * time.Second
		want := bytes.Repeat([]byte{0xa5}, os.Getpagesize())
		obj := fcNewFaultRangeObject(t, [][]byte{want}, uint32(len(want)))
		var once sync.Once
		var started time.Time
		var calls atomic.Int32
		obj.onPayload = func(_ context.Context, _, _ int64) error {
			once.Do(func() { started = time.Now() })
			n := calls.Add(1)
			if time.Since(started) < outage {
				if n%2 == 0 {
					return &net.DNSError{IsTemporary: true}
				}
				return &checkpointstore.RangeStatusError{StatusCode: http.StatusServiceUnavailable, Message: "SlowDown"}
			}
			return nil
		}
		// Pause speculative GETs. Only a successful foreground read can
		// publish the verified page or release the pinned object reader.
		firecracker.AcquireUFFDDemand()
		defer firecracker.ReleaseUFFDDemand()
		b, err := NewRangeChunkUFFDBacking(t.Context(), fcOpenFaultRangeReader(t, obj), nil, false, WithRangeHydrationDir(t.TempDir()))
		fcMust(t, err)
		defer b.Close()

		const id = "range-outage"
		f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir(), OperationTimeoutSeconds: 10}}}
		h, _, err := f.listenUFFD(id, id, b, firecracker.UFFDOptions{})
		fcMust(t, err)
		defer h.Close()
		d := &fcUFFDTestDriver{fenced: make(chan fcUFFDFence, 1)}
		supervised := make(chan struct{})
		go func() {
			defer close(supervised)
			f.superviseUFFD(d, id, 0, firecracker.RunIdentity{}, h)
		}()

		// This fault comes from userspace, so no kernel-mode UFFD permission
		// is needed on hosts supporting UFFD_USER_MODE_ONLY.
		const userModeOnly = 1
		fd, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, unix.O_CLOEXEC|unix.O_NONBLOCK|userModeOnly, 0, 0)
		switch errno {
		case 0:
			fcUFFDFaultFD(t, h, want, fd, 20*time.Second)
		case unix.EPERM, unix.EACCES, unix.ENOSYS, unix.EINVAL:
			// Without userfaultfd, unmap during the outstanding read. The
			// worker must still recover and persist the page, but the poller
			// must not attempt an ioctl against the synthetic descriptor.
			t.Logf("userfaultfd unavailable (%v); exercising in-flight UNMAP", errno)
			peer := fcUFFDPair(t, h, int64(len(want)))
			defer unix.Close(peer)
			var events [64]byte
			events[0], events[32] = firecracker.UFFD_EVENT_PAGEFAULT, firecracker.UFFD_EVENT_UNMAP
			binary.NativeEndian.PutUint64(events[16:], fcUFFDAddr)
			binary.NativeEndian.PutUint64(events[40:], fcUFFDAddr)
			binary.NativeEndian.PutUint64(events[48:], fcUFFDAddr+uint64(len(want)))
			_, err = unix.Write(peer, events[:])
			fcMust(t, err)
			fcMust(t, unix.Shutdown(peer, unix.SHUT_WR))
			select {
			case <-h.Done():
			case <-time.After(20 * time.Second):
				t.Fatal("handler stalled during outage recovery")
			}
		default:
			t.Fatal(errno)
		}
		fcMust(t, h.Close())
		<-supervised
		if errno == 0 && h.Stats().PagesCopied != 1 {
			t.Fatalf("recovered fault did not install the page: %+v", h.Stats())
		}
		// A signal can restart the faulting task during a long GET. Linux
		// may report the same missing page repeatedly before the one COPY.
		if len(d.fenced) != 0 || h.Stats().Errors != 0 || h.Stats().Faults == 0 {
			t.Fatalf("unexpected supervisor or fault outcome: %v, %+v", h.Err(), h.Stats())
		}
		if s := b.HydrationStats(); !s.FullyHydrated || s.S3FaultRetries == 0 || time.Since(started) < outage {
			t.Fatalf("fault did not survive the real outage: calls=%d stats=%+v", calls.Load(), s)
		}
	})

	t.Run("sparse disk and reader retirement", func(t *testing.T) {
		chunks := [][]byte{
			bytes.Repeat([]byte{0x41}, page), make([]byte, 4*page),
			bytes.Repeat([]byte{0x52}, 2*page), make([]byte, 4*page),
			bytes.Repeat([]byte{0x63}, page),
		}
		want := bytes.Join(chunks, nil)
		obj := fcNewFaultRangeObject(t, chunks, page)
		var stopped atomic.Bool
		var calls, backgroundCalls atomic.Int32
		obj.onPayload = func(_ context.Context, off, n int64) error {
			calls.Add(1)
			if stopped.Load() {
				return checkpointstore.ErrUnavailable
			}
			if off != 0 {
				if off != page || n != 3*page {
					t.Errorf("background did not coalesce remaining chunks: offset=%d length=%d", off, n)
				}
				if backgroundCalls.Add(1) <= 2 { // exhaust the reader's retry, then the hydrator retries
					return checkpointstore.RangeStatusError{StatusCode: http.StatusServiceUnavailable}
				}
			}
			return nil
		}
		r := fcOpenFaultRangeReader(t, obj)
		firecracker.AcquireUFFDDemand()
		held := true
		defer func() {
			if held {
				firecracker.ReleaseUFFDDemand()
			}
		}()
		dir := t.TempDir()
		b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false, WithRangeHydrationDir(dir))
		fcMust(t, err)
		defer b.Close()
		if _, err := os.Stat(filepath.Join(dir, "uffd.hydrate")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("hydrate file is still visible: %v", err)
		}
		if b.HydratedDataBytes() != 4*page || !b.IsRemoteBacking() {
			t.Fatalf("incorrect initial reservation or routing: %d, %+v", b.HydratedDataBytes(), b.HydrationStats())
		}
		buf := bytes.Repeat([]byte{0xff}, len(want))
		ok, err := b.TryReadAt(buf[page:2*page], page)
		if !ok || err != nil || !bytes.Equal(buf[page:2*page], chunks[1][:page]) {
			t.Fatalf("sparse range was not served inline: %t, %v", ok, err)
		}
		fcMust(t, b.ReadAt(buf[:page], 0))
		ok, err = b.TryReadAt(buf[:page], 0)
		if !ok || err != nil || !bytes.Equal(buf[:page], chunks[0]) || calls.Load() != 1 {
			t.Fatalf("demand did not publish its hydrated chunk: %t, %v; GETs=%d", ok, err, calls.Load())
		}
		if ok, err = b.TryReadAt(buf, 0); ok || err != nil || buf[len(buf)-1] != 0xff {
			t.Fatalf("incomplete window was served or modified: %t, %v", ok, err)
		}

		firecracker.ReleaseUFFDDemand()
		held = false
		var reads sync.WaitGroup
		for range 4 {
			reads.Go(func() {
				got := make([]byte, len(want))
				for range 64 {
					if n, zero, err := b.PlanBatch(page, int64(len(want)-page), page); n != 4*page || !zero || err != nil {
						t.Errorf("sparse plan changed during hydration: %d, %t, %v", n, zero, err)
						return
					}
					if ok, err := b.TryReadAt(got, 0); err != nil || ok && !bytes.Equal(got, want) {
						t.Errorf("corrupt fast read during hydration: %t, %v", ok, err)
						return
					}
					if err := b.ReadAt(got[:page], 0); err != nil || !bytes.Equal(got[:page], chunks[0]) {
						t.Errorf("foreground data changed during hydration: %v", err)
						return
					}
				}
			})
		}
		done := make(chan struct{})
		go func() {
			b.hydrateWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("background hydration did not finish")
		}
		reads.Wait()
		stopped.Store(true)
		stats := b.HydrationStats()
		if b.IsRemoteBacking() || !stats.FullyHydrated || stats.DiskDegraded || stats.BackgroundErrors != 1 ||
			stats.TotalNonZeroChunks != 4 || stats.HydratedChunks != 4 || stats.HydratedBytes != 4*page {
			t.Fatalf("unexpected final hydration stats: %+v", stats)
		}
		var st unix.Stat_t
		fcMust(t, unix.Fstat(int(b.hydrateFile.Fd()), &st))
		if st.Size != int64(len(want)) || st.Blocks*512 != 4*page || st.Nlink != 0 || st.Mode&0777 != 0600 {
			t.Fatalf("unexpected sparse file geometry: size=%d bytes=%d links=%d mode=%o", st.Size, st.Blocks*512, st.Nlink, st.Mode)
		}
		if b.rangeReader() != nil || r.Stats().CacheBytes != 0 {
			t.Fatal("full hydration retained the network reader or its demand cache")
		}
		if _, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("retired reader is still open: %v", err)
		}
		before := calls.Load()
		if ok, err := b.TryReadAt(buf[1:len(buf)-1], 1); !ok || err != nil || !bytes.Equal(buf[1:len(buf)-1], want[1:len(want)-1]) {
			t.Fatalf("local unaligned read after retirement: %t, %v", ok, err)
		}
		fcMust(t, b.ReadAt(buf, 0))
		fcCheckChunkBatches(t, b, want)
		if !bytes.Equal(buf, want) || calls.Load() != before {
			t.Fatalf("post-retirement reads used the unavailable object store or returned wrong data: %d -> %d", before, calls.Load())
		}
	})

	t.Run("permanent failures never hydrate", func(t *testing.T) {
		firecracker.AcquireUFFDDemand()
		defer firecracker.ReleaseUFFDDemand()
		for _, tc := range []struct {
			name string
			err  error
			want error
		}{
			{"unavailable auth or config", checkpointstore.ErrUnavailable, checkpointstore.ErrUnavailable},
			{"403", checkpointstore.RangeStatusError{StatusCode: http.StatusForbidden, Err: checkpointstore.ErrRangeTransient}, checkpointstore.ErrRangeTransient},
			{"412 with timeout cause", &checkpointstore.RangeStatusError{StatusCode: http.StatusPreconditionFailed, Err: context.DeadlineExceeded}, checkpointstore.ErrETagMismatch},
			{"404", checkpointstore.RangeStatusError{StatusCode: http.StatusNotFound}, checkpointstore.ErrNotFound},
			{"invalid", checkpointstore.ErrInvalid, checkpointstore.ErrInvalid},
			{"CRC", nil, checkpointstore.ErrCorrupt},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obj := fcNewFaultRangeObject(t, [][]byte{bytes.Repeat([]byte{0x53}, page)}, page)
				if tc.err == nil {
					obj.fcRangeObject[0] ^= 1
				}
				var calls atomic.Int32
				obj.onPayload = func(context.Context, int64, int64) error {
					calls.Add(1)
					return tc.err
				}
				b, err := NewRangeChunkUFFDBacking(t.Context(), fcOpenFaultRangeReader(t, obj), nil, false,
					WithRangeFaultRetryBudget(250*time.Millisecond, 100*time.Millisecond), WithRangeHydrationDir(t.TempDir()))
				fcMust(t, err)
				defer b.Close()
				dst := bytes.Repeat([]byte{0x55}, page)
				if err := b.ReadAt(dst, 0); !errors.Is(err, tc.want) || calls.Load() != 1 {
					t.Fatalf("permanent failure was retried or replaced: %v, GETs=%d", err, calls.Load())
				}
				if ok, err := b.TryReadAt(dst, 0); ok || err != nil || b.HydrationStats().HydratedChunks != 0 ||
					!bytes.Equal(dst, bytes.Repeat([]byte{0x55}, page)) {
					t.Fatalf("unverified bytes were copied or hydrated: %t, %v, %+v", ok, err, b.HydrationStats())
				}
			})
		}
	})

	t.Run("ENOSPC degrades without losing verified data", func(t *testing.T) {
		chunks := [][]byte{bytes.Repeat([]byte{0x17}, page), bytes.Repeat([]byte{0x28}, page)}
		obj := fcNewFaultRangeObject(t, chunks, page)
		var calls atomic.Int32
		obj.onPayload = func(context.Context, int64, int64) error { calls.Add(1); return nil }
		b, err := NewRangeChunkUFFDBacking(t.Context(), fcOpenFaultRangeReader(t, obj), nil, false)
		fcMust(t, err)
		defer b.Close()
		full, err := os.OpenFile("/dev/full", os.O_RDWR, 0)
		fcMust(t, err)
		b.hydrateFile = full
		if _, err := full.WriteAt(chunks[0], 0); !errors.Is(err, unix.ENOSPC) {
			t.Fatalf("ENOSPC fixture did not fail with ENOSPC: %v", err)
		}
		firecracker.AcquireUFFDDemand()
		bgCtx, cancel := context.WithCancel(b.ctx)
		b.hydrateCancel = cancel
		b.hydrateWG.Go(func() { b.hydrateLoop(bgCtx) })
		buf := make([]byte, page)
		err = b.ReadAt(buf, 0)
		firecracker.ReleaseUFFDDemand()
		fcMust(t, err)
		b.hydrateWG.Wait()
		if stats := b.HydrationStats(); !bytes.Equal(buf, chunks[0]) || !stats.DiskDegraded || !b.IsRemoteBacking() ||
			stats.HydratedChunks != 0 || stats.HydratedBytes != 0 || calls.Load() != 1 {
			t.Fatalf("ENOSPC lost verified bytes, published a partial write, or wasted GETs: %+v, GETs=%d", stats, calls.Load())
		}
		ok, err := b.TryReadAt(buf, 0)
		if ok || err != nil {
			t.Fatalf("unwritten chunk is available inline: %t, %v", ok, err)
		}
		fcMust(t, b.ReadAt(buf, page))
		if !bytes.Equal(buf, chunks[1]) || calls.Load() != 2 {
			t.Fatalf("demand stopped being served remotely after ENOSPC: GETs=%d", calls.Load())
		}
	})
}

func TestRangeUFFDHydrationReadErrorFallsBack(t *testing.T) {
	const page = fcSparsePageSize
	for _, mode := range []string{"fast", "foreground"} {
		t.Run(mode, func(t *testing.T) {
			chunks := [][]byte{
				bytes.Repeat([]byte{0x41}, page), make([]byte, page),
				bytes.Repeat([]byte{0x52}, page), bytes.Repeat([]byte{0x63}, page),
			}
			want := bytes.Join(chunks, nil)
			obj := fcNewFaultRangeObject(t, chunks, page)
			entered, canceled := make(chan struct{}), make(chan struct{})
			var calls, lastChunkCalls atomic.Int32
			obj.onPayload = func(ctx context.Context, off, _ int64) error {
				calls.Add(1)
				if off == 2*page && lastChunkCalls.Add(1) == 1 {
					close(entered)
					<-ctx.Done()
					close(canceled)
					return ctx.Err()
				}
				return nil
			}
			r := fcOpenFaultRangeReader(t, obj)
			firecracker.AcquireUFFDDemand()
			held := true
			defer func() {
				if held {
					firecracker.ReleaseUFFDDemand()
				}
			}()
			b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false, WithRangeHydrationDir(t.TempDir()))
			fcMust(t, err)
			defer b.Close()
			// Publish two verified chunks without warming the demand cache.
			fcMust(t, b.hydrateBatch(t.Context(), []int{0, 2}))
			fcMust(t, b.hydrateFile.Truncate(2*page)) // idx 2 now fails with EOF; idx 0 is intact
			firecracker.ReleaseUFFDDemand()
			held = false
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("background hydration did not start the remaining GET")
			}

			buf := bytes.Repeat([]byte{0xff}, len(want))
			before := calls.Load()
			if mode == "fast" {
				if ok, err := b.TryReadAt(buf[page:3*page], page); ok || err != nil || calls.Load() != before {
					t.Fatalf("fast read did not defer the failed disk read without a GET: %t, %v; GETs=%d", ok, err, calls.Load()-before)
				}
			}
			fcMust(t, b.ReadAt(buf[page:3*page], page))
			if !bytes.Equal(buf[page:3*page], want[page:3*page]) {
				t.Fatal("foreground fallback did not return the checked payload and sparse zeros")
			}
			select {
			case <-canceled:
			case <-time.After(2 * time.Second):
				t.Fatal("disk degradation did not cancel the in-flight background GET")
			}
			done := make(chan struct{})
			go func() {
				b.hydrateWG.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("background hydration did not stop after a disk read failure")
			}

			if ok, err := b.TryReadAt(buf[:page], 0); ok || err != nil {
				t.Fatalf("fast read reused an intact chunk on the failed disk: %t, %v", ok, err)
			}
			buf[page] = 0xff
			if ok, err := b.TryReadAt(buf[page:2*page], page); !ok || err != nil || !bytes.Equal(buf[page:2*page], chunks[1]) {
				t.Fatalf("sparse-only fast read stopped returning zeros: %t, %v", ok, err)
			}
			fcMust(t, b.ReadAt(buf, 0))
			if stats := b.HydrationStats(); !bytes.Equal(buf, want) || calls.Load()-before != 3 ||
				!stats.DiskDegraded || stats.FullyHydrated || stats.HydratedChunks != 2 || stats.BackgroundErrors != 0 ||
				!b.IsRemoteBacking() || b.rangeReader() != r {
				t.Fatalf("faults did not stay on the pinned reader after degradation: %+v; GETs=%d", stats, calls.Load()-before)
			}
		})
	}
}

func TestRangeUFFDHydrationReadErrorDuringRemoteFault(t *testing.T) {
	const page = fcSparsePageSize
	for _, tc := range []struct {
		name   string
		err    error
		retire bool
	}{
		{"retry", context.DeadlineExceeded, false},
		{"closed GET", os.ErrClosed, false},
		{"retirement", os.ErrClosed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				want := bytes.Repeat([]byte{0x35}, page)
				obj := fcNewFaultRangeObject(t, [][]byte{want, make([]byte, page), bytes.Repeat([]byte{0x46}, page)}, page)
				entered, release := make(chan struct{}), make(chan struct{})
				var calls atomic.Int32
				obj.onPayload = func(ctx context.Context, _, _ int64) error {
					if calls.Add(1) == 1 {
						close(entered)
						select {
						case <-release:
							return tc.err
						case <-ctx.Done():
							return ctx.Err()
						}
					}
					return nil
				}
				b, err := NewRangeChunkUFFDBacking(t.Context(), fcOpenFaultRangeReader(t, obj), nil, false,
					WithRangeFaultRetryBudget(time.Second, 250*time.Millisecond))
				fcMust(t, err)
				defer b.Close()

				buf := make([]byte, page)
				result := make(chan error, 1)
				go func() { result <- b.ReadAt(buf, 0) }()
				<-entered
				fcMust(t, b.StartHydration(t.TempDir())) // in-flight demand keeps speculative GETs idle
				// The background path publishes the same chunk while the
				// fault is in flight, and can finish before the GET returns.
				batch := []int{0, 2}
				if !tc.retire {
					batch = batch[:1]
				}
				fcMust(t, b.hydrateBatch(t.Context(), batch))
				fcMust(t, b.hydrateFile.Truncate(0))
				close(release)
				err = <-result
				if tc.retire {
					if stats := b.HydrationStats(); !errors.Is(err, io.EOF) || calls.Load() != 2 ||
						!stats.FullyHydrated || stats.DiskDegraded || stats.S3FaultRetries != 0 {
						t.Fatalf("retirement during a GET did not fail closed on a disk error: %v, %+v; GETs=%d", err, stats, calls.Load())
					}
					return
				}
				fcMust(t, err)
				if stats := b.HydrationStats(); !bytes.Equal(buf, want) || calls.Load() != 3 ||
					!stats.DiskDegraded || stats.FullyHydrated || stats.S3FaultRetries != 1 {
					t.Fatalf("disk read during an in-flight fault missed the remote fallback: %+v; GETs=%d", stats, calls.Load())
				}
			})
		})
	}
}

func TestRangeUFFDHydrationReadErrorAfterRetirement(t *testing.T) {
	const page = fcSparsePageSize
	want := bytes.Repeat([]byte{0x73}, page)
	obj := fcNewFaultRangeObject(t, [][]byte{want, make([]byte, page)}, page)
	var calls atomic.Int32
	obj.onPayload = func(context.Context, int64, int64) error { calls.Add(1); return nil }
	r := fcOpenFaultRangeReader(t, obj)
	firecracker.AcquireUFFDDemand()
	defer firecracker.ReleaseUFFDDemand()
	b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false, WithRangeHydrationDir(t.TempDir()))
	fcMust(t, err)
	defer b.Close()
	buf := make([]byte, 2*page)
	fcMust(t, b.ReadAt(buf, 0))
	if b.IsRemoteBacking() || b.rangeReader() != nil || !bytes.Equal(buf[:page], want) {
		t.Fatal("fixture did not hydrate and retire the reader")
	}
	fcMust(t, b.hydrateFile.Truncate(0))
	if ok, err := b.TryReadAt(buf, 0); ok || !errors.Is(err, io.EOF) {
		t.Fatalf("fast read did not fail closed after retirement: %t, %v", ok, err)
	}
	if err := b.ReadAt(buf, 0); !errors.Is(err, io.EOF) {
		t.Fatalf("foreground read did not fail closed after retirement: %v", err)
	}
	if stats := b.HydrationStats(); !stats.FullyHydrated || stats.DiskDegraded || calls.Load() != 1 {
		t.Fatalf("permanent disk error enabled a remote fallback: %+v; GETs=%d", stats, calls.Load())
	}
}

func TestRangeUFFDFaultBudgetsAndCancellation(t *testing.T) {
	const page = fcSparsePageSize
	for _, mode := range []string{"attempt timeout then success", "total budget", "cancel attempt", "cancel backoff"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const total, attempt = 110 * time.Millisecond, 10 * time.Millisecond
				want := bytes.Repeat([]byte{0x1a}, page)
				obj := fcNewFaultRangeObject(t, [][]byte{want}, page)
				entered := make(chan struct{})
				var calls int
				obj.onPayload = func(ctx context.Context, _, _ int64) error {
					calls++
					if calls == 1 {
						close(entered)
					}
					if mode == "attempt timeout then success" && calls > 1 {
						return nil
					}
					if mode == "cancel backoff" {
						return context.DeadlineExceeded
					}
					<-ctx.Done()
					return ctx.Err()
				}
				b, err := NewRangeChunkUFFDBacking(t.Context(), fcOpenFaultRangeReader(t, obj), nil, false, WithRangeFaultRetryBudget(total, attempt))
				fcMust(t, err)
				defer b.Close()
				buf := make([]byte, page)
				done := make(chan error, 1)
				start := time.Now()
				go func() { done <- b.ReadAt(buf, 0) }()
				<-entered
				if strings.HasPrefix(mode, "cancel") {
					synctest.Wait()
					b.CancelReads()
				}
				err = <-done
				s := b.HydrationStats()
				elapsed := time.Since(start)
				switch mode {
				case "attempt timeout then success":
					if err != nil || elapsed < attempt || elapsed >= total || calls != 2 || s.S3FaultRetries != 1 || !bytes.Equal(buf, want) {
						t.Fatalf("attempt timeout did not recover: err=%v elapsed=%v GETs=%d stats=%+v", err, elapsed, calls, s)
					}
				case "total budget":
					if !errors.Is(err, context.DeadlineExceeded) || elapsed != total || calls < 2 {
						t.Fatalf("total budget did not cap retries: err=%v elapsed=%v GETs=%d", err, elapsed, calls)
					}
				default:
					if !errors.Is(err, context.Canceled) || elapsed != 0 || calls != 1 || s.S3FaultRetries != 0 {
						t.Fatalf("cancellation retried or waited: err=%v elapsed=%v GETs=%d stats=%+v", err, elapsed, calls, s)
					}
				}
			})
		})
	}
}

func TestRangeUFFDHydrationCloseJoinsBackground(t *testing.T) {
	const page = fcSparsePageSize
	obj := fcNewFaultRangeObject(t, [][]byte{bytes.Repeat([]byte{0x2b}, page)}, page)
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	obj.onPayload = func(ctx context.Context, _, _ int64) error {
		close(entered)
		<-ctx.Done()
		close(canceled)
		<-release
		return ctx.Err()
	}
	r := fcOpenFaultRangeReader(t, obj)
	b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false, WithRangeHydrationDir(t.TempDir()))
	fcMust(t, err)
	defer b.Close()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("background GET did not start")
	}
	done := make(chan error, 1)
	go func() { done <- b.Close() }()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel the background GET")
	}
	// The client is still returning from the canceled GET; neither owned
	// resource may be closed before background hydration has exited.
	_, err = b.hydrateFile.Stat()
	fcMust(t, err)
	_, err = r.ReadChunksUncached(t.Context(), nil)
	fcMust(t, err)
	unblock()
	select {
	case err := <-done:
		fcMust(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not join the canceled background GET")
	}
	if _, err := b.hydrateFile.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("hydrate file leaked on teardown: %v", err)
	}
	if _, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("range reader leaked on teardown: %v", err)
	}
}

func TestRangeUFFDHydrationCloseRacesStartupAndReads(t *testing.T) {
	const page = fcSparsePageSize
	want := bytes.Repeat([]byte{0x73}, page)
	for range 12 {
		obj := fcNewFaultRangeObject(t, [][]byte{want}, page)
		r := fcOpenFaultRangeReader(t, obj)
		b, err := NewRangeChunkUFFDBacking(t.Context(), r, nil, false)
		fcMust(t, err)
		dir := t.TempDir()
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if err := b.StartHydration(dir); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Errorf("hydrate start racing close: %v", err)
			}
		})
		wg.Go(func() {
			<-start
			buf := make([]byte, page)
			if err := b.ReadAt(buf, 0); err == nil {
				if !bytes.Equal(buf, want) {
					t.Error("fault racing close returned wrong data")
				}
			} else if !errors.Is(err, os.ErrClosed) && !errors.Is(err, context.Canceled) {
				t.Errorf("fault racing close: %v", err)
			}
		})
		wg.Go(func() {
			<-start
			buf := make([]byte, page)
			if ok, err := b.TryReadAt(buf, 0); err == nil {
				if ok && !bytes.Equal(buf, want) {
					t.Error("fast read racing close returned wrong data")
				}
			} else if !errors.Is(err, os.ErrClosed) {
				t.Errorf("fast read racing close: %v", err)
			}
		})
		close(start)
		fcMust(t, b.Close())
		wg.Wait()
		if _, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("teardown left the reader open: %v", err)
		}
	}
}

// A socketpair exercises the real handler and backing without kernel UFFD.
// Once the backing has supplied a page the copy ioctl must fail with ENOTTY.
func fcTriggerUFFDRead(t *testing.T, d *fcUFFDTestDriver) {
	t.Helper()
	var msg [32]byte
	msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
	_, err := unix.Write(d.peer, msg[:])
	fcMust(t, err)
	select {
	case <-d.fenced:
	case <-time.After(3 * time.Second):
		t.Fatal("pager did not finish the synthetic fault")
	}
	if stats := d.h.Stats(); !errors.Is(d.h.Err(), unix.ENOTTY) || stats.CopyIoctls-stats.PrefillIoctls != 1 {
		t.Fatalf("fault failed before copying a RAM page: %v, %+v", d.h.Err(), d.h.Stats())
	}
}

func TestFCLifecyclePhaseTrace(t *testing.T) {
	for _, state := range []string{"disabled", "enabled"} {
		t.Run(state, func(t *testing.T) {
			f, cycle, i := fcCycleFixture(t)
			fcMust(t, f.Remove(t.Context(), i))
			ctx := t.Context()
			rec := phasetrace.NewRecorder("lifecycle", 64)
			if state == "enabled" {
				ctx = phasetrace.WithRecorder(ctx, rec)
			}
			_, err := f.Provision(ctx, i, core.Storage{})
			fcMust(t, err)
			cycle.setPage(0, 0x6a)
			pause := SuspensionIntent{Origin: "ready", OperationKey: "pause", FreezeKey: "pause"}
			fcMust(t, f.PauseResident(ctx, i, pause))
			snap := fcCycleSnapshot(i, "trace")
			_, err = f.CaptureSuspended(ctx, i, snap.ID, SuspensionIntent{Origin: "paused", OperationKey: "capture", FreezeKey: pause.FreezeKey})
			fcMust(t, err)
			fcMust(t, f.Remove(ctx, i))
			d := fcUseUFFDTestDriver(t, f)
			// A nil remote hook must preserve the local FCSDC1 pager.
			ctx = WithRemoteRangeReader(ctx, nil)
			fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, snap, SuspensionIntent{Origin: "hibernated", OperationKey: "restore", FreezeKey: pause.FreezeKey}))
			ready := rec.Breakdown()
			if state == "enabled" {
				// The synthetic fd rejects speculative ioctls too. There
				// must still be no demand copies at the startup boundary.
				if copies, ok := ready["count/uffd/copy_ioctls"]; !ok || copies != ready["count/uffd/prefill_ioctls"] {
					t.Fatalf("unexpected startup copies: %v", ready)
				}
				for _, key := range []string{"faults", "zero_ioctls", "pages_copied", "pages_zeroed", "prefetch_pages"} {
					if count, ok := ready["count/uffd/"+key]; !ok || count != 0 {
						t.Fatalf("before first fault, missing or nonzero %s: %v", key, ready)
					}
				}
			}
			fcTriggerUFFDRead(t, d)
			if rec.Breakdown()["count/uffd/copy_ioctls"] != ready["count/uffd/copy_ioctls"] {
				t.Fatal("a post-ready page fault changed the startup snapshot")
			}
			fcMust(t, f.Remove(ctx, i))
			if state == "disabled" {
				if len(rec.Spans()) != 0 || phasetrace.FromContext(ctx) != nil {
					t.Fatalf("unrequested spans: %+v", rec.Spans())
				}
				return
			}
			startup := []string{"resources", "network", "disk", "vmm_restore", "envd_health", "app_ready"}
			got := rec.Breakdown()
			for category, names := range map[string][]string{
				phasetrace.CategoryCreate:    startup,
				phasetrace.CategoryRestore:   startup,
				phasetrace.CategoryHibernate: {"pause_vm", "snapshot_create", "encode_diff"},
				phasetrace.CategoryUFFD:      {"uffd_setup", "chunk_read"},
			} {
				for _, name := range names {
					if _, ok := got[category+"/"+name]; !ok {
						t.Errorf("missing %s/%s in %v", category, name, got)
					}
				}
			}
		})
	}
}

func TestFCRemoteRangeRestore(t *testing.T) {
	// The fixture's VMM maps only the first 64 KiB, so reserve a single
	// populated MiB and leave the rest of the declared VM's RAM sparse.
	block := bytes.Repeat([]byte{0x42}, 1<<20)
	zero := make([]byte, len(block))
	chunks := make([][]byte, 512)
	chunks[0] = block
	for j := 1; j < len(chunks); j++ {
		chunks[j] = zero
	}
	data := fcRangeWire(t, chunks, 1<<20, checkpointstore.EncodeRangeChunkOptions{Zstd: true, SparseZeros: true})
	for _, mode := range []string{fcHibernationModeDiff, fcHibernationModeFull} {
		t.Run(mode, func(t *testing.T) {
			f, cycle, i := fcCycleFixture(t)
			cycle.setPage(0, 0x42)
			disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
			fcPut(t, disk, 3<<20, []byte("range restore"))
			wantDisk := fcBytes(t, disk)
			if mode == fcHibernationModeFull {
				fcMust(t, os.Rename(f.template, f.template+".offline"))
			}
			snap, _ := fcHibernate(t, f, i, "range")
			source := filepath.Join(f.w.config.Home, "snapshots", snap.ID)
			m, err := readFCHibernation(source)
			fcMust(t, err)
			if m.Mode != mode {
				t.Fatalf("expected %s capture: %+v", mode, m)
			}
			// Only state and disk are staged for a remote-memory restore.
			fcMust(t, os.Remove(filepath.Join(source, m.MemPayload.File)))
			if mode == fcHibernationModeDiff {
				fcMust(t, os.Rename(filepath.Join(f.template, "snapshot.mem"), filepath.Join(f.template, "offline.mem")))
			}
			d := fcUseUFFDTestDriver(t, f)
			i.ID, i.AccessToken = "fork", strings.Repeat("b", 64)
			small := fcRangeWire(t, chunks[:1], 1<<20, checkpointstore.EncodeRangeChunkOptions{Zstd: true})
			rejected := fcRangeReader(t, small)
			_, err = f.Restore(WithRemoteRangeReader(t.Context(), rejected), i, core.Storage{}, snap)
			var startup *StartupError
			if !errors.As(err, &startup) || startup.NativeStarted() || d.calls != 0 || !strings.Contains(err.Error(), "size mismatch") {
				t.Fatalf("remote RAM geometry not checked before startup: %v", err)
			}
			if _, err := rejected.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("rejected image leaked its range reader: %v", err)
			}
			// Another VM's local demand holds background hydration while
			// this restore starts and services its first remote fault.
			firecracker.AcquireUFFDDemand()
			defer firecracker.ReleaseUFFDDemand()
			r := fcRangeReader(t, data)
			before := r.Stats().RangeRequests
			ctx, holder := BindRemoteRangeReader(t.Context(), r)
			_, err = f.Restore(ctx, i, core.Storage{}, snap)
			fcMust(t, err)
			if holder.Take() != nil {
				t.Fatal("caller still owns the active pager's range reader")
			}
			if d.input.Mem != "" || r.Stats().RangeRequests != before || d.calls != 1 {
				t.Fatalf("not a lazy remote restore: %+v, %+v", d.input, r.Stats())
			}
			for _, path := range []string{filepath.Join(f.materializedSnapshotDir(i.ID), "snapshot.mem"), filepath.Join(f.vmDir(i.ID), fcParentMemName)} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("unexpected private memory file %s: %v", path, err)
				}
			}
			fcAssertImage(t, d.input.State, []byte("captured state"), firecracker.RestoreInputMode)
			fcAssertImage(t, filepath.Join(f.vmDir(i.ID), "rootfs.ext4"), wantDisk, 0600)
			origin, err := f.readVMOrigin(i.ID)
			fcMust(t, err)
			if !origin.DirtyBitmapReset || !origin.DetachedBacking || origin.ParentMemPayload != nil || origin.ParentFullMemPath != "" {
				t.Fatalf("remote restore retained a nonexistent local parent: %+v", origin)
			}
			if st := f.w.resources.Status(); st.CommittedDiskBytes != SandboxDiskDemand(i.DiskSizeMB)+m.StateLogicalBytes+int64(len(block)) || st.CommittedDiskInodes != f.w.resources.SandboxHostInodeDemand()+3 {
				t.Fatalf("remote restore did not reserve only its non-zero RAM and hydration inode: %+v", st)
			}
			fcTriggerUFFDRead(t, d)
			if r.Stats().RangeRequests != before+1 {
				t.Fatalf("fault did not fetch exactly one remote chunk: %+v", r.Stats())
			}
			fcMust(t, f.Remove(t.Context(), i))
			if _, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("range reader survived pager teardown: %v", err)
			}
		})
	}
}
