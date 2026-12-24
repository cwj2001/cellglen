//go:build linux

package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func fcRangeReader(t *testing.T, data []byte) *checkpointstore.RangeChunkReader {
	t.Helper()
	r, err := checkpointstore.OpenRangeChunkReader(t.Context(), fcRangeObject(data), "uffd/ram", checkpointstore.RangeChunkReaderOptions{InitialTailReadBytes: checkpointstore.RangeChunkFooterSize})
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
	want, err := EncodeMemoryToRangeChunkObject(t.Context(), mem, size, chunk)
	fcMust(t, err)
	dst, err := os.CreateTemp(dir, "range")
	fcMust(t, err)
	defer dst.Close()
	fcMust(t, os.Remove(dst.Name()))
	n, sha, err := EncodeMemoryToRangeChunkFile(t.Context(), mem, dst, size, chunk)
	fcMust(t, err)
	_, err = dst.Seek(0, io.SeekStart)
	fcMust(t, err)
	got, err := io.ReadAll(dst)
	fcMust(t, err)
	if !bytes.Equal(got, want) || n != int64(len(want)) || sha != digestBytes(want) {
		t.Fatalf("encoded %d bytes (file %d), sha=%s; want %d bytes, sha=%s", n, len(got), sha, len(want), digestBytes(want))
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
		if _, _, err := EncodeMemoryToRangeChunkFile(t.Context(), tc.mem, tc.dst, tc.size, tc.chunk); !errors.Is(err, checkpointstore.ErrInvalid) {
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
	data, err := EncodeMemoryToRangeChunkObject(t.Context(), file, int64(len(want)), chunk)
	fcMust(t, err)
	if off, err := file.Seek(0, io.SeekCurrent); err != nil || off != int64(len(want)) {
		t.Fatalf("encoder moved the borrowed file offset: %d, %v", off, err)
	}
	recorder := phasetrace.NewRecorder("fault", 32)
	ctx, cancel := context.WithCancel(phasetrace.WithRecorder(t.Context(), recorder))
	reader := fcRangeReader(t, data)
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
	owned, err := NewRangeChunkUFFDBacking(t.Context(), fcRangeReader(t, data), base, false)
	fcMust(t, err)
	fcMust(t, owned.Close())
	if err := base.ReadAt(buf, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("owned base survived close: %v", err)
	}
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
	data, err := checkpointstore.EncodeRangeChunkedObject([][]byte{bytes.Repeat([]byte{1}, page)}, page, checkpointstore.EncodeRangeChunkOptions{})
	fcMust(t, err)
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
	if deadline, ok := readCtx.Deadline(); !ok || time.Until(deadline) > rangeChunkFaultTimeout {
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
	data, err := checkpointstore.EncodeRangeChunkedObject([][]byte{want[:page/2], want[page/2 : page+1], want[page+1:]}, page, checkpointstore.EncodeRangeChunkOptions{SparseZeros: true})
	fcMust(t, err)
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
	if !errors.Is(d.h.Err(), unix.ENOTTY) || d.h.Stats().CopyIoctls != 1 {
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
			if state == "enabled" {
				ready := rec.Breakdown()
				for _, key := range []string{"faults", "copy_ioctls", "zero_ioctls", "pages_copied", "pages_zeroed", "prefetch_pages"} {
					if count, ok := ready["count/uffd/"+key]; !ok || count != 0 {
						t.Fatalf("before first fault, missing or nonzero %s: %v", key, ready)
					}
				}
			}
			fcTriggerUFFDRead(t, d)
			if rec.Breakdown()["count/uffd/copy_ioctls"] != 0 {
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
	// Model the declared VM with one repeated compressible MiB. The fixture's
	// VMM maps only the first 64 KiB, so no full guest RAM buffer is needed.
	block := bytes.Repeat([]byte{0x42}, 1<<20)
	chunks := make([][]byte, 512)
	for j := range chunks {
		chunks[j] = block
	}
	data, err := checkpointstore.EncodeRangeChunkedObject(chunks, 1<<20, checkpointstore.EncodeRangeChunkOptions{Zstd: true})
	fcMust(t, err)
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
			small, err := checkpointstore.EncodeRangeChunkedObject(chunks[:1], 1<<20, checkpointstore.EncodeRangeChunkOptions{Zstd: true})
			fcMust(t, err)
			rejected := fcRangeReader(t, small)
			_, err = f.Restore(WithRemoteRangeReader(t.Context(), rejected), i, core.Storage{}, snap)
			var startup *StartupError
			if !errors.As(err, &startup) || startup.NativeStarted() || d.calls != 0 || !strings.Contains(err.Error(), "size mismatch") {
				t.Fatalf("remote RAM geometry not checked before startup: %v", err)
			}
			if _, err := rejected.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("rejected image leaked its range reader: %v", err)
			}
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
			if st := f.w.resources.Status(); st.CommittedDiskBytes != SandboxDiskDemand(i.DiskSizeMB)+m.StateLogicalBytes || st.CommittedDiskInodes != f.w.resources.SandboxHostInodeDemand()+2 {
				t.Fatalf("remote restore charged for local RAM: %+v", st)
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
