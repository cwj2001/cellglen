//go:build linux

package firecracker

import (
	"bytes"
	"errors"
	"io"
	"math/bits"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSharedMemfdSealsAndRoundTrip(t *testing.T) {
	const pageSize = 4096
	const size = 3 * pageSize
	f, err := CreateSealedMemfd("guest", size)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != size {
		t.Fatalf("size = %d, want %d", info.Size(), size)
	}
	const wantSeals = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_SEAL
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || seals&wantSeals != wantSeals {
		t.Fatalf("seals = %#x, want %#x: %v", seals, wantSeals, err)
	}
	for _, n := range []int64{size - 1, size + 1} {
		if err := unix.Ftruncate(int(f.Fd()), n); !errors.Is(err, unix.EPERM) {
			t.Fatalf("truncate to %d: got %v, want EPERM", n, err)
		}
	}

	data := make([]byte, size)
	data[0], data[size-1] = 0x1a, 0x2b
	if _, err := f.WriteAt(data, 0); err != nil {
		t.Fatal(err)
	}
	var offsets []int64
	err = StreamDirtyRangesFromMemfd(f, []byte{0b101}, pageSize, func(off int64, page []byte) error {
		offsets = append(offsets, off)
		if !bytes.Equal(page, data[off:off+pageSize]) {
			t.Fatalf("wrong page at offset %d", off)
		}
		return nil
	})
	if err != nil || !slices.Equal(offsets, []int64{0, 2 * pageSize}) {
		t.Fatalf("offsets = %v, err = %v", offsets, err)
	}
}

type sharedMemfdReader struct {
	*bytes.Reader
	reads [][2]int64
}

func (r *sharedMemfdReader) ReadAt(p []byte, off int64) (int, error) {
	r.reads = append(r.reads, [2]int64{off, int64(len(p))})
	n, err := r.Reader.ReadAt(p, off)
	if off+int64(n) == r.Size() {
		err = io.EOF
	}
	return n, err
}

func TestSharedMemfdBitOrderAndRuns(t *testing.T) {
	r := &sharedMemfdReader{Reader: bytes.NewReader([]byte("abcdefghijklmnopqrstuvwxyz"))}
	bitmap := []byte{0b11000010, 0b00000011, 0, 0b10}
	var got []byte
	err := StreamDirtyRangesFromMemfd(r, bitmap, 1, func(off int64, page []byte) error {
		if len(page) != 1 || off != int64(page[0]-'a') {
			t.Fatalf("offset %d: got %q", off, page)
		}
		got = append(got, page[0])
		return nil
	})
	if err != nil || string(got) != "bghijz" {
		t.Fatalf("pages = %q, err = %v", got, err)
	}
	if want := [][2]int64{{1, 1}, {6, 4}, {25, 1}}; !slices.Equal(r.reads, want) {
		t.Fatalf("reads = %v, want %v", r.reads, want)
	}
}

func TestSharedMemfdBoundedReads(t *testing.T) {
	for _, pageSize := range []int{4096, 2 << 20} {
		chunk := max(1<<20, pageSize)
		bitmap := append(bytes.Repeat([]byte{0xff}, chunk/pageSize/8), 1)
		if pageSize == chunk {
			bitmap[0] = 3
		}
		r := &sharedMemfdReader{Reader: bytes.NewReader(make([]byte, chunk+pageSize))}
		var next int64
		err := StreamDirtyRangesFromMemfd(r, bitmap, pageSize, func(off int64, page []byte) error {
			if off != next || len(page) != pageSize {
				t.Fatalf("page at %d, length %d; want %d, %d", off, len(page), next, pageSize)
			}
			next += int64(pageSize)
			return nil
		})
		want := [][2]int64{{0, int64(chunk)}, {int64(chunk), int64(pageSize)}}
		if err != nil || next != r.Size() || !slices.Equal(r.reads, want) {
			t.Fatalf("page size %d: emitted %d bytes, reads %v, err = %v", pageSize, next, r.reads, err)
		}
	}
}

func TestSharedMemfdEmitError(t *testing.T) {
	r := &sharedMemfdReader{Reader: bytes.NewReader([]byte("abcd"))}
	stop := errors.New("stop")
	calls := 0
	err := StreamDirtyRangesFromMemfd(r, []byte{0b1011}, 1, func(int64, []byte) error {
		calls++
		return stop
	})
	if err != stop || calls != 1 || len(r.reads) != 1 {
		t.Fatalf("err = %v, callbacks = %d, reads = %v", err, calls, r.reads)
	}
}

func TestSharedMemfdInvalidArgs(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
	}{{"", 1}, {"guest", 0}, {"guest", -1}} {
		if f, err := CreateSealedMemfd(tc.name, tc.size); err == nil {
			f.Close()
			t.Errorf("accepted name %q, size %d", tc.name, tc.size)
		}
	}
	r := &sharedMemfdReader{Reader: bytes.NewReader(nil)}
	emit := func(int64, []byte) error { t.Fatal("unexpected page"); return nil }
	if StreamDirtyRangesFromMemfd(nil, nil, 1, emit) == nil || StreamDirtyRangesFromMemfd(r, nil, 1, nil) == nil {
		t.Error("accepted nil reader or callback")
	}
	for _, size := range []int{-1, 0, 3} {
		if StreamDirtyRangesFromMemfd(r, nil, size, emit) == nil {
			t.Errorf("accepted page size %d", size)
		}
	}
	if bits.UintSize == 64 {
		err := StreamDirtyRangesFromMemfd(r, []byte{4}, 1<<(bits.UintSize-2), emit)
		if err == nil || len(r.reads) != 0 {
			t.Errorf("offset overflow: err = %v, reads = %v", err, r.reads)
		}
	}
}

func TestSharedMemfdShortRead(t *testing.T) {
	err := StreamDirtyRangesFromMemfd(bytes.NewReader([]byte("abc")), []byte{2}, 2, func(int64, []byte) error {
		t.Fatal("emitted incomplete page")
		return nil
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v, want unexpected EOF", err)
	}
}

func TestSharedMemfdSnapshotLoadPayload(t *testing.T) {
	for _, tc := range []struct{ path, want string }{{"", JailUFFDSock}, {"/run/custom.sock", "/run/custom.sock"}} {
		want := map[string]any{
			"snapshot_path":         jailState,
			"mem_backend":           map[string]string{"backend_type": "SharedMemfd", "backend_path": tc.want},
			"enable_diff_snapshots": true,
			"resume_vm":             true,
			"network_overrides":     []map[string]string{{"iface_id": "eth0", "host_dev_name": "tap0"}},
		}
		if got := SnapshotLoadSharedMemfdPayload(tc.path); !reflect.DeepEqual(got, want) {
			t.Errorf("path %q: got %#v, want %#v", tc.path, got, want)
		}
	}
}
