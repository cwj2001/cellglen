//go:build linux

package firecracker

import (
	"bytes"
	"errors"
	"io"
	"math/bits"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestResolveSharedMemfd(t *testing.T) {
	for _, tc := range []struct {
		mode, version string
		enabled, fail bool
	}{
		{"", "v1.19.0", false, false},
		{"off", "v1.19.0", false, false},
		{"invalid", "v1.19.0", false, true},
		{"auto", "Firecracker v1.17.0\nSupported snapshot data versions: v1.19.0", false, false},
		{"on", "Firecracker v1.17.0", false, true},
		{"auto", "Firecracker v1.19.0\nSupported snapshot data versions: v1.17.0", true, false},
		{" ON ", "v1.19.0", true, false},
		{"auto", "v1.19.0-rc.1", false, false},
		{"auto", "v1.9.20", false, false},
		{"auto", "1.100.0", true, false},
		{"on", "Firecracker v2.0.0+local", true, false},
		{"auto", "unsupported v1.20.0", false, false},
		{"on", "v1.19.0oops", false, true},
		{"auto", "", false, false},
		{"on", "", false, true},
	} {
		t.Run(tc.mode+"/"+strings.Split(tc.version, "\n")[0], func(t *testing.T) {
			calls := 0
			got, err := ResolveSharedMemfdWithSafety(tc.mode, func() (string, error) {
				calls++
				if tc.version == "" {
					return "", os.ErrNotExist
				}
				return tc.version, nil
			}, func() error {
				if !tc.enabled {
					t.Fatal("checked host THP policy before selecting a supported VMM")
				}
				return nil
			})
			if got != tc.enabled || (err != nil) != tc.fail {
				t.Fatalf("enabled=%v error=%v", got, err)
			}
			if (tc.mode == "" || tc.mode == "off" || tc.mode == "invalid") && calls != 0 {
				t.Fatal("probed for a disabled or invalid mode")
			}
			if tc.mode == "on" && tc.fail && !strings.Contains(err.Error(), "1.19.0") {
				t.Fatalf("missing version requirement: %v", err)
			}
		})
	}
}

func TestSharedMemfdHostTHPSafety(t *testing.T) {
	probe := func() (string, error) { return "Firecracker v1.19.0", nil }
	for _, tc := range []struct {
		name, release, policy string
		readErr               error
		skipSysfs, safe       bool
	}{
		{"never", "5.14.0-427.el9.x86_64", "always within_size advise [never] deny force\n", nil, false, true},
		{"advise", "6.3.12", "always within_size [advise] never deny force", nil, false, true},
		{"always", "6.3.99", "[always] within_size advise never deny force", nil, false, false},
		{"within_size", "5.15.0", "always [within_size] advise never deny force", nil, false, false},
		{"force", "6.3", "always within_size advise never deny [force]", nil, false, false},
		{"unreadable", "6.1.0", "", os.ErrPermission, false, false},
		{"unselected", "6.3.0", "always within_size advise never deny force", nil, false, false},
		{"ambiguous", "6.3.0", "[never] [force]", nil, false, false},
		{"unknown", "6.3.0", "never advise [unknown]", nil, false, false},
		{"fixed", "6.4.0", "[always]", nil, true, true},
		{"later-minor", "6.10.2-custom", "", os.ErrNotExist, true, true},
		{"later-major", "7.0.0", "[force]", nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func() error {
				return checkSharedMemfdHostTHPSafety(func(uts *unix.Utsname) error {
					copy(uts.Release[:], tc.release)
					return nil
				}, func(path string) ([]byte, error) {
					if tc.skipSysfs || path != "/sys/kernel/mm/transparent_hugepage/shmem_enabled" {
						t.Fatalf("unexpected sysfs read on %s: %s", tc.release, path)
					}
					return []byte(tc.policy), tc.readErr
				})
			}
			for _, mode := range []string{"auto", "on"} {
				enabled, err := ResolveSharedMemfdWithSafety(mode, probe, check)
				if enabled != tc.safe || (err != nil) != (!tc.safe && mode == "on") {
					t.Fatalf("%s: enabled=%t error=%v", mode, enabled, err)
				}
				if err != nil {
					for _, detail := range []string{"6.4", "shmem_enabled", "khugepaged", "zero"} {
						if !strings.Contains(err.Error(), detail) {
							t.Errorf("missing %q in safety error: %v", detail, err)
						}
					}
					if tc.readErr != nil && !errors.Is(err, tc.readErr) {
						t.Errorf("lost sysfs error: %v", err)
					}
				}
			}
		})
	}
}

func TestSharedMemfdUnknownKernel(t *testing.T) {
	for _, release := range []string{"", "6", "6.invalid", "invalid.4"} {
		err := checkSharedMemfdHostTHPSafety(func(uts *unix.Utsname) error {
			if release == "" {
				return unix.EIO
			}
			copy(uts.Release[:], release)
			return nil
		}, func(string) ([]byte, error) {
			t.Fatal("read sysfs for an unknown kernel")
			return nil, nil
		})
		if err == nil || release == "" && !errors.Is(err, unix.EIO) {
			t.Errorf("kernel release %q: %v", release, err)
		}
	}
}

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
			"snapshot_path":     jailState,
			"mem_backend":       map[string]string{"backend_type": "SharedMemfd", "backend_path": tc.want},
			"huge_pages":        "None",
			"track_dirty_pages": true,
			"resume_vm":         true,
			"network_overrides": []map[string]string{{"iface_id": "eth0", "host_dev_name": "tap0"}},
		}
		if got := SnapshotLoadSharedMemfdPayload(tc.path); !reflect.DeepEqual(got, want) {
			t.Errorf("path %q: got %#v, want %#v", tc.path, got, want)
		}
	}
}
