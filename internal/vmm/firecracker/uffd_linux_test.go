//go:build linux

package firecracker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func uffdMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestUFFDLinuxABI(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want uintptr
	}{
		{"msg", unsafe.Sizeof(uffdMsg{}), 32}, {"msg.arg", unsafe.Offsetof(uffdMsg{}.arg), 8},
		{"range", unsafe.Sizeof(uffdioRange{}), 16}, {"api", unsafe.Sizeof(uffdioAPI{}), 24},
		{"register", unsafe.Sizeof(uffdioRegister{}), 32}, {"copy", unsafe.Sizeof(uffdioCopy{}), 40},
		{"zeropage", unsafe.Sizeof(uffdioZeropage{}), 32}, {"copy.copy", unsafe.Offsetof(uffdioCopy{}.copy), 32},
		{"zeropage.zeropage", unsafe.Offsetof(uffdioZeropage{}.zeropage), 24},
		{"UFFD_API", UFFD_API, 0xaa}, {"MISSING", UFFDIO_REGISTER_MODE_MISSING, 1},
		{"API", UFFDIO_API, 0xc018aa3f}, {"REGISTER", UFFDIO_REGISTER, 0xc020aa00},
		{"UNREGISTER", UFFDIO_UNREGISTER, 0x8010aa01}, {"WAKE", UFFDIO_WAKE, 0x8010aa02},
		{"COPY", UFFDIO_COPY, 0xc028aa03}, {"ZEROPAGE", UFFDIO_ZEROPAGE, 0xc020aa04},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %#x; linux/userfaultfd.h requires %#x", tc.name, tc.got, tc.want)
		}
	}
	if [5]byte{UFFD_EVENT_PAGEFAULT, UFFD_EVENT_FORK, UFFD_EVENT_REMAP, UFFD_EVENT_REMOVE, UFFD_EVENT_UNMAP} != [5]byte{0x12, 0x13, 0x14, 0x15, 0x16} {
		t.Fatal("wrong event numbers")
	}
	m := uffdMsg{arg: [3]uint64{1, 0x1234567812345678, 9}}
	if start, end := m.removeRange(); m.pagefaultFlags() != 1 || m.pagefaultAddress() != 0x1234567812345678 || start != 1 || end != 0x1234567812345678 {
		t.Fatal("incorrect event union layout")
	}
}

func TestUFFDSnapshotLoadPayload(t *testing.T) {
	for _, tc := range []struct {
		backend          MemBackend
		path, kind, want string
	}{
		{MemBackendFile, "/ignored", "File", "/restore/snapshot.mem"},
		{MemBackendUffd, "", "Uffd", "/run/uffd.sock"},
		{MemBackendUffd, "/jail/custom.sock", "Uffd", "/jail/custom.sock"},
	} {
		body, err := json.Marshal(SnapshotLoadPayload(tc.backend, tc.path))
		uffdMust(t, err)
		var got, want any
		uffdMust(t, json.Unmarshal(body, &got))
		uffdMust(t, json.Unmarshal([]byte(fmt.Sprintf(`{
			"snapshot_path":"/restore/snapshot.state",
			"mem_backend":{"backend_type":%q,"backend_path":%q},
			"track_dirty_pages":true,"resume_vm":true,
			"network_overrides":[{"iface_id":"eth0","host_dev_name":"tap0"}]}`, tc.kind, tc.want)), &want))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("wrong load request: %s", body)
		}
	}
}

func TestUFFDResolveMemBackend(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		probe error
		want  MemBackend
		calls int
	}{
		{"", unix.EPERM, MemBackendFile, 0}, {"file", nil, MemBackendFile, 0}, {"FILE", nil, MemBackendFile, 0},
		{"  AuTo\t", nil, MemBackendUffd, 1}, {"auto", unix.EPERM, MemBackendFile, 1},
		{"auto", unix.EACCES, MemBackendFile, 1}, {"auto", fmt.Errorf("syscall: %w", unix.ENOSYS), MemBackendFile, 1},
		{"auto", unix.EMFILE, "", 1}, {"uffd", nil, MemBackendUffd, 1}, {" UFFD ", unix.EPERM, "", 1},
		{"uffd", unix.ENOSYS, "", 1}, {"uffd", unix.EACCES, "", 1}, {"invalid", nil, "", 0},
	} {
		calls := 0
		got, reason, err := ResolveMemBackend(tc.raw, func() error { calls++; return tc.probe })
		wantReason := ""
		if tc.want == MemBackendFile && tc.calls > 0 {
			wantReason = tc.probe.Error()
		}
		if got != tc.want || calls != tc.calls || reason != wantReason || (err != nil) != (tc.want == "") || err != nil && tc.probe != nil && !errors.Is(err, tc.probe) {
			t.Errorf("%q probe %v: got (%q, %q, %v), calls=%d", tc.raw, tc.probe, got, reason, err, calls)
		}
	}
	t.Setenv("CELLGLEN_FC_MEM_BACKEND", "bad")
	if _, _, err := ResolveMemBackendFromEnv(); err == nil {
		t.Fatal("invalid environment was accepted")
	}
}

func TestMemBackendSettingIgnoresBlankOverrides(t *testing.T) {
	for _, tc := range []struct {
		configured string
		env        string
		want       MemBackend
		probe      error
	}{
		{"uffd", "", MemBackendUffd, nil},
		{"uffd", " \t\n", MemBackendUffd, nil},
		{"", "\u00a0", MemBackendFile, unix.EPERM},
		{"uffd", "file", MemBackendFile, unix.EPERM},
		{"file", "uffd", MemBackendUffd, nil},
		{"file", "auto", MemBackendUffd, nil},
		{"file", "auto", MemBackendFile, unix.EPERM},
	} {
		t.Setenv(MemBackendEnv, tc.env)
		got, _, err := ResolveMemBackend(MemBackendSetting(tc.configured), func() error { return tc.probe })
		if err != nil || got != tc.want {
			t.Errorf("configured %q, env %q, probe %v: got %q, %v; want %q", tc.configured, tc.env, tc.probe, got, err, tc.want)
		}
	}
}

const uffdTestAddr = uint64(0x40000000)

func uffdFile(t *testing.T, pages int, data map[int]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	file, err := os.Create(path)
	uffdMust(t, err)
	defer file.Close()
	page := os.Getpagesize()
	uffdMust(t, file.Truncate(int64(pages*page)))
	for idx, value := range data {
		_, err = file.WriteAt(bytes.Repeat([]byte{value}, page), int64(idx*page))
		uffdMust(t, err)
	}
	uffdMust(t, file.Sync())
	return path
}

func uffdOpen(t *testing.T, path string) *SparseFileUFFDBacking {
	t.Helper()
	b, err := OpenSparseFileUFFDBacking(path)
	uffdMust(t, err)
	return b
}

func uffdFDCount(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	uffdMust(t, err)
	return len(fds)
}

func uffdConnect(t *testing.T, path string) int {
	t.Helper()
	dir, err := unix.Open(filepath.Dir(path), unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_PATH, 0)
	uffdMust(t, err)
	defer unix.Close(dir)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	uffdMust(t, err)
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/%s", dir, filepath.Base(path))}); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	return fd
}

func uffdSend(t *testing.T, path string, payload []byte, fds ...int) {
	t.Helper()
	conn := uffdConnect(t, path)
	defer unix.Close(conn)
	var control []byte
	if len(fds) != 0 {
		control = unix.UnixRights(fds...)
	}
	uffdMust(t, unix.Sendmsg(conn, payload, control, nil, unix.MSG_NOSIGNAL))
}

func uffdJSON(t *testing.T, mappings ...UFFDMemoryMapping) []byte {
	t.Helper()
	data, err := json.Marshal(mappings)
	uffdMust(t, err)
	return data
}

func uffdWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("UFFD handler did not make progress")
	}
}

func uffdStartTest(t *testing.T, path string, b UFFDBacking, opts ...UFFDOption) *UFFDHandler {
	t.Helper()
	h, err := NewUFFDHandler(path, b, opts...)
	if err != nil {
		b.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func uffdSocketPair(t *testing.T) [2]int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	uffdMust(t, err)
	return pair
}

func uffdAttach(t *testing.T, h *UFFDHandler, mappings ...UFFDMemoryMapping) int {
	t.Helper()
	pair := uffdSocketPair(t)
	uffdSend(t, h.SocketPath(), uffdJSON(t, mappings...), pair[0])
	uffdMust(t, unix.Close(pair[0]))
	uffdWait(t, h.Ready())
	uffdMust(t, h.Err())
	return pair[1]
}

func TestUFFDHandshakeRejectsInvalidInput(t *testing.T) {
	page := uint64(os.Getpagesize())
	one := UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: page}
	valid := uffdJSON(t, one)
	mapping := func(addr, n, off, pageSize uint64) []byte {
		return uffdJSON(t, UFFDMemoryMapping{BaseHostVirtAddr: addr, Size: n, Offset: off, PageSize: pageSize})
	}
	mem := uffdFile(t, 8, nil)
	for _, tc := range []struct {
		name string
		body []byte
		fds  int
	}{
		{"missing-fd", valid, 0}, {"two-fds", valid, 2}, {"truncated-control", valid, 10},
		{"empty", []byte(`[]`), 1}, {"null", []byte(`null`), 1}, {"malformed", []byte(`[!`), 1},
		{"incomplete", []byte(`[{`), 1}, {"trailing", append(bytes.Clone(valid), '1'), 1},
		{"oversized", append(bytes.Repeat([]byte(" "), 64<<10), valid...), 1},
		{"base", mapping(uffdTestAddr+1, page, 0, 0), 1}, {"size", mapping(uffdTestAddr, page+1, 0, 0), 1},
		{"zero-size", mapping(uffdTestAddr, 0, 0, 0), 1}, {"offset", mapping(uffdTestAddr, page, 1, 0), 1},
		{"small-page", mapping(uffdTestAddr, page, 0, 1), 1}, {"non-power-of-two", mapping(0, page*3, 0, 3*page), 1},
		{"page-limit", mapping(0, page, 0, 1<<31), 1},
		{"inconsistent-pages", uffdJSON(t, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: page, PageSize: page, PageSizeKiB: 2 * page}), 1},
		{"address-overflow", mapping(math.MaxUint64-page+1, page, 0, 0), 1},
		{"offset-overflow", mapping(0, page, math.MaxUint64-page+1, 0), 1},
		{"out-of-bounds", mapping(0, 2*page, 7*page, 0), 1},
		{"overlap", uffdJSON(t, one, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr - page, Size: 2 * page, Offset: page}), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := uffdFDCount(t)
			path := filepath.Join(t.TempDir(), "uffd.sock")
			h := uffdStartTest(t, path, uffdOpen(t, mem))
			pair := uffdSocketPair(t)
			fds := make([]int, tc.fds)
			for i := range fds {
				fds[i] = pair[0]
			}
			uffdSend(t, path, tc.body, fds...)
			uffdMust(t, unix.Close(pair[0]))
			uffdWait(t, h.Ready())
			if h.Err() == nil || h.Close() == nil || h.Stats().Errors != 1 {
				t.Fatalf("bad handshake succeeded: %v %+v", h.Err(), h.Stats())
			}
			// Any leaked duplicate of the sent descriptor keeps this peer alive.
			p := []unix.PollFd{{Fd: int32(pair[1]), Events: unix.POLLIN}}
			_, err := unix.Poll(p, 100)
			uffdMust(t, err)
			uffdMust(t, unix.Close(pair[1]))
			if p[0].Revents&unix.POLLHUP == 0 || uffdFDCount(t) != before {
				t.Fatalf("leaked descriptor after %s", tc.name)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("socket retained: %v", err)
			}
		})
	}
}

func TestUFFDSharedMemfdHandoff(t *testing.T) {
	page := uint64(os.Getpagesize())
	size := int64(4 * page)
	region := func(host, offset, pages uint64) UFFDMemoryMapping {
		return UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr + host*page, Offset: offset * page, Size: pages * page}
	}
	payload := uffdJSON(t, region(0, 0, 4))
	path := uffdFile(t, 4, nil)
	for _, tc := range []string{
		"take", "close", "exit", "timeout", "bad-json", "missing", "one", "three",
		"truncated", "extra-rights", "reversed", "unsealed", "wrong-size", "legacy",
		"partial", "leading-gap", "gap", "alias", "overlap",
	} {
		t.Run(tc, func(t *testing.T) {
			before := uffdFDCount(t)
			defer func() {
				if after := uffdFDCount(t); after != before {
					t.Errorf("descriptor count %d -> %d", before, after)
				}
			}()
			memSize := size
			if tc == "wrong-size" {
				memSize *= 2
			}
			var mem *os.File
			if tc == "unsealed" {
				fd, err := unix.MemfdCreate("unsealed", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
				uffdMust(t, err)
				mem = os.NewFile(uintptr(fd), "unsealed")
				defer mem.Close()
				uffdMust(t, mem.Truncate(size))
			} else {
				var err error
				mem, err = CreateSealedMemfd("guest", memSize)
				uffdMust(t, err)
				defer mem.Close()
			}
			pair := uffdSocketPair(t)
			defer unix.Close(pair[0])
			defer unix.Close(pair[1])
			rights := []int{pair[0], int(mem.Fd())}
			body := payload
			var opts []UFFDOption
			switch tc {
			case "missing":
				rights = nil
			case "one":
				rights = rights[:1]
			case "three":
				rights = append(rights, pair[0])
			case "truncated":
				rights = append(rights, pair[0], pair[0], pair[0], pair[0])
			case "reversed":
				rights[0], rights[1] = rights[1], rights[0]
			case "bad-json":
				body = []byte("[!")
			case "partial":
				body = uffdJSON(t, region(0, 0, 2))
			case "leading-gap":
				body = uffdJSON(t, region(0, 1, 3))
			case "gap":
				body = uffdJSON(t, region(0, 0, 1), region(8, 2, 2))
			case "alias":
				body = uffdJSON(t, region(0, 0, 2), region(8, 0, 2))
			case "overlap":
				body = uffdJSON(t, region(0, 0, 3), region(8, 2, 2))
			case "timeout":
				opts = append(opts, WithUFFDHandshakeTimeout(150*time.Millisecond))
			}
			sock := filepath.Join(t.TempDir(), UFFDSocketName)
			h, err := StartUFFDHandler(sock, uffdOpen(t, path), UFFDOptions{ExpectSharedMemfd: tc != "legacy"}, opts...)
			uffdMust(t, err)
			defer h.Close()
			if tc == "take" || tc == "timeout" || tc == "extra-rights" {
				conn := uffdConnect(t, sock)
				defer unix.Close(conn)
				uffdMust(t, unix.Sendmsg(conn, body[:2], unix.UnixRights(rights...), nil, 0))
				if h.TakeSharedMemfd() != nil {
					t.Fatal("exposed a descriptor before the complete mapping")
				}
				if tc == "take" {
					uffdMust(t, unix.Sendmsg(conn, body[2:], nil, nil, 0))
				} else if tc == "extra-rights" {
					uffdMust(t, unix.Sendmsg(conn, body[2:], unix.UnixRights(rights...), nil, unix.MSG_NOSIGNAL))
				}
			} else {
				uffdSend(t, sock, body, rights...)
			}
			uffdWait(t, h.Ready())
			switch tc {
			case "take":
				uffdMust(t, h.Err())
				taken := make(chan *os.File, 2)
				for range 2 {
					go func() { taken <- h.TakeSharedMemfd() }()
				}
				first, second := <-taken, <-taken
				if first == nil {
					first, second = second, first
				}
				if first == nil || second != nil {
					t.Fatal("expected exactly one owner")
				}
				defer first.Close()
				uffdMust(t, h.Close())
				uffdMust(t, ValidateSharedMemfd(first, size))
				_, err := mem.WriteAt([]byte("live"), 0)
				uffdMust(t, err)
				var got [4]byte
				_, err = first.ReadAt(got[:], 0)
				uffdMust(t, err)
				if string(got[:]) != "live" {
					t.Fatal("handoff did not retain the live guest memory")
				}
			case "exit", "close":
				uffdMust(t, h.Err())
				if tc == "exit" {
					uffdMust(t, unix.Shutdown(pair[1], unix.SHUT_RDWR))
					uffdWait(t, h.Done())
				}
				uffdMust(t, h.Close())
			case "timeout":
				if !errors.Is(h.Close(), os.ErrDeadlineExceeded) {
					t.Fatalf("partial handshake: %v", h.Err())
				}
			default:
				if h.Err() == nil {
					t.Fatal("invalid handoff accepted")
				}
			}
			if h.TakeSharedMemfd() != nil {
				t.Fatal("descriptor available after teardown or failed handshake")
			}
		})
	}
}

func TestUFFDSocketAndSplitHandshake(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	uffdMust(t, os.Mkdir(dir, 0700))
	path := filepath.Join(dir, "uffd.sock")
	mem := uffdFile(t, 1, nil)
	uffdMust(t, os.WriteFile(path, []byte("owned"), 0600))
	b := uffdOpen(t, mem)
	defer b.Close()
	if _, err := NewUFFDHandler(path, b); err == nil {
		t.Fatal("preexisting file replaced")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "owned" {
		t.Fatal("preexisting path was altered")
	}
	uffdMust(t, os.Remove(path))
	h := uffdStartTest(t, path, uffdOpen(t, mem))
	st, err := os.Lstat(h.SocketPath())
	uffdMust(t, err)
	if st.Mode() != os.ModeSocket|0600 || len(path) <= 108 || h.SocketPath() != path {
		t.Fatalf("socket mode %v, path %q", st.Mode(), h.SocketPath())
	}
	if _, err := NewUFFDHandler(path, b); err == nil {
		t.Fatal("preexisting socket replaced")
	}
	pair := uffdSocketPair(t)
	conn := uffdConnect(t, path)
	// The deprecated page_size_kib is also in bytes on the v1.17 wire.
	page := os.Getpagesize()
	payload := fmt.Appendf(nil, `[{"base_host_virt_addr":%d,"size":%d,"offset":0,"page_size":%d,"page_size_kib":%d}]`, uffdTestAddr, page, page, page)
	uffdMust(t, unix.Sendmsg(conn, payload[:2], unix.UnixRights(pair[0]), nil, 0))
	uffdMust(t, unix.Close(pair[0]))
	uffdMust(t, unix.Sendmsg(conn, payload[2:], nil, nil, 0))
	uffdMust(t, unix.Close(conn))
	uffdWait(t, h.Ready())
	uffdMust(t, h.Err())
	if h.TakeSharedMemfd() != nil {
		t.Fatal("ordinary UFFD handshake returned shared memory")
	}
	uffdMust(t, unix.Close(pair[1]))
	uffdWait(t, h.done)
	uffdMust(t, h.Close())
	uffdMust(t, h.Close())
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket retained after HUP: %v", err)
	}
}

func TestUFFDHandshakeTimeout(t *testing.T) {
	for _, connect := range []bool{false, true} {
		h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), uffdOpen(t, uffdFile(t, 1, nil)), WithUFFDHandshakeTimeout(150*time.Millisecond))
		if connect {
			fd := uffdConnect(t, h.SocketPath())
			defer unix.Close(fd)
		}
		uffdWait(t, h.Ready())
		if !errors.Is(h.Close(), os.ErrDeadlineExceeded) {
			t.Fatalf("connected=%t, timeout error: %v", connect, h.Err())
		}
	}
}

type uffdCall struct {
	kind         string
	addr, length uint64
	data         []byte
}

type uffdResult struct {
	count int64
	err   error
}

type uffdRecorder struct {
	calls     []uffdCall
	results   []uffdResult
	checkedFD bool
}

func (r *uffdRecorder) record(fd int, c uffdCall) (int64, error) {
	if !r.checkedFD {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_NONBLOCK == 0 {
			return 0, errors.New("received blocking fd")
		}
		flags, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			return 0, errors.New("received inheritable fd")
		}
		r.checkedFD = true
	}
	r.calls = append(r.calls, c)
	if len(r.results) > 0 {
		res := r.results[0]
		r.results = r.results[1:]
		return res.count, res.err
	}
	return int64(c.length), nil
}

func (r *uffdRecorder) copy(fd int, addr uint64, data []byte) (int64, error) {
	if uintptr(unsafe.Pointer(&data[0]))%uintptr(os.Getpagesize()) != 0 {
		return 0, errors.New("unaligned UFFD copy buffer")
	}
	return r.record(fd, uffdCall{"copy", addr, uint64(len(data)), bytes.Clone(data)})
}
func (r *uffdRecorder) zero(fd int, addr, length uint64) (int64, error) {
	return r.record(fd, uffdCall{"zero", addr, length, nil})
}
func (r *uffdRecorder) wake(fd int, addr, length uint64) error {
	_, err := r.record(fd, uffdCall{"wake", addr, length, nil})
	return err
}

func uffdFault(page uint64) uffdMsg {
	return uffdMsg{event: UFFD_EVENT_PAGEFAULT, arg: [3]uint64{1, uffdTestAddr + page*uint64(os.Getpagesize()) + 37}}
}

func uffdSendEvents(t *testing.T, fd int, events ...uffdMsg) {
	t.Helper()
	wire := make([]byte, len(events)*32)
	for i, msg := range events {
		wire[i*32] = msg.event
		for j, v := range msg.arg {
			binary.NativeEndian.PutUint64(wire[i*32+8+j*8:], v)
		}
	}
	n, err := unix.Write(fd, wire)
	uffdMust(t, err)
	if n != len(wire) {
		t.Fatalf("short event write %d/%d", n, len(wire))
	}
}

// Wait for EOF after the last event before inspecting the recorder. This is
// also a test that HUP does not discard data queued ahead of it.
func uffdRun(t *testing.T, b UFFDBacking, mappings []UFFDMemoryMapping, events []uffdMsg, results []uffdResult, opts ...UFFDOption) ([]uffdCall, UFFDStats, error) {
	t.Helper()
	if mappings == nil {
		mappings = []UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr, Size: uint64(b.Size())}}
	}
	ops := &uffdRecorder{results: results}
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, append(opts, withUFFDOps(ops))...)
	peer := uffdAttach(t, h, mappings...)
	uffdSendEvents(t, peer, events...)
	uffdMust(t, unix.Close(peer))
	uffdWait(t, h.done)
	return ops.calls, h.Stats(), h.Close()
}

func uffdExpectCalls(t *testing.T, calls []uffdCall, want ...string) {
	t.Helper()
	page := uint64(os.Getpagesize())
	got := make([]string, len(calls))
	for i, c := range calls {
		if c.addr%page != 0 || c.length%page != 0 {
			t.Fatalf("unaligned %s: %#x+%d", c.kind, c.addr, c.length)
		}
		got[i] = fmt.Sprintf("%s:%d+%d", c.kind, (c.addr-uffdTestAddr)/page, c.length/page)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ioctls %v; want %v", got, want)
	}
}

func TestUFFDSparsePageIn(t *testing.T) {
	p := os.Getpagesize()
	path := uffdFile(t, 9, map[int]byte{2: 0xa2, 3: 0xa3, 4: 0, 5: 0xa5, 8: 0xa8})
	b := uffdOpen(t, path)
	fd := int(b.file.Fd())
	if first, err := unix.Seek(fd, 0, unix.SEEK_DATA); err == nil && first == int64(2*p) {
		n, zero, err := b.PlanBatch(0, int64(9*p), int64(p))
		if err != nil || !zero || n != first {
			t.Fatalf("hole planned as %d zero=%v err=%v", n, zero, err)
		}
		if end, err := unix.Seek(fd, first, unix.SEEK_HOLE); err == nil && end == int64(6*p) {
			n, zero, err = b.PlanBatch(first, int64(7*p), int64(p))
			if err != nil || zero || n != end-first {
				t.Fatalf("crossed data boundary: %d zero=%v err=%v", n, zero, err)
			}
		}
	}
	calls, stats, err := uffdRun(t, b, nil, []uffdMsg{uffdFault(0), uffdFault(2), uffdFault(4), uffdFault(5), uffdFault(6), uffdFault(8)}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, "zero:0+2", "copy:2+2", "zero:4+1", "copy:5+1", "zero:6+2", "copy:8+1")
	data, err := os.ReadFile(path)
	uffdMust(t, err)
	for _, c := range calls {
		off := c.addr - uffdTestAddr
		if c.kind == "copy" && !bytes.Equal(c.data, data[off:off+c.length]) {
			t.Errorf("copy differs from backing at %d", off)
		}
	}
	if stats != (UFFDStats{Faults: 6, PagesServed: 9, PagesCopied: 4, PagesZeroed: 5, CopyIoctls: 3, ZeroIoctls: 3, PrefetchPages: 3}) {
		t.Fatalf("sparse stats: %+v", stats)
	}
	if _, err := b.file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("backing not closed: %v", err)
	}
}

func TestUFFDIndexedSparsePlans(t *testing.T) {
	p := int64(os.Getpagesize())
	for _, pages := range []map[int]byte{nil, {1: 1, 2: 2, 5: 5, 8: 8, 12: 12, 15: 15}} {
		path := uffdFile(t, 16, pages)
		b := uffdOpen(t, path)
		defer b.Close()
		live, err := os.Open(path)
		uffdMust(t, err)
		defer live.Close()
		fd := int(live.Fd())
		_, err = b.file.Seek(17, 0)
		uffdMust(t, err)
		for _, page := range []int64{p, 2 * p, 4 * p, 8 * p} {
			for off := int64(0); off < b.Size(); off += page {
				boundary, err := unix.Seek(fd, off, unix.SEEK_DATA)
				hole := boundary > off
				if err == nil && !hole {
					boundary, err = unix.Seek(fd, off, unix.SEEK_HOLE)
				}
				switch err {
				case unix.ENXIO:
					boundary, hole = b.Size(), true
				case unix.EINVAL, unix.ENOTSUP:
					boundary, hole = b.Size(), false
				default:
					uffdMust(t, err)
				}
				span := (boundary - off) / page * page
				if span == 0 {
					span, hole = page, false // the first page straddles an extent
				}
				for n := page; n <= b.Size()-off; n += page {
					got, zero, err := b.PlanBatch(off, n, page)
					if err != nil || got != min(n, span) || zero != hole {
						t.Fatalf("plan %d+%d page=%d: %d zero=%t err=%v, live %d zero=%t", off, n, page, got, zero, err, min(n, span), hole)
					}
				}
			}
		}
		if _, _, err := b.PlanBatch(b.Size(), p, p); err == nil {
			t.Fatal("accepted a fault at EOF")
		}
		if pos, err := b.file.Seek(0, 1); err != nil || pos != 17 {
			t.Fatalf("planning sought on the backing: %d, %v", pos, err)
		}
	}
}

func TestUFFDIndexedSparseUnalignedAndUnsupported(t *testing.T) {
	const page = 4096
	// Neither boundary is page-aligned. Both mixed pages must be read.
	b := SparseFileUFFDBacking{size: 4 * page, boundaries: []int64{page + 1, 3*page - 1}}
	for i, wantZero := range []bool{true, false, false, true} {
		off := int64(i * page)
		if n, zero, err := b.PlanBatch(off, b.Size()-off, page); err != nil || n != page || zero != wantZero {
			t.Fatalf("page %d: %d zero=%t err=%v", i, n, zero, err)
		}
	}
	for _, errno := range []error{unix.EINVAL, unix.ENOTSUP, unix.EIO} {
		for _, failAt := range []int{1, 4} {
			calls := 0
			index, err := uffdSparseBoundaries(b.Size(), func(off int64, whence int) (int64, error) {
				calls++
				if calls == failAt {
					return -1, errno
				}
				return off + page, nil
			})
			if errno == unix.EIO {
				if !errors.Is(err, errno) {
					t.Fatalf("lost scan error: %v", err)
				}
				continue
			}
			uffdMust(t, err)
			b.boundaries = index
			if n, zero, err := b.PlanBatch(0, b.Size(), page); err != nil || n != b.Size() || zero {
				t.Fatalf("unsupported seek %v left a hole: %d zero=%t err=%v", errno, n, zero, err)
			}
		}
	}
}

func TestUFFDBackingValidation(t *testing.T) {
	path := uffdFile(t, 3, nil)
	dir := t.TempDir()
	link, empty, fifo := filepath.Join(dir, "link"), filepath.Join(dir, "empty"), filepath.Join(dir, "fifo")
	uffdMust(t, os.Symlink(path, link))
	uffdMust(t, os.WriteFile(empty, nil, 0600))
	uffdMust(t, unix.Mkfifo(fifo, 0600))
	for _, name := range []string{dir, link, empty, fifo} {
		if b, err := OpenSparseFileUFFDBacking(name); err == nil {
			b.Close()
			t.Errorf("accepted backing %s", name)
		}
	}
	base := uffdOpen(t, path)
	defer base.Close()
	p := int64(os.Getpagesize())
	data := make([]byte, p)
	for _, bad := range [][]OverlayExtent{
		{{-p, data}}, {{1, data}}, {{0, nil}}, {{0, data[:1]}}, {{3 * p, data}},
		{{0, data}, {0, data}}, {{p, data}, {0, data}}, {{math.MaxInt64 - p + 1, data}},
	} {
		if _, err := NewOverlayUFFDBacking(base, bad, false); err == nil {
			t.Error("accepted invalid overlay")
		}
	}
	overlay, err := NewOverlayUFFDBacking(base, nil, false)
	uffdMust(t, err)
	for _, b := range []UFFDBacking{base, overlay} {
		for _, args := range [][3]int64{{0, p, 0}, {-p, p, p}, {1, p, p}, {0, p + 1, p}, {2 * p, 2 * p, p}, {0, 0, p}} {
			if _, _, err := b.PlanBatch(args[0], args[1], args[2]); err == nil {
				t.Errorf("accepted invalid plan %v", args)
			}
		}
		if b.ReadAt(data, 3*p) == nil || b.ReadAt(data, -1) == nil {
			t.Error("accepted out-of-bounds read")
		}
	}
	uffdMust(t, overlay.Close())
	uffdMust(t, base.ReadAt(data, 0))
}

func TestUFFDFileOverlayReadsPinnedFiles(t *testing.T) {
	p := int64(os.Getpagesize())
	base := uffdOpen(t, uffdFile(t, 4, map[int]byte{0: 1, 1: 2, 2: 3, 3: 4}))
	f, err := os.CreateTemp(t.TempDir(), "overlay")
	uffdMust(t, err)
	uffdMust(t, os.Remove(f.Name()))
	uffdMust(t, f.Truncate(base.Size()))
	_, err = f.WriteAt(bytes.Repeat([]byte{5}, int(p)), p)
	uffdMust(t, err)
	b, err := NewFileOverlayUFFDBacking(base, f, []OverlayRange{{p, 2 * p}})
	uffdMust(t, err)
	// Change the inode after construction: a heap copy would return 5.
	_, err = f.WriteAt([]byte{6}, p)
	uffdMust(t, err)
	if n, zero, err := b.PlanBatch(2*p, 2*p, p); err != nil || !zero || n != p {
		t.Fatalf("dirty hole plan = %d, %t, %v", n, zero, err)
	}
	if n, zero, err := b.PlanBatch(0, 4*p, 2*p); err != nil || zero || n != 2*p {
		t.Fatalf("mixed huge page plan = %d, %t, %v", n, zero, err)
	}
	_, err = f.Seek(17, 0)
	uffdMust(t, err)
	got := make([]byte, 4*p)
	uffdMust(t, b.ReadAt(got, 0))
	if got[0] != 1 || got[p] != 6 || got[p+1] != 5 || !isAllZero(got[2*p:3*p]) || got[3*p] != 4 {
		t.Fatal("overlay failed to compose base, data and dirty hole")
	}
	if pos, err := f.Seek(0, 1); err != nil || pos != 17 {
		t.Fatalf("overlay read changed file position: %d, %v", pos, err)
	}
	uffdMust(t, b.Close())
	for _, file := range []*os.File{base.file, f} {
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("backing %s not closed: %v", file.Name(), err)
		}
	}
}

func TestUFFDOverlayPageIn(t *testing.T) {
	p := os.Getpagesize()
	original := bytes.Repeat([]byte{0x5a}, 8*p)
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	uffdMust(t, os.WriteFile(path, original, 0400))
	base := uffdOpen(t, path)
	changed := append(bytes.Repeat([]byte{0x99}, p), make([]byte, p)...)
	extents := []OverlayExtent{{int64(2 * p), changed}, {int64(6 * p), bytes.Repeat([]byte{0x71}, p)}}
	b, err := NewOverlayUFFDBacking(base, extents, true)
	uffdMust(t, err)
	want := bytes.Clone(original)
	copy(want[2*p:], changed)
	copy(want[6*p:], extents[1].Data)
	buf := make([]byte, len(want)-17)
	uffdMust(t, b.ReadAt(buf, 17))
	if !bytes.Equal(buf, want[17:]) {
		t.Fatal("cross-extent read lost overlay bytes")
	}
	clear(buf)
	if ok, err := b.TryReadAt(buf, 17); !ok || err != nil || !bytes.Equal(buf, want[17:]) {
		t.Fatalf("inline overlay read: ok=%t err=%v", ok, err)
	}
	slow, err := NewOverlayUFFDBacking(struct{ UFFDBacking }{base}, extents, false)
	uffdMust(t, err)
	if ok, err := slow.TryReadAt(buf[:p], int64(2*p)); !ok || err != nil || !bytes.Equal(buf[:p], changed[:p]) {
		t.Fatalf("inline borrowed extent: ok=%t err=%v", ok, err)
	}
	if ok, err := slow.TryReadAt(buf[:3*p], int64(2*p)); ok || err != nil {
		t.Fatalf("slow base served inline: ok=%t err=%v", ok, err)
	}
	if n, zero, err := b.PlanBatch(0, int64(8*p), int64(4*p)); n != int64(4*p) || zero || err != nil {
		t.Fatalf("huge page straddling overlay: %d, %t, %v", n, zero, err)
	}
	calls, stats, err := uffdRun(t, b, nil, []uffdMsg{uffdFault(0), uffdFault(2), uffdFault(3), uffdFault(4), uffdFault(6), uffdFault(7)}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, "copy:0+2", "copy:2+1", "zero:3+1", "copy:4+2", "copy:6+1", "copy:7+1")
	for _, c := range calls {
		off := c.addr - uffdTestAddr
		if c.kind == "copy" && !bytes.Equal(c.data, want[off:off+c.length]) {
			t.Fatalf("wrong overlay data at %d", off)
		}
	}
	if stats.PagesZeroed != 1 || stats.PagesCopied != 7 || stats.PrefetchPages != 2 {
		t.Fatalf("overlay stats: %+v", stats)
	}
	unchanged, err := os.ReadFile(path)
	uffdMust(t, err)
	if !bytes.Equal(unchanged, original) {
		t.Fatal("base modified")
	}
}

func TestUFFDMultiRegionAndInvalidFault(t *testing.T) {
	p := uint64(os.Getpagesize())
	mem := uffdFile(t, 4, map[int]byte{1: 0x31, 2: 0x32})
	mapping := []UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr + 5*p, Size: 2 * p, PageSizeKiB: p}, {BaseHostVirtAddr: uffdTestAddr, Size: 2 * p, Offset: 2 * p}}
	calls, stats, err := uffdRun(t, uffdOpen(t, mem), mapping, []uffdMsg{uffdFault(0), uffdFault(6), uffdFault(3)}, nil)
	if err == nil || stats.Errors != 1 || stats.Faults != 3 {
		t.Fatalf("gap accepted: %+v, %v", stats, err)
	}
	uffdExpectCalls(t, calls, "copy:0+1", "copy:6+1")
	if calls[0].data[0] != 0x32 || calls[1].data[0] != 0x31 {
		t.Fatal("mapping offset confused with virtual address")
	}
}

func TestUFFDPrefetchAndInvalidation(t *testing.T) {
	p := uint64(os.Getpagesize())
	window := uint64(64<<10) / p
	pages := 2*window + 4
	mem := uffdFile(t, int(pages), nil)
	remove := func(kind byte, start, end uint64) uffdMsg {
		return uffdMsg{event: kind, arg: [3]uint64{uffdTestAddr + start*p, uffdTestAddr + end*p}}
	}
	one := window / 2
	events := []uffdMsg{uffdFault(one), uffdFault(0), uffdFault(pages - 1), uffdFault(one),
		remove(UFFD_EVENT_REMOVE, one, one+1), uffdFault(one), remove(UFFD_EVENT_UNMAP, 0, 1), uffdFault(0)}
	calls, stats, err := uffdRun(t, uffdOpen(t, mem), nil, events, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, fmt.Sprintf("zero:%d+%d", one, window), fmt.Sprintf("zero:0+%d", one), fmt.Sprintf("zero:%d+1", pages-1),
		fmt.Sprintf("wake:%d+1", one), fmt.Sprintf("zero:%d+1", one), "zero:0+1")
	if stats.Faults != 6 || stats.PagesServed != window+one+3 || stats.PrefetchPages != window+one-2 {
		t.Fatalf("prefetch stats: %+v", stats)
	}
	// A single read holds 16 events. Invalidate across a bitmap word boundary.
	events = []uffdMsg{uffdFault(0)}
	for range 10 {
		events = append(events, remove(UFFD_EVENT_REMOVE, 63, 66), uffdFault(63))
	}
	calls, stats, err = uffdRun(t, uffdOpen(t, uffdFile(t, 128, nil)), nil, events, nil, WithUFFDPrefetchBytes(128*int(p)))
	uffdMust(t, err)
	if len(calls) != 11 || stats.PagesZeroed != 158 || stats.Faults != 11 {
		t.Fatalf("multi-read invalidate: %d calls, %+v", len(calls), stats)
	}
}

func TestUFFDRemovedPages(t *testing.T) {
	p := uint64(os.Getpagesize())
	mem := uffdFile(t, 3, map[int]byte{0: 1, 1: 2, 2: 3})
	remove := uffdMsg{event: UFFD_EVENT_REMOVE, arg: [3]uint64{uffdTestAddr + p, uffdTestAddr + 3*p}}
	unmap := uffdMsg{event: UFFD_EVENT_UNMAP, arg: [3]uint64{uffdTestAddr + 2*p, uffdTestAddr + 3*p}}
	calls, _, err := uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{
		uffdFault(1), remove, uffdFault(0), uffdFault(1), unmap, uffdFault(2),
	}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, "copy:1+2", "copy:0+1", "zero:1+2", "copy:2+1")
	if calls[0].data[0] != 2 || calls[1].data[0] != 1 || calls[3].data[0] != 3 {
		t.Fatal("wrong backing bytes before REMOVE or after UNMAP")
	}

	// A previously resident page disappeared while WAKE was stalled.
	calls, _, err = uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{uffdFault(2), uffdFault(2), remove},
		[]uffdResult{{int64(p), nil}, {0, unix.EAGAIN}})
	uffdMust(t, err)
	uffdExpectCalls(t, calls, "copy:2+1", "wake:2+1", "zero:2+1")

	for _, errno := range []error{unix.EINVAL, unix.ENOTSUP} {
		calls, _, err = uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{uffdFault(2), remove, uffdFault(2)},
			[]uffdResult{{int64(p), nil}, {0, errno}})
		uffdMust(t, err)
		uffdExpectCalls(t, calls, "copy:2+1", "zero:2+1", "copy:2+1")
		if !isAllZero(calls[2].data) {
			t.Fatalf("ZEROPAGE %v fallback copied stale data", errno)
		}
	}
	calls, _, err = uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{remove, uffdFault(2)},
		[]uffdResult{{0, unix.EINVAL}, {0, unix.EINVAL}})
	uffdExpectCalls(t, calls, "zero:2+1", "copy:2+1")
	if !errors.Is(err, unix.EINVAL) {
		t.Fatalf("lost COPY error: %v", err)
	}
}

func TestUFFDRemovedRanges(t *testing.T) {
	p := uint64(os.Getpagesize())
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), uffdOpen(t, uffdFile(t, 69, nil)))
	// Guest offsets run in the opposite order to the host mappings.
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: 3 * p, Offset: 66 * p},
		UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr + 5*p, Size: 66 * p})
	uffdSendEvents(t, peer,
		uffdMsg{event: UFFD_EVENT_REMOVE, arg: [3]uint64{uffdTestAddr, uffdTestAddr + 71*p}},
		uffdMsg{event: UFFD_EVENT_UNMAP, arg: [3]uint64{uffdTestAddr + 6*p, uffdTestAddr + 7*p}})
	uffdMust(t, unix.Close(peer))
	_ = h.RemovedRanges()
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	want := []OverlayRange{{0, int64(p)}, {int64(2 * p), int64(67 * p)}}
	if got := h.RemovedRanges(); !reflect.DeepEqual(got, want) {
		t.Fatalf("removed ranges %v, want %v", got, want)
	}
}

func TestUFFDPrefetchLimitsAndHugePage(t *testing.T) {
	p := uint64(os.Getpagesize())
	const huge = 2 << 20
	mem := uffdFile(t, 2*huge/int(p), map[int]byte{1: 0xc4})
	mappings := []UFFDMemoryMapping{{BaseHostVirtAddr: uffdTestAddr, Size: 2 * huge, PageSize: huge}}
	calls, stats, err := uffdRun(t, uffdOpen(t, mem), mappings, []uffdMsg{uffdFault(1), uffdFault(huge / p)}, nil)
	uffdMust(t, err)
	if len(calls) != 2 || calls[0].addr != uffdTestAddr || calls[0].length != huge || calls[0].data[p] != 0xc4 || calls[1].kind != "zero" || calls[1].length != huge || stats.PrefetchPages != 0 {
		t.Fatalf("huge page not served atomically: %+v", stats)
	}
	for _, tc := range []struct {
		n    int
		want uint64
	}{{-1, p}, {int(p) + 1, p}, {8 << 20, huge}} {
		calls, _, err := uffdRun(t, uffdOpen(t, uffdFile(t, 2*huge/int(p), nil)), nil, []uffdMsg{uffdFault(0)}, nil, WithUFFDPrefetchBytes(tc.n))
		uffdMust(t, err)
		if len(calls) != 1 || calls[0].length != tc.want {
			t.Errorf("prefetch %d bytes: want %d", tc.n, tc.want)
		}
	}
}

func TestUFFDIoctlProgressAndRaces(t *testing.T) {
	p := int64(os.Getpagesize())
	data := uffdFile(t, 4, map[int]byte{0: 1, 1: 2, 2: 3, 3: 4})
	hole := uffdFile(t, 4, nil)
	for _, tc := range []struct {
		name, path                 string
		events                     []uffdMsg
		results                    []uffdResult
		want                       []string
		served, prefetched, exists uint64
	}{
		{"partial-copy", data, []uffdMsg{uffdFault(0), uffdFault(1), uffdFault(2)}, []uffdResult{{2 * p, unix.EEXIST}}, []string{"copy:0+4", "wake:1+1", "copy:2+2"}, 4, 2, 1},
		{"partial-zeropage", hole, []uffdMsg{uffdFault(0), uffdFault(2)}, []uffdResult{{2 * p, unix.EEXIST}}, []string{"zero:0+4", "zero:2+2"}, 4, 2, 1},
		{"later-conflict", data, []uffdMsg{uffdFault(0)}, []uffdResult{{0, unix.EEXIST}}, []string{"copy:0+4", "copy:0+1"}, 1, 0, 1},
		{"present-fault", hole, []uffdMsg{uffdFault(0), uffdFault(0)}, []uffdResult{{0, unix.EEXIST}, {-int64(unix.EEXIST), unix.EEXIST}}, []string{"zero:0+4", "zero:0+1", "wake:0+1", "wake:0+1"}, 0, 0, 2},
		{"retry", data, []uffdMsg{uffdFault(0)}, []uffdResult{{0, unix.EAGAIN}, {p, unix.EAGAIN}}, []string{"copy:0+4", "copy:0+4", "copy:1+3"}, 4, 3, 0},
		{"retry-zero", hole, []uffdMsg{uffdFault(0)}, []uffdResult{{0, unix.EAGAIN}}, []string{"zero:0+4", "zero:0+4"}, 4, 3, 0},
		{"resume-batch", data, []uffdMsg{uffdFault(0), uffdFault(3), uffdFault(2)},
			[]uffdResult{{p, unix.EAGAIN}, {0, unix.EAGAIN}, {3 * p, nil}, {0, unix.EINTR}},
			[]string{"copy:0+4", "copy:1+3", "copy:1+3", "wake:3+1", "wake:3+1", "wake:2+1"}, 4, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, stats, err := uffdRun(t, uffdOpen(t, tc.path), nil, tc.events, tc.results, WithUFFDPrefetchBytes(int(4*p)))
			uffdMust(t, err)
			uffdExpectCalls(t, calls, tc.want...)
			if stats.PagesServed != tc.served || stats.PrefetchPages != tc.prefetched || stats.EExistCount != tc.exists || stats.Errors != 0 {
				t.Fatalf("wrong ioctl accounting: %+v", stats)
			}
			for _, c := range calls {
				if c.kind == "copy" && c.data[0] != byte(1+(c.addr-uffdTestAddr)/uint64(p)) {
					t.Fatal("partial retry used wrong source offset")
				}
			}
		})
	}
	for _, errno := range []error{unix.ESRCH, unix.EBADF, unix.EIO} {
		_, stats, err := uffdRun(t, uffdOpen(t, hole), nil, []uffdMsg{uffdFault(0)}, []uffdResult{{0, errno}})
		if errno == unix.EIO {
			if !errors.Is(err, errno) || stats.Errors != 1 {
				t.Fatalf("lost ioctl failure: %+v %v", stats, err)
			}
		} else if err != nil || stats.Errors != 0 {
			t.Fatalf("VM exit reported as failure: %+v %v", stats, err)
		}
	}
}

type uffdBalloonOps struct {
	uffdRecorder
	once            sync.Once
	started, resume chan struct{}
	blocked         int
}

func (o *uffdBalloonOps) copy(fd int, addr uint64, data []byte) (int64, error) {
	o.once.Do(func() { close(o.started); <-o.resume })
	// Model mmap_changing: COPY cannot succeed until the pager reads the
	// invalidation queued on this same descriptor.
	n, err := unix.IoctlGetInt(fd, unix.TIOCINQ)
	if err != nil {
		return 0, err
	}
	if n != 0 {
		o.blocked++
		return 0, unix.EAGAIN
	}
	return o.uffdRecorder.copy(fd, addr, data)
}

func TestUFFDCopyDrainsBalloonEventsBeforeRetry(t *testing.T) {
	p := uint64(os.Getpagesize())
	mem := uffdFile(t, 4, map[int]byte{0: 1, 1: 2, 2: 3, 3: 4})
	for _, tc := range []struct {
		name  string
		event byte
		page  uint64
		want  []string
	}{
		{"remove-prefetch", UFFD_EVENT_REMOVE, 1, []string{"copy:0+1", "copy:2+2", "wake:3+1"}},
		{"remove-fault", UFFD_EVENT_REMOVE, 0, []string{"zero:0+1", "copy:2+2", "wake:3+1"}},
		{"unmap-fault", UFFD_EVENT_UNMAP, 0, []string{"copy:2+2", "wake:3+1"}},
		{"remove-queued", UFFD_EVENT_REMOVE, 2, []string{"copy:0+2", "zero:2+1", "copy:3+1"}},
		{"unmap-queued", UFFD_EVENT_UNMAP, 2, []string{"copy:0+2", "copy:3+1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := &uffdBalloonOps{started: make(chan struct{}), resume: make(chan struct{}, 1)}
			defer close(ops.resume)
			h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), uffdOpen(t, mem), withUFFDOps(ops), WithUFFDPrefetchBytes(int(2*p)))
			peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: 4 * p})
			uffdSendEvents(t, peer, uffdFault(0), uffdFault(2))
			uffdWait(t, ops.started)
			start := uffdTestAddr + tc.page*p
			uffdSendEvents(t, peer, uffdFault(3), uffdMsg{event: tc.event, arg: [3]uint64{start, start + p}})
			uffdMust(t, unix.Close(peer))
			ops.resume <- struct{}{}
			uffdWait(t, h.Done())
			uffdMust(t, h.Close())
			uffdExpectCalls(t, ops.calls, tc.want...)
			if ops.blocked != 1 || h.Stats().Faults != 3 {
				t.Fatalf("blocked copies = %d, stats = %+v", ops.blocked, h.Stats())
			}
		})
	}
}

type uffdRetryOps struct {
	linuxUFFDOps
	once    sync.Once
	started chan struct{}
}

func (o *uffdRetryOps) zero(int, uint64, uint64) (int64, error) {
	o.once.Do(func() { close(o.started) })
	return 0, unix.EAGAIN
}

func TestUFFDCloseLifecycle(t *testing.T) {
	for _, state := range []string{"listening", "connected", "active", "retry"} {
		t.Run(state, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "uffd.sock")
			mem := uffdFile(t, 1, nil)
			before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
			ops := &uffdRetryOps{started: make(chan struct{})}
			h := uffdStartTest(t, path, uffdOpen(t, mem), withUFFDOps(ops))
			peer := -1
			switch state {
			case "connected":
				peer = uffdConnect(t, path)
			case "active", "retry":
				peer = uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
				if state == "retry" {
					uffdSendEvents(t, peer, uffdFault(0))
					uffdWait(t, ops.started)
				}
			}
			start := time.Now()
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					if err := h.Close(); err != nil {
						t.Errorf("Close: %v", err)
					}
				})
			}
			wg.Wait()
			if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
				t.Fatalf("slow Close: %s", elapsed)
			}
			if peer >= 0 {
				uffdMust(t, unix.Close(peer))
			}
			uffdWait(t, h.Ready())
			uffdMust(t, h.Close())
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("socket retained: %v", err)
			}
			if after := uffdFDCount(t); after != before {
				t.Fatalf("fd count %d -> %d", before, after)
			}
			// The last session publishes done just before the poller returns.
			for runtime.NumGoroutine() > goroutines && time.Since(start) < 500*time.Millisecond {
				runtime.Gosched()
			}
			if runtime.NumGoroutine() > goroutines {
				t.Fatal("goroutine leak after close")
			}
		})
	}
}

func TestUFFDProcessExitReleasesBacking(t *testing.T) {
	for _, phase := range []string{"before-handshake", "after-handshake", "already-exited", "recycled", "recycled-before-listen"} {
		t.Run(phase, func(t *testing.T) {
			cmd := exec.Command("cat")
			in, err := cmd.StdinPipe()
			uffdMust(t, err)
			uffdMust(t, cmd.Start())
			defer func() { _ = in.Close(); _ = cmd.Wait() }()
			run, alive, err := ProcessIdentity(cmd.Process.Pid)
			uffdMust(t, err)
			if !alive {
				t.Fatal("child exited before watch")
			}
			var opts []UFFDOption
			switch phase {
			case "before-handshake":
				opts = append(opts, WithUFFDProcess(run))
			case "already-exited":
				uffdMust(t, in.Close())
				uffdMust(t, cmd.Wait())
			case "recycled", "recycled-before-listen":
				run.StartTicks++
				if phase == "recycled-before-listen" {
					opts = append(opts, WithUFFDProcess(run))
				}
			}
			b := uffdOpen(t, uffdFile(t, 1, nil))
			h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, opts...)
			if phase == "after-handshake" {
				// Hold the peer open: no UFFD HUP can signal the exit.
				peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(b.Size())})
				defer unix.Close(peer)
			}
			if len(opts) == 0 {
				uffdMust(t, h.WatchProcess(run))
			}
			if phase == "before-handshake" || phase == "after-handshake" {
				if !h.ActiveFor(run) {
					t.Fatal("pager stopped before VMM exit")
				}
				stale := run
				stale.StartTicks++
				if h.ActiveFor(stale) || h.WatchProcess(run) == nil {
					t.Fatal("pager accepted a different run or duplicate watch")
				}
				uffdMust(t, in.Close())
			}
			uffdWait(t, h.Done())
			uffdMust(t, h.Err())
			if h.ActiveFor(run) {
				t.Fatal("exited VMM still has an active pager")
			}
			if _, err := b.file.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("VMM exit retained backing: %v", err)
			}
			if _, err := os.Lstat(h.SocketPath()); !os.IsNotExist(err) {
				t.Fatalf("VMM exit retained socket: %v", err)
			}
		})
	}
}

type uffdPausedOps struct {
	linuxUFFDOps
	started, resume chan struct{}
}

func (o *uffdPausedOps) zero(_ int, _, length uint64) (int64, error) {
	close(o.started)
	<-o.resume
	return int64(length), nil
}

func TestUFFDExitPrecedesQueuedFault(t *testing.T) {
	cmd := exec.Command("cat")
	stdin, err := cmd.StdinPipe()
	uffdMust(t, err)
	uffdMust(t, cmd.Start())
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
	run, _, err := ProcessIdentity(cmd.Process.Pid)
	uffdMust(t, err)

	ops := &uffdPausedOps{started: make(chan struct{}), resume: make(chan struct{}, 1)}
	defer close(ops.resume)
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), uffdOpen(t, uffdFile(t, 1, nil)), withUFFDOps(ops))
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
	defer unix.Close(peer)
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, ops.started)
	// Install the watch during paging. Queue an out-of-range fault first,
	// then let the VMM exit before the poller can take the next batch.
	uffdMust(t, h.WatchProcess(run))
	uffdSendEvents(t, peer, uffdFault(1))
	uffdMust(t, stdin.Close())
	uffdMust(t, cmd.Wait())
	ops.resume <- struct{}{}
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	if got := h.Stats(); got.Faults != 1 || got.Errors != 0 {
		t.Fatalf("processed input after VMM exit: %+v", got)
	}
}

func TestUFFDWatchConcurrentClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uffd.sock")
	mem := uffdFile(t, 1, nil)
	before := uffdFDCount(t)
	for range 20 {
		h := uffdStartTest(t, path, uffdOpen(t, mem))
		var wg sync.WaitGroup
		wg.Go(func() {
			if err := h.WatchProcess(RunIdentity{PID: os.Getpid()}); err != nil {
				t.Errorf("watch: %v", err)
			}
		})
		uffdMust(t, h.Close())
		wg.Wait()
	}
	if after := uffdFDCount(t); after != before {
		t.Fatalf("process watch leaked descriptors: %d -> %d", before, after)
	}
}

func TestUFFDDriverFailedKillKeepsPager(t *testing.T) {
	for _, failure := range []string{"status", "kill", "cancelled"} {
		t.Run(failure, func(t *testing.T) {
			d := testDriver(t)
			defer d.CloseAllUFFD()
			// testDriver refuses kill for any ID other than "one".
			h, _, err := d.StartUFFD("two", uffdOpen(t, uffdFile(t, 1, nil)))
			uffdMust(t, err)
			ctx := t.Context()
			t.Setenv("TEST_STATUS", `{"slot":2,"alive":true,"uffd":true}`)
			switch failure {
			case "status":
				t.Setenv("TEST_STATUS", "bad status")
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err := d.Kill(ctx, "two"); err == nil {
				t.Fatal("failed teardown reported success")
			}
			if d.UFFDHandler("two") != h {
				t.Fatal("lost pager after failed teardown")
			}
			peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
			uffdMust(t, unix.Close(peer))
		})
	}
}

func uffdCheckResources(t *testing.T, shards, fds, goroutines int) {
	t.Helper()
	if got := uffdActivePollerShards(); got != shards {
		t.Fatalf("active poller shards = %d, want %d", got, shards)
	}
	if got := uffdFDCount(t); got != fds {
		t.Fatalf("open descriptors = %d, want %d", got, fds)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for runtime.NumGoroutine() > goroutines && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if got := runtime.NumGoroutine(); got > goroutines {
		t.Fatalf("goroutines = %d, want at most %d", got, goroutines)
	}
}

func TestUFFDSharedPollers(t *testing.T) {
	const count = 64
	dir := t.TempDir()
	data := make(map[int]byte, count)
	for i := range count {
		data[i] = byte(i + 1)
	}
	mem := uffdFile(t, count, data)
	before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
	page := uint64(os.Getpagesize())
	var vms [count]struct {
		h          *UFFDHandler
		ops        uffdRecorder
		conn, peer int
		payload    []byte
	}
	// Leave every handshake incomplete, with its descriptor attached to
	// the first fragment. Each VM maps a different page of the same image.
	for i := range vms {
		vm := &vms[i]
		path := filepath.Join(dir, fmt.Sprintf("%d.sock", i))
		vm.h = uffdStartTest(t, path, uffdOpen(t, mem), withUFFDOps(&vm.ops))
		if i == 0 && uffdActivePollerShards() != 1 {
			t.Fatal("first registration started more than one shard")
		}
		vm.payload = uffdJSON(t, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: page, Offset: uint64(i) * page})
		pair := uffdSocketPair(t)
		vm.conn, vm.peer = uffdConnect(t, path), pair[1]
		uffdMust(t, unix.Sendmsg(vm.conn, vm.payload[:2], unix.UnixRights(pair[0]), nil, unix.MSG_NOSIGNAL))
		uffdMust(t, unix.Close(pair[0]))
	}
	var fault [32]byte
	fault[0] = UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(fault[16:], uffdTestAddr+37)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range vms {
		vm := &vms[i]
		wg.Go(func() {
			<-start
			defer unix.Close(vm.conn)
			if err := unix.Sendmsg(vm.conn, vm.payload[2:], nil, nil, unix.MSG_NOSIGNAL); err != nil {
				t.Error(err)
				return
			}
			if n, err := unix.Write(vm.peer, fault[:]); err != nil || n != len(fault) {
				t.Errorf("fault write: %d, %v", n, err)
			}
		})
	}
	close(start)
	wg.Wait()
	for i := range vms {
		uffdWait(t, vms[i].h.Ready())
		uffdMust(t, vms[i].h.Err())
	}
	shards := min(max(runtime.NumCPU(), 2), 32)
	// Per VM: backing, received fd and test peer. Only the pollers own
	// epoll/eventfd pairs, and all client goroutines have returned.
	uffdCheckResources(t, shards, before+3*count+2*shards, goroutines+shards)
	// Drain just one round-robin slot. Its goroutine and both descriptors
	// must disappear even though all the other slots are still busy.
	left := count
	for i := 0; i < count; i += shards {
		uffdMust(t, unix.Close(vms[i].peer))
		uffdWait(t, vms[i].h.Done())
		left--
	}
	uffdCheckResources(t, shards-1, before+3*left+2*(shards-1), goroutines+shards-1)
	for i := range vms {
		if i%shards != 0 {
			uffdMust(t, unix.Close(vms[i].peer))
		}
	}
	for i := range vms {
		vm := &vms[i]
		uffdWait(t, vm.h.done)
		uffdMust(t, vm.h.Close())
		uffdExpectCalls(t, vm.ops.calls, "copy:0+1")
		if !bytes.Equal(vm.ops.calls[0].data, bytes.Repeat([]byte{data[i]}, int(page))) {
			t.Fatalf("VM %d served another mapping", i)
		}
		if got := vm.h.Stats(); got != (UFFDStats{Faults: 1, PagesServed: 1, PagesCopied: 1, CopyIoctls: 1}) {
			t.Fatalf("VM %d: %+v", i, got)
		}
	}
	uffdCheckResources(t, 0, before, goroutines)
}

func TestUFFDWarmShardReuseAndFinalClose(t *testing.T) {
	mem := uffdFile(t, 1, nil)
	before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
	start := func(opts ...UFFDOption) *UFFDHandler {
		b := uffdOpen(t, mem)
		path := filepath.Join(t.TempDir(), "uffd.sock")
		h, err := StartUFFDHandler(path, b, UFFDOptions{KeepPollerWarm: true}, opts...)
		if err != nil {
			b.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	anchor, first := start(), start()
	p := first.poller
	epoll, wake := p.epollFD, p.wakeFD
	uffdMust(t, first.Close())
	// Only the anchor's backing and listener remain; both poller pairs are
	// live, but the empty shard has no session or polling goroutine.
	uffdCheckResources(t, 1, before+6, goroutines+1)
	for _, fd := range []int{epoll, wake} {
		_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		uffdMust(t, err)
	}
	uffdNextID.Add(uint64(len(uffdPollerPool) - 1))
	ops := &uffdRecorder{}
	next := start(withUFFDOps(ops))
	if next.poller != p || p.epollFD != epoll || p.wakeFD != wake {
		t.Fatal("empty shard did not reuse its descriptors")
	}
	peer := uffdAttach(t, next, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
	uffdSendEvents(t, peer, uffdFault(0))
	uffdMust(t, unix.Close(peer))
	uffdWait(t, next.Done())
	uffdMust(t, next.Err())
	uffdExpectCalls(t, ops.calls, "zero:0+1")
	uffdMust(t, anchor.Close())
	uffdCheckResources(t, 0, before, goroutines)
}

type uffdBlockingBacking struct {
	UFFDBacking
	started, canceled, release chan struct{}
}

func (b *uffdBlockingBacking) ReadAt(dst []byte, off int64) error {
	close(b.started)
	select {
	case <-b.canceled:
		<-b.release // cancellation need not finish the read synchronously
		return os.ErrClosed
	case <-b.release:
		return b.UFFDBacking.ReadAt(dst, off)
	}
}

func (b *uffdBlockingBacking) CancelReads() { close(b.canceled) }

func TestUFFDSharedShardSlowRead(t *testing.T) {
	mem := uffdFile(t, 1, map[int]byte{0: 0x5a})
	before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
	start := func(b UFFDBacking, opts ...UFFDOption) *UFFDHandler {
		return uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, opts...)
	}
	base := uffdOpen(t, mem)
	blocked := &uffdBlockingBacking{base, make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)}
	defer close(blocked.release)
	a := start(blocked)
	mapping := UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(base.Size())}
	peer := uffdAttach(t, a, mapping)
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, blocked.started)
	sibling := func(b UFFDBacking, opts ...UFFDOption) *UFFDHandler {
		uffdNextID.Add(uint64(len(uffdPollerPool) - 1))
		h := start(b, opts...)
		if h.poller != a.poller {
			t.Fatal("sibling assigned to a different poller")
		}
		return h
	}
	for _, fast := range []bool{true, false} {
		var b UFFDBacking = uffdOpen(t, mem)
		if !fast {
			b = struct{ UFFDBacking }{b}
		}
		ops := &uffdRecorder{}
		h := sibling(b, withUFFDOps(ops))
		fd := uffdAttach(t, h, mapping)
		uffdSendEvents(t, fd, uffdFault(0))
		uffdMust(t, unix.Close(fd))
		uffdWait(t, h.Done())
		uffdMust(t, h.Close())
		uffdExpectCalls(t, ops.calls, "copy:0+1")
		if ops.calls[0].data[0] != 0x5a {
			t.Fatal("wrong sibling page")
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- a.Close() }()
	uffdWait(t, blocked.canceled)
	// Even after the last session detaches, a new generation must run
	// before the old worker returns and closes its backing.
	short := sibling(uffdOpen(t, mem), WithUFFDHandshakeTimeout(50*time.Millisecond))
	uffdWait(t, short.Done())
	if !errors.Is(short.Err(), os.ErrDeadlineExceeded) {
		t.Fatalf("lost sibling deadline: %v", short.Err())
	}
	if _, err := os.Lstat(a.SocketPath()); !os.IsNotExist(err) {
		t.Fatalf("blocked reader retained socket: %v", err)
	}
	if _, err := base.file.Stat(); err != nil {
		t.Fatalf("backing closed during ReadAt: %v", err)
	}
	select {
	case <-a.Done():
		t.Fatal("published done before ReadAt returned")
	default:
	}
	blocked.release <- struct{}{}
	uffdWait(t, a.Done())
	uffdMust(t, <-closed)
	if _, err := base.file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("backing not closed before Done: %v", err)
	}
	uffdMust(t, unix.Close(peer))
	uffdCheckResources(t, 0, before, goroutines)
}

func TestUFFDAsyncInvalidationAndHUP(t *testing.T) {
	p := uint64(os.Getpagesize())
	mem := uffdFile(t, 4, map[int]byte{0: 1, 1: 2, 2: 3, 3: 4})
	for _, tc := range []struct {
		kind byte
		page uint64
		want []string
	}{
		{UFFD_EVENT_REMOVE, 0, []string{"zero:0+1", "copy:2+2"}},
		{UFFD_EVENT_REMOVE, 1, []string{"copy:0+1", "copy:2+2"}},
		{UFFD_EVENT_UNMAP, 0, []string{"copy:2+2"}},
		{UFFD_EVENT_UNMAP, 1, []string{"copy:0+1", "copy:2+2"}},
	} {
		start := uffdTestAddr + tc.page*p
		events := []uffdMsg{uffdFault(0), uffdFault(2), {event: tc.kind, arg: [3]uint64{start, start + p}}}
		calls, _, err := uffdRun(t, struct{ UFFDBacking }{uffdOpen(t, mem)}, nil, events, nil)
		uffdMust(t, err)
		uffdExpectCalls(t, calls, tc.want...)
	}
	// Queue more than the pending limit, then close with the read still
	// blocked. The poller must consume REMOVE before the worker returns.
	blocked := &uffdBlockingBacking{uffdOpen(t, mem), make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)}
	defer close(blocked.release)
	ops := &uffdRecorder{}
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), blocked, withUFFDOps(ops))
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: 4 * p})
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, blocked.started)
	events := make([]uffdMsg, 300)
	for i := range events {
		events[i] = uffdFault(0)
	}
	events[240] = uffdMsg{event: UFFD_EVENT_REMOVE, arg: [3]uint64{uffdTestAddr, uffdTestAddr + p}}
	uffdSendEvents(t, peer, events...)
	uffdMust(t, unix.Close(peer))
	deadline := time.Now().Add(3 * time.Second)
	for len(h.RemovedRanges()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("did not drain REMOVE during ReadAt")
		}
		runtime.Gosched()
	}
	blocked.release <- struct{}{}
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	if len(ops.calls) != len(events) || h.Stats().PagesZeroed != 1 || ops.calls[0].kind != "zero" || ops.calls[len(events)-1].kind != "wake" {
		t.Fatalf("faults lost before EOF: calls=%d stats=%+v", len(ops.calls), h.Stats())
	}
}

type uffdFairCopyOps struct {
	uffdRecorder
	started, release chan struct{}
}

func (o *uffdFairCopyOps) copy(fd int, addr uint64, data []byte) (int64, error) {
	close(o.started)
	<-o.release
	return o.uffdRecorder.copy(fd, addr, data)
}

func TestUFFDSharedShardYieldsPendingFaults(t *testing.T) {
	page := uint64(os.Getpagesize())
	const queued = 80
	blocked := &uffdBlockingBacking{
		uffdOpen(t, uffdFile(t, 2, map[int]byte{0: 0x7c})),
		make(chan struct{}), make(chan struct{}), make(chan struct{}),
	}
	ops := &uffdFairCopyOps{started: make(chan struct{}), release: make(chan struct{})}
	busy := uffdStartTest(t, filepath.Join(t.TempDir(), "busy.sock"), blocked, withUFFDOps(ops))
	uffdNextID.Add(uint64(len(uffdPollerPool) - 1))
	sibling := uffdStartTest(t, filepath.Join(t.TempDir(), "sibling.sock"), uffdOpen(t, uffdFile(t, 1, nil)), withUFFDOps(ops))
	defer close(ops.release)
	defer close(blocked.release)
	if sibling.poller != busy.poller {
		t.Fatal("sibling assigned to a different poller")
	}
	busyPeer := uffdAttach(t, busy, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: 2 * page})
	defer unix.Close(busyPeer)
	const siblingAddr = uffdTestAddr + 8<<20
	siblingPeer := uffdAttach(t, sibling, UFFDMemoryMapping{BaseHostVirtAddr: siblingAddr, Size: page})
	defer unix.Close(siblingPeer)
	uffdSendEvents(t, busyPeer, uffdFault(0))
	uffdWait(t, blocked.started)
	events := make([]uffdMsg, queued+1)
	for i := range queued {
		events[i] = uffdFault(0)
	}
	// A real REMOVE after the backlog lets the test wait for all queued
	// faults to have reached the poller, independent of read scheduling.
	events[queued] = uffdMsg{event: UFFD_EVENT_REMOVE, arg: [3]uint64{uffdTestAddr + page, uffdTestAddr + 2*page}}
	uffdSendEvents(t, busyPeer, events...)
	deadline := time.Now().Add(3 * time.Second)
	for len(busy.RemovedRanges()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("poller did not drain the queued faults and REMOVE")
		}
		runtime.Gosched()
	}
	uffdMust(t, unix.Shutdown(busyPeer, unix.SHUT_WR))
	blocked.release <- struct{}{}
	uffdWait(t, ops.started)
	uffdSendEvents(t, siblingPeer, uffdMsg{event: UFFD_EVENT_PAGEFAULT, arg: [3]uint64{0, siblingAddr}})
	uffdMust(t, unix.Shutdown(siblingPeer, unix.SHUT_WR))
	ops.release <- struct{}{}
	uffdWait(t, sibling.Done())
	uffdWait(t, busy.Done())
	uffdMust(t, sibling.Err())
	uffdMust(t, busy.Err())

	siblingTurn := -1
	for i, call := range ops.calls {
		if call.addr == siblingAddr && call.kind == "zero" {
			siblingTurn = i
		}
	}
	if siblingTurn < 1 || siblingTurn > uffdFaultsPerTurn+1 || len(ops.calls) != queued+2 || busy.Stats().Faults != queued+1 {
		t.Fatalf("sibling serviced at call %d of %d; busy stats %+v", siblingTurn, len(ops.calls), busy.Stats())
	}
}

func TestUFFDSharedShardRetryAndDeadline(t *testing.T) {
	mem := uffdFile(t, 1, nil)
	start := func(opts ...UFFDOption) *UFFDHandler {
		return uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), uffdOpen(t, mem), opts...)
	}
	ops := &uffdRetryOps{started: make(chan struct{})}
	busy := start(withUFFDOps(ops))
	peer := uffdAttach(t, busy, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
	defer unix.Close(peer)
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, ops.started)
	// Round-robin back to the busy shard twice. Neither a new deadline
	// nor a complete fault should have to wait for the first VM to stop.
	for range len(uffdPollerPool) - 1 {
		start()
	}
	short := start(WithUFFDHandshakeTimeout(50 * time.Millisecond))
	uffdWait(t, short.Ready())
	if !errors.Is(short.Close(), os.ErrDeadlineExceeded) {
		t.Fatalf("lost deadline: %v", short.Err())
	}
	for range len(uffdPollerPool) - 1 {
		start()
	}
	calls, _, err := uffdRun(t, uffdOpen(t, mem), nil, []uffdMsg{uffdFault(0)}, nil)
	uffdMust(t, err)
	uffdExpectCalls(t, calls, "zero:0+1")
	uffdMust(t, busy.Close())
}

func TestUFFDPidFDExit(t *testing.T) {
	mem := uffdFile(t, 1, map[int]byte{0: 1})
	before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
	cmd := exec.Command("cat")
	stdin, err := cmd.StdinPipe()
	uffdMust(t, err)
	uffdMust(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			stdin.Close()
			cmd.Wait()
		}
	}()
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	uffdMust(t, err)
	blocked := &uffdBlockingBacking{uffdOpen(t, mem), make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)}
	defer close(blocked.release)
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), blocked, WithUFFDPidFD(pidfd))
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
	uffdSendEvents(t, peer, uffdFault(0))
	uffdWait(t, blocked.started)
	uffdMust(t, stdin.Close())
	uffdWait(t, blocked.canceled) // pidfd readable before wait; UFFD peer still open
	blocked.release <- struct{}{}
	uffdWait(t, h.done)
	uffdMust(t, cmd.Wait())
	uffdMust(t, h.Close())
	uffdMust(t, unix.Close(pidfd)) // the original is still ours
	uffdMust(t, unix.Close(peer))
	if _, err := os.Lstat(h.SocketPath()); !os.IsNotExist(err) || h.Stats().Errors != 0 {
		t.Fatalf("VM exit retained socket or reported a fault: %v %+v", err, h.Stats())
	}
	uffdCheckResources(t, 0, before, goroutines)
}

func TestUFFDPidFDRegistrationFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uffd.sock")
	b := uffdOpen(t, uffdFile(t, 1, nil))
	defer b.Close()
	before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
	pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
	uffdMust(t, err)
	if h, err := NewUFFDHandler(path, b, WithUFFDPidFD(pidfd), WithUFFDProcess(RunIdentity{PID: os.Getpid()})); err == nil {
		h.Close()
		t.Fatal("accepted two process watches")
	}
	uffdMust(t, unix.Close(pidfd)) // failure leaves the caller's descriptor intact
	// A regular file can be duplicated but cannot be added to epoll.
	if h, err := NewUFFDHandler(path, b, WithUFFDPidFD(int(b.file.Fd()))); !errors.Is(err, unix.EPERM) {
		if h != nil {
			h.Close()
		}
		t.Fatalf("unexpected registration result: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("failed registration retained socket: %v", err)
	}
	uffdMust(t, b.ReadAt(make([]byte, 1), 0))
	uffdCheckResources(t, 0, before, goroutines)
}

func TestUFFDConcurrentRegisterClose(t *testing.T) {
	dir, mem := t.TempDir(), uffdFile(t, 1, nil)
	before, goroutines := uffdFDCount(t), runtime.NumGoroutine()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			path := filepath.Join(dir, fmt.Sprintf("%d.sock", i))
			for round := range 20 {
				b, err := OpenSparseFileUFFDBacking(mem)
				if err != nil {
					t.Error(err)
					return
				}
				var pipe [2]int
				if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
					b.Close()
					t.Error(err)
					return
				}
				h, err := NewUFFDHandler(path, b, WithUFFDPidFD(pipe[0]))
				unix.Close(pipe[0])
				if err != nil {
					unix.Close(pipe[1])
					b.Close()
					t.Error(err)
					return
				}
				// Race explicit cancellation with HUP and reuse the same
				// socket path immediately after Close returns.
				unix.Close(pipe[1])
				if round%2 == 0 {
					select {
					case <-h.done:
					case <-time.After(3 * time.Second):
						t.Error("process hangup did not stop listener")
					}
				}
				if err = h.Close(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	uffdCheckResources(t, 0, before, goroutines)
}

func TestUFFDDriverKillAndCloseAll(t *testing.T) {
	d := testDriver(t)
	mem := uffdFile(t, 2, nil)
	b := uffdOpen(t, mem)
	defer b.Close()
	if _, _, err := d.StartUFFD("../bad", b); err == nil {
		t.Fatal("accepted invalid VM id")
	}
	h, path, err := d.StartUFFD("one", uffdOpen(t, mem))
	uffdMust(t, err)
	t.Cleanup(func() { _ = d.CloseAllUFFD() })
	if path != filepath.Join(d.Root, "vms", "one", "uffd.sock") || h != d.UFFDHandler("one") {
		t.Fatalf("wrong handler for %s", path)
	}
	if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0700 {
		t.Fatalf("VM directory not private: %v %v", st, err)
	}
	if _, _, err = d.StartUFFD("one", b); err == nil {
		t.Fatal("duplicate handler accepted")
	}
	peer := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(os.Getpagesize())})
	defer unix.Close(peer)
	uffdMust(t, d.Kill(t.Context(), "one"))
	uffdWait(t, h.done)
	if _, err = os.Stat(filepath.Dir(path)); !os.IsNotExist(err) || d.UFFDHandler("one") != nil {
		t.Fatalf("Kill retained UFFD: %v", err)
	}
	for _, id := range []string{"one", "two"} {
		_, _, err = d.StartUFFD(id, uffdOpen(t, mem))
		uffdMust(t, err)
	}
	uffdMust(t, d.CloseAllUFFD())
	uffdMust(t, d.CloseUFFD("one"))
	for _, id := range []string{"one", "two"} {
		path, err := d.UFFDSocketPath(id)
		uffdMust(t, err)
		if _, err = os.Lstat(path); !os.IsNotExist(err) || d.UFFDHandler(id) != nil {
			t.Fatalf("retained handler %s", id)
		}
	}
}

func TestUFFDRealKernelPageIn(t *testing.T) {
	if err := ProbeUserfaultFD(); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("kernel-mode userfaultfd unavailable: %v", err)
		}
		t.Fatal(err)
	}
	p := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, 4*p, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	uffdMust(t, err)
	defer unix.Munmap(mem)
	fd, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, unix.O_CLOEXEC|unix.O_NONBLOCK, 0, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	defer unix.Close(int(fd))
	api := uffdioAPI{api: UFFD_API}
	uffdMust(t, uffdIoctl(int(fd), UFFDIO_API, unsafe.Pointer(&api)))
	region := uffdioRange{uint64(uintptr(unsafe.Pointer(&mem[0]))), uint64(len(mem))}
	reg := uffdioRegister{r: region, mode: UFFDIO_REGISTER_MODE_MISSING}
	uffdMust(t, uffdIoctl(int(fd), UFFDIO_REGISTER, unsafe.Pointer(&reg)))
	defer uffdIoctl(int(fd), UFFDIO_UNREGISTER, unsafe.Pointer(&region))
	base := uffdOpen(t, uffdFile(t, 4, map[int]byte{0: 0x11, 2: 0x22, 3: 0x33}))
	b, err := NewOverlayUFFDBacking(base, []OverlayExtent{{int64(2 * p), bytes.Repeat([]byte{0x77}, p)}, {int64(3 * p), make([]byte, p)}}, true)
	uffdMust(t, err)
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, WithUFFDPrefetchBytes(p))
	uffdSend(t, h.SocketPath(), uffdJSON(t, UFFDMemoryMapping{BaseHostVirtAddr: region.start, Size: region.len}), int(fd))
	uffdWait(t, h.Ready())
	uffdMust(t, h.Err())
	result := make(chan []byte, 1)
	go func() { result <- bytes.Clone(mem) }()
	select {
	case got := <-result:
		want := make([]byte, 4*p)
		copy(want, bytes.Repeat([]byte{0x11}, p))
		copy(want[2*p:], bytes.Repeat([]byte{0x77}, p))
		if !bytes.Equal(got, want) {
			t.Fatal("kernel-backed restore differs from snapshot and overlay")
		}
	case <-time.After(5 * time.Second):
		uffdMust(t, uffdIoctl(int(fd), UFFDIO_UNREGISTER, unsafe.Pointer(&region)))
		<-result
		t.Fatalf("page fault blocked: %v", h.Err())
	}
	uffdMust(t, h.Close())
	if stats := h.Stats(); stats.PagesCopied != 2 || stats.PagesZeroed != 2 || stats.Faults != 4 || stats.Errors != 0 {
		t.Fatalf("kernel fault stats: %+v", stats)
	}
}
