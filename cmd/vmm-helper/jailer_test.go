package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/testuserns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestJailLauncherCount(t *testing.T) {
	for _, tc := range []struct{ procs, want int }{
		{1, 1}, {2, 2}, {3, 3}, {4, 4}, {5, 4}, {7, 4}, {8, 4}, {9, 4},
		{10, 5}, {11, 5}, {30, 15}, {31, 15}, {32, 16}, {33, 16}, {128, 16},
	} {
		if got := jailLauncherCount(tc.procs); got != tc.want {
			t.Errorf("GOMAXPROCS=%d: launchers=%d, want %d", tc.procs, got, tc.want)
		}
	}
}

func TestJailerStat(t *testing.T) {
	dir := unix.Stat_t{Mode: unix.S_IFDIR | 0755}
	file := unix.Stat_t{Mode: unix.S_IFREG | 0755}
	for _, mode := range []uint32{0755, 0750, 0700} {
		if !validateJailerStat(dir, unix.Stat_t{Mode: unix.S_IFREG | mode}, 0) {
			t.Errorf("rejected trusted mode %o", mode)
		}
	}
	for _, st := range []unix.Stat_t{
		{Mode: file.Mode, Uid: 1}, {Mode: unix.S_IFREG | 0775}, {Mode: unix.S_IFREG | 0757},
		{Mode: unix.S_IFREG | 04755}, {Mode: unix.S_IFREG | 02755}, {Mode: unix.S_IFREG | 0655},
		{Mode: unix.S_IFLNK | 0755}, {Mode: unix.S_IFIFO | 0700}, dir,
	} {
		if validateJailerStat(dir, st, 0) {
			t.Errorf("accepted file uid=%d mode=%o", st.Uid, st.Mode)
		}
	}
	for _, st := range []unix.Stat_t{{Mode: dir.Mode, Uid: 1}, {Mode: unix.S_IFDIR | 0775}, {Mode: unix.S_IFDIR | 0757}, file} {
		if validateJailerStat(st, file, 0) {
			t.Errorf("accepted parent uid=%d mode=%o", st.Uid, st.Mode)
		}
	}
}

func TestJailerSelection(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "vmm-helper")
	path := filepath.Join(dir, "vmm-jailer")
	owner := uint32(os.Geteuid())
	check := func(override string, want bool) {
		t.Helper()
		t.Setenv("CELLGLEN_VMM_JAILER_PATH", override)
		f := resolveJailerBinary(exe, owner, "")
		if f != nil {
			defer f.Close()
		}
		if (f != nil) != want {
			t.Fatalf("override %q: selected jailer=%t, want %t", override, f != nil, want)
		}
		if !want {
			c := jailCommand(exe, f, nil)
			if c.Path != exe || len(c.Args) != 2 || c.Args[1] != "jail" {
				t.Fatalf("wrong fallback: %v", c.Args)
			}
		}
	}
	check("", false)
	uffdMust(t, os.WriteFile(path, nil, 0700))
	check("", true)
	check(path+"-missing", false)
	check("relative", false)
	uffdMust(t, os.Chmod(path, 0775))
	check("", false)
	uffdMust(t, os.Chmod(path, 0700))
	uffdMust(t, os.Chmod(dir, 0770))
	check(path, false)
	uffdMust(t, os.Chmod(dir, 0700))
	other := path + "-other"
	uffdMust(t, os.Rename(path, other))
	uffdMust(t, os.Symlink(other, path))
	check("", false)
	check(other, true)
	t.Setenv("CELLGLEN_VMM_JAILER_PATH", "")
	if f := resolveJailerBinary(exe, owner, other); f == nil {
		t.Fatal("configured trusted jailer was not selected")
	} else {
		f.Close()
	}
	t.Setenv("CELLGLEN_VMM_JAILER_PATH", path)
	if f := resolveJailerBinary(exe, owner, other); f != nil {
		f.Close()
		t.Fatal("untrusted environment override fell back to configured jailer")
	}
	link := filepath.Join(t.TempDir(), "linked")
	uffdMust(t, os.Symlink(dir, link))
	check(filepath.Join(link, filepath.Base(other)), false)
}

func testJailSpec() jailSpec {
	return jailSpec{ID: "vm_a-7", RootPath: "/var/lib/vms/vm_a-7/root", UID: 0x10203,
		Root: 4, Out: 5, Disk: 6, Binary: 7, Kernel: 8, NetNS: 9,
		Devices: [4]int{10, 11, 12, 13}, Backend: 14, State: 15, UFFD: true}
}

func TestEncodeJailSpecRejectsInvalidInput(t *testing.T) {
	for name, change := range map[string]func(*jailSpec){
		"empty-id":        func(s *jailSpec) { s.ID = "" },
		"long-id":         func(s *jailSpec) { s.ID = strings.Repeat("x", 65) },
		"slash":           func(s *jailSpec) { s.ID = "a/b" },
		"nul-id":          func(s *jailSpec) { s.ID = "a\x00b" },
		"empty-path":      func(s *jailSpec) { s.RootPath = "" },
		"relative":        func(s *jailSpec) { s.RootPath = "relative" },
		"nul-path":        func(s *jailSpec) { s.RootPath = "/a\x00b" },
		"long-path":       func(s *jailSpec) { s.RootPath = "/" + strings.Repeat("a", unix.PathMax-1) },
		"zero-uid":        func(s *jailSpec) { s.UID = 0 },
		"negative-uid":    func(s *jailSpec) { s.UID = -1 },
		"unchanged-uid":   func(s *jailSpec) { s.UID = math.MaxUint32 },
		"overflow-uid":    func(s *jailSpec) { s.UID = math.MaxUint32 + 1 },
		"control-fd":      func(s *jailSpec) { s.Root = 3 },
		"negative-fd":     func(s *jailSpec) { s.NetNS = -1 },
		"airgap-tun":      func(s *jailSpec) { s.AirGapped, s.Vsock = true, true },
		"airgap-no-vsock": func(s *jailSpec) { s.AirGapped, s.Devices[1] = true, 0 },
		"airgap-stdin":    func(s *jailSpec) { s.AirGapped, s.Vsock, s.Devices[1], s.NetNS = true, true, 0, 0 },
		"shared-no-vsock": func(s *jailSpec) { s.SharedFSSock = 16 },
		"shared-control":  func(s *jailSpec) { s.Vsock, s.SharedFSSock = true, 3 },
		"ro-gap":          func(s *jailSpec) { s.ReadOnlyDrives[1] = 16 },
		"ro-control":      func(s *jailSpec) { s.ReadOnlyDrives[0] = 3 },
		"ro-negative":     func(s *jailSpec) { s.ReadOnlyDrives = [2]int{16, -1} },
		"overflow-fd":     func(s *jailSpec) { s.Kernel = math.MaxInt32 + 1 },
		"device":          func(s *jailSpec) { s.Devices[3] = 0 },
		"missing-backend": func(s *jailSpec) { s.Backend = 0 },
		"bad-backend":     func(s *jailSpec) { s.Backend = -1 },
		"bad-state":       func(s *jailSpec) { s.State = -1 },
		"missing-state":   func(s *jailSpec) { s.State = 0 },
		"no-restore":      func(s *jailSpec) { s.State, s.Backend = 0, 0 },
	} {
		s := testJailSpec()
		change(&s)
		if _, err := encodeJailSpecBinary(s, false, nil); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, score := range []int{-1, 1001} {
		if _, err := encodeJailSpecBinary(testJailSpec(), false, &score); err == nil {
			t.Errorf("encoded invalid OOM score %d", score)
		}
	}
}

func compileJailer(t testing.TB, source string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vmm-jailer")
	cmd := exec.Command("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-s", "-I../vmm-jailer", "-x", "c", "-", "-o", path)
	cmd.Stdin = strings.NewReader(source)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile jailer: %v\n%s", err, out)
	}
	return path
}

func jailerRequest(t *testing.T, data []byte) *os.File {
	t.Helper()
	parent, child, err := requestSocket()
	uffdMust(t, err)
	t.Cleanup(func() { child.Close() })
	_, err = parent.Write(data)
	uffdMust(t, err)
	uffdMust(t, parent.Close())
	return child
}

func TestJailerProtocolRoundTrip(t *testing.T) {
	// Call the actual decoder without adding a probe verb to a privileged binary.
	decoder := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    struct jail_spec s = {0};
    read_spec(&s);
    printf("%s %s %u %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d",
           s.id, s.root_path, s.uid, s.uffd, s.memory_merge, s.root, s.out, s.disk, s.binary,
           s.kernel, s.backend, s.state, s.netns, s.devices[0], s.devices[1], s.devices[2], s.devices[3],
           s.air_gapped, s.vsock, s.ro_drives[0], s.ro_drives[1], s.sharedfs);
    printf(" %d %d %d", s.placeholders[0], s.images[0], s.oom_score_adj);
    return 0;
}`)
	for _, mode := range []string{"boot", "file", "uffd", "merge-boot", "merge-uffd", "vsock", "airgap", "shared-uffd"} {
		s := testJailSpec()
		var oomScoreAdj *int
		switch mode {
		case "vsock":
			s.Vsock, s.ReadOnlyDrives[0] = true, 16
			oomScoreAdj = new(0)
		case "airgap", "shared-uffd":
			s.AirGapped, s.Vsock, s.Devices[1] = true, true, 0
			s.Placeholders[0], s.VolumeImages[0] = 16, 17
			s.ReadOnlyDrives = [2]int{18, 19}
			if mode == "airgap" {
				s.NetNS = -1
				oomScoreAdj = new(1000)
			} else {
				s.SharedFSSock = 20
				oomScoreAdj = new(500)
			}
		}
		flags := uintptr(unix.CLONE_NEWNS | unix.CLONE_NEWPID)
		if mode == "airgap" {
			flags |= unix.CLONE_NEWNET
		}
		if s.cloneFlags() != flags {
			t.Fatalf("%s: clone flags %#x, want %#x", mode, s.cloneFlags(), flags)
		}
		s.UFFD = strings.HasSuffix(mode, "uffd")
		merge := strings.HasPrefix(mode, "merge")
		if strings.HasSuffix(mode, "boot") {
			s.State, s.Backend = 0, 0
			s.ID, s.RootPath = strings.Repeat("a", 64), "/"+strings.Repeat("b", unix.PathMax-2)
		}
		data, err := encodeJailSpecBinary(s, merge, oomScoreAdj)
		uffdMust(t, err)
		cmd := exec.Command(decoder)
		cmd.ExtraFiles = []*os.File{jailerRequest(t, data)}
		out, err := cmd.CombinedOutput()
		score := 0
		if oomScoreAdj != nil {
			score = *oomScoreAdj
		}
		want := fmt.Sprintf("%s %s %d %d %d 4 5 6 7 8 %d %d %d 10 %d 12 13 %d %d %d %d %d %d %d %d", s.ID, s.RootPath, s.UID, btoi(s.UFFD), btoi(merge), s.Backend, s.State,
			s.NetNS, s.Devices[1], btoi(s.AirGapped), btoi(s.Vsock), s.ReadOnlyDrives[0], s.ReadOnlyDrives[1], s.SharedFSSock, s.Placeholders[0], s.VolumeImages[0], score)
		if err != nil || string(out) != want {
			t.Fatalf("%s round trip: %v: got %q want %q", mode, err, out, want)
		}
	}
}

func TestJailerProtocolRejectsInvalidHeader(t *testing.T) {
	// Exercise the production parser without requiring root or namespaces.
	decoder := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    struct jail_spec s = {0};
    read_spec(&s);
    puts(s.id);
    return 0;
}`)
	decode := func(t *testing.T, data []byte) ([]byte, error) {
		t.Helper()
		cmd := exec.Command(decoder)
		cmd.ExtraFiles = []*os.File{jailerRequest(t, data)}
		return cmd.CombinedOutput()
	}
	reject := func(t *testing.T, wire []byte, reason string) {
		t.Helper()
		out, err := decode(t, wire)
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || string(out) != "vmm-jailer: "+reason+"\n" {
			t.Fatalf("want rejection %q, got %v: %q", reason, err, out)
		}
	}
	s := testJailSpec()
	valid, err := encodeJailSpecBinary(s, false, nil)
	uffdMust(t, err)
	if out, err := decode(t, valid); err != nil || string(out) != s.ID+"\n" {
		t.Fatalf("valid v2 request: %v: got %q", err, out)
	}
	// Recreate the v1 header from the same spec: flags were at byte 5 and
	// the four bytes at offset 8 did not exist.
	v1 := append(bytes.Clone(valid[:8]), valid[12:]...)
	v1[4], v1[5] = 1, valid[11]
	for _, tc := range []struct {
		name, reason string
		wire         []byte
		offset       int
		value        byte
	}{
		{"v1", "invalid request header", v1, 4, 1},
		{"v1-version", "invalid request header", valid, 4, 1},
		{"unknown-low-flag", "unknown request flags", valid, 10, 2},    // bit 9
		{"unknown-high-flag", "unknown request flags", valid, 8, 0x80}, // bit 31
		{"reserved", "nonzero request reserved byte", valid, 5, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := bytes.Clone(tc.wire)
			wire[tc.offset] = tc.value
			reject(t, wire, tc.reason)
		})
	}
	withScore, err := encodeJailSpecBinary(s, false, new(500))
	uffdMust(t, err)
	for missing := 1; missing <= 4; missing++ {
		t.Run(fmt.Sprintf("OOM-score-missing-%d-bytes", missing), func(t *testing.T) {
			reject(t, withScore[:len(withScore)-missing], "truncated request")
		})
	}
	for _, invalid := range []uint32{1001, math.MaxUint32} {
		t.Run(fmt.Sprintf("invalid-OOM-score-%d", invalid), func(t *testing.T) {
			wire := bytes.Clone(withScore)
			binary.BigEndian.PutUint32(wire[len(wire)-4:], invalid)
			reject(t, wire, "invalid jail oom_score_adj")
		})
	}
}

func TestThinJailDescriptors(t *testing.T) {
	decoder := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    struct jail_spec s = {0};
    read_spec(&s);
    printf("%d %d %d %d %d %d %d %d", s.state, s.kernel, s.dev_dir, s.air_gapped,
           s.devices[0], s.devices[1], s.devices[2], s.devices[3]);
    return 0;
}`)
	decode := func(data []byte) (string, error) {
		cmd := exec.Command(decoder)
		cmd.ExtraFiles = []*os.File{jailerRequest(t, data)}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, restore := range []bool{false, true} {
		for _, airGap := range []bool{false, true} {
			for _, tree := range []bool{false, true} {
				s := testJailSpec()
				if restore {
					s.Kernel = 0
				} else {
					s.State, s.Backend, s.UFFD = 0, 0, false
				}
				if airGap {
					s.Vsock, s.AirGapped, s.Devices[1], s.NetNS = true, true, 0, -1
				}
				if tree {
					s.DevDir, s.Devices = true, [4]int{10}
				}
				raw, err := json.Marshal(s)
				uffdMust(t, err)
				var child jailSpec
				uffdMust(t, json.Unmarshal(raw, &child))
				uffdMust(t, child.validateDescriptors())
				if child != s {
					t.Fatalf("JSON changed jail spec: %+v", child)
				}
				data, err := encodeJailSpecBinary(s, false, nil)
				uffdMust(t, err)
				want := fmt.Sprint(s.State, s.Kernel, btoi(tree), btoi(airGap), s.Devices[0], s.Devices[1], s.Devices[2], s.Devices[3])
				if out, err := decode(data); err != nil || out != want {
					t.Fatalf("native jail spec: %v: got %q, want %q", err, out, want)
				}
				reject := func(bad jailSpec, offset, fd int) {
					t.Helper()
					if bad.validateDescriptors() == nil {
						t.Fatalf("Go jail accepted %+v", bad)
					}
					if _, err := encodeJailSpecBinary(bad, false, nil); err == nil {
						t.Fatalf("encoder accepted %+v", bad)
					}
					wire := bytes.Clone(data)
					binary.BigEndian.PutUint32(wire[offset:], uint32(fd))
					if out, err := decode(wire); err == nil || !strings.Contains(out, "vmm-jailer:") {
						t.Fatalf("native jail accepted invalid fd %d at %d: %v %q", fd, offset, err, out)
					}
				}
				for fd := range 4 {
					if restore && fd == 0 {
						continue
					}
					bad := s
					bad.Kernel = fd
					reject(bad, 36, fd)
				}
				bad := s
				bad.Devices[0] = 0
				reject(bad, 52, 0)
				if tree {
					for i := 1; i < 4; i++ {
						bad := s
						bad.Devices[i] = 12
						reject(bad, 52+4*i, 12)
					}
				}
			}
		}
	}
}

func TestAirGapRejectsNetworkedDevTree(t *testing.T) {
	dev, err := os.Open(t.TempDir())
	uffdMust(t, err)
	defer dev.Close()
	uffdMust(t, os.Mkdir(filepath.Join(dev.Name(), "net"), 0755))
	uffdMust(t, os.WriteFile(filepath.Join(dev.Name(), "net/tun"), nil, 0600))
	root, err := os.Open(t.TempDir())
	uffdMust(t, err)
	defer root.Close()
	s := jailSpec{DevDir: true, AirGapped: true, Devices: [4]int{int(dev.Fd())}}
	if err := s.mountDevices(root); err == nil || !strings.Contains(err.Error(), "unexpected network devices") {
		t.Fatalf("Go jail did not reject a swapped dev tree: %v", err)
	}
	probe := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    struct jail_spec s = {.air_gapped = 1, .dev_dir = 1, .devices = {3}};
    jail_devices(AT_FDCWD, &s);
    return 0;
}`)
	cmd := exec.Command(probe)
	cmd.Dir, cmd.ExtraFiles = t.TempDir(), []*os.File{dev}
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "unexpected network devices") {
		t.Fatalf("native jail did not reject a swapped dev tree: %v %s", err, out)
	}
}

func TestJailSpecBinaryLayout(t *testing.T) {
	s := testJailSpec()
	s.Placeholders[0], s.VolumeImages[0] = 16, 17
	data, err := encodeJailSpecBinary(s, true, nil)
	uffdMust(t, err)
	const header = "VMMJ\x02\x00\x00\x06" + // magic, version, reserved, ID length
		"\x00\x00\x00\x07\x00\x00\x00\x18\x00\x01\x02\x03" + // flags, path length, UID
		"\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00\x00\x06\x00\x00\x00\x07" + // root, out, disk, binary
		"\x00\x00\x00\x08\x00\x00\x00\x0e\x00\x00\x00\x0f\x00\x00\x00\x09" + // kernel, backend, state, netns
		"\x00\x00\x00\x0a\x00\x00\x00\x0b\x00\x00\x00\x0c\x00\x00\x00\x0d" // devices
	const prefix = header + "vm_a-7/var/lib/vms/vm_a-7/root"
	if len(data) < len(prefix) || string(data[:len(prefix)]) != prefix {
		t.Fatalf("VMMJ request %x does not start with %x", data, prefix)
	}
	volumes := data[len(prefix):]
	if len(volumes) != 64 || binary.BigEndian.Uint32(volumes) != 16 || binary.BigEndian.Uint32(volumes[32:]) != 17 {
		t.Fatalf("unexpected VMMJ volume descriptors: %x", volumes)
	}
	s.Vsock, s.SharedFSSock = true, 18
	for _, score := range []int{0, 500, 1000} {
		data, err := encodeJailSpecBinary(s, true, &score)
		uffdMust(t, err)
		if flags := binary.BigEndian.Uint32(data[8:]); flags != 0x197 {
			t.Fatalf("OOM score %d: flags %#x, want %#x", score, flags, 0x197)
		}
		want := binary.BigEndian.AppendUint32(bytes.Clone(volumes), 18)
		want = binary.BigEndian.AppendUint32(want, uint32(score))
		if tail := data[len(prefix):]; !bytes.Equal(tail, want) {
			t.Fatalf("OOM score %d: optional fields %x, want %x", score, tail, want)
		}
	}
}

func TestJailSpecJSON(t *testing.T) {
	s := testJailSpec()
	legacy, err := json.Marshal(s)
	uffdMust(t, err)
	if bytes.Contains(legacy, []byte("ReadOnlyDrives")) || bytes.Contains(legacy, []byte("Vsock")) {
		t.Fatalf("legacy jail request includes optional devices: %s", legacy)
	}
	if !bytes.Contains(legacy, []byte(`"OOMScoreAdj":0`)) {
		t.Fatalf("jail request omitted explicit zero OOM score: %s", legacy)
	}
	s.ReadOnlyDrives[0], s.ReadOnlyDrives[1], s.Vsock, s.OOMScoreAdj = 16, 17, true, 500
	data, err := json.Marshal(s)
	uffdMust(t, err)
	var got jailSpec
	uffdMust(t, json.Unmarshal(data, &got))
	if got != s {
		t.Fatalf("jail request: got %+v, want %+v", got, s)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestJailerMemoryMergeFlag(t *testing.T) {
	t.Setenv("CELLGLEN_VMM_JAILER_MEMORY_MERGE", "")
	if !jailerMemoryMerge(true) {
		t.Fatal("empty environment suppressed configured memory merging")
	}
	t.Setenv("CELLGLEN_VMM_JAILER_MEMORY_MERGE", "0")
	if jailerMemoryMerge(true) {
		t.Fatal("environment could not disable configured memory merging")
	}
	for value, want := range map[string]bool{"": false, "0": false, "off": false, "false": false, "yes": false, "1": true, "true": true, "TRUE": true} {
		t.Setenv("CELLGLEN_VMM_JAILER_MEMORY_MERGE", value)
		if got := jailerMemoryMerge(false); got != want {
			t.Errorf("CELLGLEN_VMM_JAILER_MEMORY_MERGE=%q: got %t want %t", value, got, want)
		}
	}
	for _, tc := range []struct {
		uffd, merge bool
		flags       uint32
	}{{false, false, 0}, {true, false, 1}, {false, true, 2}, {true, true, 3}} {
		s := testJailSpec()
		s.UFFD = tc.uffd
		data, err := encodeJailSpecBinary(s, tc.merge, nil)
		uffdMust(t, err)
		if flags := binary.BigEndian.Uint32(data[8:]); flags != tc.flags {
			t.Errorf("uffd=%t merge=%t: flags %#x want %#x", tc.uffd, tc.merge, flags, tc.flags)
		}
	}
}

// Substitute prctl to exercise each kernel answer without changing this process.
func TestJailerMemoryMergeFallback(t *testing.T) {
	probe := compileJailer(t, `
#define prctl fake_prctl
#define main jailer_main
#include "main.c"
#undef main
#undef prctl
#include <stdarg.h>
#include <stdlib.h>
static int fake_errno, calls;
int fake_prctl(int option, ...) {
    va_list ap;
    va_start(ap, option);
    unsigned long enable = va_arg(ap, unsigned long);
    va_end(ap);
    calls++;
    if (option != PR_SET_MEMORY_MERGE || enable != 1) {
        errno = EFAULT;
        return -1;
    }
    errno = fake_errno;
    return fake_errno ? -1 : 0;
}
int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    struct jail_spec s = {.memory_merge = atoi(argv[1])};
    fake_errno = atoi(argv[2]);
    merge_memory(&s);
    printf("calls=%d", calls);
    return 0;
}`)
	for _, tc := range []struct {
		merge bool
		errno unix.Errno
		want  string
	}{
		{false, 0, "calls=0"}, {false, unix.ENOMEM, "calls=0"}, {true, 0, "calls=1"},
		{true, unix.EINVAL, "calls=1"}, {true, unix.ENOSYS, "calls=1"},
	} {
		out, err := exec.Command(probe, fmt.Sprint(btoi(tc.merge)), fmt.Sprint(int(tc.errno))).CombinedOutput()
		if err != nil || string(out) != tc.want {
			t.Fatalf("merge=%t errno=%v: %v: got %q want %q", tc.merge, tc.errno, err, out, tc.want)
		}
	}
	out, err := exec.Command(probe, "1", fmt.Sprint(int(unix.ENOMEM))).CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || !strings.Contains(string(out), "vmm-jailer: memory_merge: ") {
		t.Fatalf("unexpected failure must stop the boot: %v: %s", err, out)
	}
}

// The running kernel either keeps KSM across execve or declines it harmlessly.
func TestJailerMemoryMergeKernel(t *testing.T) {
	probe := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        int merge = prctl(68 /* PR_GET_MEMORY_MERGE */, 0UL, 0UL, 0UL, 0UL);
        if (merge < 0)
            printf("unsupported");
        else
            printf("%d", merge);
        return 0;
    }
    struct jail_spec s = {.memory_merge = 1};
    merge_memory(&s);
    char *args[] = {"/proc/self/exe", "probe", NULL};
    execv(args[0], args);
    return 2;
}`)
	out, err := exec.Command(probe).CombinedOutput()
	switch {
	case err != nil:
		t.Fatalf("memory merge failed the boot: %v: %s", err, out)
	case string(out) == "0":
		t.Skip("kernel supports PR_SET_MEMORY_MERGE but drops it at execve (before Linux 6.7)")
	case string(out) != "1" && string(out) != "unsupported":
		t.Fatalf("unexpected memory merge state %q", out)
	}
	t.Logf("PR_GET_MEMORY_MERGE after execve: %s", out)
}

func TestJailerProcess(t *testing.T) {
	path := compileJailer(t, `#include "main.c"`)
	t.Setenv("CELLGLEN_VMM_JAILER_PATH", path)
	pin := resolveJailerBinary("", uint32(os.Geteuid()), "")
	if pin == nil {
		t.Fatal("trusted executable rejected")
	}
	defer pin.Close()
	uffdMust(t, os.Rename(path, path+"-moved")) // execution must use the pin
	run := func(t *testing.T, fd *os.File, root bool, reason string, args ...string) {
		t.Helper()
		cmd := jailCommand("", pin, []*os.File{fd})
		cmd.Args = append(cmd.Args, args...)
		if root && os.Geteuid() != 0 {
			// The socket creator and owner map to root just inside the child.
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}}}
		} else if !root && os.Geteuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		out, err := cmd.CombinedOutput()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || !strings.Contains(string(out), "vmm-jailer: "+reason) {
			t.Fatalf("want rejection %q, got %v: %s", reason, err, out)
		}
	}
	r, w, err := os.Pipe()
	uffdMust(t, err)
	defer r.Close()
	uffdMust(t, w.Close())
	run(t, r, false, "requires root")
	run(t, r, false, "unexpected arguments", "--probe")
	t.Run("root", func(t *testing.T) {
		if os.Geteuid() != 0 {
			// CLONE_NEWUSER above needs the same uid_map permission as -Ur.
			testuserns.Require(t, "-Ur")
		}
		run(t, r, true, "requires root peer")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@jailer-test-%d", os.Getpid()), Net: "unix"})
		uffdMust(t, err)
		defer ln.Close()
		client, err := net.DialUnix("unix", nil, ln.Addr().(*net.UnixAddr))
		uffdMust(t, err)
		defer client.Close()
		server, err := ln.AcceptUnix()
		uffdMust(t, err)
		defer server.Close()
		for _, conn := range []*net.UnixConn{client, server} {
			f, err := conn.File()
			uffdMust(t, err)
			run(t, f, true, "requires unnamed socketpair")
			uffdMust(t, f.Close())
		}
		valid, err := encodeJailSpecBinary(testJailSpec(), false, nil)
		uffdMust(t, err)
		run(t, jailerRequest(t, valid), true, "jail requires PID namespace")
		for _, n := range []int{0, 67, 68, len(valid) - 1} {
			run(t, jailerRequest(t, valid[:n]), true, "truncated request")
		}
		run(t, jailerRequest(t, append(bytes.Clone(valid), 1)), true, "trailing request data")
		for _, tc := range []struct {
			offset int
			value  byte
			reason string
		}{
			{0, 'X', "invalid request header"}, {4, 1, "invalid request header"},
			{11, byte(jailFlagUFFD | jailFlagSharedFS), "sharedfs requires vsock"},
			{11, byte(jailFlagUFFD | jailFlagSharedFS | jailFlagVsock), "truncated request"},
			{11, byte(jailFlagAirGapped | jailFlagVsock), "invalid air-gapped network descriptors"},
			{7, 0, "invalid request lengths"}, {7, 65, "invalid request lengths"}, {12, 1, "invalid request lengths"},
			{68, '/', "invalid jail id"}, {69, 0, "invalid jail id"}, {68 + len(testJailSpec().ID), 'x', "invalid jail path"},
			{len(valid) - 1, 0, "invalid jail path"}, {43, 0, "invalid restore descriptors"}, {47, 0, "invalid restore descriptors"},
		} {
			data := bytes.Clone(valid)
			data[tc.offset] = tc.value
			run(t, jailerRequest(t, data), true, tc.reason)
		}
		for offset := 16; offset < 68; offset += 4 {
			data := bytes.Clone(valid)
			binary.BigEndian.PutUint32(data[offset:], math.MaxUint32)
			if offset == 16 {
				run(t, jailerRequest(t, data), true, "invalid jail uid")
			} else {
				run(t, jailerRequest(t, data), true, "invalid inherited fd")
				binary.BigEndian.PutUint32(data[offset:], 3)
				run(t, jailerRequest(t, data), true, "invalid inherited fd")
			}
		}
	})
}

func TestJailDevTemplateClonesAndFallback(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	uffdMust(t, unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "size=1m"))
	defer unix.Unmount("/run", unix.MNT_DETACH)
	sources := [4]string{"/dev/null", "/dev/null", "/dev/null", "/dev/urandom"}
	ns := jailNamespaces{dev: startDevTemplates(sources)}
	defer ns.close()
	native := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    struct jail_spec s = {0};
    read_spec(&s);
    jail_devices(s.root, &s);
    return 0;
}`)
	for _, mode := range []string{"tree", "fallback", "tree-native", "fallback-native"} {
		for _, airGap := range []bool{true, false} {
			tree := strings.HasPrefix(mode, "tree")
			useNative := strings.HasSuffix(mode, "-native")
			launcher := ns
			if !tree {
				launcher = jailNamespaces{}
			}
			dir, err := os.Open(t.TempDir())
			uffdMust(t, err)
			defer dir.Close()
			var mounts []*os.File
			s := testJailSpec()
			s.AirGapped, s.Vsock, s.Devices, s.Kernel = airGap, airGap, [4]int{}, 0
			uffdMust(t, launcher.stageDevices(&s, sources, func(m *os.File) int {
				mounts = append(mounts, m)
				if useNative {
					return 4 + len(mounts) // Request and root occupy 3 and 4.
				}
				return int(m.Fd())
			}))
			want := 1
			if !tree {
				want = 4 - btoi(airGap)
			}
			if len(mounts) != want || s.DevDir != tree {
				t.Fatalf("%s airgap=%t: got %d mounts, want %d", mode, airGap, len(mounts), want)
			}
			if useNative {
				data, err := encodeJailSpecBinary(s, false, nil)
				uffdMust(t, err)
				cmd := exec.Command(native)
				cmd.ExtraFiles = append([]*os.File{jailerRequest(t, data), dir}, mounts...)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("native device mounts: %v: %s", err, out)
				}
			} else {
				uffdMust(t, s.mountDevices(dir))
			}
			for _, m := range mounts {
				uffdMust(t, m.Close())
			}
			for _, name := range jailDevices {
				dev, err := beneath(dir, name[1:], unix.O_RDWR, 0)
				if airGap && name == "/dev/net/tun" {
					if !os.IsNotExist(err) {
						t.Fatalf("air gap has tun: %v", err)
					}
					continue
				}
				uffdMust(t, err)
				st, err := statFile(dev)
				dev.Close()
				if err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
					t.Fatalf("unusable device %s: %v", name, err)
				}
			}
			if tree {
				if err := unix.Mkdirat(int(dir.Fd()), "dev/extra", 0755); err != unix.EROFS {
					t.Fatalf("template is not read-only: %v", err)
				}
				uffdMust(t, unix.Unmount(filepath.Join(dir.Name(), "dev"), unix.MNT_DETACH))
			} else {
				for _, path := range jailDevices {
					if !airGap || path != "/dev/net/tun" {
						uffdMust(t, unix.Unmount(filepath.Join(dir.Name(), path), unix.MNT_DETACH))
					}
				}
			}
		}
	}
}

func TestJailerExecve(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("jailer mounts and credential drop require root")
	}
	testuserns.Require(t, "-mnpf") // unshare also makes the new mounts private.
	jailer, err := os.Open(compileJailer(t, `#include "main.c"`))
	uffdMust(t, err)
	defer jailer.Close()

	// The pivoted root has no dynamic loader.
	probe := filepath.Join(t.TempDir(), "firecracker")
	build := exec.Command("go", "build", "-o", probe, "./testdata/jailer_probe.go")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build execve probe: %v\n%s", err, out)
	}
	// Probe the capability before launching either jailer. Only this throwaway
	// child adjusts its own score; the test runner's score is never changed.
	if out, err := exec.Command(probe, "--inherit-oom", "-1000").CombinedOutput(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 77 && string(out) == "requires host CAP_SYS_RESOURCE\n" {
			t.Skip("jailer score floor requires host CAP_SYS_RESOURCE")
		}
		t.Fatalf("OOM score prerequisite: %v: %s", err, out)
	}

	devices := [4]string{"/dev/null", "/dev/null", "/dev/null", "/dev/null"}
	ns := jailNamespaces{dev: startDevTemplates(devices)}
	defer ns.close()
	run := func(t *testing.T, name, mode string, inheritedScore, requestedScore *int) {
		t.Run(name, func(t *testing.T) {
			dir := shortSocketDir(t)
			airGapped := strings.HasPrefix(mode, "airgap")
			sharedFS := strings.Contains(mode, "-sharedfs")
			s := jailSpec{ID: mode, UID: 12345, RootPath: filepath.Join(dir, "root"), UFFD: mode == "uffd", Vsock: airGapped || sharedFS, AirGapped: airGapped}
			out := filepath.Join(dir, "out")
			uffdMust(t, os.Mkdir(s.RootPath, 0755))
			uffdMust(t, os.Mkdir(out, 0755))
			marker := func(name string) string {
				path := filepath.Join(dir, name)
				uffdMust(t, os.WriteFile(path, []byte(filepath.Base(name)), 0644))
				return path
			}
			marker("root/jail-root")
			marker("out/output")

			files := []*os.File{nil} // fd 3 is filled once the mount numbers are known.
			mountFile := func(src *os.File, readOnly bool) (int, error) {
				m, err := cloneMount(src, readOnly)
				if err != nil {
					return 0, err
				}
				t.Cleanup(func() { m.Close() })
				files = append(files, m)
				return len(files) + 2, nil
			}
			mount := func(path string, readOnly bool) int {
				t.Helper()
				src, err := absolute(path, unix.O_PATH)
				uffdMust(t, err)
				defer src.Close()
				fd, err := mountFile(src, readOnly)
				uffdMust(t, err)
				return fd
			}
			s.Root, s.Out = mount(s.RootPath, false), mount(out, false)
			s.Disk = mount(marker("disk"), false)
			s.Binary = mount(probe, true)
			var launcher jailNamespaces
			wantTree := strings.Contains(mode, "-dev")
			if wantTree {
				launcher = ns
			}
			uffdMust(t, launcher.stageDevices(&s, devices, func(m *os.File) int {
				t.Cleanup(func() { m.Close() })
				files = append(files, m)
				return len(files) + 2
			}))
			if s.DevDir != wantTree {
				t.Fatalf("consolidated dev mount = %t, want %t", s.DevDir, wantTree)
			}
			if strings.HasPrefix(mode, "cold") || airGapped {
				s.Kernel = mount(marker("kernel"), true)
			} else {
				s.State = mount(marker("state"), true)
				if s.UFFD {
					path := filepath.Join(dir, "uffd.sock")
					listenUFFD(t, path)
					s.Backend = mount(path, true)
				} else {
					s.Backend = mount(marker("memory"), true)
				}
			}
			var listener *net.UnixListener
			if sharedFS {
				path := filepath.Join(dir, firecracker.SharedFSSocketName)
				listener = listenUFFD(t, path)
				vm, err := os.Open(dir)
				uffdMust(t, err)
				defer vm.Close()
				h := authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
				pin, err := h.vmSocket(vm, firecracker.SharedFSSocketName)
				uffdMust(t, err)
				defer pin.Close()
				// Replace the pathname after pinning; neither permission
				// changes nor the jail mount should follow it.
				uffdMust(t, os.Rename(path, path+".old"))
				uffdMust(t, os.WriteFile(path, nil, 0600))
				uffdMust(t, setSocketOwnerMode(pin, os.Geteuid(), s.UID, 0660))
				s.SharedFSSock, err = mountFile(pin, true)
				uffdMust(t, err)
			}
			if mode == "volumes" || airGapped {
				vm, err := os.Open(dir)
				uffdMust(t, err)
				defer vm.Close()
				image := filepath.Join(dir, "attached")
				data := make([]byte, 512)
				copy(data, "attached")
				uffdMust(t, os.WriteFile(image, data, 0600))
				h := authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
				spawn := spawnSpec{Configuration: firecracker.SpawnConfiguration{VolumeSlots: 2, VolumePaths: []string{image}}}
				if mode == "volumes" {
					spawn.Snapshot = "captured"
					last := filepath.Join(dir, "last")
					uffdMust(t, os.WriteFile(last, bytes.Repeat([]byte{'z'}, 512), 0600))
					spawn.Configuration.VolumeSlots = 4
					spawn.Configuration.VolumePaths = []string{image, firecracker.JailVolumePlaceholder(1), last}
				}
				uffdMust(t, h.stageVolumeMounts(vm, spawn, s.UID, &s, mountFile))
			}
			if airGapped {
				s.NetNS = -1
				s.ReadOnlyDrives = [2]int{mount(marker("ro0"), true), mount(marker("ro1"), true)}
			}
			if !airGapped || mode == "airgap-shared" {
				var ns *os.File
				var err error
				if airGapped {
					if !canShareEmptyNet() {
						t.Skip("shared netns requires Landlock ABI v6")
					}
					ns, err = newEmptyNetNS()
				} else {
					ns, err = os.Open("/proc/self/ns/net")
				}
				uffdMust(t, err)
				defer ns.Close()
				s.NetNS = 3 + len(files)
				files = append(files, ns, ns) // Include an unreferenced extra fd.
			}
			selectedJailer := jailer
			var data []byte
			var err error
			if strings.HasSuffix(mode, "-go") {
				selectedJailer = nil
				if requestedScore != nil {
					s.OOMScoreAdj = *requestedScore
				}
				data, err = json.Marshal(s)
			} else {
				data, err = encodeJailSpecBinary(s, false, requestedScore)
			}
			uffdMust(t, err)
			files[0] = jailerRequest(t, data)
			cmd := jailCommand(os.Args[0], selectedJailer, files)
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: s.cloneFlags()}
			if inheritedScore != nil {
				// Seed this PID-namespace child's score, then exec the jailer
				// with the same PID and inherited descriptors.
				cmd.Path = probe
				cmd.Args = append([]string{probe, "--inherit-oom", fmt.Sprint(*inheritedScore)}, cmd.Args...)
			}
			got, err := cmd.CombinedOutput()
			if want := fmt.Sprintf("%s %d %d", mode, s.UID, s.UID); err != nil || string(got) != want {
				t.Fatalf("jailer execve: %v: got %q, want %q", err, got, want)
			}
			if listener != nil {
				uffdMust(t, listener.SetDeadline(time.Now().Add(time.Second)))
				conn, err := listener.AcceptUnix()
				uffdMust(t, err)
				conn.Close()
				target := filepath.Join(s.RootPath, firecracker.JailSharedFSSock[1:])
				if st, err := os.Lstat(target); err != nil || !st.Mode().IsRegular() {
					t.Fatalf("sharedfs socket mount escaped the private jail: %v (%v)", st, err)
				}
			}
		})
	}
	for _, mode := range []string{"cold", "file", "file-go", "uffd", "volumes", "airgap", "airgap-shared", "airgap-go",
		"cold-dev", "cold-dev-go", "file-dev", "file-dev-go", "airgap-dev", "airgap-dev-go",
		"cold-sharedfs", "cold-sharedfs-go", "airgap-sharedfs", "airgap-sharedfs-go"} {
		run(t, mode, mode, nil, nil)
	}
	for _, jailer := range []struct{ name, suffix string }{{"native", ""}, {"go", "-go"}} {
		t.Run("oom-"+jailer.name, func(t *testing.T) {
			run(t, "legacy-from-negative", "cold"+jailer.suffix, new(-900), nil)
			for _, inherited := range []int{-900, 0, 750} {
				for _, requested := range []int{0, 500, 1000} {
					run(t, fmt.Sprintf("%d-to-%d", inherited, requested),
						fmt.Sprintf("cold-oom-%d%s", requested, jailer.suffix), &inherited, &requested)
				}
			}
		})
	}
}

// Measure process startup through the first authorization failure, not VM boot.
func BenchmarkJailerStartup(b *testing.B) {
	helper := filepath.Join(b.TempDir(), "vmm-helper")
	if out, err := exec.Command("go", "build", "-o", helper, ".").CombinedOutput(); err != nil {
		b.Fatalf("build helper: %v\n%s", err, out)
	}
	jailer := "../vmm-jailer/vmm-jailer"
	if _, err := os.Stat(jailer); os.IsNotExist(err) {
		jailer = compileJailer(b, `#include "main.c"`)
	}
	for _, tc := range []struct {
		name, path string
		args       []string
	}{{"Go", helper, []string{"jail"}}, {"C", jailer, nil}} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				err := exec.Command(tc.path, tc.args...).Run()
				if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
					b.Fatalf("unexpected startup result: %v", err)
				}
			}
		})
	}
}
