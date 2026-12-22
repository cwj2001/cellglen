package firecracker

import (
	"fmt"
	"strings"
	"testing"
)

func TestSharedFSVsockPath(t *testing.T) {
	got, err := HostSharedFSUDSPath("/state", "VM_1")
	if err != nil || got != "/state/vms/VM_1/root"+JailSharedFSSock || JailSharedFSSock != "/vsock/vsock.sock_49984" || SharedFSVsockPort == DefaultEnvdVsockPort {
		t.Fatalf("guest-initiated endpoint %q: %v", got, err)
	}
	for _, p := range []string{"", "/", "relative", "//state", "/tmp/..", "/tmp/", "/tmp//dir", "/tmp/./dir", "/bad dir", "/x\x00", "/x\\y"} {
		if _, err := HostSharedFSUDSPath(p, "vm"); err == nil {
			t.Errorf("accepted state directory %q", p)
		}
	}
	for _, id := range []string{"", ".", "..", "../vm", "vm/1", "-x", "vm\n", strings.Repeat("x", 65)} {
		if _, err := HostSharedFSUDSPath("/state", id); err == nil {
			t.Errorf("accepted VM ID %q", id)
		}
	}
}

func TestSharedDirGrants(t *testing.T) {
	check := func(ok bool, specs ...SharedDirMountSpec) {
		t.Helper()
		if err := ValidateSharedDirMounts(specs); (err == nil) != ok {
			t.Errorf("validate %+v: %v", specs, err)
		}
	}
	for _, n := range []string{"", "Upper", "-foo", "_foo", "a.b", "a/b", "a\x00", strings.Repeat("n", 65)} {
		check(false, SharedDirMountSpec{Name: n, GuestPath: "/mnt/data"})
	}
	for _, p := range []string{"", "x", "/", "//x", "/x/", "/x/../y", "/x//y", "/x/.", "/x y", "/x\u2003y", "/x\n", "/x\x00", "/x\\y", "/\xff", "/" + strings.Repeat("a", 256)} {
		check(false, SharedDirMountSpec{Name: "data", GuestPath: p})
	}
	for _, p := range []string{"/proc", "/sys", "/dev", "/run", "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64"} {
		check(false, SharedDirMountSpec{Name: "data", GuestPath: p})
		check(false, SharedDirMountSpec{Name: "data", GuestPath: p + "/file"})
		check(true, SharedDirMountSpec{Name: "data", GuestPath: p + "-data"})
	}
	a := SharedDirMountSpec{Name: "a_b-1", GuestPath: "/mnt/a"}
	b := SharedDirMountSpec{Name: "b", GuestPath: "/mnt/a/b", ReadOnly: true}
	check(false, a, b)
	check(false, b, a)
	b.GuestPath = a.GuestPath
	check(false, a, b)
	b.GuestPath = "/mnt/abc"
	check(true, a, b)
	b.Name = a.Name
	check(false, a, b)
	var specs []SharedDirMountSpec
	for i := range 9 {
		specs = append(specs, SharedDirMountSpec{Name: fmt.Sprint(i), GuestPath: fmt.Sprintf("/mnt/%d", i)})
	}
	check(true, specs[:8]...)
	check(false, specs...)
}
