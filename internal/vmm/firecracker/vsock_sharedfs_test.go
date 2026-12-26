package firecracker

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestSharedFSVsockPath(t *testing.T) {
	got, err := HostSharedFSUDSPath("/home/node", "VM_1")
	if err != nil || got != "/home/node/vms/VM_1/sharedfs.sock" || JailSharedFSSock != "/vsock/vsock.sock_49984" || SharedFSVsockPort == DefaultEnvdVsockPort {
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

func TestSharedDirMountJSONRejectsAmbiguousGrants(t *testing.T) {
	for _, input := range []string{
		`{"name":"data","guestPath":"/data","readOnly":true,"readOnly":false}`,
		`{"name":"data","guestPath":"/data","ReadOnly":true}`,
		`{"name":"data","guestPath":"/data","readOnly":null}`,
		`{"name":"data","guestPath":"/data","mountID":null}`,
		`{"name":"data","guestPath":"/data","mountId":"other"}`,
		`{"name":"data","guestPath":"/data","mountID":"a","mountID":"b"}`,
		`{"name":"data","guestPath":"/data","mountID":"../other"}`,
		`{"name":"data","guestPath":"/data","hostPath":"/private"}`,
		`null`,
	} {
		var mount SharedDirMountSpec
		if err := json.Unmarshal([]byte(input), &mount); err == nil {
			t.Errorf("accepted ambiguous grant: %s", input)
		}
	}
	mount := SharedDirMountSpec{ReadOnly: true}
	if err := json.Unmarshal([]byte(`{"name":"data","guestPath":"/data"}`), &mount); err != nil ||
		mount != (SharedDirMountSpec{Name: "data", GuestPath: "/data"}) {
		t.Fatalf("omitted readOnly must default to false: %+v (%v)", mount, err)
	}
	legacy, err := NormalizeSharedDirMounts([]SharedDirMountSpec{mount})
	if err != nil || len(legacy) != 1 || legacy[0].MountID != "" || legacy[0].GrantKey() != "data" {
		t.Fatalf("changed single grant: %+v (%v)", legacy, err)
	}
}

func TestSharedDirSameExport(t *testing.T) {
	specs := []SharedDirMountSpec{
		{Name: "projects", MountID: "Source_1", GuestPath: "/workspace", SubPath: "team/source"},
		{Name: "projects", MountID: "deps", GuestPath: "/dependencies", SubPath: "team/dependencies", ReadOnly: true},
		{Name: "projects", MountID: "reports", GuestPath: "/reports", SubPath: "team/reports"},
		{Name: "projects", MountID: strings.Repeat("D", 64), GuestPath: "/documents", SubPath: "team/documents", ReadOnly: true},
	}
	if err := ValidateSharedDirMounts(specs); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []SharedDirMountSpec
	if err := json.Unmarshal(raw, &decoded); err != nil || !slices.Equal(decoded, specs) {
		t.Fatalf("explicit IDs did not round-trip: %s (%v)", raw, err)
	}

	for i := range specs {
		specs[i].MountID = ""
	}
	if err := ValidateSharedDirMounts(specs); err == nil {
		t.Fatal("ambiguous Hello keys accepted without normalization")
	}
	got, err := NormalizeSharedDirMounts(specs)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range []string{"m1", "m2", "m3", "m4"} {
		if got[i].MountID != key || got[i].GrantKey() != key || specs[i].MountID != "" {
			t.Fatalf("grant %d: %+v (input %+v)", i, got[i], specs[i])
		}
	}
	for _, input := range [][]SharedDirMountSpec{specs, got} {
		again, err := NormalizeSharedDirMounts(input)
		if err != nil || !slices.Equal(again, got) {
			t.Fatalf("unstable grants: %+v (%v)", again, err)
		}
	}
}

func TestSharedDirGrantKeyCollisions(t *testing.T) {
	specs := []SharedDirMountSpec{
		{Name: "projects", GuestPath: "/workspace", SubPath: "team/src"},
		{Name: "projects", GuestPath: "/copy", SubPath: "team/src-old"},
		{Name: "projects", GuestPath: "/docs", SubPath: "docs", MountID: "m2"},
		{Name: "m1", GuestPath: "/legacy"},
		{Name: "extra", GuestPath: "/extra", MountID: "m4"},
	}
	got, err := NormalizeSharedDirMounts(specs)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range []string{"m3", "m5", "m2", "m1", "m4"} {
		if got[i].GrantKey() != key {
			t.Fatalf("grant %d: got %q, want %q", i, got[i].GrantKey(), key)
		}
	}
	if raw, err := json.Marshal(got[3]); err != nil || string(raw) != `{"name":"m1","guestPath":"/legacy","readOnly":false}` {
		t.Fatalf("changed legacy wire format: %s (%v)", raw, err)
	}
	for _, duplicate := range []string{"m1", "m2", "m4"} {
		specs[0].MountID = duplicate
		if _, err := NormalizeSharedDirMounts(specs); err == nil {
			t.Errorf("accepted duplicate grant key %q", duplicate)
		}
	}
}

func TestSharedDirNestedMounts(t *testing.T) {
	mount := func(id, subPath string, ro bool) SharedDirMountSpec {
		return SharedDirMountSpec{Name: "projects", MountID: id, GuestPath: "/" + id, SubPath: subPath, ReadOnly: ro}
	}
	check := func(valid bool, specs ...SharedDirMountSpec) {
		t.Helper()
		for range 2 {
			if err := ValidateSharedDirMounts(specs); (err == nil) != valid {
				t.Errorf("validate %+v: %v, want valid=%v", specs, err, valid)
			}
			slices.Reverse(specs)
		}
	}

	for _, paths := range []struct{ parent, child string }{
		{"demo", "demo/modules/search"},
		{"", "modules/search"},
	} {
		for _, parentRO := range []bool{false, true} {
			parent := mount("repo", paths.parent, parentRO)
			for _, childRO := range []bool{false, true} {
				check(parentRO, parent, mount("work", paths.child, childRO))
				check(false, parent, mount("work", paths.parent, childRO))
			}
		}
	}

	repo := mount("repo", "demo", true)
	a, b := mount("a", "demo/a", false), mount("b", "demo/b", false)
	check(true, repo, a, b)
	sub := mount("sub", "demo/a/sub", false)
	check(false, repo, a, sub)
	a.ReadOnly = true
	check(true, repo, a, b)
	check(true, repo, a, sub)

	work := mount("work", "demo/modules/search", false)
	for _, guestPath := range []string{"/repo", "/repo/work"} {
		work.GuestPath = guestPath
		check(false, repo, work)
	}
}

func TestSharedDirInvalidMounts(t *testing.T) {
	a := SharedDirMountSpec{Name: "projects", MountID: "source", GuestPath: "/workspace", SubPath: "team/source"}
	b := SharedDirMountSpec{Name: "other", MountID: "docs", GuestPath: "/docs", SubPath: a.SubPath, ReadOnly: true}
	if err := ValidateSharedDirMounts([]SharedDirMountSpec{a, b}); err != nil {
		t.Fatalf("separate exports with identical subpaths: %v", err)
	}
	for _, id := range []string{"-x", "_x", ".", "..", "a.b", "a/b", `a\b`, "a b", "a\x00", "a\n", "é", strings.Repeat("a", 65)} {
		a.MountID = id
		if err := ValidateSharedDirMounts([]SharedDirMountSpec{a}); err == nil {
			t.Errorf("accepted mountID %q", id)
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
