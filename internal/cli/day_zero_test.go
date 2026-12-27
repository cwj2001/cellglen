package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDefaultMemoryPoolMB(t *testing.T) {
	for _, tc := range []struct {
		name  string
		total uint64
		want  int
	}{
		{"unavailable", 0, 4096},
		{"8 GiB", 8 << 30, 4096},
		{"one byte below 8 GiB", (8 << 30) - 1, 4095},
		{"7.75 GiB cloud VM", 7936 << 20, 3840},
		{"large host", 64 << 30, 4096},
		{"floor on small hosts", 4 << 30, 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultMemoryPoolMB(tc.total); got != tc.want {
				t.Fatalf("default pool for %d bytes = %d MiB, want %d MiB", tc.total, got, tc.want)
			}
		})
	}
}

func TestDoctorMemoryPoolReserve(t *testing.T) {
	for _, tc := range []struct {
		meminfo string
		status  string
		fix     string
	}{
		{"MemAvailable: 5000000 kB\nMemTotal: 8388608 kB\n", "pass", ""},
		{"MemTotal: 8388607 kB\nMemAvailable: 7000000 kB\n", "fail", "--memory-pool-mb 4095"},
		{"MemTotal: 4681728 kB\n", "fail", "--memory-pool-mb 476"},
		{"MemTotal: 4194304 kB\n", "fail", "Add RAM"},
		{"MemTotal: 9000 MB\n", "warn", ""},
		{"MemTotal: 8388608 kB\nMemTotal: 8388608 kB\n", "warn", ""},
	} {
		total := readMemTotal(func(string) ([]byte, error) { return []byte(tc.meminfo), nil })
		check := checkDoctorMemoryPool(4096<<20, 256, total)
		if check.Status != tc.status || (tc.fix != "" && !strings.Contains(check.Fix, tc.fix)) {
			t.Errorf("MemTotal from %q: got %+v, want %s with fix %q", tc.meminfo, check, tc.status, tc.fix)
		}
	}
}

func TestDayZeroMemoryPoolDoesNotTreatExplicitZeroAsAuto(t *testing.T) {
	for _, pool := range []string{"0", "-1"} {
		if _, _, err := parseInitArgs([]string{"--dir", "/srv/cellglen", "--node-uid", "1000", "--memory-pool-mb", pool}); err == nil {
			t.Errorf("init accepted explicit pool %s", pool)
		}
		if _, _, err := parseClusterNodeBundleArgs([]string{"--cluster-dir", "/srv/controller", "--node-id", "worker", "--advertise", "127.0.0.1:9443", "--out", "/tmp/worker.tar.gz", "--memory-pool-mb", pool}); err == nil {
			t.Errorf("node-bundle accepted explicit pool %s", pool)
		}
	}
}

func kvmTestACL(mask, other uint16, uids ...uint32) []byte {
	return kvmTestACLWithGroup(mask, other, 0, uids...)
}

func kvmTestACLWithGroup(mask, other uint16, gid uint32, uids ...uint32) []byte {
	raw := binary.LittleEndian.AppendUint32(nil, 2)
	entry := func(tag, perm uint16, id uint32) {
		raw = binary.LittleEndian.AppendUint16(raw, tag)
		raw = binary.LittleEndian.AppendUint16(raw, perm)
		raw = binary.LittleEndian.AppendUint32(raw, id)
	}
	const undefined = ^uint32(0)
	entry(0x01, 6, undefined) // owning user
	for _, uid := range uids {
		entry(0x02, 6, uid) // named user
	}
	entry(0x04, 6, undefined) // owning group
	if gid != 0 {
		entry(0x08, 6, gid) // named group
	}
	entry(0x10, mask, undefined)
	entry(0x20, other, undefined)
	return raw
}

func TestDoctorKVMJailAccessHonorsACLPrecedence(t *testing.T) {
	const uidBase = 2000000
	for _, tc := range []struct {
		name string
		meta fileMeta
		acl  []byte
		want string
	}{
		{"world mode without an ACL", fileMeta{Mode: 0o666}, nil, "pass"},
		{"kvm group without ACL", fileMeta{Mode: 0o660, GID: 108}, nil, "fail"},
		{"ACL grants every jail slot", fileMeta{Mode: 0o660, GID: 108}, kvmTestACL(6, 0, uidBase+1, uidBase+2), "pass"},
		{"ACL mask denies write even with world RW", fileMeta{Mode: 0o646, GID: 108}, kvmTestACL(4, 6, uidBase+1), "fail"},
		{"matched owning GID cannot fall back to other", fileMeta{Mode: 0o606, GID: uidBase + 1}, nil, "fail"},
		{"malformed ACL cannot fall back to mode", fileMeta{Mode: 0o666}, []byte{2, 0}, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := checkDoctorKVMJailAccess(tc.meta, uidBase, 2, func() ([]byte, error) { return tc.acl, nil })
			if check.Status != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, check)
			}
			if tc.want == "fail" && (!strings.Contains(check.Fix, "setfacl") || !strings.Contains(check.Fix, "udev") || strings.Contains(check.Fix, "chmod")) {
				t.Fatalf("missing ACL/udev advice: %+v", check)
			}
		})
	}
}

func TestUpKVMPreflightChecksServiceModeBeforeHostSetup(t *testing.T) {
	for _, tc := range []struct {
		name         string
		owner, group uint32
		mode         uint32
	}{
		{"owner lacks write", 1001, 108, 0466},
		{"primary group lacks write", 0, 1001, 0646},
		{"supplementary group lacks read", 0, 108, 0626},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, st := newFakeUpEnv(0, "alice")
			// Every jail UID has access through "other"; the service user
			// cannot use that class when an owner or group entry matches.
			st.metas[kvmDevicePath] = fileMeta{Exists: true, IsChar: true, Mode: os.FileMode(tc.mode), UID: tc.owner, GID: tc.group}
			var out bytes.Buffer
			exit := runUpWithEnv(t.Context(), []string{"--dir", "/srv/cellglen"}, "json", &out, &bytes.Buffer{}, env)
			if exit != 1 || !strings.Contains(out.String(), "service UID 1001") || !slices.Equal(st.rootCalls, []string{"artifacts:/opt/cellglen"}) {
				t.Fatalf("service access denial did not stop bootstrap: exit=%d steps=%v output=%s", exit, st.rootCalls, out.String())
			}
		})
	}
}

func TestUpRejectsJailOwnedByAnotherServiceUser(t *testing.T) {
	env, st := newFakeUpEnv(0, "alice")
	st.metas["/srv/cellglen/config/sandboxd.json"] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: 1001}
	read := env.readSafeConfig
	env.readSafeConfig = func(path string, limit int64) ([]byte, error) {
		raw, err := read(path, limit)
		return bytes.Replace(raw, []byte(`"nodeUID":1001`), []byte(`"nodeUID":1002`), 1), err
	}
	var out bytes.Buffer
	exit := runUpWithEnv(t.Context(), []string{"--dir", "/srv/cellglen"}, "json", &out, &bytes.Buffer{}, env)
	if exit != 2 || !strings.Contains(out.String(), "nodeUID 1002") || !slices.Equal(st.rootCalls, []string{"artifacts:/opt/cellglen"}) {
		t.Fatalf("mismatched deployment user: exit=%d steps=%v output=%s", exit, st.rootCalls, out.String())
	}
}

func TestUpPreflightUsesAllConfiguredJailSlots(t *testing.T) {
	const base = 3100000
	slots := []uint32{base + 1, base + 2, base + 3}
	jailOnly := kvmTestACL(6, 0, slots...)
	for _, tc := range []struct {
		name   string
		gid    uint32
		acl    []byte
		denied string
	}{
		{"supplementary owning group", 108, jailOnly, ""},
		{"primary owning group", 1001, jailOnly, ""},
		{"supplementary named group", 42, kvmTestACLWithGroup(6, 0, 108, slots...), ""},
		{"primary named group", 42, kvmTestACLWithGroup(6, 0, 1001, slots...), ""},
		{"named service user", 42, kvmTestACL(6, 0, 1001, base+1, base+2, base+3), ""},
		{"jailed access does not grant service access", 42, jailOnly, "service UID 1001"},
		{"group mask blocks service despite world access", 42, kvmTestACLWithGroup(4, 6, 108), "service UID 1001"},
		{"named user mask overrides world access", 42, kvmTestACL(4, 6, 1001), "service UID 1001"},
		{"missing last slot blocks setup and service start", 108, kvmTestACL(6, 0, base+1, base+2), "UID 3100003"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, st := newFakeUpEnv(0, "alice")
			st.metas[kvmDevicePath] = fileMeta{Exists: true, IsChar: true, Mode: 0o660, GID: tc.gid}
			st.metas["/srv/cellglen/config/sandboxd.json"] = fileMeta{Exists: true, IsReg: true, Mode: 0o600, UID: 1001}
			env.readSafeConfig = func(path string, _ int64) ([]byte, error) {
				if path != "/srv/cellglen/config/vmm-helper.json" {
					t.Fatalf("up checked the wrong jail policy: %q", path)
				}
				return fmt.Appendf(nil, `{"uidBase":%d,"slots":3,"nodeUID":1001,"home":"/srv/cellglen/home","firecracker":"/opt/cellglen/firecracker","kernel":"/opt/cellglen/vmlinux","cgroupRoot":"/sys/fs/cgroup/cellglen-workload","stateDir":"/var/lib/cellglen-vmm","maxCaptureMiB":1024,"controlAddresses":["127.0.0.1"]}`, base), nil
			}
			env.readKVMACL = func() ([]byte, error) { return tc.acl, nil }
			var out, diag bytes.Buffer
			exit := runUpWithEnv(context.Background(), []string{"--dir", "/srv/cellglen"}, "json", &out, &diag, env)
			if tc.denied == "" {
				if exit != 0 {
					t.Fatalf("valid ACL refused: %s %s", out.String(), diag.String())
				}
				if !slices.Contains(st.rootCalls, "service:start") {
					t.Fatalf("valid ACL prevented service start: %v", st.rootCalls)
				}
				return
			}
			if exit != 1 || !slices.Equal(st.rootCalls, []string{"artifacts:/opt/cellglen"}) || len(st.userCalls) != 0 {
				t.Fatalf("KVM preflight allowed work on an unusable host: root=%v user=%v", st.rootCalls, st.userCalls)
			}
			for _, want := range []string{"kvm_preflight_failed", tc.denied, `sudo setfacl -m \"u:alice:rw\" /dev/kvm`, "3100001 3100003 | sudo setfacl"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("failure missing %q: %s", want, out.String())
				}
			}
		})
	}
}
