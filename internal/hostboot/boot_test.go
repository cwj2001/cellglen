package hostboot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUntrustedRootPathsRefusedBeforeMutation(t *testing.T) {
	dir := t.TempDir()
	untrusted := filepath.Join(dir, "untrusted")
	if err := os.Mkdir(untrusted, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(untrusted, 0777); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(untrusted, "vmm-helper.json")
	if err := os.WriteFile(policy, []byte("{not read}"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPolicy(policy); err == nil || !strings.Contains(err.Error(), "unsafe root directory") {
		t.Fatalf("policy under a writable or non-root directory was read: %v", err)
	}
	state := filepath.Join(untrusted, "state")
	if _, err := PrepareState(state); err == nil || !strings.Contains(err.Error(), "unsafe root directory") {
		t.Fatalf("state setup accepted untrusted ancestry: %v", err)
	}
	if _, err := os.Lstat(state + "-private"); !os.IsNotExist(err) {
		t.Fatalf("state backing was created below an untrusted directory: %v", err)
	}
	if _, err := PrepareCgroup(dir, 2000, 2000, Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000}); err == nil {
		t.Fatal("attempt to prepare a non-cgroup path was not refused")
	}
}

func TestDirectoryOpenDoesNotFollowLeafSymlink(t *testing.T) {
	dirPath := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dirPath, "state")); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if dir, _, err := directoryAt(parent, "state", unix.O_PATH, true, 0711); err == nil {
		dir.Close()
		t.Fatal("state directory open followed a symlink")
	}
}

func TestRootFileDoesNotOpenDevicesOrMagicLinks(t *testing.T) {
	if _, err := readRootFile("/dev/null", 4096); err == nil || !strings.Contains(err.Error(), "unsafe root configuration") {
		t.Fatalf("device must be refused before open for read: %v", err)
	}
	if _, err := readRootFile("/proc/self/status", 4096); err == nil {
		t.Fatal("process magic link accepted as trusted configuration parent")
	}
}

func TestBootCPUConfigurationRejectsInvalidAndUnboundedLimits(t *testing.T) {
	const valid = `{"version":1,"parentQuotaUS":800000,"periodUS":100000}`
	if c, err := decodeConfig([]byte(valid)); err != nil || c != (Config{1, 800000, 100000}) {
		t.Fatalf("boot config could not restore the provisioned ceiling: %+v, %v", c, err)
	}
	for _, raw := range []string{
		`null`, `{}`, valid + `{}`,
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"parentQuotaUS":800000`, `"parentQuotaUS":0`, 1),
		strings.Replace(valid, `"periodUS":100000`, `"periodUS":1000001`, 1),
		strings.TrimSuffix(valid, "}") + `,"extra":true}`,
	} {
		if _, err := decodeConfig([]byte(raw)); err == nil {
			t.Errorf("accepted invalid boot configuration %q", raw)
		}
	}
}

func TestStateBindRecoveryNeverStacksOrReplacesForeignMount(t *testing.T) {
	const parent = 10
	src := unix.Stat_t{Dev: 1, Ino: 20}
	for _, tc := range []struct {
		name  string
		mount uint64
		state unix.Stat_t
		bind  bool
		fail  bool
	}{
		{"reboot lost the bind", parent, unix.Stat_t{Dev: 1, Ino: 30}, true, false},
		{"service restart keeps the bind", parent + 1, src, false, false},
		{"foreign mount is never covered", parent + 2, unix.Stat_t{Dev: 9, Ino: 20}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bind, err := stateBindNeeded(parent, tc.mount, src, tc.state)
			if bind != tc.bind || (err != nil) != tc.fail {
				t.Fatalf("bind=%v, err=%v", bind, err)
			}
		})
	}
}
