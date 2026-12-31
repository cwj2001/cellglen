package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestHostBootVerifyUsesUnitConfigFlag(t *testing.T) {
	var diag bytes.Buffer
	// A missing service file must reach verification, not be mistaken for
	// a profile and rejected as a missing subcommand argument.
	code := Run(t.Context(), []string{"host", "boot-verify", "-config", filepath.Join(t.TempDir(), "node.json")}, nil, io.Discard, &diag)
	if code != 1 || !strings.Contains(diag.String(), "boot_verification_failed") {
		t.Fatalf("systemd pre-start did not reach verification: %d %s", code, &diag)
	}
}

func TestHostBootVerifyRunsAsNodeAndFailsBeforeServe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deploy")
	var diag bytes.Buffer
	if code := Run(t.Context(), []string{"init", "--dir", dir, "--node-uid", "2050"}, nil, io.Discard, &diag); code != 0 {
		t.Fatalf("init: %s", &diag)
	}
	env, fs := newFakeHostEnv(t, dir, 2050)
	path := filepath.Join(dir, "config", "sandboxd.json")
	jail, err := firecracker.DecodeJailConfig(fs.files[filepath.Join(dir, "config", "vmm-helper.json")])
	if err != nil {
		t.Fatal(err)
	}
	env.jailConfigPath = "/etc/node-vmm/vmm-helper.json"
	env.readBootPolicy = func(p string) (firecracker.JailConfig, error) {
		if p != env.jailConfigPath {
			return firecracker.JailConfig{}, errors.New("not installed policy")
		}
		return jail, nil
	}
	var hostErr error
	env.verifyBoot = func(c firecracker.JailConfig, uid int, bootPath string) error {
		if c.StateDir != jail.StateDir || c.CgroupRoot != jail.CgroupRoot || uid != jail.NodeUID || bootPath != "/etc/node-vmm/host-boot.json" {
			return errors.New("verification used the wrong installed custody")
		}
		return hostErr
	}
	env.writeFile = func(string, []byte, os.FileMode) error {
		t.Fatal("boot-verify wrote a file")
		return nil
	}
	run := func(want int, issue string) {
		t.Helper()
		diag.Reset()
		if code := runHostWithEnv(t.Context(), []string{"boot-verify", "-config", path}, "table", io.Discard, &diag, env); code != want || !strings.Contains(diag.String(), issue) {
			t.Fatalf("boot verification code=%d diag=%q, expected %d %q", code, diag.String(), want, issue)
		}
	}
	run(0, "")
	hostErr = errors.New("state mount lacks nosuid,noexec")
	run(1, "nosuid,noexec")
	hostErr = errors.New("memory.max: wanted 1073741824, got max")
	run(1, "memory.max")
	hostErr = nil
	env.geteuid = func() int { return jail.NodeUID + 1 }
	run(1, "installed helper policy")
	env.geteuid = func() int { return 0 }
	run(1, "unprivileged node service user")
	env.geteuid = func() int { return jail.NodeUID }
	fs.files[path] = bytes.ReplaceAll(fs.files[path], []byte(strconv.Quote(jail.CgroupRoot)), []byte(`"/sys/fs/cgroup/mismatched"`))
	run(1, "does not match")
}

func TestHostBootVerifyDefaultCgroupPlacement(t *testing.T) {
	const (
		uid       = 2050
		hierarchy = "/sys/fs/cgroup"
		workloads = hierarchy + "/workloads"
		leaf      = workloads + "/vmm-default"
	)
	hostErr := errors.New("host verification reached")
	for _, tc := range []struct {
		name, root, subtree, membership, mismatch string
		explicit                                  bool
	}{
		{name: "hierarchy-root-mismatch", root: hierarchy, subtree: "cpu memory\n", membership: "/node", mismatch: hierarchy},
		{name: "hierarchy-root-compatible", root: hierarchy, subtree: "cpu memory\n", membership: "/"},
		{name: "non-delegating-mismatch", root: workloads, subtree: "\n", membership: "/workloads/node", mismatch: workloads},
		{name: "non-delegating-compatible", root: workloads, subtree: "\n", membership: "/workloads"},
		{name: "delegated-mismatch", root: workloads, subtree: "cpu memory\n", membership: "/workloads", mismatch: leaf},
		{name: "delegated-compatible", root: workloads, subtree: "cpu memory\n", membership: "/workloads/vmm-default"},
		{name: "explicit-runtimeCPU", root: workloads, explicit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := `{"worker": {}, "nodeResources": {}}`
			if tc.explicit {
				config = `{"worker": {}, "nodeResources": {"runtimeCPU": {"root": ` + strconv.Quote(tc.root) + `}}}`
			}
			env := hostEnv{
				geteuid: func() int { return uid },
				readBootPolicy: func(string) (firecracker.JailConfig, error) {
					return firecracker.JailConfig{NodeUID: uid, CgroupRoot: tc.root}, nil
				},
				readSafeFile: func(string, hostFileRules) ([]byte, error) { return []byte(config), nil },
				verifyBoot:   func(firecracker.JailConfig, int, string) error { return hostErr },
				readFile: func(p string) ([]byte, error) {
					if tc.explicit {
						t.Fatalf("explicit runtimeCPU unexpectedly checked the default placement: %s", p)
					}
					switch p {
					case "/proc/self/cgroup":
						return []byte("0::" + tc.membership + "\n"), nil
					case filepath.Join(tc.root, "cgroup.type"):
						if tc.root == hierarchy {
							return nil, os.ErrNotExist
						}
						return []byte("domain\n"), nil
					case filepath.Join(tc.root, "cgroup.subtree_control"):
						return []byte(tc.subtree), nil
					default:
						t.Fatalf("unexpected placement probe: %s", p)
						return nil, os.ErrNotExist
					}
				},
			}
			err := executeHostBootVerify("/etc/node-vmm/node.json", env)
			if tc.mismatch == "" {
				if !errors.Is(err, hostErr) {
					t.Fatalf("boot-verify did not reach host checks: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), strconv.Quote(tc.mismatch)) ||
				!strings.Contains(err.Error(), "configure nodeResources.runtimeCPU") {
				t.Fatalf("boot-verify did not reject default placement %s: %v", tc.mismatch, err)
			}
		})
	}
}

func testNodeBootConfigSize(t *testing.T, dir string, env hostEnv, fs *fakeHostFS) {
	t.Helper()
	jail, err := firecracker.DecodeJailConfig(fs.files[filepath.Join(dir, "config", "vmm-helper.json")])
	if err != nil {
		t.Fatal(err)
	}
	env.geteuid = func() int { return jail.NodeUID }
	env.readBootPolicy = func(string) (firecracker.JailConfig, error) { return jail, nil }
	env.verifyBoot = func(firecracker.JailConfig, int, string) error { return nil }
	path := filepath.Join(dir, "config", "node-agent.json")
	for _, size := range []int{1536 << 10, 2 << 20, 2<<20 + 1} {
		fs.padConfig(path, size)
		err := executeHostBootVerify(path, env)
		if size <= 2<<20 && err != nil || size > 2<<20 && (err == nil || !strings.Contains(err.Error(), "safely read")) {
			t.Fatalf("boot-verify with %d bytes: %v", size, err)
		}
	}
}

func TestHostSysctlsPersistDensityAndKeepHigherLiveSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deploy")
	var diag bytes.Buffer
	if code := Run(t.Context(), []string{"init", "--dir", dir}, nil, io.Discard, &diag); code != 0 {
		t.Fatalf("init: %s", &diag)
	}
	env, fs := newFakeHostEnv(t, dir, 0)
	const instances = 1500
	const expected = `# Managed by cellglen host setup — persistent KVM host kernel parameters
fs.protected_hardlinks = 1
net.ipv4.ip_forward = 1
net.ipv4.neigh.default.gc_thresh1 = 2314
net.ipv4.neigh.default.gc_thresh2 = 4628
net.ipv4.neigh.default.gc_thresh3 = 9256
net.netfilter.nf_conntrack_max = 1536000
fs.inotify.max_user_instances = 2048
`
	fs.files[procSysctl(neighbor3Sysctl)] = []byte("10240\n")
	fs.files[procSysctl(conntrackSysctl)] = []byte("1800000\n")
	apply := func(status string) hostStepResult {
		t.Helper()
		var res hostSetupResult
		if code, exit := installHostSysctls(env, instances, &res); code != "" || exit != 0 {
			t.Fatalf("apply sysctls: code=%s exit=%d steps=%+v", code, exit, res.Steps)
		}
		return hostStep(t, res, "sysctl", status)
	}
	apply("applied")
	if m := fs.metas[hostSysctlConfPath]; !m.IsReg || m.UID != 0 || m.GID != 0 || m.Mode != 0644 {
		t.Errorf("unsafe persistent sysctl config: %+v", m)
	}
	if got := string(fs.files[hostSysctlConfPath]); got != expected {
		t.Errorf("unexpected persistent host sysctls:\n%s", got)
	}
	for key, want := range map[string]string{hardlinksSysctl: "1", ipForwardSysctl: "1", neighbor1Sysctl: "2314", neighbor2Sysctl: "4628", neighbor3Sysctl: "10240", conntrackSysctl: "1800000", inotifySysctl: "2048"} {
		if got := strings.TrimSpace(string(fs.files[procSysctl(key)])); got != want {
			t.Errorf("live %s=%s, want %s", key, got, want)
		}
	}
	apply("skipped")
	delete(fs.files, hostSysctlConfPath)
	delete(fs.metas, hostSysctlConfPath)
	delete(fs.files, procSysctl(conntrackSysctl))
	if step := apply("applied"); !strings.Contains(step.Detail, "when nf_conntrack is loaded") || string(fs.files[hostSysctlConfPath]) != expected {
		t.Fatalf("absent conntrack module must not prevent persistence: %+v", step)
	}
}

func TestHostSysctlsPreserveHigherInotifyValues(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deploy")
	var diag bytes.Buffer
	if code := Run(t.Context(), []string{"init", "--dir", dir}, nil, io.Discard, &diag); code != 0 {
		t.Fatalf("init: %s", &diag)
	}
	for _, tc := range []struct {
		name, live, existing, wantLive, wantPersisted string
	}{
		{"below floor", "128\n", "fs.inotify.max_user_instances = 1024\n", "2048\n", "2048"},
		{"higher live", "4096\n", "fs.inotify.max_user_instances = 1024\n", "4096\n", "4096"},
		{"higher existing", "4096\n", "# fs.inotify.max_user_instances = 65536\n-fs/inotify/max_user_instances = 8192 # tuned\n", "4096\n", "8192"},
		{"hex existing", "4096\n", "fs.inotify.max_user_instances = 0x2000\n", "4096\n", "8192"},
		{"hex live", "0x2000\n", "", "0x2000\n", "8192"},
		{"octal existing", "128\n", "fs.inotify.max_user_instances = 010000\n", "2048\n", "4096"},
		{"INT_MAX", "128\n", "fs.inotify.max_user_instances = 2147483647\n", "2048\n", "2147483647"},
		{"overflow existing", "4096\n", "fs.inotify.max_user_instances = 2147483648\n", "4096\n", "4096"},
		{"overflow live", "2147483648\n", "fs.inotify.max_user_instances = 8192\n", "2147483648\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			env.sysctlConfPath = filepath.Join(t.TempDir(), "99-cellglen.conf")
			fs.files[env.sysctlConfPath] = []byte(tc.existing)
			fs.metas[env.sysctlConfPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, Nlink: 1}
			livePath := procSysctl(inotifySysctl)
			fs.files[livePath] = []byte(tc.live)
			var res hostSetupResult
			code, exit := installHostSysctls(env, 1, &res)
			if tc.wantPersisted == "" {
				if code != "sysctl_apply_failed" || exit == 0 || string(fs.files[env.sysctlConfPath]) != tc.existing || string(fs.files[livePath]) != tc.wantLive {
					t.Fatalf("invalid live inotify must fail before writing: code=%s exit=%d steps=%+v", code, exit, res.Steps)
				}
				return
			}
			if code != "" || exit != 0 {
				t.Fatalf("install sysctls: code=%s exit=%d steps=%+v", code, exit, res.Steps)
			}
			if got := string(fs.files[livePath]); got != tc.wantLive {
				t.Errorf("live inotify = %q, want %q", got, tc.wantLive)
			}
			if got := string(fs.files[env.sysctlConfPath]); !strings.Contains(got, "\nfs.inotify.max_user_instances = "+tc.wantPersisted+"\n") {
				t.Errorf("persistent inotify should be %s:\n%s", tc.wantPersisted, got)
			}
		})
	}
}
