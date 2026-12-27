package helperpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/testuserns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func rootPolicyTest(t *testing.T) bool {
	t.Helper()
	if os.Getuid() == 0 && os.Geteuid() == 0 {
		return true
	}
	testuserns.Require(t, "-Ur")
	cmd := exec.Command("unshare", "-Ur", os.Args[0], "-test.run=^"+t.Name()+"$")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("root-owned policy in user namespace: %v\n%s", err, out)
	}
	return false
}

func TestLockTightensModeOnlyWhenNeeded(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path+".lock", nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+".lock", 0644); err != nil {
		t.Fatal(err)
	}
	lockStat := func(exclusive bool) unix.Stat_t {
		t.Helper()
		f, err := Lock(path, exclusive)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode&07777 != 0600 {
			t.Fatalf("lock mode = %04o, want 0600", st.Mode&07777)
		}
		return st
	}
	before := lockStat(false)
	// Cross a filesystem timestamp tick so a redundant chmod is observable.
	time.Sleep(20 * time.Millisecond)
	for _, exclusive := range []bool{false, true} {
		if after := lockStat(exclusive); after.Ctim != before.Ctim {
			t.Fatalf("locking a 0600 file changed ctime: %v -> %v", before.Ctim, after.Ctim)
		}
	}
}

func TestAtomicPublicationRetainsPrevious(t *testing.T) {
	directory := t.TempDir()
	pinned, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	path := filepath.Join(directory, "policy.json")
	original := []byte("original policy")
	replacement := []byte("replacement policy")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatal(err)
	}
	if err := publish(pinned, path, original, replacement); err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string][]byte{path: replacement, path + ".previous": original} {
		actual, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("publication %s: %q %v", name, actual, err)
		}
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("unsafe publication mode: %v %v", info, err)
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 2 {
		t.Fatalf("temporary publication retained: %v %v", entries, err)
	}
}

func TestDrainDistinguishesIdleLocksAndRetainedCustody(t *testing.T) {
	directory := t.TempDir()
	lock := holdSlotLock(t, directory)
	if err := lock.Chmod(0400); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		slots, err := os.Open(directory)
		if err != nil {
			return err
		}
		defer slots.Close()
		return recordsAbsent(slots, unix.O_RDONLY)
	}
	if err := check(); err == nil || !strings.Contains(err.Error(), "active helper slot locks") {
		t.Fatalf("locked slot without a record did not block drain: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "00003.json"), []byte(`{"vmm":{"PID":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("retained non-live slot record permitted bootstrap")
	}
}

func TestReplacementRefusesNonRoot(t *testing.T) {
	if os.Getuid() == 0 && os.Geteuid() == 0 {
		t.Skip("non-root replacement test")
	}
	if err := Replace(filepath.Join(t.TempDir(), "policy.json"), strings.NewReader("{}"), true); err == nil || !strings.Contains(err.Error(), "real UID") {
		t.Fatalf("non-root replacement accepted: %v", err)
	}
}

func TestUpdateExcludesBootPrepareThroughPublication(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	cfg := policyFixture(t)
	cfg.StateDir = filepath.Join(dir, "state")
	update, err := BeginUpdate(path)
	if err != nil {
		t.Fatal(err)
	}
	defer update.Close()
	publish, err := update.Prepare(bytes.NewReader(encodePolicy(t, cfg)), true)
	if err != nil {
		t.Fatal(err)
	}
	excluded := func() {
		t.Helper()
		if boot, err := Lock(path, true); err == nil {
			boot.Close()
			t.Fatal("boot-prepare could enter the policy update")
		} else if !strings.Contains(err.Error(), "busy") {
			t.Fatal(err)
		}
	}
	excluded()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("assessment published the policy: %v", err)
	}
	if err := publish(); err != nil {
		t.Fatal(err)
	}
	excluded()
}

func TestRootPolicyReplacementAndInitialBootstrap(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	config := policyFixture(t)
	directory := t.TempDir()
	config.StateDir = filepath.Join(directory, "state")
	configData, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "policy.json")
	if err := Replace(path, bytes.NewReader(configData), false); err == nil {
		t.Fatal("missing policy replaced without --initial")
	}
	slots := filepath.Join(config.StateDir, "slots")
	if err := os.MkdirAll(slots, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(slots, "3.json")
	if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), true); err == nil {
		t.Fatal("initial installation accepted retained records in the proposed state")
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), true); err != nil {
		t.Fatal(err)
	}
	replacement := append(bytes.Clone(configData), '\n')
	if err := Replace(path, bytes.NewReader(replacement), false); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, replacement) {
		t.Fatalf("normal replacement failed: %q %v", actual, err)
	}
	predecessor, err := os.ReadFile(path + ".previous")
	if err != nil || !bytes.Equal(predecessor, configData) {
		t.Fatalf("normal predecessor lost: %q %v", predecessor, err)
	}
	shared, err := Lock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), false); err == nil {
		t.Fatal("replacement bypassed shared boot lock")
	}
	shared.Close()
	if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), false); err != nil {
		t.Fatalf("unchanged policy required drain: %v", err)
	}
	if err := Replace(path, bytes.NewReader(configData), true); err == nil {
		t.Fatal("--initial bypassed drain with a valid current policy")
	}
	other := config
	other.StateDir = filepath.Join(directory, "other-state")
	otherData, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(otherData), true); err == nil {
		t.Fatal("proposed empty state hid retained old slots")
	}
	legacy, err := json.Marshal(map[string]string{"stateDir": config.StateDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), false); err == nil {
		t.Fatal("legacy policy replaced without --initial")
	}
	if err := Replace(path, bytes.NewReader(otherData), true); err == nil {
		t.Fatal("--initial bypassed retained records under legacy state authority")
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUDO_UID", "1004")
	if err := Replace(path, bytes.NewReader(configData), true); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(path + ".previous")
	if err != nil || !bytes.Equal(previous, legacy) {
		t.Fatalf("legacy predecessor lost: %q %v", previous, err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("replacement retained policy lock: %v", err)
	}
}

func TestMissingCurrentPolicyRetainsPredecessorCustody(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	configuration := policyFixture(t)
	directory := t.TempDir()
	path := filepath.Join(directory, "policy.json")
	configuration.StateDir = filepath.Join(directory, "shared-state")
	a, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(a), true); err != nil {
		t.Fatal(err)
	}
	configuration.MaxCaptureMiB++
	b, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(b), false); err != nil {
		t.Fatal(err)
	}
	slots := filepath.Join(configuration.StateDir, "slots")
	if err := os.MkdirAll(slots, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(slots, "00003.json")
	if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	configuration.StateDir = filepath.Join(directory, "empty-state")
	c, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	checkPlan(t, path, configuration, true, DrainRequired, "--initial", "previous helper state: policy replacement requires no helper slot records")
	assertPolicyBytes(t, path+".previous", a)
	if err := Replace(path, bytes.NewReader(c), true); err == nil {
		t.Fatal("missing current policy discarded predecessor's retained slot custody")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("refused bootstrap published current policy: %v", err)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{[]byte("invalid JSON"), []byte("{}"), []byte(`{"stateDir":"/"}`)} {
		if err := os.WriteFile(path+".previous", invalid, 0644); err != nil {
			t.Fatal(err)
		}
		checkPlan(t, path, configuration, true, Rejected, "", "previous state authority cannot be established")
		if err := Replace(path, bytes.NewReader(c), true); err == nil {
			t.Fatalf("unidentifiable predecessor accepted: %q", invalid)
		}
	}
	if err := os.Remove(path + ".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(directory, "unreadable"), path+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(c), true); err == nil {
		t.Fatal("unreadable predecessor accepted")
	}
	if err := os.Remove(path + ".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".previous", a, 0644); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, path, configuration, true, DrainRequired, "--initial", "")
	if err := Replace(path, bytes.NewReader(c), true); err != nil {
		t.Fatalf("identified drained predecessor refused: %v", err)
	}
	assertPolicyBytes(t, path+".previous", a)
}

func policyFixture(t *testing.T) firecracker.JailConfig {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("..", "..", "validation", "fixtures", "helper-policies", "egress.json"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := firecracker.DecodeJailConfig(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func holdSlotLock(t *testing.T, slots string) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(slots, "3.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestProspectiveLimitsPreserveEgressCustody(t *testing.T) {
	original := policyFixture(t)
	hosts := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	topology, err := original.NetworkTopology(1, hosts)
	if err != nil {
		t.Fatal(err)
	}
	digest, _, err := egress.InspectCeiling(original.BoundCeiling(topology))
	if err != nil {
		t.Fatal(err)
	}
	limited := original
	limited.NetworkRateLimit = &firecracker.NetworkRateLimitConfig{RX: &firecracker.TokenBucketLimit{OpsPerSec: 50}}
	limited.DriveRateLimit = &firecracker.TokenBucketLimit{BytesPerSec: 1 << 20}
	limited.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 16}
	if !VerifyTransition(original, limited, hosts, digest, digest) || !VerifyTransition(limited, original, hosts, digest, digest) {
		t.Fatal("prospective device or connection changes invalidated the existing egress ceiling")
	}
	limited.Slots--
	if !requiresDrain(original, limited) {
		t.Fatal("prospective limits masked a simultaneous slot reduction")
	}
}

func TestPolicyReplacementWithSlotCustody(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	for _, tc := range []struct {
		name   string
		change func(*firecracker.JailConfig)
		drain  bool
	}{
		{"control addresses", func(c *firecracker.JailConfig) {
			c.ControlAddresses = []netip.Addr{netip.MustParseAddr("192.0.2.42")}
		}, false},
		{"CIDR-only controls", func(c *firecracker.JailConfig) {
			c.ControlAddresses = []netip.Addr{}
			c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		}, false},
		{"egress audit", func(c *firecracker.JailConfig) {
			c.EgressAudit = &firecracker.EgressAuditConfig{Group: 43, DeniedEventsPerSecond: 200}
		}, false},
		{"network rate", func(c *firecracker.JailConfig) {
			c.NetworkRateLimit = &firecracker.NetworkRateLimitConfig{TX: &firecracker.TokenBucketLimit{BytesPerSec: 1 << 20}}
		}, false},
		{"drive rate", func(c *firecracker.JailConfig) {
			c.DriveRateLimit = &firecracker.TokenBucketLimit{OpsPerSec: 100}
		}, false},
		{"connection limits", func(c *firecracker.JailConfig) {
			c.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 64, NewConnsPerSecond: 10}
		}, false},
		{"slot expansion", func(c *firecracker.JailConfig) { c.Slots++ }, false},
		{"capture expansion", func(c *firecracker.JailConfig) { c.MaxCaptureMiB++ }, false},
		{"lower OOM score", func(c *firecracker.JailConfig) { c.VMMOOMScoreAdj = new(0) }, false},
		{"raise OOM score", func(c *firecracker.JailConfig) { c.VMMOOMScoreAdj = new(1000) }, false},
		{"widen egress", func(c *firecracker.JailConfig) {
			c.Egress.Rules = []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Protocol: egress.TCP, Ports: []egress.PortRange{{400, 500}}}}
			c.Egress.Domains = []egress.DomainRule{{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}
			c.Egress.CredentialRoutes = []string{"artifact"}
		}, false},
		{"widen mode", func(c *firecracker.JailConfig) {
			c.Egress.Mode, c.Egress.Rules = egress.Allow, nil
		}, false},
		{"UID base", func(c *firecracker.JailConfig) { c.UIDBase++ }, true},
		{"node UID", func(c *firecracker.JailConfig) { c.NodeUID++ }, true},
		{"home", func(c *firecracker.JailConfig) { c.Home += "-new" }, true},
		{"firecracker", func(c *firecracker.JailConfig) { c.Firecracker += "-new" }, true},
		{"kernel", func(c *firecracker.JailConfig) { c.Kernel += "-new" }, true},
		{"cgroup root", func(c *firecracker.JailConfig) { c.CgroupRoot += "-new" }, true},
		{"state directory", func(c *firecracker.JailConfig) { c.StateDir += "-new" }, true},
		{"routed IPv6", func(c *firecracker.JailConfig) {
			c.NetworkIPv6 = &firecracker.RoutedIPv6{
				GuestPrefix:  netip.MustParsePrefix("2001:db8:1000::/48"),
				UplinkPrefix: netip.MustParsePrefix("2001:db8:2000::/64"),
			}
			c.Egress.IPv6.Enabled = true
		}, true},
		{"slot shrink", func(c *firecracker.JailConfig) { c.Slots-- }, true},
		{"capture shrink", func(c *firecracker.JailConfig) { c.MaxCaptureMiB-- }, true},
		{"narrow egress", func(c *firecracker.JailConfig) {
			c.Egress.Rules = []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.8/32"), Protocol: egress.UDP, Ports: []egress.PortRange{{443, 443}}}}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "policy.json")
			old := policyFixture(t)
			old.StateDir = filepath.Join(directory, "state")
			old.Slots = 16
			oldData := encodePolicy(t, old)
			if err := Replace(path, bytes.NewReader(oldData), true); err != nil {
				t.Fatal(err)
			}
			slots := filepath.Join(old.StateDir, "slots")
			if err := os.MkdirAll(slots, 0700); err != nil {
				t.Fatal(err)
			}
			lock := holdSlotLock(t, slots)
			proposed := old
			tc.change(&proposed)
			proposedData := encodePolicy(t, proposed)
			parsed, err := firecracker.DecodeJailConfig(proposedData)
			if err != nil {
				t.Fatal(err)
			}
			if tc.drain {
				checkPlan(t, path, parsed, false, DrainRequired, "helper", "active helper slot locks")
				if err := Replace(path, bytes.NewReader(proposedData), false); err == nil || !strings.Contains(err.Error(), "active helper slot locks") {
					t.Fatalf("active lock should require drain: %v", err)
				}
				if err := lock.Close(); err != nil {
					t.Fatal(err)
				}
			}
			record := filepath.Join(slots, "3.json")
			if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.drain {
				checkPlan(t, path, parsed, false, DrainRequired, "helper", "no helper slot records")
			} else if parsed.VMMOOMScoreAdj != nil {
				checkPlan(t, path, parsed, false, Live, "vmmOOMScoreAdj and device limits apply on launch or restore", "")
			} else {
				checkPlan(t, path, parsed, false, Live, "prospective", "")
			}
			assertPolicyBytes(t, path, oldData)
			if _, err := os.Lstat(path + ".previous"); !os.IsNotExist(err) {
				t.Fatalf("dry-run wrote predecessor: %v", err)
			}
			err = Replace(path, bytes.NewReader(proposedData), false)
			if tc.drain {
				if err == nil || !strings.Contains(err.Error(), "no helper slot records") {
					t.Fatalf("retained record should require drain: %v", err)
				}
				assertPolicyBytes(t, path, oldData)
				if _, err := os.Stat(path + ".previous"); !os.IsNotExist(err) {
					t.Fatalf("refused replacement wrote predecessor: %v", err)
				}
				if err := os.Remove(record); err != nil {
					t.Fatal(err)
				}
				if old.StateDir != proposed.StateDir {
					proposedSlots := filepath.Join(proposed.StateDir, "slots")
					if err := os.MkdirAll(proposedSlots, 0700); err != nil {
						t.Fatal(err)
					}
					record = filepath.Join(proposedSlots, "3.json")
					if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
						t.Fatal(err)
					}
					checkPlan(t, path, parsed, false, DrainRequired, "slot authority changes", "proposed helper state: policy replacement requires no helper slot records")
					if err := Replace(path, bytes.NewReader(proposedData), false); err == nil || !strings.Contains(err.Error(), "no helper slot records") {
						t.Fatalf("retained proposed state accepted: %v", err)
					}
					if err := os.Remove(record); err != nil {
						t.Fatal(err)
					}
				}
				checkPlan(t, path, parsed, false, DrainRequired, "helper", "")
				err = Replace(path, bytes.NewReader(proposedData), false)
			}
			if err != nil {
				t.Fatal(err)
			}
			assertPolicyBytes(t, path, proposedData)
			assertPolicyBytes(t, path+".previous", oldData)
			if !tc.drain {
				assertPolicyBytes(t, record, []byte("{}"))
			}
		})
	}
}

func TestLiveReplacementStillRequiresProtectedState(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "policy.json")
	configuration := policyFixture(t)
	configuration.StateDir = filepath.Join(directory, "state")
	oldData := encodePolicy(t, configuration)
	if err := Replace(path, bytes.NewReader(oldData), true); err != nil {
		t.Fatal(err)
	}
	slots := filepath.Join(configuration.StateDir, "slots")
	if err := os.MkdirAll(slots, 0700); err != nil {
		t.Fatal(err)
	}
	configuration.MaxCaptureMiB++
	proposed := encodePolicy(t, configuration)
	for _, unsafe := range []string{configuration.StateDir, slots} {
		if err := os.Chmod(unsafe, 0777); err != nil {
			t.Fatal(err)
		}
		checkPlan(t, path, configuration, false, Rejected, "", "not writable by others")
		if err := Replace(path, bytes.NewReader(proposed), false); err == nil || !strings.Contains(err.Error(), "not writable by others") {
			t.Fatalf("live replacement accepted unprotected %s: %v", unsafe, err)
		}
		if err := os.Chmod(unsafe, 0700); err != nil {
			t.Fatal(err)
		}
	}
	assertPolicyBytes(t, path, oldData)
}

func checkPlan(t *testing.T, path string, cfg firecracker.JailConfig, initial bool, want Transition, reason, errorText string) {
	t.Helper()
	tier, detail, err := Plan(path, cfg, initial)
	if tier != want || !strings.Contains(detail, reason) ||
		(errorText == "" && err != nil) || (errorText != "" && (err == nil || !strings.Contains(err.Error(), errorText))) {
		t.Fatalf("Plan(initial=%v) = %q, %q, %v, want %q, reason containing %q, error containing %q", initial, tier, detail, err, want, reason, errorText)
	}
}

func TestPlanChecksPolicyLockWithoutCreatingOrTighteningIt(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	cfg := policyFixture(t)
	cfg.StateDir = filepath.Join(dir, "state")
	checkPlan(t, path, cfg, true, DrainRequired, "--initial", "")
	if _, err := os.Lstat(path + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("bootstrap dry-run created a lock: %v", err)
	}
	data := encodePolicy(t, cfg)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := lock.Chmod(0644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, path, cfg, false, Live, "preserves helper slot authority", "")
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, path, cfg, false, Rejected, "", "root policy authority busy")
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, path, cfg, false, Live, "preserves helper slot authority", "")
	info, err := lock.Stat()
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("dry-run tightened policy lock: %v %v", info, err)
	}
	assertPolicyBytes(t, path, data)
	if _, err := os.Lstat(path + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("dry-run published predecessor: %v", err)
	}
}

func TestPlanChecksLegacyAuditCustodyWithoutPinning(t *testing.T) {
	if !rootPolicyTest(t) {
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	configPath := firecracker.JailConfigPath
	firecracker.JailConfigPath = path
	t.Cleanup(func() { firecracker.JailConfigPath = configPath })
	cfg := policyFixture(t)
	cfg.StateDir = filepath.Join(dir, "state")
	if err := os.Mkdir(cfg.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encodePolicy(t, cfg), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.EgressAudit = &firecracker.EgressAuditConfig{Group: cfg.AuditSettings().Group + 1, DeniedEventsPerSecond: 100}
	checkPlan(t, path, cfg, false, Live, "preserves helper slot authority", "")
	audit := filepath.Join(cfg.StateDir, legacyAuditName)
	if _, err := os.Lstat(audit); !os.IsNotExist(err) {
		t.Fatalf("dry-run pinned legacy audit: %v", err)
	}
	invalid := []byte("{}")
	if err := os.WriteFile(audit, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, path, cfg, false, Rejected, "", "invalid legacy slot audit profile")
	assertPolicyBytes(t, audit, invalid)
}

func encodePolicy(t *testing.T, c firecracker.JailConfig) []byte {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertPolicyBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s = %q, want %q: %v", path, got, want, err)
	}
}

func normalizedCeiling(t *testing.T, c egress.Ceiling) egress.Ceiling {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c, err = egress.DecodeCeiling(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCeilingIPAndPortCoverage(t *testing.T) {
	rule := func(prefix string, protocol egress.Protocol, ports ...egress.PortRange) egress.Rule {
		return egress.Rule{CIDR: netip.MustParsePrefix(prefix), Protocol: protocol, Ports: ports}
	}
	base := egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allowlist, IPv6: egress.IPv6{Enabled: true}}
	base.Rules = []egress.Rule{
		rule("203.0.113.0/25", egress.TCP, egress.PortRange{65000, 65535}),
		rule("203.0.113.8/32", egress.UDP, egress.PortRange{443, 443}),
		rule("2001:db8::/47", egress.TCP, egress.PortRange{443, 443}),
	}
	old := normalizedCeiling(t, base)
	for _, tc := range []struct {
		name  string
		rules []egress.Rule
		live  bool
	}{
		{"split IPv4 CIDRs and adjacent ports", []egress.Rule{
			rule("203.0.113.70/26", egress.TCP, egress.PortRange{65101, 65535}),
			rule("203.0.113.70/26", egress.TCP, egress.PortRange{65000, 65100}),
			rule("203.0.113.0/26", egress.TCP, egress.PortRange{64900, 65535}),
			base.Rules[1], base.Rules[2],
		}, true},
		{"IPv4 address hole", []egress.Rule{
			rule("203.0.113.0/26", egress.TCP, egress.PortRange{65000, 65535}),
			rule("203.0.113.128/25", egress.TCP, egress.PortRange{65000, 65535}),
			base.Rules[1], base.Rules[2],
		}, false},
		{"port hole on only part of a CIDR", []egress.Rule{
			rule("203.0.113.0/26", egress.TCP, egress.PortRange{64900, 65535}),
			rule("203.0.113.64/26", egress.TCP, egress.PortRange{65000, 65100}, egress.PortRange{65102, 65535}),
			base.Rules[1], base.Rules[2],
		}, false},
		{"wrong protocol cannot compensate", []egress.Rule{
			base.Rules[0], rule("203.0.113.0/24", egress.TCP, egress.PortRange{1, 65535}), base.Rules[2],
		}, false},
		{"split IPv6 CIDRs", []egress.Rule{
			base.Rules[0], base.Rules[1],
			rule("2001:db8:1::/48", egress.TCP, egress.PortRange{443, 443}),
			rule("2001:db8::/48", egress.TCP, egress.PortRange{443, 444}),
		}, true},
		{"missing IPv6 subnet", []egress.Rule{
			base.Rules[0], base.Rules[1], rule("2001:db8::/48", egress.TCP, egress.PortRange{443, 444}),
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proposed := base
			proposed.Rules = tc.rules
			if got := ceilingCovers(normalizedCeiling(t, proposed), old); got != tc.live {
				t.Fatalf("ceiling superset = %v, want %v", got, tc.live)
			}
		})
	}
}

func TestCeilingDomainCoverage(t *testing.T) {
	domain := func(name string, protocol egress.Protocol, start, end uint16) egress.DomainRule {
		return egress.DomainRule{Domain: name, Protocol: protocol, Ports: []egress.PortRange{{start, end}}}
	}
	base := egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allowlist}
	for _, tc := range []struct {
		name     string
		old      string
		proposed []egress.DomainRule
		live     bool
	}{
		{"canonical spelling", "Api.Example.COM.", []egress.DomainRule{domain("api.example.com", egress.TCP, 440, 450)}, true},
		{"wildcard widening", "*.api.example.com", []egress.DomainRule{domain("*.example.com", egress.TCP, 439, 451)}, true},
		{"ports covered by exact and wildcard union", "api.example.com", []egress.DomainRule{
			domain("*.example.com", egress.TCP, 440, 444), domain("api.example.com", egress.TCP, 445, 450),
		}, true},
		{"port gap across exact and wildcard", "api.example.com", []egress.DomainRule{
			domain("*.example.com", egress.TCP, 440, 444), domain("api.example.com", egress.TCP, 446, 450),
		}, false},
		{"apex not covered by wildcard", "example.com", []egress.DomainRule{domain("*.example.com", egress.TCP, 1, 65535)}, false},
		{"wildcard narrowed to exact", "*.example.com", []egress.DomainRule{domain("api.example.com", egress.TCP, 1, 65535)}, false},
		{"wildcard suffix must match on label boundary", "notexample.com", []egress.DomainRule{domain("*.example.com", egress.TCP, 1, 65535)}, false},
		{"protocol change", "api.example.com", []egress.DomainRule{domain("api.example.com", egress.UDP, 1, 65535)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, proposed := base, base
			old.Domains = []egress.DomainRule{domain(tc.old, egress.TCP, 440, 450)}
			proposed.Domains = tc.proposed
			if got := ceilingCovers(normalizedCeiling(t, proposed), normalizedCeiling(t, old)); got != tc.live {
				t.Fatalf("ceiling superset = %v, want %v", got, tc.live)
			}
		})
	}
}

func TestCredentialBrokerHelperTransition(t *testing.T) {
	off, on := false, true
	base := policyFixture(t)
	base.Egress.CredentialRoutes = []string{"repo"}
	for _, tc := range []struct {
		name                     string
		old, next                *bool
		oldPorts, nextPorts      []uint16
		dropLegacyRoutes, drains bool
	}{
		{"default retains legacy compatibility", nil, nil, nil, nil, true, false},
		{"explicit enable", nil, &on, nil, nil, false, false},
		{"disable default", nil, &off, nil, nil, false, true},
		{"disable explicit", &on, &off, nil, nil, false, true},
		{"restore default", &off, nil, nil, nil, true, false},
		{"remove legacy grant while disabled", &off, &off, nil, nil, true, true},
		{"bound previously unbounded ports", nil, nil, nil, []uint16{443}, false, true},
		{"remove one bounded port", nil, nil, []uint16{443, 8443}, []uint16{443}, false, true},
		{"extend port bounds", nil, nil, []uint16{443}, []uint16{443, 8443}, false, false},
		{"clear port bounds", nil, nil, []uint16{443}, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := base, base
			old.AllowCredentialBroker, next.AllowCredentialBroker = tc.old, tc.next
			old.CredentialBrokerPorts, next.CredentialBrokerPorts = tc.oldPorts, tc.nextPorts
			if tc.dropLegacyRoutes {
				next.Egress.CredentialRoutes = nil
			}
			if got := requiresDrain(old, next); got != tc.drains {
				t.Errorf("requiresDrain = %v, want %v", got, tc.drains)
			}
		})
	}
}

func TestCeilingIndependentGrantSurfaces(t *testing.T) {
	base := policyFixture(t).Egress
	base.Domains = []egress.DomainRule{{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}
	base.CredentialRoutes = []string{"archive", "metadata"}
	base.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/25")}
	for _, tc := range []struct {
		name   string
		change func(*egress.Ceiling)
		live   bool
	}{
		{"allow covers allowlist", func(c *egress.Ceiling) { c.Mode, c.Rules, c.Domains = egress.Allow, nil, nil }, true},
		{"deny does not cover allowlist", func(c *egress.Ceiling) { c.Mode, c.Rules, c.Domains = egress.Deny, nil, nil }, false},
		{"additional credential route", func(c *egress.Ceiling) { c.CredentialRoutes = []string{"metadata", "archive", "build", "archive"} }, true},
		{"replaced legacy route while dynamic broker is active", func(c *egress.Ceiling) { c.CredentialRoutes = []string{"build", "metadata"} }, true},
		{"replaced route with dynamic broker disabled", func(c *egress.Ceiling) {
			off := false
			c.AllowCredentialBroker = &off
			c.CredentialRoutes = []string{"build", "metadata"}
		}, false},
		{"additional resolver", func(c *egress.Ceiling) {
			c.DNSServers = []netip.Addr{netip.MustParseAddr("8.8.8.8"), base.DNSServers[0]}
		}, true},
		{"replaced resolver despite wider mode", func(c *egress.Ceiling) {
			c.Mode, c.Rules, c.Domains = egress.Allow, nil, nil
			c.DNSServers = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
		}, false},
		{"wider protected exception", func(c *egress.Ceiling) {
			c.ProtectedAllow = []egress.Rule{{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 444}}}}
		}, true},
		{"removed protected exception", func(c *egress.Ceiling) { c.ProtectedAllow = nil }, false},
		{"wider infrastructure ports", func(c *egress.Ceiling) {
			r := base.Infrastructure[0]
			r.Ports = []egress.PortRange{{49980, 49990}}
			c.Infrastructure = []egress.Rule{r}
		}, true},
		{"missing infrastructure endpoint", func(c *egress.Ceiling) { c.Infrastructure = nil }, false},
		{"unchanged exclusions with merged CIDR and redundant static guard", func(c *egress.Ceiling) {
			c.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("10.1.0.0/16")}
		}, true},
		{"fewer protected exclusions", func(c *egress.Ceiling) { c.Protected = base.Protected[:1] }, true},
		{"new protected exclusion", func(c *egress.Ceiling) {
			c.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.8/32")}
		}, false},
		{"enable egress IPv6", func(c *egress.Ceiling) { c.IPv6.Enabled = true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proposed := base
			tc.change(&proposed)
			if got := ceilingCovers(normalizedCeiling(t, proposed), normalizedCeiling(t, base)); got != tc.live {
				t.Fatalf("ceiling superset = %v, want %v", got, tc.live)
			}
		})
	}

	allow := base
	allow.Mode, allow.Rules, allow.Domains = egress.Allow, nil, nil
	deny := base
	deny.Mode, deny.Rules, deny.Domains = egress.Deny, nil, nil
	for _, tc := range []struct {
		name          string
		old, proposed egress.Ceiling
		live          bool
	}{
		{"deny to allowlist", deny, base, true},
		{"deny to allow", deny, allow, true},
		{"allow to allowlist", allow, base, false},
		{"allow to deny", allow, deny, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ceilingCovers(normalizedCeiling(t, tc.proposed), normalizedCeiling(t, tc.old)); got != tc.live {
				t.Fatalf("ceiling superset = %v, want %v", got, tc.live)
			}
		})
	}
	withIPv6 := allow
	withIPv6.IPv6.Enabled = true
	if ceilingCovers(normalizedCeiling(t, allow), normalizedCeiling(t, withIPv6)) {
		t.Fatal("disabling IPv6 did not narrow the ceiling")
	}
}
