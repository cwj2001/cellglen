//go:build linux

package worker

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These are module tests using ordinary temporary files, NOT physical cgroup,
// clone3, scheduler fairness, entitlement or shared-capacity qualification.
func runtimeCPUTestSpec() RuntimeCPURunSpec {
	return RuntimeCPURunSpec{Name: "pool-original-create-1", PoolID: "pool-original", Home: "/owned/native-home", OperationID: "accepted-create-1", Limit: RuntimeCPULimit{QuotaUS: 50000, PeriodUS: 100000}, Weight: 100}
}

func runtimeCPUTestWrite(t *testing.T, dir, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func runtimeCPUTestRoot(t *testing.T) (*os.File, string, RuntimeCPUDirectoryIdentity) {
	t.Helper()
	path := t.TempDir()
	root, err := runtimeCPUOpenDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	id, err := runtimeCPUIdentity(root)
	if err != nil {
		t.Fatal(err)
	}
	return root, path, id
}

// Construct only the internal observation/custody state. The public constructor
// rejects this filesystem, and this helper does not establish CPU capability.
func runtimeCPUTestObservation(t *testing.T) (*RuntimeCPURun, string, string) {
	t.Helper()
	root, path, id := runtimeCPUTestRoot(t)
	spec := runtimeCPUTestSpec()
	childPath := filepath.Join(path, spec.Name)
	if err := os.Mkdir(childPath, 0700); err != nil {
		t.Fatal(err)
	}
	child, err := runtimeCPUOpenDirectory(childPath)
	if err != nil {
		t.Fatal(err)
	}
	childID, err := runtimeCPUIdentity(child)
	if err != nil {
		t.Fatal(err)
	}
	runtimeCPUTestWrite(t, path, "cpu.max", "200000 100000\n")
	for name, value := range map[string]string{
		"cpu.max": "50000 100000\n", "cpu.weight": "100\n", "cgroup.type": "domain\n",
		"cpu.stat":      "usage_usec 901\nuser_usec 700\nsystem_usec 201\nnr_periods 42\nnr_throttled 3\nthrottled_usec 71\n",
		"cgroup.events": "populated 0\nfrozen 0\n", "cgroup.procs": "",
	} {
		runtimeCPUTestWrite(t, childPath, name, value)
	}
	run := &RuntimeCPURun{root: root, child: child, receipt: RuntimeCPUReceipt{RootPath: path, Root: id, Child: childID, Spec: spec, ParentLimit: RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}, Created: true, Configured: true}}
	t.Cleanup(func() { run.Close() })
	return run, path, childPath
}

func TestRuntimeCPUModuleRejectsNonCgroupRoot(t *testing.T) {
	root, err := OpenRuntimeCPURoot(t.TempDir())
	if root != nil || !errors.Is(err, ErrRuntimeCPUUnsupported) {
		t.Fatalf("ordinary directory advertised containment: root=%v err=%v", root, err)
	}
}

func TestRuntimeCPUModuleFiniteQuotaAndWeightParsing(t *testing.T) {
	for _, value := range []string{"max 100000", "0 100000", "999 100000", "1000 999", "1000 1000001", "9223372036854775808 100000", "18446744073709551616 100000", "+1000 100000", "-1000 100000", "1e6 100000", "1000 100000 extra", ""} {
		if _, err := runtimeCPUParseLimit(value); err == nil {
			t.Errorf("accepted invalid/unlimited quota %q", value)
		}
	}
	got, err := runtimeCPUParseLimit("200000 100000\n")
	if err != nil || got != (RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}) {
		t.Fatalf("finite multicore quota lost: %+v %v", got, err)
	}
	for _, value := range []string{"0", "10001", "-1", "+1", "1 2", "18446744073709551616"} {
		if _, err := runtimeCPUParseWeight(value); err == nil {
			t.Errorf("accepted invalid weight %q", value)
		}
	}
	if n, err := runtimeCPUParseWeight("10000\n"); err != nil || n != 10000 {
		t.Fatalf("valid upper weight rejected: %d %v", n, err)
	}
}

func TestRuntimeCPUModuleSpecBoundsAndOperationIdentity(t *testing.T) {
	parent := RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}
	spec := runtimeCPUTestSpec()
	if err := runtimeCPUValidateSpec(spec, parent); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*RuntimeCPURunSpec){
		func(s *RuntimeCPURunSpec) { s.Name = "../other" },
		func(s *RuntimeCPURunSpec) { s.Name = "existing/child" },
		func(s *RuntimeCPURunSpec) { s.Name = "." },
		func(s *RuntimeCPURunSpec) { s.Name = strings.Repeat("x", 129) },
		func(s *RuntimeCPURunSpec) { s.PoolID = "" },
		func(s *RuntimeCPURunSpec) { s.OperationID = " " },
		func(s *RuntimeCPURunSpec) { s.Home = "/owned/../foreign" },
		func(s *RuntimeCPURunSpec) { s.Home = "relative" },
		func(s *RuntimeCPURunSpec) { s.Weight = 0 },
		func(s *RuntimeCPURunSpec) { s.Weight = 10001 },
		func(s *RuntimeCPURunSpec) { s.StartupWeight = 99 },
		func(s *RuntimeCPURunSpec) { s.StartupWeight = 10001 },
		func(s *RuntimeCPURunSpec) { s.Limit.QuotaUS = 200001 },
		func(s *RuntimeCPURunSpec) { s.Limit.PeriodUS = 1000; s.Limit.QuotaUS = 2001 },
	} {
		changed := spec
		mutate(&changed)
		if err := runtimeCPUValidateSpec(changed, parent); err == nil {
			t.Errorf("accepted unsafe spec: %+v", changed)
		}
	}
	for _, weight := range []uint64{spec.Weight, 10000} {
		startup := spec
		startup.StartupWeight = weight
		if err := runtimeCPUValidateSpec(startup, parent); err != nil {
			t.Errorf("valid startup weight %d rejected: %v", weight, err)
		}
	}
	// Products exceed uint64: comparison must not wrap or round to float.
	spec.Limit = RuntimeCPULimit{QuotaUS: math.MaxInt64, PeriodUS: 1000000}
	parent = RuntimeCPULimit{QuotaUS: math.MaxInt64 - 1, PeriodUS: 1000000}
	if err := runtimeCPUValidateSpec(spec, parent); err == nil {
		t.Fatal("overflow admitted quota above parent")
	}
	spec.Limit.QuotaUS = math.MaxInt64 - 2
	if err := runtimeCPUValidateSpec(spec, parent); err != nil {
		t.Fatalf("overflow rejected lower quota: %v", err)
	}
}

func TestRuntimeCPUModuleSecureDirectoryWalk(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(real, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, filepath.Join(link, "child"), real + "/../real", real + "/", "relative"} {
		file, err := runtimeCPUOpenDirectory(path)
		if file != nil {
			file.Close()
		}
		if err == nil {
			t.Errorf("opened unsafe path %q", path)
		}
	}
}

func TestRuntimeCPUModuleExclusiveCreationAndErrorCustody(t *testing.T) {
	root, path, id := runtimeCPUTestRoot(t)
	spec := runtimeCPUTestSpec()
	limit := RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}
	// Ordinary files do not auto-materialize cgroup.type, so configuration must
	// fail AFTER mkdir. Production code must still hand back original custody.
	run, err := runtimeCPUCreate(root, path, id, limit, spec)
	if err == nil || run == nil {
		t.Fatalf("created-directory failure lost custody: run=%v err=%v", run, err)
	}
	defer run.Close()
	receipt := run.Receipt()
	if !receipt.Created || receipt.Configured || receipt.Child.Inode == 0 || receipt.Root != id || receipt.Spec != spec || run.child == nil || run.root == nil {
		t.Fatalf("partial creation receipt/FDs lost: %+v", receipt)
	}
	if err := run.verify(); err != nil {
		t.Fatalf("error custody is not the original created directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(path, spec.Name)); err != nil {
		t.Fatalf("error silently removed original child: %v", err)
	}
	if other, err := runtimeCPUCreate(root, path, id, limit, spec); err == nil || other != nil {
		t.Fatalf("existing child was adopted: run=%v err=%v", other, err)
	}
	if err := run.Start(exec.Command("/must-not-execute")); err == nil {
		t.Fatal("partial configuration became launchable")
	}
	if err := run.Retire(); err == nil {
		t.Fatal("missing emptiness evidence allowed retirement")
	}
	if !run.draining || run.Receipt().Retired {
		t.Fatal("failed retirement did not retain fenced custody")
	}
}

func TestRuntimeCPUModuleRejectsExistingSymlinkChild(t *testing.T) {
	root, path, id := runtimeCPUTestRoot(t)
	spec := runtimeCPUTestSpec()
	foreign := t.TempDir()
	runtimeCPUTestWrite(t, foreign, "sentinel", "original")
	if err := os.Symlink(foreign, filepath.Join(path, spec.Name)); err != nil {
		t.Fatal(err)
	}
	if run, err := runtimeCPUCreate(root, path, id, RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}, spec); err == nil || run != nil {
		t.Fatalf("foreign symlink child adopted: %v %v", run, err)
	}
	value, err := os.ReadFile(filepath.Join(foreign, "sentinel"))
	if err != nil || string(value) != "original" {
		t.Fatal("foreign child changed")
	}
}

func TestRuntimeCPUModuleRawStatusAndMissingEvidence(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	status, err := run.Status()
	if err != nil || status.Limit != run.Receipt().Spec.Limit || status.Weight != 100 || status.UsageUS != 901 || status.UserUS != 700 || status.SystemUS != 201 || status.Periods != 42 || status.Throttled != 3 || status.ThrottledUS != 71 || status.Populated || status.Frozen || status.ProcessCount != 0 {
		t.Fatalf("raw observation changed: %+v %v", status, err)
	}
	for _, bad := range []string{"usage_usec 0\n", "usage_usec 1\nusage_usec 2\n", "usage_usec 18446744073709551616\n", "usage_usec +1\n"} {
		runtimeCPUTestWrite(t, child, "cpu.stat", bad)
		if status, err := run.Status(); err == nil || status != (RuntimeCPUStatus{}) {
			t.Fatalf("malformed/missing counters became healthy evidence: %+v %v", status, err)
		}
	}
}

func TestRuntimeCPUStartupWeightStatusAndSettlement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		startup uint64
		active  uint64
	}{
		{"disabled", 0, 100},
		{"equal", 100, 100},
		{"boosted", 400, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, _, child := runtimeCPUTestObservation(t)
			run.receipt.Spec.StartupWeight = tc.startup
			original := run.Receipt()
			fcMust(t, run.configure())
			status, err := run.Status()
			fcMust(t, err)
			if status.Weight != tc.active || run.IsStartupBoosted() != (tc.active > original.Spec.Weight) {
				t.Fatalf("startup weight not active or reported: %+v boosted=%t", status, run.IsStartupBoosted())
			}
			fcMust(t, run.SettleSteadyWeight())
			status, err = run.Status()
			fcMust(t, err)
			if status.Weight != original.Spec.Weight || run.IsStartupBoosted() || run.Receipt() != original {
				t.Fatalf("settlement changed custody or failed to reach steady weight: %+v receipt=%+v", status, run.Receipt())
			}
			// Once settled, the original startup value is drift, not permission
			// to write a second time.
			runtimeCPUTestWrite(t, child, "cpu.weight", "400\n")
			fcMust(t, run.SettleSteadyWeight())
			if status, err := run.Status(); !errors.Is(err, errRuntimeCPUWeightMismatch) || status != (RuntimeCPUStatus{}) {
				t.Fatalf("repeat settlement repaired drift or reported healthy status: %+v %v", status, err)
			}
		})
	}
}

func TestRuntimeCPUStartupSettlementRejectsCustodyAndConfigurationDrift(t *testing.T) {
	for _, tc := range []struct {
		name  string
		drift func(t *testing.T, run *RuntimeCPURun, root, child string)
	}{
		{"startup weight", func(t *testing.T, _ *RuntimeCPURun, _, child string) {
			runtimeCPUTestWrite(t, child, "cpu.weight", "401\n")
		}},
		{"premature steady weight", func(t *testing.T, _ *RuntimeCPURun, _, child string) {
			runtimeCPUTestWrite(t, child, "cpu.weight", "100\n")
		}},
		{"child quota", func(t *testing.T, _ *RuntimeCPURun, _, child string) {
			runtimeCPUTestWrite(t, child, "cpu.max", "60000 100000\n")
		}},
		{"parent quota", func(t *testing.T, _ *RuntimeCPURun, root, _ string) {
			runtimeCPUTestWrite(t, root, "cpu.max", "300000 100000\n")
		}},
		{"child replacement", func(t *testing.T, _ *RuntimeCPURun, root, child string) {
			fcMust(t, os.Rename(child, filepath.Join(root, "original-moved")))
			fcMust(t, os.Mkdir(child, 0700))
			runtimeCPUTestWrite(t, child, "cpu.weight", "400\n")
		}},
		{"draining", func(_ *testing.T, run *RuntimeCPURun, _, _ string) { run.draining = true }},
		{"closed", func(t *testing.T, run *RuntimeCPURun, _, _ string) { fcMust(t, run.Close()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, root, child := runtimeCPUTestObservation(t)
			run.receipt.Spec.StartupWeight = 400
			fcMust(t, run.configure())
			tc.drift(t, run, root, child)
			original := run.Receipt()
			before := runtimeCPURecoverySnapshot(t, root)
			if err := run.SettleSteadyWeight(); err == nil || !run.IsStartupBoosted() || run.Receipt() != original {
				t.Fatalf("failed verification settled the boost or lost original custody: %v %+v", err, run.Receipt())
			}
			if after := runtimeCPURecoverySnapshot(t, root); !reflect.DeepEqual(before, after) {
				t.Fatal("failed verification mutated the cgroup tree")
			}
		})
	}
}

func TestRuntimeCPUModuleReadbackMismatchAndParentDrift(t *testing.T) {
	for _, test := range []struct {
		name, value string
		parent      bool
	}{
		{name: "cpu.max", value: "60000 100000\n"},
		{name: "cpu.weight", value: "101\n"},
		{name: "cpu.max", value: "max 100000\n", parent: true},
		{name: "cpu.max", value: "100000 100000\n", parent: true},
	} {
		t.Run(test.name+test.value, func(t *testing.T) {
			run, root, child := runtimeCPUTestObservation(t)
			path := child
			if test.parent {
				path = root
			}
			runtimeCPUTestWrite(t, path, test.name, test.value)
			if _, err := run.Status(); err == nil {
				t.Fatal("configuration drift accepted")
			}
			cmd := exec.Command("/must-not-execute")
			if err := run.Start(cmd); err == nil || cmd.Process != nil {
				t.Fatal("configuration drift reached execution")
			}
		})
	}
}

func TestRuntimeCPUModuleChildIdentityDriftRetainsOriginalFD(t *testing.T) {
	run, root, child := runtimeCPUTestObservation(t)
	original := run.Receipt().Child
	moved := filepath.Join(root, "original-moved")
	if err := os.Rename(child, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := run.Status(); err == nil {
		t.Fatal("replacement child accepted as original")
	}
	if err := run.Retire(); err == nil {
		t.Fatal("retirement removed replacement child")
	}
	retained, err := runtimeCPUIdentity(run.child)
	if err != nil || retained != original || run.Receipt().Retired {
		t.Fatalf("original retained FD lost: %+v %v", retained, err)
	}
	if _, err := os.Stat(child); err != nil {
		t.Fatal("replacement removed")
	}
	if _, err := os.Stat(moved); err != nil {
		t.Fatal("original moved directory removed")
	}
}

func TestRuntimeCPUModuleRootIdentityDrift(t *testing.T) {
	parent := t.TempDir()
	rootPath := filepath.Join(parent, "delegated")
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := runtimeCPUOpenDirectory(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	id, err := runtimeCPUIdentity(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rootPath, rootPath+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := runtimeCPUVerifyRoot(root, rootPath, id); err == nil {
		t.Fatal("new root pathname adopted over original descriptor")
	}
}

func TestRuntimeCPUModuleRootRejectsZeroPID(t *testing.T) {
	_, receipt, _ := runtimeCPURecoveryTestFixture(t)
	root := runtimeCPUAuthorityRoot(t, receipt)
	fcMust(t, root.verifyRoot())
	runtimeCPUTestWrite(t, root.path, "cgroup.procs", "0\n")
	if _, err := root.validate(); err == nil {
		t.Fatal("accepted occupied workload root")
	}
}

func TestRuntimeCPUModuleRetirementRequiresBothEmptySignals(t *testing.T) {
	for _, test := range []struct {
		procs, events string
		busy          bool
	}{
		{procs: "123\n", events: "populated 0\nfrozen 0\n", busy: true},
		{procs: "", events: "populated 1\nfrozen 0\n", busy: true},
		{procs: "", events: "frozen 0\n"},
		{procs: "", events: "populated 0\npopulated 1\n"},
		{procs: "0\n", events: "populated 0\n", busy: true},
		{procs: "0\n", events: "populated 0\npopulated 1\n"},
		{procs: "0\n", events: "populated 0\nfrozen 2\n"},
		{procs: "00\n", events: "populated 0\n"},
		{procs: "+0\n", events: "populated 0\n"},
		{procs: "+123\n", events: "populated 0\n"},
	} {
		run, _, child := runtimeCPUTestObservation(t)
		runtimeCPUTestWrite(t, child, "cgroup.procs", test.procs)
		runtimeCPUTestWrite(t, child, "cgroup.events", test.events)
		// Even at the deadline, malformed controls must not be treated as busy.
		err := run.retire(0, runtimeCPURetirePoll, time.Now, time.Sleep, nil)
		if err == nil || errors.Is(err, errRuntimeCPURetireBusy) != test.busy || run.Receipt().Retired || !run.draining {
			t.Fatalf("unsafe retirement: procs=%q events=%q err=%v", test.procs, test.events, err)
		}
	}
	// A regular filesystem still has control files: rmdir must fail without
	// recursive deletion even when both observations say empty.
	run, _, child := runtimeCPUTestObservation(t)
	if err := run.Retire(); err == nil || run.Receipt().Retired {
		t.Fatal("ordinary files were recursively removed")
	}
	if _, err := os.Stat(filepath.Join(child, "cpu.stat")); err != nil {
		t.Fatal("retirement deleted control files")
	}
}

func TestRuntimeCPUModulePartialOriginalFDRecovery(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	run.receipt.Configured = false
	if err := run.child.Close(); err != nil {
		t.Fatal(err)
	}
	run.child = nil
	// Retire recovers the captured original FD, then safely fails regular-file
	// rmdir. This is not adoption from an externally supplied receipt.
	if err := run.Retire(); err == nil || run.child == nil {
		t.Fatalf("original partial custody not recovered: %v", err)
	}
	if err := run.child.Close(); err != nil {
		t.Fatal(err)
	}
	run.child = nil
	if err := os.Rename(child, child+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := run.Retire(); err == nil || run.child != nil {
		t.Fatal("partial recovery adopted replacement identity")
	}
	run.receipt.Child = RuntimeCPUDirectoryIdentity{}
	if err := run.Retire(); err == nil {
		t.Fatal("uncaptured original identity allowed recovery")
	}
}

func TestRuntimeCPUModuleBoundedReadsAndControlSymlinks(t *testing.T) {
	if _, err := runtimeCPUReadBounded(strings.NewReader(strings.Repeat("x", runtimeCPUReadLimit+1)), runtimeCPUReadLimit); err == nil {
		t.Fatal("unbounded observation accepted")
	}
	root, path, _ := runtimeCPUTestRoot(t)
	foreign := filepath.Join(t.TempDir(), "control")
	if err := os.WriteFile(foreign, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, filepath.Join(path, "cpu.max")); err != nil {
		t.Fatal(err)
	}
	if _, err := runtimeCPUReadAt(root, "cpu.max"); err == nil {
		t.Fatal("read followed foreign control symlink")
	}
	if err := runtimeCPUWriteAt(root, "cpu.max", "1000 100000"); err == nil {
		t.Fatal("write followed foreign control symlink")
	}
	if value, err := os.ReadFile(foreign); err != nil || string(value) != "untouched" {
		t.Fatal("foreign control changed")
	}
	if err := unix.Mkfifo(filepath.Join(path, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtimeCPUReadAt(root, "fifo"); err == nil {
		t.Fatal("nonregular control accepted")
	}
}

func TestRuntimeCPUModuleAttachmentPreservesUnrelatedLaunchFields(t *testing.T) {
	original := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true, Pgid: 42, Credential: &syscall.Credential{Uid: 123, Gid: 456}, Cloneflags: unix.CLONE_NEWNS}
	before := *original
	attr, err := runtimeCPUCommandAttr(original, 1234)
	if err != nil || !attr.UseCgroupFD || attr.CgroupFD != 1234 || !reflect.DeepEqual(*original, before) {
		t.Fatalf("attachment mutated original or omitted FD: %+v %v", attr, err)
	}
	attr.UseCgroupFD, attr.CgroupFD = false, 0
	if !reflect.DeepEqual(attr, before) {
		t.Fatal("unrelated SysProcAttr lost")
	}
	conflict := &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 8}
	if _, err := runtimeCPUCommandAttr(conflict, 1234); err == nil || conflict.CgroupFD != 8 {
		t.Fatal("pre-existing placement was overridden")
	}
	if _, err := runtimeCPUCommandAttr(nil, -1); err == nil {
		t.Fatal("invalid FD accepted")
	}
}

func TestRuntimeCPUModuleConfigureExactReadbackAndEffectErrorCustody(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	run.receipt.Configured = false
	if err := run.configure(); err != nil || !run.Receipt().Configured {
		t.Fatalf("exact ordinary-file module readback failed: %v", err)
	}
	// Regular-file writes intentionally do not truncate, just like production
	// writes to kernfs controls. A longer existing value leaves trailing bytes,
	// producing a genuine readback mismatch AFTER both writes took effect.
	runtimeCPUTestWrite(t, child, "cpu.weight", "99999\n")
	if err := run.configure(); err == nil {
		t.Fatal("post-write readback mismatch was ignored")
	}
	receipt := run.Receipt()
	if !receipt.Created || receipt.Configured || receipt.Retired || run.root == nil || run.child == nil {
		t.Fatalf("post-effect failure discarded original custody: %+v", receipt)
	}
	value, err := runtimeCPUReadAt(run.child, "cpu.weight")
	if err != nil || value != "10099\n" {
		t.Fatalf("expected actual partial-effect readback, got %q %v", value, err)
	}
	if err := run.verify(); err != nil {
		t.Fatalf("post-effect error changed original identity: %v", err)
	}
	cmd := exec.Command("/must-not-execute")
	if err := run.Start(cmd); err == nil || cmd.Process != nil {
		t.Fatal("post-effect failure reached execution")
	}
}

func TestRuntimeCPUConfigureBurst(t *testing.T) {
	for _, tc := range []struct {
		name, quota, parent, want string
		quotaUS, parentUS         uint64
	}{
		{"quota", "50000 100000\n", "200000 100000\n", "50000", 50000, 200000},
		{"cap", "100000000 100000\n", "120000000 100000\n", "60000000", 100000000, 120000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, root, child := runtimeCPUTestObservation(t)
			run.receipt.Spec.Limit.QuotaUS = tc.quotaUS
			run.receipt.ParentLimit.QuotaUS = tc.parentUS
			runtimeCPUTestWrite(t, root, "cpu.max", tc.parent)
			runtimeCPUTestWrite(t, child, "cpu.max", tc.quota)
			runtimeCPUTestWrite(t, child, "cpu.max.burst", "0\n")
			fcMust(t, run.configure())
			if got, err := runtimeCPUReadAt(run.child, "cpu.max.burst"); err != nil || got != tc.want {
				t.Fatalf("cpu.max.burst = %q, want %q, err=%v", got, tc.want, err)
			}
		})
	}
	t.Run("absent control is not created", func(t *testing.T) {
		run, _, child := runtimeCPUTestObservation(t)
		fcMust(t, run.configure())
		if _, err := os.Lstat(filepath.Join(child, "cpu.max.burst")); !errors.Is(err, os.ErrNotExist) || !run.Receipt().Configured {
			t.Fatalf("absent optional control changed or blocked configuration: %v", err)
		}
	})
	t.Run("unsupported write", func(t *testing.T) {
		run, _, _ := runtimeCPUTestObservation(t)
		err := runtimeCPUConfigureBurst(run.child, 50000, func(dir *os.File, name, value string) error {
			if dir != run.child || name != "cpu.max.burst" || value != "50000" {
				t.Fatalf("unexpected burst write: dir=%v control=%q value=%q", dir, name, value)
			}
			return &os.PathError{Op: "write", Path: name, Err: unix.EOPNOTSUPP}
		})
		fcMust(t, err)
		if err := runtimeCPUConfigureBurst(run.child, 0, func(*os.File, string, string) error {
			t.Fatal("zero quota attempted a burst write")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRuntimeCPUConfigureBurstFailsClosed(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			run, _, child := runtimeCPUTestObservation(t)
			control := filepath.Join(child, "cpu.max.burst")
			foreignDir := t.TempDir()
			foreign := filepath.Join(foreignDir, "sentinel")
			runtimeCPUTestWrite(t, foreignDir, "sentinel", "unchanged")
			switch kind {
			case "symlink":
				fcMust(t, os.Symlink(foreign, control))
			case "fifo":
				fcMust(t, unix.Mkfifo(control, 0600))
				// With a reader open, the nonblocking writer reaches the
				// regular-file check rather than failing open with ENXIO.
				fd, err := unix.Open(control, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				fcMust(t, err)
				defer unix.Close(fd)
			case "directory":
				fcMust(t, os.Mkdir(control, 0700))
			}
			runtimeCPUTestWrite(t, child, "cpu.max", "40000 100000\n")
			runtimeCPUTestWrite(t, child, "cpu.weight", "777\n")
			err := run.configure()
			if err == nil || run.Receipt().Configured {
				t.Fatalf("unsafe burst control accepted: err=%v receipt=%+v", err, run.Receipt())
			}
			if kind == "symlink" && !errors.Is(err, unix.ELOOP) ||
				kind == "fifo" && !strings.Contains(err.Error(), "not a regular file") ||
				kind == "directory" && !errors.Is(err, unix.EISDIR) {
				t.Fatalf("wrong error for %s: %v", kind, err)
			}
			max, err := runtimeCPUReadAt(run.child, "cpu.max")
			fcMust(t, err)
			weight, err := runtimeCPUReadAt(run.child, "cpu.weight")
			fcMust(t, err)
			data, err := os.ReadFile(foreign)
			fcMust(t, err)
			if max != "50000 100000\n" || weight != "777\n" || string(data) != "unchanged" {
				t.Fatalf("burst failure violated write ordering or custody: max=%q weight=%q foreign=%q", max, weight, data)
			}
		})
	}
}

func TestRuntimeCPUVerifyThreadMembership(t *testing.T) {
	const pid = 4242
	tail := strings.Repeat("1\n", (runtimeCPUReadLimit-8)/2)
	for _, tc := range []struct {
		name, threads string
		change        func(t *testing.T, root, child string, call int) (string, error)
		want          string
	}{
		{name: "without status files", threads: "41\n4242\n"},
		{name: "zero alongside thread", threads: "0\n4242\n"},
		{name: "zero alone", threads: "0\n", want: errRuntimeCPUThreadOutside.Error()},
		{name: "exact read limit", threads: "4242\n41\n" + tail},
		{name: "one byte over limit despite early match", threads: "4242\n411\n" + tail, want: "exceeds read bound"},
		{name: "missing thread", threads: "42420\n", want: errRuntimeCPUThreadOutside.Error()},
		{name: "truncated thread list", threads: "4242\n3", want: "incomplete assigned cgroup thread membership"},
		{name: "descendant", threads: "4242\n", want: "outside its exact original runtimeCPU child",
			change: func(t *testing.T, _, child string, _ int) (string, error) {
				sub := filepath.Join(child, "descendant")
				fcMust(t, os.Mkdir(sub, 0700))
				runtimeCPUTestWrite(t, sub, "cgroup.threads", "4242\n")
				return sub, nil
			}},
		{name: "migration during proof", threads: "4242\n", want: "cgroup changed during original membership proof",
			change: func(_ *testing.T, root, child string, call int) (string, error) {
				if call == 2 {
					return root, nil
				}
				return child, nil
			}},
		{name: "same path replaced during proof", threads: "4242\n", want: "outside its exact original runtimeCPU child",
			change: func(t *testing.T, _, child string, call int) (string, error) {
				if call == 2 {
					fcMust(t, os.Rename(child, child+"-old"))
					fcMust(t, os.Mkdir(child, 0700))
					runtimeCPUTestWrite(t, child, "cgroup.threads", "4242\n")
				}
				return child, nil
			}},
		{name: "configuration drift during proof", threads: "4242\n", want: errRuntimeCPUWeightMismatch.Error(),
			change: func(t *testing.T, _, child string, call int) (string, error) {
				if call == 2 {
					runtimeCPUTestWrite(t, child, "cpu.weight", "777\n")
				}
				return child, nil
			}},
		{name: "exit during proof", threads: "4242\n", want: errNativeProcessExited.Error(),
			change: func(_ *testing.T, _, child string, call int) (string, error) {
				if call == 2 {
					return "", errNativeProcessExited
				}
				return child, nil
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, root, child := runtimeCPUTestObservation(t)
			for _, name := range []string{"cpu.stat", "cgroup.procs", "cgroup.events"} {
				fcMust(t, os.Remove(filepath.Join(child, name)))
			}
			runtimeCPUTestWrite(t, child, "cgroup.threads", tc.threads)
			calls := 0
			err := run.verifyThreadMembership(pid, func(pidText string) (string, error) {
				if pidText != "4242" {
					t.Fatalf("proc read for wrong PID %s", pidText)
				}
				if run.mu.TryLock() {
					run.mu.Unlock()
					t.Fatal("read process membership without the custody lock")
				}
				calls++
				if tc.change != nil {
					return tc.change(t, root, child, calls)
				}
				return child, nil
			})
			if tc.want == "" {
				if err != nil || calls != 2 {
					t.Fatalf("original thread not proven without statistics: cgroup reads=%d err=%v", calls, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("thread proof err=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestRuntimeCPUModuleRunRetainsIndependentRootDescriptor(t *testing.T) {
	root, path, id := runtimeCPUTestRoot(t)
	run, err := runtimeCPUCreate(root, path, id, RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}, runtimeCPUTestSpec())
	if err == nil || run == nil {
		t.Fatalf("ordinary-filesystem partial create unexpectedly succeeded: %v", err)
	}
	defer run.Close()
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run.verify(); err != nil {
		t.Fatalf("closing root authority invalidated child custody: %v", err)
	}
}

func TestRuntimeCPUModuleStatusRejectsUnknownEventsAndProcesses(t *testing.T) {
	run, _, child := runtimeCPUTestObservation(t)
	runtimeCPUTestWrite(t, child, "cgroup.procs", "0\n")
	if status, err := run.Status(); err != nil || status.ProcessCount != 1 {
		t.Fatalf("zero PID should count as occupied: status=%+v err=%v", status, err)
	}

	for _, test := range []struct{ name, value string }{
		{name: "cgroup.events", value: "populated 0\n"},
		{name: "cgroup.events", value: "populated 2\nfrozen 0\n"},
		{name: "cgroup.events", value: "populated 0\nfrozen 2\n"},
		{name: "cgroup.events", value: "populated 0\nfrozen +0\n"},
		{name: "cgroup.procs", value: "00\n"},
		{name: "cgroup.procs", value: "+0\n"},
		{name: "cgroup.procs", value: "-0\n"},
		{name: "cgroup.procs", value: "2147483648\n"},
		{name: "cgroup.procs", value: "pid\n"},
	} {
		run, _, child := runtimeCPUTestObservation(t)
		runtimeCPUTestWrite(t, child, test.name, test.value)
		if status, err := run.Status(); err == nil || status != (RuntimeCPUStatus{}) {
			t.Fatalf("invalid raw evidence yielded success: %s=%q status=%+v err=%v", test.name, test.value, status, err)
		}
	}
}

func TestRuntimeCPUModuleRetirementSettlementPolling(t *testing.T) {
	const polls = int(runtimeCPURetireTimeout / runtimeCPURetirePoll)
	t.Run("transient procs and populated settle", func(t *testing.T) {
		run, _, child := runtimeCPUTestObservation(t)
		runtimeCPUTestWrite(t, child, "cgroup.procs", "4242\n")
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")

		cur := time.Unix(1000, 0)
		sleeps := 0
		removes := 0
		err := run.retire(
			runtimeCPURetireTimeout,
			runtimeCPURetirePoll,
			func() time.Time { return cur },
			func(d time.Duration) {
				if sleeps == 0 && d != 5*time.Millisecond {
					t.Fatalf("unexpected initial sleep duration %v", d)
				}
				cur = cur.Add(d)
				sleeps++
				if sleeps == 1 {
					runtimeCPUTestWrite(t, child, "cgroup.procs", "")
				} else if sleeps == 3 {
					runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\nfrozen 0\n")
				}
			},
			func(dirFD int, name string) error {
				if dirFD != int(run.root.Fd()) || name != run.receipt.Spec.Name {
					t.Fatalf("unexpected rmdir target fd=%d name=%q", dirFD, name)
				}
				removes++
				return nil
			},
		)
		if err != nil {
			t.Fatalf("expected transient populated settlement to succeed: %v", err)
		}
		if !run.Receipt().Retired || run.Receipt().Configured || sleeps != 3 || removes != 1 {
			t.Fatalf("unexpected state: receipt=%+v sleeps=%d removes=%d", run.Receipt(), sleeps, removes)
		}
	})

	t.Run("transient zero PID settles despite populated zero", func(t *testing.T) {
		run, _, child := runtimeCPUTestObservation(t)
		runtimeCPUTestWrite(t, child, "cgroup.procs", "0\n")
		fcMust(t, os.Remove(filepath.Join(child, "cpu.stat")))
		allowRuntimeCPURemoval(t, run, child)

		start := time.Unix(1000, 0)
		cur := start
		err := run.retire(runtimeCPURetireTimeout, runtimeCPURetirePoll,
			func() time.Time { return cur },
			func(d time.Duration) {
				cur = cur.Add(d)
				runtimeCPUTestWrite(t, child, "cgroup.procs", "")
			}, run.removeDir)
		fcMust(t, err)
		if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) || !run.Receipt().Retired || cur.Sub(start) != 5*time.Millisecond {
			t.Fatalf("zero PID settlement: stat=%v receipt=%+v elapsed=%v", err, run.Receipt(), cur.Sub(start))
		}
	})

	t.Run("transient EBUSY settles", func(t *testing.T) {
		run, _, _ := runtimeCPUTestObservation(t)

		cur := time.Unix(1000, 0)
		sleeps := 0
		removes := 0
		err := run.retire(
			runtimeCPURetireTimeout,
			runtimeCPURetirePoll,
			func() time.Time { return cur },
			func(d time.Duration) {
				cur = cur.Add(d)
				sleeps++
			},
			func(dirFD int, name string) error {
				removes++
				if removes < 3 {
					return unix.EBUSY
				}
				return nil
			},
		)
		if err != nil {
			t.Fatalf("expected transient EBUSY settlement to succeed: %v", err)
		}
		if !run.Receipt().Retired || sleeps != 2 || removes != 3 {
			t.Fatalf("unexpected state: receipt=%+v sleeps=%d removes=%d", run.Receipt(), sleeps, removes)
		}
	})

	t.Run("persistent populated fails closed after bounded window", func(t *testing.T) {
		run, _, child := runtimeCPUTestObservation(t)
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")

		start := time.Unix(1000, 0)
		cur := start
		sleeps := 0
		removes := 0
		err := run.retire(
			runtimeCPURetireTimeout,
			runtimeCPURetirePoll,
			func() time.Time { return cur },
			func(d time.Duration) {
				cur = cur.Add(d)
				sleeps++
			},
			func(int, string) error {
				removes++
				return nil
			},
		)
		if !errors.Is(err, errRuntimeCPURetireBusy) || run.Receipt().Retired || !run.draining {
			t.Fatalf("persistent populated did not fail closed: err=%v receipt=%+v draining=%v", err, run.Receipt(), run.draining)
		}
		if elapsed := cur.Sub(start); elapsed != runtimeCPURetireTimeout || sleeps != polls || removes != 0 {
			t.Fatalf("unexpected poll bounds: elapsed=%v sleeps=%d removes=%d", elapsed, sleeps, removes)
		}
	})

	t.Run("persistent EBUSY fails closed after bounded window", func(t *testing.T) {
		run, _, _ := runtimeCPUTestObservation(t)

		start := time.Unix(1000, 0)
		cur := start
		sleeps := 0
		removes := 0
		err := run.retire(
			runtimeCPURetireTimeout,
			runtimeCPURetirePoll,
			func() time.Time { return cur },
			func(d time.Duration) {
				cur = cur.Add(d)
				sleeps++
			},
			func(int, string) error {
				removes++
				return unix.EBUSY
			},
		)
		if !errors.Is(err, errRuntimeCPURetireBusy) || !errors.Is(err, unix.EBUSY) || run.Receipt().Retired || !run.draining {
			t.Fatalf("persistent EBUSY did not fail closed: err=%v receipt=%+v draining=%v", err, run.Receipt(), run.draining)
		}
		if elapsed := cur.Sub(start); elapsed != runtimeCPURetireTimeout || sleeps != polls || removes != sleeps+1 {
			t.Fatalf("unexpected EBUSY poll bounds: elapsed=%v sleeps=%d removes=%d", elapsed, sleeps, removes)
		}
	})

	t.Run("non-EBUSY and identity drift fail immediately without waiting", func(t *testing.T) {
		for _, errno := range []syscall.Errno{unix.ENOTEMPTY, unix.ENOENT} {
			run, _, _ := runtimeCPUTestObservation(t)
			cur := time.Unix(1000, 0)
			sleeps := 0
			err := run.retire(
				runtimeCPURetireTimeout,
				runtimeCPURetirePoll,
				func() time.Time { return cur },
				func(d time.Duration) {
					cur = cur.Add(d)
					sleeps++
				},
				func(int, string) error { return errno },
			)
			if !errors.Is(err, errno) || errors.Is(err, errRuntimeCPURetireBusy) || run.Receipt().Retired || sleeps != 0 {
				t.Fatalf("errno=%v should fail immediately: err=%v retired=%v sleeps=%d", errno, err, run.Receipt().Retired, sleeps)
			}
		}

		// Custody/identity drift during settlement polling must abort on the next verify() without waiting out the window.
		run, root, child := runtimeCPUTestObservation(t)
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\nfrozen 0\n")
		cur := time.Unix(1000, 0)
		sleeps := 0
		removes := 0
		err := run.retire(
			runtimeCPURetireTimeout,
			runtimeCPURetirePoll,
			func() time.Time { return cur },
			func(d time.Duration) {
				cur = cur.Add(d)
				sleeps++
				if sleeps == 1 {
					if err := os.Rename(child, filepath.Join(root, "original-moved")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(child, 0700); err != nil {
						t.Fatal(err)
					}
				}
			},
			func(int, string) error {
				removes++
				return nil
			},
		)
		if err == nil || errors.Is(err, errRuntimeCPURetireBusy) || run.Receipt().Retired || sleeps != 1 || removes != 0 {
			t.Fatalf("identity drift mid-poll did not fail immediately: err=%v retired=%v sleeps=%d removes=%d", err, run.Receipt().Retired, sleeps, removes)
		}
	})
}
