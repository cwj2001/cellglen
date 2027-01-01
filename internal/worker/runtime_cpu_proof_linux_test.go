//go:build linux

package worker

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRuntimeCPUVerifyRootRejectsExactParentLimitDrift(t *testing.T) {
	root, _, _ := runtimeCPURecoveryTestFixture(t)
	runtimeCPUTestWrite(t, root.path, "cgroup.type", "domain\n")
	runtimeCPUTestWrite(t, root.path, "cgroup.controllers", "cpu\n")
	runtimeCPUTestWrite(t, root.path, "cgroup.subtree_control", "cpu\n")
	runtimeCPUTestWrite(t, root.path, "cgroup.procs", "")
	root.checkManagement = func(string) error {
		return runtimeCPUManagementOutside("/sys/fs/cgroup/workloads", "0::/management\n",
			"36 25 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
	}
	fcMust(t, root.verifyRoot())
	runtimeCPUTestWrite(t, root.path, "cpu.max", "100000 50000\n") // Same ratio, different limit.
	if err := root.verifyRoot(); err == nil {
		t.Fatal("changed parent quota/period accepted")
	}
}

func TestRuntimeCPUProofIgnoresWeightButRequiresBothEmptySignals(t *testing.T) {
	root, receipt, child := runtimeCPURecoveryTestFixture(t)
	fcMust(t, os.Remove(filepath.Join(child, "cpu.weight")))
	before := runtimeCPURecoverySnapshot(t, root.path)
	run, err := root.openOriginalForRetirement(receipt)
	fcMust(t, err)
	defer run.Close()
	if _, err := run.Placement(); err == nil || !strings.Contains(err.Error(), "not launchable") {
		t.Fatalf("retirement-only custody allowed placement: %v", err)
	}
	fcMust(t, run.proveEmpty())
	if run.Receipt() != receipt || !reflect.DeepEqual(before, runtimeCPURecoverySnapshot(t, root.path)) {
		t.Fatal("read-only proof changed custody or cgroup files")
	}

	for _, tc := range []struct {
		name, procs, events string
		busy                bool
	}{
		{"process", "123\n", "populated 0\n", true},
		{"dying/unmapped pid 0", "0\n", "populated 0\n", true},
		{"malformed zero procs", "00\n", "populated 0\n", false},
		{"populated subtree", "", "populated 1\n", true},
		{"malformed procs", "+123\n", "populated 0\n", false},
		{"malformed events", "", "populated 0\npopulated 1\n", false},
		{"invalid frozen on empty child", "", "populated 0\nfrozen 2\n", false},
		{"invalid frozen with zero PID", "0\n", "populated 0\nfrozen 2\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtimeCPUTestWrite(t, child, "cgroup.procs", tc.procs)
			runtimeCPUTestWrite(t, child, "cgroup.events", tc.events)
			if err := run.proveEmpty(); err == nil || errors.Is(err, errRuntimeCPURetireBusy) != tc.busy {
				t.Fatalf("unsafe occupancy proof: %v (want busy: %t)", err, tc.busy)
			}
		})
	}
}

func TestRuntimeCPUProofRejectsChangedOriginalChild(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, string)
	}{
		{"changed quota", func(t *testing.T, child string) {
			runtimeCPUTestWrite(t, child, "cpu.max", "25000 50000\n") // Same ratio, different limit.
		}},
		{"missing quota", func(t *testing.T, child string) {
			fcMust(t, os.Remove(filepath.Join(child, "cpu.max")))
		}},
		{"changed type", func(t *testing.T, child string) {
			runtimeCPUTestWrite(t, child, "cgroup.type", "threaded\n")
		}},
		{"replacement", func(t *testing.T, child string) {
			fcMust(t, os.Rename(child, child+"-original"))
			fcMust(t, os.Mkdir(child, 0700))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, receipt, child := runtimeCPURecoveryTestFixture(t)
			run, err := root.openOriginalForRetirement(receipt)
			fcMust(t, err)
			defer run.Close()
			tc.mutate(t, child)
			if err := run.proveEmpty(); err == nil || errors.Is(err, errRuntimeCPURetireBusy) {
				t.Fatalf("retained handle accepted changed custody: %v", err)
			}
			if err := run.verifyRetirementCustody(); err == nil {
				t.Fatal("changed custody qualified for retirement")
			}
			reopened, err := root.openOriginalForRetirement(receipt)
			if reopened != nil {
				defer reopened.Close()
			}
			if err == nil || reopened != nil || errors.Is(err, errRuntimeCPUChildMissing) {
				t.Fatalf("reopened changed custody or mistook it for a missing child: %v, %v", reopened, err)
			}
		})
	}
}

func TestRuntimeCPUProofMissingChildRequiresOriginalRoot(t *testing.T) {
	root, receipt, child := runtimeCPURecoveryTestFixture(t)
	fcMust(t, os.RemoveAll(child))
	if run, err := root.openOriginalForRetirement(receipt); run != nil || !errors.Is(err, errRuntimeCPUChildMissing) {
		t.Fatalf("missing original child not distinguished: %v, %v", run, err)
	}
	fcMust(t, os.Remove(filepath.Join(root.path, "cpu.max")))
	if run, err := root.openOriginalForRetirement(receipt); run != nil || err == nil || errors.Is(err, errRuntimeCPUChildMissing) {
		t.Fatalf("lost root quota was treated as missing original child: %v, %v", run, err)
	}
}

func TestRuntimeCPUProofIntentAbsenceRejectsExistingEntries(t *testing.T) {
	root, receipt, child := runtimeCPURecoveryTestFixture(t)
	receipt.Created, receipt.Configured = false, false
	receipt.Child = RuntimeCPUDirectoryIdentity{}
	if err := root.proveIntentAbsent(receipt); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("empty unauthenticated directory not rejected: %v", err)
	}
	fcMust(t, os.RemoveAll(child))
	fcMust(t, root.proveIntentAbsent(receipt))
	fcMust(t, os.Symlink(child+"-missing", child))
	if err := root.proveIntentAbsent(receipt); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("dangling symlink accepted as ENOENT: %v", err)
	}
	fcMust(t, os.Remove(child))
	fcMust(t, os.Remove(filepath.Join(root.path, "cpu.max")))
	if err := root.proveIntentAbsent(receipt); err == nil || errors.Is(err, unix.EEXIST) {
		t.Fatalf("root quota loss not reported separately from existing entries: %v", err)
	}
}
