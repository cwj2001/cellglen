//go:build linux

package worker

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests use ordinary files and original module-created identities, not
// physical cgroups, launches, or proof of scheduler/native qualification.
func runtimeCPURecoveryTestRoot(t *testing.T, receipt RuntimeCPUReceipt) *RuntimeCPURoot {
	t.Helper()
	dir, err := runtimeCPUOpenDirectory(receipt.RootPath)
	if err != nil {
		t.Fatal(err)
	}
	root := &RuntimeCPURoot{dir: dir, path: receipt.RootPath, id: receipt.Root, limit: receipt.ParentLimit, bootID: receipt.BootID}
	t.Cleanup(func() { root.Close() })
	return root
}

func runtimeCPURecoveryTestFixture(t *testing.T) (*RuntimeCPURoot, RuntimeCPUReceipt, string) {
	t.Helper()
	original, _, child := runtimeCPUTestObservation(t)
	receipt := original.Receipt()
	bootID, err := runtimeCPUReadBootID()
	if err != nil {
		t.Fatal(err)
	}
	receipt.BootID = bootID
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	// Independently reopened root and receipt model lost process descriptors.
	return runtimeCPURecoveryTestRoot(t, receipt), receipt, child
}

type runtimeCPURecoveryFileState struct {
	Mode    fs.FileMode
	Size    int64
	ModTime time.Time
	Data    string
}

func runtimeCPURecoverySnapshot(t *testing.T, root string) map[string]runtimeCPURecoveryFileState {
	t.Helper()
	state := make(map[string]runtimeCPURecoveryFileState)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		item := runtimeCPURecoveryFileState{Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime()}
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			item.Data = string(data)
		} else if info.Mode()&os.ModeSymlink != 0 {
			item.Data, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		state[path] = item
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestRuntimeCPURecoveryExactOriginalReceiptNoWrites(t *testing.T) {
	root, receipt, child := runtimeCPURecoveryTestFixture(t)
	// A rewrite with identical bytes must still be detected by mtime.
	old := time.Unix(1000000000, 0)
	for _, path := range []string{filepath.Join(receipt.RootPath, "cpu.max"), filepath.Join(child, "cpu.max"), filepath.Join(child, "cpu.weight")} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	before := runtimeCPURecoverySnapshot(t, receipt.RootPath)
	run, err := root.RecoverRun(receipt)
	if err != nil || run == nil {
		t.Fatalf("original receipt not recovered: run=%v err=%v", run, err)
	}
	defer run.Close()
	if run.Receipt() != receipt || run.root == nil || run.child == nil {
		t.Fatalf("recovery changed receipt or lost descriptors: %+v", run.Receipt())
	}
	if status, err := run.Status(); err != nil || status.UsageUS != 901 || status.Limit != receipt.Spec.Limit {
		t.Fatalf("original observation unavailable: %+v %v", status, err)
	}
	if after := runtimeCPURecoverySnapshot(t, receipt.RootPath); !reflect.DeepEqual(before, after) {
		t.Fatalf("recovery changed original tree: before=%+v after=%+v", before, after)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run.verify(); err != nil {
		t.Fatalf("recovered custody borrowed root descriptor: %v", err)
	}
}

func TestRuntimeCPURecoveryAcceptsLegacyBurstControl(t *testing.T) {
	for _, state := range []string{"absent", "zero"} {
		t.Run(state, func(t *testing.T) {
			root, receipt, child := runtimeCPURecoveryTestFixture(t)
			if state == "zero" {
				runtimeCPUTestWrite(t, child, "cpu.max.burst", "0\n")
				old := time.Unix(1000000000, 0)
				path := filepath.Join(child, "cpu.max.burst")
				fcMust(t, os.Chtimes(path, old, old))
			}
			before := runtimeCPURecoverySnapshot(t, root.path)
			run, err := root.RecoverRun(receipt)
			fcMust(t, err)
			defer run.Close()
			_, err = run.Status()
			fcMust(t, err)
			if after := runtimeCPURecoverySnapshot(t, root.path); !reflect.DeepEqual(before, after) {
				t.Fatal("recovering or observing a v0.9.7 run changed its controls")
			}
		})
	}
}

func TestRuntimeCPURecoverRunNeverWritesStartupWeight(t *testing.T) {
	root, receipt, child := runtimeCPURecoveryTestFixture(t)
	receipt.Spec.StartupWeight = 400
	runtimeCPUTestWrite(t, child, "cpu.weight", "400\n")
	weightPath := filepath.Join(child, "cpu.weight")
	old := time.Unix(1000000000, 0)
	fcMust(t, os.Chtimes(weightPath, old, old))
	before := runtimeCPURecoverySnapshot(t, root.path)

	rejected, err := root.RecoverRun(receipt)
	if !errors.Is(err, errRuntimeCPUWeightMismatch) || rejected == nil {
		t.Fatalf("public recovery did not reject unsettled weight with retained custody: %v, %v", rejected, err)
	}
	defer rejected.Close()
	if rejected.Receipt() != receipt || rejected.IsStartupBoosted() {
		t.Fatalf("public recovery conferred startup authority: %+v", rejected.Receipt())
	}
	if _, err := rejected.Placement(); err == nil {
		t.Fatal("rejected recovered run was launchable")
	}

	accepted, err := root.recoverRun(receipt, true)
	fcMust(t, err)
	defer accepted.Close()
	status, err := accepted.Status()
	fcMust(t, err)
	if accepted.Receipt() != receipt || !accepted.IsStartupBoosted() || status.Weight != receipt.Spec.StartupWeight {
		t.Fatalf("authorized observation did not retain and report the original boost: %+v, %+v", accepted.Receipt(), status)
	}
	if after := runtimeCPURecoverySnapshot(t, root.path); !reflect.DeepEqual(before, after) {
		t.Fatal("observational recovery rewrote the cgroup tree")
	}
}

func TestRuntimeCPURecoveryRejectsInvalidOrForeignReceipt(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*RuntimeCPUReceipt)
	}{
		{"missing-boot", func(r *RuntimeCPUReceipt) { r.BootID = "" }},
		{"foreign-boot", func(r *RuntimeCPUReceipt) {
			if r.BootID[0] == 'a' {
				r.BootID = "b" + r.BootID[1:]
			} else {
				r.BootID = "a" + r.BootID[1:]
			}
		}},
		{"noncanonical-boot", func(r *RuntimeCPUReceipt) { r.BootID += "\n" }},
		{"foreign-root-path", func(r *RuntimeCPUReceipt) { r.RootPath += "-foreign" }},
		{"foreign-root-device", func(r *RuntimeCPUReceipt) { r.Root.Device++ }},
		{"foreign-root-inode", func(r *RuntimeCPUReceipt) { r.Root.Inode++ }},
		{"unknown-root", func(r *RuntimeCPUReceipt) { r.Root = RuntimeCPUDirectoryIdentity{} }},
		{"foreign-child-device", func(r *RuntimeCPUReceipt) { r.Child.Device++ }},
		{"foreign-child-inode", func(r *RuntimeCPUReceipt) { r.Child.Inode++ }},
		{"unknown-child", func(r *RuntimeCPUReceipt) { r.Child = RuntimeCPUDirectoryIdentity{} }},
		{"not-created", func(r *RuntimeCPUReceipt) { r.Created = false }},
		{"retired", func(r *RuntimeCPUReceipt) { r.Retired = true }},
		{"different-parent-limit", func(r *RuntimeCPUReceipt) { r.ParentLimit.QuotaUS++ }},
		{"unbounded-parent", func(r *RuntimeCPUReceipt) { r.ParentLimit.QuotaUS = 0 }},
		{"unsafe-name", func(r *RuntimeCPUReceipt) { r.Spec.Name = "../foreign" }},
		{"missing-operation", func(r *RuntimeCPUReceipt) { r.Spec.OperationID = "" }},
		{"missing-pool", func(r *RuntimeCPUReceipt) { r.Spec.PoolID = "" }},
		{"noncanonical-home", func(r *RuntimeCPUReceipt) { r.Spec.Home = "/owned/../foreign" }},
		{"invalid-weight", func(r *RuntimeCPUReceipt) { r.Spec.Weight = 0 }},
		{"unbounded-quota", func(r *RuntimeCPUReceipt) { r.Spec.Limit.QuotaUS = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, receipt, _ := runtimeCPURecoveryTestFixture(t)
			test.mutate(&receipt)
			before := runtimeCPURecoverySnapshot(t, root.path)
			run, err := root.RecoverRun(receipt)
			if run != nil {
				defer run.Close()
			}
			if err == nil || run != nil {
				t.Fatalf("invalid or foreign receipt acquired custody: run=%v err=%v", run, err)
			}
			if after := runtimeCPURecoverySnapshot(t, root.path); !reflect.DeepEqual(before, after) {
				t.Fatal("rejected receipt changed tree")
			}
		})
	}
}

func TestRuntimeCPURecoveryRejectsForeignRootReceipt(t *testing.T) {
	root, _, _ := runtimeCPURecoveryTestFixture(t)
	_, foreign, _ := runtimeCPURecoveryTestFixture(t)
	if run, err := root.RecoverRun(foreign); err == nil || run != nil {
		t.Fatalf("foreign authority root was adopted: run=%v err=%v", run, err)
	}
}

func TestRuntimeCPURecoveryRejectsReplacedOrMissingDirectories(t *testing.T) {
	for _, target := range []string{"root-replacement", "root-symlink", "root-missing", "child-replacement", "child-symlink", "child-missing"} {
		t.Run(target, func(t *testing.T) {
			root, receipt, child := runtimeCPURecoveryTestFixture(t)
			path := child
			if strings.HasPrefix(target, "root-") {
				path = receipt.RootPath
			}
			moved := path + "-original"
			if err := os.Rename(path, moved); err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(target, "replacement") {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if strings.HasSuffix(target, "symlink") {
				if err := os.Symlink(moved, path); err != nil {
					t.Fatal(err)
				}
			}
			before := runtimeCPURecoverySnapshot(t, moved)
			run, err := root.RecoverRun(receipt)
			if run != nil {
				defer run.Close()
			}
			if err == nil || run != nil {
				t.Fatalf("replacement/missing directory accepted: run=%v err=%v", run, err)
			}
			if after := runtimeCPURecoverySnapshot(t, moved); !reflect.DeepEqual(before, after) {
				t.Fatal("original moved directory changed")
			}
			if strings.HasSuffix(target, "missing") {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("recovery recreated missing directory: %v", err)
				}
			}
		})
	}
}

func TestRuntimeCPURecoveryParentPolicyDriftFailsBeforeChildCustody(t *testing.T) {
	for _, value := range []string{"max 100000\n", "100000 100000\n", "garbage\n"} {
		t.Run(value, func(t *testing.T) {
			root, receipt, _ := runtimeCPURecoveryTestFixture(t)
			runtimeCPUTestWrite(t, root.path, "cpu.max", value)
			before := runtimeCPURecoverySnapshot(t, root.path)
			if run, err := root.RecoverRun(receipt); err == nil || run != nil {
				t.Fatalf("changed parent accepted: run=%v err=%v", run, err)
			}
			if after := runtimeCPURecoverySnapshot(t, root.path); !reflect.DeepEqual(before, after) {
				t.Fatal("recovery repaired parent policy")
			}
		})
	}
}

func TestRuntimeCPURecoveryChildReadbackFailureRetainsOriginalCustody(t *testing.T) {
	for _, test := range []struct{ name, value string }{
		{"cpu.max", "60000 100000\n"},
		{"cpu.max", "max 100000\n"},
		{"cpu.weight", "101\n"},
		{"cpu.weight", "malformed\n"},
		{"cgroup.type", "threaded\n"},
		{"cpu.max", ""},
	} {
		t.Run(test.name+test.value, func(t *testing.T) {
			root, receipt, child := runtimeCPURecoveryTestFixture(t)
			if test.value == "" {
				if err := os.Remove(filepath.Join(child, test.name)); err != nil {
					t.Fatal(err)
				}
			} else {
				runtimeCPUTestWrite(t, child, test.name, test.value)
			}
			before := runtimeCPURecoverySnapshot(t, root.path)
			run, err := root.RecoverRun(receipt)
			if err == nil || run == nil {
				t.Fatalf("readback error discarded original custody: run=%v err=%v", run, err)
			}
			defer run.Close()
			if run.Receipt() != receipt || run.child == nil || run.root == nil || !run.draining {
				t.Fatalf("readback failure changed original custody: %+v", run.Receipt())
			}
			if err := run.verify(); err != nil {
				t.Fatalf("original descriptors not retained: %v", err)
			}
			cmd := exec.Command("/must-not-execute")
			if err := run.Start(cmd); err == nil || cmd.Process != nil {
				t.Fatal("failed recovery became launchable")
			}
			if after := runtimeCPURecoverySnapshot(t, root.path); !reflect.DeepEqual(before, after) {
				t.Fatal("recovery repaired or deleted policy")
			}
			// Ordinary files prevent rmdir; ENOTEMPTY proves retirement reached
			// original-only removal without requiring policy repair/readback.
			if err := run.Retire(); !errors.Is(err, syscall.ENOTEMPTY) || run.Receipt().Retired {
				t.Fatalf("original empty retirement path unavailable: %v", err)
			}
		})
	}
}

func TestRuntimeCPURecoveryImmutableSpecPolicyNotRewritten(t *testing.T) {
	for _, changeWeight := range []bool{false, true} {
		root, receipt, _ := runtimeCPURecoveryTestFixture(t)
		if changeWeight {
			receipt.Spec.Weight++
		} else {
			receipt.Spec.Limit.QuotaUS++
		}
		before := runtimeCPURecoverySnapshot(t, root.path)
		run, err := root.RecoverRun(receipt)
		if err == nil || run == nil {
			t.Fatalf("receipt-policy mismatch did not retain original custody: run=%v err=%v", run, err)
		}
		defer run.Close()
		if run.Receipt() != receipt {
			t.Fatal("recovery replaced supplied immutable policy with observed policy")
		}
		if after := runtimeCPURecoverySnapshot(t, root.path); !reflect.DeepEqual(before, after) {
			t.Fatal("recovery rewrote policy to match changed receipt")
		}
	}
}

func TestRuntimeCPURecoveryPartialOriginalCreationNeverPromoted(t *testing.T) {
	rootFD, path, id := runtimeCPUTestRoot(t)
	limit := RuntimeCPULimit{QuotaUS: 200000, PeriodUS: 100000}
	runtimeCPUTestWrite(t, path, "cpu.max", "200000 100000\n")
	original, err := runtimeCPUCreate(rootFD, path, id, limit, runtimeCPUTestSpec())
	if err == nil || original == nil {
		t.Fatalf("partial original fixture lost custody: run=%v err=%v", original, err)
	}
	receipt := original.Receipt()
	if receipt.Configured || receipt.BootID == "" || !receipt.Created || receipt.Child.Inode == 0 {
		t.Fatalf("partial original receipt incomplete: %+v", receipt)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	root := runtimeCPURecoveryTestRoot(t, receipt)
	before := runtimeCPURecoverySnapshot(t, path)
	run, err := root.RecoverRun(receipt)
	if err == nil || run == nil {
		t.Fatalf("partial readback failure lost custody: run=%v err=%v", run, err)
	}
	defer run.Close()
	if run.Receipt() != receipt || run.child == nil || !run.draining {
		t.Fatal("partial original was promoted or lost")
	}
	cmd := exec.Command("/must-not-execute")
	if err := run.Start(cmd); err == nil || cmd.Process != nil {
		t.Fatal("partial creation reached Start")
	}
	if err := run.Retire(); err == nil || run.Receipt().Retired {
		t.Fatal("partial creation implied emptiness/native absence")
	}
	if after := runtimeCPURecoverySnapshot(t, path); !reflect.DeepEqual(before, after) {
		t.Fatal("partial recovery wrote missing policy or removed original child")
	}
	child := filepath.Join(path, receipt.Spec.Name)
	runtimeCPUTestWrite(t, child, "cgroup.procs", "")
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\nfrozen 0\n")
	if err := run.Retire(); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("partial original empty retirement lost custody: %v", err)
	}
}

func TestRuntimeCPURecoveryPartialReceiptMatchingPolicyStillNotLaunchable(t *testing.T) {
	root, receipt, _ := runtimeCPURecoveryTestFixture(t)
	receipt.Configured = false
	run, err := root.RecoverRun(receipt)
	if err != nil || run == nil {
		t.Fatalf("matching partial receipt observation unavailable: run=%v err=%v", run, err)
	}
	defer run.Close()
	if run.Receipt() != receipt || !run.draining {
		t.Fatal("matching readback promoted partial receipt")
	}
	if _, err := run.Status(); err != nil {
		t.Fatalf("partial receipt could not observe original group: %v", err)
	}
	cmd := exec.Command("/must-not-execute")
	if err := run.Start(cmd); err == nil || cmd.Process != nil {
		t.Fatal("matching partial policy allowed Start")
	}
}

func TestRuntimeCPURecoveryCanonicalBootIdentity(t *testing.T) {
	valid := "01234567-89ab-cdef-0123-456789abcdef"
	if !runtimeCPUCanonicalBootID(valid) {
		t.Fatal("canonical boot UUID rejected")
	}
	for _, value := range []string{"", "00000000-0000-0000-0000-000000000000", strings.ToUpper(valid), valid + "\n", " " + valid, valid[:35], strings.ReplaceAll(valid, "-", "_"), "g" + valid[1:]} {
		if runtimeCPUCanonicalBootID(value) {
			t.Errorf("noncanonical boot identity accepted: %q", value)
		}
	}
}

func TestRuntimeCPURecoveryClosedRootFailsClosed(t *testing.T) {
	root, receipt, _ := runtimeCPURecoveryTestFixture(t)
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if run, err := root.RecoverRun(receipt); err == nil || run != nil {
		t.Fatalf("closed root acquired child custody: run=%v err=%v", run, err)
	}
}
