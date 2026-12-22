//go:build linux && runtime_cpu_cgroup_e2e

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Explicit operator gate. This runs real host processes, NOT native VMs or a
// pressure/fairness campaign. State is caller-owned and is retained on failure;
// testing.TempDir must not erase original custody when a test stops early.
func TestRuntimeCPUActualOriginalClaimRecovery(t *testing.T) {
	root := os.Getenv("CELLGLEN_RUNTIME_CPU_QUALIFICATION_ROOT")
	base := os.Getenv("CELLGLEN_RUNTIME_CPU_QUALIFICATION_STATE")
	if !filepath.IsAbs(root) || !filepath.IsAbs(base) || filepath.Clean(root) != root || filepath.Clean(base) != base {
		t.Fatal("explicit canonical operator root and private state directory required")
	}
	if err := existingPrivateDir(base); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(base, "pool")
	if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh pool required: %v", err)
	}
	cfg := NodeResourceConfig{StateDir: state, MemoryPolicy: Guaranteed, MemoryPoolBytes: 64 << 20, RuntimeCPU: &RuntimeCPUConfig{Root: root, QuotaUS: 100000, PeriodUS: 100000, Weight: 100}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var resources *NodeResources
	var command *exec.Cmd
	waited := false
	defer func() {
		if command != nil && command.Process != nil && !waited {
			_ = command.Wait()
		}
		if resources != nil {
			if err := resources.Close(); err != nil {
				t.Errorf("close original authority: %v", err)
			}
		}
	}()
	var err error
	resources, err = NewNodeResources(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const sid = "cpu-kernel-original"
	home := filepath.Join(base, "original-home")
	claim, err := resources.Acquire(ctx, sid, home, 1000, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err = claim.BeginNative(); err != nil {
		_ = claim.Finish(false, false)
		t.Fatal(err)
	}
	command = exec.CommandContext(ctx, "/usr/bin/sleep", "5")
	if err = claim.startNativeCommand(command); err != nil {
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	counters, err := readProcessCounters(uint32(command.Process.Pid))
	if err != nil {
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	identity := RunIdentity{PID: uint32(command.Process.Pid), StartTicks: counters.start, UID: uint32(os.Getuid())}
	if err = claim.Register(identity, "/usr/bin/sleep"); err != nil {
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	if err = claim.Finish(true, true); err != nil {
		t.Fatal(err)
	}
	resources.mu.Lock()
	original := resources.runtimeCPU.runs[sid].Receipt()
	resources.mu.Unlock()
	if !original.Configured || original.Child.Inode == 0 {
		t.Fatal("original configured receipt missing")
	}
	if err = resources.Close(); err != nil {
		t.Fatal(err)
	}
	resources = nil
	legacy := cfg
	legacy.RuntimeCPU = nil
	old, oldErr := NewNodeResources(legacy)
	if old != nil {
		_ = old.Close()
		t.Fatal("disabled reader opened CPU-aware state")
	}
	if oldErr == nil {
		t.Fatal("legacy policy did not refuse")
	}
	resources, err = NewNodeResources(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resources.mu.Lock()
	recovered := resources.runtimeCPU.runs[sid]
	resources.mu.Unlock()
	if recovered == nil || recovered.Receipt() != original {
		t.Fatal("reopen replaced original operation/group")
	}
	if _, err = resources.reader.(*linuxResourceReader).validateRuntimeCPU(identity, "/usr/bin/sleep", recovered); err != nil {
		t.Fatal(err)
	}
	// Even an erroneous absence hint cannot release a still-populated original
	// group. This is a negative ownership check, not a native absence attestation.
	if err = resources.ConfirmAbsent(sid, home); err == nil {
		t.Fatal("populated original group released")
	}
	status := resources.Status()
	if status.TrackedResidents != 1 || status.CommittedMemoryBytes != 1<<20 {
		t.Fatalf("failed retirement lost promise: %+v", status)
	}
	err = command.Wait()
	waited = true
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		s, err := recovered.Status()
		if err != nil {
			t.Fatal(err)
		}
		if !s.Populated && s.ProcessCount == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("original process exited but original group remains populated")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Wait reaped this exact helper birth, and independent group evidence is now
	// empty. There is no native VM in this functional gate.
	if err = resources.ConfirmAbsent(sid, home); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(filepath.Join(root, original.Spec.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired original child remains: %v", err)
	}
	status = resources.Status()
	if status.TrackedResidents != 0 || status.CommittedMemoryBytes != 0 || status.PendingMemoryBytes != 0 || status.ClaimedCPU != 0 {
		t.Fatalf("owned authority not zero: %+v", status)
	}
	if !recovered.Receipt().Retired {
		t.Fatal("original group retirement not established")
	}
	if err = resources.Close(); err != nil {
		t.Fatal(err)
	}
	resources = nil
	f, err := os.OpenFile(filepath.Join(base, "kernel-result.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	evidence := struct {
		Version                                                                               int
		Scope                                                                                 string
		Original                                                                              RuntimeCPUReceipt
		Retired                                                                               RuntimeCPUReceipt
		Process                                                                               RunIdentity
		OldReaderRefused, OriginalReopened, PopulatedReleaseRefused, HelperReaped, LedgerZero bool
	}{1, "functional-host-helper-no-vm-no-pressure", original, recovered.Receipt(), identity, true, true, true, true, true}
	if err = json.NewEncoder(f).Encode(evidence); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	t.Log("actual original group recovery, disabled-reader refusal and populated-to-empty retirement PASS; no VM/pressure qualification")
}

// External launchers (the Firecracker sudo helper) receive a placement instead
// of an exec.Cmd. The path must name exactly the original configured child, and
// a process clone3-placed there must pass the same membership proof.
func TestRuntimeCPUActualExternalPlacement(t *testing.T) {
	root := os.Getenv("CELLGLEN_RUNTIME_CPU_QUALIFICATION_ROOT")
	base := os.Getenv("CELLGLEN_RUNTIME_CPU_QUALIFICATION_STATE")
	if !filepath.IsAbs(root) || !filepath.IsAbs(base) || filepath.Clean(root) != root || filepath.Clean(base) != base {
		t.Fatal("explicit canonical operator root and private state directory required")
	}
	if err := existingPrivateDir(base); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(base, "placement-pool")
	if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh pool required: %v", err)
	}
	resources, err := NewNodeResources(NodeResourceConfig{StateDir: state, MemoryPolicy: Guaranteed, MemoryPoolBytes: 64 << 20, RuntimeCPU: &RuntimeCPUConfig{Root: root, QuotaUS: 100000, PeriodUS: 100000, Weight: 100}})
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()
	const sid = "cpu-external-placement"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	claim, err := resources.Acquire(ctx, sid, filepath.Join(base, "placement-home"), 1000, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err = claim.BeginNative(); err != nil {
		_ = claim.Finish(false, false)
		t.Fatal(err)
	}
	placement, err := claim.nativePlacement()
	if err != nil {
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	resources.mu.Lock()
	original := resources.runtimeCPU.runs[sid].Receipt()
	resources.mu.Unlock()
	if placement.Name != original.Spec.Name {
		_ = claim.Finish(true, false)
		t.Fatalf("placement %+v does not name original child %+v", placement, original)
	}
	if _, err = claim.nativePlacement(); err == nil {
		_ = claim.Finish(true, false)
		t.Fatal("second placement admitted after the single start attempt")
	}
	childPath := filepath.Join(root, placement.Name)
	fd, err := syscall.Open(childPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	command := exec.Command("/usr/bin/sleep", "5")
	command.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	err = command.Start()
	syscall.Close(fd)
	if err != nil {
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	defer command.Wait()
	counters, err := readProcessCounters(uint32(command.Process.Pid))
	if err != nil {
		_ = command.Process.Kill()
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	if err = claim.Register(RunIdentity{PID: uint32(command.Process.Pid), StartTicks: counters.start, UID: uint32(os.Getuid())}, "/usr/bin/sleep"); err != nil {
		_ = command.Process.Kill()
		_ = claim.Finish(true, false)
		t.Fatal(err)
	}
	if err = claim.Finish(true, true); err != nil {
		t.Fatal(err)
	}
	_ = command.Process.Kill()
	_ = command.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for resources.ConfirmAbsent(sid, filepath.Join(base, "placement-home")) != nil {
		if time.Now().After(deadline) {
			t.Fatal("externally placed original group did not retire after process exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err = os.Lstat(childPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired placement child remains: %v", err)
	}
}
