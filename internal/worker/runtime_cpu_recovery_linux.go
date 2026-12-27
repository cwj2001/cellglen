//go:build linux

package worker

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// RecoverRun reopens ONLY the original child from an authenticated persisted
// receipt held by the same resource database/lock authority that accepted its
// creation. This module cannot authenticate that authority: callers MUST NOT
// synthesize receipts from paths, names, observed inode numbers or foreign data.
// Boot-local inode numbers alone are not ownership evidence.
//
// Recovery never creates, configures, repairs, removes or launches anything.
// A configured child must already be at its original steady weight.
// Once original child custody is established, readback failure returns that
// non-nil custody WITH the error, permanently fenced against Start. The caller
// must retain it for observation/empty retirement and settle original native
// births independently; recovery (including Configured=false) proves no native
// absence. A partial receipt is never promoted to Configured or launchable.
func (r *RuntimeCPURoot) RecoverRun(receipt RuntimeCPUReceipt) (*RuntimeCPURun, error) {
	return r.recoverRun(receipt, false)
}

// recoverRun is read-only even when the resource authority has authenticated
// the original startup phase and can accept the unsettled weight.
func (r *RuntimeCPURoot) recoverRun(receipt RuntimeCPUReceipt, allowStartupWeight bool) (*RuntimeCPURun, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == nil {
		return nil, errors.New("runtime CPU root closed")
	}
	bootID, err := runtimeCPUReadBootID()
	if err != nil {
		return nil, err
	}
	if !runtimeCPUCanonicalBootID(receipt.BootID) || receipt.BootID != bootID || r.bootID != bootID {
		return nil, errors.New("original runtime CPU boot identity changed or unavailable")
	}
	if receipt.RootPath != r.path || receipt.Root != r.id || receipt.Root.Inode == 0 || receipt.Child.Inode == 0 {
		return nil, errors.New("original runtime CPU root or child identity unavailable or foreign")
	}
	if !receipt.Created || receipt.Retired {
		return nil, errors.New("runtime CPU recovery requires an original created, nonretired receipt")
	}
	if receipt.ParentLimit != r.limit {
		return nil, errors.New("original runtime CPU parent capacity differs from opened root")
	}
	if err := runtimeCPUValidateSpec(receipt.Spec, receipt.ParentLimit); err != nil {
		return nil, fmt.Errorf("invalid original runtime CPU receipt: %w", err)
	}
	if err := runtimeCPUVerifyRoot(r.dir, r.path, r.id); err != nil {
		return nil, err
	}
	value, err := runtimeCPUReadAt(r.dir, "cpu.max")
	if err != nil {
		return nil, err
	}
	limit, err := runtimeCPUParseLimit(value)
	if err != nil || limit != receipt.ParentLimit {
		return nil, errors.New("original runtime CPU parent capacity changed")
	}
	fd, err := unix.FcntlInt(r.dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	run := &RuntimeCPURun{root: os.NewFile(uintptr(fd), r.path), receipt: receipt, draining: !receipt.Configured}
	if err := run.retainOriginalChild(); err != nil {
		run.Close()
		return nil, err
	}
	// Do not discard the now-proven original child even if any subsequent
	// identity or configuration observation fails. Retire does not require
	// successful policy readback, only original identities and emptiness.
	kind, err := runtimeCPUReadAt(run.child, "cgroup.type")
	if err != nil || strings.TrimSpace(kind) != "domain" {
		run.draining = true
		return run, fmt.Errorf("original runtime CPU child domain readback failed: %v", err)
	}
	weight, err := run.readConfigurationWeight()
	if err != nil {
		run.draining = true
		return run, err
	}
	if weight != receipt.Spec.Weight {
		if !allowStartupWeight || !receipt.Configured || receipt.Spec.StartupWeight <= receipt.Spec.Weight || weight != receipt.Spec.StartupWeight {
			run.draining = true
			return run, errRuntimeCPUWeightMismatch
		}
		run.startupBoosted = true
	}
	return run, nil
}

// The kernel boot UUID is deliberately not inferred from uptime, a process ID,
// a persisted value, or an injected caller value. Missing/malformed data fails
// closed; canonical receipts use exactly the lowercase UUID without a newline.
func runtimeCPUReadBootID() (string, error) {
	fd, err := unix.Open("/proc/sys/kernel/random/boot_id", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("read runtime CPU host boot identity: %w", err)
	}
	file := os.NewFile(uintptr(fd), "boot_id")
	defer file.Close()
	value, err := runtimeCPUReadBounded(file, 37)
	if err != nil {
		return "", err
	}
	value = strings.TrimSuffix(value, "\n")
	if !runtimeCPUCanonicalBootID(value) {
		return "", errors.New("invalid runtime CPU host boot identity")
	}
	return value, nil
}
