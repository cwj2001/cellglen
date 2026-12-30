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
	r.mu.RLock()
	defer r.mu.RUnlock()
	run, err := r.openOriginalChild(receipt)
	if err != nil {
		return nil, err
	}
	// Retain the original child even when public recovery cannot prove its
	// controls. Retire still supports identity-only custody of partial creates.
	if err := run.verifyChildDomain(); err != nil {
		run.draining = true
		return run, err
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

// openOriginalForRetirement is read-only and never returns launchable custody.
// Unlike public recovery, it ignores weight but requires the hard ceiling.
func (r *RuntimeCPURoot) openOriginalForRetirement(receipt RuntimeCPUReceipt) (*RuntimeCPURun, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	run, err := r.openOriginalChild(receipt)
	if err != nil {
		return nil, err
	}
	run.draining = true
	if err := run.verifyRetirementCustody(); err != nil {
		run.Close()
		return nil, err
	}
	return run, nil
}

// A verified root plus a missing name proves an interrupted unlink only
// when it does not contradict a retained descriptor. A renamed directory
// still has links, even if it happens to be empty at this instant.
func (r *RuntimeCPURun) verifyRetirementUnlinked() error {
	if r == nil {
		return nil // No surviving descriptor after a process restart.
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.child == nil {
		return errors.New("missing original runtime CPU retirement descriptor")
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(r.child.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != r.receipt.Child.Device ||
		st.Ino != r.receipt.Child.Inode || st.Nlink != 0 {
		return errors.New("runtime CPU child path identity changed during retirement")
	}
	// An unlinked cgroup cannot host processes; cgroupfs removes its
	// controls along with the directory. Reject any contrary observation.
	if _, err := r.retirementEmpty(); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENODEV) {
		return err
	}
	return nil
}

type singleSIDCustodyError struct{ error }

func (e *singleSIDCustodyError) Unwrap() error            { return e.error }
func (*singleSIDCustodyError) IndeterminateCustody() bool { return true }

// proveIntentAbsent never opens or adopts a directory for an uncreated intent.
func (r *RuntimeCPURoot) proveIntentAbsent(receipt RuntimeCPUReceipt) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if receipt.Created || receipt.Configured || receipt.Retired || receipt.Child != (RuntimeCPUDirectoryIdentity{}) {
		return errors.New("runtime CPU intent absence requires an uncreated receipt")
	}
	if err := r.verifyOriginalReceiptRoot(receipt); err != nil {
		return err
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(int(r.dir.Fd()), receipt.Spec.Name, &st, unix.AT_SYMLINK_NOFOLLOW); err {
	case unix.ENOENT:
		return nil
	case nil:
		conflict := fmt.Errorf("uncreated runtime CPU intent path already exists: %w", unix.EEXIST)
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return &singleSIDCustodyError{conflict}
		}
		return conflict
	default:
		return fmt.Errorf("check original runtime CPU intent path: %w", err)
	}
}

// Called with the root lock held.
func (r *RuntimeCPURoot) openOriginalChild(receipt RuntimeCPUReceipt) (*RuntimeCPURun, error) {
	if !receipt.Created || receipt.Retired {
		return nil, errors.New("runtime CPU recovery requires an original created, nonretired receipt")
	}
	if receipt.Child.Inode == 0 {
		return nil, errors.New("original runtime CPU child identity unavailable")
	}
	if err := r.verifyOriginalReceiptRoot(receipt); err != nil {
		return nil, err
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
	return run, nil
}

// Called with the root lock held. Authenticates the original receipt against
// the pinned root and its current path and hard ceiling.
func (r *RuntimeCPURoot) verifyOriginalReceiptRoot(receipt RuntimeCPUReceipt) error {
	if r.dir == nil {
		return errors.New("runtime CPU root closed")
	}
	bootID, err := runtimeCPUReadBootID()
	if err != nil {
		return err
	}
	if receipt.BootID != bootID || r.bootID != bootID {
		return errors.New("original runtime CPU boot identity changed or unavailable")
	}
	if receipt.RootPath != r.path || receipt.Root != r.id || receipt.Root.Inode == 0 {
		return errors.New("original runtime CPU root identity unavailable or foreign")
	}
	if receipt.ParentLimit != r.limit {
		return errors.New("original runtime CPU parent capacity differs from opened root")
	}
	if err := runtimeCPUValidateSpec(receipt.Spec, receipt.ParentLimit); err != nil {
		return fmt.Errorf("invalid original runtime CPU receipt: %w", err)
	}
	if err := runtimeCPUVerifyRoot(r.dir, r.path, r.id); err != nil {
		return err
	}
	value, err := runtimeCPUReadAt(r.dir, "cpu.max")
	if err != nil {
		return err
	}
	limit, err := runtimeCPUParseLimit(value)
	if err != nil || limit != receipt.ParentLimit {
		return errors.New("original runtime CPU parent capacity changed")
	}
	return nil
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
