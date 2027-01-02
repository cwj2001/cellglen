// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

var errFreezeLockHeld = errors.New("freeze lock is held by another operation")

type cgroupKind string

const (
	cgroupUser cgroupKind = "user"
	cgroupPTY  cgroupKind = "pty"

	minWorkloadPIDs = 32
	maxWorkloadPIDs = 1 << 20
)

type FreezeResult struct {
	Mode         string `json:"mode"`
	Visited      int    `json:"visited"`
	Allowlisted  int    `json:"allowlisted"`
	Truncated    bool   `json:"truncated"`
	PreFrozen    int    `json:"preFrozen"`
	Requested    int    `json:"requested"`
	Frozen       int    `json:"frozen"`
	NotFrozen    int    `json:"notFrozen"`
	Failed       int    `json:"failed"`
	Vanished     int    `json:"vanished"`
	Unobservable int    `json:"unobservable"`
	SweepMs      int64  `json:"sweepMs"`
	WaitMs       int64  `json:"waitMs"`
}

type cgroupManager struct {
	root         string
	kernelDir    string
	readPIDLimit func(string) ([]byte, error)
	protected    atomic.Bool
	mu           sync.Mutex // TryLock enforces 503 on concurrent freeze/unfreeze
	frozenDirs   map[string]struct{}
}

func newCgroupManager(root string) *cgroupManager {
	clean := ""
	if root != "" {
		clean = filepath.Clean(root)
	}
	return &cgroupManager{
		root:         clean,
		kernelDir:    "/proc/sys/kernel",
		readPIDLimit: os.ReadFile,
		frozenDirs:   make(map[string]struct{}),
	}
}

func (c *cgroupManager) legacyDirs() []string {
	if c.root == "" {
		return nil
	}
	return []string{
		filepath.Join(c.root, string(cgroupUser)),
		filepath.Join(c.root, string(cgroupPTY)),
	}
}

func (c *cgroupManager) ensureLegacyDirs() error {
	if c.root == "" {
		return errors.New("cgroup root not configured")
	}
	for _, dir := range c.legacyDirs() {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// ConfigureWorkloadCgroupProtection configures the guest's cgroup v2 root
// before PID 1 serves requests. envd itself stays in the root cgroup.
func (s *Server) ConfigureWorkloadCgroupProtection() error {
	c := s.cgroups
	var fs unix.Statfs_t
	if unix.Statfs(c.root, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil
	}
	if err := c.configureWorkloadLimits(c.kernelDir); err != nil {
		return err
	}
	c.protected.Store(true)
	return nil
}

func (c *cgroupManager) configureWorkloadLimits(kernelDir string) error {
	if err := c.ensureLegacyDirs(); err != nil {
		return err
	}
	// Enabling a controller omitted by a minimal kernel can fail with EINVAL.
	available, err := os.ReadFile(filepath.Join(c.root, "cgroup.controllers"))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return nil
	}
	if err != nil {
		return err
	}
	control := filepath.Join(c.root, "cgroup.subtree_control")
	enable := func(controller string) (bool, error) {
		err := os.WriteFile(control, []byte(controller), 0o644)
		if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EROFS) {
			return false, nil
		}
		return err == nil, err
	}
	// Kernels without CONFIG_FAIR_GROUP_SCHED can enable cpu but omit cpu.weight.
	set := func(kind cgroupKind, file string, value int) error {
		err := writeWorkloadControl(filepath.Join(c.root, string(kind), file), strconv.Itoa(value))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) ||
			errors.Is(err, unix.EROFS) || errors.Is(err, unix.EOPNOTSUPP) {
			return nil
		}
		return err
	}
	var pids, cpu bool
	var pidsErr, cpuErr error
	for name := range strings.FieldsSeq(string(available)) {
		switch name {
		case "pids":
			pids, pidsErr = enable("+pids")
		case "cpu":
			cpu, cpuErr = enable("+cpu")
		}
	}
	if pids {
		if avail := c.workloadPIDBudget(kernelDir); avail >= minWorkloadPIDs {
			userMax, ptyMax := splitWorkloadPIDBudget(avail)
			pidsErr = errors.Join(set(cgroupUser, "pids.max", userMax), set(cgroupPTY, "pids.max", ptyMax))
		}
	}
	if cpu {
		cpuErr = errors.Join(set(cgroupUser, "cpu.weight", 20), set(cgroupPTY, "cpu.weight", 20))
	}
	return errors.Join(pidsErr, cpuErr)
}

// ValidateWorkloadPidsMax accepts the automatic budget or a bounded positive cap.
func ValidateWorkloadPidsMax(limit int) error {
	if limit != 0 && (limit < minWorkloadPIDs || limit > maxWorkloadPIDs) {
		return errors.New("workloadPidsMax must be 0 or between 32 and 1048576")
	}
	return nil
}

// applyWorkloadPIDLimit caps the existing automatic budget in both workload
// groups without relaxing the protected process placement established at boot.
func (c *cgroupManager) applyWorkloadPIDLimit(requested int) error {
	if !c.protected.Load() {
		return errors.New("workload cgroup root is not protected")
	}
	available, err := os.ReadFile(filepath.Join(c.root, "cgroup.controllers"))
	if err != nil {
		return err
	}
	pidsAvailable := false
	for name := range strings.FieldsSeq(string(available)) {
		if name == "pids" {
			pidsAvailable = true
			break
		}
	}
	if !pidsAvailable {
		return errors.New("workload pids controller is unavailable")
	}

	avail := min(c.workloadPIDBudget(c.kernelDir), requested)
	if avail < minWorkloadPIDs {
		return errors.New("available workload PID budget is below 32")
	}
	userMax, ptyMax := splitWorkloadPIDBudget(avail)
	limits := [...]struct{ path, value string }{
		{filepath.Join(c.root, string(cgroupUser), "pids.max"), strconv.Itoa(userMax)},
		{filepath.Join(c.root, string(cgroupPTY), "pids.max"), strconv.Itoa(ptyMax)},
	}
	for _, limit := range limits {
		if err := writeWorkloadControl(limit.path, limit.value); err != nil {
			return err
		}
	}
	for _, limit := range limits {
		raw, err := c.readPIDLimit(limit.path)
		if err != nil {
			return err
		}
		if string(bytes.TrimSpace(raw)) != limit.value {
			return fmt.Errorf("%s: PID limit readback mismatch", limit.path)
		}
	}
	return nil
}

func writeWorkloadControl(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func splitWorkloadPIDBudget(avail int) (user, pty int) {
	user = (avail * 2) / 3
	return user, avail - user
}

func (c *cgroupManager) workloadPIDBudget(kernelDir string) int {
	// The cgroup v2 root lacks pids.current. Count only its own live tasks.
	threads, err := os.ReadFile(filepath.Join(c.root, "cgroup.threads"))
	if err != nil {
		return 0
	}
	rootTasks := 0
	for line := range bytes.Lines(threads) {
		if len(bytes.TrimSpace(line)) != 0 {
			rootTasks++
		}
	}
	if rootTasks == 0 {
		return 0
	}

	sysMax := 0
	for _, name := range []string{"threads-max", "pid_max"} {
		raw, err := os.ReadFile(filepath.Join(kernelDir, name))
		if err != nil {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil {
			continue
		}
		if name == "pid_max" {
			// Linux restarts allocation at RESERVED_PIDS after PID wraparound.
			const reservedPIDs = 300
			if n <= reservedPIDs {
				return 0
			}
			n -= reservedPIDs
		}
		if n > 0 && (sysMax == 0 || n < sysMax) {
			sysMax = n
		}
	}
	if sysMax == 0 {
		sysMax = 4096
	}
	reserve := min(256, max(64, sysMax/4))
	return sysMax - reserve - rootTasks
}

// Only unprotected hosts may start without atomic CLONE_INTO_CGROUP placement.
func (c *cgroupManager) openCgroupFD(kind cgroupKind) (int, string, func(), error) {
	protected := c.protected.Load()
	unavailable := func(err error) (int, string, func(), error) {
		if !protected {
			err = nil
		}
		return -1, "", func() {}, err
	}
	if c.root == "" {
		return unavailable(errors.New("cgroup root not configured"))
	}
	dir := filepath.Join(c.root, string(kind))
	// A recreated cgroup would lack the limits installed at boot.
	if !protected {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return unavailable(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.procs")); err != nil {
		return unavailable(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return unavailable(err)
	}
	return fd, dir, func() { _ = unix.Close(fd) }, nil
}

func readCgroupFrozenState(dir string) (frozen bool, exists bool, err error) {
	f, err := os.Open(filepath.Join(dir, "cgroup.events"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, false, nil
		}
		return false, true, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[0] == "frozen" {
			return fields[1] == "1", true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, true, err
	}
	return false, true, errors.New("cgroup.events missing frozen state")
}

func writeCgroupFreeze(dir string, value string) error {
	return os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte(value), 0o644)
}

func (c *cgroupManager) selfAncestors() map[string]struct{} {
	out := map[string]struct{}{}
	if c.root == "" {
		return out
	}
	out[c.root] = struct{}{}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		if rel == "" || rel == "/" {
			break
		}
		cur := filepath.Join(c.root, rel)
		for strings.HasPrefix(cur, c.root) {
			out[cur] = struct{}{}
			if cur == c.root {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	return out
}

func (c *cgroupManager) Freeze(ctx context.Context, mode string, maxCgroups int, maxWait time.Duration) (FreezeResult, error) {
	if !c.mu.TryLock() {
		return FreezeResult{}, errFreezeLockHeld
	}
	defer c.mu.Unlock()

	if mode == "" {
		mode = "legacy"
	}
	res := FreezeResult{Mode: mode}
	if c.root == "" {
		res.Requested = 2
		res.Unobservable = 2
		return res, nil
	}

	sweepStart := time.Now()
	var targets []string
	var isStatic bool
	if mode == "hierarchy" {
		if maxCgroups <= 0 {
			maxCgroups = 1024
		}
		ancestors := c.selfAncestors()
		_ = filepath.WalkDir(c.root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			clean := filepath.Clean(p)
			if clean == c.root {
				return nil
			}
			if res.Visited >= maxCgroups {
				res.Truncated = true
				return filepath.SkipAll
			}
			res.Visited++
			if _, skip := ancestors[clean]; skip {
				res.Allowlisted++
				return nil
			}
			targets = append(targets, clean)
			return filepath.SkipDir // freezing a parent freezes its subtree
		})
	} else {
		isStatic = true
		if !c.protected.Load() {
			_ = c.ensureLegacyDirs()
		}
		targets = c.legacyDirs()
	}

	type pendingTarget struct {
		dir string
	}
	var pending []pendingTarget

	for _, dir := range targets {
		if !isStatic {
			// In hierarchy mode, preserve customer-pre-frozen cgroups untouched.
			if _, owned := c.frozenDirs[dir]; !owned {
				if frozen, exists, err := readCgroupFrozenState(dir); err == nil && exists && frozen {
					res.PreFrozen++
					continue
				}
			}
		}
		if err := writeCgroupFreeze(dir, "1"); err != nil {
			if !isStatic && errors.Is(err, os.ErrNotExist) {
				res.Vanished++
			} else {
				res.Failed++
			}
			continue
		}
		res.Requested++
		c.frozenDirs[dir] = struct{}{}
		pending = append(pending, pendingTarget{dir: dir})
	}
	res.SweepMs = time.Since(sweepStart).Milliseconds()

	if maxWait <= 0 || len(pending) == 0 {
		return res, nil
	}

	waitStart := time.Now()
	deadline := waitStart.Add(maxWait)
	remaining := pending

	for len(remaining) > 0 {
		var next []pendingTarget
		for _, t := range remaining {
			frozen, exists, err := readCgroupFrozenState(t.dir)
			if err != nil {
				res.Failed++
				continue
			}
			if !exists {
				if isStatic {
					res.Failed++
				} else {
					res.Vanished++
				}
				continue
			}
			if frozen {
				res.Frozen++
				continue
			}
			next = append(next, t)
		}
		remaining = next
		if len(remaining) == 0 || !time.Now().Before(deadline) {
			break
		}
		sleepDur := 5 * time.Millisecond
		if rem := time.Until(deadline); rem < sleepDur {
			sleepDur = rem
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			res.NotFrozen += len(remaining)
			res.WaitMs = time.Since(waitStart).Milliseconds()
			return res, nil
		case <-timer.C:
		}
	}
	res.NotFrozen += len(remaining)
	res.WaitMs = time.Since(waitStart).Milliseconds()
	return res, nil
}

func (c *cgroupManager) Unfreeze(ctx context.Context) error {
	if !c.mu.TryLock() {
		return errFreezeLockHeld
	}
	defer c.mu.Unlock()
	if c.root == "" {
		return nil
	}
	seen := make(map[string]struct{})
	for _, dir := range c.legacyDirs() {
		seen[dir] = struct{}{}
	}
	for dir := range c.frozenDirs {
		seen[dir] = struct{}{}
	}
	var firstErr error
	for dir := range seen {
		if err := writeCgroupFreeze(dir, "0"); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			delete(c.frozenDirs, dir)
		}
	}
	return firstErr
}
