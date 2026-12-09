// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var errFreezeLockHeld = errors.New("freeze lock is held by another operation")

type cgroupKind string

const (
	cgroupUser cgroupKind = "user"
	cgroupPTY  cgroupKind = "pty"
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
	root       string
	mu         sync.Mutex // TryLock enforces 503 on concurrent freeze/unfreeze
	frozenDirs map[string]struct{}
}

func newCgroupManager(root string) *cgroupManager {
	clean := ""
	if root != "" {
		clean = filepath.Clean(root)
	}
	return &cgroupManager{
		root:       clean,
		frozenDirs: make(map[string]struct{}),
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

// openCgroupFD opens the target cgroup directory for atomic CLONE_INTO_CGROUP placement.
// Returns fd=-1 if cgroup v2 placement is unavailable (e.g. non-root test host).
func (c *cgroupManager) openCgroupFD(kind cgroupKind) (int, string, func()) {
	if c.root == "" {
		return -1, "", func() {}
	}
	dir := filepath.Join(c.root, string(kind))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return -1, "", func() {}
	}
	// Verify cgroup.procs exists so we only attempt CLONE_INTO_CGROUP on real cgroup v2.
	if _, err := os.Stat(filepath.Join(dir, "cgroup.procs")); err != nil {
		return -1, "", func() {}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, dir, func() {}
	}
	return fd, dir, func() { _ = unix.Close(fd) }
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
		_ = c.ensureLegacyDirs()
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
