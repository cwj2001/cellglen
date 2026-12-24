// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	defaultWorkspaceFullCopyBytes = 256 << 20
	checkpointFreeSpaceHeadroom   = 64 << 20
	checkpointModeReflink         = "reflink"
	checkpointModeFullCopy        = "full_copy"
)

var errCheckpointCopyBudget = errors.New("workspace checkpoint full-copy byte budget exceeded")

type checkpointCopyUsage struct {
	CopyMode        string `json:"copyMode"`
	ApproxBytesUsed int64  `json:"approxBytesUsed"`
}

// The HTTP roots share a pool. Serialize checkpoint mutations across those
// roots so an existing snapshot can't be removed while another copy counts it.
// File copying within an operation still runs in parallel.
type checkpointCopyPool struct {
	mu    sync.Mutex
	base  string
	limit int64
}

type checkpointCopyOperation struct {
	pool                  *checkpointCopyPool
	state, spill, staging string
	mounts                []string
	baseline              sync.Once
	baselineErr           error
	remaining             atomic.Int64
	fullCopy              atomic.Bool
	bytesWritten          atomic.Int64
}

func (op *checkpointCopyOperation) reserve(n int64) error {
	op.baseline.Do(func() {
		var remaining int64
		remaining, op.baselineErr = op.pool.available(op.state, op.spill, op.staging, op.mounts)
		if op.baselineErr != nil {
			return
		}
		free, err := checkpointFreeBytes(op.staging)
		op.baselineErr = err
		op.remaining.Store(min(remaining, free))
	})
	if op.baselineErr != nil {
		return op.baselineErr
	}
	for {
		available := op.remaining.Load()
		if n > available {
			return errCheckpointCopyBudget
		}
		if op.remaining.CompareAndSwap(available, available-n) {
			return nil
		}
	}
}

func (op *checkpointCopyOperation) usage() checkpointCopyUsage {
	if op.fullCopy.Load() {
		return checkpointCopyUsage{checkpointModeFullCopy, op.bytesWritten.Load()}
	}
	return checkpointCopyUsage{CopyMode: checkpointModeReflink}
}

// Reserve the file's current size before writing a fallback, and charge any
// concurrent growth before it is allowed onto disk. Unused bytes (for example
// after source truncation) are returned when the write finishes.
type checkpointCopyWriter struct {
	file     *os.File
	op       *checkpointCopyOperation
	reserved int64
}

func (w *checkpointCopyWriter) Write(buf []byte) (int, error) {
	if extra := int64(len(buf)) - w.reserved; extra > 0 {
		if err := w.op.reserve(extra); err != nil {
			return 0, err
		}
		w.reserved += extra
	}
	// The filesystem may have consumed more blocks than the logical byte
	// reservation (for example, many tiny files or concurrent workspace I/O).
	free, err := checkpointFreeBytes(w.op.staging)
	if err != nil {
		return 0, err
	}
	if int64(len(buf)) > free {
		return 0, errCheckpointCopyBudget
	}
	n, err := w.file.Write(buf)
	w.reserved -= int64(n)
	w.op.bytesWritten.Add(int64(n))
	return n, err
}

func (p *checkpointCopyPool) available(state, spill, staging string, mounts []string) (int64, error) {
	remaining := p.limit
	charge := func(dir string) error {
		if err := requireCheckpointDir(dir, 0o022); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			if !e.IsDir() || path == staging {
				continue
			}
			if e.Name() == "snapshots" {
				if err := requireCheckpointDir(path, 0o077); err != nil {
					return err
				}
				snapshots, err := os.ReadDir(path)
				if err != nil {
					return err
				}
				for _, saved := range snapshots {
					if saved.IsDir() && checkpointName.MatchString(saved.Name()) {
						snapshot := filepath.Join(path, saved.Name())
						if err := rejectCheckpointMounts(mounts, snapshot, true); err != nil {
							return err
						}
						usage, err := readCheckpointUsage(snapshot)
						if err != nil {
							return err
						}
						remaining -= min(remaining, usage.ApproxBytesUsed)
					}
				}
			} else if strings.HasPrefix(e.Name(), ".tmp-") || strings.HasPrefix(e.Name(), ".backup-") {
				// Charge abandoned staging or backup files conservatively.
				if err := rejectCheckpointMounts(mounts, path, true); err != nil {
					return err
				}
				size, err := checkpointTreeBytes(path)
				if err != nil {
					return err
				}
				remaining -= min(remaining, size)
			}
		}
		return nil
	}
	if err := charge(state); err != nil {
		return 0, err
	}
	if spill != state {
		if err := charge(spill); err != nil {
			return 0, err
		}
	}
	if p.base == "" {
		return remaining, nil
	}
	if baseState := defaultCheckpointState(p.base); baseState != state {
		if err := charge(baseState); err != nil {
			return 0, err
		}
	}
	// Discover persisted descendant checkpoints even if no request has opened
	// their root since envd restarted. Never recurse into checkpoint data.
	err := walkCheckpointStates(p.base, mounts, func(path string) error {
		if path == state {
			return nil
		}
		return charge(path)
	})
	return remaining, err
}

func isCheckpointStateName(name string) bool {
	return strings.HasPrefix(name, ".") && strings.HasSuffix(name, "-checkpoints")
}

func isCheckpointState(path string) bool {
	return requireCheckpointDir(path, 0o022) == nil &&
		requireCheckpointDir(filepath.Join(path, "snapshots"), 0o077) == nil
}

func walkCheckpointStates(root string, mounts []string, visit func(string) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == root {
			return err
		}
		if slices.Contains(mounts, path) {
			return filepath.SkipDir
		}
		if isCheckpointStateName(d.Name()) && isCheckpointState(path) {
			if err := visit(path); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		return nil
	})
}

func checkpointTreeBytes(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > int64(^uint64(0)>>1)-total {
			return errCheckpointCopyBudget
		}
		total += info.Size()
		return nil
	})
	return total, err
}

func readCheckpointUsage(dir string) (checkpointCopyUsage, error) {
	usage, found, err := checkpointUsageXattr(dir)
	if err != nil || found {
		return usage, err
	}
	// v0.7.1 didn't record how files were copied. Charge their logical size
	// as a full copy rather than assume they used no quota.
	size, err := checkpointTreeBytes(dir)
	return checkpointCopyUsage{CopyMode: checkpointModeFullCopy, ApproxBytesUsed: size}, err
}
