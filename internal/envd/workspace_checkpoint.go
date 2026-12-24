// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
)

const (
	defaultWorkspaceCheckpointRoot = "/workspace"
	maxWorkspaceCheckpointers      = 16
)

var (
	ErrInvalidCheckpointName   = errors.New("invalid workspace checkpoint name")
	ErrCheckpointNotFound      = errors.New("workspace checkpoint not found")
	ErrCheckpointSymlinkEscape = errors.New("symlink escapes workspace")
	errCheckpointMountBoundary = errors.New("workspace checkpoint crosses a mount boundary")
	errInvalidCheckpointRoot   = errors.New("invalid workspace checkpoint root")
	errCheckpointRootLimit     = errors.New("too many workspace checkpoint roots")
	checkpointName             = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	checkpointSameDevice       = sameDevice
	checkpointRename           = os.Rename
)

type WorkspaceCheckpointConfig struct {
	Root             string // Defaults to /workspace.
	StateDir         string // Defaults to .<root>-checkpoints beside Root.
	MaxSnapshots     int    // Defaults to 8.
	MaxFullCopyBytes int64  // Defaults to 256 MiB.
}

type WorkspaceCheckpoint struct {
	Name            string    `json:"name"`
	CreatedAt       time.Time `json:"createdAt"`
	CopyMode        string    `json:"copyMode"`
	ApproxBytesUsed int64     `json:"approxBytesUsed"`
}

type WorkspaceCheckpointer struct {
	root, stateDir, snapshots string
	max                       int
	pool                      *checkpointCopyPool
}

func checkpointDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func checkpointContains(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}

func defaultCheckpointState(root string) string {
	return filepath.Join(filepath.Dir(root), "."+filepath.Base(root)+"-checkpoints")
}

func checkpointSpillDir(root string) string {
	return defaultCheckpointState(root) + "-restore"
}

func rejectCheckpointMounts(mounts []string, root string, includeRoot bool) error {
	prefix := strings.TrimSuffix(root, "/") + "/"
	for _, mount := range mounts {
		if includeRoot && mount == root || mount != root && strings.HasPrefix(mount, prefix) {
			return errCheckpointMountBoundary
		}
	}
	return nil
}

func NewWorkspaceCheckpointer(cfg WorkspaceCheckpointConfig) (*WorkspaceCheckpointer, error) {
	root, err := checkpointDir(cmp.Or(cfg.Root, defaultWorkspaceCheckpointRoot))
	if err != nil {
		return nil, err
	}
	cfg.Root = root
	return newWorkspaceCheckpointer(cfg, nil)
}

// Use the already authorized, canonical root without following a replacement link.
func newWorkspaceCheckpointer(cfg WorkspaceCheckpointConfig, pool *checkpointCopyPool) (*WorkspaceCheckpointer, error) {
	root := cfg.Root
	if pool == nil {
		limit := cfg.MaxFullCopyBytes
		if limit <= 0 {
			limit = defaultWorkspaceFullCopyBytes
		}
		pool = &checkpointCopyPool{limit: limit}
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if info, err := os.Lstat(root); err != nil || !info.IsDir() {
		return nil, &os.PathError{Op: "open workspace directory", Path: root, Err: cmp.Or(err, fs.ErrInvalid)}
	}
	defaultState := cfg.StateDir == ""
	if defaultState {
		cfg.StateDir = defaultCheckpointState(root)
	}
	if err := os.MkdirAll(filepath.Clean(cfg.StateDir), 0o700); err != nil {
		return nil, err
	}
	state, err := checkpointDir(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if defaultState && state != cfg.StateDir {
		return nil, ErrCheckpointSymlinkEscape
	}
	if checkpointContains(state, root) {
		return nil, errors.New("checkpoint state directory must not contain the workspace")
	}
	if cfg.MaxSnapshots <= 0 {
		cfg.MaxSnapshots = 8
	}
	c := &WorkspaceCheckpointer{
		root: root, stateDir: state, snapshots: filepath.Join(state, "snapshots"), max: cfg.MaxSnapshots, pool: pool,
	}
	mounts, err := checkpointMounts()
	if err != nil {
		return nil, err
	}
	if err := rejectCheckpointMounts(mounts, state, false); err != nil {
		return nil, err
	}
	if pool.base != "" {
		for _, mount := range mounts {
			if mount != pool.base && checkpointContains(pool.base, mount) && checkpointContains(mount, root) {
				return nil, errCheckpointMountBoundary
			}
		}
	}
	if err := requireCheckpointDir(state, 0o022); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(state)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name() == "snapshots" && !e.IsDir() {
			return nil, errors.New("snapshots must be a directory")
		}
		if e.IsDir() && strings.HasPrefix(e.Name(), ".tmp-") {
			if err := removeCheckpointTree(filepath.Join(state, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	if err := os.MkdirAll(c.snapshots, 0o700); err != nil {
		return nil, err
	}
	if err := requireCheckpointDir(c.snapshots, 0o077); err != nil {
		return nil, err
	}
	return c, nil
}

// Split the sorted walk across directories to limit contention on each parent.
func checkpointFiles(paths []string, fn func(string) error) error {
	var group errgroup.Group
	for batch := range slices.Chunk(paths, len(paths)/16+1) {
		group.Go(func() error {
			for _, path := range batch {
				if err := fn(path); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return group.Wait()
}

func removeCheckpointTree(path string) error {
	if err := os.Remove(path); err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var files []string
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, p)
		} else if os.Geteuid() != 0 {
			return os.Chmod(p, 0o700) // allow removal of read-only contents
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := checkpointFiles(files, os.Remove); err != nil {
		return err
	}
	return os.RemoveAll(path)
}

// Moving a directory between parents can require write access to its ".." entry.
// Report a completed rename even if resetting the directory's mode fails.
func renameCheckpointEntry(from, to string) (moved bool, resetMode fs.FileMode, err error) {
	err = checkpointRename(from, to)
	if !errors.Is(err, fs.ErrPermission) {
		return err == nil, 0, err
	}
	info, statErr := os.Lstat(from)
	if statErr != nil || !info.IsDir() || info.Mode()&0o200 != 0 || os.Chmod(from, info.Mode()|0o200) != nil {
		return false, 0, err
	}
	err = checkpointRename(from, to)
	moved = err == nil
	if moved {
		from = to
	}
	if chmodErr := os.Chmod(from, info.Mode()); chmodErr != nil {
		return moved, info.Mode(), errors.Join(err, chmodErr)
	}
	return moved, 0, err
}

// Reject workspace or state paths redirected since construction.
func (c *WorkspaceCheckpointer) checkPaths() error {
	for _, path := range []string{c.root, c.snapshots} {
		if resolved, err := filepath.EvalSymlinks(path); err != nil || resolved != path {
			return cmp.Or(err, ErrCheckpointSymlinkEscape)
		}
	}
	if err := requireCheckpointDir(c.stateDir, 0o022); err != nil {
		return err
	}
	return requireCheckpointDir(c.snapshots, 0o077)
}

func (c *WorkspaceCheckpointer) snapshot(name string, mustExist bool) (string, error) {
	if !checkpointName.MatchString(name) {
		return "", ErrInvalidCheckpointName
	}
	if err := c.checkPaths(); err != nil {
		return "", err
	}
	path := filepath.Join(c.snapshots, name)
	if mustExist {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) || err == nil && !info.IsDir() {
			return "", ErrCheckpointNotFound
		}
		return path, err
	}
	return path, nil
}

func (c *WorkspaceCheckpointer) List() ([]WorkspaceCheckpoint, error) {
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	if err := c.checkPaths(); err != nil {
		return nil, err
	}
	mounts, err := checkpointMounts()
	if err != nil {
		return nil, err
	}
	if err := rejectCheckpointMounts(mounts, c.stateDir, false); err != nil {
		return nil, err
	}
	return c.list()
}

func (c *WorkspaceCheckpointer) list() ([]WorkspaceCheckpoint, error) {
	entries, err := os.ReadDir(c.snapshots)
	if err != nil {
		return nil, err
	}
	out := make([]WorkspaceCheckpoint, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !checkpointName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		usage, err := readCheckpointUsage(filepath.Join(c.snapshots, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, WorkspaceCheckpoint{
			Name: e.Name(), CreatedAt: info.ModTime().UTC(),
			CopyMode: usage.CopyMode, ApproxBytesUsed: usage.ApproxBytesUsed,
		})
	}
	slices.SortStableFunc(out, func(a, b WorkspaceCheckpoint) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (c *WorkspaceCheckpointer) Create(name string) (WorkspaceCheckpoint, error) {
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	path, err := c.snapshot(name, false)
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	mounts, err := c.copyMounts()
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	tmp, err := os.MkdirTemp(c.stateDir, ".tmp-*")
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	defer removeCheckpointTree(tmp)
	older, err := c.list()
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	op := checkpointCopyOperation{pool: c.pool, state: c.stateDir, spill: checkpointSpillDir(c.root), staging: tmp, mounts: mounts}
	// Stamp the private staging directory before the source's potentially
	// read-only mode and owner are installed. List uses the stored precision.
	var createdAt time.Time
	err = c.copyTree(c.root, tmp, &op, func() error {
		if err := setCheckpointUsage(tmp, op.usage()); err != nil {
			return err
		}
		now := time.Now().UTC()
		if n := len(older); n > 0 && !now.After(older[n-1].CreatedAt) {
			now = older[n-1].CreatedAt.Add(time.Nanosecond)
		}
		if err := os.Chtimes(tmp, now, now); err != nil {
			return err
		}
		info, err := os.Stat(tmp)
		if err != nil {
			return err
		}
		createdAt = info.ModTime().UTC()
		return nil
	})
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	if _, err := c.copyMounts(); err != nil {
		return WorkspaceCheckpoint{}, err
	}
	if i := slices.IndexFunc(older, func(saved WorkspaceCheckpoint) bool { return saved.Name == name }); i >= 0 {
		if err := exchangeCheckpointDirs(tmp, path); err != nil {
			return WorkspaceCheckpoint{}, err
		}
		older = slices.Delete(older, i, i+1)
	} else if _, _, err := renameCheckpointEntry(tmp, path); err != nil {
		return WorkspaceCheckpoint{}, err
	}
	for len(older) >= c.max {
		if err := removeCheckpointTree(filepath.Join(c.snapshots, older[0].Name)); err != nil {
			return WorkspaceCheckpoint{}, err
		}
		older = older[1:]
	}
	// A filesystem without xattrs still gets an accurate creation receipt;
	// later scans conservatively charge unrecorded copies.
	usage := op.usage()
	return WorkspaceCheckpoint{
		Name: name, CreatedAt: createdAt, CopyMode: usage.CopyMode, ApproxBytesUsed: usage.ApproxBytesUsed,
	}, nil
}

func (c *WorkspaceCheckpointer) Delete(name string) error {
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	path, err := c.snapshot(name, true)
	if err != nil {
		return err
	}
	mounts, err := checkpointMounts()
	if err != nil {
		return err
	}
	if err := rejectCheckpointMounts(mounts, c.stateDir, false); err != nil {
		return err
	}
	return removeCheckpointTree(path)
}

func (c *WorkspaceCheckpointer) Restore(name string) error {
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	path, err := c.snapshot(name, true)
	if err != nil {
		return err
	}
	mounts, err := c.copyMounts()
	if err != nil {
		return err
	}
	canRename, err := checkpointSameDevice(c.root, c.stateDir)
	if err != nil {
		return err
	}
	parent := c.stateDir
	if !canRename {
		parent = filepath.Dir(c.root)
		if same, err := checkpointSameDevice(c.root, parent); err != nil || !same {
			return cmp.Or(err, errCheckpointMountBoundary)
		}
		// Use a dedicated private staging parent on the live filesystem.
		// Its abandoned data still counts against the budget after restart.
		parent = checkpointSpillDir(c.root)
		if err := rejectCheckpointMounts(mounts, parent, true); err != nil {
			return err
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
		if err := requireCheckpointDir(parent, 0o077); err != nil {
			return err
		}
	}
	stage, err := os.MkdirTemp(parent, ".tmp-*")
	if err != nil {
		return err
	}
	defer removeCheckpointTree(stage)
	op := checkpointCopyOperation{pool: c.pool, state: c.stateDir, spill: checkpointSpillDir(c.root), staging: stage, mounts: mounts}
	if err := c.copyTree(path, stage, &op, nil); err != nil {
		return err
	}
	// Recheck after staging; mounting over a live entry must not turn into a
	// failed rename after earlier entries have already moved.
	mounts, err = c.copyMounts()
	if err != nil {
		return err
	}
	if !canRename {
		if err := rejectCheckpointMounts(mounts, parent, true); err != nil {
			return err
		}
	}
	states := []string{c.stateDir}
	if c.pool.base != "" {
		if err := walkCheckpointStates(c.root, mounts, func(state string) error {
			states = append(states, state)
			return nil
		}); err != nil {
			return err
		}
	}
	if !canRename && len(states) == 1 && !checkpointContains(c.root, c.stateDir) {
		// On success the old workspace is now at stage, ready for cleanup.
		err := exchangeCheckpointDirs(stage, c.root)
		if errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EBUSY) {
			return errCheckpointMountBoundary
		}
		return err
	}

	// Nested state must stay in place. A failed rollback must survive startup
	// cleanup, which removes abandoned .tmp-* directories.
	backup, err := os.MkdirTemp(parent, ".backup-*")
	if err != nil {
		return err
	}
	swap := checkpointEntrySwap{states: states, dirIndex: make(map[string]int)}
	if err = swap.moveCheckpointEntries(c.root, backup, false); err == nil {
		err = swap.moveCheckpointEntries(stage, c.root, true)
	}
	attributesStarted := err == nil
	if attributesStarted {
		err = swap.applyAttrs()
	}
	if err != nil {
		if rollback := swap.rollback(attributesStarted); rollback != nil {
			return errors.Join(err, fmt.Errorf("rollback failed; backup retained at %s: %w", backup, rollback))
		}
	}
	return errors.Join(err, removeCheckpointTree(backup))
}

func (c *WorkspaceCheckpointer) copyMounts() ([]string, error) {
	mounts, err := checkpointMounts()
	if err != nil {
		return nil, err
	}
	if err := rejectCheckpointMounts(mounts, c.root, !checkpointContains(c.root, c.stateDir)); err != nil {
		return nil, err
	}
	return mounts, rejectCheckpointMounts(mounts, c.stateDir, false)
}

type checkpointEntryMove struct {
	from, to  string
	resetMode fs.FileMode
}

type checkpointLiveDir struct {
	path      string
	old, next fs.FileInfo
}

type checkpointEntrySwap struct {
	states   []string
	moves    []checkpointEntryMove
	liveDirs []checkpointLiveDir // Parents precede children.
	dirIndex map[string]int
}

// Move whole entries except along the path to nested state. Keep split
// directories writable through both moves; only live paths receive final attrs.
func (s *checkpointEntrySwap) moveCheckpointEntries(src, dst string, intoLive bool) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if intoLive {
		i, ok := s.dirIndex[dst]
		if !ok {
			return fs.ErrInvalid
		}
		s.liveDirs[i].next = info
	} else {
		s.dirIndex[src] = len(s.liveDirs)
		s.liveDirs = append(s.liveDirs, checkpointLiveDir{path: src, old: info})
	}
	if info.Mode()&0o200 == 0 {
		if err := os.Chmod(src, info.Mode()|0o200); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		from, to := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		switch {
		case slices.Contains(s.states, from) || slices.Contains(s.states, to):
			continue
		case slices.ContainsFunc(s.states, func(state string) bool {
			return checkpointContains(from, state) || checkpointContains(to, state)
		}):
			if !e.IsDir() {
				return fs.ErrInvalid
			}
			if !intoLive {
				if err := os.Mkdir(to, 0o700); err != nil {
					return err
				}
			}
			if err := s.moveCheckpointEntries(from, to, intoLive); err != nil {
				return err
			}
		default:
			moved, resetMode, err := renameCheckpointEntry(from, to)
			if moved {
				s.moves = append(s.moves, checkpointEntryMove{from, to, resetMode})
			} else if resetMode != 0 {
				err = errors.Join(err, os.Chmod(from, resetMode))
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *checkpointEntrySwap) applyAttrs() error {
	for _, d := range slices.Backward(s.liveDirs) {
		if err := checkpointAttrs(d.path, cmp.Or(d.next, d.old)); err != nil {
			return err
		}
	}
	return nil
}

func (s *checkpointEntrySwap) rollback(attributesStarted bool) error {
	var err error
	if attributesStarted {
		// Finalizing attrs may have made an already installed parent read-only.
		for _, d := range s.liveDirs {
			err = errors.Join(err, os.Chmod(d.path, d.old.Mode()|0o200))
		}
	}
	for _, m := range slices.Backward(s.moves) {
		moved, _, moveErr := renameCheckpointEntry(m.to, m.from)
		if moved && m.resetMode != 0 {
			moveErr = errors.Join(moveErr, os.Chmod(m.from, m.resetMode))
		}
		if moveErr != nil {
			err = errors.Join(err, moveErr)
			break
		}
	}
	for _, d := range slices.Backward(s.liveDirs) {
		err = errors.Join(err, checkpointAttrs(d.path, d.old))
	}
	return err
}

func checkpointAttrs(path string, info fs.FileInfo) error {
	if err := chownLike(path, info); err != nil {
		return err
	}
	return os.Chmod(path, info.Mode()) // chown can clear setuid/setgid
}

type checkpointLink struct {
	target string
	info   fs.FileInfo
}

// Resolve the captured links, not the live workspace, in workspace coordinates.
// Never clean a suffix before expanding the links preceding its ".." components.
func (c *WorkspaceCheckpointer) copyLink(links map[string]checkpointLink, rel, out string) error {
	link := links[rel]
	dir, pending := filepath.Dir(rel), link.target
	for hops := 1; pending != ""; {
		if hops > 40 {
			return ErrCheckpointSymlinkEscape
		}
		if filepath.IsAbs(pending) {
			tail, ok := strings.CutPrefix(pending, c.root)
			if !ok || tail != "" && tail[0] != '/' {
				return ErrCheckpointSymlinkEscape
			}
			dir, pending = ".", strings.TrimLeft(tail, "/")
		}
		part, rest, _ := strings.Cut(pending, "/")
		if part == ".." && dir == "." {
			return ErrCheckpointSymlinkEscape
		}
		next := filepath.Join(dir, part)
		if via, ok := links[next]; ok {
			hops++
			pending = via.target + "/" + rest
			continue
		}
		dir, pending = next, strings.TrimLeft(rest, "/")
	}
	if err := os.Symlink(link.target, out); err != nil {
		return err
	}
	return chownLike(out, link.info)
}

func (c *WorkspaceCheckpointer) copyTree(src, dst string, op *checkpointCopyOperation, beforeAttrs func() error) error {
	type directory struct {
		path string
		info fs.FileInfo
	}
	var dirs []directory
	var files []string
	links := make(map[string]checkpointLink)
	input, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer input.Close()
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if d.Type().IsRegular() {
			files = append(files, rel)
			return nil
		}
		if !d.IsDir() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		out := filepath.Join(dst, rel)
		if path == c.stateDir || out == c.stateDir || d.IsDir() && c.pool.base != "" &&
			isCheckpointStateName(d.Name()) && isCheckpointState(path) {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := input.Readlink(rel)
			if err != nil {
				return err
			}
			links[rel] = checkpointLink{target, info}
			return nil
		}
		dirs = append(dirs, directory{out, info})
		if path == src {
			return nil
		}
		return os.Mkdir(out, 0o700)
	})
	if err != nil {
		return err
	}
	for rel := range links {
		if err := c.copyLink(links, rel, filepath.Join(dst, rel)); err != nil {
			return err
		}
	}
	if err := checkpointFiles(files, func(rel string) error {
		return copyCheckpointFile(input, rel, filepath.Join(dst, rel), op)
	}); err != nil {
		return err
	}
	if beforeAttrs != nil {
		if err := beforeAttrs(); err != nil {
			return err
		}
	}
	for _, dir := range slices.Backward(dirs) {
		if err := checkpointAttrs(dir.path, dir.info); err != nil {
			return err
		}
	}
	return nil
}

func copyCheckpointFile(src *os.Root, rel, dst string, op *checkpointCopyOperation) error {
	in, err := openCheckpointSource(src, rel)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fs.ErrInvalid
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = cloneFile(out, in); err != nil && !isDiskFullErr(err) {
		err = op.reserve(info.Size())
		if err == nil {
			op.fullCopy.Store(true)
			w := checkpointCopyWriter{file: out, op: op, reserved: info.Size()}
			_, err = io.Copy(&w, in)
			op.remaining.Add(w.reserved)
		}
	}
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	return checkpointAttrs(dst, info)
}

func (s *Server) workspaceCheckpointer(root string) (*WorkspaceCheckpointer, error) {
	base := cmp.Or(s.cfg.WorkspaceCheckpointRoot, defaultWorkspaceCheckpointRoot)
	root = cmp.Or(root, base)
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !checkpointContains(base, root) {
		return nil, errInvalidCheckpointRoot
	}
	allowed, err := filepath.EvalSymlinks(base)
	if err != nil {
		return nil, err
	}
	top, _, _ := strings.Cut(strings.TrimPrefix(allowed, "/"), "/")
	switch top {
	case "", "bin", "boot", "dev", "etc", "lib", "lib64", "proc", "sbin", "sys", "usr":
		return nil, errInvalidCheckpointRoot
	}
	if root == base {
		root = allowed
	} else {
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			return nil, err
		}
		if !checkpointContains(allowed, root) {
			return nil, errInvalidCheckpointRoot
		}
	}

	relative, err := filepath.Rel(allowed, root)
	if err != nil {
		return nil, errInvalidCheckpointRoot
	}
	for part := range strings.SplitSeq(relative, "/") {
		if isCheckpointStateName(part) || strings.HasPrefix(part, ".") && strings.HasSuffix(part, "-checkpoints-restore") {
			return nil, errInvalidCheckpointRoot
		}
	}

	s.checkpointsMu.Lock()
	defer s.checkpointsMu.Unlock()
	if c := s.checkpointers[root]; c != nil {
		return c, nil
	}
	if len(s.checkpointers) >= maxWorkspaceCheckpointers {
		return nil, errCheckpointRootLimit
	}
	var pool *checkpointCopyPool
	for _, existing := range s.checkpointers {
		pool = existing.pool
		break
	}
	if pool == nil {
		pool = &checkpointCopyPool{base: allowed, limit: defaultWorkspaceFullCopyBytes}
	} else if pool.base != allowed {
		return nil, errInvalidCheckpointRoot
	}
	c, err := newWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: root}, pool)
	if err != nil {
		return nil, err
	}
	if s.checkpointers == nil {
		s.checkpointers = make(map[string]*WorkspaceCheckpointer)
	}
	s.checkpointers[root] = c
	return c, nil
}

func checkpointResponse(w http.ResponseWriter, status int, body any, err error) {
	switch {
	case err == nil:
		if status == http.StatusNoContent {
			w.WriteHeader(status)
		} else {
			writeJSON(w, status, body)
		}
		return
	case errors.Is(err, ErrInvalidCheckpointName):
		status = http.StatusBadRequest
	case errors.Is(err, ErrCheckpointNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrCheckpointSymlinkEscape):
		status = http.StatusUnprocessableEntity
	case errors.Is(err, errCheckpointMountBoundary):
		writeJSONError(w, http.StatusConflict, errCheckpointMountBoundary.Error())
		return
	case errors.Is(err, errCheckpointCopyBudget):
		writeJSONError(w, http.StatusInsufficientStorage, errCheckpointCopyBudget.Error())
		return
	case isDiskFullErr(err):
		writeJSONError(w, http.StatusInsufficientStorage, "not enough disk space available")
		return
	default:
		status = http.StatusInternalServerError
	}
	writeJSONError(w, status, http.StatusText(status))
}

func readCheckpointRequest(w http.ResponseWriter, r *http.Request) (name, root string, ok bool) {
	var req struct {
		Name     string `json:"name"`
		RootPath string `json:"rootPath,omitempty"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return "", "", false
	}
	return req.Name, req.RootPath, true
}

// CreateWorkspaceCheckpoint handles POST /workspace/checkpoints.
func (c *WorkspaceCheckpointer) CreateWorkspaceCheckpoint(w http.ResponseWriter, r *http.Request) {
	name, _, ok := readCheckpointRequest(w, r)
	if !ok {
		return
	}
	snapshot, err := c.Create(name)
	checkpointResponse(w, http.StatusCreated, snapshot, err)
}

// ListWorkspaceCheckpoints handles GET /workspace/checkpoints.
func (c *WorkspaceCheckpointer) ListWorkspaceCheckpoints(w http.ResponseWriter, _ *http.Request) {
	items, err := c.List()
	checkpointResponse(w, http.StatusOK, map[string][]WorkspaceCheckpoint{"checkpoints": items}, err)
}

// RestoreWorkspaceCheckpoint handles POST /workspace/checkpoints/{name}/restore.
func (c *WorkspaceCheckpointer) RestoreWorkspaceCheckpoint(w http.ResponseWriter, r *http.Request) {
	checkpointResponse(w, http.StatusNoContent, nil, c.Restore(r.PathValue("name")))
}

// DeleteWorkspaceCheckpoint handles DELETE /workspace/checkpoints/{name}.
func (c *WorkspaceCheckpointer) DeleteWorkspaceCheckpoint(w http.ResponseWriter, r *http.Request) {
	checkpointResponse(w, http.StatusNoContent, nil, c.Delete(r.PathValue("name")))
}
