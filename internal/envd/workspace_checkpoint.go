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
	"sync"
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
	errInvalidCheckpointRoot   = errors.New("invalid workspace checkpoint root")
	errCheckpointRootLimit     = errors.New("too many workspace checkpoint roots")
	checkpointName             = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

type WorkspaceCheckpointConfig struct {
	Root         string // Defaults to /workspace.
	StateDir     string // Defaults to .<root>-checkpoints beside Root.
	MaxSnapshots int    // Defaults to 8.
}

type WorkspaceCheckpoint struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

type WorkspaceCheckpointer struct {
	mu                        sync.Mutex
	root, stateDir, snapshots string
	max                       int
	canRename                 bool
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

func NewWorkspaceCheckpointer(cfg WorkspaceCheckpointConfig) (*WorkspaceCheckpointer, error) {
	root, err := checkpointDir(cmp.Or(cfg.Root, defaultWorkspaceCheckpointRoot))
	if err != nil {
		return nil, err
	}
	cfg.Root = root
	return newWorkspaceCheckpointer(cfg)
}

// Use the already authorized, canonical root without following a replacement link.
func newWorkspaceCheckpointer(cfg WorkspaceCheckpointConfig) (*WorkspaceCheckpointer, error) {
	root := cfg.Root
	if info, err := os.Lstat(root); err != nil || !info.IsDir() {
		return nil, &os.PathError{Op: "open workspace directory", Path: root, Err: cmp.Or(err, fs.ErrInvalid)}
	}
	defaultState := cfg.StateDir == ""
	if defaultState {
		cfg.StateDir = filepath.Join(filepath.Dir(root), "."+filepath.Base(root)+"-checkpoints")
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
		root: root, stateDir: state, snapshots: filepath.Join(state, "snapshots"), max: cfg.MaxSnapshots,
	}
	c.canRename, err = sameDevice(root, state)
	if err != nil {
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
func renameCheckpointEntry(from, to string) error {
	err := os.Rename(from, to)
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	info, statErr := os.Lstat(from)
	if statErr != nil || !info.IsDir() || os.Chmod(from, info.Mode()|0o200) != nil {
		return err
	}
	if err = os.Rename(from, to); err == nil {
		from = to
	}
	return errors.Join(err, os.Chmod(from, info.Mode()))
}

// Reject workspace or state paths redirected since construction.
func (c *WorkspaceCheckpointer) checkPaths() error {
	for _, path := range []string{c.root, c.snapshots} {
		if resolved, err := filepath.EvalSymlinks(path); err != nil || resolved != path {
			return cmp.Or(err, ErrCheckpointSymlinkEscape)
		}
	}
	return nil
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
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkPaths(); err != nil {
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
		out = append(out, WorkspaceCheckpoint{e.Name(), info.ModTime().UTC()})
	}
	slices.SortStableFunc(out, func(a, b WorkspaceCheckpoint) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (c *WorkspaceCheckpointer) Create(name string) (WorkspaceCheckpoint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	path, err := c.snapshot(name, false)
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	tmp, err := os.MkdirTemp(c.stateDir, ".tmp-*")
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	defer removeCheckpointTree(tmp)
	if err := c.copyTree(c.root, tmp); err != nil {
		return WorkspaceCheckpoint{}, err
	}
	if err := removeCheckpointTree(path); err != nil {
		return WorkspaceCheckpoint{}, err
	}
	older, err := c.list()
	if err != nil {
		return WorkspaceCheckpoint{}, err
	}
	if err := renameCheckpointEntry(tmp, path); err != nil {
		return WorkspaceCheckpoint{}, err
	}
	now := time.Now().UTC()
	if n := len(older); n > 0 && !now.After(older[n-1].CreatedAt) {
		now = older[n-1].CreatedAt.Add(time.Nanosecond)
	}
	if err := os.Chtimes(path, now, now); err != nil {
		return WorkspaceCheckpoint{}, err
	}
	for len(older) >= c.max {
		if err := removeCheckpointTree(filepath.Join(c.snapshots, older[0].Name)); err != nil {
			return WorkspaceCheckpoint{}, err
		}
		older = older[1:]
	}
	return WorkspaceCheckpoint{name, now}, nil
}

func (c *WorkspaceCheckpointer) Delete(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	path, err := c.snapshot(name, true)
	if err != nil {
		return err
	}
	return removeCheckpointTree(path)
}

func (c *WorkspaceCheckpointer) Restore(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	path, err := c.snapshot(name, true)
	if err != nil {
		return err
	}
	parent := c.stateDir
	if !c.canRename {
		parent = filepath.Dir(c.root)
		if same, err := sameDevice(c.root, parent); err != nil || !same {
			return cmp.Or(err, errors.New("workspace mount point cannot be swapped"))
		}
	}
	stage, err := os.MkdirTemp(parent, ".tmp-*")
	if err != nil {
		return err
	}
	defer removeCheckpointTree(stage)
	if err := c.copyTree(path, stage); err != nil {
		return err
	}
	if !c.canRename && !checkpointContains(c.root, c.stateDir) {
		// On success the old workspace is now at stage, ready for cleanup.
		return exchangeCheckpointDirs(stage, c.root)
	}

	// Nested state must stay in place. A failed rollback must survive startup
	// cleanup, which removes abandoned .tmp-* directories.
	backup, err := os.MkdirTemp(parent, ".backup-*")
	if err != nil {
		return err
	}
	if err = c.moveEntries(c.root, backup); err == nil {
		if err = c.moveEntries(stage, c.root); err != nil {
			err = errors.Join(err, c.moveEntries(c.root, stage))
		}
	}
	if err != nil {
		if rollback := c.moveEntries(backup, c.root); rollback != nil {
			return errors.Join(err, fmt.Errorf("rollback failed; backup retained at %s: %w", backup, rollback))
		}
	}
	return errors.Join(err, removeCheckpointTree(backup))
}

// Move whole entries except along the path to nested state.
func (c *WorkspaceCheckpointer) moveEntries(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		from, to := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		switch {
		case from == c.stateDir || to == c.stateDir:
			continue
		case checkpointContains(from, c.stateDir) || checkpointContains(to, c.stateDir):
			if !e.IsDir() {
				return fs.ErrInvalid
			}
			if err := os.MkdirAll(to, 0o700); err != nil {
				return err
			}
			err = c.moveEntries(from, to)
		default:
			err = renameCheckpointEntry(from, to)
		}
		if err != nil {
			return err
		}
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	return checkpointAttrs(dst, info)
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

func (c *WorkspaceCheckpointer) copyTree(src, dst string) error {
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
		if path == c.stateDir || out == c.stateDir {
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
		return copyCheckpointFile(input, rel, filepath.Join(dst, rel))
	}); err != nil {
		return err
	}
	for _, dir := range slices.Backward(dirs) {
		if err := checkpointAttrs(dir.path, dir.info); err != nil {
			return err
		}
	}
	return nil
}

func copyCheckpointFile(src *os.Root, rel, dst string) error {
	in, err := src.Open(rel)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = cloneFile(out, in); err != nil {
		_, err = io.Copy(out, in)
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

	s.checkpointsMu.Lock()
	defer s.checkpointsMu.Unlock()
	if c := s.checkpointers[root]; c != nil {
		return c, nil
	}
	if len(s.checkpointers) >= maxWorkspaceCheckpointers {
		return nil, errCheckpointRootLimit
	}
	c, err := newWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: root})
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
