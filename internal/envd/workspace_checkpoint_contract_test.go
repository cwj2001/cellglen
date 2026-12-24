// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func forceFullCheckpointCopies(t *testing.T) {
	t.Helper()
	original := ficlone
	ficlone = func(int, int) error { return errors.ErrUnsupported }
	t.Cleanup(func() { ficlone = original })
}

func TestWorkspaceCheckpointFullCopyBudget(t *testing.T) {
	forceFullCheckpointCopies(t)
	cfg := WorkspaceCheckpointConfig{Root: t.TempDir(), StateDir: t.TempDir(), MaxFullCopyBytes: 16}
	c, err := NewWorkspaceCheckpointer(cfg)
	checkpointOK(t, err)
	first, second := filepath.Join(c.root, "first"), filepath.Join(c.root, "second")
	checkpointOK(t, os.WriteFile(first, []byte("12345"), 0o600))
	checkpointOK(t, os.WriteFile(second, []byte("6789"), 0o600))
	saved, err := c.Create("save")
	checkpointOK(t, err)
	if saved.CopyMode != checkpointModeFullCopy || saved.ApproxBytesUsed != 9 {
		t.Fatalf("unexpected regular-file copy usage: %+v", saved)
	}
	c, err = NewWorkspaceCheckpointer(cfg)
	checkpointOK(t, err)
	items, err := c.List()
	checkpointOK(t, err)
	if len(items) != 1 || items[0] != saved {
		t.Fatalf("reopened copy receipt: %+v", items)
	}
	checkpointOK(t, os.WriteFile(first, []byte("live!"), 0o600))
	checkpointOK(t, os.WriteFile(second, []byte("live"), 0o600))
	for _, name := range []string{"other", "save"} {
		if _, err := c.Create(name); !errors.Is(err, errCheckpointCopyBudget) {
			t.Fatalf("second staged snapshot %q: %v", name, err)
		}
	}
	before := checkpointTree(t, c.root)
	if err := c.Restore("save"); !errors.Is(err, errCheckpointCopyBudget) {
		t.Fatalf("restore staging exceeded the same byte budget: %v", err)
	}
	if got := checkpointTree(t, c.root); !maps.Equal(got, before) {
		t.Fatalf("failed staging changed live workspace: %v", got)
	}
	checkFileContents(t, filepath.Join(c.snapshots, "save", "first"), "12345")
	checkNoCheckpointTemps(t, c.stateDir)
	checkpointOK(t, c.Delete("save"))
	_, err = c.Create("after-delete")
	checkpointOK(t, err)
}

func TestWorkspaceCheckpointGrowingSourceCannotOvershootBudget(t *testing.T) {
	c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: t.TempDir(), MaxFullCopyBytes: 8})
	checkpointOK(t, err)
	path := filepath.Join(c.root, "growing")
	checkpointOK(t, os.WriteFile(path, []byte("1234"), 0o600))
	original := ficlone
	t.Cleanup(func() { ficlone = original })
	ficlone = func(int, int) error {
		if err := os.WriteFile(path, []byte("123456789"), 0o600); err != nil {
			return err
		}
		return errors.ErrUnsupported
	}
	if _, err := c.Create("growing"); !errors.Is(err, errCheckpointCopyBudget) {
		t.Fatalf("source growth was not refused: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(c.snapshots, "growing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("failed checkpoint published: %v", err)
	}
	checkNoCheckpointTemps(t, c.stateDir)
}

func TestWorkspaceCheckpointFreeSpaceHeadroom(t *testing.T) {
	forceFullCheckpointCopies(t)
	c := checkpointFixture(t, 0)
	checkpointOK(t, os.WriteFile(filepath.Join(c.root, "file"), []byte("one byte too many"), 0o600))
	original := statCheckpointFS
	t.Cleanup(func() { statCheckpointFS = original })
	statCheckpointFS = func(_ string, st *unix.Statfs_t) error {
		*st = unix.Statfs_t{Bsize: 4096, Blocks: (1 << 30) / 4096, Bavail: (64 << 20) / 4096}
		return nil
	}
	w := httptest.NewRecorder()
	c.CreateWorkspaceCheckpoint(w, httptest.NewRequest(http.MethodPost, checkpointRoute, strings.NewReader(`{"name":"save"}`)))
	checkCheckpointHTTPError(t, w, http.StatusInsufficientStorage, "workspace checkpoint full-copy byte budget exceeded")
	checkNoCheckpointTemps(t, c.stateDir)
}

func TestWorkspaceCheckpointReflinkCopyMode(t *testing.T) {
	c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: t.TempDir(), StateDir: t.TempDir(), MaxFullCopyBytes: 1})
	checkpointOK(t, err)
	path := filepath.Join(c.root, "file")
	checkpointOK(t, os.WriteFile(path, []byte("original"), 0o600))
	in, err := os.Open(path)
	checkpointOK(t, err)
	defer in.Close()
	probe, err := os.CreateTemp(c.stateDir, "probe-")
	checkpointOK(t, err)
	defer probe.Close()
	if err := unix.IoctlFileClone(int(probe.Fd()), int(in.Fd())); err != nil {
		t.Skipf("filesystem has no reflink support: %v", err)
	}
	saved, err := c.Create("cloned")
	checkpointOK(t, err)
	if saved.CopyMode != checkpointModeReflink || saved.ApproxBytesUsed != 0 {
		t.Fatalf("reflink did not bypass the one-byte fallback budget: %+v", saved)
	}
	checkpointOK(t, os.WriteFile(path, []byte("changed"), 0o600))
	checkpointOK(t, c.Restore("cloned"))
	checkFileContents(t, path, "original")
}

func TestServerWorkspaceCheckpointBudgetSharedAndReopened(t *testing.T) {
	forceFullCheckpointCopies(t)
	base := t.TempDir()
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	for _, root := range []string{a, b} {
		checkpointOK(t, os.Mkdir(root, 0o700))
		checkpointOK(t, os.WriteFile(filepath.Join(root, "file"), []byte("123456"), 0o600))
	}
	cfg := Config{WorkspaceCheckpointRoot: base}
	s := &Server{cfg: cfg}
	ca, err := s.workspaceCheckpointer(a)
	checkpointOK(t, err)
	cb, err := s.workspaceCheckpointer(b)
	checkpointOK(t, err)
	ca.pool.limit = 10
	type result struct {
		c   *WorkspaceCheckpointer
		err error
	}
	var wg sync.WaitGroup
	results := make(chan result, 2)
	for _, c := range []*WorkspaceCheckpointer{ca, cb} {
		wg.Go(func() {
			_, err := c.Create("save")
			results <- result{c, err}
		})
	}
	wg.Wait()
	close(results)
	var winner, loser *WorkspaceCheckpointer
	for r := range results {
		switch {
		case r.err == nil && winner == nil:
			winner = r.c
		case errors.Is(r.err, errCheckpointCopyBudget) && loser == nil:
			loser = r.c
		default:
			t.Fatalf("unexpected concurrent create result: %v", r.err)
		}
	}
	if winner == nil || loser == nil {
		t.Fatal("one concurrent request must be refused")
	}
	checkNoCheckpointTemps(t, loser.stateDir)

	// A new envd has not opened the winner's root. Even a legacy checkpoint
	// with no copy receipt must be discovered and consume the shared budget.
	checkpointOK(t, unix.Removexattr(filepath.Join(winner.snapshots, "save"), checkpointUsageAttr))
	reopened := &Server{cfg: cfg}
	cl, err := reopened.workspaceCheckpointer(loser.root)
	checkpointOK(t, err)
	cl.pool.limit = 10
	if _, err := cl.Create("save"); !errors.Is(err, errCheckpointCopyBudget) {
		t.Fatalf("ignored existing checkpoint of unopened root: %v", err)
	}
	checkNoCheckpointTemps(t, cl.stateDir)
}

func TestWorkspaceCheckpointRestoreRejectsMountBoundaries(t *testing.T) {
	c := checkpointFixture(t, 0)
	nested := filepath.Join(c.root, "mount here")
	checkpointOK(t, os.Mkdir(nested, 0o700))
	live := filepath.Join(c.root, "a-first")
	checkpointOK(t, os.WriteFile(live, []byte("original"), 0o600))
	_, err := c.Create("save")
	checkpointOK(t, err)
	checkpointOK(t, os.WriteFile(live, []byte("live"), 0o600))
	before := checkpointTree(t, c.root)
	mountInfo := filepath.Join(t.TempDir(), "mountinfo")
	original := openCheckpointMountInfo
	t.Cleanup(func() { openCheckpointMountInfo = original })
	openCheckpointMountInfo = func() (*os.File, error) { return os.Open(mountInfo) }
	for _, tc := range []struct{ name, path, dev string }{
		{"workspace mountpoint", c.root, "0:42"},
		{"nested same-device bind", nested, "8:1"},
		{"nested cross-device bind", nested, "0:42"},
		{"mounted checkpoint data", filepath.Join(c.snapshots, "save"), "0:42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const rootMount = "24 1 8:1 / / rw - xfs /dev/test rw\n"
			entry := fmt.Sprintf("25 24 %s / %s rw - tmpfs tmpfs rw\n", tc.dev, strings.ReplaceAll(tc.path, " ", `\040`))
			checkpointOK(t, os.WriteFile(mountInfo, []byte(rootMount+entry), 0o600))
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, checkpointRoute+"/save/restore", nil)
			r.SetPathValue("name", "save")
			c.RestoreWorkspaceCheckpoint(w, r)
			checkCheckpointHTTPError(t, w, http.StatusConflict, "workspace checkpoint crosses a mount boundary")
			if got := checkpointTree(t, c.root); !maps.Equal(before, got) {
				t.Fatalf("mount boundary rejection modified live data: %v", got)
			}
			checkNoCheckpointTemps(t, c.stateDir)
		})
	}
}

func checkCheckpointHTTPError(t *testing.T, w *httptest.ResponseRecorder, status int, message string) {
	t.Helper()
	var body struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != status || body.Code != status || body.Message != message {
		t.Fatalf("got HTTP %d %s, want HTTP %d %q", w.Code, w.Body, status, message)
	}
}
