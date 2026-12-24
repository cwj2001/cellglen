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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func checkpointOK(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func checkpointFixture(t testing.TB, max int) *WorkspaceCheckpointer {
	t.Helper()
	c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: t.TempDir(), StateDir: t.TempDir(), MaxSnapshots: max})
	checkpointOK(t, err)
	return c
}

func checkNoCheckpointTemps(t *testing.T, state string) {
	t.Helper()
	entries, err := os.ReadDir(state)
	checkpointOK(t, err)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("leftover checkpoint temp: %s", e.Name())
		}
	}
}

type checkpointNode struct {
	mode fs.FileMode
	data string
}

func checkpointTree(t *testing.T, root string) map[string]checkpointNode {
	t.Helper()
	tree := make(map[string]checkpointNode)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		node := checkpointNode{mode: info.Mode()}
		switch {
		case node.mode.IsRegular():
			var data []byte
			data, err = os.ReadFile(path)
			node.data = string(data)
		case node.mode&fs.ModeSymlink != 0:
			node.data, err = os.Readlink(path)
		}
		tree[rel] = node
		return err
	})
	checkpointOK(t, err)
	return tree
}

func TestWorkspaceCheckpointFidelity(t *testing.T) {
	for _, mode := range []string{"default", "copy-fallback"} {
		t.Run(mode, func(t *testing.T) {
			c := checkpointFixture(t, 0)
			switch mode {
			case "copy-fallback":
				original := ficlone
				t.Cleanup(func() { ficlone = original })
				ficlone = func(int, int) error { return errors.ErrUnsupported }
			}
			path := func(name string) string { return filepath.Join(c.root, name) }
			checkpointOK(t, os.Chmod(c.root, 0o750|fs.ModeSticky))
			checkpointOK(t, os.WriteFile(path("run"), []byte("#!/bin/sh\n"), 0o755))
			checkpointOK(t, os.WriteFile(path("secret"), []byte("private"), 0o600))
			checkpointOK(t, os.Mkdir(path("src"), 0o755))
			checkpointOK(t, os.WriteFile(path("src/tool"), []byte("original"), 0o755))
			checkpointOK(t, os.Chmod(path("src/tool"), 0o755|fs.ModeSetuid|fs.ModeSetgid))
			checkpointOK(t, os.Symlink("../run", path("src/relative")))
			checkpointOK(t, os.Symlink(path("secret"), path("absolute")))
			checkpointOK(t, os.Symlink("src", path("dir-link")))
			checkpointOK(t, os.Mkdir(path("docs"), 0o700))
			checkpointOK(t, os.WriteFile(path("docs/readme"), []byte("read only"), 0o444))
			checkpointOK(t, os.Chmod(path("docs"), 0o555))
			t.Cleanup(func() { _ = os.Chmod(path("docs"), 0o700) })
			want := checkpointTree(t, c.root)
			_, err := c.Create("before")
			checkpointOK(t, err)
			if got := checkpointTree(t, filepath.Join(c.stateDir, "snapshots", "before")); !maps.Equal(got, want) {
				t.Fatalf("snapshot tree = %#v, want %#v", got, want)
			}
			for range 2 {
				checkpointOK(t, os.Chmod(c.root, 0o700))
				checkpointOK(t, os.WriteFile(path("run"), []byte("changed"), 0o600))
				checkpointOK(t, os.Chmod(path("run"), 0o644))
				checkpointOK(t, os.Remove(path("secret")))
				checkpointOK(t, os.RemoveAll(path("src")))
				checkpointOK(t, os.WriteFile(path("added"), []byte("new"), 0o600))
				checkpointOK(t, os.Mkdir(path("new-dir"), 0o700))
				checkpointOK(t, os.Remove(path("absolute")))
				checkpointOK(t, os.Symlink("added", path("absolute")))
				checkpointOK(t, c.Restore("before"))
				if got := checkpointTree(t, c.root); !maps.Equal(got, want) {
					t.Fatalf("restored tree = %#v, want %#v", got, want)
				}
			}
			checkpointOK(t, c.Delete("before"))
			checkNoCheckpointTemps(t, c.stateDir)
		})
	}
}

func TestWorkspaceCheckpointEviction(t *testing.T) {
	c := checkpointFixture(t, 3)
	names := []string{"z", "b", "x", "m", "a"}
	var created []WorkspaceCheckpoint
	for i, name := range names {
		snapshot, err := c.Create(name)
		checkpointOK(t, err)
		if i == 0 {
			// Simulate a clock adjustment without waiting between creations.
			future := time.Now().Add(time.Minute)
			checkpointOK(t, os.Chtimes(filepath.Join(c.stateDir, "snapshots", name), future, future))
		}
		created = append(created, snapshot)
	}
	items, err := c.List()
	checkpointOK(t, err)
	if !slices.Equal(items, created[2:]) {
		t.Fatalf("checkpoints = %v, want %v", items, created[2:])
	}
	for _, name := range names[:2] {
		if err := c.Restore(name); !errors.Is(err, ErrCheckpointNotFound) {
			t.Errorf("restoring evicted %q: %v", name, err)
		}
	}
}

func TestWorkspaceCheckpointReplace(t *testing.T) {
	c := checkpointFixture(t, 0)
	file := filepath.Join(c.root, "file")
	for _, contents := range []string{"first", "replacement"} {
		checkpointOK(t, os.WriteFile(file, []byte(contents), 0o600))
		_, err := c.Create("save")
		checkpointOK(t, err)
	}
	checkpointOK(t, os.Remove(file))
	checkpointOK(t, os.Symlink("../outside", file))
	if _, err := c.Create("save"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
		t.Fatalf("replace with escaping link: %v", err)
	}
	checkpointOK(t, c.Restore("save"))
	if got := checkpointTree(t, c.root)["file"].data; got != "replacement" {
		t.Fatalf("restored %q, want replacement", got)
	}
	checkNoCheckpointTemps(t, c.stateDir)
}

func TestWorkspaceCheckpointNames(t *testing.T) {
	c := checkpointFixture(t, 0)
	for _, name := range []string{"", ".", "..", "../x", "a/b", ".hidden", strings.Repeat("a", 65)} {
		_, createErr := c.Create(name)
		for _, err := range []error{createErr, c.Restore(name), c.Delete(name)} {
			if !errors.Is(err, ErrInvalidCheckpointName) {
				t.Errorf("name %q: got %v, want invalid name", name, err)
			}
		}
	}
	name := "1.a-" + strings.Repeat("_", 60)
	_, err := c.Create(name)
	checkpointOK(t, err)
	checkpointOK(t, c.Restore(name))
	checkpointOK(t, c.Delete(name))
	if err := c.Delete(name); !errors.Is(err, ErrCheckpointNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestWorkspaceCheckpointSymlinkEscape(t *testing.T) {
	for _, target := range []string{"../outside", "/etc/passwd"} {
		c := checkpointFixture(t, 0)
		checkpointOK(t, os.Symlink(target, filepath.Join(c.root, "link")))
		if _, err := c.Create("unsafe"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
			t.Fatalf("target %q: %v", target, err)
		}
		items, err := c.List()
		checkpointOK(t, err)
		if len(items) != 0 {
			t.Fatalf("unexpected checkpoints: %v", items)
		}
		checkNoCheckpointTemps(t, c.stateDir)
	}
}

func TestWorkspaceCheckpointLinkChains(t *testing.T) {
	c := checkpointFixture(t, 0)
	dir := filepath.Join(c.root, "d1", "d2")
	checkpointOK(t, os.MkdirAll(dir, 0o700))
	checkpointOK(t, os.Symlink("../..", filepath.Join(dir, "shallow")))
	link := filepath.Join(dir, "escape")
	for _, target := range []string{"shallow/../../etc/shadow", "escape", c.root + "/../" + filepath.Base(c.root)} {
		checkpointOK(t, os.Symlink(target, link))
		if _, err := c.Create("bad"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
			t.Fatalf("accepted link %q: %v", target, err)
		}
		checkpointOK(t, os.Remove(link))
	}
	for i := range 40 {
		checkpointOK(t, os.Symlink(fmt.Sprint(i+1), filepath.Join(dir, fmt.Sprint(i))))
	}
	_, err := c.Create("limit")
	checkpointOK(t, err)
	checkpointOK(t, os.Symlink("0", link))
	if _, err := c.Create("too-deep"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
		t.Fatalf("41-link chain: %v", err)
	}
}

func TestWorkspaceCheckpointCrossDeviceRestore(t *testing.T) {
	state, err := os.MkdirTemp("/dev/shm", "checkpoints-")
	if err != nil {
		state = t.TempDir()
	} else {
		t.Cleanup(func() { os.RemoveAll(state) })
	}
	root := filepath.Join(t.TempDir(), "workspace")
	checkpointOK(t, os.Mkdir(root, 0o700))
	c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: root, StateDir: state})
	checkpointOK(t, err)
	same, err := sameDevice(c.root, c.stateDir)
	checkpointOK(t, err)
	if same {
		// Model only the state mount boundary; still stage on the live mount
		// and use the kernel's atomic directory exchange.
		original := checkpointSameDevice
		t.Cleanup(func() { checkpointSameDevice = original })
		checkpointSameDevice = func(a, b string) (bool, error) {
			if a == c.root && b == c.stateDir {
				return false, nil
			}
			return original(a, b)
		}
	}
	dir := filepath.Join(c.root, "d1", "d2")
	checkpointOK(t, os.MkdirAll(dir, 0o700))
	checkpointOK(t, os.Symlink("../..", filepath.Join(dir, "shallow")))
	checkpointOK(t, os.WriteFile(filepath.Join(dir, "saved"), []byte("snapshot payload"), 0o600))
	_, err = c.Create("saved")
	checkpointOK(t, err)
	checkpointOK(t, os.RemoveAll(dir))
	live := filepath.Join(c.root, "live")
	checkpointOK(t, os.WriteFile(live, []byte("keep"), 0o600))
	before, err := os.Stat(c.root)
	checkpointOK(t, err)
	// Only the snapshot contains the intermediate link.
	bad := filepath.Join(c.snapshots, "saved", "d1", "d2", "escape")
	checkpointOK(t, os.Symlink("shallow/../../etc/shadow", bad))
	if err := c.Restore("saved"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
		t.Fatalf("restore unsafe snapshot: %v", err)
	}
	checkFileContents(t, live, "keep")
	failed, err := os.Stat(c.root)
	checkpointOK(t, err)
	if !os.SameFile(before, failed) {
		t.Fatal("failed staging replaced the live directory")
	}
	spill := checkpointSpillDir(c.root)
	checkNoCheckpointTemps(t, spill)
	checkNoCheckpointTemps(t, c.stateDir)
	checkpointOK(t, os.Remove(bad))
	checkpointOK(t, c.Restore("saved"))
	after, err := os.Stat(c.root)
	checkpointOK(t, err)
	if os.SameFile(before, after) {
		t.Fatal("restore did not swap in the staged directory")
	}
	if _, err := os.Lstat(live); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("previous live entry remains after exchange: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "shallow")); err != nil || target != "../.." {
		t.Fatalf("restored link: %q, %v", target, err)
	}
	checkFileContents(t, filepath.Join(dir, "saved"), "snapshot payload")
	checkNoCheckpointTemps(t, spill)
	checkNoCheckpointTemps(t, c.stateDir)
}

func TestWorkspaceCheckpointStageFailure(t *testing.T) {
	c := checkpointFixture(t, 0)
	file := filepath.Join(c.root, "live")
	checkpointOK(t, os.WriteFile(file, []byte("old"), 0o600))
	_, err := c.Create("save")
	checkpointOK(t, err)
	checkpointOK(t, os.WriteFile(file, []byte("new"), 0o600))
	before := checkpointTree(t, c.root)
	checkpointOK(t, os.Symlink("../outside", filepath.Join(c.stateDir, "snapshots", "save", "unsafe")))
	if err := c.Restore("save"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
		t.Fatalf("restore: %v", err)
	}
	if got := checkpointTree(t, c.root); !maps.Equal(got, before) {
		t.Fatalf("staging failure changed live tree: %v", got)
	}
	checkNoCheckpointTemps(t, c.stateDir)
}

func TestWorkspaceCheckpointDirectories(t *testing.T) {
	base := t.TempDir()
	root, alias := filepath.Join(base, "work"), filepath.Join(base, "alias")
	state := filepath.Join(base, ".work-checkpoints")
	checkpointOK(t, os.Mkdir(root, 0o700))
	checkpointOK(t, os.Symlink(root, alias))
	checkpointOK(t, os.MkdirAll(filepath.Join(state, ".tmp-crashed", "child"), 0o700))
	cfg := WorkspaceCheckpointConfig{Root: alias}
	c, err := NewWorkspaceCheckpointer(cfg)
	checkpointOK(t, err)
	checkNoCheckpointTemps(t, state)
	for i := range 9 {
		_, err := c.Create(fmt.Sprint(i))
		checkpointOK(t, err)
	}
	reopened, err := NewWorkspaceCheckpointer(cfg)
	checkpointOK(t, err)
	items, err := reopened.List()
	checkpointOK(t, err)
	if len(items) != 8 || items[0].Name != "1" || items[7].Name != "8" {
		t.Fatalf("reopened checkpoints: %v", items)
	}
	file := filepath.Join(base, "not-dir")
	checkpointOK(t, os.WriteFile(file, nil, 0o600))
	for _, bad := range []WorkspaceCheckpointConfig{
		{Root: root, StateDir: alias}, {Root: root, StateDir: base},
		{Root: file}, {Root: filepath.Join(base, "missing")},
	} {
		if _, err := NewWorkspaceCheckpointer(bad); err == nil {
			t.Errorf("accepted invalid config: %+v", bad)
		}
	}
}

func TestWorkspaceCheckpointNestedState(t *testing.T) {
	for _, nested := range []string{".state", "data/local/.state"} {
		t.Run(nested, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, nested)
			c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: root, StateDir: state})
			checkpointOK(t, err)
			setMounts := fakeCheckpointMounts(t)
			rootMount := checkpointTestMount{c.root, "0:42"}
			setMounts(rootMount)
			marker := filepath.Join(state, "marker")
			sibling := filepath.Join(filepath.Dir(state), "sibling")
			checkpointOK(t, os.WriteFile(marker, []byte("initial"), 0o600))
			checkpointOK(t, os.WriteFile(sibling, []byte("saved"), 0o600))
			_, err = c.Create("base")
			checkpointOK(t, err)
			if _, err := os.Lstat(filepath.Join(state, "snapshots", "base", nested)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("state included in snapshot: %v", err)
			}
			checkpointOK(t, os.WriteFile(marker, []byte("preserved"), 0o600))
			checkpointOK(t, os.Remove(sibling))
			checkpointOK(t, os.Mkdir(sibling+"-extra", 0o700))
			before := checkpointTree(t, c.root)
			for _, path := range []string{c.stateDir, sibling + "-extra"} {
				setMounts(rootMount, checkpointTestMount{path, "0:43"})
				if _, err := c.Create("base"); !errors.Is(err, errCheckpointMountBoundary) {
					t.Fatalf("created checkpoint across nested mount %s: %v", path, err)
				}
				if err := c.Restore("base"); !errors.Is(err, errCheckpointMountBoundary) {
					t.Fatalf("restored checkpoint across nested mount %s: %v", path, err)
				}
				if got := checkpointTree(t, c.root); !maps.Equal(before, got) {
					t.Fatalf("nested mount rejection modified workspace: %v", got)
				}
			}
			setMounts(rootMount)
			stateBefore, err := os.Stat(state)
			checkpointOK(t, err)
			checkpointOK(t, c.Restore("base"))
			stateAfter, err := os.Stat(state)
			checkpointOK(t, err)
			if !os.SameFile(stateBefore, stateAfter) {
				t.Fatal("restore moved nested state")
			}
			for path, want := range map[string]string{marker: "preserved", sibling: "saved"} {
				got, err := os.ReadFile(path)
				checkpointOK(t, err)
				if string(got) != want {
					t.Errorf("%s: got %q, want %q", path, got, want)
				}
			}
			if _, err := os.Stat(sibling + "-extra"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("stale sibling: %v", err)
			}
			checkNoCheckpointTemps(t, state)
		})
	}
}

func TestWorkspaceCheckpointSwapFailure(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "z", ".state")
	c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: root, StateDir: state})
	checkpointOK(t, err)
	live := filepath.Join(root, "a")
	checkpointOK(t, os.WriteFile(live, []byte("saved"), 0o600))
	_, err = c.Create("save")
	checkpointOK(t, err)
	checkpointOK(t, os.WriteFile(live, []byte("live"), 0o600))
	// A conflicting entry in the snapshot prevents installing it after "a" moved.
	conflict := filepath.Join(state, "snapshots", "save", "z")
	checkpointOK(t, os.Remove(conflict))
	checkpointOK(t, os.WriteFile(conflict, nil, 0o600))
	before := checkpointTree(t, root)
	if err := c.Restore("save"); err == nil {
		t.Fatal("expected swap to fail")
	}
	if got := checkpointTree(t, root); !maps.Equal(before, got) {
		t.Fatalf("failed swap changed workspace: %v", got)
	}
	checkNoCheckpointTemps(t, state)
}

func TestWorkspaceCheckpointReadOnlyRollback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failUndo bool
	}{{"restore-live-tree", false}, {"retain-backup", true}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "a")
			cfg := WorkspaceCheckpointConfig{Root: root, StateDir: filepath.Join(dir, ".state")}
			c, err := NewWorkspaceCheckpointer(cfg)
			checkpointOK(t, err)
			t.Cleanup(func() { checkpointOK(t, removeCheckpointTree(c.root)) })
			file, last := filepath.Join(dir, "file"), filepath.Join(root, "z")
			whole := filepath.Join(dir, "whole")
			marker := filepath.Join(c.stateDir, "marker")
			checkpointOK(t, os.Mkdir(whole, 0o700))
			checkpointOK(t, os.WriteFile(filepath.Join(whole, "saved"), []byte("saved"), 0o600))
			checkpointOK(t, os.WriteFile(file, []byte("saved"), 0o600))
			checkpointOK(t, os.WriteFile(last, []byte("saved z"), 0o600))
			checkpointOK(t, os.Chmod(dir, 0o500))
			checkpointOK(t, os.Chmod(root, 0o555))
			_, err = c.Create("saved")
			checkpointOK(t, err)
			checkpointOK(t, os.Remove(filepath.Join(whole, "saved")))
			checkpointOK(t, os.WriteFile(filepath.Join(whole, "live"), []byte("live dir"), 0o600))
			checkpointOK(t, os.Chmod(whole, 0o555))
			checkpointOK(t, os.WriteFile(file, []byte("live"), 0o640))
			checkpointOK(t, os.Chmod(file, 0o640))
			checkpointOK(t, os.WriteFile(last, []byte("live z"), 0o600))
			checkpointOK(t, os.WriteFile(marker, []byte("preserved"), 0o600))
			checkpointOK(t, os.Chmod(dir, 0o555|fs.ModeSticky))
			checkpointOK(t, os.Chmod(root, 0o500))
			before := checkpointTree(t, root)
			failInstall, failUndo := errors.New("install failed"), errors.New("rollback rename failed")
			original := checkpointRename
			t.Cleanup(func() { checkpointRename = original })
			checkpointRename = func(from, to string) error {
				if to == last {
					switch parent := filepath.Base(filepath.Dir(from)); {
					case strings.HasPrefix(parent, ".tmp-"):
						checkFileContents(t, file, "saved") // A real partial install must happen first.
						backups, err := filepath.Glob(filepath.Join(c.stateDir, ".backup-*"))
						checkpointOK(t, err)
						if len(backups) != 1 {
							t.Fatalf("want one in-use backup, got %v", backups)
						}
						for _, path := range []string{filepath.Dir(from), backups[0], filepath.Join(backups[0], "a")} {
							info, err := os.Stat(path)
							checkpointOK(t, err)
							if info.Mode().Perm()&0o200 == 0 {
								t.Fatalf("temporary directory is not writable: %s (%v)", path, info.Mode())
							}
						}
						return failInstall
					case tc.failUndo && strings.HasPrefix(parent, ".backup-"):
						return failUndo
					}
				}
				return original(from, to)
			}
			err = c.Restore("saved")
			if !errors.Is(err, failInstall) || errors.Is(err, failUndo) != tc.failUndo {
				t.Fatalf("unexpected restore/rollback error: %v", err)
			}
			checkNoCheckpointTemps(t, c.stateDir)
			_, err = NewWorkspaceCheckpointer(cfg) // Startup must not sweep a failed rollback's backup.
			checkpointOK(t, err)
			backups, err := filepath.Glob(filepath.Join(c.stateDir, ".backup-*"))
			checkpointOK(t, err)
			if tc.failUndo {
				if len(backups) != 1 {
					t.Fatalf("expected a recoverable backup, got %v", backups)
				}
				checkFileContents(t, filepath.Join(backups[0], "a", "file"), "live")
				checkFileContents(t, filepath.Join(backups[0], "a", "whole", "live"), "live dir")
				checkFileContents(t, filepath.Join(backups[0], "z"), "live z")
				return
			}
			if len(backups) != 0 {
				t.Fatalf("successful rollback left backups: %v", backups)
			}
			if got := checkpointTree(t, root); !maps.Equal(before, got) {
				t.Fatalf("failed restore changed live contents or modes: got %v, want %v", got, before)
			}
			checkpointRename = original
			checkpointOK(t, c.Restore("saved"))
			for path, mode := range map[string]fs.FileMode{root: 0o555, dir: 0o500} {
				info, err := os.Stat(path)
				checkpointOK(t, err)
				if info.Mode() != fs.ModeDir|mode {
					t.Fatalf("restored %s mode %v, want %v", path, info.Mode(), fs.ModeDir|mode)
				}
			}
			checkFileContents(t, file, "saved")
			checkFileContents(t, marker, "preserved")
		})
	}
}

func TestWorkspaceCheckpointRedirectedState(t *testing.T) {
	c := checkpointFixture(t, 0)
	outside := t.TempDir()
	checkpointOK(t, os.Mkdir(filepath.Join(outside, "keep"), 0o700))
	snapshots := filepath.Join(c.stateDir, "snapshots")
	checkpointOK(t, os.Remove(snapshots))
	checkpointOK(t, os.Symlink(outside, snapshots))
	if err := c.Delete("keep"); !errors.Is(err, ErrCheckpointSymlinkEscape) {
		t.Fatalf("redirected delete: %v", err)
	}
	_, err := os.Stat(filepath.Join(outside, "keep"))
	checkpointOK(t, err)
}

func TestWorkspaceCheckpointConcurrent(t *testing.T) {
	c := checkpointFixture(t, 3)
	checkpointOK(t, os.WriteFile(filepath.Join(c.root, "file"), []byte("stable"), 0o600))
	want := checkpointTree(t, c.root)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for _, name := range []string{fmt.Sprintf("worker-%d", i), "shared", "also-shared"} {
				_, err := c.Create(name)
				if err != nil {
					t.Error(err)
					return
				}
				items, err := c.List()
				if err != nil || len(items) > 3 {
					t.Errorf("list: %v, %v", items, err)
				}
				for _, err := range []error{c.Restore(name), c.Delete(name)} {
					if err != nil && !errors.Is(err, ErrCheckpointNotFound) {
						t.Error(err)
					}
				}
			}
		})
	}
	wg.Wait()
	items, err := c.List()
	checkpointOK(t, err)
	if len(items) > 3 || !maps.Equal(want, checkpointTree(t, c.root)) {
		t.Fatalf("inconsistent final state, checkpoints: %v", items)
	}
	checkNoCheckpointTemps(t, c.stateDir)
}

func TestWorkspaceCheckpointHTTP(t *testing.T) {
	c := checkpointFixture(t, 0)
	mux := http.NewServeMux()
	const route = "/workspace/checkpoints"
	mux.HandleFunc("POST "+route, c.CreateWorkspaceCheckpoint)
	mux.HandleFunc("GET "+route, c.ListWorkspaceCheckpoints)
	mux.HandleFunc("POST "+route+"/{name}/restore", c.RestoreWorkspaceCheckpoint)
	mux.HandleFunc("DELETE "+route+"/{name}", c.DeleteWorkspaceCheckpoint)
	request := func(method, suffix, body string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, route+suffix, strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != status || status == 204 && w.Body.Len() != 0 {
			t.Fatalf("%s %s: got %d %s, want %d", method, r.URL, w.Code, w.Body, status)
		}
		return w.Body.Bytes()
	}
	const input = `{"name":"save"}`
	padded := input + strings.Repeat(" ", 4096-len(input))
	for _, body := range []string{`{"name":".bad"}`, "{", input + "{}", padded + " "} {
		request("POST", "", body, 400)
	}
	request("POST", "/a%2Fb/restore", "", 400)
	request("DELETE", "/.bad", "", 400)
	var saved WorkspaceCheckpoint
	checkpointOK(t, json.Unmarshal(request("POST", "", padded, 201), &saved))
	var list struct {
		Checkpoints []WorkspaceCheckpoint `json:"checkpoints"`
	}
	checkpointOK(t, json.Unmarshal(request("GET", "", "", 200), &list))
	if saved.Name != "save" || saved.CreatedAt.IsZero() || !slices.Equal(list.Checkpoints, []WorkspaceCheckpoint{saved}) {
		t.Fatalf("created %+v, listed %+v", saved, list)
	}
	checkpointOK(t, os.Symlink("../outside", filepath.Join(c.root, "unsafe")))
	request("POST", "", input, 422)
	request("POST", "/save/restore", "", 204)
	if got := checkpointTree(t, c.root); len(got) != 1 {
		t.Fatalf("restore left extra entries: %v", got)
	}
	request("DELETE", "/save", "", 204)
	request("POST", "/save/restore", "", 404)
	request("DELETE", "/save", "", 404)
	checkpointOK(t, json.Unmarshal(request("GET", "", "", 200), &list))
	if list.Checkpoints == nil || len(list.Checkpoints) != 0 {
		t.Fatalf("expected empty array, got %#v", list.Checkpoints)
	}
	checkpointOK(t, os.Remove(filepath.Join(c.stateDir, "snapshots")))
	request("GET", "", "", 500)
}

func benchmarkWorkspaceCheckpoint(b *testing.B) *WorkspaceCheckpointer {
	c := checkpointFixture(b, 0)
	for i := range 5 {
		dir := filepath.Join(c.root, fmt.Sprintf("pkg-%d", i))
		checkpointOK(b, os.Mkdir(dir, 0o755))
		for j := range 40 {
			path := filepath.Join(dir, fmt.Sprintf("file-%d.go", j))
			checkpointOK(b, os.WriteFile(path, []byte("package example\n"), 0o644))
		}
	}
	large := make([]byte, 1<<20)
	for i := range 2 {
		checkpointOK(b, os.WriteFile(filepath.Join(c.root, fmt.Sprintf("blob-%d", i)), large, 0o600))
	}
	return c
}

func BenchmarkWorkspaceCheckpointCreate(b *testing.B) {
	c := benchmarkWorkspaceCheckpoint(b)
	for b.Loop() {
		if _, err := c.Create("save"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWorkspaceCheckpointRestore(b *testing.B) {
	c := benchmarkWorkspaceCheckpoint(b)
	_, err := c.Create("save")
	checkpointOK(b, err)
	for b.Loop() {
		if err := c.Restore("save"); err != nil {
			b.Fatal(err)
		}
	}
}
