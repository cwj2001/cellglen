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
	for _, mode := range []string{"default", "copy-fallback", "cross-device"} {
		t.Run(mode, func(t *testing.T) {
			c := checkpointFixture(t, 0)
			switch mode {
			case "copy-fallback":
				original := ficlone
				t.Cleanup(func() { ficlone = original })
				ficlone = func(int, int) error { return errors.ErrUnsupported }
			case "cross-device":
				c.canRename = false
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
		t.Skipf("no temporary filesystem: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: t.TempDir(), StateDir: state})
	checkpointOK(t, err)
	if c.canRename {
		t.Skip("test directories share a filesystem")
	}
	dir := filepath.Join(c.root, "d1", "d2")
	checkpointOK(t, os.MkdirAll(dir, 0o700))
	checkpointOK(t, os.Symlink("../..", filepath.Join(dir, "shallow")))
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
	if data, err := os.ReadFile(live); err != nil || string(data) != "keep" {
		t.Fatalf("failed staging lost the live workspace: %v", err)
	}
	checkpointOK(t, os.Remove(bad))
	checkpointOK(t, c.Restore("saved"))
	after, err := os.Stat(c.root)
	checkpointOK(t, err)
	if os.SameFile(before, after) {
		t.Fatal("restore did not swap in the staged directory")
	}
	if target, err := os.Readlink(filepath.Join(dir, "shallow")); err != nil || target != "../.." {
		t.Fatalf("restored link: %q, %v", target, err)
	}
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
		for _, rename := range []bool{true, false} {
			root := t.TempDir()
			state := filepath.Join(root, nested)
			c, err := NewWorkspaceCheckpointer(WorkspaceCheckpointConfig{Root: root, StateDir: state})
			checkpointOK(t, err)
			c.canRename = rename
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
			checkpointOK(t, c.Restore("base"))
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
		}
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

func TestWorkspaceCheckpointRollbackRetainsBackup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires enforcement of directory write permissions")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "a")
	cfg := WorkspaceCheckpointConfig{Root: root, StateDir: filepath.Join(dir, ".state")}
	c, err := NewWorkspaceCheckpointer(cfg)
	checkpointOK(t, err)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	checkpointOK(t, os.WriteFile(filepath.Join(root, "z"), nil, 0o600))
	_, err = c.Create("saved")
	checkpointOK(t, err)
	checkpointOK(t, os.WriteFile(filepath.Join(dir, "live"), []byte("keep"), 0o600))
	// Installing "a" makes it read-only; moving "z" out of the read-only stage
	// then fails, and rollback cannot put the live file back into "a".
	saved := filepath.Join(c.snapshots, "saved")
	checkpointOK(t, os.Chmod(filepath.Join(saved, "a"), 0o555))
	checkpointOK(t, os.Chmod(saved, 0o555))
	t.Cleanup(func() { os.Chmod(saved, 0o700) })
	if err := c.Restore("saved"); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("missing rollback failure: %v", err)
	}
	checkpointOK(t, os.Chmod(dir, 0o700))
	_, err = NewWorkspaceCheckpointer(cfg) // Startup cleanup must not sweep the backup.
	checkpointOK(t, err)
	backups, err := filepath.Glob(filepath.Join(c.stateDir, "*", "a", "live"))
	checkpointOK(t, err)
	if len(backups) != 1 {
		t.Fatalf("expected one recoverable live file, got %v", backups)
	}
	if data, err := os.ReadFile(backups[0]); err != nil || string(data) != "keep" {
		t.Fatalf("lost live file: %v", err)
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
