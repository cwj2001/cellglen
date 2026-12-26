//go:build linux

package sharedfs

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func scopedGrant(name, subPath string, ro bool) []firecracker.SharedDirMountSpec {
	return []firecracker.SharedDirMountSpec{{Name: name, GuestPath: "/mnt/data", SubPath: subPath, ReadOnly: ro}}
}

func TestSubPathAdmission(t *testing.T) {
	root := t.TempDir()
	deep := strings.Repeat("a/", maxDirDepth-1) + "a"
	must(t, os.MkdirAll(root+"/"+deep, 0700))
	must(t, os.Symlink("a", root+"/alias"))
	must(t, os.WriteFile(root+"/file", nil, 0600))
	m := manager(t, ExportConfig{Name: "data", HostPath: root})
	for _, p := range []string{".", "..", "/a", "a//b", "a/", "./a", "a/./b", "a/../a", "../a", "a/..", "a\\b", "a\x00b", "a\nb", "\xff", strings.Repeat("a", 256), strings.Repeat(strings.Repeat("x", 255)+"/", 16) + "x", deep + "/b"} {
		if err := firecracker.ValidateSharedDirMounts(scopedGrant("data", p, true)); err == nil {
			t.Errorf("accepted subPath %q", p)
		}
	}
	for _, p := range []string{"alias", "alias/a", "file", "missing"} {
		grants := scopedGrant("data", p, true)
		if err := m.ValidateMounts(grants); err == nil {
			t.Errorf("admitted non-directory or symlink %q", p)
		}
		if _, err := m.NewServer("bad", grants); err == nil {
			t.Fatalf("issued grant for %q", p)
		}
	}
	for _, p := range []string{"", "a/a", deep} {
		grants := scopedGrant("data", p, false)
		data, err := json.Marshal(grants)
		must(t, err)
		var decoded []firecracker.SharedDirMountSpec
		must(t, json.Unmarshal(data, &decoded))
		if len(decoded) != 1 || decoded[0] != grants[0] || (p == "" && strings.Contains(string(data), "subPath")) {
			t.Fatalf("grant did not round-trip: %s", data)
		}
		must(t, m.ValidateMounts(decoded))
	}
	s, err := m.NewServer("vm", scopedGrant("data", deep, false))
	must(t, err)
	c := pipeClient(t, s)
	_, err = c.Hello("data")
	must(t, err)
	_, err = c.Mkdir("overflow", 0700)
	wantErr(t, err, unix.EOVERFLOW)
	_, _, err = c.Create("file", OpenFlagRdWr, 0600)
	must(t, err)
}

func TestOverlappingSubPathsSharePolicyAndKeepTheirPins(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(root+"/team/app/reports", 0700))
	must(t, os.WriteFile(root+"/team/secret", []byte("secret"), 0600))
	cfg := ExportConfig{Name: "projects", HostPath: root, MaxBytes: 8, MaxInodes: 5, MaxOpenFiles: 2}
	m := manager(t, cfg)
	connect := func(id, p string, ro bool) (*Server, *Client) {
		t.Helper()
		s, err := m.NewServer(id, scopedGrant("projects", p, ro))
		must(t, err)
		c := pipeClient(t, s)
		got, err := c.Hello("projects")
		must(t, err)
		if got != ro {
			t.Fatalf("read-only=%v on %q, want %v", got, p, ro)
		}
		return s, c
	}
	_, team := connect("team", "team", false)
	_, app := connect("app", "team/app", true)
	s, reports := connect("reports", "team/app/reports", false)
	pin := s.grants["projects"].root
	h, _, err := reports.Create("out", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = reports.Write(h, 0, []byte("ok"))
	must(t, err)
	reader, err := app.Open("reports/out", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, app, reader, "ok")
	_, err = app.Write(reader, 0, []byte("no"))
	wantErr(t, err, unix.EROFS)
	_, err = team.Open("secret", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	must(t, app.Release(reader))
	_, _, err = team.Create("other", OpenFlagRdWr, 0600)
	wantErr(t, err, unix.ENOSPC)
	_, err = team.Setattr("app/reports/out", 0, Changes{Valid: SetSize, Size: 3})
	wantErr(t, err, unix.ENOSPC)
	_, err = reports.Lookup("secret")
	wantErr(t, err, unix.ENOENT)
	must(t, team.Rename("app/reports", "app/old", 0))
	must(t, os.Mkdir(root+"/team/app/reports", 0700))
	must(t, os.WriteFile(root+"/team/app/reports/out", []byte("replaced"), 0600))
	must(t, m.Reload(enabledExports(cfg)))
	must(t, reports.Release(h))
	fresh, err := reports.Open("out", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, reports, fresh, "ok")
	must(t, m.StopSandbox("reports"))
	wantErr(t, unix.Fstat(pin, &unix.Stat_t{}), unix.EBADF)
	reader, err = app.Open("old/out", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, app, reader, "ok")
}

func TestMovedSubPathKeepsExportDepthLimit(t *testing.T) {
	root := t.TempDir()
	deep := strings.Repeat("d/", maxDirDepth-2) + "d"
	must(t, os.MkdirAll(root+"/"+deep+"/empty", 0700))
	must(t, os.Mkdir(root+"/team", 0700))
	cfg := ExportConfig{Name: "data", HostPath: root}
	m := manager(t, cfg)
	s, err := m.NewServer("scoped", scopedGrant("data", "team", false))
	must(t, err)
	narrow := pipeClient(t, s)
	_, err = narrow.Hello("data")
	must(t, err)
	wide := mount(t, m, "wide", false)
	must(t, wide.Rename("team", deep+"/empty", unix.RENAME_EXCHANGE))
	_, err = narrow.Mkdir("too-deep", 0700)
	wantErr(t, err, unix.EOVERFLOW)
	_, _, err = narrow.Create("allowed", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = wide.Lookup(deep + "/empty/allowed")
	must(t, err)
	must(t, wide.Rename(deep+"/empty", "moved", 0))
	_, err = narrow.Mkdir("now-allowed", 0700)
	must(t, err)
	must(t, m.Close())
	manager(t, cfg) // Neither move nor operations through the pin broke startup.
}

func TestSameExportSubPathGrants(t *testing.T) {
	root, replacement := t.TempDir(), t.TempDir()
	cfg := ExportConfig{Name: "projects", HostPath: root}
	mounts := []firecracker.SharedDirMountSpec{
		{Name: "projects", MountID: "source", SubPath: "team/source", GuestPath: "/workspace"},
		{Name: "projects", MountID: "dependencies", SubPath: "team/dependencies", GuestPath: "/dependencies", ReadOnly: true},
		{Name: "projects", MountID: "reports", SubPath: "team/reports", GuestPath: "/reports"},
		{Name: "projects", MountID: "documents", SubPath: "team/documents", GuestPath: "/documents", ReadOnly: true},
	}
	pins := []string{root}
	for _, spec := range mounts {
		dir := root + "/" + spec.SubPath
		must(t, os.MkdirAll(dir, 0700))
		must(t, os.WriteFile(dir+"/input", []byte(spec.SubPath), 0600))
		pins = append(pins, dir)
	}
	m := manager(t, cfg)
	socketDir := t.TempDir()
	s, err := m.ServeSandbox(t.Context(), "vm", socketDir+"/vm.sock", mounts)
	must(t, err)
	e := m.exports["projects"]
	if e.refs != 4 {
		t.Fatalf("export refs with four grants = %d, want 4", e.refs)
	}
	checkExportFDs(t, root, pins...)

	must(t, os.MkdirAll(replacement+"/team/source", 0700))
	must(t, os.WriteFile(replacement+"/team/source/input", []byte("replacement"), 0600))
	must(t, m.Reload(enabledExports(DefaultExportConfig("projects", replacement))))
	if e.refs != 4 {
		t.Fatalf("retired export refs after reload = %d, want 4", e.refs)
	}
	checkExportFDs(t, root, pins...)

	_, err = pipeClient(t, s).Hello("projects")
	wantErr(t, err, unix.EACCES)
	for _, spec := range mounts {
		c := pipeClient(t, s)
		ro, err := c.Hello(spec.MountID)
		must(t, err)
		if ro != spec.ReadOnly {
			t.Fatalf("grant %q read-only = %v, want %v", spec.MountID, ro, spec.ReadOnly)
		}
		h, err := c.Open("input", OpenFlagRdOnly)
		must(t, err)
		checkRead(t, c, h, spec.SubPath)
		if spec.ReadOnly {
			_, err = c.Write(h, 0, []byte("no"))
			wantErr(t, err, unix.EROFS)
		}
		must(t, c.Release(h))

		name := spec.MountID + "-only"
		h, _, err = c.Create(name, OpenFlagRdWr, 0600)
		if spec.ReadOnly {
			wantErr(t, err, unix.EROFS)
			continue
		}
		must(t, err)
		_, err = c.Write(h, 0, []byte(name))
		must(t, err)
		must(t, c.Release(h))
		got, err := os.ReadFile(root + "/" + spec.SubPath + "/" + name)
		must(t, err)
		if string(got) != name {
			t.Fatalf("grant %q wrote %q, want %q", spec.MountID, got, name)
		}
	}
	reports := pipeClient(t, s)
	_, err = reports.Hello("reports")
	must(t, err)
	_, err = reports.Lookup("source-only")
	wantErr(t, err, unix.ENOENT)

	// The replacement's export policy applies to new grants, not the four above.
	wantErr(t, m.ValidateMounts(mounts[1:]), unix.EROFS) // RO first, then RW.
	_, err = m.ServeSandbox(t.Context(), "later", socketDir+"/later.sock", mounts[:1])
	wantErr(t, err, unix.EROFS)
	later, err := m.NewServer("later", mounts[:1])
	must(t, err)
	c := pipeClient(t, later)
	ro, err := c.Hello("source")
	must(t, err)
	if !ro {
		t.Fatal("NewServer did not clamp the RW request to the export's RO policy")
	}
	h, err := c.Open("input", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, c, h, "replacement")
	_, err = c.Write(h, 0, []byte("no"))
	wantErr(t, err, unix.EROFS)
	must(t, c.Release(h))

	must(t, s.Close())
	if e.refs != 0 {
		t.Fatalf("retired export refs after close = %d, want 0", e.refs)
	}
	checkExportFDs(t, root)
	must(t, m.Close())
	checkExportFDs(t, replacement)
}

func TestNestedSameExportSubPathGrants(t *testing.T) {
	const childDir = "modules/search"
	const repoIndex = childDir + "/index.ts"
	for _, tc := range []struct {
		name           string
		childReadOnly  bool
		exportReadOnly bool
	}{
		{name: "read-write-child"},
		{name: "read-only-child", childReadOnly: true},
		{name: "read-only-export", exportReadOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			repoDir := root + "/demo"
			workDir := repoDir + "/" + childDir
			must(t, os.MkdirAll(workDir, 0700))
			must(t, os.WriteFile(repoDir+"/README", []byte("repo"), 0600))
			must(t, os.WriteFile(workDir+"/index.ts", []byte("old"), 0600))
			m := manager(t, ExportConfig{
				Name: "projects", HostPath: root, ReadOnly: tc.exportReadOnly,
				MaxBytes: 10, MaxInodes: 6, MaxOpenFiles: 1,
			})
			mounts := []firecracker.SharedDirMountSpec{
				{Name: "projects", MountID: "repo", SubPath: "demo", GuestPath: "/repo", ReadOnly: true},
				{Name: "projects", MountID: "work", SubPath: "demo/" + childDir, GuestPath: "/work", ReadOnly: tc.childReadOnly},
			}
			if tc.childReadOnly {
				mounts[0], mounts[1] = mounts[1], mounts[0]
			}
			socket := t.TempDir() + "/vm.sock"
			var s *Server
			var err error
			if tc.exportReadOnly {
				wantErr(t, m.ValidateMounts(mounts), unix.EROFS)
				_, err = m.ServeSandbox(t.Context(), "vm", socket, mounts)
				wantErr(t, err, unix.EROFS)
				s, err = m.NewServer("vm", mounts)
			} else {
				must(t, m.ValidateMounts(mounts))
				s, err = m.ServeSandbox(t.Context(), "vm", socket, mounts)
			}
			must(t, err)
			e := m.exports["projects"]
			if e.refs != 2 {
				t.Fatalf("export refs with two grants = %d, want 2", e.refs)
			}
			checkExportFDs(t, root, root, repoDir, workDir)

			connect := func(key string, readOnly bool) *Client {
				t.Helper()
				c := pipeClient(t, s)
				ro, err := c.Hello(key)
				must(t, err)
				if ro != readOnly {
					t.Fatalf("read-only = %v, want %v", ro, readOnly)
				}
				return c
			}
			workReadOnly := tc.childReadOnly || tc.exportReadOnly
			repo, work := connect("repo", true), connect("work", workReadOnly)
			checkRO := func(c *Client, path, contents string) {
				t.Helper()
				h, err := c.Open(path, OpenFlagRdOnly)
				must(t, err)
				checkRead(t, c, h, contents)
				_, err = c.Write(h, 0, []byte("no"))
				wantErr(t, err, unix.EROFS)
				must(t, c.Release(h))

				_, err = c.Open(path, OpenFlagRdWr)
				wantErr(t, err, unix.EROFS)
				_, _, err = c.Create(path+".new", OpenFlagRdWr, 0600)
				wantErr(t, err, unix.EROFS)
				wantErr(t, c.Rename(path, path+".new", 0), unix.EROFS)
				wantErr(t, c.Unlink(path), unix.EROFS)
			}
			checkRO(repo, "README", "repo")
			checkRO(repo, repoIndex, "old")

			if workReadOnly {
				a, err := repo.Lookup(repoIndex)
				must(t, err)
				b, err := work.Lookup("index.ts")
				must(t, err)
				if a.Ino != b.Ino {
					t.Fatalf("index.ts inode differs: /repo has %d, /work has %d", a.Ino, b.Ino)
				}
				checkRO(work, "index.ts", "old")
			} else {
				checkQuota := func(freeBytes int64) {
					t.Helper()
					st, err := work.Statfs()
					must(t, err)
					if st.FreeBytes != freeBytes || st.FreeInodes != 1 {
						t.Fatalf("statfs %+v, want %d free bytes and 1 free inode", st, freeBytes)
					}
				}
				checkQuota(3)
				h, err := repo.Open("README", OpenFlagRdOnly)
				must(t, err)
				_, err = work.Open("index.ts", OpenFlagRdWr)
				wantErr(t, err, unix.EMFILE)
				must(t, repo.Release(h))

				h, err = work.Open("index.ts", OpenFlagRdWr)
				must(t, err)
				const updated = "newest"
				_, err = work.Write(h, 0, []byte(updated))
				must(t, err)
				_, err = work.Write(h, int64(len(updated)), []byte("!"))
				wantErr(t, err, unix.ENOSPC)
				checkQuota(0)
				must(t, work.Fsync(h))
				must(t, work.Release(h))

				h, err = repo.Open(repoIndex, OpenFlagRdOnly)
				must(t, err)
				checkRead(t, repo, h, updated)
				must(t, repo.Release(h))
			}

			must(t, s.Close())
			if e.refs != 0 {
				t.Fatalf("export refs after close = %d, want 0", e.refs)
			}
			checkExportFDs(t, root, root)
		})
	}
}

func TestSameExportSubPathPartialGrantRollsBack(t *testing.T) {
	root := t.TempDir()
	must(t, os.Mkdir(root+"/first", 0700))
	must(t, os.Mkdir(root+"/second", 0700))
	m := manager(t, ExportConfig{Name: "projects", HostPath: root})
	mounts := []firecracker.SharedDirMountSpec{
		{Name: "projects", MountID: "first", SubPath: "first", GuestPath: "/first"},
		{Name: "projects", MountID: "second", SubPath: "second", GuestPath: "/second"},
		{Name: "projects", MountID: "third", SubPath: "missing", GuestPath: "/third"},
	}
	_, err := m.NewServer("vm", mounts)
	wantErr(t, err, unix.ENOENT)
	if refs := m.exports["projects"].refs; refs != 0 {
		t.Fatalf("export refs after failed third pin = %d, want 0", refs)
	}
	checkExportFDs(t, root, root)
}

func checkExportFDs(t *testing.T, root string, want ...string) {
	t.Helper()
	remaining := make(map[string]bool, len(want))
	for _, path := range want {
		remaining[path] = true
	}
	const procFD = "/proc/self/fd/"
	entries, err := os.ReadDir(procFD)
	must(t, err)
	for _, entry := range entries {
		target, err := os.Readlink(procFD + entry.Name())
		if os.IsNotExist(err) {
			continue // The descriptor may have closed since ReadDir.
		}
		must(t, err)
		if target == root || strings.HasPrefix(target, root+"/") {
			if !remaining[target] {
				t.Errorf("unexpected open descriptor for %q", target)
			}
			delete(remaining, target)
		}
	}
	if len(remaining) != 0 {
		t.Errorf("missing open descriptors for %v", remaining)
	}
}

func TestSubPathPartialGrantRollsBack(t *testing.T) {
	cfg := ExportConfig{Name: "data", HostPath: t.TempDir()}
	must(t, os.Mkdir(cfg.HostPath+"/good", 0700))
	other := ExportConfig{Name: "other", HostPath: t.TempDir()}
	m := manager(t, cfg, other)
	mounts := append(scopedGrant("data", "good", false), firecracker.SharedDirMountSpec{Name: "other", GuestPath: "/mnt/other", SubPath: "missing"})
	_, err := m.NewServer("vm", mounts)
	wantErr(t, err, unix.ENOENT)
	cfg.MaxBytes = 10
	must(t, m.Reload(enabledExports(cfg, other)))
	_, err = m.NewServer("vm", mounts[:1])
	must(t, err)
}
