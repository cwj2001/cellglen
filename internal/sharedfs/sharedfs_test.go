//go:build linux

package sharedfs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func manager(t *testing.T, exports ...ExportConfig) *Manager {
	t.Helper()
	m, err := NewManager(Config{Enabled: true, Exports: exports})
	must(t, err)
	t.Cleanup(func() { must(t, m.Close()) })
	return m
}

func grantFor(name string, ro bool) []firecracker.SharedDirMountSpec {
	return []firecracker.SharedDirMountSpec{{Name: name, GuestPath: "/mnt/data", ReadOnly: ro}}
}

func pipeClient(t *testing.T, s *Server) *Client {
	t.Helper()
	host, guest := net.Pipe()
	go s.ServeConn(host)
	c := NewClient(guest)
	t.Cleanup(func() { c.Close() })
	return c
}

func mount(t *testing.T, m *Manager, id string, ro bool) *Client {
	t.Helper()
	s, err := m.NewServer(id, grantFor("data", ro))
	must(t, err)
	c := pipeClient(t, s)
	_, err = c.Hello("data")
	must(t, err)
	return c
}

func TestDisabledAndConfig(t *testing.T) {
	m, err := NewManager(Config{Exports: []ExportConfig{{Name: "data", HostPath: "/does-not-exist"}}})
	must(t, err)
	defer m.Close()
	_, err = m.NewServer("vm", grantFor("data", false))
	wantErr(t, err, ErrDisabled)
	socket := filepath.Join(t.TempDir(), "test.sock")
	_, err = m.ServeSandbox(t.Context(), "vm", socket, grantFor("data", false))
	wantErr(t, err, ErrDisabled)
	_, err = os.Stat(socket)
	wantErr(t, err, os.ErrNotExist)
	var cfg ExportConfig
	must(t, json.Unmarshal([]byte(`{"name":"data","hostPath":"/data"}`), &cfg))
	if !cfg.ReadOnly || cfg.MaxBytes <= 0 || cfg.MaxInodes <= 0 || cfg.MaxOpenFiles <= 0 {
		t.Fatalf("unsafe defaults: %+v", cfg)
	}
	if json.Unmarshal([]byte(`{"readOnly":false,"maxByets":2}`), &cfg) == nil {
		t.Fatal("accepted misspelled limit")
	}
	root := t.TempDir()
	must(t, os.Mkdir(root+"/child", 0700))
	must(t, os.WriteFile(root+"/file", []byte("full"), 0600))
	alias := t.TempDir() + "/alias"
	must(t, os.Symlink(root, alias))
	for _, p := range []string{"", "/", "relative", root + "/", root + "/../child", root + "/file", alias, alias + "/child"} {
		bad, err := NewManager(Config{Enabled: true, Exports: []ExportConfig{{Name: "data", HostPath: p}}})
		if err == nil {
			bad.Close()
			t.Fatalf("accepted %q", p)
		}
	}
	for _, cfg := range []ExportConfig{{Name: "data", HostPath: root, MaxBytes: -1}, {Name: "data", HostPath: root, MaxInodes: -1}, {Name: "data", HostPath: root, MaxOpenFiles: -1}, {Name: "Bad", HostPath: root}, {Name: "data", HostPath: root, MaxBytes: 3}, {Name: "data", HostPath: root, MaxInodes: 1}} {
		bad, err := NewManager(Config{Enabled: true, Exports: []ExportConfig{cfg}})
		if err == nil {
			bad.Close()
			t.Fatalf("accepted %+v", cfg)
		}
	}
	for _, other := range []ExportConfig{{Name: "data", HostPath: t.TempDir()}, {Name: "alias", HostPath: root}, {Name: "other", HostPath: root + "/child"}} {
		bad, err := NewManager(Config{Enabled: true, Exports: []ExportConfig{{Name: "data", HostPath: root}, other}})
		if err == nil {
			bad.Close()
			t.Fatalf("accepted overlapping exports: %+v", other)
		}
	}
	must(t, m.Reload(Config{Enabled: true, Exports: []ExportConfig{DefaultExportConfig("data", root)}}))
	c := mount(t, m, "enabled", true)
	_, err = c.Lookup("file")
	must(t, err)
}

func TestConfinedOperationsAndPinnedRoot(t *testing.T) {
	parent, outside := t.TempDir(), t.TempDir()
	root := parent + "/export"
	must(t, os.Mkdir(root, 0700))
	must(t, os.WriteFile(outside+"/secret", []byte("outside"), 0600))
	must(t, os.WriteFile(root+"/safe", []byte("inside"), 0600))
	must(t, os.Link(outside+"/secret", root+"/hard"))
	must(t, os.Symlink(outside, root+"/escape"))
	must(t, os.Symlink("safe", root+"/link"))
	must(t, unix.Mkfifo(root+"/pipe", 0600))
	ln, err := net.Listen("unix", root+"/socket")
	must(t, err)
	defer ln.Close()
	m := manager(t, ExportConfig{Name: "data", HostPath: root})
	c := mount(t, m, "vm", false)
	must(t, os.Rename(root, parent+"/pinned"))
	must(t, os.Symlink(outside, root))
	h, err := c.Open("link", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, c, h, "inside")
	must(t, c.Release(h))
	for _, p := range []string{"", "..", "../secret", "/secret", "a/../../secret", "a/../safe", "./safe", "a//file", "a\\b", "safe\x00", "escape/secret", "hard", "pipe", "socket", strings.Repeat("x", MaxPathSize+1)} {
		if _, err := c.Lookup(p); err == nil {
			t.Errorf("lookup %q", p)
		}
		if _, err := c.Open(p, OpenFlagRdWr|OpenFlagTrunc); err == nil {
			t.Errorf("opened %q", p)
		}
		if _, err := c.Setattr(p, 0, Changes{Valid: SetSize}); err == nil {
			t.Errorf("truncated %q", p)
		}
		if err := c.Rename(p, "pwn", 0); err == nil {
			t.Errorf("renamed %q", p)
		}
		if err := c.Rename("safe", p, 0); err == nil {
			t.Errorf("overwrote %q", p)
		}
		if err := c.Unlink(p); err == nil {
			t.Errorf("unlinked %q", p)
		}
	}
	for _, p := range []string{"escape/new", "../new", "/new", "escape/../new"} {
		if _, _, err := c.Create(p, OpenFlagRdWr, 0600); err == nil {
			t.Errorf("created %q", p)
		}
		if _, err := c.Mkdir(p, 0700); err == nil {
			t.Errorf("mkdir %q", p)
		}
		if err := c.Rmdir(p); err == nil {
			t.Errorf("rmdir %q", p)
		}
	}
	for _, typ := range []uint32{unix.S_IFLNK, unix.S_IFSOCK, unix.S_IFIFO, unix.S_IFBLK, unix.S_IFCHR, unix.S_IFDIR} {
		_, _, err := c.Create("special", OpenFlagRdWr, typ|0777)
		wantErr(t, err, unix.EPERM)
	}
	h, a, err := c.Create("new", OpenFlagRdWr, 07777)
	must(t, err)
	if a.Mode&07000 != 0 {
		t.Fatal("privileged create")
	}
	_, err = c.Setattr("", h, Changes{Valid: SetMode | SetMtime, Mode: 07777, Mtime: 123456789})
	must(t, err)
	must(t, c.Release(h))
	_, err = c.Mkdir("dir", 07777)
	must(t, err)
	for _, name := range []string{"new", "dir"} {
		st, err := os.Stat(parent + "/pinned/" + name)
		must(t, err)
		if st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Fatal("host privilege bits set")
		}
		if name == "new" && st.ModTime().UnixNano() != 123456789 {
			t.Error("mtime not set")
		}
	}
	secret, err := os.ReadFile(outside + "/secret")
	must(t, err)
	if string(secret) != "outside" {
		t.Fatal("outside data changed")
	}
	_, err = os.Stat(outside + "/new")
	wantErr(t, err, os.ErrNotExist)
}

func TestReadOnlyPolicies(t *testing.T) {
	for _, exportRO := range []bool{true, false} {
		root := t.TempDir()
		must(t, os.WriteFile(root+"/file", []byte("abc"), 0600))
		m := manager(t, ExportConfig{Name: "data", HostPath: root, ReadOnly: exportRO})
		s, err := m.NewServer("vm", grantFor("data", !exportRO))
		must(t, err)
		c := pipeClient(t, s)
		ro, err := c.Hello("data")
		must(t, err)
		if !ro {
			t.Fatal("host failed to communicate read-only grant")
		}
		stats, err := c.Statfs()
		must(t, err)
		if stats.FreeBytes != 0 || stats.FreeInodes != 0 {
			t.Fatalf("read-only grant advertised writable capacity: %+v", stats)
		}
		h, err := c.Open("file", OpenFlagRdOnly)
		must(t, err)
		for _, flags := range []uint32{OpenFlagWrOnly, OpenFlagRdWr, OpenFlagTrunc, OpenFlagAppend, OpenFlagCreate} {
			_, err := c.Open("file", flags)
			wantErr(t, err, unix.EROFS)
		}
		_, err = c.Write(h, 0, []byte("x"))
		wantErr(t, err, unix.EROFS)
		_, _, err = c.Create("new", OpenFlagRdOnly, 0600)
		wantErr(t, err, unix.EROFS)
		_, err = c.Mkdir("dir", 0700)
		wantErr(t, err, unix.EROFS)
		wantErr(t, c.Unlink("file"), unix.EROFS)
		wantErr(t, c.Rmdir("dir"), unix.EROFS)
		wantErr(t, c.Rename("file", "else", 0), unix.EROFS)
		for _, valid := range []uint32{SetSize, SetMode, SetAtime, SetMtime, SetAtimeNow, SetMtimeNow} {
			_, err = c.Setattr("file", 0, Changes{Valid: valid})
			wantErr(t, err, unix.EROFS)
		}
		buf, err := c.Read(h, 0, 10)
		must(t, err)
		if string(buf) != "abc" {
			t.Fatal("read-only file changed")
		}
	}
}

func TestReadOnlySkipsStartupScanButConfinesRuntime(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	deep := strings.Repeat("d/", maxDirDepth-1) + "d"
	overflow := deep + "/overflow"
	must(t, os.MkdirAll(root+"/"+overflow, 0700))
	must(t, os.WriteFile(root+"/"+overflow+"/hidden", []byte("hidden"), 0600))
	must(t, os.WriteFile(root+"/"+deep+"/file", []byte("allowed"), 0600))
	must(t, os.Truncate(root+"/"+deep+"/file", DefaultMaxBytes+1))
	must(t, os.WriteFile(outside+"/secret", []byte("outside"), 0600))
	must(t, os.Symlink(outside, root+"/link"))
	must(t, os.Link(outside+"/secret", root+"/hard"))
	must(t, unix.Mkfifo(root+"/pipe", 0600))

	alias := outside + "/alias"
	must(t, os.Symlink(root, alias))
	if m, err := NewManager(Config{Enabled: true, Exports: []ExportConfig{DefaultExportConfig("data", alias)}}); err == nil {
		m.Close()
		t.Fatal("read-only export followed a symlink while pinning its root")
	}

	m := manager(t, ExportConfig{
		Name: "data", HostPath: root, ReadOnly: true,
		MaxBytes: 1, MaxInodes: 1, MaxOpenFiles: 1,
	})
	a, b := mount(t, m, "a", true), mount(t, m, "b", true)
	stats, err := a.Statfs()
	must(t, err)
	if stats.FreeBytes != 0 || stats.FreeInodes != 0 || stats.Bytes != 1 || stats.Inodes != 1 {
		t.Fatalf("unscanned tree advertised its limits as free space: %+v", stats)
	}
	h, err := a.Open(deep+"/file", OpenFlagRdOnly)
	must(t, err)
	data, err := a.Read(h, 0, 7)
	must(t, err)
	if string(data) != "allowed" {
		t.Fatalf("file at the depth boundary: %q", data)
	}
	_, err = b.Open(deep, OpenFlagDirectory)
	wantErr(t, err, unix.EMFILE)
	must(t, a.Release(h))
	h, err = b.Open(deep, OpenFlagDirectory)
	must(t, err)
	must(t, b.Release(h))

	for _, p := range []string{overflow, overflow + "/hidden"} {
		_, err := a.Lookup(p)
		wantErr(t, err, unix.EOVERFLOW)
		_, err = a.Open(p, OpenFlagRdOnly)
		wantErr(t, err, unix.EOVERFLOW)
	}
	_, err = a.Open(overflow, OpenFlagDirectory)
	wantErr(t, err, unix.EOVERFLOW)
	for p, want := range map[string]error{
		"../secret": unix.EINVAL, "link/secret": unix.EXDEV, "hard": unix.EPERM, "pipe": unix.EPERM,
	} {
		_, err := a.Lookup(p)
		wantErr(t, err, want)
		_, err = a.Open(p, OpenFlagRdOnly)
		wantErr(t, err, want)
	}

	// With ample quota, the same pre-existing depth still prevents
	// writable startup. The read-only pass did not inspect the subtree.
	writable, err := NewManager(Config{Enabled: true, Exports: []ExportConfig{{
		Name: "data", HostPath: root, MaxBytes: 2 * DefaultMaxBytes,
	}}})
	if writable != nil {
		t.Cleanup(func() { must(t, writable.Close()) })
	}
	wantErr(t, err, unix.EOVERFLOW)
}

func TestSharedQuotaTransactions(t *testing.T) {
	root := t.TempDir()
	must(t, os.Mkdir(root+"/dir", 0700))
	must(t, os.WriteFile(root+"/dir/seed", []byte("seed"), 0600))
	m := manager(t, ExportConfig{Name: "data", HostPath: root, MaxBytes: 12, MaxInodes: 4})
	a, b := mount(t, m, "a", false), mount(t, m, "b", false)
	check := func(bytes, inodes int64) {
		t.Helper()
		st, err := b.Statfs()
		must(t, err)
		if st.FreeBytes != bytes || st.FreeInodes != inodes {
			t.Fatalf("statfs %+v, want free %d/%d", st, bytes, inodes)
		}
	}
	check(8, 2)
	ha, _, err := a.Create("a", OpenFlagRdWr, 0600)
	must(t, err)
	hb, _, err := b.Create("b", OpenFlagRdWr, 0600)
	must(t, err)
	_, _, err = a.Create("c", OpenFlagRdWr, 0600)
	wantErr(t, err, unix.ENOSPC)
	_, err = b.Mkdir("newdir", 0700)
	wantErr(t, err, unix.ENOSPC)
	start, result := make(chan struct{}), make(chan error, 2)
	for client, h := range map[*Client]uint64{a: ha, b: hb} {
		go func() { <-start; _, err := client.Write(h, 7, []byte("x")); result <- err }()
	}
	close(start)
	x, y := <-result, <-result
	if x != nil {
		x, y = y, x
	}
	must(t, x)
	wantErr(t, y, unix.ENOSPC)
	check(0, 0)
	_, err = b.Setattr("dir/seed", 0, Changes{Valid: SetSize, Size: 5})
	wantErr(t, err, unix.ENOSPC)
	_, err = a.Setattr("dir/seed", 0, Changes{Valid: SetSize, Size: 2})
	must(t, err)
	check(2, 0)
	must(t, b.Unlink("dir/seed"))
	must(t, a.Rmdir("dir"))
	check(4, 2)
	must(t, a.Unlink("a"))
	must(t, b.Unlink("b"))
	check(4, 2) // unlinked but still open: no quota bypass
	must(t, a.Release(ha))
	must(t, b.Release(hb))
	check(12, 4)
	for _, p := range []string{"a", "b"} {
		h, _, err := a.Create(p, OpenFlagRdWr|OpenFlagAppend, 0600)
		must(t, err)
		_, err = a.Write(h, 1000, []byte("abcd"))
		must(t, err)
		must(t, a.Release(h))
	}
	wantErr(t, b.Rename("a", "b", unix.RENAME_NOREPLACE), unix.EEXIST)
	must(t, b.Rename("a", "b", 0))
	check(8, 3)
	_, err = a.Open("b", OpenFlagWrOnly|OpenFlagTrunc)
	must(t, err)
	check(12, 3)
}

func TestCheckedOpenAndSetattrAfterReplacement(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(root+"/old", []byte("old"), 0600))
	must(t, os.WriteFile(root+"/next", []byte("new data"), 0600))
	m := manager(t, ExportConfig{Name: "data", HostPath: root, MaxBytes: 11, MaxOpenFiles: 1})
	a, b := mount(t, m, "a", false), mount(t, m, "b", false)
	old, err := a.Lookup("old")
	must(t, err)
	must(t, b.Rename("next", "old", 0))
	next, err := b.Lookup("old")
	must(t, err)
	for _, flags := range []uint32{OpenFlagRdOnly, OpenFlagWrOnly | OpenFlagTrunc} {
		_, err := a.Open("old", flags, old.Ino)
		wantErr(t, err, unix.ESTALE)
	}
	changes := Changes{Valid: SetSize | SetMode | SetMtime, Size: 1, Mode: 0400, Mtime: 123}
	_, err = a.Setattr("old", 0, changes, old.Ino)
	wantErr(t, err, unix.ESTALE)
	after, err := b.Lookup("old")
	must(t, err)
	st, err := b.Statfs()
	must(t, err)
	if after != next || st.FreeBytes != 3 {
		t.Fatalf("stale request changed replacement or quota: before=%+v after=%+v stats=%+v", next, after, st)
	}
	_, err = a.Setattr("old", 0, Changes{Valid: SetSize, Size: 4}, next.Ino)
	must(t, err)
	h, err := a.Open("old", OpenFlagRdWr|OpenFlagTrunc, next.Ino)
	must(t, err)
	must(t, a.Release(h))
	st, err = b.Statfs()
	must(t, err)
	if st.FreeBytes != 11 {
		t.Fatalf("checked truncation leaked quota: %+v", st)
	}
	_, err = b.Open("old", 1<<31, 0)
	wantErr(t, err, unix.EINVAL)
}

func TestOpenLimitSharedAcrossSandboxesNotExports(t *testing.T) {
	m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir(), MaxOpenFiles: 1},
		ExportConfig{Name: "other", HostPath: t.TempDir(), MaxOpenFiles: 3})
	s, err := m.NewServer("one", append(grantFor("data", false), firecracker.SharedDirMountSpec{Name: "other", GuestPath: "/other"}))
	must(t, err)
	a, other := pipeClient(t, s), pipeClient(t, s)
	_, err = a.Hello("data")
	must(t, err)
	_, err = other.Hello("other")
	must(t, err)
	b := mount(t, m, "two", false)
	_, err = a.Open("missing", OpenFlagRdOnly)
	wantErr(t, err, unix.ENOENT)
	h, _, err := a.Create("file", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = b.Open("file", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	for range 2 {
		_, err = other.Open(".", OpenFlagDirectory)
		must(t, err)
	}
	_, err = other.Open(".", OpenFlagDirectory)
	wantErr(t, err, unix.EMFILE)
	must(t, a.Release(h))
	_, err = b.Open("file", OpenFlagRdOnly)
	must(t, err)
	must(t, m.StopSandbox("two"))
	_, err = a.Open("file", OpenFlagRdOnly)
	must(t, err)
}

func TestSandboxOpenLimitAcrossStreamsAndSubPathReload(t *testing.T) {
	root := t.TempDir()
	must(t, os.Mkdir(root+"/scope", 0700))
	cfg := ExportConfig{Name: "data", HostPath: root, MaxOpenFiles: 4}
	m := manager(t, cfg)
	noisy, err := m.NewServer("noisy", scopedGrant("data", "scope", false))
	must(t, err)
	a := pipeClient(t, noisy)
	_, err = a.Hello("data")
	must(t, err)

	// Wait for this individual stream's teardown without stopping its sandbox.
	host, guest := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- noisy.ServeConn(host) }()
	other := NewClient(guest)
	defer other.Close()
	_, err = other.Hello("data")
	must(t, err)
	_, err = other.Open("missing", OpenFlagRdOnly)
	wantErr(t, err, unix.ENOENT)
	h, _, err := a.Create("seed", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = other.Open(".", OpenFlagDirectory)
	must(t, err)
	_, _, err = a.Create("over", OpenFlagRdWr, 0600)
	wantErr(t, err, unix.EMFILE)
	_, err = a.Lookup("over")
	wantErr(t, err, unix.ENOENT)

	must(t, m.Reload(Config{}))
	must(t, m.Reload(enabledExports(cfg)))
	readOnly := cfg
	readOnly.ReadOnly = true
	must(t, m.Reload(enabledExports(readOnly)))
	sibling := mount(t, m, "sibling", true)
	r, err := sibling.Open("scope/seed", OpenFlagRdOnly)
	must(t, err)
	r2, err := sibling.Open("scope", OpenFlagDirectory)
	must(t, err)
	third := mount(t, m, "third", true)
	_, err = third.Open("scope/seed", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)

	must(t, sibling.Release(r2))
	_, err = a.Open("seed", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE) // The export has room; this sandbox does not.
	must(t, other.Close())
	must(t, <-done)
	h2, err := a.Open("seed", OpenFlagRdOnly)
	must(t, err)
	must(t, a.Release(h2))
	must(t, a.Release(h))
	h, err = a.Open("seed", OpenFlagRdOnly)
	must(t, err)
	h2, err = a.Open("seed", OpenFlagRdOnly)
	must(t, err)
	must(t, m.StopSandbox("noisy")) // Releases both handles and this identity's count.
	replacement := mount(t, m, "noisy", true)
	_, err = replacement.Open("scope/seed", OpenFlagRdOnly)
	must(t, err)
	_, err = replacement.Open("scope/seed", OpenFlagRdOnly)
	must(t, err)
	must(t, sibling.Release(r))
}

func TestGuestModeFloorSurvivesHostUmaskAndRepin(t *testing.T) {
	// Linux umask is process-wide; an isolated copy of this test binary can
	// exercise a real restrictive umask without changing it for the suite.
	const child = "CELLGLEN_SHAREDFS_TEST_MODE_UMASK"
	if os.Getenv(child) == "" {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuestModeFloorSurvivesHostUmaskAndRepin$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("restrictive umask subprocess: %v\n%s", err, out)
		}
		return
	}

	root := t.TempDir()
	cfg := ExportConfig{Name: "data", HostPath: root}
	m := manager(t, cfg)
	c := mount(t, m, "vm", false)
	checkMode := func(p string, got Attr, want uint32) {
		t.Helper()
		st, err := os.Stat(filepath.Join(root, p))
		must(t, err)
		if got.Mode&0777 != want || uint32(st.Mode().Perm()) != want {
			t.Fatalf("%q permissions: guest %#o, host %#o, want %#o", p, got.Mode&0777, st.Mode().Perm(), want)
		}
	}

	oldMask := unix.Umask(0777)
	defer unix.Umask(oldMask)
	rootAttr, err := c.Setattr(".", 0, Changes{Valid: SetMode, Mode: 0})
	must(t, err)
	checkMode(".", rootAttr, 0700)
	dir, err := c.Mkdir("dir", 0011)
	must(t, err)
	checkMode("dir", dir, 0700)
	leaf, err := c.Mkdir("dir/leaf", 0)
	must(t, err)
	checkMode("dir/leaf", leaf, 0700)
	h, file, err := c.Create("dir/leaf/file", OpenFlagRdWr, 0)
	must(t, err)
	checkMode("dir/leaf/file", file, 0600)
	file, err = c.Setattr("", h, Changes{Valid: SetMode, Mode: 0})
	must(t, err)
	checkMode("dir/leaf/file", file, 0600)
	_, err = c.Write(h, 0, []byte("kept"))
	must(t, err)
	must(t, c.Release(h))

	scoped, err := m.NewServer("scope", scopedGrant("data", "dir/leaf", false))
	must(t, err)
	view := pipeClient(t, scoped)
	_, err = view.Hello("data")
	must(t, err)
	dir, err = c.Setattr("dir", 0, Changes{Valid: SetMode, Mode: 0}, dir.Ino)
	must(t, err)
	checkMode("dir", dir, 0700)
	leaf, err = view.Setattr(".", 0, Changes{Valid: SetMode, Mode: 0}, leaf.Ino)
	must(t, err)
	checkMode("dir/leaf", leaf, 0700)
	must(t, m.Close())

	repinned := manager(t, cfg) // Re-scan the export and pin the same nested scope.
	s, err := repinned.NewServer("scope", scopedGrant("data", "dir/leaf", false))
	must(t, err)
	view = pipeClient(t, s)
	_, err = view.Hello("data")
	must(t, err)
	h, err = view.Open("file", OpenFlagRdWr, file.Ino)
	must(t, err)
	checkRead(t, view, h, "kept")
	must(t, view.Release(h))
}

func TestRuntimeDepthAndInodeLimitsSurviveRestart(t *testing.T) {
	root := t.TempDir()
	cfg := ExportConfig{Name: "data", HostPath: root, MaxInodes: 1_000_000}
	tooMany := cfg
	tooMany.MaxInodes++
	if err := (Config{Exports: []ExportConfig{tooMany}}).Validate(); err == nil {
		t.Fatal("configuration exceeds the startup inode scan limit")
	}
	m := manager(t, cfg)
	c := mount(t, m, "vm", false)
	var deep string
	for range 128 {
		deep = filepath.Join(deep, "d")
		_, err := c.Mkdir(deep, 0700)
		must(t, err)
	}
	_, err := c.Mkdir(deep+"/overflow", 0700)
	wantErr(t, err, unix.EOVERFLOW)
	for _, p := range []string{"tree", "tree/leaf"} {
		_, err := c.Mkdir(p, 0700)
		must(t, err)
	}
	wantErr(t, c.Rename("tree/leaf", deep+"/too-deep", 0), unix.EOVERFLOW)
	wantErr(t, c.Rename("tree", filepath.Dir(deep)+"/tree", 0), unix.EOVERFLOW)
	wantErr(t, c.Rename(deep, "tree", unix.RENAME_EXCHANGE), unix.EOVERFLOW)
	must(t, c.Rename("tree", filepath.Dir(filepath.Dir(deep))+"/tree", 0))
	h, _, err := c.Create("file", OpenFlagRdWr, 0600)
	must(t, err)
	must(t, c.Release(h))
	must(t, c.Rename("file", deep+"/file", 0))
	must(t, m.Close())
	restarted := mount(t, manager(t, cfg), "again", false)
	if _, err := restarted.Lookup(deep + "/file"); err != nil {
		t.Fatal(err)
	}
}

func TestSessionIsolationLimitsAndDisconnect(t *testing.T) {
	m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir(), MaxOpenFiles: 1}, ExportConfig{Name: "private", HostPath: t.TempDir()})
	_, err := m.NewServer("../vm", grantFor("data", false))
	wantErr(t, err, unix.EINVAL)
	_, err = m.NewServer("vm", grantFor("unknown", false))
	wantErr(t, err, unix.EACCES)
	s, err := m.NewServer("vm", grantFor("data", false))
	must(t, err)
	_, err = m.NewServer("vm", grantFor("private", false))
	wantErr(t, err, unix.EBUSY)
	_, err = pipeClient(t, s).Hello("private")
	wantErr(t, err, unix.EACCES)
	_, err = pipeClient(t, s).Lookup(".")
	wantErr(t, err, unix.EACCES)
	a, b := pipeClient(t, s), pipeClient(t, s)
	_, err = a.Hello("data")
	must(t, err)
	_, err = a.Hello("private")
	wantErr(t, err, unix.EALREADY)
	_, err = b.Hello("data")
	must(t, err)
	h, _, err := a.Create("file", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = b.Read(h, 0, 1)
	wantErr(t, err, unix.EBADF)
	_, err = b.Open("file", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	_, _, err = b.Create("extra", OpenFlagRdWr, 0600)
	wantErr(t, err, unix.EMFILE)
	_, err = a.Lookup("extra")
	wantErr(t, err, unix.ENOENT)
	must(t, a.Release(h))
	_, err = b.Open("file", OpenFlagRdOnly)
	must(t, err)
	must(t, s.Close())
	_, err = b.Statfs()
	wantErr(t, err, unix.EIO)
	_, err = mount(t, m, "replacement", false).Open("file", OpenFlagRdOnly)
	must(t, err)
	s, err = m.NewServer("vm", grantFor("private", false))
	must(t, err)
	for range MaxConnections {
		_, err = pipeClient(t, s).Hello("private")
		must(t, err)
	}
	host, guest := net.Pipe()
	defer guest.Close()
	wantErr(t, s.ServeConn(host), unix.EMFILE)
}

func TestSandboxPausedRequiresLiveListener(t *testing.T) {
	m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir()})
	_, err := m.NewServer("grant", grantFor("data", false))
	must(t, err)
	if !m.SandboxActive("grant") {
		t.Fatal("running grant lost active status")
	}
	must(t, m.SetSandboxPaused("grant", true))
	if m.SandboxPaused("grant") {
		t.Fatal("a grant without a listener is not pause proof")
	}

	_, err = m.ServeSandbox(t.Context(), "vm", filepath.Join(t.TempDir(), "sock"), grantFor("data", false))
	must(t, err)
	if m.SandboxPaused("vm") {
		t.Fatal("running listener reported paused")
	}
	must(t, m.SetSandboxPaused("vm", true))
	if !m.SandboxPaused("vm") || m.SandboxActive("vm") {
		t.Fatal("live paused listener did not report paused")
	}
	must(t, m.SetSandboxPaused("vm", false))
	if m.SandboxPaused("vm") || !m.SandboxActive("vm") {
		t.Fatal("resumed listener still reported paused")
	}
	must(t, m.SetSandboxPaused("vm", true))
	must(t, m.StopSandbox("vm"))
	if m.SandboxPaused("vm") {
		t.Fatal("stopped listener still reported paused")
	}
}

func TestRawSocketLifetime(t *testing.T) {
	c := ExportConfig{Name: "data", HostPath: t.TempDir(), MaxBytes: 16}
	m := manager(t, c)
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 128))
	must(t, os.Mkdir(dir, 0700))
	path := dir + "/vsock.sock_49984"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := m.ServeSandbox(ctx, "vm", path, grantFor("data", false))
	must(t, err)
	st, err := os.Stat(path)
	must(t, err)
	if st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
	f, err := os.Open(dir)
	must(t, err)
	defer f.Close()
	conn, err := net.Dial("unix", fmt.Sprintf("/proc/self/fd/%d/vsock.sock_49984", f.Fd()))
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	// Independent CSFS v1 frame, with no CONNECT or OK line.
	_, err = conn.Write([]byte("\x16\x00\x00\x00CSFS\x01\x00\x01\x00\x00\x00\x00\x00\x04\x00data"))
	must(t, err)
	var reply [20]byte
	_, err = io.ReadFull(conn, reply[:])
	must(t, err)
	if string(reply[4:8]) != "CSFS" || order.Uint32(reply[12:]) != 0 {
		t.Fatalf("reply %x", reply)
	}
	cancel()
	_, err = conn.Read(reply[:])
	wantErr(t, err, io.EOF)
	must(t, s.Close())
	_, err = os.Lstat(path)
	wantErr(t, err, os.ErrNotExist)
	s, err = m.ServeSandbox(t.Context(), "vm", path, grantFor("data", false))
	must(t, err)
	must(t, os.Remove(path))
	must(t, os.WriteFile(path, []byte("replacement"), 0600))
	must(t, s.Close())
	content, err := os.ReadFile(path)
	must(t, err)
	if string(content) != "replacement" {
		t.Fatal("replacement removed")
	}
	_, err = m.ServeSandbox(t.Context(), "vm", path, grantFor("data", false))
	if err == nil {
		t.Fatal("clobbered existing file")
	}
	alias := t.TempDir() + "/alias"
	must(t, os.Symlink(dir, alias))
	if _, err := m.ServeSandbox(t.Context(), "vm", alias+"/sock", grantFor("data", false)); err == nil {
		t.Fatal("followed socket parent symlink")
	}

	// The two failing binds must not retain grants that prevent a writable
	// policy change for this tree once the last real listener is stopped.
	c.MaxBytes++
	must(t, m.Reload(Config{Enabled: true, Exports: []ExportConfig{c}}))
}

func TestFrameBoundsAndValidation(t *testing.T) {
	for _, corrupt := range []func(message){
		func(b message) { order.PutUint32(b, headerSize-1) },
		func(b message) { order.PutUint32(b, MaxFrameSize+1) },
		func(b message) { b[4] = 'X' }, func(b message) { b[8]++ },
		func(b message) { order.PutUint32(b[12:], 4096) },
	} {
		b := frame(opHello)
		order.PutUint32(b, headerSize)
		corrupt(b)
		_, _, err := readFrame(bytes.NewReader(b))
		wantErr(t, err, unix.EPROTO)
	}
	m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir()})
	c := mount(t, m, "vm", false)
	d := c.call(frame(999))
	wantErr(t, d.finish(), unix.ENOSYS)
	b := frame(opMkdir)
	b.text("test")
	b.u32(0700)
	d = c.call(append(b, 42))
	wantErr(t, d.finish(), unix.EPROTO)
	_, err := c.Lookup("test")
	wantErr(t, err, unix.ENOENT)
	d = c.call(frame(opUnlink))
	wantErr(t, d.finish(), unix.EPROTO)
	h, _, err := c.Create("file", OpenFlagRdWr, 0600)
	must(t, err)
	buf := bytes.Repeat([]byte{42}, MaxIOSize)
	_, err = c.Write(h, 0, buf)
	must(t, err)
	got, err := c.Read(h, 0, MaxIOSize)
	must(t, err)
	if !bytes.Equal(got, buf) {
		t.Fatal("max-size chunk mismatch")
	}
	for _, op := range []opcode{opRead, opWrite} {
		b := ioFrame(op, h, 0)
		if op == opRead {
			b.u32(MaxIOSize + 1)
		} else {
			b = append(b, make([]byte, MaxIOSize+1)...)
		}
		d = c.call(b)
		wantErr(t, d.finish(), unix.EINVAL)
	}
	_, err = c.Write(h, -1, buf)
	wantErr(t, err, unix.EINVAL)
	_, err = c.Write(h, 1<<63-2, buf)
	wantErr(t, err, unix.EINVAL)
	_, err = c.Lookup(strings.Repeat("x", MaxPathSize+1))
	wantErr(t, err, unix.ENAMETOOLONG)
}
