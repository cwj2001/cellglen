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
