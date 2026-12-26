//go:build linux

package sharedfs

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRelativeLinksAndQuota(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(root+"/node_modules/.bin", 0700))
	must(t, os.Mkdir(root+"/node_modules/pkg", 0700))
	must(t, os.WriteFile(root+"/node_modules/pkg/cli", []byte("tool"), 0700))
	m := manager(t, ExportConfig{Name: "data", HostPath: root, MaxBytes: 5, MaxInodes: 7})
	c := mount(t, m, "dev", false)
	ro := mount(t, m, "ro", true)
	const name = "node_modules/.bin/tool"
	a, err := c.Symlink(name, "../pkg/cli")
	must(t, err)
	if a.Mode&unix.S_IFMT != unix.S_IFLNK || a.Size != 10 {
		t.Fatalf("symlink attributes: %+v", a)
	}
	for _, stat := range []func() (Attr, error){func() (Attr, error) { return c.Lookup(name) }, func() (Attr, error) { return ro.Getattr(name, 0) }} {
		got, err := stat()
		must(t, err)
		if got.Ino != a.Ino || got.Mode != a.Mode {
			t.Fatalf("stat followed link: %+v", got)
		}
	}
	target, err := ro.Readlink(name, a.Ino)
	must(t, err)
	if target != "../pkg/cli" {
		t.Fatalf("target %q", target)
	}
	_, err = ro.Symlink("no", "node_modules")
	wantErr(t, err, unix.EROFS)
	_, err = ro.Readlink("node_modules/pkg/cli")
	wantErr(t, err, unix.EINVAL)
	_, err = c.Symlink("bin", "./node_modules/.bin")
	must(t, err)
	h, err := c.Open("bin/tool", OpenFlagRdWr)
	must(t, err)
	checkRead(t, c, h, "tool")
	_, err = c.Write(h, 4, []byte("!"))
	must(t, err)
	_, err = c.Setattr("bin/tool", 0, Changes{Valid: SetSize, Size: 3})
	must(t, err)
	checkRead(t, c, h, "too")
	_, _, err = c.Create(name, OpenFlagRdWr|OpenFlagExcl, 0600)
	wantErr(t, err, unix.EEXIST)
	_, err = c.Symlink("bin/python", "../pkg/python3")
	must(t, err)
	_, err = c.Open("bin/python", OpenFlagRdOnly)
	wantErr(t, err, unix.ENOENT)
	_, err = c.Symlink("full", "bin/tool")
	wantErr(t, err, unix.ENOSPC)
	must(t, c.Unlink("bin/python"))
	must(t, c.Rename("bin/tool", "bin/command", 0))
	must(t, c.Unlink("bin/command"))
	checkRead(t, c, h, "too")
	st, err := c.Statfs()
	must(t, err)
	if st.FreeBytes != 2 || st.FreeInodes != 2 {
		t.Fatalf("link charged or removed target: %+v", st)
	}
	_, err = c.Mkdir("bin/new", 0700)
	must(t, err)
	_, _, err = c.Create("bin/new/f", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = ro.Lookup("node_modules/.bin/new/f")
	must(t, err)
}

func TestLinksNeverEscapeGrant(t *testing.T) {
	root := t.TempDir()
	reports := root + "/team/app/reports"
	must(t, os.MkdirAll(reports+"/nested", 0700))
	must(t, os.WriteFile(root+"/team/secret", []byte("private"), 0600))
	must(t, os.Symlink("../../secret", reports+"/escape"))
	must(t, os.Symlink("escape", reports+"/chain"))
	must(t, os.Symlink("/proc/self/fd/0", reports+"/magic"))
	must(t, os.Symlink(".", reports+"/here"))
	must(t, os.Symlink("here/../secret", reports+"/indirect"))
	must(t, os.Symlink("../..", reports+"/parent"))
	m := manager(t, ExportConfig{Name: "projects", HostPath: root})
	s, err := m.NewServer("reports", scopedGrant("projects", "team/app/reports", false))
	must(t, err)
	c := pipeClient(t, s)
	_, err = c.Hello("projects")
	must(t, err)
	for _, target := range []string{"../../secret", "../secret", "/etc/passwd", "escape", "chain", "here/../secret", "././../secret", "/proc/self/fd/1"} {
		_, err := c.Symlink("created", target)
		wantErr(t, err, unix.EXDEV)
	}
	_, err = c.Symlink("here/sneaky", "../secret")
	wantErr(t, err, unix.EXDEV)
	for _, p := range []string{"escape", "chain", "magic", "indirect", "parent/secret"} {
		_, err = c.Open(p, OpenFlagRdWr|OpenFlagTrunc)
		wantErr(t, err, unix.EXDEV)
		_, err = c.Lookup(p)
		wantErr(t, err, unix.EXDEV)
		_, err = c.Readlink(p)
		wantErr(t, err, unix.EXDEV)
		_, err = c.Setattr(p, 0, Changes{Valid: SetSize})
		wantErr(t, err, unix.EXDEV)
	}
	_, _, err = c.Create("parent/file", OpenFlagRdWr, 0600)
	wantErr(t, err, unix.EXDEV)
	_, err = c.Mkdir("parent/dir", 0700)
	wantErr(t, err, unix.EXDEV)
	wantErr(t, c.Rename("nested", "parent/dir", 0), unix.EXDEV)
	wantErr(t, c.Unlink("parent/secret"), unix.EXDEV)
	// The same inode and target are valid when rooted at the wider grant.
	wide, err := m.NewServer("team", scopedGrant("projects", "team", false))
	must(t, err)
	team := pipeClient(t, wide)
	_, err = team.Hello("projects")
	must(t, err)
	h, err := team.Open("app/reports/escape", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, team, h, "private")
	_, err = c.Symlink("nested/up", "../here")
	must(t, err)
	wantErr(t, c.Rename("nested/up", "up", 0), unix.EXDEV)
}

func TestDirectoryMoveChecksConfinedLinks(t *testing.T) {
	root := t.TempDir()
	must(t, os.Mkdir(root+"/tenant", 0700))
	m := manager(t, ExportConfig{Name: "data", HostPath: root})
	s, err := m.NewServer("narrow", scopedGrant("data", "tenant", false))
	must(t, err)
	c := pipeClient(t, s)
	_, err = c.Hello("data")
	must(t, err)
	wide := mount(t, m, "wide", true)
	for _, dir := range []string{"a", "a/b", "swap"} {
		_, err := c.Mkdir(dir, 0700)
		must(t, err)
	}
	_, err = c.Symlink("a/b/escape", "../../secret")
	must(t, err)
	wantErr(t, c.Rename("a/b", "b", 0), unix.EXDEV)
	wantErr(t, c.Rename("a/b", "swap", unix.RENAME_EXCHANGE), unix.EXDEV)
	wantErr(t, c.Rename("swap", "a/b", unix.RENAME_EXCHANGE), unix.EXDEV)
	for _, p := range []string{"tenant/b", "tenant/swap/escape"} {
		_, err := wide.Lookup(p)
		wantErr(t, err, unix.ENOENT)
	}
	// The same link remains confined at equal depth. Moving an ancestor
	// up a level must still find the link below the immediate children.
	must(t, c.Rename("a", "other", 0))
	_, err = c.Mkdir("other/b/nested", 0700)
	must(t, err)
	must(t, c.Unlink("other/b/escape"))
	_, err = c.Symlink("other/b/nested/escape", "../../../secret")
	must(t, err)
	wantErr(t, c.Rename("other/b", "b", unix.RENAME_NOREPLACE), unix.EXDEV)
	target, err := c.Readlink("other/b/nested/escape")
	must(t, err)
	if target != "../../../secret" {
		t.Fatalf("rejected move changed link: %q", target)
	}
}

func TestLinkCannotAscendAfterReplaceableComponent(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			root := t.TempDir()
			must(t, os.MkdirAll(root+"/a/b", 0700))
			c := mount(t, manager(t, ExportConfig{Name: "data", HostPath: root}), "vm", false)
			const jump = "a/b/jump"
			if existing {
				_, err := c.Mkdir(jump, 0700)
				must(t, err)
			}
			for _, target := range []string{"jump/../../secret", "jump/../bar", "jump/./../bar"} {
				_, err := c.Symlink("a/b/escape", target)
				wantErr(t, err, unix.EXDEV)
			}
			if existing {
				must(t, c.Rmdir(jump))
			}
			_, err := c.Symlink(jump, "../..")
			must(t, err)
			_, err = os.Lstat(root + "/a/b/escape")
			wantErr(t, err, unix.ENOENT)
			// Missing descendants without a later parent step are harmless.
			_, err = c.Symlink("a/b/tool", "../../bin/python3")
			must(t, err)
		})
	}
}

func TestSymlinkSetattrByName(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(root+"/target", []byte("data"), 0600))
	c := mount(t, manager(t, ExportConfig{Name: "data", HostPath: root}), "vm", false)
	link, err := c.Symlink("link", "target")
	must(t, err)
	_, err = c.Symlink("here", ".")
	must(t, err)
	before, err := c.Lookup("target")
	must(t, err)
	change := Changes{Valid: SetMtime, Mtime: 123456789}
	_, err = c.Setattr("link", 0, change, before.Ino)
	wantErr(t, err, unix.ESTALE)
	got, err := c.Setattr("here/link", 0, change)
	must(t, err)
	if got.Ino != link.Ino || got.Mtime != change.Mtime || got.Atime != link.Atime {
		t.Fatalf("unchecked timestamp followed link: %+v", got)
	}
	for _, valid := range []uint32{SetSize, SetMode} {
		_, err := c.Setattr("link", 0, Changes{Valid: valid | SetMtime}, link.Ino)
		wantErr(t, err, unix.EOPNOTSUPP)
	}
	after, err := c.Lookup("target")
	must(t, err)
	if after != before {
		t.Fatalf("setattr modified link target: before=%+v after=%+v", before, after)
	}
}

func TestLinkLimitsAndHardlinks(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(root+"/f", []byte("ok"), 0600))
	prev := "f"
	for i := 1; i <= 41; i++ {
		name := fmt.Sprintf("l%d", i)
		must(t, os.Symlink(prev, root+"/"+name))
		prev = name
	}
	must(t, os.Symlink("loop", root+"/loop"))
	must(t, os.WriteFile(root+"/hard", []byte("safe"), 0600))
	must(t, os.Link(root+"/hard", root+"/hard2"))
	must(t, os.Symlink("hard", root+"/alias"))
	must(t, os.Symlink("f", root+"/linked"))
	must(t, os.Link(root+"/linked", root+"/linked2"))
	m := manager(t, ExportConfig{Name: "data", HostPath: root})
	c := mount(t, m, "vm", false)
	h, err := c.Open("l40", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, c, h, "ok")
	for _, p := range []string{"loop", "l41"} {
		_, err := c.Open(p, OpenFlagRdOnly)
		wantErr(t, err, unix.ELOOP)
	}
	for _, p := range []string{"alias", "linked"} {
		_, err := c.Open(p, OpenFlagWrOnly|OpenFlagTrunc)
		wantErr(t, err, unix.EPERM)
	}
	for target, code := range map[string]error{"": unix.EINVAL, "a\x00b": unix.EINVAL, "a\\b": unix.EINVAL, strings.Repeat("a", MaxPathSize): unix.ENAMETOOLONG} {
		_, err := c.Symlink("bad", target)
		wantErr(t, err, code)
	}
	for _, op := range []opcode{opSymlink, opReadlink} {
		b := frame(op)
		b.text("f")
		d := c.call(append(b, 1))
		wantErr(t, d.finish(), unix.EPROTO)
	}
}
