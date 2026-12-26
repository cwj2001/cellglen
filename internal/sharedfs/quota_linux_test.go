//go:build linux

package sharedfs

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestQuotaModePolicy(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(root+"/seed", []byte("full"), 0600))
	cfg := ExportConfig{Name: "data", HostPath: root, MaxBytes: 3}
	for _, mode := range []string{"", "local"} {
		cfg.QuotaMode = mode
		_, err := NewManager(enabledExports(cfg))
		wantErr(t, err, unix.ENOSPC)
	}
	for _, mode := range []string{"EXTERNAL", "off", " local", "external "} {
		cfg.QuotaMode = mode
		if enabledExports(cfg).Validate() == nil {
			t.Errorf("accepted quotaMode %q", mode)
		}
	}
	var decoded ExportConfig
	must(t, json.Unmarshal([]byte(`{"name":"data","hostPath":"/data","quotaMode":"external"}`), &decoded))
	if decoded.QuotaMode != "external" || !decoded.ReadOnly {
		t.Fatalf("decoded export: %+v", decoded)
	}
	cfg.QuotaMode, cfg.MaxBytes = "", 5
	m := manager(t, cfg)
	c := mount(t, m, "a", false)
	cfg.QuotaMode = "local"
	must(t, m.Reload(enabledExports(cfg)))
	cfg.QuotaMode = "external"
	wantErr(t, m.Reload(enabledExports(cfg)), unix.EBUSY)
	h, err := c.Open("seed", OpenFlagRdWr)
	must(t, err)
	_, err = c.Write(h, 5, []byte("!"))
	wantErr(t, err, unix.ENOSPC)
	must(t, m.StopSandbox("a"))
	must(t, m.Reload(enabledExports(cfg)))
	c = mount(t, m, "b", false)
	h, err = c.Open("seed", OpenFlagRdWr)
	must(t, err)
	_, err = c.Write(h, 5, []byte("!"))
	must(t, err)
}

func TestExternalQuotaSkipsScanButRetainsEnforcement(t *testing.T) {
	root := t.TempDir()
	deep := strings.Repeat("d/", maxDirDepth-1) + "d"
	must(t, os.MkdirAll(root+"/"+deep+"/overflow", 0700))
	must(t, os.Symlink(deep, root+"/deep"))
	must(t, os.Symlink("../outside", root+"/escape"))
	must(t, os.WriteFile(root+"/existing", []byte("large"), 0600))
	must(t, os.Link(root+"/existing", root+"/hard"))
	cfg := ExportConfig{Name: "data", HostPath: root, MaxBytes: 1, MaxInodes: 1, MaxOpenFiles: 1, QuotaMode: "external"}
	m := manager(t, cfg)
	a, b := mount(t, m, "a", false), mount(t, m, "b", true)
	_, err := a.Lookup(deep + "/overflow")
	wantErr(t, err, unix.EOVERFLOW)
	_, err = a.Lookup("deep/overflow")
	wantErr(t, err, unix.EOVERFLOW)
	_, err = a.Mkdir("deep/too-deep", 0700)
	wantErr(t, err, unix.EOVERFLOW)
	_, err = a.Mkdir("sub", 0700)
	must(t, err)
	wantErr(t, a.Rename("sub", "deep/sub", 0), unix.EOVERFLOW)
	_, _, err = a.Create(strings.Repeat("a", MaxPathSize), OpenFlagRdWr, 0600)
	wantErr(t, err, unix.ENAMETOOLONG)
	_, err = a.Open("hard", OpenFlagRdWr|OpenFlagTrunc)
	wantErr(t, err, unix.EPERM)
	_, err = a.Open("escape", OpenFlagRdOnly)
	wantErr(t, err, unix.EXDEV)
	_, err = a.Symlink("link", "sub/file")
	must(t, err)
	h, _, err := a.Create("link", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = b.Open("sub/file", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	_, err = a.Write(h, 2048, []byte("more than one byte"))
	must(t, err)
	_, err = a.Setattr("", h, Changes{Valid: SetSize, Size: 8192})
	must(t, err)
	must(t, a.Release(h))
	h, err = b.Open("link", OpenFlagRdOnly)
	must(t, err)
	_, err = b.Write(h, 0, []byte("no"))
	wantErr(t, err, unix.EROFS)
	_, err = b.Mkdir("bad", 0700)
	wantErr(t, err, unix.EROFS)
	must(t, a.Unlink("sub/file"))
	must(t, b.Release(h))
	must(t, a.Unlink("link"))
	stats, err := a.Statfs()
	must(t, err)
	var fs unix.Statfs_t
	must(t, unix.Statfs(root, &fs))
	// XFS derives total inodes from available space, so even Files can
	// change between the RPC and the host sample. Compare the stable volume
	// size, and check the delegated inode counters within the same reply.
	if stats.Bytes != int64(fs.Blocks)*int64(fs.Frsize) || stats.FreeBytes <= cfg.MaxBytes ||
		stats.Inodes <= cfg.MaxInodes || stats.FreeInodes > stats.Inodes {
		t.Fatalf("external statfs reported incorrect capacity: %+v", stats)
	}
	stats, err = b.Statfs()
	must(t, err)
	if stats.FreeBytes != 0 || stats.FreeInodes != 0 {
		t.Fatalf("read-only grant advertised free space: %+v", stats)
	}
	q := m.exports["data"].quota
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.bytes != 0 || q.inodes != 0 || q.openFiles != 0 {
		t.Fatalf("external ledger: %d bytes, %d inodes, %d handles", q.bytes, q.inodes, q.openFiles)
	}
}
