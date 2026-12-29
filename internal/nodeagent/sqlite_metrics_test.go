package nodeagent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeSQLiteFileSizes(t *testing.T) {
	a := &Agent{ownsLocalVolumeCatalog: true}
	a.cfg.StateDir = t.TempDir()
	a.cfg.NodeResources.StateDir = t.TempDir()
	volumes := filepath.Join(a.cfg.StateDir, "volume-data")
	mustOK(t, os.Mkdir(volumes, 0700))
	files := []struct{ label, path string }{
		{"agent", filepath.Join(a.cfg.StateDir, "agent.sqlite")},
		{"resources", filepath.Join(a.cfg.NodeResources.StateDir, "resources.sqlite")},
		{"egress_audit", filepath.Join(a.cfg.StateDir, "egress-audit.sqlite")},
		{"volumes", filepath.Join(volumes, "volumes.sqlite")},
	}
	for i, file := range files {
		mustOK(t, os.WriteFile(file.path, make([]byte, 101+i), 0600))
		mustOK(t, os.WriteFile(file.path+"-wal", make([]byte, 201+i), 0600))
	}
	scrape := func() string {
		var b strings.Builder
		mustOK(t, a.WriteRuntimeMetrics(t.Context(), &b))
		return b.String()
	}
	got := scrape()
	for _, family := range []string{"db", "wal"} {
		name := "sandbox_node_sqlite_" + family + "_bytes"
		if strings.Count(got, "# HELP "+name+" ") != 1 || strings.Count(got, "# TYPE "+name+" gauge\n") != 1 || strings.Count(got, name+"{") != 4 {
			t.Fatalf("incorrect metric family: %s", got)
		}
		for i, file := range files {
			want := 101 + i
			if family == "wal" {
				want += 100
			}
			if !strings.Contains(got, fmt.Sprintf("%s{db=%q} %d\n", name, file.label, want)) {
				t.Fatalf("wrong %s file for %s: %s", family, file.label, got)
			}
		}
	}
	// A link above either state root must not redirect a scrape, including
	// the nested volume database whose immediate parent is still a directory.
	for _, root := range []*string{&a.cfg.StateDir, &a.cfg.NodeResources.StateDir} {
		link := filepath.Join(t.TempDir(), "redirect")
		mustOK(t, os.Symlink(filepath.Dir(*root), link))
		*root = filepath.Join(link, filepath.Base(*root))
	}
	if got := scrape(); strings.Contains(got, `{db="`) {
		t.Fatalf("followed a symlink above a database directory: %s", got)
	}
	a.cfg.StateDir = filepath.Dir(files[0].path)
	a.cfg.NodeResources.StateDir = filepath.Dir(files[1].path)
	mustOK(t, os.Rename(volumes, volumes+"-real"))
	mustOK(t, os.Symlink(volumes+"-real", volumes))
	if got := scrape(); strings.Contains(got, `db="volumes"`) || !strings.Contains(got, `db="agent"`) {
		t.Fatalf("symlinked volume directory affected the wrong series: %s", got)
	}
	mustOK(t, os.Remove(volumes))
	mustOK(t, os.Rename(volumes+"-real", volumes))
	a.ownsLocalVolumeCatalog = false
	mustOK(t, os.Remove(files[0].path+"-wal"))
	mustOK(t, os.Remove(files[1].path))
	mustOK(t, os.Symlink(files[2].path, files[1].path))
	mustOK(t, os.Remove(files[2].path+"-wal"))
	mustOK(t, os.Mkdir(files[2].path+"-wal", 0700))
	got = scrape()
	if strings.Contains(got, `db="volumes"`) || strings.Contains(got, `db_bytes{db="resources"}`) ||
		strings.Contains(got, `wal_bytes{db="egress_audit"}`) || !strings.Contains(got, "wal_bytes{db=\"agent\"} 0\n") {
		t.Fatalf("non-local catalog, symlink, non-regular or missing file misreported: %s", got)
	}
}
