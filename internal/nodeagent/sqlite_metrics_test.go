package nodeagent

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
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

func TestRuntimeSQLiteBatchCounters(t *testing.T) {
	cfg := Config{StateDir: filepath.Join(t.TempDir(), "agent"), NodeResources: worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20,
	}}
	r, err := worker.NewNodeResources(cfg.NodeResources)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	j, err := openJournal(cfg, r.Identity())
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, j.close()) })

	// Distinguish an eligible write that never commits from a failed COMMIT.
	_, err = j.db.Exec(`CREATE TEMP TABLE batch_parent(id INTEGER PRIMARY KEY);
		CREATE TEMP TABLE batch_child(parent REFERENCES batch_parent(id) DEFERRABLE INITIALLY DEFERRED)`)
	mustOK(t, err)
	mustOK(t, j.batcher.Do(t.Context(), j.db, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO batch_parent VALUES(1)")
		return err
	}))
	refused := errors.New("operation rejected before commit")
	if err := j.batcher.Do(t.Context(), j.db, func(*sql.Tx) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("expected callback rejection, got %v", err)
	}
	err = j.batcher.Do(t.Context(), j.db, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO batch_child VALUES(2)")
		mustOK(t, err) // The constraint must first fail at COMMIT.
		return nil
	})
	if sqliteErr, ok := errors.AsType[sqlite3.Error](err); !ok || sqliteErr.ExtendedCode != sqlite3.ErrConstraintForeignKey {
		t.Fatalf("expected deferred foreign key commit failure, got %v", err)
	}
	mustOK(t, r.ConfirmAbsent("absent", cfg.StateDir))

	js, rs := j.batcher.Stats(), r.BatchStats()
	for _, tc := range []struct {
		name  string
		agent *journal
		res   *worker.NodeResources
	}{
		{"both", j, r},
		{"agent-only", j, nil},
		{"resources-only", nil, r},
		{"neither", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Agent{cfg: cfg, journal: tc.agent, resources: tc.res}
			var b strings.Builder
			mustOK(t, a.WriteRuntimeMetrics(t.Context(), &b))
			got := b.String()
			if tc.agent == nil && tc.res == nil {
				if strings.Contains(got, "cellglen_sqlite_batch_") {
					t.Fatalf("batch metrics emitted without databases:\n%s", got)
				}
				return
			}
			for _, metric := range []struct {
				name            string
				agent, resource float64
			}{
				{"ops_total", 3, 1},
				{"commit_attempts_total", 2, 1},
				{"queue_wait_seconds_total", js.QueueTime.Seconds(), rs.QueueTime.Seconds()},
				{"commit_duration_seconds_total", js.CommitTime.Seconds(), rs.CommitTime.Seconds()},
			} {
				name := "cellglen_sqlite_batch_" + metric.name
				if strings.Count(got, "# HELP "+name+" ") != 1 || strings.Count(got, "# TYPE "+name+" counter\n") != 1 {
					t.Fatalf("incorrect counter family %s:\n%s", name, got)
				}
				for _, db := range []struct {
					label   string
					enabled bool
					want    float64
				}{
					{"agent", tc.agent != nil, metric.agent},
					{"resources", tc.res != nil, metric.resource},
				} {
					prefix := fmt.Sprintf("%s{db=%q} ", name, db.label)
					if !db.enabled {
						if strings.Contains(got, prefix) {
							t.Fatalf("unexpected %s series for %s", name, db.label)
						}
						continue
					}
					_, after, found := strings.Cut(got, prefix)
					value, _, _ := strings.Cut(after, "\n")
					sample, err := strconv.ParseFloat(value, 64)
					if !found || strings.Count(got, prefix) != 1 || err != nil || sample != db.want {
						t.Fatalf("%s %s = %q, want %g", name, db.label, value, db.want)
					}
				}
			}
		})
	}
}
