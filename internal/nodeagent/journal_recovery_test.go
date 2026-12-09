package nodeagent

import (
	"database/sql"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func journalMainVersion(t *testing.T, path string) uint32 {
	t.Helper()
	file, err := os.Open(path)
	mustOK(t, err)
	defer file.Close()
	var version [4]byte
	_, err = file.ReadAt(version[:], 60)
	mustOK(t, err)
	return binary.BigEndian.Uint32(version[:])
}

func journalHotRollbackFixture(t *testing.T, committedVersion, uncommittedVersion int) (Config, string) {
	t.Helper()
	source := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(source.StateDir, 0700))
	original, err := openJournal(source, "pool")
	mustOK(t, err)
	mustOK(t, original.close())
	path := filepath.Join(source.StateDir, "agent.sqlite")
	writer, err := sql.Open("sqlite3", path+"?_journal_mode=DELETE&_synchronous=FULL")
	mustOK(t, err)
	defer writer.Close()
	writer.SetMaxOpenConns(1)
	_, err = writer.Exec(fmt.Sprintf("PRAGMA user_version=%d; PRAGMA cache_size=1; PRAGMA cache_spill=ON", committedVersion))
	mustOK(t, err)
	if journalMainVersion(t, path) != uint32(committedVersion) {
		t.Fatal("fixture has no committed original header")
	}
	tx, err := writer.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", uncommittedVersion))
	mustOK(t, err)
	for i := range 8 {
		_, err = tx.Exec("INSERT INTO authority VALUES(?,zeroblob(8192))", fmt.Sprintf("uncommitted-%d", i))
		mustOK(t, err)
	}
	rollback, err := os.ReadFile(path + "-journal")
	mustOK(t, err)
	if len(rollback) < 28 || string(rollback[:8]) != "\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" {
		t.Fatal("fixture did not create a recoverable hot rollback journal")
	}
	c := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(c.StateDir, 0700))
	// Copy stable bytes from this single synchronous test writer before rollback,
	// modelling a crash without mutating a production journal or launching a VM.
	for _, name := range []string{"agent.lock", "agent.sqlite", "agent.sqlite-journal"} {
		raw, err := os.ReadFile(filepath.Join(source.StateDir, name))
		mustOK(t, err)
		mustOK(t, os.WriteFile(filepath.Join(c.StateDir, name), raw, 0600))
	}
	// Page 1 is pinned until SQLite's commit phase. Model the crash window after
	// writing its dirty user_version but before retiring the real original journal.
	main, err := os.OpenFile(filepath.Join(c.StateDir, "agent.sqlite"), os.O_WRONLY, 0)
	mustOK(t, err)
	var uncommitted [4]byte
	binary.BigEndian.PutUint32(uncommitted[:], uint32(uncommittedVersion))
	_, err = main.WriteAt(uncommitted[:], 60)
	mustOK(t, err)
	mustOK(t, main.Close())
	if journalMainVersion(t, filepath.Join(c.StateDir, "agent.sqlite")) != uint32(uncommittedVersion) {
		t.Fatal("fixture lost the uncommitted header")
	}
	return c, original.incarnation
}

func TestJournalRefusesHotRollbackWithUncommittedCurrentHeader(t *testing.T) {
	c, _ := journalHotRollbackFixture(t, 7, currentJournalVersion)
	before := journalDirectoryInventory(t, c.StateDir)
	j, err := openJournal(c, "pool")
	if err == nil {
		j.close()
		t.Fatal("hot rollback journal hid its committed historical version")
	}
	requireJournalInventoryUnchanged(t, c.StateDir, before)
	if !strings.Contains(err.Error(), "requires offline migration; existing rows retained") {
		t.Fatalf("hot rollback recovery did not inspect committed v7 on a private copy: %v", err)
	}
}

func TestJournalInitializesEmptyWALDatabaseWithVersionZero(t *testing.T) {
	c := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(c.StateDir, 0700))
	path := filepath.Join(c.StateDir, "agent.sqlite")
	mustOK(t, os.WriteFile(path, nil, 0600))
	db, err := sql.Open("sqlite3", path)
	mustOK(t, err)
	_, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA user_version=0")
	mustOK(t, err)
	var objects int
	mustOK(t, db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").Scan(&objects))
	if objects != 0 {
		t.Fatal("fixture unexpectedly has schema objects")
	}
	mustOK(t, db.Close())
	info, err := os.Stat(path)
	mustOK(t, err)
	if info.Size() == 0 {
		t.Fatal("fixture has no initialized SQLite header/pages")
	}
	j, err := openJournal(c, "pool")
	mustOK(t, err)
	defer j.close()
	var version int
	mustOK(t, j.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != currentJournalVersion || j.incarnation == "" {
		t.Fatal("empty initialized database did not bootstrap current authority")
	}
}

func TestJournalInspectionRejectsOversizedCopyWithoutReadingItsBody(t *testing.T) {
	c, _ := journalWALFixture(t, currentJournalVersion, 7, true)
	mustOK(t, os.Truncate(filepath.Join(c.StateDir, "agent.sqlite"), (1<<30)+4096))
	// No giant ReadFile/hash allocation: inventory includes names, sizes and mtimes.
	inventory := func() map[string]os.FileInfo {
		entries, err := os.ReadDir(c.StateDir)
		mustOK(t, err)
		result := make(map[string]os.FileInfo, len(entries))
		for _, entry := range entries {
			info, err := entry.Info()
			mustOK(t, err)
			result[entry.Name()] = info
		}
		return result
	}
	before := inventory()
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "does-not-exist"))
	j, err := openJournal(c, "pool")
	if err == nil {
		j.close()
		t.Fatal("oversized journal copy was accepted")
	}
	if !strings.Contains(err.Error(), "exceeds 1 GiB") {
		t.Fatalf("copy size must be bounded before temporary allocation or body reads: %v", err)
	}
	if !maps.EqualFunc(before, inventory(), func(a, b os.FileInfo) bool {
		return a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && os.SameFile(a, b)
	}) {
		t.Fatal("oversized-copy refusal changed retained directory inventory")
	}
}

func TestJournalInspectionRefusesInsufficientTemporarySpace(t *testing.T) {
	var fs unix.Statfs_t
	if err := unix.Statfs("/proc", &fs); err != nil || fs.Bavail != 0 {
		t.Skip("requires a mounted zero-capacity procfs for the negative space prerequisite")
	}
	c, _ := journalWALFixture(t, currentJournalVersion, 7, true)
	before := journalDirectoryInventory(t, c.StateDir)
	t.Setenv("TMPDIR", "/proc")
	j, err := openJournal(c, "pool")
	if err == nil {
		j.close()
		t.Fatal("zero-capacity inspection filesystem was accepted")
	}
	if !strings.Contains(err.Error(), "insufficient temporary space") {
		t.Fatalf("missing bounded temporary-space refusal: %v", err)
	}
	requireJournalInventoryUnchanged(t, c.StateDir, before)
}

func TestJournalRecoversCommittedCurrentVersionFromHotRollback(t *testing.T) {
	c, incarnation := journalHotRollbackFixture(t, currentJournalVersion, 7)
	j, err := openJournal(c, "pool")
	mustOK(t, err)
	defer j.close()
	var version, uncommitted int
	mustOK(t, j.db.QueryRow("PRAGMA user_version").Scan(&version))
	mustOK(t, j.db.QueryRow("SELECT COUNT(*) FROM authority WHERE key LIKE 'uncommitted-%'").Scan(&uncommitted))
	if version != currentJournalVersion || uncommitted != 0 || j.incarnation != incarnation {
		t.Fatal("accepted rollback recovery ignored committed version, retained uncommitted data, or rotated identity")
	}
}
