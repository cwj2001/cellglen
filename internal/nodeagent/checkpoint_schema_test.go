package nodeagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type journalFileInventory struct {
	Size     int64
	Modified int64
	Digest   [32]byte
}

func journalDirectoryInventory(t *testing.T, directory string) map[string]journalFileInventory {
	t.Helper()
	entries, err := os.ReadDir(directory)
	mustOK(t, err)
	inventory := make(map[string]journalFileInventory, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		mustOK(t, err)
		if !info.Mode().IsRegular() {
			t.Fatalf("unexpected non-file journal fixture entry: %s", entry.Name())
		}
		raw, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		mustOK(t, err)
		inventory[entry.Name()] = journalFileInventory{Size: info.Size(), Modified: info.ModTime().UnixNano(), Digest: sha256.Sum256(raw)}
	}
	return inventory
}

func requireJournalInventoryUnchanged(t *testing.T, directory string, before map[string]journalFileInventory) {
	t.Helper()
	after := journalDirectoryInventory(t, directory)
	if !maps.Equal(before, after) {
		t.Fatalf("journal refusal changed directory inventory:\nbefore=%+v\nafter=%+v", before, after)
	}
}

func TestJournalFreshInitializationFailureRetainsEmptySchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sqlite")
	db, err := sql.Open("sqlite3", path)
	mustOK(t, err)
	defer db.Close()
	// Leave room for only a fraction of the complete authority schema.
	_, err = db.Exec("PRAGMA max_page_count=3")
	mustOK(t, err)
	if initializeCheckpointJournal(db) == nil {
		t.Fatal("disk-full initialization unexpectedly succeeded")
	}
	var version, objects int
	mustOK(t, db.QueryRow("PRAGMA user_version").Scan(&version))
	mustOK(t, db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").Scan(&objects))
	if version != 0 || objects != 0 {
		t.Fatal("failed initialization left partial authority")
	}
}

func TestJournalFreshCurrentSchemaPreservesRowsOnReopen(t *testing.T) {
	c := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(c.StateDir, 0700))
	j, err := openJournal(c, "pool")
	mustOK(t, err)
	var version int
	mustOK(t, j.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 8 {
		t.Fatalf("fresh journal version = %d, want 8", version)
	}
	incarnation := j.incarnation
	_, err = j.db.Exec("INSERT INTO authority VALUES('retained',?)", []byte("current authority"))
	mustOK(t, err)
	mustOK(t, j.close())
	j, err = openJournal(c, "pool")
	mustOK(t, err)
	defer j.close()
	var retained []byte
	mustOK(t, j.db.QueryRow("SELECT value FROM authority WHERE key='retained'").Scan(&retained))
	mustOK(t, j.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 8 || j.incarnation != incarnation || string(retained) != "current authority" {
		t.Fatal("reopen changed current journal authority")
	}
}

func TestJournalRefusesHistoricalVersionsWithoutChangingBytes(t *testing.T) {
	for _, version := range []int{1, 2, 3, 4, 5, 6, 7, 9, 99} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			c := Config{StateDir: t.TempDir()}
			mustOK(t, os.Chmod(c.StateDir, 0700))
			// Use an otherwise valid current schema so removing only the version
			// refusal cannot accidentally pass through a later schema rejection.
			j, err := openJournal(c, "pool")
			mustOK(t, err)
			mustOK(t, j.close())
			path := filepath.Join(c.StateDir, "agent.sqlite")
			db, err := sql.Open("sqlite3", path)
			mustOK(t, err)
			_, err = db.Exec(fmt.Sprintf("PRAGMA journal_mode=WAL; PRAGMA user_version=%d", version))
			mustOK(t, err)
			mustOK(t, db.Close())
			before, err := os.ReadFile(path)
			mustOK(t, err)
			inventory := journalDirectoryInventory(t, c.StateDir)
			j, err = openJournal(c, "pool")
			if err == nil {
				j.close()
				t.Fatal("historical journal accepted")
			}
			if !strings.Contains(err.Error(), "requires offline migration; existing rows retained") {
				t.Fatalf("unclear version refusal: %v", err)
			}
			after, err := os.ReadFile(path)
			mustOK(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("refused journal bytes changed")
			}
			requireJournalInventoryUnchanged(t, c.StateDir, inventory)
		})
	}
}

func TestJournalRefusesPopulatedVersionZeroWithoutChangingBytes(t *testing.T) {
	for _, populate := range []string{
		"CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('authority')",
		"CREATE VIEW retained AS SELECT 'authority'",
	} {
		t.Run(populate, func(t *testing.T) {
			c := Config{StateDir: t.TempDir()}
			mustOK(t, os.Chmod(c.StateDir, 0700))
			path := filepath.Join(c.StateDir, "agent.sqlite")
			file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			mustOK(t, err)
			mustOK(t, file.Close())
			db, err := sql.Open("sqlite3", path)
			mustOK(t, err)
			_, err = db.Exec("PRAGMA journal_mode=WAL; " + populate)
			mustOK(t, err)
			mustOK(t, db.Close())
			before, err := os.ReadFile(path)
			mustOK(t, err)
			inventory := journalDirectoryInventory(t, c.StateDir)
			j, err := openJournal(c, "pool")
			if err == nil {
				j.close()
				t.Fatal("populated version-zero journal accepted")
			}
			if !strings.Contains(err.Error(), "requires offline migration; existing rows retained") {
				t.Fatalf("unclear populated journal refusal: %v", err)
			}
			after, err := os.ReadFile(path)
			mustOK(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("refused version-zero journal bytes changed")
			}
			requireJournalInventoryUnchanged(t, c.StateDir, inventory)
		})
	}
}

func journalWALFixture(t *testing.T, mainVersion, walVersion int, withSHM bool) (Config, string) {
	t.Helper()
	source := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(source.StateDir, 0700))
	writer, err := openJournal(source, "pool")
	mustOK(t, err)
	defer writer.close()
	_, err = writer.db.Exec(fmt.Sprintf("PRAGMA user_version=%d; PRAGMA wal_checkpoint(TRUNCATE)", mainVersion))
	mustOK(t, err)
	_, err = writer.db.Exec(fmt.Sprintf("PRAGMA user_version=%d; INSERT INTO authority VALUES('unclean-retained','original')", walVersion))
	mustOK(t, err)
	main, err := os.ReadFile(filepath.Join(source.StateDir, "agent.sqlite"))
	mustOK(t, err)
	if binary.BigEndian.Uint32(main[60:64]) != uint32(mainVersion) {
		t.Fatal("fixture main header did not retain its stale version")
	}
	c := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(c.StateDir, 0700))
	names := []string{"agent.lock", "agent.sqlite", "agent.sqlite-wal"}
	if withSHM {
		names = append(names, "agent.sqlite-shm")
	}
	// This fixture has one synchronous writer and no concurrent work. Capture
	// committed WAL bytes before its clean close to model an unclean shutdown.
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(source.StateDir, name))
		mustOK(t, err)
		mustOK(t, os.WriteFile(filepath.Join(c.StateDir, name), raw, 0600))
	}
	return c, writer.incarnation
}

func TestJournalRefusesPreexistingWALWithoutChangingInventory(t *testing.T) {
	for _, withSHM := range []bool{false, true} {
		t.Run(fmt.Sprintf("preexisting-shm-%t", withSHM), func(t *testing.T) {
			c, _ := journalWALFixture(t, currentJournalVersion, 7, withSHM)
			temporaryRoot := t.TempDir()
			t.Setenv("TMPDIR", temporaryRoot)
			temporaryInventory := journalDirectoryInventory(t, temporaryRoot)
			inventory := journalDirectoryInventory(t, c.StateDir)
			j, err := openJournal(c, "pool")
			if err == nil {
				j.close()
				t.Fatal("unclean historical WAL was accepted using its stale main header")
			}
			if !strings.Contains(err.Error(), "requires offline migration; existing rows retained") {
				t.Fatalf("did not inspect the historical version in WAL: %v", err)
			}
			requireJournalInventoryUnchanged(t, c.StateDir, inventory)
			requireJournalInventoryUnchanged(t, temporaryRoot, temporaryInventory)
		})
	}
}

func TestJournalAcceptsCurrentWALWithHistoricalMainHeader(t *testing.T) {
	for _, withSHM := range []bool{false, true} {
		t.Run(fmt.Sprintf("preexisting-shm-%t", withSHM), func(t *testing.T) {
			c, incarnation := journalWALFixture(t, 7, currentJournalVersion, withSHM)
			j, err := openJournal(c, "pool")
			mustOK(t, err)
			defer j.close()
			var version int
			var retained string
			mustOK(t, j.db.QueryRow("PRAGMA user_version").Scan(&version))
			mustOK(t, j.db.QueryRow("SELECT value FROM authority WHERE key='unclean-retained'").Scan(&retained))
			if version != currentJournalVersion || j.incarnation != incarnation || retained != "original" {
				t.Fatal("current WAL recovery ignored committed version or rewrote execution identity")
			}
		})
	}
}

func TestJournalWALInspectionRequiresTemporarySpaceOutsideState(t *testing.T) {
	c, _ := journalWALFixture(t, currentJournalVersion, 7, true)
	inventory := journalDirectoryInventory(t, c.StateDir)
	t.Setenv("TMPDIR", c.StateDir)
	j, err := openJournal(c, "pool")
	if err == nil {
		j.close()
		t.Fatal("inspection wrote a temporary copy inside retained state")
	}
	if !strings.Contains(err.Error(), "temporary directory must be outside node state") {
		t.Fatalf("unclear inspection copy prerequisite failure: %v", err)
	}
	requireJournalInventoryUnchanged(t, c.StateDir, inventory)
}

func TestCheckpointCurrentSchemaRefusesHalfCreatedOrWeakenedAuthority(t *testing.T) {
	for _, change := range []string{
		"DROP TABLE checkpoint_publications; DROP TABLE checkpoint_imports",
		"DROP TABLE checkpoint_imports; CREATE TABLE checkpoint_imports(id TEXT PRIMARY KEY,target_sid TEXT NOT NULL,digest TEXT NOT NULL,phase TEXT NOT NULL,payload BLOB NOT NULL)",
	} {
		h := recoveryHarness(t)
		incarnation := h.agent.Incarnation()
		h.stop()
		db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
		mustOK(t, err)
		_, err = db.Exec(change)
		mustOK(t, err)
		mustOK(t, db.Close())
		if journal, err := openJournal(h.cfg, h.resources.Identity()); err == nil {
			journal.close()
			t.Fatal("incomplete or weakened checkpoint authority accepted")
		}
		db, err = openCheckpointDatabase(filepath.Join(h.cfg.StateDir, "agent.sqlite"))
		mustOK(t, err)
		var version int
		var current string
		mustOK(t, db.QueryRow("PRAGMA user_version").Scan(&version))
		mustOK(t, db.QueryRow("SELECT incarnation FROM identity WHERE id=1").Scan(&current))
		db.Close()
		if version != 8 || current != incarnation {
			t.Fatal("invalid schema was silently recreated or migrated backwards")
		}
	}
}

func TestCheckpointReaderRefusesUnknownFutureAuthority(t *testing.T) {
	h := recoveryHarness(t)
	incarnation := h.agent.Incarnation()
	h.stop()
	db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
	mustOK(t, err)
	_, err = db.Exec("CREATE TABLE future_authority(id TEXT PRIMARY KEY,payload BLOB NOT NULL); INSERT INTO future_authority VALUES('accepted','retained'); PRAGMA user_version=9")
	mustOK(t, err)
	mustOK(t, db.Close())
	if journal, err := openJournal(h.cfg, h.resources.Identity()); err == nil {
		journal.close()
		t.Fatal("reader ignored a future authority format")
	}
	db, err = openCheckpointDatabase(filepath.Join(h.cfg.StateDir, "agent.sqlite"))
	mustOK(t, err)
	defer db.Close()
	var version int
	var current, retained string
	mustOK(t, db.QueryRow("PRAGMA user_version").Scan(&version))
	mustOK(t, db.QueryRow("SELECT incarnation FROM identity WHERE id=1").Scan(&current))
	mustOK(t, db.QueryRow("SELECT payload FROM future_authority WHERE id='accepted'").Scan(&retained))
	if version != 9 || current != incarnation || retained != "retained" {
		t.Fatal("future authority was silently rewritten or discarded")
	}
}

func TestDiagnosticsReadIndexPreservesJournalFormatAndIdentityOnReopen(t *testing.T) {
	for _, test := range []struct {
		name, change string
		accepted     bool
	}{
		{"existing", "", true},
		{"absent", "DROP INDEX operations_sandbox_key; DROP INDEX diagnostic_unsettled_operations; DROP INDEX diagnostic_unsettled_bindings", true},
		{"changed", "DROP INDEX operations_sandbox_key; CREATE INDEX operations_sandbox_key ON operations(key,sid)", false},
		{"changed unsettled operations", "DROP INDEX diagnostic_unsettled_operations; CREATE INDEX diagnostic_unsettled_operations ON operations(key) WHERE phase='done'", false},
		{"changed unsettled bindings", "DROP INDEX diagnostic_unsettled_bindings; CREATE INDEX diagnostic_unsettled_bindings ON bindings(id) WHERE phase!='ready'", false},
		{"unknown", "CREATE INDEX unexpected_read_index ON operations(sid)", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := protocolHarness(t)
			instance, err := h.client.Create(context.Background(), h.request())
			mustOK(t, err)
			incarnation := h.agent.Incarnation()
			var version int
			mustOK(t, h.agent.journal.db.QueryRow("PRAGMA user_version").Scan(&version))
			h.stop()
			db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			if test.change != "" {
				_, err = db.Exec(test.change)
				mustOK(t, err)
			}
			mustOK(t, db.Close())
			reopened, err := openJournal(h.cfg, h.resources.Identity())
			if !test.accepted {
				if err == nil {
					reopened.close()
					t.Fatal("changed or unknown read index weakened the journal schema guard")
				}
				db, err = openCheckpointDatabase(filepath.Join(h.cfg.StateDir, "agent.sqlite"))
				mustOK(t, err)
				defer db.Close()
				var retained, retainedVersion int
				var retainedIncarnation string
				mustOK(t, db.QueryRow("PRAGMA user_version").Scan(&retainedVersion))
				mustOK(t, db.QueryRow("SELECT incarnation FROM identity WHERE id=1").Scan(&retainedIncarnation))
				mustOK(t, db.QueryRow("SELECT COUNT(*) FROM bindings WHERE id=?", instance.ID).Scan(&retained))
				if retainedVersion != version || retainedIncarnation != incarnation || retained != 1 {
					t.Fatal("schema refusal changed retained identity, format or execution binding")
				}
				return
			}
			mustOK(t, err)
			defer reopened.close()
			after, phase, err := reopened.instance(instance.ID)
			mustOK(t, err)
			var afterVersion, indexes int
			mustOK(t, reopened.db.QueryRow("PRAGMA user_version").Scan(&afterVersion))
			mustOK(t, reopened.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN ('operations_sandbox_key','diagnostic_unsettled_operations','diagnostic_unsettled_bindings')").Scan(&indexes))
			mustOK(t, validateAgentSchema(reopened.db, afterVersion))
			if afterVersion != version || reopened.incarnation != incarnation || indexes != 3 || phase != "ready" || after.Owner != instance.Owner || after.AccessToken != instance.AccessToken || !after.ExpiresAt.Equal(instance.ExpiresAt) {
				t.Fatal("read-index reopening migrated or changed accepted execution authority")
			}
		})
	}
}

func openCheckpointDatabase(path string) (*sql.DB, error) {
	return sql.Open("sqlite3", path+"?mode=ro&_query_only=1&_busy_timeout=1000")
}

func TestJournalMalformedHeaderRefusalPreservesInventory(t *testing.T) {
	for _, mutation := range []string{"magic", "truncated", "page-size", "populated-zero"} {
		t.Run(mutation, func(t *testing.T) {
			raw := make([]byte, 4096)
			copy(raw, "SQLite format 3\x00")
			binary.BigEndian.PutUint16(raw[16:18], 4096)
			binary.BigEndian.PutUint32(raw[28:32], 1)
			binary.BigEndian.PutUint32(raw[60:64], currentJournalVersion)
			switch mutation {
			case "magic":
				raw[0] = 'x'
			case "truncated":
				raw = raw[:16]
			case "page-size":
				binary.BigEndian.PutUint16(raw[16:18], 513)
			case "populated-zero":
				binary.BigEndian.PutUint32(raw[40:44], 1)
				binary.BigEndian.PutUint32(raw[60:64], 0)
			}
			c := Config{StateDir: t.TempDir()}
			mustOK(t, os.Chmod(c.StateDir, 0700))
			mustOK(t, os.WriteFile(filepath.Join(c.StateDir, "agent.sqlite"), raw, 0600))
			inventory := journalDirectoryInventory(t, c.StateDir)
			j, err := openJournal(c, "pool")
			if err == nil {
				j.close()
				t.Fatal("invalid or already populated header was accepted")
			}
			requireJournalInventoryUnchanged(t, c.StateDir, inventory)
		})
	}
}

func TestJournalRefusesHistorical65536BytePagesWithoutSQLiteEffects(t *testing.T) {
	c := Config{StateDir: t.TempDir()}
	mustOK(t, os.Chmod(c.StateDir, 0700))
	path := filepath.Join(c.StateDir, "agent.sqlite")
	mustOK(t, os.WriteFile(path, nil, 0600))
	db, err := sql.Open("sqlite3", path)
	mustOK(t, err)
	_, err = db.Exec("PRAGMA page_size=65536; PRAGMA journal_mode=WAL; PRAGMA user_version=7; CREATE TABLE retained(value TEXT)")
	mustOK(t, err)
	mustOK(t, db.Close())
	inventory := journalDirectoryInventory(t, c.StateDir)
	j, err := openJournal(c, "pool")
	if err == nil {
		j.close()
		t.Fatal("historical large-page journal was accepted")
	}
	if !strings.Contains(err.Error(), "requires offline migration; existing rows retained") {
		t.Fatalf("valid 65536-byte page encoding was not recognized: %v", err)
	}
	requireJournalInventoryUnchanged(t, c.StateDir, inventory)
}
