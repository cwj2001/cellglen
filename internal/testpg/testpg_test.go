package testpg

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type custodyRecord struct {
	Version int    `json:"version"`
	Schema  string `json:"schema"`
	DSNFile string `json:"dsnFile"`
}

func readCustody(t *testing.T, path string) custodyRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read retained custody record")
	}
	var record custodyRecord
	if json.Unmarshal(data, &record) != nil || record.Version != 1 || !strings.HasPrefix(record.Schema, "cg_test_") || len(record.Schema) != len("cg_test_")+32 {
		t.Fatal("invalid retained schema responsibility")
	}
	return record
}

func TestCustodyIntentIsPrivateExclusiveAndOptional(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	schema := "cg_test_0123456789abcdef0123456789abcdef"
	dsn := filepath.Join(directory, "operator-dsn")
	path, err := recordCustody(directory, schema, dsn)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("custody record is not private")
	}
	record := readCustody(t, path)
	if record.Schema != schema || record.DSNFile != dsn {
		t.Fatal("custody lost exact schema or private DSN reference")
	}
	if _, err := recordCustody(directory, schema, "different-reference"); err == nil {
		t.Fatal("accepted replacement of retained schema responsibility")
	}
	if readCustody(t, path) != record {
		t.Fatal("failed record replacement changed original responsibility")
	}
	if path, err := recordCustody("", schema, dsn); err != nil || path != "" {
		t.Fatal("absent custody option changed normal helper behavior")
	}
}

func TestCustodyRejectsPublicAndSymlinkDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := recordCustody(root, "unused", "unused"); err == nil {
		t.Fatal("public custody directory accepted")
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, err := recordCustody(link, "unused", "unused"); err == nil {
		t.Fatal("symlink custody directory accepted")
	}
}

func fixtureDatabase(t *testing.T) *sql.DB {
	t.Helper()
	path := os.Getenv("CELLGLEN_TEST_POSTGRES_DSN_FILE")
	if path == "" {
		t.Skip("requires explicit real PostgreSQL fixture for schema custody boundaries")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read explicit PostgreSQL fixture reference")
	}
	config, err := pgx.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal("invalid explicit PostgreSQL fixture configuration")
	}
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { db.Close() })
	return db
}

func schemaPresent(t *testing.T, db *sql.DB, schema string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var present bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)", schema).Scan(&present); err != nil {
		t.Fatal("cannot inspect owned PostgreSQL schema")
	}
	return present
}

// Unlike t.TempDir, this owned root survives a failed real database DROP.
func ownedCustodyRoot(t *testing.T) (string, string) {
	t.Helper()
	root, err := os.MkdirTemp(os.Getenv("CELLGLEN_TEST_POSTGRES_CUSTODY_DIR"), "testpg-custody-")
	if err != nil {
		t.Fatal("cannot create private custody test root")
	}
	directory := filepath.Join(root, "custody")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != 0 {
			t.Log("unresolved test-owned schema custody retained at", root)
			return
		}
		if err := os.RemoveAll(root); err != nil {
			t.Error("cannot remove settled test-owned custody root")
		}
	})
	return root, directory
}

func TestCustodyRealDropReleasesResponsibility(t *testing.T) {
	db := fixtureDatabase(t)
	_, directory := ownedCustodyRoot(t)
	t.Setenv("CELLGLEN_TEST_POSTGRES_CUSTODY_DIR", directory)
	var schema string
	t.Run("record_before_create", func(t *testing.T) {
		config := New(t)
		schema = config.Schema
		record := readCustody(t, filepath.Join(directory, schema+".json"))
		if record.Schema != schema || record.DSNFile != config.DSNFile || schemaPresent(t, db, schema) {
			t.Fatal("responsibility was not retained before possible schema creation")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
			t.Fatal("cannot create isolated owned PostgreSQL schema")
		}
	})
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 || schema == "" || schemaPresent(t, db, schema) {
		t.Fatal("successful helper cleanup did not drop schema and release custody")
	}
}

func TestCustodyInterruptedSchemaRetainsResponsibility(t *testing.T) {
	if os.Getenv("CELLGLEN_TESTPG_INTERRUPTED_CHILD") == "1" {
		config := New(t)
		directory := os.Getenv("CELLGLEN_TEST_POSTGRES_CUSTODY_DIR")
		record := readCustody(t, filepath.Join(directory, config.Schema+".json"))
		if record.Schema != config.Schema || record.DSNFile != config.DSNFile {
			t.Fatal("schema responsibility missing before CREATE")
		}
		db := fixtureDatabase(t)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, "CREATE SCHEMA "+pgx.Identifier{config.Schema}.Sanitize()); err != nil {
			t.Fatal("cannot create isolated interruption schema")
		}
		if err := os.WriteFile(os.Getenv("CELLGLEN_TESTPG_READY"), []byte("created"), 0600); err != nil {
			t.Fatal("cannot publish owned schema readiness")
		}
		time.Sleep(time.Minute)
		t.Fatal("interruption child was not stopped")
	}
	db := fixtureDatabase(t)
	root, directory := ownedCustodyRoot(t)
	// This cleanup is restricted to the one child fixture's retained records.
	// Even an assertion failure must not leak a test-owned real PG schema.
	t.Cleanup(func() {
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Error("cannot inspect interrupted fixture custody")
			return
		}
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			record := readCustody(t, path)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, err := db.ExecContext(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{record.Schema}.Sanitize()+" CASCADE")
			cancel()
			if err != nil {
				t.Error("interrupted fixture schema cleanup failed; custody retained")
				continue
			}
			if err := releaseCustody(path); err != nil {
				t.Error("cannot release dropped fixture custody")
			}
		}
	})
	ready := filepath.Join(root, "ready")
	log, err := os.OpenFile(filepath.Join(root, "child.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestCustodyInterruptedSchemaRetainsResponsibility$", "-test.timeout=45s")
	command.Env = append(os.Environ(), "CELLGLEN_TESTPG_INTERRUPTED_CHILD=1", "CELLGLEN_TESTPG_READY="+ready, "CELLGLEN_TEST_POSTGRES_CUSTODY_DIR="+directory)
	command.Stdout, command.Stderr = log, log
	if err := command.Start(); err != nil {
		t.Fatal("cannot start schema interruption child")
	}
	defer func() {
		if command.ProcessState == nil {
			command.Process.Kill()
			command.Wait()
		}
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("schema interruption child did not become ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatal("cannot interrupt owned schema child")
	}
	if err := command.Wait(); err == nil {
		t.Fatal("killed schema child unexpectedly succeeded")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatal("interruption lost exact schema responsibility")
	}
	record := readCustody(t, filepath.Join(directory, entries[0].Name()))
	if !schemaPresent(t, db, record.Schema) {
		t.Fatal("interruption regression did not retain an actual created schema")
	}
}
