// Package testpg provisions isolated schemas in an explicitly supplied real
// PostgreSQL fixture. It never starts services or substitutes SQLite. CI must
// set CELLGLEN_TEST_POSTGRES_DSN_FILE to an owned private URI file; tests clearly
// skip if absent. Local loopback sslmode=disable is a test-only exception.
// Optional CELLGLEN_TEST_POSTGRES_CUSTODY_DIR retains private schema ownership
// before New returns (before callers can CREATE), until DROP is confirmed.
package testpg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type Config struct {
	DataDir string
	DSNFile string
	Schema  string
}

func New(t testing.TB) Config {
	t.Helper()
	path := os.Getenv("CELLGLEN_TEST_POSTGRES_DSN_FILE")
	if path == "" {
		t.Skip("requires actual PostgreSQL: set CELLGLEN_TEST_POSTGRES_DSN_FILE to a private DSN file")
	}
	if !filepath.IsAbs(path) {
		t.Fatal("test PostgreSQL DSN file path must be absolute")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal("cannot open test PostgreSQL DSN file")
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Size() > 65536 {
		f.Close()
		t.Fatal("test PostgreSQL DSN must be owned private regular file")
	}
	data := make([]byte, info.Size())
	_, err = f.ReadAt(data, 0)
	f.Close()
	if err != nil {
		t.Fatal("cannot read test PostgreSQL DSN file")
	}
	conn, err := pgx.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal("invalid test PostgreSQL DSN")
	}
	db := stdlib.OpenDB(*conn)
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		db.Close()
		t.Fatal("cannot create test schema identity")
	}
	schema := "cg_test_" + hex.EncodeToString(nonce[:])
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		db.Close()
		t.Fatal(err)
	}
	custody, err := recordCustody(os.Getenv("CELLGLEN_TEST_POSTGRES_CUSTODY_DIR"), schema, path)
	if err != nil {
		db.Close()
		t.Fatal("cannot retain test PostgreSQL schema custody")
	}
	t.Cleanup(func() {
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, `DROP SCHEMA IF EXISTS "`+schema+`" CASCADE`); err != nil {
			t.Error("test PostgreSQL schema cleanup failed")
			return
		}
		if err := releaseCustody(custody); err != nil {
			t.Error("test PostgreSQL schema dropped but custody release failed")
		}
	})
	return Config{DataDir: dir, DSNFile: path, Schema: schema}
}

// recordCustody persists intent, not proof that a schema already exists. The
// directory must outlive t.TempDir and the test process; no DSN bytes are copied.
func recordCustody(directory, schema, dsnFile string) (string, error) {
	if directory == "" {
		return "", nil
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(directory) || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return "", errors.New("invalid private schema custody directory")
	}
	path := filepath.Join(directory, schema+".json")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	record := struct {
		Version int    `json:"version"`
		Schema  string `json:"schema"`
		DSNFile string `json:"dsnFile"`
	}{Version: 1, Schema: schema, DSNFile: dsnFile}
	if err = json.NewEncoder(f).Encode(record); err != nil {
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = syncCustodyDirectory(directory); err != nil {
		return "", err
	}
	return path, nil
}

// Called only after DROP succeeds. Failure leaves a conservative obligation.
func releaseCustody(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncCustodyDirectory(filepath.Dir(path))
}

func syncCustodyDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
