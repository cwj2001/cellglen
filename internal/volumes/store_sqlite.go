package volumes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3"
)

type SQLiteStore struct {
	sqlStore
	objectLockDir string
}

var _ Store = (*SQLiteStore)(nil)

const schema = `
CREATE TABLE IF NOT EXISTS schema_version (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL
);
INSERT OR IGNORE INTO schema_version(singleton,version) VALUES(1,1);
CREATE TABLE IF NOT EXISTS volumes (
 id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
 state TEXT NOT NULL CHECK(state IN ('available','attached','deleting','error')),
 size_mib INTEGER NOT NULL CHECK(size_mib > 0), filesystem TEXT NOT NULL,
 mount_path TEXT NOT NULL, labels_json TEXT NOT NULL,
 created_at_ns INTEGER NOT NULL, updated_at_ns INTEGER NOT NULL,
 revision INTEGER NOT NULL CHECK(revision > 0), fence_token INTEGER NOT NULL CHECK(fence_token >= 0)
);
CREATE INDEX IF NOT EXISTS idx_volumes_created ON volumes(created_at_ns,id);
CREATE TABLE IF NOT EXISTS volume_labels (
 volume_id TEXT NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
 label_key TEXT NOT NULL, label_value TEXT NOT NULL, PRIMARY KEY(volume_id,label_key)
);
CREATE INDEX IF NOT EXISTS idx_volume_labels_lookup ON volume_labels(label_key,label_value,volume_id);
CREATE TABLE IF NOT EXISTS volume_attachments (
 volume_id TEXT NOT NULL REFERENCES volumes(id) ON DELETE RESTRICT,
 sandbox_id TEXT NOT NULL, node_id TEXT NOT NULL, mount_path TEXT NOT NULL,
 read_only INTEGER NOT NULL CHECK(read_only IN (0,1)),
 fence_token INTEGER NOT NULL CHECK(fence_token > 0),
 state TEXT NOT NULL CHECK(state IN ('attaching','attached','detaching','suspended-bound')),
 lease_expires_at_ns INTEGER NOT NULL, created_at_ns INTEGER NOT NULL, updated_at_ns INTEGER NOT NULL,
 PRIMARY KEY(volume_id,sandbox_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_volume_attachments_single_writer ON volume_attachments(volume_id) WHERE read_only=0;
CREATE INDEX IF NOT EXISTS idx_volume_attachments_expiry ON volume_attachments(lease_expires_at_ns);
CREATE INDEX IF NOT EXISTS idx_volume_attachments_node ON volume_attachments(node_id,sandbox_id);
CREATE TABLE IF NOT EXISTS volume_fence (
 volume_id TEXT PRIMARY KEY, fence_token INTEGER NOT NULL CHECK(fence_token > 0)
);
`

// OpenSQLiteStore opens a dedicated file, creating missing private directories.
func OpenSQLiteStore(ctx context.Context, path string) (*SQLiteStore, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, invalid("SQLite path")
	}
	dir, err := openHostDir(filepath.Dir(path), true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f, err := openRegular(dir, filepath.Base(path), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(f.Chmod(0600), f.Close(), dir.Sync()); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_txlock=immediate&_busy_timeout=5000&_foreign_keys=on&_journal_mode=WAL&_synchronous=FULL"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &SQLiteStore{sqlStore: sqlStore{db: db, catalog: "volumes", ownsDB: true}, objectLockDir: path + ".object-locks"}
	if err := s.init(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func NewSQLiteStore(path string) (*SQLiteStore, error) {
	return OpenSQLiteStore(context.Background(), path)
}

// HasData reports whether the local store contains any volumes or leases.
func (s *SQLiteStore) HasData(ctx context.Context) (bool, error) {
	var hasData bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM volumes) OR EXISTS(SELECT 1 FROM volume_attachments)`).Scan(&hasData)
	return hasData, err
}

func (s *SQLiteStore) init(ctx context.Context) error {
	for pragma, want := range map[string]string{"foreign_keys": "1", "synchronous": "2", "journal_mode": "wal"} {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("SQLite pragma %s: got %q, want %q", pragma, got, want)
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		var version int
		if err := tx.QueryRowContext(ctx, "SELECT version FROM schema_version WHERE singleton=1").Scan(&version); err != nil {
			return err
		}
		if version != 1 {
			return fmt.Errorf("unsupported volume schema version %d", version)
		}
		return nil
	})
}
