package volumes

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

type SQLiteStore struct{ db *sql.DB }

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
	s := &SQLiteStore{db: db}
	if err := s.init(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func NewSQLiteStore(path string) (*SQLiteStore, error) {
	return OpenSQLiteStore(context.Background(), path)
}

func (s *SQLiteStore) Close() error { return s.db.Close() }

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

// _txlock=immediate takes the write reservation before any reads, including
// checks which depend on the absence of a row (writer exclusion and deletion).
func (s *SQLiteStore) write(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

const volumeColumns = `id,name,state,size_mib,filesystem,mount_path,labels_json,created_at_ns,updated_at_ns,revision,fence_token`

type scanner interface{ Scan(...any) error }

func scanVolume(row scanner) (Volume, error) {
	var v Volume
	var labels []byte
	var created, updated int64
	err := row.Scan(&v.ID, &v.Name, &v.State, &v.SizeMiB, &v.Filesystem, &v.MountPath, &labels, &created, &updated, &v.Revision, &v.FenceToken)
	if errors.Is(err, sql.ErrNoRows) {
		return Volume{}, ErrNotFound
	}
	if err != nil {
		return Volume{}, err
	}
	if err := json.Unmarshal(labels, &v.Labels); err != nil {
		return Volume{}, fmt.Errorf("%w: labels: %v", ErrCorrupt, err)
	}
	v.CreatedAt, v.UpdatedAt = fromNS(created), fromNS(updated)
	return v, nil
}

func fromNS(ns int64) time.Time { return time.Unix(0, ns).UTC() }

func (s *SQLiteStore) CreateVolume(ctx context.Context, v Volume) (Volume, error) {
	if err := ValidateVolumeID(v.ID); err != nil {
		return Volume{}, err
	}
	if err := ValidateVolumeSpec(VolumeSpec{ID: v.ID, Name: v.Name, SizeMiB: v.SizeMiB, Filesystem: v.Filesystem, MountPath: v.MountPath, Labels: v.Labels}); err != nil {
		return Volume{}, err
	}
	v.Filesystem = cmp.Or(v.Filesystem, FilesystemExt4)
	v.MountPath = cmp.Or(v.MountPath, DefaultMountPath)
	v.State, v.Revision, v.FenceToken = VolumeStateAvailable, 1, 0
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now()
	}
	v.CreatedAt = v.CreatedAt.UTC()
	v.UpdatedAt = v.CreatedAt
	labels, err := json.Marshal(v.Labels)
	if err != nil {
		return Volume{}, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO volumes (`+volumeColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			v.ID, v.Name, v.State, v.SizeMiB, v.Filesystem, v.MountPath, string(labels), v.CreatedAt.UnixNano(), v.UpdatedAt.UnixNano(), v.Revision, v.FenceToken)
		var e sqlite3.Error
		if errors.As(err, &e) && (e.ExtendedCode == sqlite3.ErrConstraintUnique || e.ExtendedCode == sqlite3.ErrConstraintPrimaryKey) {
			return ErrAlreadyExists
		}
		if err != nil {
			return err
		}
		for k, value := range v.Labels {
			if _, err := tx.ExecContext(ctx, `INSERT INTO volume_labels(volume_id,label_key,label_value) VALUES(?,?,?)`, v.ID, k, value); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Volume{}, err
	}
	return v, nil
}

const selectVolume = `SELECT ` + volumeColumns + ` FROM volumes WHERE id=?`

func (s *SQLiteStore) GetVolume(ctx context.Context, id string) (Volume, error) {
	if err := ValidateVolumeID(id); err != nil {
		return Volume{}, err
	}
	return scanVolume(s.db.QueryRowContext(ctx, selectVolume, id))
}

func (s *SQLiteStore) GetVolumeByName(ctx context.Context, name string) (Volume, error) {
	if err := ValidateVolumeName(name); err != nil {
		return Volume{}, err
	}
	return scanVolume(s.db.QueryRowContext(ctx, `SELECT `+volumeColumns+` FROM volumes WHERE name=?`, name))
}

type volumeCursor struct {
	Created int64
	ID      string
}

func (s *SQLiteStore) ListVolumes(ctx context.Context, opts ListOptions) (ListResult, error) {
	if opts.Limit < 0 || opts.Limit > 500 || (opts.State != "" && !validState(opts.State)) {
		return ListResult{}, invalid("list options")
	}
	if err := ValidateLabels(opts.Labels); err != nil {
		return ListResult{}, err
	}
	limit := cmp.Or(opts.Limit, 50)
	var q strings.Builder
	q.WriteString(`SELECT ` + volumeColumns + ` FROM volumes WHERE 1`)
	var args []any
	if opts.Cursor != "" {
		var c volumeCursor
		if len(opts.Cursor) > 512 {
			return ListResult{}, invalid("cursor")
		}
		data, err := base64.RawURLEncoding.Strict().DecodeString(opts.Cursor)
		if err != nil || json.Unmarshal(data, &c) != nil || ValidateVolumeID(c.ID) != nil {
			return ListResult{}, invalid("cursor")
		}
		q.WriteString(` AND (created_at_ns,id) > (?,?)`)
		args = append(args, c.Created, c.ID)
	}
	if opts.State != "" {
		q.WriteString(` AND state=?`)
		args = append(args, opts.State)
	}
	for k, v := range opts.Labels {
		q.WriteString(` AND id IN (SELECT volume_id FROM volume_labels WHERE label_key=? AND label_value=?)`)
		args = append(args, k, v)
	}
	q.WriteString(` ORDER BY created_at_ns,id LIMIT ?`)
	rows, err := s.db.QueryContext(ctx, q.String(), append(args, limit+1)...)
	if err != nil {
		return ListResult{}, err
	}
	defer rows.Close()
	result := ListResult{Volumes: []Volume{}}
	for rows.Next() {
		if len(result.Volumes) == limit {
			last := result.Volumes[limit-1]
			data, _ := json.Marshal(volumeCursor{last.CreatedAt.UnixNano(), last.ID})
			result.NextCursor = base64.RawURLEncoding.EncodeToString(data)
			break
		}
		v, err := scanVolume(rows)
		if err != nil {
			return ListResult{}, err
		}
		result.Volumes = append(result.Volumes, v)
	}
	return result, rows.Err()
}

func loadVolume(ctx context.Context, tx *sql.Tx, id string, expected uint64) (Volume, error) {
	v, err := scanVolume(tx.QueryRowContext(ctx, selectVolume, id))
	if err == nil && expected != 0 && v.Revision != expected {
		return Volume{}, ErrRevisionConflict
	}
	return v, err
}

func saveVolume(ctx context.Context, tx *sql.Tx, v *Volume, now time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE volumes SET state=?,fence_token=?,updated_at_ns=?,revision=? WHERE id=? AND revision=?`,
		v.State, v.FenceToken, now.UnixNano(), v.Revision+1, v.ID, v.Revision)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrRevisionConflict
	}
	v.Revision++
	v.UpdatedAt = now.UTC()
	return nil
}

func hasAttachments(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM volume_attachments WHERE volume_id=?)`, id).Scan(&exists)
	return exists, err
}

func (s *SQLiteStore) changeIdle(ctx context.Context, id string, expected uint64, fn func(*sql.Tx, *Volume) error) (Volume, error) {
	if err := ValidateVolumeID(id); err != nil {
		return Volume{}, err
	}
	var v Volume
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = loadVolume(ctx, tx, id, expected)
		if err != nil {
			return err
		}
		used, err := hasAttachments(ctx, tx, id)
		if err != nil {
			return err
		}
		if used || v.State == VolumeStateAttached {
			return ErrVolumeInUse
		}
		return fn(tx, &v)
	})
	if err != nil {
		return Volume{}, err
	}
	return v, nil
}

func (s *SQLiteStore) UpdateVolumeState(ctx context.Context, id string, state VolumeState, expected uint64, now time.Time) (Volume, error) {
	if !validState(state) || state == VolumeStateAttached {
		return Volume{}, ErrUnsupportedState
	}
	return s.changeIdle(ctx, id, expected, func(tx *sql.Tx, v *Volume) error {
		if v.State == VolumeStateDeleting && state != VolumeStateDeleting {
			return ErrUnsupportedState
		}
		v.State = state
		return saveVolume(ctx, tx, v, now)
	})
}

func (s *SQLiteStore) DeleteVolume(ctx context.Context, id string, expected uint64) error {
	_, err := s.changeIdle(ctx, id, expected, func(tx *sql.Tx, v *Volume) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM volumes WHERE id=? AND revision=?`, id, v.Revision)
		return err
	})
	return err
}
