package volumes

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type sqlStore struct {
	db       *sql.DB
	catalog  string
	postgres bool
	ownsDB   bool
}

func (s *sqlStore) Close() error {
	if s.ownsDB {
		return s.db.Close()
	}
	return nil
}

func (s *sqlStore) write(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func checkOne(res sql.Result, err, conflict error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return conflict
	}
	return nil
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

func (s *sqlStore) CreateVolume(ctx context.Context, v Volume) (Volume, error) {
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
		res, err := tx.ExecContext(ctx, `INSERT INTO `+s.catalog+` (`+volumeColumns+`)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`,
			v.ID, v.Name, v.State, v.SizeMiB, v.Filesystem, v.MountPath, string(labels), v.CreatedAt.UnixNano(), v.UpdatedAt.UnixNano(), v.Revision, v.FenceToken)
		if err := checkOne(res, err, ErrAlreadyExists); err != nil {
			return err
		}
		for k, value := range v.Labels {
			if _, err := tx.ExecContext(ctx, `INSERT INTO volume_labels(volume_id,label_key,label_value) VALUES($1,$2,$3)`, v.ID, k, value); err != nil {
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

func (s *sqlStore) GetVolume(ctx context.Context, id string) (Volume, error) {
	if err := ValidateVolumeID(id); err != nil {
		return Volume{}, err
	}
	return scanVolume(s.db.QueryRowContext(ctx, `SELECT `+volumeColumns+` FROM `+s.catalog+` WHERE id=$1`, id))
}

func (s *sqlStore) GetVolumeByName(ctx context.Context, name string) (Volume, error) {
	if err := ValidateVolumeName(name); err != nil {
		return Volume{}, err
	}
	return scanVolume(s.db.QueryRowContext(ctx, `SELECT `+volumeColumns+` FROM `+s.catalog+` WHERE name=$1`, name))
}

type volumeCursor struct {
	Created int64
	ID      string
}

func (s *sqlStore) ListVolumes(ctx context.Context, opts ListOptions) (ListResult, error) {
	if opts.Limit < 0 || opts.Limit > 500 || (opts.State != "" && !validState(opts.State)) {
		return ListResult{}, invalid("list options")
	}
	if err := ValidateLabels(opts.Labels); err != nil {
		return ListResult{}, err
	}
	limit := cmp.Or(opts.Limit, 50)
	var q strings.Builder
	q.WriteString(`SELECT ` + volumeColumns + ` FROM ` + s.catalog + ` WHERE TRUE`)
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
		q.WriteString(` AND (created_at_ns,id) > ($1,$2)`)
		args = append(args, c.Created, c.ID)
	}
	if opts.State != "" {
		fmt.Fprintf(&q, ` AND state=$%d`, len(args)+1)
		args = append(args, opts.State)
	}
	for k, v := range opts.Labels {
		fmt.Fprintf(&q, ` AND id IN (SELECT volume_id FROM volume_labels WHERE label_key=$%d AND label_value=$%d)`, len(args)+1, len(args)+2)
		args = append(args, k, v)
	}
	fmt.Fprintf(&q, ` ORDER BY created_at_ns,id LIMIT $%d`, len(args)+1)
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

// Lock the parent before inspecting bindings, even when none exist yet.
// SQLite already holds the write reservation via _txlock=immediate.
func (s *sqlStore) loadVolume(ctx context.Context, tx *sql.Tx, id string, expected uint64) (Volume, error) {
	q := `SELECT ` + volumeColumns + ` FROM ` + s.catalog + ` WHERE id=$1`
	if s.postgres {
		q += ` FOR UPDATE`
	}
	v, err := scanVolume(tx.QueryRowContext(ctx, q, id))
	if err == nil && expected != 0 && v.Revision != expected {
		return Volume{}, ErrRevisionConflict
	}
	return v, err
}

func (s *sqlStore) saveVolume(ctx context.Context, tx *sql.Tx, v *Volume, now time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE `+s.catalog+` SET state=$1,fence_token=$2,updated_at_ns=$3,revision=$4 WHERE id=$5 AND revision=$6`,
		v.State, v.FenceToken, now.UnixNano(), v.Revision+1, v.ID, v.Revision)
	if err := checkOne(res, err, ErrRevisionConflict); err != nil {
		return err
	}
	v.Revision++
	v.UpdatedAt = now.UTC()
	return nil
}

func hasAttachments(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM volume_attachments WHERE volume_id=$1)`, id).Scan(&exists)
	return exists, err
}

func (s *sqlStore) changeIdle(ctx context.Context, id string, expected uint64, fn func(*sql.Tx, *Volume) error) (Volume, error) {
	if err := ValidateVolumeID(id); err != nil {
		return Volume{}, err
	}
	var v Volume
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = s.loadVolume(ctx, tx, id, expected)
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

func (s *sqlStore) UpdateVolumeState(ctx context.Context, id string, state VolumeState, expected uint64, now time.Time) (Volume, error) {
	if !validState(state) || state == VolumeStateAttached {
		return Volume{}, ErrUnsupportedState
	}
	return s.changeIdle(ctx, id, expected, func(tx *sql.Tx, v *Volume) error {
		if v.State == VolumeStateDeleting {
			if state == VolumeStateDeleting {
				return nil
			}
			return ErrUnsupportedState
		}
		v.State = state
		return s.saveVolume(ctx, tx, v, now)
	})
}

// An explicit ID can be deleted and recreated with the same initial revision.
// Compare the creation identity under the same lock as the attachment check.
func (s *sqlStore) changeProvisioningVolume(ctx context.Context, expected Volume, fn func(*sql.Tx, *Volume) error) (Volume, error) {
	if expected.Revision == 0 {
		return Volume{}, ErrRevisionConflict
	}
	return s.changeIdle(ctx, expected.ID, expected.Revision, func(tx *sql.Tx, v *Volume) error {
		if v.State != VolumeStateAvailable || !v.CreatedAt.Equal(expected.CreatedAt) {
			return ErrRevisionConflict
		}
		return fn(tx, v)
	})
}

func (s *sqlStore) MarkDeleting(ctx context.Context, expected Volume, now time.Time) (Volume, error) {
	return s.changeProvisioningVolume(ctx, expected, func(tx *sql.Tx, v *Volume) error {
		v.State = VolumeStateDeleting
		return s.saveVolume(ctx, tx, v, now)
	})
}

func (s *sqlStore) RollbackVolumeCreate(ctx context.Context, expected Volume) error {
	_, err := s.changeProvisioningVolume(ctx, expected, func(tx *sql.Tx, v *Volume) error {
		return s.deleteVolume(ctx, tx, v)
	})
	return err
}

func (s *sqlStore) DeleteVolume(ctx context.Context, id string, expected uint64) error {
	_, err := s.changeIdle(ctx, id, expected, func(tx *sql.Tx, v *Volume) error {
		return s.deleteVolume(ctx, tx, v)
	})
	return err
}

// Retries share a deleting revision. Recheck the original creation under the
// writer lock and keep it through local unlink and catalog retirement. Tying the
// transaction itself to ctx could unlock the row while unlink is still running.
func (s *sqlStore) deleteLocalVolume(ctx context.Context, expected Volume, driver *LocalDriver) error {
	return s.write(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		v, err := s.loadVolume(ctx, tx, expected.ID, expected.Revision)
		if err != nil {
			return err
		}
		if v.State != VolumeStateDeleting || !v.CreatedAt.Equal(expected.CreatedAt) {
			return ErrRevisionConflict
		}
		if err := driver.Delete(ctx, v); err != nil {
			return err
		}
		return s.deleteVolume(ctx, tx, &v)
	})
}

func (s *sqlStore) deleteVolume(ctx context.Context, tx *sql.Tx, v *Volume) error {
	// A caller can explicitly recreate an ID while an old node still has its lease.
	if v.FenceToken > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO volume_fence(volume_id,fence_token) VALUES($1,$2)
 ON CONFLICT(volume_id) DO UPDATE SET fence_token=excluded.fence_token`, v.ID, v.FenceToken); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM `+s.catalog+` WHERE id=$1 AND revision=$2`, v.ID, v.Revision)
	return checkOne(res, err, ErrRevisionConflict)
}
