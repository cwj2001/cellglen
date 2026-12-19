package volumes

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"time"
)

const attachmentColumns = `volume_id,sandbox_id,node_id,mount_path,read_only,fence_token,state,lease_expires_at_ns,created_at_ns,updated_at_ns`
const selectAttachment = `SELECT ` + attachmentColumns + ` FROM volume_attachments WHERE volume_id=? AND sandbox_id=?`

func scanAttachment(row scanner) (Attachment, error) {
	var a Attachment
	var expires, created, updated int64
	err := row.Scan(&a.VolumeID, &a.SandboxID, &a.NodeID, &a.MountPath, &a.ReadOnly, &a.FenceToken, &a.State, &expires, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Attachment{}, ErrAttachmentNotFound
	}
	if err != nil {
		return Attachment{}, err
	}
	a.LeaseExpiresAt, a.CreatedAt, a.UpdatedAt = fromNS(expires), fromNS(created), fromNS(updated)
	return a, nil
}

func (s *SQLiteStore) GetAttachment(ctx context.Context, id, sandbox string) (Attachment, error) {
	if err := validateBinding(id, sandbox); err != nil {
		return Attachment{}, err
	}
	return scanAttachment(s.db.QueryRowContext(ctx, selectAttachment, id, sandbox))
}

func collectAttachments(rows *sql.Rows) ([]Attachment, error) {
	defer rows.Close()
	var result []Attachment
	for rows.Next() {
		a, err := scanAttachment(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

func (s *SQLiteStore) ListAttachments(ctx context.Context, id string) ([]Attachment, error) {
	if err := ValidateVolumeID(id); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+attachmentColumns+` FROM volume_attachments WHERE volume_id=? ORDER BY sandbox_id`, id)
	if err != nil {
		return nil, err
	}
	return collectAttachments(rows)
}

// ListNodeAttachments returns each sandbox's bindings in insertion order,
// which is also its drive order. Lease changes update rows in place.
func (s *SQLiteStore) ListNodeAttachments(ctx context.Context, nodeID string) ([]Attachment, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+attachmentColumns+` FROM volume_attachments WHERE node_id=? ORDER BY sandbox_id,rowid`, nodeID)
	if err != nil {
		return nil, err
	}
	return collectAttachments(rows)
}

func (s *SQLiteStore) AttachVolume(ctx context.Context, spec AttachSpec, now time.Time) (Volume, Attachment, error) {
	if err := ValidateAttachSpec(spec); err != nil {
		return Volume{}, Attachment{}, err
	}
	var v Volume
	var a Attachment
	now = now.UTC()
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = loadVolume(ctx, tx, spec.VolumeID, spec.ExpectedRevision)
		if err != nil {
			return err
		}
		if v.State != VolumeStateAvailable && v.State != VolumeStateAttached {
			return ErrUnsupportedState
		}
		var busy bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM volume_attachments
 WHERE volume_id=? AND (read_only=0 OR ?=0 OR sandbox_id=?))`, v.ID, spec.ReadOnly, spec.SandboxID).Scan(&busy)
		if err != nil {
			return err
		}
		if busy {
			return ErrVolumeBusy
		}
		v.FenceToken++
		v.State = VolumeStateAttached
		a = Attachment{
			VolumeID: v.ID, SandboxID: spec.SandboxID, NodeID: spec.NodeID, MountPath: cmp.Or(spec.MountPath, v.MountPath),
			ReadOnly: spec.ReadOnly, FenceToken: v.FenceToken, State: AttachmentStateAttaching,
			LeaseExpiresAt: now.Add(cmp.Or(spec.LeaseTTL, DefaultLeaseTTL)), CreatedAt: now, UpdatedAt: now,
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO volume_attachments (`+attachmentColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			a.VolumeID, a.SandboxID, a.NodeID, a.MountPath, a.ReadOnly, a.FenceToken, a.State, a.LeaseExpiresAt.UnixNano(), now.UnixNano(), now.UnixNano())
		if err != nil {
			return err
		}
		return saveVolume(ctx, tx, &v, now)
	})
	if err != nil {
		return Volume{}, Attachment{}, err
	}
	return v, a, nil
}

// A missing binding with an older epoch represents a fenced caller, not a
// failed lookup. Do not compare a live reader with the newest reader's epoch.
func (s *SQLiteStore) withBinding(ctx context.Context, id, sandbox string, token uint64, fn func(*sql.Tx, *Volume, *Attachment) error) (Volume, Attachment, error) {
	if err := validateBinding(id, sandbox); err != nil {
		return Volume{}, Attachment{}, err
	}
	var v Volume
	var a Attachment
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = loadVolume(ctx, tx, id, 0)
		if err != nil {
			return err
		}
		a, err = scanAttachment(tx.QueryRowContext(ctx, selectAttachment, id, sandbox))
		if errors.Is(err, ErrAttachmentNotFound) && token > 0 && token < v.FenceToken {
			return ErrStaleFenceToken
		}
		if err != nil {
			return err
		}
		if token != 0 && token != a.FenceToken {
			return ErrStaleFenceToken
		}
		return fn(tx, &v, &a)
	})
	if err != nil {
		return Volume{}, Attachment{}, err
	}
	return v, a, nil
}

func saveBinding(ctx context.Context, tx *sql.Tx, a *Attachment, previous uint64, now time.Time) error {
	a.UpdatedAt = now.UTC()
	res, err := tx.ExecContext(ctx, `UPDATE volume_attachments SET node_id=?,mount_path=?,fence_token=?,state=?,lease_expires_at_ns=?,updated_at_ns=?
 WHERE volume_id=? AND sandbox_id=? AND fence_token=?`, a.NodeID, a.MountPath, a.FenceToken, a.State, a.LeaseExpiresAt.UnixNano(), now.UnixNano(), a.VolumeID, a.SandboxID, previous)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrStaleFenceToken
	}
	return nil
}

func (s *SQLiteStore) ConfirmAttach(ctx context.Context, id, sandbox string, token uint64, now time.Time) (Attachment, error) {
	if token == 0 {
		return Attachment{}, ErrStaleFenceToken
	}
	_, a, err := s.withBinding(ctx, id, sandbox, token, func(tx *sql.Tx, _ *Volume, a *Attachment) error {
		if a.State != AttachmentStateAttaching {
			return ErrUnsupportedState
		}
		if !a.LeaseExpiresAt.After(now) {
			return ErrStaleFenceToken
		}
		a.State = AttachmentStateAttached
		return saveBinding(ctx, tx, a, token, now)
	})
	return a, err
}

func (s *SQLiteStore) RenewLease(ctx context.Context, id, sandbox string, token uint64, expiry, now time.Time) (Attachment, error) {
	if token == 0 {
		return Attachment{}, ErrStaleFenceToken
	}
	if !expiry.After(now) || expiry.Sub(now) > MaxLeaseTTL {
		return Attachment{}, invalid("lease expiry")
	}
	_, a, err := s.withBinding(ctx, id, sandbox, token, func(tx *sql.Tx, _ *Volume, a *Attachment) error {
		if a.State != AttachmentStateAttached && a.State != AttachmentStateAttaching {
			return ErrUnsupportedState
		}
		if !a.LeaseExpiresAt.After(now) {
			return ErrStaleFenceToken
		}
		a.LeaseExpiresAt = expiry.UTC()
		return saveBinding(ctx, tx, a, token, now)
	})
	return a, err
}

func (s *SQLiteStore) PrepareSuspend(ctx context.Context, id, sandbox string, token uint64, now time.Time) (Volume, Attachment, error) {
	if token == 0 {
		return Volume{}, Attachment{}, ErrStaleFenceToken
	}
	return s.withBinding(ctx, id, sandbox, token, func(tx *sql.Tx, v *Volume, a *Attachment) error {
		if a.State != AttachmentStateAttached {
			return ErrUnsupportedState
		}
		if !a.LeaseExpiresAt.After(now) {
			return ErrStaleFenceToken
		}
		a.State = AttachmentStateSuspendedBound
		if err := saveBinding(ctx, tx, a, token, now); err != nil {
			return err
		}
		return saveVolume(ctx, tx, v, now)
	})
}

func (s *SQLiteStore) ReattachOnResume(ctx context.Context, spec ReattachSpec, now time.Time) (Volume, Attachment, error) {
	if err := ValidateReattachSpec(spec); err != nil {
		return Volume{}, Attachment{}, err
	}
	return s.withBinding(ctx, spec.VolumeID, spec.SandboxID, spec.FenceToken, func(tx *sql.Tx, v *Volume, a *Attachment) error {
		if a.State != AttachmentStateSuspendedBound {
			return ErrUnsupportedState
		}
		previous := a.FenceToken
		if !spec.PreserveFenceToken || spec.NodeID != a.NodeID {
			v.FenceToken++
			a.FenceToken = v.FenceToken
		}
		a.NodeID, a.MountPath = spec.NodeID, cmp.Or(spec.MountPath, a.MountPath)
		a.LeaseExpiresAt = now.UTC().Add(cmp.Or(spec.LeaseTTL, DefaultLeaseTTL))
		a.State = AttachmentStateAttached
		if err := saveBinding(ctx, tx, a, previous, now); err != nil {
			return err
		}
		return saveVolume(ctx, tx, v, now)
	})
}

func updateAfterRemoval(ctx context.Context, tx *sql.Tx, v *Volume, now time.Time) error {
	used, err := hasAttachments(ctx, tx, v.ID)
	if err != nil {
		return err
	}
	if !used {
		v.State = VolumeStateAvailable
	}
	return saveVolume(ctx, tx, v, now)
}

func (s *SQLiteStore) DetachVolume(ctx context.Context, id, sandbox string, token uint64, now time.Time) (Volume, error) {
	if token == 0 {
		return Volume{}, ErrStaleFenceToken
	}
	v, _, err := s.withBinding(ctx, id, sandbox, token, func(tx *sql.Tx, v *Volume, _ *Attachment) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM volume_attachments WHERE volume_id=? AND sandbox_id=? AND fence_token=?`, id, sandbox, token)
		if err != nil {
			return err
		}
		return updateAfterRemoval(ctx, tx, v, now)
	})
	return v, err
}

func (s *SQLiteStore) ForceEvictExpired(ctx context.Context, now time.Time) ([]EvictedAttachment, error) {
	var evicted []EvictedAttachment
	err := s.write(ctx, func(tx *sql.Tx) error {
		const expired = `lease_expires_at_ns<=? AND state IN ('attaching','attached','detaching')`
		rows, err := tx.QueryContext(ctx, `SELECT `+attachmentColumns+` FROM volume_attachments WHERE `+expired+` ORDER BY volume_id,sandbox_id`, now.UnixNano())
		if err != nil {
			return err
		}
		leases, err := collectAttachments(rows)
		if err != nil || len(leases) == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM volume_attachments WHERE `+expired, now.UnixNano()); err != nil {
			return err
		}
		var v Volume
		for _, a := range leases {
			// One new epoch per affected volume, even if several readers expired.
			if v.ID != a.VolumeID {
				v, err = loadVolume(ctx, tx, a.VolumeID, 0)
				if err != nil {
					return err
				}
				v.FenceToken++
				if err := updateAfterRemoval(ctx, tx, &v, now); err != nil {
					return err
				}
			}
			evicted = append(evicted, EvictedAttachment{Attachment: a, NewFenceToken: v.FenceToken})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}
