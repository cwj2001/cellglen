package volumes

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"time"
)

const attachmentColumns = `volume_id,sandbox_id,node_id,mount_path,read_only,fence_token,state,lease_expires_at_ns,created_at_ns,updated_at_ns`
const selectAttachment = `SELECT ` + attachmentColumns + ` FROM volume_attachments WHERE volume_id=$1 AND sandbox_id=$2`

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

func (s *sqlStore) GetAttachment(ctx context.Context, id, sandbox string) (Attachment, error) {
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

func (s *sqlStore) ListAttachments(ctx context.Context, id string) ([]Attachment, error) {
	if err := ValidateVolumeID(id); err != nil {
		return nil, err
	}
	return listVolumeAttachments(ctx, s.db, id)
}

func listVolumeAttachments(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string) ([]Attachment, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+attachmentColumns+` FROM volume_attachments WHERE volume_id=$1 ORDER BY sandbox_id`, id)
	if err != nil {
		return nil, err
	}
	return collectAttachments(rows)
}

// ListNodeAttachments returns each sandbox's bindings in insertion order,
// which is also its drive order. Lease changes update rows in place.
func (s *sqlStore) ListNodeAttachments(ctx context.Context, nodeID string) ([]Attachment, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+attachmentColumns+` FROM volume_attachments WHERE node_id=$1 ORDER BY sandbox_id,rowid`, nodeID)
	if err != nil {
		return nil, err
	}
	return collectAttachments(rows)
}

const conflictingVolumeAttachment = `SELECT 1 FROM volume_attachments
 WHERE volume_id=$1 AND (NOT read_only OR NOT $2 OR sandbox_id=$3)`

func (s *sqlStore) CanAttach(ctx context.Context, id, sandbox string, readOnly bool) (bool, error) {
	if err := validateBinding(id, sandbox); err != nil {
		return false, err
	}
	var available bool
	err := s.db.QueryRowContext(ctx, `SELECT NOT EXISTS(`+conflictingVolumeAttachment+`) AND EXISTS(SELECT 1 FROM `+s.catalog+`
 WHERE id=$1 AND state IN ($4,$5))`,
		id, readOnly, sandbox, VolumeStateAvailable, VolumeStateAttached).Scan(&available)
	return available, err
}

func (s *sqlStore) AttachVolume(ctx context.Context, spec AttachSpec, now time.Time) (Volume, Attachment, error) {
	if err := ValidateAttachSpec(spec); err != nil {
		return Volume{}, Attachment{}, err
	}
	var v Volume
	var a Attachment
	now = now.UTC()
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = s.loadVolume(ctx, tx, spec.VolumeID, spec.ExpectedRevision)
		if err != nil {
			return err
		}
		if v.State != VolumeStateAvailable && v.State != VolumeStateAttached {
			return ErrUnsupportedState
		}
		var busy bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(`+conflictingVolumeAttachment+`)`, v.ID, spec.ReadOnly, spec.SandboxID).Scan(&busy)
		if err != nil {
			return err
		}
		if busy {
			return ErrVolumeBusy
		}
		if s.postgres && v.FenceToken == 0 {
			err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT fence_token FROM volume_fence WHERE volume_id=$1),0)`, v.ID).Scan(&v.FenceToken)
			if err != nil {
				return err
			}
		}
		v.FenceToken++
		v.State = VolumeStateAttached
		a = Attachment{
			VolumeID: v.ID, SandboxID: spec.SandboxID, NodeID: spec.NodeID, MountPath: cmp.Or(spec.MountPath, v.MountPath),
			ReadOnly: spec.ReadOnly, FenceToken: v.FenceToken, State: AttachmentStateAttaching,
			LeaseExpiresAt: now.Add(cmp.Or(spec.LeaseTTL, DefaultLeaseTTL)), CreatedAt: now, UpdatedAt: now,
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO volume_attachments (`+attachmentColumns+`) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			a.VolumeID, a.SandboxID, a.NodeID, a.MountPath, a.ReadOnly, a.FenceToken, a.State, a.LeaseExpiresAt.UnixNano(), now.UnixNano(), now.UnixNano())
		if err != nil {
			return err
		}
		return s.saveVolume(ctx, tx, &v, now)
	})
	if err != nil {
		return Volume{}, Attachment{}, err
	}
	return v, a, nil
}

// A missing binding with an older epoch represents a fenced caller, not a
// failed lookup. Do not compare a live reader with the newest reader's epoch.
func (s *sqlStore) withBinding(ctx context.Context, id, sandbox string, token uint64, fn func(*sql.Tx, *Volume, *Attachment) error) (Volume, Attachment, error) {
	if err := validateBinding(id, sandbox); err != nil {
		return Volume{}, Attachment{}, err
	}
	var v Volume
	var a Attachment
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = s.loadVolume(ctx, tx, id, 0)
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
		if err := checkAttachmentNode(ctx, a.NodeID); err != nil {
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
	res, err := tx.ExecContext(ctx, `UPDATE volume_attachments SET node_id=$1,mount_path=$2,fence_token=$3,state=$4,lease_expires_at_ns=$5,updated_at_ns=$6
 WHERE volume_id=$7 AND sandbox_id=$8 AND fence_token=$9`, a.NodeID, a.MountPath, a.FenceToken, a.State, a.LeaseExpiresAt.UnixNano(), now.UnixNano(), a.VolumeID, a.SandboxID, previous)
	return checkOne(res, err, ErrStaleFenceToken)
}

func (s *sqlStore) ConfirmAttach(ctx context.Context, id, sandbox string, token uint64, now time.Time) (Attachment, error) {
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

func (s *sqlStore) RenewLease(ctx context.Context, id, sandbox string, token uint64, expiry, now time.Time) (Attachment, error) {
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

func (s *sqlStore) PrepareSuspend(ctx context.Context, id, sandbox string, token uint64, now time.Time) (Volume, Attachment, error) {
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
		return s.saveVolume(ctx, tx, v, now)
	})
}

func (s *sqlStore) ReattachOnResume(ctx context.Context, spec ReattachSpec, now time.Time) (Volume, Attachment, error) {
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
		return s.saveVolume(ctx, tx, v, now)
	})
}

func validateRelocation(fromSandboxID, fromNodeID, toSandboxID, toNodeID string, leaseTTL time.Duration) error {
	for _, id := range []string{fromSandboxID, toSandboxID} {
		if err := ValidateSandboxID(id); err != nil {
			return err
		}
	}
	for _, id := range []string{fromNodeID, toNodeID} {
		if err := ValidateNodeID(id); err != nil {
			return err
		}
	}
	if fromSandboxID == toSandboxID && fromNodeID == toNodeID {
		return invalid("relocation requires distinct source and target owners")
	}
	return validateTTL(leaseTTL)
}

func (s *sqlStore) RelocateSuspendedAttachments(ctx context.Context, fromSandboxID, fromNodeID, toSandboxID, toNodeID string, leaseTTL time.Duration) ([]Attachment, error) {
	if err := validateRelocation(fromSandboxID, fromNodeID, toSandboxID, toNodeID, leaseTTL); err != nil {
		return nil, err
	}
	const predicate = `sandbox_id=$1 OR sandbox_id=$2`
	args := []any{fromSandboxID, toSandboxID}
	var relocated []Attachment
	err := s.write(ctx, func(tx *sql.Tx) error {
		parents, err := s.lockAttachmentParents(ctx, tx, predicate, args...)
		if err != nil {
			return err
		}
		// Read both sandboxes in one fresh snapshot after waiting for the locks.
		// A concurrent move or attach may have added a parent to the set. Fail
		// without writing rather than acquire that lock out of order or ignore it.
		rows, err := tx.QueryContext(ctx, `SELECT `+attachmentColumns+` FROM volume_attachments WHERE `+predicate+` ORDER BY rowid`, args...)
		if err != nil {
			return err
		}
		leases, err := collectAttachments(rows)
		if err != nil || len(leases) == 0 {
			return err
		}
		owner := &leases[0]
		targetOnly := owner.SandboxID == toSandboxID && owner.NodeID == toNodeID
		if !targetOnly && (owner.SandboxID != fromSandboxID || owner.NodeID != fromNodeID) {
			return ErrUnsupportedState
		}
		for _, a := range leases[1:] {
			if a.SandboxID != owner.SandboxID || a.NodeID != owner.NodeID {
				return ErrUnsupportedState // do not merge leases into an occupied target
			}
		}
		byID := make(map[string]*Volume, len(parents))
		for i := range parents {
			byID[parents[i].ID] = &parents[i]
		}
		for _, a := range leases {
			if byID[a.VolumeID] == nil {
				return ErrRevisionConflict
			}
			switch a.State {
			case AttachmentStateSuspendedBound:
			case AttachmentStateAttaching, AttachmentStateAttached:
				if !targetOnly {
					return ErrUnsupportedState
				}
			default:
				return ErrUnsupportedState
			}
		}
		if targetOnly {
			relocated = leases // an adopted or still-suspended retry needs no writes
			return nil
		}

		now := time.Now().UTC()
		expiry := now.Add(cmp.Or(leaseTTL, DefaultLeaseTTL))
		for i := range leases {
			a := &leases[i]
			v := byID[a.VolumeID]
			// The catalog fence is authoritative now; the object head only
			// advances when the target first syncs its working copy.
			v.FenceToken++
			res, err := tx.ExecContext(ctx, `UPDATE volume_attachments
 SET sandbox_id=$1,node_id=$2,fence_token=$3,state='suspended-bound',lease_expires_at_ns=$4,updated_at_ns=$5
 WHERE volume_id=$6 AND sandbox_id=$7 AND node_id=$8 AND fence_token=$9`,
				toSandboxID, toNodeID, v.FenceToken, expiry.UnixNano(), now.UnixNano(), a.VolumeID, fromSandboxID, fromNodeID, a.FenceToken)
			if err := checkOne(res, err, ErrStaleFenceToken); err != nil {
				return err
			}
			if err := s.saveVolume(ctx, tx, v, now); err != nil {
				return err
			}
			a.SandboxID, a.NodeID, a.FenceToken = toSandboxID, toNodeID, v.FenceToken
			a.LeaseExpiresAt, a.UpdatedAt = expiry, now
		}
		relocated = leases
		return nil
	})
	if err != nil {
		return nil, err
	}
	return relocated, nil
}

func deleteBinding(ctx context.Context, tx *sql.Tx, a *Attachment) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM volume_attachments WHERE volume_id=$1 AND sandbox_id=$2 AND fence_token=$3`,
		a.VolumeID, a.SandboxID, a.FenceToken)
	return checkOne(res, err, ErrStaleFenceToken)
}

func (s *sqlStore) updateAfterRemoval(ctx context.Context, tx *sql.Tx, v *Volume, now time.Time) error {
	used, err := hasAttachments(ctx, tx, v.ID)
	if err != nil {
		return err
	}
	if !used {
		v.State = VolumeStateAvailable
	}
	return s.saveVolume(ctx, tx, v, now)
}

func (s *sqlStore) DetachVolume(ctx context.Context, id, sandbox string, token uint64, now time.Time) (Volume, error) {
	if token == 0 {
		return Volume{}, ErrStaleFenceToken
	}
	v, _, err := s.withBinding(ctx, id, sandbox, token, func(tx *sql.Tx, v *Volume, a *Attachment) error {
		if err := deleteBinding(ctx, tx, a); err != nil {
			return err
		}
		return s.updateAfterRemoval(ctx, tx, v, now)
	})
	return v, err
}

func (s *sqlStore) ForceEvictExpired(ctx context.Context, now time.Time) ([]EvictedAttachment, error) {
	const expired = `lease_expires_at_ns<=$1 AND state IN ('attaching','attached','detaching')`
	return s.evictMatchingAttachments(ctx, expired, now.UnixNano(), now)
}

func (s *sqlStore) ForceReleaseNodeAttachments(ctx context.Context, nodeID string, now time.Time) ([]EvictedAttachment, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	return s.evictMatchingAttachments(ctx, `node_id=$1`, nodeID, now)
}

func (s *sqlStore) ForceReleaseVolumeAttachments(ctx context.Context, volumeID, nodeID, sandboxID string, now time.Time) ([]EvictedAttachment, error) {
	if err := ValidateVolumeID(volumeID); err != nil {
		return nil, err
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	q := `SELECT ` + attachmentColumns + ` FROM volume_attachments WHERE node_id=$1 AND volume_id=$2`
	args := []any{nodeID, volumeID}
	if sandboxID != "" {
		if err := ValidateSandboxID(sandboxID); err != nil {
			return nil, err
		}
		q += ` AND sandbox_id=$3`
		args = append(args, sandboxID)
	}

	var evicted []EvictedAttachment
	err := s.write(ctx, func(tx *sql.Tx) error {
		v, err := s.loadVolume(ctx, tx, volumeID, 0)
		if err != nil {
			return err
		}
		evicted, err = s.evictAttachmentsLocked(ctx, tx, &v, now, nil, q+` ORDER BY sandbox_id`, args...)
		if err == nil && len(evicted) == 0 {
			return ErrAttachmentNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}

// predicate is an internal SQL fragment with one bound parameter. The query
// finds all parents before modifying bindings; every writer locks the parent
// before touching a lease, and multi-volume writers take parents in ID order.
func (s *sqlStore) evictMatchingAttachments(ctx context.Context, predicate string, value any, now time.Time) ([]EvictedAttachment, error) {
	var evicted []EvictedAttachment
	err := s.write(ctx, func(tx *sql.Tx) error {
		parents, err := s.lockAttachmentParents(ctx, tx, predicate, value)
		if err != nil {
			return err
		}
		q := `SELECT ` + attachmentColumns + ` FROM volume_attachments WHERE ` + predicate + ` AND volume_id=$2 ORDER BY sandbox_id`
		for i := range parents {
			// Recheck the predicate after locking, since a renewal, transfer
			// or suspension may have committed while we waited for the lock.
			evicted, err = s.evictAttachmentsLocked(ctx, tx, &parents[i], now, evicted, q, value, parents[i].ID)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}

func (s *sqlStore) lockAttachmentParents(ctx context.Context, tx *sql.Tx, predicate string, args ...any) ([]Volume, error) {
	q := `SELECT ` + volumeColumns + ` FROM ` + s.catalog + ` WHERE id IN
 (SELECT volume_id FROM volume_attachments WHERE ` + predicate + `) ORDER BY id`
	if s.postgres {
		q += ` FOR UPDATE`
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parents []Volume
	for rows.Next() {
		v, err := scanVolume(rows)
		if err != nil {
			return nil, err
		}
		parents = append(parents, v)
	}
	return parents, rows.Err()
}

func (s *sqlStore) evictAttachmentsLocked(ctx context.Context, tx *sql.Tx, v *Volume, now time.Time, evicted []EvictedAttachment, q string, args ...any) ([]EvictedAttachment, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	leases, err := collectAttachments(rows)
	if err != nil {
		return nil, err
	}
	if len(leases) == 0 {
		return evicted, nil
	}
	v.FenceToken++
	for i := range leases {
		if err := deleteBinding(ctx, tx, &leases[i]); err != nil {
			return nil, err
		}
		evicted = append(evicted, EvictedAttachment{Attachment: leases[i], NewFenceToken: v.FenceToken})
	}
	return evicted, s.updateAfterRemoval(ctx, tx, v, now)
}
