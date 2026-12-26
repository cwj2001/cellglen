package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/volumes"
)

const (
	ErrVolumeHandoffDrift    failoverError = "volume handoff inventory drift"
	ErrVolumeHandoffConflict failoverError = "volume handoff state conflict"
)

type HandoffResult uint8

const (
	HandoffMoved HandoffResult = iota + 1
	HandoffReplay
	HandoffCompleted
)

// VolumeHandoff binds a checkpoint to the exact receiver command and volume
// fences for one attempt. The epoch increases only after a verified rollback.
type VolumeHandoff struct {
	SourceSandboxID, CheckpointDigest, SourceNodeID  string
	TargetSandboxID, TargetNodeID, TargetIncarnation string
	AttemptEpoch                                     int64
	RestoreCommand                                   nodeagent.CreateRequest
	ExpectedVolumes                                  []checkpointstore.WorkspaceVolumeRef
	RelocatedTokens                                  map[string]uint64
}

const (
	handoffRelocated  = "relocated"
	handoffRolledBack = "rolled_back"
	handoffCompleted  = "completed"
	handoffColumns    = `source_sandbox_id, checkpoint_digest, source_node_id, target_sandbox_id, target_node_id,
		target_incarnation, attempt_epoch, phase, restore_command, expected_volumes, relocated_tokens`
)

func scanVolumeHandoff(row *sql.Row) (VolumeHandoff, string, error) {
	var h VolumeHandoff
	var phase string
	var command, expected, tokens []byte
	if err := row.Scan(&h.SourceSandboxID, &h.CheckpointDigest, &h.SourceNodeID, &h.TargetSandboxID, &h.TargetNodeID,
		&h.TargetIncarnation, &h.AttemptEpoch, &phase, &command, &expected, &tokens); err != nil {
		return VolumeHandoff{}, "", err
	}
	if err := json.Unmarshal(command, &h.RestoreCommand); err != nil {
		return VolumeHandoff{}, "", fmt.Errorf("decode volume handoff restore command: %w", err)
	}
	if err := json.Unmarshal(expected, &h.ExpectedVolumes); err != nil {
		return VolumeHandoff{}, "", fmt.Errorf("decode volume handoff inventory: %w", err)
	}
	if err := json.Unmarshal(tokens, &h.RelocatedTokens); err != nil {
		return VolumeHandoff{}, "", fmt.Errorf("decode volume handoff fences: %w", err)
	}
	return h, phase, nil
}

// PendingVolumeHandoff discovers a receiver even if its S3 pin was never created.
func (s *PostgresFailoverLeaseStore) PendingVolumeHandoff(ctx context.Context, sourceID, digest string) (VolumeHandoff, bool, error) {
	return s.lookupVolumeHandoff(ctx, sourceID, digest, handoffRelocated)
}

// RolledBackVolumeHandoff identifies the receiver whose pin can be removed
// after a crash interrupted post-rollback pin cleanup.
func (s *PostgresFailoverLeaseStore) RolledBackVolumeHandoff(ctx context.Context, sourceID, digest string) (VolumeHandoff, bool, error) {
	return s.lookupVolumeHandoff(ctx, sourceID, digest, handoffRolledBack)
}

func (s *PostgresFailoverLeaseStore) lookupVolumeHandoff(ctx context.Context, sourceID, digest, phase string) (VolumeHandoff, bool, error) {
	h, _, err := scanVolumeHandoff(s.db.QueryRowContext(ctx, `SELECT `+handoffColumns+` FROM `+s.handoffTable+`
		WHERE source_sandbox_id=$1 AND checkpoint_digest=$2 AND phase=$3`, sourceID, digest, phase))
	if errors.Is(err, sql.ErrNoRows) {
		return VolumeHandoff{}, false, nil
	}
	return h, err == nil, err
}

func (s *PostgresFailoverLeaseStore) lockVolumeHandoffLease(ctx context.Context, tx *sql.Tx, lease RelocationLease, sourceID, nodeID string) (time.Time, error) {
	if sourceID == "" || nodeID == "" || lease.Token == "" || lease.SandboxID != sourceID || lease.SourceNodeID != nodeID {
		return time.Time{}, ErrRelocationLeaseHeld
	}
	var expiry time.Time
	err := tx.QueryRowContext(ctx, `SELECT expires_at FROM `+s.table+`
		WHERE sandbox_id=$1 AND source_node_id=$2 AND token=$3 FOR SHARE`, sourceID, nodeID, lease.Token).Scan(&expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrRelocationLeaseHeld
	}
	if err != nil {
		return time.Time{}, err
	}
	// Sample the clock after taking the row lock; the lock itself may wait
	// past the expiry without a change to the lease row.
	_, err = s.liveHandoffTime(ctx, tx, expiry)
	return expiry, err
}

func (s *PostgresFailoverLeaseStore) handoffTime(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	if s.Now != nil {
		return s.Now().UTC(), nil
	}
	var now time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now, err
}

func (s *PostgresFailoverLeaseStore) liveHandoffTime(ctx context.Context, tx *sql.Tx, expiry time.Time) (time.Time, error) {
	now, err := s.handoffTime(ctx, tx)
	if err == nil && !now.Before(expiry) {
		err = ErrRelocationLeaseHeld
	}
	return now, err
}

// SHARE permits concurrent calls with the same hold. Serialize overlapping
// handoffs even when there is no handoff row (or target attachment) to lock.
// Lock order is hold, owner advisory keys, handoff row, then parents by ID.
func (s *PostgresFailoverLeaseStore) lockHandoffOwners(ctx context.Context, tx *sql.Tx, source, target string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(key) FROM (
		SELECT DISTINCT hashtextextended($1::text || id, 0) AS key
		FROM (VALUES ($2::text), ($3::text)) AS owners(id) ORDER BY key
	) AS locks`, "cellglen-failover-volume-handoff:"+s.handoffTable+":", source, target)
	return err
}

func (s *PostgresFailoverLeaseStore) lockedVolumeHandoff(ctx context.Context, tx *sql.Tx, sourceID, digest string) (VolumeHandoff, string, error) {
	return scanVolumeHandoff(tx.QueryRowContext(ctx, `SELECT `+handoffColumns+` FROM `+s.handoffTable+`
		WHERE source_sandbox_id=$1 AND checkpoint_digest=$2 FOR UPDATE`, sourceID, digest))
}

// BeginVolumeHandoff records the receiver and transfers all suspended leases
// atomically, or returns the previously stored command without moving leases.
func (s *PostgresFailoverLeaseStore) BeginVolumeHandoff(ctx context.Context, lease RelocationLease, desired VolumeHandoff) (VolumeHandoff, HandoffResult, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	defer tx.Rollback()
	expiry, err := s.lockVolumeHandoffLease(ctx, tx, lease, desired.SourceSandboxID, desired.SourceNodeID)
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	if err := s.lockHandoffOwners(ctx, tx, desired.SourceSandboxID, desired.TargetSandboxID); err != nil {
		return VolumeHandoff{}, 0, err
	}
	prior, phase, err := s.lockedVolumeHandoff(ctx, tx, desired.SourceSandboxID, desired.CheckpointDigest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return VolumeHandoff{}, 0, err
	}
	desired.AttemptEpoch = 1
	if err == nil {
		if _, err := s.liveHandoffTime(ctx, tx, expiry); err != nil {
			return VolumeHandoff{}, 0, err
		}
		if prior.SourceNodeID != desired.SourceNodeID {
			return VolumeHandoff{}, 0, ErrVolumeHandoffConflict
		}
		switch phase {
		case handoffRelocated:
			return prior, HandoffReplay, nil
		case handoffCompleted:
			return prior, HandoffCompleted, nil
		case handoffRolledBack:
			if prior.AttemptEpoch == math.MaxInt64 {
				return VolumeHandoff{}, 0, ErrVolumeHandoffConflict
			}
			desired.AttemptEpoch = prior.AttemptEpoch + 1
		}
	}
	if desired.CheckpointDigest == "" || desired.TargetSandboxID == "" || desired.SourceSandboxID == desired.TargetSandboxID ||
		desired.TargetNodeID == "" || desired.TargetIncarnation == "" {
		return VolumeHandoff{}, 0, ErrVolumeHandoffConflict
	}
	bindings, err := s.lockHandoffBindings(ctx, tx, desired.SourceSandboxID, desired.SourceNodeID,
		desired.TargetSandboxID, desired.ExpectedVolumes, nil, ErrVolumeHandoffDrift)
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	command, err := json.Marshal(desired.RestoreCommand)
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	expected, err := json.Marshal(desired.ExpectedVolumes)
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	tokens := make(map[string]uint64, len(bindings))
	for _, b := range bindings {
		tokens[b.id] = b.parentFence + 1
	}
	fences, err := json.Marshal(tokens)
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	now, err := s.liveHandoffTime(ctx, tx, expiry)
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	if err := s.moveHandoffBindings(ctx, tx, desired.SourceSandboxID, desired.SourceNodeID,
		desired.TargetSandboxID, desired.TargetNodeID, bindings, now.UnixNano()); err != nil {
		return VolumeHandoff{}, 0, err
	}
	moved, _, err := scanVolumeHandoff(tx.QueryRowContext(ctx, `INSERT INTO `+s.handoffTable+` AS h (`+handoffColumns+`, updated_at_ns)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'relocated',$8,$9,$10,$11)
		ON CONFLICT (source_sandbox_id, checkpoint_digest) DO UPDATE SET
			target_sandbox_id=excluded.target_sandbox_id, target_node_id=excluded.target_node_id,
			target_incarnation=excluded.target_incarnation, attempt_epoch=excluded.attempt_epoch, phase=excluded.phase,
			restore_command=excluded.restore_command, expected_volumes=excluded.expected_volumes,
			relocated_tokens=excluded.relocated_tokens, updated_at_ns=excluded.updated_at_ns
		WHERE h.phase='rolled_back' RETURNING `+handoffColumns,
		desired.SourceSandboxID, desired.CheckpointDigest, desired.SourceNodeID, desired.TargetSandboxID, desired.TargetNodeID,
		desired.TargetIncarnation, desired.AttemptEpoch, command, expected, fences, now.UnixNano()))
	if errors.Is(err, sql.ErrNoRows) {
		return VolumeHandoff{}, 0, ErrVolumeHandoffConflict
	}
	if err != nil {
		return VolumeHandoff{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return VolumeHandoff{}, 0, err
	}
	return moved, HandoffMoved, nil
}

type handoffBinding struct {
	id                 string
	token, parentFence uint64
}

// Every volume writer locks the catalog parent before touching its leases.
// Read attachments from a fresh snapshot after waiting for all parent locks.
// The target sandbox ID is a deterministic replacementID not exposed before
// handoff, so ordinary Attach cannot add a new target parent during this cut.
func (s *PostgresFailoverLeaseStore) lockHandoffBindings(ctx context.Context, tx *sql.Tx, fromID, fromNode, toID string,
	expected []checkpointstore.WorkspaceVolumeRef, tokens map[string]uint64, mismatch failoverError) ([]handoffBinding, error) {
	if len(expected) == 0 {
		return nil, mismatch
	}
	refs := make(map[string]checkpointstore.WorkspaceVolumeRef, len(expected))
	for _, ref := range expected {
		refs[ref.VolumeID] = ref
	}
	if len(refs) != len(expected) {
		return nil, mismatch
	}
	type parent struct {
		fence   uint64
		sizeMiB int64
	}
	parents := make(map[string]parent, len(expected))
	rows, err := tx.QueryContext(ctx, `SELECT id, fence_token, size_mib FROM `+s.catalog+` WHERE id IN
		(SELECT volume_id FROM `+s.attachments+` WHERE sandbox_id IN ($1,$2)) ORDER BY id FOR UPDATE`, fromID, toID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var p parent
		if err := rows.Scan(&id, &p.fence, &p.sizeMiB); err != nil {
			return nil, err
		}
		parents[id] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	attachments, err := tx.QueryContext(ctx, `SELECT volume_id, sandbox_id, node_id, mount_path, read_only, fence_token, state
		FROM `+s.attachments+` WHERE sandbox_id IN ($1,$2) ORDER BY volume_id`, fromID, toID)
	if err != nil {
		return nil, err
	}
	defer attachments.Close()
	bindings := make([]handoffBinding, 0, len(expected))
	var exhaustedFence string
	for attachments.Next() {
		var b handoffBinding
		var sandbox, node, mount string
		var readOnly bool
		var state volumes.AttachmentState
		if err := attachments.Scan(&b.id, &sandbox, &node, &mount, &readOnly, &b.token, &state); err != nil {
			return nil, err
		}
		ref, expectedVolume := refs[b.id]
		p, lockedParent := parents[b.id]
		if sandbox != fromID || node != fromNode || state != volumes.AttachmentStateSuspendedBound ||
			!expectedVolume || mount != ref.MountPath || readOnly != ref.ReadOnly || !lockedParent ||
			ref.SizeBytes%(1<<20) != 0 || p.sizeMiB != ref.SizeBytes/(1<<20) || b.token > p.fence ||
			tokens != nil && b.token != tokens[b.id] {
			return nil, fmt.Errorf("%w: attachment %q on sandbox %q", mismatch, b.id, sandbox)
		}
		if p.fence == math.MaxInt64 {
			exhaustedFence = b.id
		}
		b.parentFence = p.fence
		bindings = append(bindings, b)
	}
	if err := attachments.Err(); err != nil {
		return nil, err
	}
	if len(bindings) != len(expected) {
		return nil, fmt.Errorf("%w: expected %d attachments, found %d", mismatch, len(expected), len(bindings))
	}
	if exhaustedFence != "" {
		return nil, fmt.Errorf("%w: exhausted fence for volume %q", ErrVolumeHandoffConflict, exhaustedFence)
	}
	return bindings, nil
}

func (s *PostgresFailoverLeaseStore) moveHandoffBindings(ctx context.Context, tx *sql.Tx, fromID, fromNode, toID, toNode string,
	bindings []handoffBinding, nowNS int64) error {
	for _, b := range bindings {
		// A suspended binding's expiry is inert. Preserve it (and creation
		// time and drive order); reattachment installs the next active expiry.
		result, err := tx.ExecContext(ctx, `UPDATE `+s.attachments+` SET sandbox_id=$1, node_id=$2, fence_token=$3, updated_at_ns=$4
			WHERE volume_id=$5 AND sandbox_id=$6 AND node_id=$7 AND fence_token=$8 AND state='suspended-bound'`,
			toID, toNode, b.parentFence+1, nowNS, b.id, fromID, fromNode, b.token)
		if err := checkHandoffWrite(result, err); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, `UPDATE `+s.catalog+` SET fence_token=$2, revision=revision+1, updated_at_ns=$3 WHERE id=$1`,
			b.id, b.parentFence+1, nowNS)
		if err := checkHandoffWrite(result, err); err != nil {
			return err
		}
	}
	return nil
}

func checkHandoffWrite(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrVolumeHandoffConflict
	}
	return err
}

// RollbackVolumeHandoff requires receiver-abort proof from the caller and a
// live source hold. It moves only the exact leases of the stored attempt.
func (s *PostgresFailoverLeaseStore) RollbackVolumeHandoff(ctx context.Context, lease RelocationLease, moved VolumeHandoff) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	expiry, err := s.lockVolumeHandoffLease(ctx, tx, lease, moved.SourceSandboxID, moved.SourceNodeID)
	if err != nil {
		return err
	}
	if err := s.lockHandoffOwners(ctx, tx, moved.SourceSandboxID, moved.TargetSandboxID); err != nil {
		return err
	}
	current, phase, err := s.lockedVolumeHandoff(ctx, tx, moved.SourceSandboxID, moved.CheckpointDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrVolumeHandoffConflict
	}
	if err != nil {
		return err
	}
	if phase != handoffRelocated || current.AttemptEpoch != moved.AttemptEpoch || current.SourceNodeID != moved.SourceNodeID ||
		current.TargetSandboxID != moved.TargetSandboxID || current.TargetNodeID != moved.TargetNodeID ||
		current.TargetIncarnation != moved.TargetIncarnation || len(current.RelocatedTokens) != len(current.ExpectedVolumes) {
		return ErrVolumeHandoffConflict
	}
	bindings, err := s.lockHandoffBindings(ctx, tx, current.TargetSandboxID, current.TargetNodeID,
		current.SourceSandboxID, current.ExpectedVolumes, current.RelocatedTokens, ErrVolumeHandoffConflict)
	if err != nil {
		return err
	}
	now, err := s.liveHandoffTime(ctx, tx, expiry)
	if err != nil {
		return err
	}
	if err := s.moveHandoffBindings(ctx, tx, current.TargetSandboxID, current.TargetNodeID,
		current.SourceSandboxID, current.SourceNodeID, bindings, now.UnixNano()); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE `+s.handoffTable+` SET phase='rolled_back', updated_at_ns=$3
		WHERE source_sandbox_id=$1 AND checkpoint_digest=$2`, current.SourceSandboxID, current.CheckpointDigest, now.UnixNano())
	if err := checkHandoffWrite(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

// CompleteVolumeHandoff seals the matching attempt after source pin removal.
// A lost completion response can be retried without updating the row again.
func (s *PostgresFailoverLeaseStore) CompleteVolumeHandoff(ctx context.Context, sourceID, digest, targetID string) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var target, phase string
	err = tx.QueryRowContext(ctx, `SELECT target_sandbox_id, phase FROM `+s.handoffTable+`
		WHERE source_sandbox_id=$1 AND checkpoint_digest=$2 FOR UPDATE`, sourceID, digest).Scan(&target, &phase)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrVolumeHandoffConflict
	}
	if err != nil {
		return err
	}
	if target != targetID || phase == handoffRolledBack {
		return ErrVolumeHandoffConflict
	}
	if phase == handoffCompleted {
		return nil
	}
	now, err := s.handoffTime(ctx, tx)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE `+s.handoffTable+` SET phase='completed', updated_at_ns=$3
		WHERE source_sandbox_id=$1 AND checkpoint_digest=$2`, sourceID, digest, now.UnixNano())
	if err := checkHandoffWrite(result, err); err != nil {
		return err
	}
	return tx.Commit()
}
