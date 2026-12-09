package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

const suspensionBackingPhase = "runtime-backing"

func setSuspensionAuthorityFormat(r *suspensionRecord) {
	r.Format = 0
	if r.Remote != nil || len(r.Backings) != 0 {
		r.Format = 1
	}
}

func (a *Agent) retainRestoredAncestry(i core.Instance, r suspensionRecord, backend worker.SuspensionEngine) bool {
	if len(r.Backings) != 0 || r.Remote != nil {
		return true
	}
	_, portable := backend.(worker.RemoteSuspensionEngine)
	return portable && a.checkpoints != nil
}

// A restored run's immutable capture origin is not detached by CoW execution.
// Transfer the real local graph into the same instance authority before clearing
// the completed restore source. It remains charged until no dependent run or
// retained capture can need it for a parent-complete export.
func (a *Agent) pinSuspensionBacking(ctx context.Context, q command, i core.Instance, r *suspensionRecord) error {
	if r.Stage != "restored" {
		return errors.New("restored backing requires completed Running proofs")
	}
	if r.SnapshotID == "" {
		return nil
	}
	snapshot, valid := a.suspensionSnapshot(*r, i)
	if !valid || ctx.Err() != nil {
		return errors.New("restored backing source identity unavailable")
	}
	captured, captureErr := a.capturedCheckpoint(snapshot.ID)
	if captureErr == nil && !a.authenticSuspensionCapture(snapshot, captured) || captureErr != nil && r.Remote != nil {
		return errors.New("restored backing original capture identity changed")
	}
	backing := suspensionBacking{Version: 1, SnapshotID: r.SnapshotID, Kind: "captured", OperationKey: q.Key, FreezeKey: r.FreezeKey}
	if r.Remote != nil {
		if r.Remote.Import == nil || r.Remote.Import.Phase != "verified" || r.Remote.Receipt.Version != 1 {
			return errors.New("restored remote graph responsibility is unconfirmed")
		}
		backend, ok := a.remoteCheckpointBackend(i)
		if !ok || backend.ProveCheckpointImportSettled(ctx, r.Remote.Import.Fence, r.Remote.Import.Graph) != nil || backend.ProveCheckpointGraph(ctx, snapshot.ID, r.Remote.Import.Graph) != nil {
			return errors.New("restored remote graph no longer matches accepted import")
		}
	} else {
		selected, ok := a.suspensionBackend(i)
		if !ok {
			return errors.New("restored backing inspection unavailable")
		}
		inspection, ok := selected.(worker.SuspensionBackingEngine)
		if !ok {
			return errors.New("restored backing identity inspection unsupported")
		}
		member, err := inspection.InspectSuspensionBacking(ctx, i, snapshot)
		if err != nil {
			return err
		}
		backing.Captured = &member
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, phase, err := a.journal.instance(i.ID)
	if err != nil || phase != "suspension-pending" || q.ID != i.ID || !sameInstanceIdentity(current, i) || !current.CreatedAt.Equal(i.CreatedAt) || !current.ExpiresAt.Equal(i.ExpiresAt) || current.Owner.Generation == 0 || current.Owner != a.owner(current.Owner.Generation) || a.instanceExpired(current) || ctx.Err() != nil {
		return errors.New("restored backing transfer was cancelled or expired")
	}
	authority, err := a.suspension(i.ID)
	if err != nil || authority.Key != q.Key || authority.Digest != digest(q) || authority.SnapshotID != r.SnapshotID {
		return errors.New("restored backing authority changed")
	}
	// A completion witness is evidence of this exact accepted source, never a
	// replacement authority for its receipt, import graph, or older backings.
	accepted := authority
	accepted.Stage = "restored"
	switch authority.Stage {
	case "restored":
	case "restore-intent":
		recovered := a.recoverSuspensionStage(q, authority)
		if recovered.Stage != "restored" {
			return errors.New("restored backing witness differs from accepted authority")
		}
		accepted = recovered
	default:
		return errors.New("restored backing authority has no completed restore evidence")
	}
	if !reflect.DeepEqual(*r, accepted) {
		return errors.New("restored backing source or lineage changed")
	}
	currentSnapshot, sourcePhase, err := a.journal.snapshot(accepted.SnapshotID)
	if err != nil || sourcePhase == "removed" || sourcePhase == "cancelled" || !sameSnapshotIdentity(currentSnapshot, snapshot) {
		return errors.New("restored backing source reservation changed")
	}
	if accepted.Remote != nil {
		backing.Kind = "imported"
		backing.Graph = &accepted.Remote.Import.Graph
		backing.Fence = &accepted.Remote.Import.Fence
	}
	for _, existing := range accepted.Backings {
		if existing.SnapshotID == backing.SnapshotID {
			return errors.New("restored backing was already transferred")
		}
	}
	tx, err := a.journal.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed, err := tx.Exec("UPDATE bindings SET phase=? WHERE id=? AND kind='snapshot' AND phase NOT IN ('removed','cancelled')", suspensionBackingPhase, backing.SnapshotID)
	if err != nil {
		return err
	}
	if rows, err := changed.RowsAffected(); err != nil || rows != 1 {
		return errors.New("restored backing reservation disappeared")
	}
	// Publish the recovered restored projection and exact source transfer in
	// one transaction. A failed projection keeps both durable source custody
	// and the caller's record intact; no native effect is compensated/replayed.
	next := accepted
	next.Backings = append(next.Backings, backing)
	next.SnapshotID, next.Remote = "", nil
	setSuspensionAuthorityFormat(&next)
	if err = putSuspension(tx, i.ID, next); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	*r = next
	return nil
}

// Current captured children must be retired before their older backing graphs.
// This method never publishes, restores or detaches native lineage.
func (a *Agent) retireSuspensionBackings(ctx context.Context, id string, mutate bool) error {
	for {
		a.mu.Lock()
		r, err := a.suspension(id)
		if errors.Is(err, sql.ErrNoRows) {
			// An instance that never accepted suspension has no backing
			// authority. This is not a missing database or a failed read.
			a.mu.Unlock()
			return nil
		}
		if err != nil || len(r.Backings) == 0 {
			a.mu.Unlock()
			return err
		}
		i, _, err := a.journal.instance(id)
		if err != nil {
			a.mu.Unlock()
			return err
		}
		if r.SnapshotID != "" {
			_, phase, readErr := a.journal.snapshot(r.SnapshotID)
			if readErr != nil || phase != "removed" && phase != "cancelled" {
				a.mu.Unlock()
				return errors.New("a retained child still needs its native ancestry")
			}
		}
		backing := r.Backings[len(r.Backings)-1]
		snapshot, valid := a.suspensionSnapshotLocked(suspensionRecord{SnapshotID: backing.SnapshotID}, i)
		a.mu.Unlock()
		if !valid || !a.backingRetirementEligible(ctx, id, r) {
			return errors.New("native backing remains assigned to a live or unknown execution")
		}
		if !backing.Retiring {
			if err := a.markSuspensionBackingRetiring(id, &r, &backing); err != nil {
				return err
			}
		}
		if backing.Kind == "imported" {
			backend, ok := a.remoteCheckpointBackend(i)
			if !ok || backing.Graph == nil || backing.Fence == nil || backend.ProveCheckpointImportSettled(ctx, *backing.Fence, *backing.Graph) != nil {
				return errors.New("native backing publisher responsibility is unsettled")
			}
			if backend.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
				if !mutate || backend.RemoveCheckpointGraph(ctx, snapshot.ID, *backing.Graph) != nil || backend.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
					return errors.New("native ancestry graph remains retained")
				}
			}
		} else {
			proof, ok := a.remoteCheckpointBackend(i)
			if !ok {
				return errors.New("native backing physical absence proof unavailable")
			}
			if proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
				selected, selectedOK := a.suspensionBackend(i)
				ownership, owned := selected.(worker.SuspensionBackingEngine)
				if !mutate || !selectedOK || !owned || backing.Captured == nil || ownership.ProveSuspensionBackingSubset(ctx, snapshot, *backing.Captured) != nil {
					return errors.New("native captured ancestry ownership is unconfirmed")
				}
				if a.engine.RemoveSnapshot(ctx, snapshot) != nil || proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
					return errors.New("native captured ancestry remains retained")
				}
			}
		}
		a.mu.Lock()
		current, readErr := a.suspension(id)
		expected, _ := json.Marshal(backing)
		var actual []byte
		if readErr == nil && len(current.Backings) != 0 {
			actual, _ = json.Marshal(current.Backings[len(current.Backings)-1])
		}
		if readErr != nil || current.Key != r.Key || current.Digest != r.Digest || string(actual) != string(expected) {
			a.mu.Unlock()
			return errors.New("native backing authority changed during retirement")
		}
		tx, err := a.journal.db.Begin()
		if err == nil {
			_, err = tx.Exec("UPDATE bindings SET phase='removed' WHERE id=? AND kind='snapshot'", snapshot.ID)
		}
		if err == nil {
			current.Backings = current.Backings[:len(current.Backings)-1]
			setSuspensionAuthorityFormat(&current)
			err = putSuspension(tx, id, current)
		}
		if err == nil {
			err = tx.Commit()
		}
		if tx != nil {
			_ = tx.Rollback()
		}
		if err == nil {
			a.releaseAdmission(snapshot.ID, "snapshot")
		}
		a.mu.Unlock()
		if err != nil {
			return err
		}
	}
}

// Retirement intent is not an execution grant. Revalidate both the durable
// terminal/successor fence and native absence before permitting cleanup proof.
func (a *Agent) backingRetirementEligible(ctx context.Context, id string, expected suspensionRecord) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.backingRetirementEligibleLocked(ctx, id, expected)
}

// Caller holds a.mu. The import proof already owns the authority lock; share
// exactly the same disposal fence without recursively acquiring that lock.
func (a *Agent) backingRetirementEligibleLocked(ctx context.Context, id string, expected suspensionRecord) bool {
	i, phase, err := a.journal.instance(id)
	current, readErr := a.suspension(id)
	childRetired := current.SnapshotID == ""
	if !childRetired && readErr == nil {
		_, snapshotPhase, snapshotErr := a.journal.snapshot(current.SnapshotID)
		childRetired = snapshotErr == nil && (snapshotPhase == "removed" || snapshotPhase == "cancelled")
	}
	terminal := phase == "removing" || phase == "cancelling" || phase == "removed" || phase == "cancelled" || a.instanceExpired(i)
	successor := phase == "suspension-pending" && current.Remote != nil && current.Remote.Receipt.Version == 1 && current.Remote.LocalRetired && (current.Stage == "remote-published" || current.Stage == "remote-hibernated")
	valid := err == nil && readErr == nil && current.Key == expected.Key && current.Digest == expected.Digest && i.Owner.Generation != 0 && i.Owner == a.owner(i.Owner.Generation) && childRetired && (terminal || successor)
	return valid && a.proveSuspensionAbsent(ctx, i)
}

func (a *Agent) markSuspensionBackingRetiring(id string, r *suspensionRecord, backing *suspensionBacking) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.suspension(id)
	expected, _ := json.Marshal(*backing)
	var actual []byte
	if err == nil && len(current.Backings) != 0 {
		actual, _ = json.Marshal(current.Backings[len(current.Backings)-1])
	}
	if err != nil || current.Key != r.Key || current.Digest != r.Digest || string(actual) != string(expected) {
		return errors.New("backing changed before retirement intent")
	}
	current.Backings[len(current.Backings)-1].Retiring = true
	tx, err := a.journal.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = putSuspension(tx, id, current); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	*r = current
	*backing = current.Backings[len(current.Backings)-1]
	return nil
}

// Keep the current child's source encodable until every older dependency has
// physically retired and its journal projection has committed.
func (a *Agent) finalizeSuspensionSourceRetirement(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, err := a.suspension(id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil || len(r.Backings) != 0 {
		return errors.Join(err, errors.New("native ancestry remains assigned"))
	}
	if r.SnapshotID == "" {
		return nil
	}
	_, phase, err := a.journal.snapshot(r.SnapshotID)
	if err != nil || phase != "removed" && phase != "cancelled" {
		return errors.New("current child source retirement is unconfirmed")
	}
	tx, err := a.journal.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r.SnapshotID, r.Remote = "", nil
	setSuspensionAuthorityFormat(&r)
	if err = putSuspension(tx, id, r); err != nil {
		return err
	}
	return tx.Commit()
}
