package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

const suspensionBackingPhase = "runtime-backing"

const suspensionBackingMatch = `EXISTS (
	SELECT 1 FROM json_each(json_extract(CAST(a.value AS TEXT),'$.backings')) b
	WHERE json_extract(b.value,'$.snapshotID')=?)`

// Caller holds a.mu. An interrupted export still needs its native source until
// the archive is durable. An unreadable journal never authorizes disposal.
func (a *Agent) hasInFlightCheckpointExportLocked(snapshotID string) bool {
	if a.active[snapshotID] {
		return true
	}
	var exporting bool
	err := a.journal.db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM checkpoint_publications WHERE phase='export'
		AND json_extract(CAST(payload AS TEXT),'$.snapshotID')=?)`, snapshotID).Scan(&exporting)
	return err != nil || exporting
}

// Caller holds a.mu. An empty instanceID excludes no authority.
func (a *Agent) hasOtherSandboxSuspensionReferenceLocked(instanceID, snapshotID string) bool {
	var retained bool
	err := a.journal.db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM authority a WHERE a.key GLOB 'suspension:*'
		AND (?='' OR a.key != 'suspension:' || ?)
		AND (json_extract(CAST(a.value AS TEXT),'$.snapshotID')=? OR `+suspensionBackingMatch+`))`,
		instanceID, instanceID, snapshotID, snapshotID).Scan(&retained)
	return err != nil || retained
}

func setSuspensionAuthorityFormat(r *suspensionRecord) {
	r.Format = 0
	if r.Remote != nil || len(r.Backings) != 0 {
		r.Format = 1
	}
}

func (a *Agent) retainRestoredAncestry(ctx context.Context, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine) bool {
	if r.Remote != nil {
		return true
	}
	if indep, ok := backend.(worker.IndependentSuspensionBackingEngine); ok {
		a.mu.Lock()
		protected := a.hasInFlightCheckpointExportLocked(r.SnapshotID) || a.hasOtherSandboxSuspensionReferenceLocked(i.ID, r.SnapshotID)
		a.mu.Unlock()
		if protected {
			return true
		}
		referenced, err := indep.BackingStillReferenced(ctx, i.ID, "", r.SnapshotID)
		return err != nil || referenced
	}
	if len(r.Backings) != 0 {
		return true
	}
	_, portable := backend.(worker.RemoteSuspensionEngine)
	return portable && a.checkpoints != nil
}

// Transfer the real local graph into the same instance authority before clearing
// the completed restore source. Parent-chain engines need this ancestry even
// when the restored execution uses a private CoW fork.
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
	if captureErr == nil && (captured.VolumeState == captureVolumesPending || !a.authenticSuspensionCapture(ctx, snapshot, captured)) ||
		captureErr != nil && (r.Remote != nil || !errors.Is(captureErr, sql.ErrNoRows)) {
		return errors.New("restored backing original capture identity changed")
	}
	backing := suspensionBacking{Version: 1, SnapshotID: r.SnapshotID, Kind: "captured", OperationKey: q.Key, FreezeKey: r.FreezeKey}
	if r.Remote != nil {
		if r.Remote.Import == nil || r.Remote.Import.Phase != "verified" || !checkpointstore.ValidReceiptVersion(r.Remote.Receipt.Version) {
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
	tx, err := a.journal.db.BeginTx(ctx, nil)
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
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	*r = next
	return nil
}

// A restored child can be detached even when older backings still belong to
// the live execution. Never enter the terminal ancestry cleanup path here.
func (a *Agent) retireCurrentDetachedSource(ctx context.Context, id string, mutate bool) error {
	a.mu.Lock()
	r, err := a.suspension(id)
	if err == nil && r.Stage == "restore-intent" {
		r = a.recoverSuspensionStage(command{Operation: "resume", ID: id, Key: r.Key}, r)
	}
	a.mu.Unlock()
	if err != nil || r.Stage != "restored" || r.Remote != nil || r.SnapshotID == "" {
		return errors.New("detached restore source is unconfirmed")
	}
	return a.retireLocalSuspensionSource(ctx, id, r, mutate, true)
}

// The instance claim serializes this cycle. Deleting or skipping an entry
// never changes the indices of the older entries still to be checked.
func (a *Agent) retireSupersededSuspensionBackings(ctx context.Context, i core.Instance, r *suspensionRecord, indep worker.IndependentSuspensionBackingEngine, mutate bool) error {
	for idx := len(r.Backings) - 1; idx >= 0; idx-- {
		a.mu.Lock()
		current, err := a.suspension(i.ID)
		if err != nil || current.Key != r.Key || current.Digest != r.Digest || current.SnapshotID != r.SnapshotID ||
			idx >= len(current.Backings) || current.Backings[idx].SnapshotID != r.Backings[idx].SnapshotID {
			a.mu.Unlock()
			return errors.New("successor suspension authority changed")
		}
		*r = current
		id := current.Backings[idx].SnapshotID
		protected := a.hasInFlightCheckpointExportLocked(id) || a.hasOtherSandboxSuspensionReferenceLocked(i.ID, id)
		a.mu.Unlock()
		if protected {
			continue
		}
		referenced, err := indep.BackingStillReferenced(ctx, i.ID, current.SnapshotID, id)
		if err != nil {
			return err
		}
		if referenced {
			continue
		}
		if !a.proveSuspensionAbsent(ctx, i) {
			return errors.New("superseded backing still has an unconfirmed execution")
		}
		if err := a.retireBackingEntry(ctx, i, r, idx, mutate); err != nil {
			return err
		}
	}
	return nil
}

// A publication can finish after its original snapshot was transferred to a
// running sandbox. Collect IDs before doing any more work on the journal.
func (a *Agent) releaseUnreferencedBackingsAfterExport(ctx context.Context, snapshotID string) {
	a.mu.Lock()
	if a.closed || a.hasInFlightCheckpointExportLocked(snapshotID) {
		a.mu.Unlock()
		return
	}
	rows, err := a.journal.db.QueryContext(ctx, `SELECT a.key FROM authority a
		WHERE a.key GLOB 'suspension:*' AND `+suspensionBackingMatch, snapshotID)
	if err != nil {
		a.mu.Unlock()
		return
	}
	var ids []string
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			break
		}
		ids = append(ids, strings.TrimPrefix(key, "suspension:"))
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	a.mu.Unlock()
	if err != nil {
		return
	}
	for _, id := range ids {
		a.releaseExportBacking(ctx, id, snapshotID)
	}
}

func (a *Agent) releaseExportBacking(ctx context.Context, id, snapshotID string) {
	a.mu.Lock()
	if a.closed || a.active[id] || a.hasInFlightCheckpointExportLocked(snapshotID) || a.hasOtherSandboxSuspensionReferenceLocked(id, snapshotID) {
		a.mu.Unlock()
		return
	}
	i, phase, err := a.journal.instance(id)
	if err != nil || phase == "suspension-pending" || phase == "removing" || phase == "cancelling" || bindingTerminal(phase) || a.instanceExpired(i) {
		a.mu.Unlock()
		return
	}
	selected, ok := a.suspensionBackend(i)
	indep, independent := selected.(worker.IndependentSuspensionBackingEngine)
	if !ok || !independent {
		a.mu.Unlock()
		return
	}
	r, err := a.suspension(id)
	idx := slices.IndexFunc(r.Backings, func(b suspensionBacking) bool { return b.SnapshotID == snapshotID })
	if err != nil || idx < 0 || r.Stage == "running" && r.Backings[idx].Kind != "captured" {
		a.mu.Unlock()
		return
	}
	ctx, op := a.beginFencedOpLocked(ctx, id)
	a.mu.Unlock()
	if op == nil {
		return
	}
	defer a.finishFencedOp(id, op)

	referenced, err := indep.BackingStillReferenced(ctx, i.ID, r.SnapshotID, snapshotID)
	if err != nil || referenced || r.Backings[idx].Kind == "imported" && !a.proveSuspensionAbsent(ctx, i) {
		return
	}
	// Publication is already committed. Failed cleanup stays journaled for
	// the next lifecycle operation; it cannot invalidate the receipt.
	_ = a.retireBackingEntry(ctx, i, &r, idx, true)
}

func (a *Agent) releaseUnreferencedBackingsForInstance(ctx context.Context, id string) {
	a.mu.Lock()
	if a.closed || a.active[id] {
		a.mu.Unlock()
		return
	}
	r, err := a.suspension(id)
	if err != nil || len(r.Backings) == 0 {
		a.mu.Unlock()
		return
	}
	candidates := make([]string, 0, len(r.Backings))
	for _, b := range r.Backings {
		if b.Kind == "captured" {
			candidates = append(candidates, b.SnapshotID)
		}
	}
	a.mu.Unlock()
	for _, snapshotID := range candidates {
		a.releaseExportBacking(ctx, id, snapshotID)
	}
}

func (a *Agent) confirmSnapshotCacheAbsent(ctx context.Context, snapshotID string) error {
	if confirmer, ok := a.engine.(worker.SnapshotCacheAbsenceConfirmer); ok {
		return confirmer.ConfirmSnapshotCacheAbsent(ctx, snapshotID)
	}
	return nil
}

// Terminal disposal and committed remote successors retire children first.
func (a *Agent) retireSuspensionBackings(ctx context.Context, id string, mutate bool) error {
	for {
		a.mu.Lock()
		r, err := a.suspension(id)
		if errors.Is(err, sql.ErrNoRows) {
			a.mu.Unlock()
			return nil
		}
		if err != nil || len(r.Backings) == 0 {
			a.mu.Unlock()
			return err
		}
		i, _, err := a.journal.instance(id)
		eligible := err == nil && a.backingRetirementEligibleLocked(ctx, id, r)
		a.mu.Unlock()
		if !eligible {
			return errors.New("native backing remains assigned to a live or unknown execution")
		}
		if err := a.retireBackingEntry(ctx, i, &r, len(r.Backings)-1, mutate); err != nil {
			return err
		}
	}
}

// The caller has proved the disposal fence for this entry. Record intent
// before touching the native artifact, then commit absence and release its
// admission together. Read-only recovery can finish an existing intent only.
func (a *Agent) retireBackingEntry(ctx context.Context, i core.Instance, r *suspensionRecord, idx int, mutate bool) error {
	b := r.Backings[idx]
	if !b.Retiring && !mutate {
		return errors.New("native backing retirement requires explicit delivery")
	}
	a.mu.Lock()
	snapshot, valid := a.suspensionSnapshotLocked(suspensionRecord{SnapshotID: b.SnapshotID}, i)
	if !valid || a.hasInFlightCheckpointExportLocked(b.SnapshotID) || a.hasOtherSandboxSuspensionReferenceLocked(i.ID, b.SnapshotID) {
		a.mu.Unlock()
		return errors.New("native backing custody is no longer exclusive")
	}
	if !b.Retiring {
		if err := a.updateBackingRetirementLocked(ctx, i.ID, r, idx, false); err != nil {
			a.mu.Unlock()
			return err
		}
	}
	a.mu.Unlock()

	if err := a.removeBackingArtifact(ctx, i, snapshot, b, mutate); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.updateBackingRetirementLocked(ctx, i.ID, r, idx, true)
}

func (a *Agent) removeBackingArtifact(ctx context.Context, i core.Instance, snapshot core.Snapshot, b suspensionBacking, mutate bool) error {
	backend, remote := a.remoteCheckpointBackend(i)
	if b.Kind == "imported" {
		if !remote || b.Graph == nil || b.Fence == nil {
			return errors.New("native backing publisher responsibility is unsettled")
		}
		if err := a.proveDownloadAbsent(ctx, "dl-remote-"+snapshot.ID); err != nil {
			return err
		}
		if mutate {
			if err := settleCheckpointImport(ctx, backend, snapshot.ID, *b.Fence, *b.Graph); err != nil {
				return err
			}
		}
		if backend.ProveCheckpointImportSettled(ctx, *b.Fence, *b.Graph) != nil {
			return errors.New("native backing publisher responsibility is unsettled")
		}
		if backend.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
			if !mutate || backend.RemoveCheckpointGraph(ctx, snapshot.ID, *b.Graph) != nil || backend.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
				return errors.New("native ancestry graph remains retained")
			}
		}
		return a.confirmSnapshotCacheAbsent(ctx, snapshot.ID)
	}

	var absent func(context.Context, string) error
	if remote {
		absent = backend.ProveCheckpointGraphAbsent
	} else if proof, ok := a.engine.(interface {
		ProveSnapshotAbsent(context.Context, string) error
	}); ok {
		absent = proof.ProveSnapshotAbsent
	} else {
		return errors.New("native backing physical absence proof unavailable")
	}
	if absent(ctx, snapshot.ID) == nil {
		return a.confirmSnapshotCacheAbsent(ctx, snapshot.ID)
	}
	selected, ok := a.suspensionBackend(i)
	ownership, owned := selected.(worker.SuspensionBackingEngine)
	if !mutate || !ok || !owned || b.Captured == nil || ownership.ProveSuspensionBackingSubset(ctx, snapshot, *b.Captured) != nil {
		return errors.New("native captured ancestry ownership is unconfirmed")
	}
	if a.engine.RemoveSnapshot(ctx, snapshot) != nil || absent(ctx, snapshot.ID) != nil {
		return errors.New("native captured ancestry remains retained")
	}
	return a.confirmSnapshotCacheAbsent(ctx, snapshot.ID)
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
	successor := phase == "suspension-pending" && current.Remote != nil && checkpointstore.ValidReceiptVersion(current.Remote.Receipt.Version) && current.Remote.LocalRetired && (current.Stage == "remote-published" || current.Stage == "remote-hibernated")
	valid := err == nil && readErr == nil && current.Key == expected.Key && current.Digest == expected.Digest && i.Owner.Generation != 0 && i.Owner == a.owner(i.Owner.Generation) && childRetired && (terminal || successor)
	return valid && a.proveSuspensionAbsent(ctx, i)
}

// A retirement interrupted outside terminal cleanup requires fresh proof
// that neither a live VM nor the accepted local successor needs this entry.
// Caller holds a.mu, including during startup ownership validation.
func (a *Agent) backingEntryRetirementEligibleLocked(ctx context.Context, id string, expected suspensionRecord, backing suspensionBacking) bool {
	if a.backingRetirementEligibleLocked(ctx, id, expected) {
		return true
	}
	i, _, err := a.journal.instance(id)
	current, readErr := a.suspension(id)
	if err != nil || readErr != nil || current.Key != expected.Key || current.Digest != expected.Digest ||
		i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) {
		return false
	}
	selected, ok := a.suspensionBackend(i)
	indep, independent := selected.(worker.IndependentSuspensionBackingEngine)
	if !ok || !independent || a.hasInFlightCheckpointExportLocked(backing.SnapshotID) || a.hasOtherSandboxSuspensionReferenceLocked(id, backing.SnapshotID) {
		return false
	}
	referenced, refErr := indep.BackingStillReferenced(ctx, i.ID, current.SnapshotID, backing.SnapshotID)
	if refErr != nil || referenced {
		return false
	}
	return backing.Kind != "imported" || (current.Stage == "remove-intent" || current.Stage == "hibernated") && a.proveSuspensionAbsent(ctx, i)
}

// Both transitions compare the exact serialized entry, not just its ID. Never
// overwrite a different graph or another cycle with an earlier projection.
func (a *Agent) updateBackingRetirementLocked(ctx context.Context, id string, r *suspensionRecord, idx int, removed bool) error {
	current, err := a.suspension(id)
	if err != nil || current.Key != r.Key || current.Digest != r.Digest || current.SnapshotID != r.SnapshotID || idx >= len(current.Backings) {
		return errors.New("native backing authority changed during retirement")
	}
	expected, expectedErr := json.Marshal(r.Backings[idx])
	actual, actualErr := json.Marshal(current.Backings[idx])
	if expectedErr != nil || actualErr != nil || !bytes.Equal(actual, expected) {
		return errors.New("native backing changed during retirement")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	snapshotID := current.Backings[idx].SnapshotID
	if removed {
		if _, err = tx.Exec("UPDATE bindings SET phase='removed' WHERE id=? AND kind='snapshot'", snapshotID); err != nil {
			return err
		}
		current.Backings = slices.Delete(current.Backings, idx, idx+1)
		if len(current.Backings) == 0 {
			current.Backings = nil
		}
		setSuspensionAuthorityFormat(&current)
	} else {
		current.Backings[idx].Retiring = true
	}
	if err = putSuspension(tx, id, current); err != nil {
		return err
	}
	if a.fencedOps[id] != nil && a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if removed {
		a.releaseAdmission(snapshotID, "snapshot")
	}
	*r = current
	return nil
}

// Keep the current child's source encodable until every older dependency has
// physically retired and its journal projection has committed.
func (a *Agent) finalizeSuspensionSourceRetirement(ctx context.Context, id string) error {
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
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r.SnapshotID, r.Remote = "", nil
	setSuspensionAuthorityFormat(&r)
	if err = putSuspension(tx, id, r); err != nil {
		return err
	}
	if a.fencedOps[id] != nil && a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	return tx.Commit()
}
