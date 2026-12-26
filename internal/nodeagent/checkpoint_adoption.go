package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

// NotAccepted is rollback authority. A refusal while replaying an admitted
// import (including a changed template, drain, or an expired caller) is not
// proof that the original attempt had no effect.
func (a *Agent) adoptionDisposition(q command, out response) response {
	if out.Code == "" || out.Pending || out.VolumesAbortedSuspended {
		return out
	}
	id := q.Create.ID
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active[id] || a.ambiguousAdmissions[id] {
		return pendingCheckpointTarget(a, id)
	}
	var raw, result []byte
	var savedDigest string
	err := a.journal.reader().QueryRow(`SELECT i.payload, i.digest, o.result FROM checkpoint_imports i
		LEFT JOIN operations o ON o.sid=i.target_sid AND o.key=? AND o.phase='done'
		WHERE i.target_sid=?`, "restore:"+q.Create.OperationID, id).Scan(&raw, &savedDigest, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return out
	}
	req := *q.Create
	req.AdoptCheckpointPin, req.CheckpointAdmission, req.LazyTemplateSync = false, "", nil
	q.Create = &req
	var record checkpointImport
	var proof response
	if err == nil && q.Checkpoint != nil && digest(q) == savedDigest && json.Unmarshal(raw, &record) == nil && record.Receipt == *q.Checkpoint && record.TargetSID == id && record.OperationKey == q.Key &&
		record.RestoreRequest.AdoptVolumeLeases && json.Unmarshal(result, &proof) == nil && proof.CleanupConfirmed && !proof.Pending && proof.VolumesAbortedSuspended {
		return proof
	}
	return pendingCheckpointTarget(a, id)
}

func (a *Agent) memoryVolumeRestoreAllowed(ctx context.Context, snapshot, id string, record *checkpointImport) bool {
	if record != nil {
		if record.RestoreRequest.RestoreFidelity != "" {
			return !record.RestoreRequest.AdoptVolumeLeases && len(record.Spec.WorkspaceVolumes) == 0
		}
		if record.Spec.WorkspaceLeases == checkpointstore.WorkspaceLeased {
			r, _ := ctx.Value(volumeAdoptionKey{}).(*volumeAdoptionReservation)
			return r != nil && r.id == id && record.TargetSID == id && record.RestoreRequest.AdoptVolumeLeases && len(record.Spec.WorkspaceVolumes) > 0
		}
		return !record.RestoreRequest.AdoptVolumeLeases
	}
	// Local continuations use RestoreSuspended, never the fork path. Do not
	// allow a leased capture to be forked even after its source is removed.
	captured, err := a.capturedCheckpointContext(ctx, snapshot)
	return errors.Is(err, sql.ErrNoRows) || err == nil && captured.Spec.WorkspaceLeases != checkpointstore.WorkspaceLeased
}

// Ordinary pending starts are deliberately not replayed. Only the exact
// authenticated import whose volume dispatch fence has not been crossed can
// resume; the original binding, ports, identity, and accepted egress survive.
func (a *Agent) resumeAdoptionStart(ctx context.Context, q command) response {
	r := ctx.Value(volumeAdoptionKey{}).(*volumeAdoptionReservation)
	id := r.id
	unknown := pendingCheckpointTarget(a, id)
	record, phase, err := a.checkpointImport(q.ID)
	if err != nil || phase != "verified" || record.TargetSID != id || !record.RestoreRequest.AdoptVolumeLeases || !a.memoryVolumeRestoreAllowed(ctx, q.ID, id, &record) {
		return unknown
	}
	// The session projection is RAM-only. On restart it may be rebuilt
	// only from a generation matching both durable grants and accepted intent.
	if q.AcceptedEgress == nil {
		return unknown
	}
	bound, admission, err := a.admitBrokerRoutes(*q.AcceptedEgress, nil)
	if err != nil || bound.Digest != q.AcceptedEgress.Digest || !slices.Equal(record.RouteGrants, bound.CredentialRouteGrants) {
		return unknown
	}
	q.brokerAdmission = admission
	tpl, unpin, err := a.ensureTemplateResidentAndPin(ctx, record.targetTemplate(), nil)
	if err != nil {
		return unknown
	}
	defer unpin()
	if pinned := record.RestoreRequest.TemplateManifestSHA256; pinned != "" && pinned != tpl.ManifestSHA256 {
		return unknown
	}
	demand := a.startupDemand(tpl)
	release, err := a.resources.AcquireStartupSlot(ctx, demand.cpu)
	if err != nil {
		return unknown
	}
	defer release()
	a.mu.Lock()
	if a.active[id] || a.active[q.ID] || a.starts.byID[id] != nil || a.closed || a.selfFenced.Load() || a.volumeMgr != r.manager || a.effectiveAdmissionFenceLocked() != "" {
		a.mu.Unlock()
		return unknown
	}
	i, current, err := a.journal.instanceContext(ctx, id)
	if err != nil || current != "starting" || i.Owner != a.owner(1) || i.TemplateID != tpl.TemplateID || i.Egress.Digest != bound.Digest {
		a.mu.Unlock()
		return unknown
	}
	positions, err := readVolumePositions(ctx, a.journal.reader(), id)
	if err != nil || positions != nil && !matchesAdoption(positions, record.Spec.WorkspaceVolumes, false) {
		a.mu.Unlock()
		return unknown
	}
	var accepted bool
	if a.journal.reader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM operations WHERE key=? AND sid=? AND phase='pending' AND digest=?)
		AND EXISTS(SELECT 1 FROM bindings WHERE id=? AND kind='snapshot' AND phase='ready')`, q.Key, id, digest(q), q.ID).Scan(&accepted) != nil || !accepted {
		a.mu.Unlock()
		return unknown
	}
	storage, ok := a.selectedStorage(i.StorageMode, i.StorageBindingID)
	if !ok || storage.Endpoint != record.Spec.Endpoint || storage.Bucket != record.Spec.Bucket {
		a.mu.Unlock()
		return unknown
	}
	a.active[id] = true
	a.restoreRefs[q.ID]++
	a.starts.byID[id] = &sandboxStartup{readyCh: make(chan struct{}), expiresAt: i.ExpiresAt}
	a.starts.beginStarting(demand)
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	return a.runAdmitted(ctx, q, i, record.Snapshot.core(), admittedOperation{storage: storage, imported: &record, related: q.ID, demand: demand, accepted: unknown})
}
