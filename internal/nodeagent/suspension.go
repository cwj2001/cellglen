package nodeagent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
	"log"
	"time"
)

const maxSealedDynamicRoutes = egressbroker.MaxRulesEnvelopeBytes

type residentVolumeSyncWitness interface {
	ResidentVolumesSynced(core.Instance) bool
}

// A current-cycle record is kept in the existing authority journal so stopped
// SQLite backups carry it with operations, bindings, deadlines and custody.
// Intermediate stages are commitments, never permission to replay capture or
// restore. Only an explicit same-operation command can redeliver desired-state
// pause/resume; Reconcile remains read-only at the native seam.
type suspensionRecord struct {
	Format              int                     `json:"format,omitempty"`
	Remote              *remoteSuspensionSource `json:"remote,omitempty"`
	Backings            []suspensionBacking     `json:"backings,omitempty"`
	Key                 string                  `json:"key"`
	Digest              string                  `json:"digest"`
	Stage               string                  `json:"stage"`
	Origin              string                  `json:"origin"`
	FreezeKey           string                  `json:"freezeKey"`
	SnapshotID          string                  `json:"snapshotID,omitempty"`
	EnvdObservation     core.EnvdObservation    `json:"envdObservation,omitzero"`
	PreviousKey         string                  `json:"previousKey,omitempty"`
	AutoPaused          bool                    `json:"autoPaused,omitempty"`
	VolumesSynced       bool                    `json:"volumesSynced,omitempty"`
	RetainUntil         time.Time               `json:"retainUntil,omitzero"`
	SealedDynamicRoutes []byte                  `json:"sealedDynamicRoutes,omitempty"`
}

func validSuspensionOperationID(id string) bool {
	return len(id) > 0 && len(id) <= 64 && identifier.MatchString(id)
}

func (a *Agent) suspension(id string) (suspensionRecord, error) {
	return a.suspensionContext(context.Background(), id)
}

func (a *Agent) suspensionContext(ctx context.Context, id string) (suspensionRecord, error) {
	return readSuspension(ctx, a.journal.reader(), id)
}

func readSuspension(ctx context.Context, db *sql.DB, id string) (suspensionRecord, error) {
	var raw []byte
	var r suspensionRecord
	err := db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", "suspension:"+id).Scan(&raw)
	if err == nil {
		r, err = decodeSuspensionAuthority(raw)
	}
	return r, err
}

func putSuspension(tx *sql.Tx, id string, r suspensionRecord) error {
	raw, err := json.Marshal(r)
	if err == nil {
		_, err = decodeSuspensionAuthority(raw)
	}
	if err == nil {
		_, err = tx.Exec("INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", "suspension:"+id, raw)
	}
	return err
}

// Caller holds a.mu. Failure to read custody refuses destructive removal.
func (a *Agent) suspensionReferences(id string) bool {
	return a.hasOtherSandboxSuspensionReferenceLocked("", id)
}

func suspensionResponse(i core.Instance, phase string) response {
	i.State = phase
	if phase == "ready" {
		i.State = "running"
	}
	out := response{}
	if phase != "ready" && phase != "paused" && phase != "hibernated" && phase != "remote-hibernated" {
		i.State = "unknown"
		out = pending()
	}
	d := instanceWire(i)
	out.Instance = &d
	return out
}

// The node has one runtime, whose optional interface defines its capabilities.
func (a *Agent) suspensionBackend(_ core.Instance) (worker.SuspensionEngine, bool) {
	backend, ok := a.engine.(worker.SuspensionEngine)
	return backend, ok
}

// A new freeze replaces the prior cycle. Demotion without a live session
// (including after a restart) must instead carry the frozen envelope forward.
func (a *Agent) sealSuspensionRoutes(id string, r *suspensionRecord) error {
	if r.Origin == "ready" {
		r.SealedDynamicRoutes = nil
	}
	b := a.egressBroker
	if b == nil || b.broker == nil || !b.broker.HasEnvelopeKey() {
		return nil
	}
	_, _, dyn := a.sandboxBrokerSessionFor(id)
	if len(dyn) == 0 {
		return nil
	}
	defer egressbroker.ClearDynamicRoutes(dyn)
	sealed, err := b.broker.SealDynamicRoutes(id, dyn)
	if err != nil || len(sealed) > maxSealedDynamicRoutes {
		return errors.New("cannot seal dynamic routes")
	}
	r.SealedDynamicRoutes = sealed
	return nil
}

func (a *Agent) suspensionCommand(ctx context.Context, q command) (resp response) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return refused("closed")
	}
	if reason := a.effectiveAdmissionFenceLocked(); reason == AdmissionFenceNodeFenced || q.Operation == "resume" && reason == AdmissionFenceBootVerify {
		a.mu.Unlock()
		return refused(reason)
	}
	i, phase, payload, err := a.journal.instanceWithPayload(ctx, q.ID)
	autoPause := q.expiry && (q.Operation == "hibernate" || q.Operation == "pause")
	if errors.Is(err, sql.ErrNoRows) || err == nil && autoPause && bindingTerminal(phase) {
		a.mu.Unlock()
		if autoPause {
			return response{}
		}
		return refused("not_found")
	}
	if err != nil {
		a.mu.Unlock()
		return pending()
	}
	if i.Owner != a.owner(i.Owner.Generation) || i.Owner.Generation == 0 {
		a.mu.Unlock()
		return refused("owner_mismatch")
	}
	if !autoPause {
		code, failed, err := a.terminalFailureRefusalCode(ctx, a.journal.reader(), i.ID, phase, i, payload)
		if err != nil {
			a.mu.Unlock()
			return pending()
		}
		if failed {
			a.mu.Unlock()
			return refused(code)
		}
	}
	if bindingTerminal(phase) {
		a.mu.Unlock()
		return refused("not_found")
	}
	backend, supported := a.suspensionBackend(i)
	remoteBackend, portableCapable := backend.(worker.RemoteSuspensionEngine)
	portableEnabled := portableCapable && a.checkpoints != nil
	storage, storageOK := a.selectedStorage(i.StorageMode, i.StorageBindingID)
	if !storageOK {
		a.mu.Unlock()
		return refused("storage_binding_missing")
	}
	if autoPause {
		if !i.AutoPause || phase != "ready" || !a.instanceExpired(i) {
			a.mu.Unlock()
			return response{}
		}
		if q.Operation == "hibernate" {
			defer a.observeOperation(observability.OpHibernate, time.Now(), &resp)
		}
		settleBy := a.wallTime().Add(a.autoPauseSettlementWindow()).UTC()
		if !settleBy.After(i.ExpiresAt) {
			a.mu.Unlock()
			return pending()
		}
		i.ExpiresAt = settleBy
	} else if a.instanceExpired(i) {
		a.mu.Unlock()
		return refused("expired")
	}
	if q.demotion && (ctx.Err() != nil || q.Operation == "hibernate" && phase != "paused" || q.Operation == "remoteHibernate" && phase != "hibernated") {
		a.mu.Unlock()
		return refused("operation_conflict")
	}
	if a.hasUnknownCustodyLocked(i.ID) {
		a.mu.Unlock()
		return custodyUnknownResponse(i)
	}
	if phase == "cancelling" || phase == "removing" {
		a.mu.Unlock()
		return pending()
	}
	if a.active[i.ID] {
		a.mu.Unlock()
		return suspensionResponse(i, "suspension-pending")
	}
	parent := ctx
	ctx, op := a.beginFencedOpLocked(ctx, i.ID)
	if op == nil {
		a.mu.Unlock()
		return refused(AdmissionFenceNodeFenced)
	}
	defer func() {
		a.finishFencedOp(i.ID, op)
		// Best-effort backing retirement starts a separate claim only after
		// this operation's exclusive lifetime is complete.
		if q.Operation == "resume" && resp.Instance != nil && resp.Instance.State == "running" && !a.selfFenced.Load() {
			a.releaseUnreferencedBackingsForInstance(parent, i.ID)
		}
	}()
	r, recordErr := a.suspension(i.ID)
	if recordErr != nil && !errors.Is(recordErr, sql.ErrNoRows) {
		a.mu.Unlock()
		return pending()
	}
	var dg, operationPhase string
	var originalIntent []byte
	err = a.journal.reader().QueryRowContext(ctx, "SELECT o.digest,o.phase,i.payload FROM operations o LEFT JOIN intents i ON i.key=o.key WHERE o.key=?", q.Key).Scan(&dg, &operationPhase, &originalIntent)
	if err == nil {
		original, valid := acceptedCommand(originalIntent, dg, q)
		if !valid || r.Key != q.Key || r.Digest != dg {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		q = original
		if operationPhase == "done" {
			if !stableSuspensionPhase(phase) {
				a.mu.Unlock()
				return suspensionResponse(i, "suspension-pending")
			}
			var raw []byte
			var out response
			err = a.journal.reader().QueryRowContext(ctx, "SELECT result FROM operations WHERE key=?", q.Key).Scan(&raw)
			if err != nil || json.Unmarshal(raw, &out) != nil {
				out = pending()
			}
			if out.Instance != nil {
				d := a.descriptorInstance(out.Instance.core())
				out.Instance = &d
			}
			a.mu.Unlock()
			return out
		}
		if !supported || (q.Operation == "remoteHibernate" || r.Remote != nil) && !portableEnabled {
			// Current capability loss cannot turn accepted effects into a
			// clean no-effect refusal. Retain the original operation custody.
			a.mu.Unlock()
			return suspensionResponse(i, "suspension-pending")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		a.mu.Unlock()
		return pending()
	} else {
		if !supported {
			a.mu.Unlock()
			if q.Operation == "remoteHibernate" || phase == "remote-hibernated" {
				return refused("remote_suspension_unsupported")
			}
			return refused("suspension_unsupported")
		}
		if (q.Operation == "remoteHibernate" || phase == "remote-hibernated") && !portableEnabled {
			a.mu.Unlock()
			return refused("remote_suspension_unsupported")
		}
		if !stableSuspensionPhase(phase) {
			a.mu.Unlock()
			return suspensionResponse(i, "suspension-pending")
		}
		// Stable suspended phases require platform provenance, not native-only
		// observations. A running record cannot authorize paused adoption.
		if phase != "ready" && (recordErr != nil || r.Stage != phase) {
			a.mu.Unlock()
			return pending()
		}
		if q.Operation == "resume" && phase == "ready" || q.Operation == "pause" && (phase == "hibernated" || phase == "remote-hibernated") || q.Operation == "hibernate" && phase == "remote-hibernated" {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		// An unconfirmed live mount must be detached or the guest removed.
		// It cannot be turned into a suspended-bound lease after capture.
		if q.Operation != "resume" && a.volumeSummary(i.ID).uncertain {
			a.mu.Unlock()
			return refused("volumes_unavailable")
		}
		if q.Operation == "resume" && phase != "paused" && (!a.hasBrokerRoutes(i.Egress.CredentialRoutes) || a.checkEgressRestore(ctx, i.ID, i.Egress, i.StorageMode, storage) != nil) {
			a.mu.Unlock()
			return refused("egress_restore_incompatible")
		}
		if q.Operation == "remoteHibernate" && (phase == "paused" || phase == "hibernated") && r.Remote == nil {
			if err := a.proveRemoteAdmissionLocked(ctx, i, phase, r, remoteBackend); err != nil {
				a.mu.Unlock()
				if errors.Is(err, worker.ErrSuspensionPortableUnavailable) {
					return refused("checkpoint_runtime_unproven")
				}
				return pending()
			}
		}
		if phase == "ready" {
			prev := r.PreviousKey
			r.PreviousKey = ""
			if r.Stage == "running" {
				if op, _, ok := suspensionAuthorityKey(r.Key); ok && op == "resume" {
					r.PreviousKey = r.Key
				} else if prev != "" {
					r.PreviousKey = prev
				}
			}
		}
		r.Key, r.Digest, r.Origin = q.Key, digest(q), phase
		if phase == "ready" || phase == "paused" {
			r.VolumesSynced = false
		}
		if q.Operation != "resume" && a.sealSuspensionRoutes(i.ID, &r) != nil {
			a.mu.Unlock()
			return refused("egress_not_permitted")
		}
		if phase == "ready" {
			r.FreezeKey = q.Key
			r.AutoPaused = autoPause
			r.Remote, r.SnapshotID = nil, ""
			setSuspensionAuthorityFormat(&r)
		}
		// A thaw may run the guest even if its ACK or running proof is lost.
		// Bound only a new admission, never renew it on replay.
		r.RetainUntil = time.Time{}
		settling := autoPause
		if q.Operation == "resume" && r.AutoPaused {
			if settleBy := a.wallTime().Add(a.autoPauseSettlementWindow()).UTC(); settleBy.Before(i.ExpiresAt) {
				r.RetainUntil = i.ExpiresAt.UTC()
				i.ExpiresAt = settleBy
				settling = true
			}
		}
		r.Stage = "accepted"
		r.EnvdObservation = core.EnvdObservation{}
		// Tier 3 already starts from a captured VM. Once admitted, wake
		// must wait for publication rather than interrupt a pending binding.
		if q.demotion && q.Operation == "remoteHibernate" && !commitDemotion(ctx) {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		tx, e := a.journal.db.BeginTx(ctx, nil)
		if e != nil {
			a.mu.Unlock()
			return pending()
		}
		abort := func() response { tx.Rollback(); a.mu.Unlock(); return pending() }
		if hibernateSuspensionOperation(q.Operation) && phase != "hibernated" && phase != "remote-hibernated" {
			if a.snapshotCount >= a.policy.MaxSnapshots {
				tx.Rollback()
				a.mu.Unlock()
				return refused("snapshot_capacity")
			}
			r.SnapshotID, e = core.ExecutionIDForOperation(a.routeTag, true, q.Key)
			if e != nil {
				return abort()
			}
			s := core.Snapshot{ID: r.SnapshotID, SourceID: i.ID, StorageBindingID: i.StorageBindingID, StorageMode: i.StorageMode, AccessToken: i.AccessToken, Endpoint: storage.Endpoint, Bucket: storage.Bucket, Owner: i.Owner, CreatedAt: time.Now().UTC(), State: "starting"}
			s.Egress = i.Egress
			if putBinding(tx, s.ID, "snapshot", snapshotWire(s), nil, "starting") != nil {
				return abort()
			}
			raw, _ := json.Marshal(forkWire(i, i.GuestPorts()))
			if _, e = tx.Exec("INSERT INTO forks VALUES(?,?)", s.ID, raw); e != nil {
				return abort()
			}
		}
		if q.Operation == "remoteHibernate" && r.Remote == nil {
			r.Format = 1
			r.Remote = &remoteSuspensionSource{Version: 1, PublicationKey: "publish:" + digestPayload([]byte(q.Key))}
		}
		if putSuspension(tx, i.ID, r) != nil {
			return abort()
		}
		raw, _ := json.Marshal(q)
		if _, e = tx.Exec("INSERT INTO intents VALUES(?,?)", q.Key, raw); e != nil {
			return abort()
		}
		out, _ := json.Marshal(suspensionResponse(i, "suspension-pending"))
		if _, e = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?)", q.Key, i.ID, r.Digest, out, "pending"); e != nil {
			return abort()
		}
		if markSuspensionPending(tx, i, settling) != nil {
			return abort()
		}
		if a.selfFenced.Load() {
			return abort()
		}
		a.invalidateDataStreamsLocked(i.ID)
		commitErr := error(nil)
		if a.journal.commitAdmission == nil {
			commitErr = tx.Commit()
		} else {
			commitErr = a.journal.commitAdmission(tx)
		}
		if commitErr != nil {
			// No native effect follows an unacknowledged admission. Reserve
			// only this artifact conservatively; never rebuild other in-flight
			// admissions from a projection that may omit their lost ACKs.
			if hibernateSuspensionOperation(q.Operation) && phase != "hibernated" && phase != "remote-hibernated" && !a.reservedSnapshots[r.SnapshotID] {
				_, _, lookupErr := a.journal.snapshot(r.SnapshotID)
				if !errors.Is(lookupErr, sql.ErrNoRows) {
					a.snapshotCount++
					a.reservedSnapshots[r.SnapshotID] = true
				}
			}
			a.mu.Unlock()
			return pending()
		}
		if settling {
			a.scheduleExpiry(i.ID, i.ExpiresAt)
		}
		if hibernateSuspensionOperation(q.Operation) && phase != "hibernated" && phase != "remote-hibernated" {
			a.snapshotCount++
			a.reservedSnapshots[r.SnapshotID] = true
		}
	}
	if q.Operation == "resume" {
		ctx = a.withPublishedTCPRangesLocked(ctx)
	}
	a.mu.Unlock()
	defer func() {
		if q.Operation == "resume" && resp.Instance != nil && resp.Instance.State == "running" && !a.selfFenced.Load() {
			a.deflateForWake(ctx, i.ID)
		}
		if a.selfFenced.Load() {
			a.retireSandboxBrokerSession(i.ID)
			if !resp.CustodyUnknown {
				resp = suspensionResponse(i, "suspension-pending")
			}
		}
	}()
	run, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	r = a.recoverSuspensionStage(q, r)
	if r.Remote != nil && r.Origin == "remote-hibernated" && q.Operation == "resume" {
		return a.advanceRemoteResume(run, q, i, r, backend, true)
	}
	return a.advanceSuspension(run, q, i, r, backend, true)
}

// Failure evidence is deliberately fixed-label and contains only hashed
// identities. Nothing is computed or emitted on a successful transition.
func logSuspensionFailure(ctx context.Context, i core.Instance, key, stage, reason string, err error) {
	switch stage {
	case "instance-proof", "accepted", "pause-intent", "resident-paused", "paused", "capture-intent", "captured", "remove-intent", "hibernated", "resume-intent", "restore-intent", "restored", "running", "remote-publish-intent", "remote-published", "remote-hibernated", "remote-materialize-intent", "remote-import-effect", "remote-imported", "remote-cleanup":
	default:
		stage = "unrecognized"
	}
	contextState, errorClass, wallLeaseProjection := "unknown", "none", "unknown"
	deadlineKnown, remaining := false, int64(0)
	if ctx != nil {
		contextState = "active"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			contextState = "deadline"
		} else if errors.Is(ctx.Err(), context.Canceled) {
			contextState = "cancelled"
		}
		if deadline, ok := ctx.Deadline(); ok {
			deadlineKnown, remaining = true, time.Until(deadline).Milliseconds()
		}
	}
	if err != nil {
		errorClass = "other"
		if errors.Is(err, context.DeadlineExceeded) {
			errorClass = "deadline"
		} else if errors.Is(err, context.Canceled) {
			errorClass = "cancelled"
		}
	}
	if !i.ExpiresAt.IsZero() {
		wallLeaseProjection = "live"
		if !time.Now().Before(i.ExpiresAt) {
			wallLeaseProjection = "expired"
		}
	}
	sidHash := sha256.Sum256([]byte(i.ID))
	var operationHash [sha256.Size]byte
	if key != "" {
		operationHash = sha256.Sum256([]byte(key))
	}
	log.Printf("suspension_failure layer=node stage=%s reason=%s sid_sha256=%x operation_known=%t operation_sha256=%x context_state=%s error_class=%s wall_lease_projection=%s deadline_known=%t remaining_operation_ms=%d", stage, reason, sidHash, key != "", operationHash, contextState, errorClass, wallLeaseProjection, deadlineKnown, remaining)
}

// Persist each intent before its effect. Completion stages have an independent
// immutable witness before the SQLite update; an ACK loss cannot cause capture
// or restore to be repeated. The current key prevents any old cycle promotion.
func (a *Agent) suspensionStage(ctx context.Context, q command, i core.Instance, r *suspensionRecord, stage string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	current, err := a.suspension(i.ID)
	var phase string
	reason := ""
	if err != nil {
		reason = "stage-authority-read"
	} else if current.Key != q.Key || current.Digest != digest(q) || current.PreviousKey != r.PreviousKey {
		reason = "stage-cycle-conflict"
	} else if err = a.journal.reader().QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&phase); err != nil {
		reason = "stage-binding-read"
	} else if phase == "cancelling" || phase == "removed" || phase == "removing" || phase == "cancelled" {
		reason = "stage-cancelled-or-terminal"
	} else if a.instanceExpired(i) {
		reason = "stage-lease-expired"
	}
	if reason != "" {
		logSuspensionFailure(ctx, i, q.Key, stage, reason, err)
		return errors.New("suspension cancelled or superseded")
	}
	next := *r
	next.Stage = stage
	if (stage != "running" || r.Stage != "running") && (stage == "captured" || stage == "restored" || stage == "paused" || stage == "hibernated" || stage == "running" || stage == "remote-published" || stage == "remote-hibernated" || stage == "remote-imported") {
		payload, _ := json.Marshal(next)
		data, _ := json.Marshal(witnessEnvelope{SHA256: digestPayload(payload), Payload: payload})
		if err = a.writeOutcome(digestPayload([]byte(q.Key+":"+stage))+".suspension.json", data); err != nil {
			logSuspensionFailure(ctx, i, q.Key, stage, "stage-witness-write", err)
			return err
		}
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		logSuspensionFailure(ctx, i, q.Key, stage, "stage-transaction-begin", err)
		return err
	}
	defer tx.Rollback()
	if err = putSuspension(tx, i.ID, next); err == nil && stage == "captured" {
		var raw []byte
		var s snapshotDTO
		err = tx.QueryRow("SELECT payload FROM bindings WHERE id=?", next.SnapshotID).Scan(&raw)
		if err == nil {
			err = json.Unmarshal(raw, &s)
		}
		if err == nil {
			s.EngineRef, s.State = "platform-"+s.ID+":capture", "ready"
			raw, _ = json.Marshal(s)
			_, err = tx.Exec("UPDATE bindings SET payload=?,phase='ready' WHERE id=?", raw, s.ID)
		}
	}
	if err != nil {
		logSuspensionFailure(ctx, i, q.Key, stage, "stage-authority-write", err)
		return err
	}
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if err = tx.Commit(); err == nil {
		*r = next
	} else {
		logSuspensionFailure(ctx, i, q.Key, stage, "stage-commit", err)
	}
	return err
}

func (a *Agent) finishSuspension(ctx context.Context, q command, i core.Instance, r suspensionRecord, phase string, failure bool) response {
	return a.finishSuspensionResult(ctx, q, i, r, phase, failure, nil)
}

func (a *Agent) finishSuspensionResult(ctx context.Context, q command, i core.Instance, r suspensionRecord, phase string, failure bool, restoreErr error) response {
	if err := a.suspensionStage(ctx, q, i, &r, phase); err != nil {
		return suspensionResponse(i, "suspension-pending")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selfFenced.Load() {
		return suspensionResponse(i, "suspension-pending")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		logSuspensionFailure(ctx, i, q.Key, phase, "finish-transaction-begin", err)
		return pending()
	}
	defer tx.Rollback()
	var current string
	reason := ""
	if err = tx.QueryRow("SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&current); err != nil {
		reason = "finish-binding-read"
	} else if current == "cancelling" || current == "removing" {
		reason = "finish-cancelled"
	} else if a.instanceExpired(i) {
		reason = "finish-lease-expired"
	}
	if reason != "" {
		logSuspensionFailure(ctx, i, q.Key, phase, reason, err)
		return pending()
	}
	bindingPhase := phase
	// A new hibernated execution cannot advertise the captured process's health
	// sample. Its immutable capture/fork facts remain untouched.
	if phase == "hibernated" || phase == "remote-hibernated" {
		i.EnvdObservation = core.EnvdObservation{}
	} else if phase == "running" {
		i.EnvdObservation = r.EnvdObservation
	}
	if phase == "running" {
		bindingPhase = "ready"
		if !failure && i.AutoPause && i.AutoPauseTimeoutSeconds > 0 {
			fresh := a.wallTime().Add(time.Duration(i.AutoPauseTimeoutSeconds) * time.Second).UTC()
			if r.AutoPaused || fresh.After(i.ExpiresAt) {
				i.ExpiresAt = fresh
				if err = putSuspensionDeadline(tx, i); err != nil {
					return pending()
				}
			}
		}
	} else if q.Operation == "resume" && !r.RetainUntil.IsZero() {
		// Only a proven rollback reaches a suspended completion. Restore the
		// original lease, not a new retention window from the time of failure.
		i.ExpiresAt = r.RetainUntil.UTC()
		if err = putSuspensionDeadline(tx, i); err != nil {
			return pending()
		}
	} else if r.autoPauseAdmission() && a.retainAutoPause(tx, &i) != nil {
		return pending()
	}
	out := suspensionResponse(i, bindingPhase)
	if failure {
		out.Code, out.CleanupConfirmed = "execution_failed", true
		if errors.Is(restoreErr, worker.ErrRetiredCheckpointHooks) {
			out.StartupStage = "retired lifecycle hooks"
		}
	}
	raw, _ := json.Marshal(out.Instance)
	if _, err = tx.Exec("UPDATE bindings SET payload=?,phase=? WHERE id=?", raw, bindingPhase, i.ID); err == nil {
		raw, _ = json.Marshal(out)
		_, err = tx.Exec("UPDATE operations SET result=?,phase='done' WHERE key=? AND digest=? AND phase='pending'", raw, q.Key, digest(q))
		if err != nil {
			logSuspensionFailure(ctx, i, q.Key, phase, "finish-operation-write", err)
		}
	} else {
		logSuspensionFailure(ctx, i, q.Key, phase, "finish-binding-write", err)
	}
	if err != nil {
		return pending()
	}
	if a.selfFenced.Load() {
		return suspensionResponse(i, "suspension-pending")
	}
	if err = tx.Commit(); err != nil {
		logSuspensionFailure(ctx, i, q.Key, phase, "finish-commit", err)
		return pending()
	}
	a.scheduleExpiry(i.ID, i.ExpiresAt)
	if !failure {
		switch phase {
		case "paused", "hibernated", "remote-hibernated":
			a.emitSandboxEvent(observability.EventSandboxSuspended, i)
		case "running":
			if q.Operation == "resume" {
				a.emitSandboxEvent(observability.EventSandboxResumed, i)
			}
		}
	}
	if out.Instance != nil {
		d := a.descriptorInstance(out.Instance.core())
		out.Instance = &d
	}
	return out
}

func (a *Agent) suspensionSnapshot(r suspensionRecord, i core.Instance) (core.Snapshot, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.suspensionSnapshotLocked(r, i)
}

// suspensionSnapshotLocked validates snapshot custody while the caller holds a.mu.
func (a *Agent) suspensionSnapshotLocked(r suspensionRecord, i core.Instance) (core.Snapshot, bool) {
	s, _, err := a.journal.snapshot(r.SnapshotID)
	storage, storageOK := a.selectedStorage(s.StorageMode, s.StorageBindingID)
	if err != nil || !storageOK || s.Owner != i.Owner || s.SourceID != i.ID || s.AccessToken != i.AccessToken || s.StorageBindingID != i.StorageBindingID || s.StorageMode != i.StorageMode || s.Endpoint != storage.Endpoint || s.Bucket != storage.Bucket {
		return s, false
	}
	s.EngineRef = "platform-" + s.ID + ":capture"
	return s, true
}

func (a *Agent) proveInstanceAbsent(ctx context.Context, id string) bool {
	proof, ok := a.engine.(interface {
		ProveInstanceAbsent(context.Context, string) error
	})
	return ok && proof.ProveInstanceAbsent(ctx, id) == nil
}

type instanceAbsenceSettler interface {
	ConfirmInstanceAbsent(context.Context, string, string) error
}

func (a *Agent) confirmInstanceAbsent(ctx context.Context, id string) error {
	home := a.entityHome(id)
	if settler, ok := a.engine.(instanceAbsenceSettler); ok {
		return settler.ConfirmInstanceAbsent(ctx, id, home)
	}
	return a.resources.ConfirmAbsent(id, home)
}

func (a *Agent) proveSuspensionAbsent(ctx context.Context, i core.Instance) bool {
	return a.proveInstanceAbsent(ctx, i.ID) && a.confirmInstanceAbsent(ctx, i.ID) == nil
}

// The sealed session is a live publication even when native restore has not
// yet started. The tracked caller retires it if fencing races the publication.
func (a *Agent) restoreSuspensionBrokerSession(i core.Instance, sealed []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	return a.restoreSealedDynamicRoutes(i.ID, i.Egress, sealed)
}

func (a *Agent) advanceSuspension(ctx context.Context, q command, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine, mutate bool) response {
	unknown := func() response { return suspensionResponse(i, "suspension-pending") }
	bounded, cancel := a.suspensionBoundedContext(ctx, i)
	defer cancel()
	ctx = bounded
	if q.Operation == "remoteHibernate" && r.Remote != nil && (remoteSuspensionStage(r.Stage) || r.Stage == "accepted" && r.Origin == "remote-hibernated") {
		return a.advanceRemoteHibernate(ctx, q, i, r, backend, mutate)
	}
	storage, storageOK := a.selectedStorage(i.StorageMode, i.StorageBindingID)
	if !storageOK {
		return unknown()
	}
	stage := func(s string) bool { return a.suspensionStage(ctx, q, i, &r, s) == nil }
	intent := primitiveSuspensionIntent(q, r)
	if q.Operation == "resume" && r.Origin == "paused" {
		scoped, release, err := backend.BeginResidentResume(ctx, i, intent)
		if err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "resident-resume-scope", err)
			return unknown()
		}
		defer release()
		ctx = scoped
	}
	var runningResult core.LifecycleResult
	runningProven := false
	proveRunning := func() bool {
		var genericOK bool
		var genericErr error
		if r.Origin == "paused" {
			a.mu.Lock()
			expired := a.instanceExpired(i)
			a.mu.Unlock()
			genericOK = a.validInstance(i) && !i.CreatedAt.IsZero() && i.ExpiresAt.After(i.CreatedAt) && !expired
			if genericOK {
				genericErr = backend.ProveResidentRunning(ctx, i)
				genericOK = genericErr == nil
			}
		} else {
			genericOK = a.proveInstance(ctx, i)
		}
		if !genericOK {
			if genericErr == nil {
				genericErr = errors.New("instance identity, lifetime, or generic instance proof refused")
			}
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "generic-running-proof", genericErr)
			return false
		}
		result, err := backend.ProveSuspensionRunning(ctx, i, storage, intent)
		if err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "strong-running-proof", err)
			return false
		}
		runningResult = result
		runningProven = true
		return true
	}
	if r.Stage == "paused" && q.Operation == "pause" {
		if backend.ProveResidentPaused(ctx, i) == nil {
			return a.finishSuspension(ctx, q, i, r, "paused", false)
		}
		return unknown()
	}
	if r.Stage == "hibernated" {
		s, ok := a.suspensionSnapshot(r, i)
		if ok && a.proveCheckpointArtifact(ctx, s) && a.proveSuspensionAbsent(ctx, i) {
			return a.finishSuspension(ctx, q, i, r, "hibernated", q.Operation == "resume")
		}
		return unknown()
	}
	if r.Stage == "running" {
		if proveRunning() {
			return a.finishSuspension(ctx, q, i, r, "running", false)
		}
		return unknown()
	}
	if q.Operation == "pause" || hibernateSuspensionOperation(q.Operation) {
		beforeCaptureFailure := func() response {
			if q.demotion && context.Cause(ctx) == errDemotionWake {
				// This delivery has not called the worker capture. Reprove
				// the paused VM and restore its binding before releasing wake.
				run, stop := context.WithTimeout(a.lifeCtx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
				defer stop()
				run, stopFence := a.withFenceCancellation(run)
				defer stopFence()
				bounded, cancel := a.suspensionBoundedContext(run, i)
				defer cancel()
				if out, ok := a.unwindPreCaptureHibernate(bounded, q, i, r, backend, storage, "execution_failed"); ok {
					return out
				}
			}
			return unknown()
		}
		captureProven := false
		if r.Stage == "accepted" {
			if r.Origin == "hibernated" {
				s, ok := a.suspensionSnapshot(r, i)
				if !ok || !a.proveCheckpointArtifact(ctx, s) || !a.proveSuspensionAbsent(ctx, i) {
					return unknown()
				}
				if q.Operation == "remoteHibernate" {
					return a.advanceRemoteHibernate(ctx, q, i, r, backend, mutate)
				}
				return a.finishSuspension(ctx, q, i, r, "hibernated", false)
			}
			if r.Origin == "paused" {
				if backend.ProveResidentPaused(ctx, i) != nil || !stage("resident-paused") {
					return beforeCaptureFailure()
				}
			} else {
				if !mutate || !stage("pause-intent") {
					return unknown()
				}
			}
		}
		if r.Stage == "pause-intent" {
			if backend.ProveResidentPaused(ctx, i) != nil {
				pauseIntent := worker.SuspensionIntent{Origin: r.Origin, OperationKey: r.FreezeKey, FreezeKey: r.FreezeKey}
				if !mutate {
					return unknown()
				}
				pauseCtx := ctx
				if a.volumeSummary(i.ID).bound {
					set, unlock := a.lockVolumes(i.ID)
					drives := set.drives()
					unlock()
					if len(drives) > 0 {
						pauseCtx = worker.WithVolumeDrives(ctx, drives)
						if _, witnessed := backend.(residentVolumeSyncWitness); !witnessed && hibernateSuspensionOperation(q.Operation) {
							// Preserve best-effort hibernate flushing for older backends.
							// A pre-freeze flush cannot certify a relocatable cut.
							a.quiesceSandboxVolumes(ctx, i, false)
						}
					}
				}
				if err := a.pauseWithPortableSource(pauseCtx, i, pauseIntent, backend); err != nil {
					logSuspensionFailure(ctx, i, q.Key, r.Stage, "worker-pause", err)
					return unknown()
				}
				if err := backend.ProveResidentPaused(ctx, i); err != nil {
					logSuspensionFailure(ctx, i, q.Key, r.Stage, "paused-proof", err)
					return unknown()
				}
			}
			// The worker witness survives a lost pause ACK and the gap before
			// SQLite records this stage. A paused-origin capture never resyncs.
			if r.Origin == "ready" && hibernateSuspensionOperation(q.Operation) {
				if synced, ok := backend.(residentVolumeSyncWitness); ok {
					r.VolumesSynced = synced.ResidentVolumesSynced(i)
				}
			}
			if !stage("resident-paused") {
				return unknown()
			}
		}
		if r.Stage == "resident-paused" {
			if q.Operation == "pause" {
				return a.finishSuspension(ctx, q, i, r, "paused", false)
			}
			if !mutate || !stage("capture-intent") {
				return beforeCaptureFailure()
			}
			if q.demotion {
				if !commitDemotion(ctx) {
					return beforeCaptureFailure()
				}
				// Keep the existing lease and operation deadline, but finish
				// capture, proof, removal and projection even if the sweep stops.
				deadline, _ := ctx.Deadline()
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(context.WithoutCancel(ctx), deadline)
				defer stop()
				var stopFence context.CancelFunc
				ctx, stopFence = a.withFenceCancellation(ctx)
				defer stopFence()
			}
			ref, err := backend.CaptureSuspended(ctx, i, r.SnapshotID, intent)
			if err != nil || ref != "platform-"+r.SnapshotID+":capture" {
				if err != nil {
					if resp, handled := a.handlePreCaptureHibernateRefusal(ctx, q, i, r, backend, storage, err); handled {
						return resp
					}
				}
				return unknown()
			}
			// CaptureSuspended proves the pause after the snapshot effect.
			// Reuse that proof only on this uninterrupted delivery; recovery
			// from capture-intent/captured must independently prove it.
			captureProven = true
		}
		if r.Stage == "capture-intent" || r.Stage == "captured" {
			// Full proof recovers a completed capture without replay. A witness
			// may precede its SQLite projection: persist that commitment before
			// any remove-intent or native removal.
			s, ok := a.suspensionSnapshot(r, i)
			if !ok || (!captureProven && backend.ProveResidentPaused(ctx, i) != nil) || !a.proveCheckpointArtifact(ctx, s) {
				return unknown()
			}
			// Explicit publication of a local independent capture needs the
			// original frozen runtime evidence, not a later running sample.
			_, independent := backend.(worker.IndependentSuspensionBackingEngine)
			_, portable := backend.(worker.RemoteSuspensionEngine)
			_, exportable := backend.(checkpointBackend)
			if q.Operation == "remoteHibernate" || independent && portable && exportable && a.checkpoints != nil {
				if err := a.retainSuspendedCapture(ctx, q, i, r, backend); err != nil && (q.Operation == "remoteHibernate" || !errors.Is(err, worker.ErrSuspensionPortableUnavailable)) {
					return unknown()
				}
			}
			if !stage("captured") {
				return unknown()
			}
			if !mutate || !stage("remove-intent") {
				return unknown()
			}
		}
		if r.Stage == "remove-intent" {
			_, settlesAbsence := a.engine.(instanceAbsenceSettler)
			// An uninterrupted capture proceeds directly to removal. Recovery
			// must still observe first to avoid replaying an already completed Remove.
			if captureProven && mutate || !a.proveInstanceAbsent(ctx, i.ID) {
				if !mutate || a.engine.Remove(ctx, i) != nil {
					return unknown()
				}
				if !settlesAbsence && !a.proveInstanceAbsent(ctx, i.ID) {
					return unknown()
				}
			}
			if a.confirmInstanceAbsent(ctx, i.ID) != nil {
				return unknown()
			}
			a.closeRemoteRangeReader(i.ID)
			a.forgetBalloon(i.ID)
			a.retireSandboxBrokerSession(i.ID)
			if a.releaseSandboxVolumes(ctx, i.ID, true, false) != nil {
				return unknown()
			}
			if a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID) != nil {
				return unknown()
			}
			s, ok := a.suspensionSnapshot(r, i)
			if !ok || !a.proveCheckpointArtifact(ctx, s) {
				return unknown()
			}
			if q.Operation == "remoteHibernate" {
				return a.advanceRemoteHibernate(ctx, q, i, r, backend, mutate)
			}
			if len(r.Backings) > 0 {
				if indep, ok := backend.(worker.IndependentSuspensionBackingEngine); ok {
					if err := a.retireSupersededSuspensionBackings(ctx, i, &r, indep, mutate); err != nil {
						return unknown()
					}
				}
			}
			return a.finishSuspension(ctx, q, i, r, "hibernated", false)
		}
	} else {
		if r.Stage == "accepted" {
			if !mutate {
				return unknown()
			}
			if r.Origin != "paused" && a.checkEgressRestore(ctx, i.ID, i.Egress, i.StorageMode, storage) != nil {
				return unknown()
			}
			if r.Origin == "paused" {
				if err := a.restoreSuspensionBrokerSession(i, r.SealedDynamicRoutes); err != nil {
					return a.finishSuspension(ctx, q, i, r, "paused", true)
				}
				if !stage("resume-intent") {
					return unknown()
				}
			} else {
				if !stage("restore-intent") {
					return unknown()
				}
				s, ok := a.suspensionSnapshot(r, i)
				if !ok || !a.proveCheckpointArtifact(ctx, s) {
					return unknown()
				}
				if err := a.restoreSuspensionBrokerSession(i, r.SealedDynamicRoutes); err != nil {
					return a.finishSuspension(ctx, q, i, r, "hibernated", true)
				}
				restore, err := a.resumeVolumes(ctx, i.ID)
				if err != nil {
					a.retireSandboxBrokerSession(i.ID)
					return a.finishSuspension(ctx, q, i, r, "hibernated", true)
				}
				if restore.Err() != nil || a.selfFenced.Load() {
					return unknown()
				}
				if err = backend.RestoreSuspended(a.withLaunchQoS(restore, i), i, storage, s, intent); err != nil {
					if worker.IsIndeterminateCustody(err) {
						return a.fenceInPlaceRestore(i)
					}
					if a.selfFenced.Load() {
						return unknown()
					}
					var cleanup interface{ CleanupComplete() bool }
					if errors.As(err, &cleanup) && cleanup.CleanupComplete() && a.proveSuspensionAbsent(ctx, i) && a.releaseSandboxVolumes(ctx, i.ID, true, true) == nil {
						a.retireSandboxBrokerSession(i.ID)
						return a.finishSuspensionResult(ctx, q, i, r, "hibernated", true, err)
					}
					return unknown()
				}
			}
		}
		if r.Stage == "resume-intent" {
			if mutate {
				if ctx.Err() != nil || a.selfFenced.Load() {
					return unknown()
				}
				if err := backend.ResumeResident(ctx, i, storage, intent); err != nil {
					logSuspensionFailure(ctx, i, q.Key, r.Stage, "worker-resume", err)
					return unknown()
				}
			}
			if !proveRunning() || !stage("restored") {
				return unknown()
			}
		}
		if r.Stage == "restore-intent" {
			// Never invoke restore twice: current run/business proof is required.
			if !proveRunning() || !stage("restored") {
				return unknown()
			}
		}
		if r.Stage == "restored" {
			// The restored stage records the preceding proof, not a VMM
			// effect. Recovery enters without runningProven and must reprove.
			if !runningProven && !proveRunning() {
				return unknown()
			}
			if hibernatedSuspensionOrigin(r.Origin) && a.clearResumedVolumePins(ctx, i.ID) != nil {
				return unknown()
			}
			if r.SnapshotID != "" {
				var err error
				switch {
				case a.retainRestoredAncestry(ctx, i, r, backend):
					err = a.pinSuspensionBacking(ctx, q, i, &r)
				case len(r.Backings) == 0:
					err = a.retireSuspensionArtifact(ctx, i.ID, mutate)
				default:
					err = a.retireCurrentDetachedSource(ctx, i.ID, mutate)
				}
				if err != nil {
					logSuspensionFailure(ctx, i, q.Key, r.Stage, "artifact-retirement", err)
					return unknown()
				}
				r.SnapshotID = ""
			}
			r.EnvdObservation = core.EnvdObservation{}
			if core.ValidEnvdVersion(runningResult.EnvdVersion) {
				r.EnvdObservation = core.EnvdObservation{Version: runningResult.EnvdVersion, Origin: core.EnvdObservationOrigin{Owner: i.Owner, SandboxID: i.ID, OperationKey: q.Key}}
			}
			return a.finishSuspension(ctx, q, i, r, "running", false)
		}
	}
	return unknown()
}

// handlePreCaptureHibernateRefusal cleanly unwinds a hibernate attempt when
// CaptureSuspended proves refusal before any snapshot artifact was created
// (for example, insufficient disk/cache budget). Explicit requests return to
// their prior phase with a clean refusal. Expiry keeps the proven resident
// paused instead of thawing it under a retention lease.
func (a *Agent) handlePreCaptureHibernateRefusal(ctx context.Context, q command, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine, storage core.Storage, captureErr error) (response, bool) {
	var startup interface {
		CleanupComplete() bool
		NativeStarted() bool
	}
	if !errors.As(captureErr, &startup) || !startup.CleanupComplete() || startup.NativeStarted() {
		return response{}, false
	}
	code := "execution_failed"
	if errors.Is(captureErr, worker.ErrResourceUnavailable) {
		code = "node_capacity"
	}
	return a.unwindPreCaptureHibernate(ctx, q, i, r, backend, storage, code)
}

func (a *Agent) unwindPreCaptureHibernate(ctx context.Context, q command, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine, storage core.Storage, code string) (response, bool) {
	if r.SnapshotID == "" {
		return response{}, false
	}
	if proof, ok := a.engine.(interface {
		ProveSnapshotAbsent(context.Context, string) error
	}); ok {
		if proof.ProveSnapshotAbsent(ctx, r.SnapshotID) != nil {
			return response{}, false
		}
	}
	targetPhase, bindingPhase := "paused", "paused"
	autoPause := r.autoPauseAdmission()
	if r.Origin == "ready" && !autoPause {
		// Re-check expiry/cancellation before resuming the paused VM so an
		// expired or cancelled sandbox is never resumed and abandoned running.
		a.mu.Lock()
		var curPhase string
		curErr := a.journal.reader().QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&curPhase)
		expired := a.instanceExpired(i)
		fenced := a.selfFenced.Load()
		a.mu.Unlock()
		if curErr != nil || curPhase == "cancelling" || curPhase == "removing" || curPhase == "removed" || curPhase == "cancelled" || expired || fenced {
			return response{}, false
		}
		unwindKey := "resume:" + i.ID + ":unwind-" + digestPayload([]byte(q.Key))[:16]
		unwindIntent := worker.SuspensionIntent{Origin: "paused", OperationKey: unwindKey, FreezeKey: r.FreezeKey}
		scoped, release, err := backend.BeginResidentResume(ctx, i, unwindIntent)
		if err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "pre-capture-unwind-scope", err)
			return response{}, false
		}
		defer release()
		if err := backend.ResumeResident(scoped, i, storage, unwindIntent); err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "pre-capture-unwind-resume", err)
			return response{}, false
		}
		if err := backend.ProveResidentRunning(scoped, i); err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "pre-capture-unwind-proof", err)
			return response{}, false
		}
		if _, err := backend.ProveSuspensionRunning(scoped, i, storage, unwindIntent); err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "pre-capture-unwind-running-proof", err)
			return response{}, false
		}
		targetPhase, bindingPhase = "running", "ready"
	} else if r.Origin == "paused" || autoPause {
		if err := backend.ProveResidentPaused(ctx, i); err != nil {
			logSuspensionFailure(ctx, i, q.Key, r.Stage, "pre-capture-paused-proof", err)
			return response{}, false
		}
	} else {
		return response{}, false
	}
	snapshotID := r.SnapshotID
	// Keep next.Key == q.Key (so operation retries replay the recorded refusal)
	// and clear next.EnvdObservation while preserving i.EnvdObservation (whose
	// original create/resume witness remains intact for applicableObservation).
	next := r
	next.Key = q.Key
	next.Origin = r.Origin
	next.Stage = targetPhase
	next.EnvdObservation = core.EnvdObservation{}
	next.SnapshotID = ""
	next.Remote = nil

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selfFenced.Load() {
		return response{}, false
	}
	current, err := a.suspension(i.ID)
	var phase string
	if err != nil || current.Key != q.Key || current.Digest != digest(q) || current.PreviousKey != r.PreviousKey {
		return response{}, false
	}
	if a.journal.reader().QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&phase) != nil || phase == "cancelling" || phase == "removing" || phase == "removed" || phase == "cancelled" || a.instanceExpired(i) {
		return response{}, false
	}
	payload, _ := json.Marshal(next)
	witness, _ := json.Marshal(witnessEnvelope{SHA256: digestPayload(payload), Payload: payload})
	if err = a.writeOutcome(digestPayload([]byte(q.Key+":"+targetPhase))+".suspension.json", witness); err != nil {
		logSuspensionFailure(ctx, i, q.Key, targetPhase, "pre-capture-witness-write", err)
		return response{}, false
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return response{}, false
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM bindings WHERE id=?", snapshotID); err != nil {
		return response{}, false
	}
	if _, err = tx.Exec("DELETE FROM forks WHERE id=?", snapshotID); err != nil {
		return response{}, false
	}
	if err = putSuspension(tx, i.ID, next); err != nil {
		return response{}, false
	}
	if autoPause && a.retainAutoPause(tx, &i) != nil {
		return response{}, false
	}
	instOut := suspensionResponse(i, bindingPhase)
	instRaw, _ := json.Marshal(instOut.Instance)
	if _, err = tx.Exec("UPDATE bindings SET payload=?,phase=? WHERE id=?", instRaw, bindingPhase, i.ID); err != nil {
		return response{}, false
	}
	out := response{Code: code, CleanupConfirmed: true}
	if autoPause {
		out = instOut
	}
	outRaw, _ := json.Marshal(out)
	if _, err = tx.Exec("UPDATE operations SET result=?,phase='done' WHERE key=? AND digest=? AND phase='pending'", outRaw, q.Key, digest(q)); err != nil {
		return response{}, false
	}
	if a.selfFenced.Load() {
		return response{}, false
	}
	if err = tx.Commit(); err != nil {
		return response{}, false
	}
	a.scheduleExpiry(i.ID, i.ExpiresAt)
	if a.reservedSnapshots[snapshotID] {
		delete(a.reservedSnapshots, snapshotID)
		if a.snapshotCount > 0 {
			a.snapshotCount--
		}
	}
	a.publishPlacementGateLocked()
	return out, true
}

// Normal delete and expiry reclaim internal artifacts as well as the native
// resident. Unknown absence retains both logical and physical responsibility.
// suspensionWitnessBackend deletes per-instance suspension evidence at the end
// of a completed deletion. Engines without suspension support omit it.
type suspensionWitnessBackend interface {
	ForgetSuspension(context.Context, core.Instance) error
}

func (a *Agent) removeSuspensionArtifacts(ctx context.Context, id string) error {
	return a.retireSuspensionArtifact(ctx, id, true)
}

func (a *Agent) retireSuspensionArtifact(ctx context.Context, id string, mutate bool) error {
	if err := a.retireCurrentSuspensionArtifact(ctx, id, mutate); err != nil {
		return err
	}
	if err := a.retireSuspensionBackings(ctx, id, mutate); err != nil {
		return err
	}
	return a.finalizeSuspensionSourceRetirement(ctx, id)
}

func (a *Agent) retireCurrentSuspensionArtifact(ctx context.Context, id string, mutate bool) error {
	a.mu.Lock()
	r, err := a.suspension(id)
	if errors.Is(err, sql.ErrNoRows) {
		a.mu.Unlock()
		return nil
	}
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if r.SnapshotID == "" {
		a.mu.Unlock()
		return nil
	}
	if r.Remote != nil {
		i, _, instanceErr := a.journal.instance(id)
		a.mu.Unlock()
		if instanceErr != nil {
			return instanceErr
		}
		return a.retireRemoteSuspensionArtifact(ctx, i, r, mutate)
	}
	a.mu.Unlock()
	return a.retireLocalSuspensionSource(ctx, id, r, mutate, len(r.Backings) == 0)
}

func (a *Agent) retireLocalSuspensionSource(ctx context.Context, id string, r suspensionRecord, mutate, clearSource bool) error {
	// An export may have been accepted during the native dependency probe.
	// Claim the snapshot as well as the instance until absence is committed.
	a.mu.Lock()
	s, _, err := a.journal.snapshot(r.SnapshotID)
	if err != nil || a.hasInFlightCheckpointExportLocked(r.SnapshotID) || a.hasOtherSandboxSuspensionReferenceLocked(id, r.SnapshotID) {
		a.mu.Unlock()
		return errors.New("suspension source custody is no longer exclusive")
	}
	a.active[s.ID] = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.active, s.ID); a.mu.Unlock() }()
	if s.EngineRef == "" {
		s.EngineRef = "platform-" + s.ID + ":capture"
	}
	proof, ok := a.engine.(interface {
		ProveSnapshotAbsent(context.Context, string) error
	})
	if !ok {
		return errors.New("suspension artifact absence unavailable")
	}
	if proof.ProveSnapshotAbsent(ctx, s.ID) != nil {
		if !mutate {
			return errors.New("suspension artifact still retained")
		}
		if err = a.engine.RemoveSnapshot(ctx, s); err != nil {
			return err
		}
		if proof.ProveSnapshotAbsent(ctx, s.ID) != nil {
			return errors.New("suspension artifact absence unavailable")
		}
	}
	if err = a.confirmSnapshotCacheAbsent(ctx, s.ID); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.suspension(id)
	if err != nil || !sameRecoveredSuspensionAuthority(current, r, r.Stage) {
		return errors.New("suspension source changed during retirement")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE bindings SET phase='removed' WHERE id=? AND kind='snapshot'", s.ID); err != nil {
		return err
	}
	if clearSource {
		r.SnapshotID = ""
	}
	setSuspensionAuthorityFormat(&r)
	if err = putSuspension(tx, id, r); err != nil {
		return err
	}
	if a.fencedOps[id] != nil && a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if err = tx.Commit(); err == nil {
		a.releaseAdmission(s.ID, "snapshot")
	}
	return err
}
