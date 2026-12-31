package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

// ReconcileReport distinguishes retained responsibility from recovered success.
// Missing evidence is not absence, and this operation never invokes a mutation.
type ReconcileReport struct {
	Recovered int                `json:"recovered"`
	Reproved  int                `json:"reproved"`
	Completed int                `json:"completed"`
	Artifacts int                `json:"artifacts"`
	Unknown   []ReconcileUnknown `json:"unknown,omitempty"`
}
type ReconcileUnknown struct {
	Entity string `json:"entity"`
	Reason string `json:"reason"`
}

func (s *serviceMethods) Reconcile(ctx context.Context, key string) (ReconcileReport, error) {
	r, err := s.invoke(ctx, command{Operation: "reconcile", Key: key})
	if err != nil {
		return ReconcileReport{}, err
	}
	if r.Reconcile == nil {
		return ReconcileReport{}, remoteError(pending())
	}
	return *r.Reconcile, nil
}

func (a *Agent) proveInstance(ctx context.Context, i core.Instance) bool {
	if !a.validInstance(i) {
		logSuspensionFailure(ctx, i, "", "instance-proof", "identity-profile-or-binding", nil)
		return false
	}
	if i.CreatedAt.IsZero() || !i.ExpiresAt.After(i.CreatedAt) {
		logSuspensionFailure(ctx, i, "", "instance-proof", "lifetime-invalid", nil)
		return false
	}
	a.mu.Lock()
	expired := a.instanceExpired(i)
	fenced := a.egressIntegrityFencedLocked(i.ID)
	a.mu.Unlock()
	if fenced {
		logSuspensionFailure(ctx, i, "", "instance-proof", "network-integrity-unproven", nil)
		return false
	}
	if expired {
		logSuspensionFailure(ctx, i, "", "instance-proof", "lease-expired", nil)
		return false
	}
	proof, ok := a.engine.(interface {
		ProveInstance(context.Context, core.Instance, core.Storage) error
	})
	if !ok {
		logSuspensionFailure(ctx, i, "", "instance-proof", "backend-unsupported", nil)
		return false
	}
	if err := proof.ProveInstance(ctx, i, a.storageBindings[i.StorageBindingID]); err != nil {
		logSuspensionFailure(ctx, i, "", "instance-proof", "backend-proof", err)
		return false
	}
	if err := a.proveApplication(ctx, i); err != nil {
		logSuspensionFailure(ctx, i, "", "instance-proof", "application-proof", err)
		return false
	}
	return true
}
func (a *Agent) proveSnapshot(ctx context.Context, s core.Snapshot) bool {
	if s.Owner != a.owner(s.Owner.Generation) || s.Owner.Generation == 0 || s.EngineRef != "platform-"+s.ID+":capture" {
		return false
	}
	var raw []byte
	var source forkDTO
	a.mu.Lock()
	err := a.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", s.ID).Scan(&raw)
	a.mu.Unlock()
	if err != nil || json.Unmarshal(raw, &source) != nil || !a.validCapturedFork(s, source) || !a.validRestoreSource(s, source.core()) {
		return false
	}
	return a.proveCheckpointArtifact(ctx, s)
}

func (a *Agent) reconcile(ctx context.Context, key string) (ReconcileReport, error) {
	var report ReconcileReport
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if strings.HasPrefix(key, "publish:") {
		err := a.reconcileCheckpointPublications(ctx, key, &report)
		return report, err
	}
	if key == "" {
		_ = a.retryPendingCustody(ctx)
		if err := a.reconcileCheckpointImports(ctx, "", &report); err != nil {
			return report, err
		}
		if err := a.reconcileCheckpointPublications(ctx, "", &report); err != nil {
			return report, err
		}
	} else if strings.HasPrefix(key, "checkpointRestore:") {
		a.mu.Lock()
		var accepted bool
		lookupErr := a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM checkpoint_imports WHERE json_extract(CAST(payload AS TEXT),'$.operationKey')=?)", key).Scan(&accepted)
		a.mu.Unlock()
		if lookupErr != nil {
			return report, errors.New("checkpoint operation authority unavailable")
		}
		if !accepted {
			report.Unknown = append(report.Unknown, ReconcileUnknown{Reason: "operation_not_accepted"})
			return report, nil
		}
		if err := a.reconcileCheckpointImports(ctx, key, &report); err != nil {
			return report, err
		}
		execution, err := a.reconcile(ctx, checkpointRestoreOperation(key))
		report.Recovered += execution.Recovered
		report.Reproved += execution.Reproved
		report.Completed += execution.Completed
		for _, unknown := range execution.Unknown {
			if unknown.Reason == "operation_not_accepted" {
				unknown.Reason = "execution_not_accepted_no_replay"
			}
			report.Unknown = append(report.Unknown, unknown)
		}
		return report, err
	}
	if key != "" {
		a.mu.Lock()
		var phase string
		err := a.journal.db.QueryRow("SELECT phase FROM operations WHERE key=?", key).Scan(&phase)
		a.mu.Unlock()
		if errors.Is(err, sql.ErrNoRows) {
			report.Unknown = append(report.Unknown, ReconcileUnknown{Reason: "operation_not_accepted"})
			return report, nil
		}
		if err != nil {
			return report, errors.New("reconciliation journal unavailable")
		}
		if phase == "done" {
			report.Completed = 1
		}
	}
	cursor := ""
	for {
		type operation struct {
			key, id, digest string
			intent          []byte
		}
		a.mu.Lock()
		rows, err := a.journal.db.Query("SELECT o.key,o.sid,o.digest,i.payload FROM operations o LEFT JOIN intents i ON i.key=o.key WHERE o.phase='pending' AND o.key>? AND (?='' OR o.key=?) ORDER BY o.key LIMIT 64", cursor, key, key)
		if err != nil {
			a.mu.Unlock()
			return report, errors.New("reconciliation journal unavailable")
		}
		var ops []operation
		for rows.Next() {
			var op operation
			if err = rows.Scan(&op.key, &op.id, &op.digest, &op.intent); err != nil {
				break
			}
			ops = append(ops, op)
		}
		err = errors.Join(err, rows.Err(), rows.Close())
		a.mu.Unlock()
		if err != nil {
			return report, errors.New("reconciliation intent unavailable")
		}
		if len(ops) == 0 {
			break
		}
		for _, op := range ops {
			cursor = op.key
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			var q command
			if json.Unmarshal(op.intent, &q) == nil && (q.Operation == "pause" || hibernateSuspensionOperation(q.Operation) || q.Operation == "resume") {
				if digestPayload(op.intent) != op.digest || digest(q) != op.digest || q.ID != op.id || !a.reconcileSuspension(ctx, q) {
					report.Unknown = append(report.Unknown, ReconcileUnknown{op.id, "suspension_completion_unproven_no_replay"})
				} else {
					report.Recovered++
				}
				continue
			}
			w, readErr := a.readCompletion(op.key)
			if json.Unmarshal(op.intent, &q) != nil || digestPayload(op.intent) != op.digest || digest(q) != op.digest || readErr != nil || w.CommandSHA256 != op.digest || w.Entity != op.id || w.Operation != q.Operation {
				report.Unknown = append(report.Unknown, ReconcileUnknown{op.id, "completion_witness_missing_or_invalid"})
				continue
			}
			if reason := a.reconcileWitness(ctx, q, w); reason != "" {
				report.Unknown = append(report.Unknown, ReconcileUnknown{op.id, reason})
			} else {
				report.Recovered++
			}
		}
	}
	if err := a.reproveUnknown(ctx, &report, key); err != nil {
		return report, err
	}
	if err := a.reproveSuspensionUnknown(ctx, key, &report); err != nil {
		return report, err
	}
	return report, nil
}

func (a *Agent) reconcileWitness(ctx context.Context, q command, w completionWitness) string {
	bindingID := w.Entity
	if q.Operation == "capture" && w.Result.Snapshot != nil {
		bindingID = w.Result.Snapshot.ID
	}
	a.mu.Lock()
	var phase string
	var cancelled bool
	err := a.journal.db.QueryRow("SELECT phase FROM bindings WHERE id=?", w.Entity).Scan(&phase)
	if err == nil {
		err = a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE id IN (?,?))", w.Entity, bindingID).Scan(&cancelled)
	}
	if err != nil || a.active[w.Entity] || a.active[bindingID] || a.custodyUnknown[w.Entity] || phase == "queued" || phase == "removed" || phase == "cancelled" || phase == "cancelling" || cancelled {
		a.mu.Unlock()
		return "cancelled_terminal_or_active"
	}
	if bindingID != w.Entity {
		var artifactPhase string
		if a.journal.db.QueryRow("SELECT phase FROM bindings WHERE id=? AND kind='snapshot'", bindingID).Scan(&artifactPhase) != nil || artifactPhase == "removed" || artifactPhase == "cancelled" || artifactPhase == "cancelling" {
			a.mu.Unlock()
			return "artifact_cancelled_or_terminal"
		}
	}
	// Compare all immutable accepted fields, not just a name or route tag.
	valid := false
	if w.Result.Instance != nil {
		accepted, _, e := a.journal.instance(w.Entity)
		canonical := w.Result.Instance.core()
		if q.Operation == "create" || q.Operation == "restore" {
			observationValid := canonical.EnvdObservation.IsZero() ||
				canonical.EnvdObservation.Valid() && canonical.EnvdObservation.Origin == (core.EnvdObservationOrigin{Owner: w.Owner, SandboxID: w.Entity, OperationKey: q.Key})
			if !observationValid || !accepted.EnvdObservation.IsZero() && accepted.EnvdObservation != canonical.EnvdObservation {
				a.mu.Unlock()
				return "accepted_observation_mismatch"
			}
			accepted.EnvdObservation = canonical.EnvdObservation
			accepted.CreatedAt, accepted.ExpiresAt, accepted.State = canonical.CreatedAt, canonical.ExpiresAt, canonical.State
			valid = q.Create != nil && q.Create.ID == w.Entity && w.ReadyAt.Before(w.ExpiresAt) && canonical.CreatedAt.Equal(w.ReadyAt) && canonical.ExpiresAt.Equal(w.ExpiresAt) &&
				canonical.ExpiresAt.Equal(boundedLease(canonical.CreatedAt, q.Create.TimeoutSeconds, q.Create.ExpiresNoLaterThan))
		} else {
			valid = q.Operation == "refresh" && canonical.CreatedAt.Equal(w.ReadyAt) && canonical.ExpiresAt.Equal(w.ExpiresAt)
		}
		x, _ := json.Marshal(instanceWire(accepted))
		y, _ := json.Marshal(instanceWire(canonical))
		valid = valid && e == nil && string(x) == string(y) && canonical.Owner == w.Owner
	} else if w.Result.Snapshot != nil && q.Operation == "capture" {
		accepted, _, e := a.journal.snapshot(bindingID)
		canonical := w.Result.Snapshot.core()
		accepted.CreatedAt, accepted.EngineRef, accepted.State = canonical.CreatedAt, canonical.EngineRef, canonical.State
		x, _ := json.Marshal(snapshotWire(accepted))
		y, _ := json.Marshal(w.Result.Snapshot)
		source, _, sourceErr := a.journal.instance(q.ID)
		valid = e == nil && sourceErr == nil && source.Owner == w.Owner && q.ID == w.Entity && canonical.SourceID == q.ID && string(x) == string(y) && canonical.CreatedAt.Equal(w.ReadyAt) && !w.ReadyAt.IsZero()
	} else if q.Operation == "remove" {
		accepted, _, e := a.journal.instance(w.Entity)
		valid = e == nil && accepted.Owner == w.Owner && q.ID == w.Entity && !w.Result.Pending && w.Result.Code == ""
	} else if q.Operation == "removeSnapshot" {
		accepted, _, e := a.journal.snapshot(w.Entity)
		valid = e == nil && accepted.Owner == w.Owner && q.ID == w.Entity && !w.Result.Pending && w.Result.Code == ""
	}
	if !valid {
		a.mu.Unlock()
		return "accepted_identity_mismatch"
	}
	if ctx.Err() != nil {
		a.mu.Unlock()
		return "request_cancelled"
	}
	if err := a.adoptCompletionLifetime(ctx, q, w); err != nil {
		a.mu.Unlock()
		return "canonical_lease_publication_unavailable"
	}
	a.active[w.Entity] = true
	a.active[bindingID] = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.active, w.Entity); delete(a.active, bindingID); a.mu.Unlock() }()
	proved := false
	sourceReady := true
	runtimeProven := !(q.Operation == "capture" && w.Result.CaptureRuntimeRequired && w.Result.CaptureEvidence == nil && w.Captured == nil)
	switch q.Operation {
	case "create", "restore", "refresh":
		proved = w.Result.Instance != nil && !w.Result.Pending && w.Result.Code == "" && a.proveInstance(ctx, w.Result.Instance.core())
	case "capture":
		proved = w.Result.Snapshot != nil && a.proveCapturedWitness(ctx, w.Result.Snapshot.core(), w)
		if proved {
			a.mu.Lock()
			source, sourcePhase, e := a.journal.instance(q.ID)
			a.mu.Unlock()
			sourceReady = e == nil && sourcePhase != "cancelling" && sourcePhase != "removed" && sourcePhase != "cancelled" && a.proveInstance(ctx, source)
		}
	case "remove":
		proof, ok := a.engine.(interface {
			ProveInstanceAbsent(context.Context, string) error
		})
		proved = ok && proof.ProveInstanceAbsent(ctx, w.Entity) == nil
	case "removeSnapshot":
		a.mu.Lock()
		record, importPhase, importErr := a.checkpointImport(w.Entity)
		a.mu.Unlock()
		if importErr == nil {
			backend, ok := a.engine.(checkpointBackend)
			proved = ok && a.proveCheckpointImportCleanup(ctx, backend, record, importPhase, false) == nil && backend.ProveCheckpointGraphAbsent(ctx, w.Entity) == nil
		} else if errors.Is(importErr, sql.ErrNoRows) {
			proof, ok := a.engine.(interface {
				ProveSnapshotAbsent(context.Context, string) error
			})
			proved = ok && proof.ProveSnapshotAbsent(ctx, w.Entity) == nil
		}
	}
	if !proved {
		return "native_or_business_proof_unavailable"
	}
	if ctx.Err() != nil {
		return "request_cancelled"
	}
	if q.Operation == "remove" && a.confirmInstanceAbsent(ctx, w.Entity) != nil {
		return "resource_release_unconfirmed"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var captured *capturedCheckpoint
	if q.Operation == "capture" && runtimeProven {
		record, captureErr := a.capturedWitness(w)
		if captureErr != nil {
			return "captured_runtime_proof_unavailable"
		}
		captured = record
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return "journal_unavailable"
	}
	defer tx.Rollback()
	var current string
	var cancelNow bool
	if tx.QueryRow("SELECT phase FROM bindings WHERE id=?", w.Entity).Scan(&current) != nil || tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE id IN (?,?))", w.Entity, bindingID).Scan(&cancelNow) != nil {
		return "journal_unavailable"
	}
	if cancelNow || current == "cancelling" || current == "removed" || current == "cancelled" {
		return "cancelled_or_terminal"
	}
	// Finalize with the authenticated witness's ORIGINAL codec. Current-format
	// projection is a delivery concern, never a durable completion rewrite.
	out := w.Result
	out.Code, out.Pending, out.NativeStarted = "", false, false
	if q.Operation == "capture" && !sourceReady {
		out.Code, out.Pending, out.NativeStarted = "source_readiness_unproven", true, true
	}
	if q.Operation == "capture" && !runtimeProven {
		out.Code, out.Pending, out.NativeStarted = "captured_runtime_unproven", true, true
	}
	switch q.Operation {
	case "create", "restore", "refresh":
		if a.instanceExpired(out.Instance.core()) {
			return "canonical_lease_expired"
		}
		if q.Operation == "restore" {
			var payload []byte
			importErr := tx.QueryRow("SELECT payload FROM checkpoint_imports WHERE id=? AND target_sid=?", q.ID, w.Entity).Scan(&payload)
			if importErr == nil {
				var record checkpointImport
				if json.Unmarshal(payload, &record) != nil || record.RestoreRequest.AdoptVolumeLeases && a.commitReadyAdoption(tx, record) != nil {
					return "volume_adoption_unproven"
				}
			} else if !errors.Is(importErr, sql.ErrNoRows) {
				return "journal_unavailable"
			}
		}
		raw, _ := json.Marshal(out.Instance)
		_, err = tx.Exec("UPDATE bindings SET payload=?,phase='ready' WHERE id=?", raw, w.Entity)
		if err == nil {
			_, err = tx.Exec("INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", w.Entity, w.ExpiresAt.UnixNano())
		}
	case "capture":
		var artifactPhase string
		if tx.QueryRow("SELECT phase FROM bindings WHERE id=? AND kind='snapshot'", bindingID).Scan(&artifactPhase) != nil {
			return "journal_unavailable"
		}
		if artifactPhase == "cancelling" || artifactPhase == "removed" || artifactPhase == "cancelled" {
			return "artifact_cancelled_or_terminal"
		}
		raw, _ := json.Marshal(out.Snapshot)
		_, err = tx.Exec("UPDATE bindings SET payload=?,phase='ready' WHERE id=?", raw, bindingID)
		if err == nil && captured != nil {
			err = putCapturedCheckpoint(tx, bindingID, *captured)
		}
		if err == nil && sourceReady {
			_, err = tx.Exec("UPDATE bindings SET phase='ready' WHERE id=? AND phase IN ('ready','capture-unknown','unknown','proof-unknown')", q.ID)
		}
		if err == nil && !sourceReady {
			_, err = tx.Exec("UPDATE bindings SET phase='capture-unknown' WHERE id=? AND phase NOT IN ('cancelling','removed','cancelled')", q.ID)
		}
	case "remove", "removeSnapshot":
		err = terminalBinding(tx, w.Entity, "removed")
		if err == nil {
			_, err = tx.Exec("DELETE FROM deadlines WHERE id=?", w.Entity)
		}
		if err == nil && q.Operation == "removeSnapshot" {
			_, err = tx.Exec("UPDATE checkpoint_imports SET phase='cancelled' WHERE id=?", w.Entity)
		}
	}
	if err == nil {
		raw, _ := json.Marshal(out)
		if out.Pending {
			_, err = tx.Exec("UPDATE operations SET result=? WHERE key=? AND digest=? AND phase='pending'", raw, q.Key, w.CommandSHA256)
		} else {
			_, err = tx.Exec("UPDATE operations SET phase='done',result=? WHERE key=? AND digest=? AND phase='pending'", raw, q.Key, w.CommandSHA256)
			if err == nil && q.Operation == "remove" {
				err = settleSiblingRemoval(tx, w.Entity, q.Key, raw)
			}
		}
	}
	if err != nil || tx.Commit() != nil {
		return "journal_completion_uncertain"
	}
	if q.Operation == "create" || q.Operation == "restore" {
		a.scheduleExpiry(w.Entity, w.ExpiresAt)
	}
	if q.Operation == "remove" {
		a.releaseAdmission(w.Entity, "instance")
	}
	if q.Operation == "removeSnapshot" {
		if a.resources.ConfirmCacheAbsent("snapshot:"+w.Entity, a.entityHome(w.Entity)) != nil {
			return "resource_release_unconfirmed"
		}
		a.releaseAdmission(w.Entity, "snapshot")
	}
	if !sourceReady {
		return "artifact_proven_source_readiness_unproven"
	}
	if !runtimeProven {
		return "artifact_proven_captured_runtime_unproven"
	}
	return ""
}

func (a *Agent) reproveUnknown(ctx context.Context, report *ReconcileReport, key string) error {
	cursor := ""
	for {
		a.mu.Lock()
		rows, err := a.journal.db.Query("SELECT id,kind,phase,payload FROM bindings b WHERE id>? AND phase IN ('unknown','proof-unknown') AND EXISTS(SELECT 1 FROM operations o WHERE (o.sid=b.id OR json_extract(CAST(o.result AS TEXT),'$.snapshot.id')=b.id) AND o.phase='done' AND (?='' OR o.key=?)) AND NOT EXISTS(SELECT 1 FROM operations o WHERE o.sid=b.id AND o.phase='pending') ORDER BY id LIMIT 64", cursor, key, key)
		if err != nil {
			a.mu.Unlock()
			return errors.New("reproof journal unavailable")
		}
		var records []bindingRecord
		for rows.Next() {
			var r bindingRecord
			if err = rows.Scan(&r.id, &r.kind, &r.phase, &r.raw); err != nil {
				break
			}
			records = append(records, r)
		}
		err = errors.Join(err, rows.Err(), rows.Close())
		a.mu.Unlock()
		if err != nil {
			return errors.New("reproof journal unavailable")
		}
		if len(records) == 0 {
			return nil
		}
		for _, r := range records {
			cursor = r.id
			if ctx.Err() != nil {
				return ctx.Err()
			}
			a.mu.Lock()
			busy := a.active[r.id] || a.custodyUnknown[r.id]
			if !busy {
				a.active[r.id] = true
			}
			a.mu.Unlock()
			if busy {
				continue
			}
			ready := false
			if r.kind == "instance" {
				var dto instanceDTO
				ready = json.Unmarshal(r.raw, &dto) == nil && a.proveInstance(ctx, dto.core())

			}
			if r.kind == "snapshot" {
				var dto snapshotDTO
				ready = json.Unmarshal(r.raw, &dto) == nil && a.proveSnapshot(ctx, dto.core())
			}
			a.mu.Lock()
			if err := ctx.Err(); err != nil {
				delete(a.active, r.id)
				a.mu.Unlock()
				return err
			}
			if ready {
				result, e := a.journal.db.ExecContext(ctx, "UPDATE bindings SET phase='ready' WHERE id=? AND payload=? AND phase IN ('unknown','proof-unknown') AND NOT EXISTS(SELECT 1 FROM cancellations WHERE id=?)", r.id, r.raw, r.id)
				if e != nil {
					delete(a.active, r.id)
					a.mu.Unlock()
					return errors.New("reproof publication failed")
				}
				n, _ := result.RowsAffected()
				report.Reproved += int(n)
			} else {
				report.Unknown = append(report.Unknown, ReconcileUnknown{r.id, "native_or_business_proof_unavailable"})
			}
			delete(a.active, r.id)
			a.mu.Unlock()
		}
	}
}
