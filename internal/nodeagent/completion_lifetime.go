package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/core"
)

// A validated backend outcome fixes the lease independently of CURRENT health.
// Publish canonical times before any fallible readiness probe/reaper. This is
// not activation: completion-unknown still denies data and keeps operation pending.
func (a *Agent) adoptCompletionLifetime(ctx context.Context, q command, w completionWitness) error {
	if q.Operation != "create" && q.Operation != "restore" {
		return nil
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("canonical lease journal unavailable")
	}
	defer tx.Rollback()
	if err := a.validateCompletionLifetimeInTx(tx, q, w); err != nil {
		return err
	}
	expected, err := json.Marshal(w.Result.Instance)
	if err != nil {
		return errors.New("canonical completion encoding invalid")
	}
	if _, err = tx.Exec("UPDATE bindings SET payload=?,phase='completion-unknown' WHERE id=?", expected, w.Entity); err == nil {
		_, err = tx.Exec("INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", w.Entity, w.ExpiresAt.UnixNano())
	}
	if err == nil {
		pendingResult := pending()
		pendingResult.Instance = w.Result.Instance
		encoded, _ := json.Marshal(pendingResult)
		_, err = tx.Exec("UPDATE operations SET result=? WHERE key=? AND phase='pending'", encoded, w.Key)
	}
	if err != nil || tx.Commit() != nil {
		return errors.New("canonical lease publication uncertain")
	}
	a.scheduleExpiry(w.Entity, w.ExpiresAt)
	return nil
}

// Validation and the publication it authorizes must see the same journal cut.
func (a *Agent) validateCompletionLifetimeInTx(tx *sql.Tx, q command, w completionWitness) error {
	var pending bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations
		WHERE key=? AND sid=? AND digest=? AND phase='pending')`, w.Key, w.Entity, w.CommandSHA256).Scan(&pending); err != nil || !pending {
		return errors.New("canonical lease operation no longer pending")
	}
	return a.authenticateLaunchCompletion(tx, q, w)
}

// A historical launch can authenticate a native owner without authorizing
// another lease publication. Callers bind the intent to the journal operation
// in this transaction; only validateCompletionLifetimeInTx permits adoption.
func (a *Agent) authenticateLaunchCompletion(tx *sql.Tx, q command, w completionWitness) error {
	if q.Create == nil || w.Result.Instance == nil || w.Result.Pending || w.Result.CustodyUnknown || w.Result.Code != "" || w.Key != q.Key || w.Operation != q.Operation || w.CommandSHA256 != digest(q) || w.Entity != q.Create.ID || w.Owner.NodeID != a.cfg.ID || w.Owner.Incarnation != a.Incarnation() || w.Owner.Generation == 0 || w.PoolUUID != a.resources.Identity() || w.NativeHome != a.entityHomeIdentity(w.Entity) {
		return errors.New("canonical completion identity invalid")
	}
	canonical := w.Result.Instance.core()
	if canonical.Owner != w.Owner || w.ReadyAt.IsZero() || !w.ReadyAt.Before(w.ExpiresAt) || !canonical.CreatedAt.Equal(w.ReadyAt) || !canonical.ExpiresAt.Equal(w.ExpiresAt) ||
		!w.ExpiresAt.Equal(boundedLease(w.ReadyAt, q.Create.TimeoutSeconds, q.Create.ExpiresNoLaterThan)) {
		return errors.New("canonical completion lease invalid")
	}
	var phase string
	var raw []byte
	var cancelled bool
	if tx.QueryRow(`SELECT payload,phase,EXISTS(SELECT 1 FROM cancellations WHERE id=bindings.id)
		FROM bindings WHERE id=? AND kind='instance'`, w.Entity).Scan(&raw, &phase, &cancelled) != nil {
		return errors.New("canonical lease journal unavailable")
	}
	if cancelled || bindingTerminal(phase) || phase == "queued" || phase == "cancelling" {
		return errors.New("canonical lease cancelled, terminal or conflicting")
	}
	var accepted instanceDTO
	if json.Unmarshal(raw, &accepted) != nil {
		return errors.New("canonical accepted identity invalid")
	}
	if !canonical.EnvdObservation.IsZero() && (!canonical.EnvdObservation.Valid() ||
		canonical.EnvdObservation.Origin != (core.EnvdObservationOrigin{Owner: w.Owner, SandboxID: w.Entity, OperationKey: q.Key})) {
		return errors.New("canonical observation binding invalid")
	}
	if !accepted.EnvdObservation.IsZero() && accepted.EnvdObservation != canonical.EnvdObservation {
		return errors.New("canonical observation changed")
	}
	accepted.EnvdObservation = canonical.EnvdObservation
	accepted.CreatedAt, accepted.ExpiresAt, accepted.State = canonical.CreatedAt, canonical.ExpiresAt, canonical.State
	actual, _ := json.Marshal(instanceWire(accepted.core()))
	published := instanceWire(canonical)
	expected, _ := json.Marshal(published)
	if string(actual) != string(expected) {
		return errors.New("canonical accepted identity changed")
	}
	return nil
}

func (a *Agent) hasOnlyProvisionalLifetime(record bindingRecord) (bool, error) {
	if record.phase == "queued" || record.phase == "starting" {
		return true, nil
	}
	if record.phase != "unknown" {
		return false, nil
	}
	var provisional bool
	err := a.journal.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations WHERE sid=? AND phase='pending') AND NOT EXISTS(SELECT 1 FROM operations WHERE sid=? AND phase='done' AND json_extract(CAST(result AS TEXT),'$.instance.id')=? AND COALESCE(json_extract(CAST(result AS TEXT),'$.code'),'')='' AND COALESCE(json_extract(CAST(result AS TEXT),'$.pending'),0)=0)`, record.id, record.id, record.id).Scan(&provisional)
	return provisional, err
}
