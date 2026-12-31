package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

// Builders and anonymous native runs must resolve custody before either
// inventory validation or the reboot path's ordinary binding reclamation.
func (a *Agent) recoverStartupNativeRuns(parent context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	if reaper, ok := a.engine.(interface{ ReapOrphanedBuildVMs(context.Context) error }); ok {
		if err := reaper.ReapOrphanedBuildVMs(ctx); err != nil {
			return nil, err
		}
	}
	if recovery, ok := a.engine.(interface {
		RecoverNativeRuns(context.Context, func(context.Context, string) (worker.NativeOperationEvidence, error)) (map[string]bool, error)
	}); ok {
		return recovery.RecoverNativeRuns(ctx, a.nativeOperationEvidence)
	}
	return nil, nil
}

// Pending is independent of witness validity. Report only an authenticated
// launch completion to the native owner; ordinary reconciliation owns all
// journal changes and must still prove the current run and application.
func (a *Agent) nativeOperationEvidence(ctx context.Context, sid string) (worker.NativeOperationEvidence, error) {
	var evidence worker.NativeOperationEvidence
	tx, err := a.journal.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return evidence, err
	}
	defer tx.Rollback()

	var phase string
	err = tx.QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=? AND kind='instance'", sid).Scan(&phase)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return evidence, err
	}
	evidence.RewindPending = phase == "rewind-pending"

	rows, err := tx.QueryContext(ctx, `SELECT o.key,o.digest,o.phase,i.payload,o.result FROM operations o
		LEFT JOIN intents i ON i.key=o.key WHERE o.sid=? AND (o.phase='pending' OR
		(o.phase='done' AND (o.key GLOB 'create:*' OR o.key GLOB 'restore:*')))`, sid)
	if err != nil {
		return evidence, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, acceptedDigest, operationPhase string
		var intent, result []byte
		if err := rows.Scan(&key, &acceptedDigest, &operationPhase, &intent, &result); err != nil {
			return evidence, err
		}
		evidence.Pending = evidence.Pending || operationPhase == "pending"
		// A completed launch predates a pending replacement and cannot
		// witness it. Still collect pending operations independently.
		if evidence.Witnessed || evidence.RewindPending && operationPhase == "done" {
			continue
		}
		var q command
		if json.Unmarshal(intent, &q) != nil || q.Key != key || (q.Operation != "create" && q.Operation != "restore") ||
			q.Create == nil || q.Create.ID != sid || digestPayload(intent) != acceptedDigest || digest(q) != acceptedDigest {
			continue
		}
		w, err := a.readCompletion(key)
		if err != nil || w.CommandSHA256 != acceptedDigest || a.authenticateLaunchCompletion(tx, q, w) != nil {
			continue
		}
		if operationPhase == "done" {
			var settled response
			if json.Unmarshal(result, &settled) != nil || settled.Pending || settled.CustodyUnknown ||
				settled.Code != "" || !reflect.DeepEqual(settled.Instance, w.Result.Instance) {
				continue
			}
		}
		evidence.Witnessed = true
	}
	return evidence, errors.Join(rows.Err(), rows.Close(), ctx.Err())
}

// Startup inventory first rules out contradictory native ownership. A queued
// binding has never crossed the native handoff; no witness, provisioning or
// engine Remove is needed (and the RAM-only credentials no longer exist).
func (a *Agent) recoverQueued(ctx context.Context) error {
	rows, err := a.journal.db.QueryContext(ctx, "SELECT id FROM bindings WHERE kind='instance' AND phase='queued'")
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		if !a.hasUnknownCustody(id) {
			ids = append(ids, id)
		}
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil || len(ids) == 0 {
		return err
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		i, _, err := a.journal.instanceContext(ctx, id)
		if err != nil || i.ID != id || i.Owner != a.owner(1) {
			return errors.New("invalid queued execution ownership")
		}
		if err := settleQueued(tx, i, "instance_cancelled"); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, id := range ids {
		a.releaseAdmission(id, "instance")
	}
	return nil
}

// Ownership initialization never re-proves business health or publishes an
// operation. Automatic all-operation recovery belongs ONLY to serving startup.
func (a *Agent) recoverAuthority(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.recoverSteps(ctx); err != nil {
		return err
	}
	if err := a.recoverReady(ctx); err != nil {
		return err
	}
	if err := a.recoverSuspended(ctx); err != nil {
		return err
	}
	_, err := a.reconcile(ctx, "")
	return err
}
