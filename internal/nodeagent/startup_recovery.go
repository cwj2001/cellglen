package nodeagent

import (
	"context"
	"errors"
)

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
