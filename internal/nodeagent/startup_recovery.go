package nodeagent

import "context"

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
