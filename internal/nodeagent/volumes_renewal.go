package nodeagent

import (
	"context"
	"database/sql/driver"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	volumeRenewalAttemptTimeout = 4 * time.Second
	volumeRenewalRetryLimit     = 3
	volumeRenewalRetryBase      = 250 * time.Millisecond
	volumeRenewalRecheck        = time.Minute
)

type volumeRenewal struct {
	failures                 int
	code                     string
	lastFailure, lastSuccess time.Time
	next                     time.Time
	fenced                   bool
}

func volumeRenewalFailure(err error) (code string, retry bool) {
	switch {
	case errors.Is(err, volumes.ErrStaleFenceToken), errors.Is(err, volumes.ErrAttachmentNotFound), errors.Is(err, volumes.ErrNotFound):
		return "lease_authority_lost", false
	case errors.Is(err, context.DeadlineExceeded):
		return "renewal_timeout", true
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "40001", "40P01", "55P03", "53300", "57P01", "57P02", "57P03", "08000", "08001", "08003", "08006", "08007":
			return "catalog_transient", true
		}
	}
	if errors.Is(err, driver.ErrBadConn) || pgconn.SafeToRetry(err) {
		return "catalog_transient", true
	}
	return "renewal_failed", false
}

func (b *volumeBinding) renewable() bool {
	return b.FenceToken != 0 && b.State == volumes.AttachmentStateAttached
}

func (b *volumeBinding) renewalDue() time.Time {
	if !b.renewal.next.IsZero() {
		return b.renewal.next
	}
	return b.LeaseExpiresAt.Add(-volumes.MaxLeaseTTL / 2)
}

// renew attempts each due binding once. The caller serializes the binding
// transition; retry deadlines are scheduled only after the attempt ends.
func (a *Agent) renew(ctx context.Context, id string, set *sandboxVolumes, force bool) {
	for i := range set.bindings {
		b := &set.bindings[i]
		state := &b.renewal
		if ctx.Err() != nil || !b.renewable() || state.fenced || (!force && b.renewalDue().After(a.wallTime())) {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, volumeRenewalAttemptTimeout)
		lease, err := set.manager.RenewLease(attempt, b.VolumeID, id, b.FenceToken, volumes.MaxLeaseTTL)
		if err != nil && errors.Is(attempt.Err(), context.DeadlineExceeded) {
			err = context.DeadlineExceeded
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		now := a.wallTime().UTC()
		if err == nil {
			if state.failures != 0 {
				slog.InfoContext(ctx, "volume lease renewal recovered", "nodeID", a.cfg.ID, "sandboxID", id, "volumeID", b.VolumeID, "priorFailures", state.failures)
			}
			b.Attachment = lease
			state.failures, state.lastSuccess, state.next = 0, now, time.Time{}
			continue
		}
		code, retry := volumeRenewalFailure(err)
		state.code, state.lastFailure, state.fenced = code, now, code == "lease_authority_lost"
		state.failures++
		delay := volumeRenewalRecheck
		if retry && state.failures < volumeRenewalRetryLimit {
			delay = volumeRenewalRetryBase << (state.failures - 1)
		}
		state.next = now.Add(delay)
		slog.WarnContext(ctx, "volume lease renewal failed", "nodeID", a.cfg.ID, "sandboxID", id, "volumeID", b.VolumeID,
			"errorCode", code, "consecutiveFailures", state.failures, "fenceRisk", true, "leaseExpiresAt", b.LeaseExpiresAt)
	}
}

// Startup has not exposed the node yet and holds no sandbox or global lock.
// Keep the previous fail-closed startup behavior, allowing brief outages only.
func (a *Agent) renewRecoveredVolumes(ctx context.Context, id string, set *sandboxVolumes) error {
	for i := range volumeRenewalRetryLimit {
		a.renew(ctx, id, set, i == 0)
		if err := ctx.Err(); err != nil {
			return err
		}
		var deadline time.Time
		for j := range set.bindings {
			state := set.bindings[j].renewal
			if state.failures == 0 || state.fenced {
				continue
			}
			if i+1 == volumeRenewalRetryLimit || (state.code != "catalog_transient" && state.code != "renewal_timeout") {
				return errors.New(state.code)
			}
			if deadline.Before(state.next) {
				deadline = state.next
			}
		}
		if deadline.IsZero() {
			return nil
		}
		timer := time.NewTimer(deadline.Sub(a.wallTime()))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

// scheduleVolumeRenewal runs under the sandbox lock (or during startup). No
// worker or lock is held during backoff. A claimed callback always consults
// the current set and its due times before touching any lease.
func (a *Agent) scheduleVolumeRenewal(id string, set *sandboxVolumes) {
	var next time.Time
	var status diagnostics.VolumeRenewal
	for i := range set.bindings {
		b := &set.bindings[i]
		if !b.renewable() {
			continue
		}
		state := b.renewal
		mergeVolumeRenewal(&status, diagnostics.VolumeRenewal{ConsecutiveFailures: state.failures,
			FenceRisk: state.failures != 0, LastErrorCode: state.code, LastFailureAt: volumeObservationTime(state.lastFailure), LastSuccessAt: volumeObservationTime(state.lastSuccess)})
		if !state.fenced {
			if due := b.renewalDue(); next.IsZero() || due.Before(next) {
				next = due
			}
		}
	}
	a.volumeRenewals.store(id, status)
	key := "volumes:" + id
	if next.IsZero() {
		a.expiryWheel.Cancel(key)
		return
	}
	a.expiryWheel.Schedule(key, next, func() {
		defer a.sandboxLocks.Lock(id)()
		current := a.shard(id).volumes[id]
		if current == nil || a.lifeCtx.Err() != nil {
			return
		}
		a.renew(a.lifeCtx, id, current, false)
		if a.lifeCtx.Err() == nil {
			a.scheduleVolumeRenewal(id, current)
		}
	})
}

type volumeRenewalObservations struct {
	mu        sync.Mutex
	bySandbox map[string]diagnostics.VolumeRenewal
}

func (o *volumeRenewalObservations) store(id string, status diagnostics.VolumeRenewal) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if status.LastFailureAt == nil && status.LastSuccessAt == nil {
		delete(o.bySandbox, id)
		return
	}
	if o.bySandbox == nil {
		o.bySandbox = make(map[string]diagnostics.VolumeRenewal)
	}
	o.bySandbox[id] = status
}

func (o *volumeRenewalObservations) snapshot(id string) *diagnostics.VolumeRenewal {
	o.mu.Lock()
	defer o.mu.Unlock()
	var status diagnostics.VolumeRenewal
	if id != "" {
		status = o.bySandbox[id]
	} else {
		for _, observation := range o.bySandbox {
			mergeVolumeRenewal(&status, observation)
		}
	}
	if status.LastFailureAt == nil && status.LastSuccessAt == nil {
		return nil
	}
	return &status
}

func volumeObservationTime(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}

func mergeVolumeRenewal(dst *diagnostics.VolumeRenewal, src diagnostics.VolumeRenewal) {
	dst.ConsecutiveFailures = max(dst.ConsecutiveFailures, src.ConsecutiveFailures)
	dst.FenceRisk = dst.FenceRisk || src.FenceRisk
	if src.LastFailureAt != nil && (dst.LastFailureAt == nil || src.LastFailureAt.After(*dst.LastFailureAt) ||
		(*src.LastFailureAt == *dst.LastFailureAt && src.LastErrorCode < dst.LastErrorCode)) {
		dst.LastFailureAt, dst.LastErrorCode = src.LastFailureAt, src.LastErrorCode
	}
	if src.LastSuccessAt != nil && (dst.LastSuccessAt == nil || src.LastSuccessAt.After(*dst.LastSuccessAt)) {
		dst.LastSuccessAt = src.LastSuccessAt
	}
}

func validVolumeRenewalObservation(n diagnostics.VolumeRenewal) bool {
	if n.ConsecutiveFailures < 0 || n.FenceRisk != (n.ConsecutiveFailures > 0) ||
		(n.LastSuccessAt == nil && n.LastFailureAt == nil) || (n.LastSuccessAt != nil && n.LastSuccessAt.IsZero()) {
		return false
	}
	switch n.LastErrorCode {
	case "":
		return n.LastFailureAt == nil && !n.FenceRisk
	case "lease_authority_lost", "renewal_timeout", "catalog_transient", "renewal_failed":
		return n.LastFailureAt != nil && !n.LastFailureAt.IsZero() && (n.FenceRisk || n.LastSuccessAt != nil)
	default:
		return false
	}
}
