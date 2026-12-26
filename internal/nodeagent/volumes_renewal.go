package nodeagent

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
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
	volumeRenewalRetryMax       = 15 * time.Second
	volumeRenewalFailureRecheck = time.Minute
	startupVolumeRecoveryBudget = 20 * time.Second
)

var errVolumeLeaseExpired = errors.New("lease_expired")
var errControllerNodeFenced = errors.New("controller fenced node incarnation")

// Transport faults and ordinary conflicts carry no authority to kill a guest.
type controllerVolumeRPCError struct {
	StatusCode int
	Transient  bool
	Cause      error
}

func (e *controllerVolumeRPCError) Error() string {
	if e.StatusCode == 0 {
		return "volume catalog transport failed"
	}
	return fmt.Sprintf("volume catalog RPC failed (HTTP %d)", e.StatusCode)
}
func (e *controllerVolumeRPCError) Unwrap() error { return e.Cause }

func transientControllerVolumeRPC(err error) bool {
	var rpcErr *controllerVolumeRPCError
	return errors.As(err, &rpcErr) && rpcErr.Transient
}

type volumeFenceTrigger struct {
	volumeID string
	code     string
}

type volumeRenewal struct {
	failures                 int
	code                     string
	lastFailure, lastSuccess time.Time
	next                     time.Time
	fenced                   bool
}

func volumeAuthorityLost(err error) bool {
	return errors.Is(err, volumes.ErrStaleFenceToken) || errors.Is(err, volumes.ErrAttachmentNotFound) || errors.Is(err, volumes.ErrNotFound)
}

func volumeRenewalFailure(err error) (code string, retry bool) {
	switch {
	case volumeAuthorityLost(err):
		return "lease_authority_lost", false
	case errors.Is(err, context.DeadlineExceeded):
		return "renewal_timeout", true
	case errors.Is(err, errVolumeLeaseExpired):
		return "lease_expired", false
	}
	if transientControllerVolumeRPC(err) {
		return "catalog_transient", true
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
	// An unconfirmed live attach may still have the disk open. Keep its
	// lease fenced until a verified detach or native teardown.
	return b.FenceToken != 0 && (b.State == volumes.AttachmentStateAttached ||
		b.State == volumes.AttachmentStateAttaching && !b.detached && b.staged != nil)
}

func (b *volumeBinding) renewalDue() time.Time {
	if !b.renewal.next.IsZero() {
		if !b.LeaseExpiresAt.IsZero() && b.LeaseExpiresAt.Before(b.renewal.next) {
			return b.LeaseExpiresAt
		}
		return b.renewal.next
	}
	return b.LeaseExpiresAt.Add(-volumes.MaxLeaseTTL / 2)
}

func (a *Agent) renewBinding(ctx context.Context, id string, set *sandboxVolumes, b *volumeBinding) (error, volumeFenceTrigger) {
	timeout := volumeRenewalAttemptTimeout
	var lease volumes.Attachment
	var err, catalogErr error
	now := a.wallTime().UTC()
	if !b.LeaseExpiresAt.IsZero() {
		timeout = min(timeout, b.LeaseExpiresAt.Sub(now))
	}
	if timeout <= 0 {
		err = errVolumeLeaseExpired
	} else {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		lease, catalogErr = set.manager.RenewLease(attempt, b.VolumeID, id, b.FenceToken, volumes.MaxLeaseTTL)
		err = catalogErr
		attemptErr := attempt.Err()
		cancel()
		now = a.wallTime().UTC()
		if !volumeAuthorityLost(err) && !errors.Is(err, errControllerNodeFenced) {
			switch {
			case !b.LeaseExpiresAt.IsZero() && !now.Before(b.LeaseExpiresAt):
				err = errVolumeLeaseExpired
			case ctx.Err() != nil:
				return ctx.Err(), volumeFenceTrigger{}
			case err != nil && errors.Is(attemptErr, context.DeadlineExceeded):
				err = context.DeadlineExceeded
			}
		}
	}
	state := &b.renewal
	if err == nil {
		if state.failures != 0 {
			slog.InfoContext(ctx, "volume lease renewal recovered", "nodeID", a.cfg.ID, "sandboxID", id, "volumeID", b.VolumeID, "priorFailures", state.failures)
		}
		b.Attachment = lease
		state.failures, state.lastSuccess, state.next = 0, now, time.Time{}
		return nil, volumeFenceTrigger{}
	}
	code, retry := volumeRenewalFailure(err)
	state.code, state.lastFailure, state.fenced = code, now, code == "lease_authority_lost" || code == "lease_expired"
	state.failures++
	slog.WarnContext(ctx, "volume lease renewal failed", "nodeID", a.cfg.ID, "sandboxID", id, "volumeID", b.VolumeID,
		"errorCode", code, "consecutiveFailures", state.failures, "fenceRisk", true, "leaseExpiresAt", b.LeaseExpiresAt)
	if state.fenced {
		// Invalidate every pre-fence copy immediately, but leave the images
		// in place until the termination worker confirms native removal.
		for i := range set.bindings {
			set.bindings[i].abort = true
		}
		return err, volumeFenceTrigger{volumeID: b.VolumeID, code: code}
	}
	delay := volumeRenewalFailureRecheck
	if retry {
		// Preserve the original error's source even when an attempt deadline
		// replaced it above. Local catalog failures do not need a probe.
		var rpcErr *controllerVolumeRPCError
		if errors.As(catalogErr, &rpcErr) {
			a.wakeHeartbeat()
		}
		switch {
		case state.failures < volumeRenewalRetryLimit:
			delay = volumeRenewalRetryBase << (state.failures - 1)
		case b.LeaseExpiresAt.IsZero():
			delay = volumeRenewalRetryMax
		default:
			delay = min(volumeRenewalRetryMax, max(time.Second, b.LeaseExpiresAt.Sub(now)/4))
		}
	}
	state.next = now.Add(delay)
	return err, volumeFenceTrigger{}
}

// renew attempts each due binding once, without taking Agent.mu. The callback
// must dispatch termination only after unlocking the sandbox.
func (a *Agent) renew(ctx context.Context, id string, set *sandboxVolumes, force bool) (nodeFenced bool, fencedBindings []volumeFenceTrigger) {
	for i := range set.bindings {
		if ctx.Err() != nil {
			break
		}
		b := &set.bindings[i]
		if !b.renewable() || b.renewal.fenced || (!force && b.renewalDue().After(a.wallTime())) {
			continue
		}
		err, trigger := a.renewBinding(ctx, id, set, b)
		if errors.Is(err, errControllerNodeFenced) {
			return true, fencedBindings
		}
		if trigger.code != "" {
			return false, []volumeFenceTrigger{trigger}
		}
	}
	return false, fencedBindings
}

func (a *Agent) retryStartupVolumeCatalog(ctx context.Context, op func(context.Context) error) error {
	budget := a.volumeRecoveryBudget
	if budget <= 0 {
		budget = startupVolumeRecoveryBudget
	}
	window, stop := context.WithTimeout(ctx, budget)
	defer stop()
	const capDelay = 2 * time.Second
	for delay := volumeRenewalRetryBase; ; delay = min(2*delay, capDelay) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := window.Err(); err != nil {
			return err
		}
		attempt, cancel := context.WithTimeout(window, volumeRenewalAttemptTimeout)
		err := op(attempt)
		cancel()
		if err == nil {
			return nil
		}
		code, _ := volumeRenewalFailure(err)
		if code != "catalog_transient" && code != "renewal_timeout" {
			return err
		}
		// Run's heartbeat loop isn't active yet. A timed-out renewBinding
		// can return just the attempt deadline, without the transport error.
		_, controller := a.volumeStore.(*controllerVolumeStore)
		if a.streams != nil && (transientControllerVolumeRPC(err) || controller && code == "renewal_timeout") {
			a.streams.verifiedURL.Add(1)
		}
		jitter := delay / 5
		timer := time.NewTimer(min(capDelay, delay-jitter+rand.N(2*jitter+1)))
		select {
		case <-window.Done():
			timer.Stop()
			if cancelled := ctx.Err(); cancelled != nil {
				return cancelled
			}
			return err
		case <-timer.C:
		}
	}
}

// Startup holds no sandbox or global lock. A successful lease is not renewed
// again while backing off on another binding of the same sandbox.
func (a *Agent) renewRecoveredVolumes(ctx context.Context, id string, set *sandboxVolumes) error {
	var next int
	var fence volumeFenceTrigger
	err := a.retryStartupVolumeCatalog(ctx, func(attempt context.Context) error {
		for ; next < len(set.bindings); next++ {
			b := &set.bindings[next]
			if b.renewable() {
				err, trigger := a.renewBinding(attempt, id, set, b)
				if err != nil {
					fence = trigger
					return err
				}
			}
		}
		return nil
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errControllerNodeFenced):
		return err
	case fence.code != "":
		a.terminateVolumeFencedSandbox(id, fence.volumeID, fence.code)
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	default:
		code, _ := volumeRenewalFailure(err)
		return errors.New(code)
	}
}

// scheduleVolumeRenewal runs under the sandbox lock (or during startup). No
// worker or lock is held during backoff. A claimed callback always consults
// the current set and its due times before touching any lease.
func (a *Agent) scheduleVolumeRenewal(id string, set *sandboxVolumes) {
	var next time.Time
	var status diagnostics.VolumeRenewal
	var fenced bool
	for i := range set.bindings {
		b := &set.bindings[i]
		if !b.renewable() {
			continue
		}
		state := b.renewal
		mergeVolumeRenewal(&status, diagnostics.VolumeRenewal{ConsecutiveFailures: state.failures,
			FenceRisk: state.failures != 0, LastErrorCode: state.code, LastFailureAt: volumeObservationTime(state.lastFailure), LastSuccessAt: volumeObservationTime(state.lastSuccess)})
		fenced = fenced || state.fenced
		if due := b.renewalDue(); next.IsZero() || due.Before(next) {
			next = due
		}
	}
	a.volumeRenewals.store(id, status)
	key := "volumes:" + id
	if next.IsZero() || fenced || a.selfFenced.Load() {
		a.expiryWheel.Cancel(key)
		return
	}
	a.expiryWheel.Schedule(key, next, func() {
		current, unlock := a.lockVolumes(id)
		if len(current.bindings) == 0 || a.lifeCtx.Err() != nil || a.selfFenced.Load() {
			unlock()
			return
		}
		nodeFenced, fenced := a.renew(a.lifeCtx, id, current, false)
		if a.lifeCtx.Err() == nil {
			a.scheduleVolumeRenewal(id, current)
		}
		unlock()
		if !nodeFenced && len(fenced) == 0 {
			return
		}
		a.mu.Lock()
		if !a.closed {
			a.wg.Go(func() {
				if nodeFenced {
					a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
				} else {
					a.terminateVolumeFencedSandbox(id, fenced[0].volumeID, fenced[0].code)
				}
			})
		}
		a.mu.Unlock()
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
	case "lease_authority_lost", "lease_expired", "renewal_timeout", "catalog_transient", "renewal_failed":
		return n.LastFailureAt != nil && !n.LastFailureAt.IsZero() && (n.FenceRisk || n.LastSuccessAt != nil)
	default:
		return false
	}
}
