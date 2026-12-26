package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/jackc/pgx/v5/pgconn"
)

type scriptedVolumeRenewal struct {
	volumes.Store
	attempt func(context.Context, uint64, time.Time, time.Time) (volumes.Attachment, error)
}

func (s scriptedVolumeRenewal) RenewLease(ctx context.Context, _, _ string, token uint64, expiry, now time.Time) (volumes.Attachment, error) {
	return s.attempt(ctx, token, expiry, now)
}

func renewalTestAgent(ctx context.Context, now time.Time) *Agent {
	return &Agent{cfg: Config{ID: "node-a"}, journal: &journal{incarnation: "inc-a"}, lifeCtx: ctx,
		diagnosticSlots: make(chan struct{}, 1), sandboxLocks: NewShardedSandboxLocks(1), sandboxShards: make([]sandboxShard, 1),
		expiryWheel: NewTimerWheel(TimerWheelConfig{StartTime: now, TickInterval: time.Millisecond})}
}

func TestVolumeRenewalWheelReportsFailureThenRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	now := time.Now().UTC().Truncate(time.Millisecond)
	a := renewalTestAgent(ctx, now)
	setWallTime(a, now)
	const id, volume = "box", "volume"
	lease := volumes.Attachment{VolumeID: volume, SandboxID: id, FenceToken: 9, State: volumes.AttachmentStateAttached, LeaseExpiresAt: now.Add(volumes.MaxLeaseTTL)}
	attempts := 0
	catalog := scriptedVolumeRenewal{attempt: func(ctx context.Context, token uint64, expiry, at time.Time) (volumes.Attachment, error) {
		if token != lease.FenceToken || expiry.Sub(at) != volumes.MaxLeaseTTL {
			t.Fatalf("renewed the wrong authority: token=%d expires=%s now=%s", token, expiry, at)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("renewal did not bound the catalog request")
		}
		attempts++
		switch attempts {
		case 1, 2, 3:
			return volumes.Attachment{}, &pgconn.PgError{Code: "40001", Message: "credential-canary"}
		case 4:
			updated := lease
			updated.LeaseExpiresAt = expiry
			return updated, nil
		default:
			return volumes.Attachment{}, volumes.ErrStaleFenceToken
		}
	}}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Clock: a.wallTime})
	mustOK(t, err)
	set := &sandboxVolumes{manager: manager, bindings: []volumeBinding{{Attachment: lease}}}
	a.shard(id).volumes = map[string]*sandboxVolumes{id: set}
	a.scheduleVolumeRenewal(id, set)
	advance := func(d time.Duration) {
		t.Helper()
		now = now.Add(d)
		setWallTime(a, now)
		a.expiryWheel.Advance(now)
	}
	summary := func() *diagnostics.VolumeRenewal {
		t.Helper()
		q := diagnostics.Query{Kind: "summary"}
		r := a.diagnosticCommand(ctx, command{Operation: "diagnostics", Diagnostic: &q}, nil)
		if r.Diagnostic == nil || !ValidateDiagnosticResult(q, *r.Diagnostic) {
			t.Fatalf("invalid diagnostics: %+v", r)
		}
		data, err := json.Marshal(r.Diagnostic)
		mustOK(t, err)
		if strings.Contains(string(data), "credential-canary") {
			t.Fatal("raw catalog error escaped into diagnostics")
		}
		return r.Diagnostic.VolumeRenewal
	}

	advance(volumes.MaxLeaseTTL / 2)
	status := summary()
	if attempts != 1 || status == nil || !status.FenceRisk || status.ConsecutiveFailures != 1 || status.LastErrorCode != "catalog_transient" || !status.LastFailureAt.Equal(now) {
		t.Fatalf("first failure not visible immediately: attempts=%d status=%+v", attempts, status)
	}
	if unlock, ok := a.sandboxLocks.TryLock(id); !ok {
		t.Fatal("sandbox lock held during renewal backoff")
	} else {
		unlock()
	}
	advance(volumeRenewalRetryBase - time.Millisecond)
	if attempts != 1 {
		t.Fatal("renewal ignored backoff")
	}
	advance(time.Millisecond)
	advance(2 * volumeRenewalRetryBase)
	status = summary()
	if attempts != 3 || status.ConsecutiveFailures != 3 || !status.FenceRisk {
		t.Fatalf("bounded retry burst not visible: attempts=%d status=%+v", attempts, status)
	}
	advance(4 * volumeRenewalRetryBase)
	if attempts != 3 {
		t.Fatal("renewal retried beyond the bounded burst")
	}
	advance(volumeRenewalRecheck - 4*volumeRenewalRetryBase)
	status = summary()
	if attempts != 4 || status.FenceRisk || status.ConsecutiveFailures != 0 || status.LastErrorCode != "catalog_transient" || !status.LastSuccessAt.Equal(now) || !set.bindings[0].LeaseExpiresAt.Equal(now.Add(volumes.MaxLeaseTTL)) {
		t.Fatalf("successful renewal did not clear the risk and preserve failure history: attempts=%d status=%+v lease=%+v", attempts, status, set.bindings[0].Attachment)
	}
	now = now.Add(volumes.MaxLeaseTTL / 2)
	setWallTime(a, now)
	unlock := a.sandboxLocks.Lock(id)
	nodeFenced, triggers := a.renew(ctx, id, set, false)
	a.scheduleVolumeRenewal(id, set)
	unlock()
	status = summary()
	if nodeFenced || len(triggers) != 1 || attempts != 5 || !status.FenceRisk || status.LastErrorCode != "lease_authority_lost" || a.expiryWheel.Len() != 0 {
		t.Fatalf("fenced lease silently retried or disappeared: attempts=%d status=%+v", attempts, status)
	}
	set.bindings = nil
	a.scheduleVolumeRenewal(id, set)
	if summary() != nil {
		t.Fatal("detached sandbox still contributes renewal risk")
	}
}

func TestVolumeRenewalCancellationDoesNotRetryOrReportShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	now := time.Now().UTC().Truncate(time.Millisecond)
	a := renewalTestAgent(ctx, now)
	setWallTime(a, now)
	lease := volumes.Attachment{VolumeID: "work", SandboxID: "box", FenceToken: 1, State: volumes.AttachmentStateAttached, LeaseExpiresAt: now.Add(volumes.MaxLeaseTTL / 2)}
	catalog := scriptedVolumeRenewal{attempt: func(attempt context.Context, _ uint64, _, _ time.Time) (volumes.Attachment, error) {
		cancel()
		<-attempt.Done()
		return volumes.Attachment{}, attempt.Err()
	}}
	m, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Clock: a.wallTime})
	mustOK(t, err)
	set := &sandboxVolumes{manager: m, bindings: []volumeBinding{{Attachment: lease}}}
	a.shard(lease.SandboxID).volumes = map[string]*sandboxVolumes{lease.SandboxID: set}
	a.scheduleVolumeRenewal(lease.SandboxID, set)
	a.expiryWheel.Advance(now)
	if !errors.Is(ctx.Err(), context.Canceled) || a.expiryWheel.Len() != 0 || a.volumeRenewals.snapshot(lease.SandboxID) != nil {
		t.Fatal("shutdown was retried or reported as lease risk")
	}
}

func TestVolumeStartupRenewalRetriesOnlyTransientFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		a := renewalTestAgent(ctx, time.Now())
		lease := volumes.Attachment{VolumeID: "work", SandboxID: "box", FenceToken: 1, State: volumes.AttachmentStateAttached, LeaseExpiresAt: time.Now().Add(time.Hour)}
		started := time.Now()
		var attempts []time.Duration
		catalog := scriptedVolumeRenewal{attempt: func(_ context.Context, _ uint64, _, _ time.Time) (volumes.Attachment, error) {
			attempts = append(attempts, time.Since(started))
			if len(attempts) == 1 {
				return volumes.Attachment{}, &pgconn.PgError{Code: "57P03"}
			}
			return volumes.Attachment{}, &pgconn.PgError{Code: "28P01", Message: "credential-canary"}
		}}
		m, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Clock: a.wallTime})
		mustOK(t, err)
		set := &sandboxVolumes{manager: m, bindings: []volumeBinding{{Attachment: lease}}}
		err = a.renewRecoveredVolumes(ctx, lease.SandboxID, set)
		if err == nil || err.Error() != "renewal_failed" || len(attempts) != 2 || attempts[0] != 0 ||
			attempts[1] < volumeRenewalRetryBase*4/5 || attempts[1] > volumeRenewalRetryBase*6/5 {
			t.Fatalf("startup failed to conservatively classify catalog errors: %v after %v", err, attempts)
		}
	})
}

func TestStartupVolumeCatalogRecoversAfterRollout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		a := renewalTestAgent(ctx, time.Now())
		start := time.Now()
		attempts := 0
		err := a.retryStartupVolumeCatalog(ctx, func(attempt context.Context) error {
			deadline, ok := attempt.Deadline()
			if !ok || deadline.Sub(time.Now()) != volumeRenewalAttemptTimeout {
				t.Fatalf("unbounded startup catalog RPC: deadline=%v OK=%t", deadline, ok)
			}
			attempts++
			if time.Since(start) < 1500*time.Millisecond {
				return &controllerVolumeRPCError{StatusCode: http.StatusBadGateway, Transient: true}
			}
			return nil
		})
		if err != nil || attempts < 4 || time.Since(start) < 1500*time.Millisecond || time.Since(start) > 3500*time.Millisecond {
			t.Fatalf("startup did not outlast a transient rollout: attempts=%d elapsed=%s error=%v", attempts, time.Since(start), err)
		}
	})
}

func TestStartupVolumeCatalogStopsAtBudgetOrAuthorityLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		a := renewalTestAgent(ctx, time.Now())
		a.volumeRecoveryBudget = 6 * time.Second
		start := time.Now()
		var calls int
		err := a.retryStartupVolumeCatalog(ctx, func(attempt context.Context) error {
			calls++
			<-attempt.Done()
			return attempt.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 2 || time.Since(start) != a.volumeRecoveryBudget {
			t.Fatalf("retry exceeded the startup budget: elapsed=%v attempts=%d error=%v", time.Since(start), calls, err)
		}
		calls = 0
		err = a.retryStartupVolumeCatalog(ctx, func(context.Context) error {
			calls++
			return volumes.ErrAttachmentNotFound
		})
		if !errors.Is(err, volumes.ErrAttachmentNotFound) || calls != 1 {
			t.Fatalf("startup retried lost authority: attempts=%d error=%v", calls, err)
		}
	})
}
