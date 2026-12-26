package server

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/configjson"
)

const (
	checkpointGCLeaseID    = "__checkpoint_gc__"
	checkpointGCIntervalID = "__checkpoint_gc_interval__"
	checkpointGCSourceID   = "__cluster__"
)

type CheckpointGCConfig struct {
	Enabled       bool          `json:"enabled"`
	Interval      time.Duration `json:"interval,omitempty"`
	GracePeriod   time.Duration `json:"gracePeriod,omitempty"`
	LeaseDuration time.Duration `json:"leaseDuration,omitempty"`
	Concurrency   int           `json:"concurrency,omitempty"`
}

func (c *CheckpointGCConfig) UnmarshalJSON(data []byte) error {
	next := *c
	if err := configjson.DecodeFields(data, map[string]any{
		"enabled": &next.Enabled, "interval": &next.Interval, "gracePeriod": &next.GracePeriod,
		"leaseDuration": &next.LeaseDuration, "concurrency": &next.Concurrency,
	}); err != nil {
		return err
	}
	*c = next
	return nil
}

func normalizeCheckpointGC(c *CheckpointGCConfig, hasStore bool) (*CheckpointGCConfig, error) {
	if c == nil {
		return nil, nil
	}
	if c.Enabled && !hasStore {
		return nil, errors.New("checkpointGC requires a checkpointStore when enabled")
	}
	cfg := *c
	cfg.Interval = cmp.Or(cfg.Interval, time.Hour)
	cfg.GracePeriod = cmp.Or(cfg.GracePeriod, checkpointstore.DefaultGCGracePeriod)
	cfg.LeaseDuration = cmp.Or(cfg.LeaseDuration, checkpointstore.DefaultGCLeaseDuration)
	cfg.Concurrency = cmp.Or(cfg.Concurrency, checkpointstore.DefaultGCConcurrency)
	switch {
	case cfg.Interval < 5*time.Minute:
		return nil, errors.New("checkpointGC.interval must be at least 5m")
	case cfg.GracePeriod <= time.Hour:
		return nil, errors.New("checkpointGC.gracePeriod must be greater than 1h")
	case cfg.LeaseDuration < 0 || cfg.LeaseDuration > cfg.GracePeriod/5:
		return nil, errors.New("checkpointGC.leaseDuration must be positive and at most gracePeriod/5")
	case cfg.Concurrency < 1 || cfg.Concurrency > checkpointstore.MaxGCConcurrency:
		return nil, fmt.Errorf("checkpointGC.concurrency must be between 1 and %d", checkpointstore.MaxGCConcurrency)
	}
	return &cfg, nil
}

func (s *Server) startCheckpointGC(ctx context.Context, sharedPG *sql.DB) error {
	if s.cfg.CheckpointGC == nil || !s.cfg.CheckpointGC.Enabled {
		return nil
	}
	var leases *PostgresFailoverLeaseStore
	if s.cfg.PostgresDSNFile != "" {
		if sharedPG == nil {
			return errors.New("checkpoint GC requires the shared PostgreSQL pool")
		}
		leases, _ = s.failoverLeases.(*PostgresFailoverLeaseStore)
		if leases == nil || leases.db != sharedPG {
			var err error
			leases, err = NewPostgresFailoverLeaseStore(ctx, sharedPG, s.cfg.PostgresSchema, nil)
			if err != nil {
				return fmt.Errorf("initialize checkpoint GC leases: %w", err)
			}
		}
	}
	cfg := *s.cfg.CheckpointGC
	s.background.Go(func() { s.runScheduledCheckpointGC(ctx, cfg, leases) })
	return nil
}

func checkpointGCJitter(interval time.Duration) time.Duration {
	spread := min(interval/10, time.Duration(math.MaxInt64)-interval)
	return interval - spread + time.Duration(rand.Int64N(int64(2*spread+1)))
}

func (s *Server) runScheduledCheckpointGC(ctx context.Context, cfg CheckpointGCConfig, leases *PostgresFailoverLeaseStore) {
	timer := time.NewTimer(checkpointGCJitter(cfg.Interval))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		report, ran, err := s.runCheckpointGCTick(ctx, cfg, leases)
		if ctx.Err() != nil {
			return
		}
		if ran {
			slog.InfoContext(ctx, "scheduled checkpoint GC finished",
				"deletedManifests", report.DeletedManifests, "reclaimedBytes", report.ReclaimedBytes,
				"skippedCorruptObjects", report.SkippedCorruptObjects, "blobSweepSkipped", report.BlobSweepSkipped,
				"leaseRenewals", report.LeaseRenewals, "error", err)
		} else if err != nil {
			slog.WarnContext(ctx, "scheduled checkpoint GC could not start", "error", err)
		}
		delay := cfg.Interval
		if !ran && err == nil {
			// The other replica may have run at the far end of its jitter
			// window. Retry eligibility instead of missing the next interval.
			delay = max(time.Millisecond, min(cfg.Interval/10, cfg.LeaseDuration))
		}
		timer.Reset(checkpointGCJitter(delay))
	}
}

func (s *Server) runCheckpointGCTick(ctx context.Context, cfg CheckpointGCConfig, leases *PostgresFailoverLeaseStore) (report checkpointstore.GCReport, ran bool, err error) {
	if leases != nil {
		controllerID := cmp.Or(s.cfg.ControllerIdentity, "local")
		started := time.Now()
		acquireCtx, cancelAcquire := context.WithTimeout(ctx, min(5*time.Second, cfg.LeaseDuration/2))
		active, acquired, acquireErr := leases.TryAcquireRelocationLease(acquireCtx, checkpointGCLeaseID, checkpointGCSourceID, controllerID, cfg.LeaseDuration)
		cancelAcquire()
		if acquireErr != nil || !acquired {
			return report, false, acquireErr
		}
		defer releaseCheckpointGCLease(ctx, leases, active)

		runCtx, stop := context.WithCancel(ctx)
		renewed := make(chan error, 1)
		go func() {
			renewErr := leases.renewCheckpointGC(runCtx, active, cfg.LeaseDuration, started.Add(cfg.LeaseDuration))
			if renewErr != nil {
				stop()
			}
			renewed <- renewErr
		}()
		defer func() {
			stop()
			if renewErr := <-renewed; renewErr != nil {
				err = errors.Join(err, renewErr)
			}
		}()

		// Release the active lease when the work ends, but retain a second
		// lease for the whole interval. Otherwise staggered timers on healthy
		// replicas could each run GC after a quick predecessor released it.
		claimCtx, cancelClaim := context.WithTimeout(runCtx, min(5*time.Second, cfg.LeaseDuration/2))
		interval, eligible, claimErr := leases.TryAcquireRelocationLease(claimCtx, checkpointGCIntervalID, checkpointGCSourceID, controllerID, cfg.Interval)
		cancelClaim()
		if claimErr != nil || !eligible {
			return report, false, claimErr
		}
		if err := runCtx.Err(); err != nil {
			releaseCheckpointGCLease(ctx, leases, interval)
			return report, false, err
		}
		ctx = runCtx
	}
	report, err = s.checkpoints.RunGC(ctx, checkpointstore.GCOptions{
		GracePeriod: cfg.GracePeriod, LeaseDuration: cfg.LeaseDuration, Concurrency: cfg.Concurrency,
	})
	return report, true, err
}

func releaseCheckpointGCLease(ctx context.Context, leases *PostgresFailoverLeaseStore, lease RelocationLease) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := leases.ReleaseRelocationLease(ctx, lease); err != nil && !errors.Is(err, ErrRelocationLeaseHeld) {
		slog.WarnContext(ctx, "scheduled checkpoint GC lease release failed", "error", err)
	}
}

func (s *PostgresFailoverLeaseStore) renewCheckpointGC(ctx context.Context, lease RelocationLease, ttl time.Duration, deadline time.Time) error {
	interval := min(ttl/3, 30*time.Second)
	timer := time.NewTimer(min(interval, time.Until(deadline)))
	defer timer.Stop()
	clock, expires := "clock_timestamp()", "clock_timestamp() + ($5 * interval '1 microsecond')"
	if s.Now != nil {
		clock, expires = "$5", "$6"
	}
	query := `UPDATE ` + s.table + ` SET expires_at = ` + expires + `
		WHERE sandbox_id = $1 AND source_node_id = $2 AND controller_id = $3 AND token = $4 AND expires_at > ` + clock
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		started := time.Now()
		if !started.Before(deadline) {
			return ErrRelocationLeaseHeld
		}
		queryCtx, cancel := context.WithDeadline(ctx, deadline)
		var result sql.Result
		var err error
		if s.Now == nil {
			result, err = s.db.ExecContext(queryCtx, query, lease.SandboxID, lease.SourceNodeID, lease.ControllerID, lease.Token, ttl.Microseconds())
		} else {
			stamp := s.Now().UTC()
			result, err = s.db.ExecContext(queryCtx, query, lease.SandboxID, lease.SourceNodeID, lease.ControllerID, lease.Token, stamp, stamp.Add(ttl))
		}
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			var affected int64
			affected, err = result.RowsAffected()
			if err == nil {
				if affected != 1 {
					return ErrRelocationLeaseHeld
				}
				deadline = started.Add(ttl)
			}
		}
		if err != nil {
			slog.WarnContext(ctx, "scheduled checkpoint GC lease renewal failed", "error", err)
		}
		timer.Reset(min(interval, time.Until(deadline)))
	}
}
