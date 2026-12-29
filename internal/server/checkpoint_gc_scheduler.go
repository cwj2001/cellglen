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
	case cfg.GracePeriod < checkpointstore.MinGCGracePeriod:
		return nil, fmt.Errorf("checkpointGC.gracePeriod must be at least %s", checkpointstore.MinGCGracePeriod)
	case cfg.LeaseDuration < 15*time.Second || cfg.LeaseDuration > cfg.GracePeriod/5:
		return nil, errors.New("checkpointGC.leaseDuration must be at least 15s and at most gracePeriod/5")
	case cfg.Concurrency < 1 || cfg.Concurrency > checkpointstore.MaxGCConcurrency:
		return nil, fmt.Errorf("checkpointGC.concurrency must be between 1 and %d", checkpointstore.MaxGCConcurrency)
	}
	return &cfg, nil
}

func (s *Server) startCheckpointGC(ctx context.Context) error {
	if s.cfg.CheckpointGC == nil || !s.cfg.CheckpointGC.Enabled {
		return nil
	}
	var leases *PostgresFailoverLeaseStore
	if s.cfg.PostgresDSNFile != "" {
		sharedPG := s.policy.db.PostgresDB()
		if sharedPG == nil {
			return errors.New("checkpoint GC requires the shared PostgreSQL pool")
		}
		leases, _ = s.failoverLeases.(*PostgresFailoverLeaseStore)
		if leases == nil || leases.db != sharedPG {
			var err error
			leases, err = NewPostgresFailoverLeaseStore(ctx, sharedPG, s.cfg.PostgresSchema, nil, s.policy.db.DefaultStatementTimeoutInjected())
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

func (s *Server) runCheckpointGCTick(ctx context.Context, cfg CheckpointGCConfig, leases *PostgresFailoverLeaseStore) (checkpointstore.GCReport, bool, error) {
	opts := checkpointstore.GCOptions{
		GracePeriod: cfg.GracePeriod, LeaseDuration: cfg.LeaseDuration, Concurrency: cfg.Concurrency,
	}
	if leases == nil {
		report, err := s.checkpoints.RunGC(ctx, opts)
		return report, true, err
	}

	var report checkpointstore.GCReport
	controllerID := cmp.Or(s.cfg.ControllerIdentity, "local")
	started := time.Now()
	timeout := min(5*time.Second, cfg.LeaseDuration/2)
	acquireCtx, cancelAcquire := context.WithTimeout(ctx, timeout)
	active, acquired, err := leases.TryAcquireRelocationLease(acquireCtx, checkpointGCLeaseID, checkpointGCSourceID, controllerID, cfg.LeaseDuration)
	cancelAcquire()
	if err != nil || !acquired {
		return report, false, err
	}
	defer releaseCheckpointGCLease(ctx, leases, active)

	checkCtx, cancelCheck := context.WithTimeout(ctx, timeout)
	unexpired, err := leases.checkpointGCIntervalUnexpired(checkCtx)
	cancelCheck()
	if err != nil || unexpired {
		return report, false, err
	}
	if err := ctx.Err(); err != nil {
		return report, false, err
	}

	runCtx, stop := context.WithCancel(ctx)
	renewed := make(chan error, 1)
	go func() {
		renewErr := leases.renewCheckpointGC(runCtx, active, cfg.LeaseDuration, started.Add(cfg.LeaseDuration))
		if renewErr != nil {
			stop()
		}
		renewed <- renewErr
	}()

	report, err = s.checkpoints.RunGC(runCtx, opts)
	stop()
	if renewErr := <-renewed; renewErr != nil {
		err = errors.Join(err, renewErr)
	}
	if err != nil {
		return report, true, err
	}

	// Suppress staggered replicas only after a completed sweep. A failed
	// or canceled sweep leaves the follower eligible as soon as we release.
	recordCtx, cancelRecord := context.WithTimeout(ctx, timeout)
	defer cancelRecord()
	err = leases.recordCheckpointGCInterval(recordCtx, active, max(time.Millisecond, cfg.Interval-time.Since(started)))
	return report, true, err
}

func (s *PostgresFailoverLeaseStore) checkpointGCIntervalUnexpired(ctx context.Context) (bool, error) {
	var stamp any
	if s.Now != nil {
		stamp = s.Now().UTC()
	}
	var unexpired bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+s.table+`
		WHERE sandbox_id = $1 AND expires_at > COALESCE($2::timestamptz, clock_timestamp()))`,
		checkpointGCIntervalID, stamp).Scan(&unexpired)
	return unexpired, err
}

func (s *PostgresFailoverLeaseStore) recordCheckpointGCInterval(ctx context.Context, lease RelocationLease, ttl time.Duration) error {
	var stamp any
	if s.Now != nil {
		stamp = s.Now().UTC()
	}
	// Renewals are joined, but the active lease could still have expired or
	// changed hands. Lock and validate it in the statement that writes the
	// interval lease, evaluating the database clock after taking the lock.
	result, err := s.db.ExecContext(ctx, `WITH active AS MATERIALIZED (
		SELECT source_node_id, controller_id, token, expires_at FROM `+s.table+`
		WHERE sandbox_id = $2 AND token = $3 FOR UPDATE
	), stamped AS MATERIALIZED (
		SELECT *, COALESCE($4::timestamptz, clock_timestamp()) AS stamp FROM active
	)
	INSERT INTO `+s.table+` AS marker (sandbox_id, source_node_id, controller_id, token, acquired_at, expires_at)
	SELECT $1, source_node_id, controller_id, token, stamp, stamp + ($5 * interval '1 microsecond')
	FROM stamped WHERE expires_at > stamp
	ON CONFLICT (sandbox_id) DO UPDATE SET
		source_node_id = EXCLUDED.source_node_id, controller_id = EXCLUDED.controller_id,
		token = EXCLUDED.token, acquired_at = EXCLUDED.acquired_at, expires_at = EXCLUDED.expires_at
	WHERE marker.expires_at <= EXCLUDED.acquired_at`,
		checkpointGCIntervalID, lease.SandboxID, lease.Token, stamp, ttl.Microseconds())
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrRelocationLeaseHeld
	}
	return err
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
