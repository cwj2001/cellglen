package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
)

func TestCheckpointGCConfig(t *testing.T) {
	cfg, _ := reloadConfig(t, nil)
	cfg.CheckpointGC = &CheckpointGCConfig{}
	if _, err := NormalizeConfigFields(cfg); err != nil {
		t.Fatalf("disabled checkpoint GC required a store: %v", err)
	}
	cfg.CheckpointGC = &CheckpointGCConfig{Enabled: true}
	if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "checkpointStore") {
		t.Fatalf("enabled GC without a checkpoint store: %v", err)
	}
	cfg.CheckpointStore = &checkpointstore.Config{}
	got, err := NormalizeConfigFields(cfg)
	want := CheckpointGCConfig{Enabled: true, Interval: time.Hour, GracePeriod: 24 * time.Hour, LeaseDuration: 5 * time.Minute, Concurrency: 16}
	if err != nil || *got.CheckpointGC != want {
		t.Fatalf("wrong checkpoint GC defaults: %+v (%v)", got.CheckpointGC, err)
	}
	zeroLease, err := DecodeConfig([]byte(`{"checkpointGC":{"enabled":true,"leaseDuration":"0s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.CheckpointGC = zeroLease.CheckpointGC
	got, err = NormalizeConfigFields(cfg)
	if err != nil || *got.CheckpointGC != want {
		t.Fatalf("zero checkpoint GC lease duration did not use defaults: %+v (%v)", got.CheckpointGC, err)
	}
	for _, tc := range []struct {
		field, value string
	}{
		{"interval", `"299s"`}, {"gracePeriod", `"1h"`}, {"gracePeriod", `7199999999999`}, {"leaseDuration", `"-1s"`},
		{"leaseDuration", `14999999999`}, {"leaseDuration", `"5h"`}, {"concurrency", `-1`}, {"concurrency", `65`},
	} {
		decoded, err := DecodeConfig([]byte(`{"checkpointGC":{"enabled":true,"` + tc.field + `":` + tc.value + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		cfg.CheckpointGC = decoded.CheckpointGC
		if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "checkpointGC."+tc.field) {
			t.Errorf("invalid %s=%s: %v", tc.field, tc.value, err)
		}
	}
	for _, bad := range []string{
		`{"unknown":1}`, `{"interval":null}`, `{"concurrency":1,"concurrency":2}`, `{"leaseDuration":"soon"}`,
	} {
		if _, err = DecodeConfig([]byte(`{"checkpointGC":` + bad + `}`)); err == nil {
			t.Errorf("accepted invalid checkpoint GC configuration %s", bad)
		}
	}
	decoded, err := DecodeConfig([]byte(`{"checkpointGC":{"enabled":true,"interval":300000000000,"gracePeriod":"2h","leaseDuration":"24m","concurrency":64}}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.CheckpointGC = decoded.CheckpointGC
	got, err = NormalizeConfigFields(cfg)
	want = CheckpointGCConfig{Enabled: true, Interval: 5 * time.Minute, GracePeriod: 2 * time.Hour, LeaseDuration: 24 * time.Minute, Concurrency: 64}
	if err != nil || *got.CheckpointGC != want {
		t.Fatalf("valid boundary configuration rejected: %+v (%v)", got.CheckpointGC, err)
	}
	cfg.CheckpointGC.LeaseDuration = 15 * time.Second
	got, err = NormalizeConfigFields(cfg)
	if err != nil || got.CheckpointGC.LeaseDuration != 15*time.Second {
		t.Fatalf("minimum checkpoint GC lease duration rejected: %+v (%v)", got.CheckpointGC, err)
	}
}

func TestScheduledCheckpointGCPostgresHA(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var objectMu sync.Mutex
	objects := make(map[string][]byte)
	var runs atomic.Int32
	blocked, canceled := make(chan struct{}), make(chan struct{})
	failoverSwept := make(chan struct{}, 1)
	var orphanPath string
	s3 := checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Query().Get("prefix"), "/manifests/") {
			switch runs.Add(1) {
			case 2:
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>fixture mark failure</Message></Error>`))
				return
			case 4:
				close(blocked)
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-ctx.Done():
				}
				return
			}
		}
		objectMu.Lock()
		defer objectMu.Unlock()
		checkpointtest.ServeObjects(w, r, objects)
		if r.Method == http.MethodDelete && r.URL.Path == orphanPath {
			failoverSwept <- struct{}{}
		}
	}))
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.CheckpointStore = &s3
		cfg.CheckpointGC = &CheckpointGCConfig{Enabled: true}
	})
	a := f.app
	b, err := New(t.Context(), privatePublicationConfig(t, a.cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })

	// Tick the same production loop against a controlled PostgreSQL clock.
	// Short delays keep the timer assertions fast without relaxing config
	// validation or bypassing either the PG or S3 wire-protocol leases.
	cfg := *a.cfg.CheckpointGC
	cfg.Interval, cfg.LeaseDuration = 100*time.Millisecond, 900*time.Millisecond
	var stamp atomic.Int64
	stamp.Store(time.Now().Truncate(time.Microsecond).UnixNano())
	now := func() time.Time { return time.Unix(0, stamp.Load()).UTC() }
	open := func(s *Server) *PostgresFailoverLeaseStore {
		t.Helper()
		leases, err := NewPostgresFailoverLeaseStore(ctx, s.policy.db.PostgresDB(), s.cfg.PostgresSchema, now, s.policy.db.DefaultStatementTimeoutInjected())
		if err != nil {
			t.Fatal(err)
		}
		return leases
	}
	leader, follower := open(a), open(b)
	activeExpiry := func(s *PostgresFailoverLeaseStore) (time.Time, error) {
		var expiry time.Time
		err := s.db.QueryRowContext(ctx, "SELECT expires_at FROM "+s.table+" WHERE sandbox_id = $1", checkpointGCLeaseID).Scan(&expiry)
		return expiry, err
	}
	if report, ran, err := a.runCheckpointGCTick(ctx, cfg, leader); err != nil || !ran || report.ScannedAt.IsZero() {
		t.Fatalf("leader did not complete GC: ran=%v report=%+v err=%v", ran, report, err)
	}
	if _, err = activeExpiry(follower); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("successful GC left its active PG lease: %v", err)
	}
	if _, ran, err := b.runCheckpointGCTick(ctx, cfg, follower); err != nil || ran || runs.Load() != 1 {
		t.Fatalf("staggered replica repeated completed GC in the same interval: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}

	stamp.Add(int64(cfg.Interval))
	if _, ran, err := a.runCheckpointGCTick(ctx, cfg, leader); !ran || !errors.Is(err, checkpointstore.ErrUnavailable) || runs.Load() != 2 {
		t.Fatalf("leader did not reach its injected GC failure: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}
	if report, ran, err := b.runCheckpointGCTick(ctx, cfg, follower); err != nil || !ran || report.ScannedAt.IsZero() || runs.Load() != 3 {
		t.Fatalf("failed GC suppressed the immediate follower: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}

	stamp.Add(int64(cfg.Interval))
	leaderResult := make(chan error, 1)
	a.background.Go(func() {
		_, _, err := a.runCheckpointGCTick(a.wakeBaseCtx, cfg, leader)
		leaderResult <- err
	})
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("leader did not reach its blocked GC sweep")
	}
	if _, ran, err := b.runCheckpointGCTick(ctx, cfg, follower); err != nil || ran || runs.Load() != 4 {
		t.Fatalf("replicas were not serialized during a run: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}

	// Move the test clock enough to distinguish a renewed lease, but keep
	// both the canceled leader and its immediate follower in one interval.
	stamp.Add(int64(cfg.Interval / 2))
	wantExpiry := now().Add(cfg.LeaseDuration)
	renewPoll := time.NewTicker(10 * time.Millisecond)
	defer renewPoll.Stop()
	for {
		expiry, err := activeExpiry(follower)
		if err != nil {
			t.Fatal(err)
		}
		if expiry.Equal(wantExpiry) {
			break
		}
		select {
		case <-renewPoll.C:
		case <-ctx.Done():
			t.Fatalf("active PG lease did not renew during GC: expiry=%v want=%v", expiry, wantExpiry)
		}
	}

	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-leaderResult:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("closing leader did not cancel the GC in flight: %v", err)
		}
	default:
		t.Fatal("Close did not join the scheduled GC and its renewer")
	}
	select {
	case <-canceled:
	case <-ctx.Done():
		t.Fatal("closing leader did not cancel the blocked S3 request")
	}
	if _, err := activeExpiry(follower); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("closing leader did not release its renewed active lease: %v", err)
	}
	if report, ran, err := b.runCheckpointGCTick(ctx, cfg, follower); err != nil || !ran || report.ScannedAt.IsZero() || runs.Load() != 5 {
		t.Fatalf("canceled GC suppressed the immediate follower: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}

	stamp.Add(int64(cfg.Interval))
	orphan := s3.Prefix + "/v1/archives/" + strings.Repeat("a", 64)
	objectMu.Lock()
	objects[orphan] = []byte("old unreferenced checkpoint data")
	orphanPath = "/" + s3.Bucket + "/" + orphan
	objectMu.Unlock()
	b.background.Go(func() { b.runScheduledCheckpointGC(b.wakeBaseCtx, cfg, follower) })
	select {
	case <-failoverSwept:
	case <-ctx.Done():
		t.Fatal("surviving replica did not automatically sweep after leader shutdown")
	}
	if got := runs.Load(); got != 6 {
		t.Fatalf("checkpoint GC issued %d manifest listing requests; want 6", got)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestScheduledCheckpointGCLostActiveLeaseDoesNotSuppressFollower(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()

	const ttl = 30 * time.Second
	var stamp atomic.Int64
	stamp.Store(time.Now().Truncate(time.Microsecond).UnixNano())
	now := func() time.Time { return time.Unix(0, stamp.Load()).UTC() }
	var runs atomic.Int32
	var mu sync.Mutex
	objects := make(map[string][]byte)
	s3 := checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Query().Get("prefix"), "/manifests/") && runs.Add(1) == 1 {
			// Expire the active lease in PostgreSQL without interrupting
			// the successful S3 sweep or waiting for the renewal timer.
			stamp.Add(int64(ttl))
		}
		mu.Lock()
		defer mu.Unlock()
		checkpointtest.ServeObjects(w, r, objects)
	}))
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.CheckpointStore = &s3
		cfg.CheckpointGC = &CheckpointGCConfig{Enabled: true}
	})
	a := f.app
	b, err := New(ctx, privatePublicationConfig(t, a.cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	open := func(s *Server, clock func() time.Time) *PostgresFailoverLeaseStore {
		t.Helper()
		leases, err := NewPostgresFailoverLeaseStore(ctx, s.policy.db.PostgresDB(), s.cfg.PostgresSchema, clock, s.policy.db.DefaultStatementTimeoutInjected())
		if err != nil {
			t.Fatal(err)
		}
		return leases
	}
	leader, follower := open(a, now), open(b, nil)
	cfg := *a.cfg.CheckpointGC
	cfg.Interval, cfg.LeaseDuration = time.Minute, ttl
	if _, ran, err := a.runCheckpointGCTick(ctx, cfg, leader); !ran || !errors.Is(err, ErrRelocationLeaseHeld) {
		t.Fatalf("GC with an expired active lease appeared successful: ran=%v err=%v", ran, err)
	}
	if report, ran, err := b.runCheckpointGCTick(ctx, cfg, follower); err != nil || !ran || report.ScannedAt.IsZero() || runs.Load() != 2 {
		t.Fatalf("GC with a lost active lease suppressed its follower: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}
	if _, ran, err := b.runCheckpointGCTick(ctx, cfg, follower); err != nil || ran || runs.Load() != 2 {
		t.Fatalf("a successful GC did not suppress the next tick using the PostgreSQL clock: ran=%v requests=%d err=%v", ran, runs.Load(), err)
	}
}
