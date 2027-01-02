package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/store/pgmigration"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestBeginMigrationTxBoundsLockWait(t *testing.T) {
	for _, tc := range []struct {
		name       string
		serverMS   int64
		callerTime time.Duration
		wantMS     int64
	}{
		{name: "disabled_server_timeout", wantMS: 25000},
		{name: "looser_server_timeout", serverMS: 60000, wantMS: 25000},
		{name: "stricter_server_timeout", serverMS: 250, wantMS: 250},
		{name: "shorter_caller_deadline", callerTime: 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &migrationTestConn{serverMS: tc.serverMS}
			db := openMigrationTestDB(t, conn)
			ctx := t.Context()
			if tc.callerTime > 0 {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, tc.callerTime)
				defer stop()
			}
			before := time.Now()
			txCtx, cancel, tx, err := BeginMigrationTx(ctx, db, "schema-lock", false)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			defer tx.Rollback()
			deadline, ok := txCtx.Deadline()
			if !ok || !deadline.Equal(conn.beginDeadline) {
				t.Fatalf("returned context and transaction disagree on deadline: %s vs %s", deadline, conn.beginDeadline)
			}
			if tc.callerTime != 0 {
				callerDeadline, _ := ctx.Deadline()
				if !deadline.Equal(callerDeadline) {
					t.Fatalf("transaction deadline = %s, want caller deadline %s", deadline, callerDeadline)
				}
			} else if deadline.Before(before.Add(35*time.Second)) || deadline.After(time.Now().Add(35*time.Second)) {
				t.Fatalf("transaction deadline = %s, want 35s after start", deadline)
			}
			lockMS, err := strconv.ParseInt(strings.TrimSuffix(conn.lockTimeout, "ms"), 10, 64)
			if err != nil || lockMS <= 0 || time.Duration(lockMS)*time.Millisecond >= deadline.Sub(before) {
				t.Fatalf("lock timeout = %q, want a positive timeout before the transaction deadline", conn.lockTimeout)
			}
			if tc.wantMS != 0 && lockMS != tc.wantMS {
				t.Fatalf("lock timeout = %dms, want %dms", lockMS, tc.wantMS)
			}
		})
	}
}

func TestBeginMigrationTxRechecksDeadlineAfterConfiguringLock(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delays    int
		exhaust   bool
		remaining time.Duration
		wantErr   error
	}{
		{name: "two_slow_roundtrips", delays: 2},
		{name: "expired_during_configuration", delays: 1, exhaust: true, wantErr: context.DeadlineExceeded},
		{name: "no_positive_timeout_fits", delays: 1, exhaust: true, remaining: time.Microsecond, wantErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := &migrationTestConn{serverMS: 7500}
				var configs int
				var locked bool
				conn.setLockTimeout = func(ctx context.Context) error {
					lockWait, err := time.ParseDuration(conn.lockTimeout)
					if err != nil || lockWait <= 0 || lockWait > 7500*time.Millisecond {
						return errors.New("configuration did not preserve a positive server lock limit")
					}
					configs++
					if configs <= tc.delays {
						// Consume enough time that the setting no longer fits
						// when PostgreSQL answers this roundtrip.
						remaining := lockWait
						if tc.exhaust {
							remaining = tc.remaining
						}
						deadline, _ := ctx.Deadline()
						time.Sleep(time.Until(deadline) - remaining)
						if remaining == 0 {
							<-ctx.Done()
						}
					}
					return nil
				}
				conn.lock = func(ctx context.Context) error {
					locked = true
					deadline, _ := ctx.Deadline()
					lockWait, _ := time.ParseDuration(conn.lockTimeout)
					if lockWait >= time.Until(deadline) {
						return errors.New("advisory lock timeout reaches or exceeds the transaction deadline")
					}
					return nil
				}
				db := openMigrationTestDB(t, conn)
				ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
				defer stop()
				_, cancel, tx, err := BeginMigrationTx(ctx, db, "schema-lock", false)
				if err == nil {
					defer cancel()
					defer tx.Rollback()
				}
				if !errors.Is(err, tc.wantErr) || locked != (tc.wantErr == nil) {
					t.Fatalf("migration returned %v, lock attempted: %t; want error %v", err, locked, tc.wantErr)
				}
			})
		})
	}
}

func TestMigrateCancelsDDLAtTransactionDeadline(t *testing.T) {
	old := defaultMigrateTimeout
	defaultMigrateTimeout = 500 * time.Millisecond
	t.Cleanup(func() { defaultMigrateTimeout = old })
	conn := &migrationTestConn{rollback: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var ddlDeadline time.Time
	conn.exec = func(ddlCtx context.Context, query string) error {
		if !strings.HasPrefix(query, "CREATE SCHEMA") {
			return errors.New("unexpected exec: " + query)
		}
		ddlDeadline, _ = ddlCtx.Deadline()
		select {
		case <-ddlCtx.Done():
			return ddlCtx.Err()
		case <-ctx.Done():
			return errors.New("DDL outlived the migration deadline")
		}
	}
	db := openMigrationTestDB(t, conn)
	if err := migrate(ctx, db, "migration_deadline", false); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("DDL did not stop at the migration deadline: error %v, caller %v", err, ctx.Err())
	}
	if ddlDeadline.IsZero() || !ddlDeadline.Equal(conn.beginDeadline) {
		t.Fatalf("DDL deadline = %s, want transaction deadline %s", ddlDeadline, conn.beginDeadline)
	}
	select {
	case <-conn.rollback:
	case <-ctx.Done():
		t.Fatal("timed-out migration did not roll back")
	}
}

func TestInitializePostgresBoundsStartupQueries(t *testing.T) {
	for _, tc := range []struct {
		name         string
		stallBinding bool
		callerTime   time.Duration
		wantElapsed  time.Duration
	}{
		{name: "binding_stalls", stallBinding: true, wantElapsed: 32 * time.Second},
		{name: "recovery_shares_binding_budget", wantElapsed: 32 * time.Second},
		{name: "shorter_caller_deadline", callerTime: 10 * time.Second, wantElapsed: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tc.callerTime > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.callerTime)
					defer cancel()
				}
				stall := func(ctx context.Context) error {
					watchdog := time.NewTimer(40 * time.Second)
					defer watchdog.Stop()
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-watchdog.C:
						return errors.New("post-migration query outlived its startup budget")
					}
				}
				var stalled string
				conn := &migrationTestConn{
					query: func(ctx context.Context, query string) (driver.Rows, error) {
						switch {
						case query == "SELECT version,identity_token FROM schema_version WHERE singleton=1":
							time.Sleep(2 * time.Second) // Migration has its own budget.
							return &migrationTestRow{values: []driver.Value{int64(7), "schema-identity"}}, nil
						case query == "SELECT identity_token FROM schema_version WHERE singleton=1":
							if tc.stallBinding {
								stalled = "binding"
								return nil, stall(ctx)
							}
							time.Sleep(3 * time.Second) // Recovery must use the remaining budget.
							return &migrationTestRow{values: []driver.Value{"schema-identity"}}, nil
						case strings.Contains(query, "FROM pg_catalog.pg_attribute"):
							return &migrationTestRow{values: []driver.Value{int64(4)}}, nil
						case strings.HasSuffix(query, "LIMIT 0"), strings.Contains(query, legacyManagedTemplateSpecs):
							return &migrationTestRow{}, nil
						default:
							return nil, errors.New("unexpected query: " + query)
						}
					},
					exec: func(ctx context.Context, query string) error {
						if strings.HasPrefix(query, "UPDATE managed_templates SET status='error'") {
							stalled = "recovery"
							return stall(ctx)
						}
						return nil
					},
				}
				s := &Store{db: openMigrationTestDB(t, conn)}
				wantStalled := "recovery"
				if tc.stallBinding {
					wantStalled = "binding"
				}
				start := time.Now()
				err := s.initializePostgres(ctx, dir, "startup")
				if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || stalled != wantStalled || elapsed != tc.wantElapsed {
					t.Fatalf("startup stalled in %q for %s, error %v; want %q to time out %s after start", stalled, elapsed, err, wantStalled, tc.wantElapsed)
				}
			})
		})
	}
}

func TestBeginMigrationTxRollsBackOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn := &migrationTestConn{rollback: make(chan struct{}), lock: func(ctx context.Context) error {
		cancel()
		if err := ctx.Err(); err != nil {
			return err
		}
		return errors.New("lock acquisition ignored cancellation")
	}}
	db := openMigrationTestDB(t, conn)
	_, _, _, err := BeginMigrationTx(ctx, db, "schema-lock", false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled migration returned %v, want context.Canceled", err)
	}
	wait, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	select {
	case <-conn.rollback:
	case <-wait.Done():
		t.Fatal("canceled migration did not roll back")
	}
}

func TestMigrationStatementTimeoutUsesRemainingBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &migrationTestConn{lock: func(ctx context.Context) error {
			time.Sleep(8 * time.Second)
			return ctx.Err()
		}}
		db := openMigrationTestDB(t, conn)
		ctx, cancel, tx, err := BeginMigrationTx(t.Context(), db, "schema-lock", true)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		defer tx.Rollback()
		deadline, _ := ctx.Deadline()
		if got, want := conn.statementTimeout, "27000ms"; got != want || time.Until(deadline) != 27*time.Second {
			t.Fatalf("migration statement timeout = %q, want %q (remaining: %s)", got, want, time.Until(deadline))
		}
	})
}

func TestPostgresStatementTimeoutAndMigrationCoexistence(t *testing.T) {
	for _, tc := range []struct {
		name, direct, options string
		want                  int64
		injected              bool
	}{
		{name: "default", want: 30000, injected: true},
		{name: "direct", direct: "45s", want: 45000},
		{name: "options", options: "--statement-timeout=6s", want: 6000},
		{name: "explicit zero", direct: "0", want: 0},
		{name: "options zero", options: "-c statement_timeout=0", want: 0},
		{name: "stricter", direct: "2s", want: 2000},
		{name: "explicit 30s", direct: "30000", want: 30000},
		{name: "options 30s", options: "-cstatement_timeout=30000", want: 30000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := importConfig(t)
			raw, err := os.ReadFile(cfg.DSNFile)
			if err != nil {
				t.Fatal("cannot read test PostgreSQL DSN")
			}
			base, query, _ := strings.Cut(strings.TrimSpace(string(raw)), "?")
			q, err := url.ParseQuery(query)
			if err != nil {
				t.Fatal("invalid test PostgreSQL DSN options")
			}
			for key := range q {
				if strings.EqualFold(key, "statement_timeout") {
					q.Del(key)
				}
			}
			q.Del("options")
			if tc.direct != "" {
				q.Set("statement_timeout", tc.direct)
			}
			if tc.options != "" {
				q.Set("options", tc.options)
			}
			cfg.DSNFile = testDSNFile(t, base+"?"+q.Encode())
			s, err := Open(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.DefaultStatementTimeoutInjected() != tc.injected {
				t.Fatal("controller store lost statement timeout provenance")
			}
			db := s.PostgresDB()
			db.SetMaxOpenConns(1) // Reuse the session after transaction commit.
			catalog, err := volumes.NewPostgresStore(t.Context(), db, s.DefaultStatementTimeoutInjected())
			if err != nil {
				t.Fatal(err)
			}
			defer catalog.Close()

			const readTimeout = `SELECT setting FROM pg_catalog.pg_settings WHERE name = 'statement_timeout'`
			readRuntime := func() {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				var got int64
				if err := db.QueryRowContext(ctx, readTimeout).Scan(&got); err != nil || got != tc.want {
					t.Fatalf("runtime statement timeout = %dms, want %dms (error: %v)", got, tc.want, err)
				}
			}
			readRuntime()
			start := time.Now()
			ctx, cancel, tx, err := pgmigration.BeginMigrationTx(t.Context(), db, "cellglen-test:"+cfg.Schema,
				pgmigration.DefaultTimeout, pgmigration.DefaultLockTimeout, s.DefaultStatementTimeoutInjected())
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			defer tx.Rollback()
			deadline, _ := ctx.Deadline()
			if deadline.Before(start.Add(35*time.Second)) || deadline.After(time.Now().Add(35*time.Second)) {
				t.Fatalf("migration deadline = %s after start, want 35s", deadline.Sub(start))
			}
			var got int64
			if err := tx.QueryRowContext(ctx, readTimeout).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if tc.injected {
				if got <= tc.want || got > 35000 {
					t.Fatalf("migration did not get the remainder of its 35s budget: %dms", got)
				}
			} else if got != tc.want {
				t.Fatalf("migration overrode operator statement timeout %dms with %dms", tc.want, got)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			readRuntime()
		})
	}
}

func TestBeginMigrationTxPostgres(t *testing.T) {
	cfg := importConfig(t)
	pgCfg, defaultStatementTimeoutInjected, err := ReadPostgresConfigForMigration(cfg.DSNFile, PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	pgCfg.RuntimeParams["lock_timeout"] = "0"
	db := stdlib.OpenDB(*pgCfg)
	defer db.Close()
	db.SetMaxOpenConns(2)
	old := defaultMigrateLockTimeout
	defaultMigrateLockTimeout = 150 * time.Millisecond
	t.Cleanup(func() { defaultMigrateLockTimeout = old })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	lockKey := "cellglen-schema:" + cfg.Schema
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lockKey); err != nil {
		t.Fatal(err)
	}
	if _, stop, tx, err := BeginMigrationTx(ctx, db, lockKey, defaultStatementTimeoutInjected); err == nil {
		_ = tx.Rollback()
		stop()
		t.Fatal("migration acquired a held advisory lock")
	} else {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" || ctx.Err() != nil {
			t.Fatalf("expected PostgreSQL lock timeout before caller deadline, got %v (caller: %v)", err, ctx.Err())
		}
	}
	// The holder keeps one connection checked out, so the pool must reuse the
	// contender's session to observe whether rollback undid its local setting.
	const readMS = `SELECT setting FROM pg_catalog.pg_settings WHERE name = 'lock_timeout'`
	var got int64
	if err := db.QueryRowContext(ctx, readMS).Scan(&got); err != nil || got != 0 {
		t.Fatalf("rolled-back session lock timeout = %dms, error %v", got, err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, tc := range []struct {
		setSQL     string
		localMS    int64
		originalMS int64
	}{
		{`SET lock_timeout = '0'`, 150, 0},
		{`SET lock_timeout = '75ms'`, 75, 75},
		{`SET lock_timeout = '1s'`, 150, 1000},
	} {
		if _, err := db.ExecContext(ctx, tc.setSQL); err != nil {
			t.Fatal(err)
		}
		txCtx, stop, tx, err := BeginMigrationTx(ctx, db, lockKey, defaultStatementTimeoutInjected)
		if err != nil {
			t.Fatal(err)
		}
		err = tx.QueryRowContext(txCtx, readMS).Scan(&got)
		if err != nil || got != tc.localMS {
			_ = tx.Rollback()
			stop()
			t.Fatalf("migration lock timeout = %dms, want %dms, error %v", got, tc.localMS, err)
		}
		err = tx.Commit()
		stop()
		if err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, readMS).Scan(&got); err != nil || got != tc.originalMS {
			t.Fatalf("committed session lock timeout = %dms, want %dms, error %v", got, tc.originalMS, err)
		}
	}
}

func TestPostgresTemplateProvenanceAlterRespectsLockTimeout(t *testing.T) {
	s, cfg := privateStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, "ALTER TABLE managed_templates DROP COLUMN base_image"); err != nil {
		t.Fatal(err)
	}
	holder, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(ctx, "LOCK TABLE managed_templates IN ACCESS SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	pgCfg, injected, err := ReadPostgresConfigForMigration(cfg.DSNFile, PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	pgCfg.RuntimeParams["search_path"] = `"` + cfg.Schema + `"`
	pgCfg.RuntimeParams["lock_timeout"] = "100ms"
	db := stdlib.OpenDB(*pgCfg)
	defer db.Close()
	err = migrate(ctx, db, cfg.Schema, injected)
	if err == nil || !strings.Contains(err.Error(), "SQLSTATE 55P03") || ctx.Err() != nil {
		t.Fatalf("schema alteration should respect lock_timeout before the caller deadline: %v", err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db, cfg.Schema, injected); err != nil {
		t.Fatalf("startup after releasing the table lock: %v", err)
	}
}

func openMigrationTestDB(t *testing.T, conn *migrationTestConn) *sql.DB {
	t.Helper()
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

type migrationTestConn struct {
	serverMS         int64
	beginDeadline    time.Time
	lockTimeout      string
	statementTimeout string
	setLockTimeout   func(context.Context) error
	lock             func(context.Context) error
	query            func(context.Context, string) (driver.Rows, error)
	exec             func(context.Context, string) error
	rollback         chan struct{}
}

func (c *migrationTestConn) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *migrationTestConn) Driver() driver.Driver                        { return c }
func (c *migrationTestConn) Open(string) (driver.Conn, error)             { return c, nil }
func (c *migrationTestConn) Close() error                                 { return nil }
func (c *migrationTestConn) Commit() error                                { return nil }
func (c *migrationTestConn) Begin() (driver.Tx, error) {
	return nil, errors.New("non-contextual begin")
}
func (c *migrationTestConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}
func (c *migrationTestConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.beginDeadline, _ = ctx.Deadline()
	return c, nil
}
func (c *migrationTestConn) Rollback() error {
	if c.rollback != nil {
		close(c.rollback)
	}
	return nil
}
func (c *migrationTestConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "pg_settings") {
		return &migrationTestRow{values: []driver.Value{c.serverMS}}, nil
	}
	if c.query != nil {
		return c.query(ctx, query)
	}
	return nil, errors.New("unexpected query: " + query)
}
func (c *migrationTestConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.Contains(query, "set_config('statement_timeout'"):
		c.statementTimeout = args[0].Value.(string)
	case strings.Contains(query, "set_config('lock_timeout'"):
		c.lockTimeout = args[0].Value.(string)
		if c.setLockTimeout != nil {
			if err := c.setLockTimeout(ctx); err != nil {
				return nil, err
			}
		}
	case strings.Contains(query, "pg_advisory_xact_lock"):
		if c.lock != nil {
			if err := c.lock(ctx); err != nil {
				return nil, err
			}
		}
	default:
		if c.exec == nil {
			return nil, errors.New("unexpected exec: " + query)
		}
		if err := c.exec(ctx, query); err != nil {
			return nil, err
		}
	}
	return driver.RowsAffected(0), nil
}

type migrationTestRow struct {
	values []driver.Value
	done   bool
}

func (r *migrationTestRow) Columns() []string { return make([]string, len(r.values)) }
func (*migrationTestRow) Close() error        { return nil }
func (r *migrationTestRow) Next(values []driver.Value) error {
	if r.done || len(r.values) == 0 {
		return io.EOF
	}
	copy(values, r.values)
	r.done = true
	return nil
}
