// Package pgmigration contains the bounded PostgreSQL migration transaction
// shared by the controller and volume stores.
package pgmigration

import (
	"context"
	"database/sql"
	"strconv"
	"time"
)

const (
	DefaultTimeout     = 35 * time.Second
	DefaultLockTimeout = 25 * time.Second
)

// BeginMigrationTx begins a read-committed migration and acquires its advisory
// lock. The caller must use the returned context throughout the transaction and
// commit or roll back before canceling it. Only a CellGlen-supplied statement
// timeout may be adjusted to match the migration budget.
func BeginMigrationTx(ctx context.Context, db *sql.DB, lockKey string, timeout, lockTimeout time.Duration, defaultStatementTimeoutInjected bool) (context.Context, context.CancelFunc, *sql.Tx, error) {
	txCtx, cancel := context.WithTimeout(ctx, timeout)
	tx, err := db.BeginTx(txCtx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	if err = txCtx.Err(); err == nil {
		err = lockMigrationTx(txCtx, tx, lockKey, lockTimeout)
	}
	if err == nil {
		err = txCtx.Err()
	}
	if err == nil && defaultStatementTimeoutInjected {
		err = setMigrationStatementTimeout(txCtx, tx)
	}
	if err != nil {
		_ = tx.Rollback()
		cancel()
		return nil, nil, nil, err
	}
	return txCtx, cancel, tx, nil
}

func setMigrationStatementTimeout(ctx context.Context, tx *sql.Tx) error {
	deadline, _ := ctx.Deadline()
	remainingMS := time.Until(deadline).Milliseconds()
	if remainingMS < 1 {
		return context.DeadlineExceeded
	}
	_, err := tx.ExecContext(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(remainingMS, 10)+"ms")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}

func lockMigrationTx(ctx context.Context, tx *sql.Tx, lockKey string, lockTimeout time.Duration) error {
	var serverMS int64
	if err := tx.QueryRowContext(ctx, `SELECT setting FROM pg_catalog.pg_settings WHERE name = 'lock_timeout'`).Scan(&serverMS); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline)
	// Leave time for PostgreSQL to report a lock failure before the client
	// cancels, also when a caller gives the transaction a short deadline.
	lockMS := min(lockTimeout, remaining-min(time.Second, remaining/2)).Milliseconds()
	if lockMS < 1 {
		// PostgreSQL's smallest positive setting is 1ms; zero disables it.
		return context.DeadlineExceeded
	}
	if serverMS > 0 {
		lockMS = min(lockMS, serverMS)
	}
	for {
		_, err := tx.ExecContext(ctx, `SELECT set_config('lock_timeout', $1, true)`, strconv.FormatInt(lockMS, 10)+"ms")
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		remaining = time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		if err != nil {
			return err
		}
		if time.Duration(lockMS)*time.Millisecond < remaining {
			break
		}
		if remaining <= time.Millisecond {
			return context.DeadlineExceeded
		}
		// Each retry at least halves the previous setting (to a floor of
		// 1ms), preserving any stricter server limit and bounding the retries.
		lockMS = max(1, (remaining / 2).Milliseconds())
	}
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey)
	return err
}
