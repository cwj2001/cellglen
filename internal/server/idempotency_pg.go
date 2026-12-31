package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
)

// The schema-scoped pool is already open. Serialize startup across replicas.
func (c *idempotencyStore) initPostgres(ctx context.Context, db *sql.DB, defaultStatementTimeoutInjected bool) error {
	ctx, stop := store.WithMigrationTimeout(ctx)
	defer stop()
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return err
	}
	ctx, cancel, tx, err := store.BeginMigrationTx(ctx, db, schema+":create-idempotency", defaultStatementTimeoutInjected)
	if err != nil {
		return err
	}
	defer cancel()
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS cellglen_create_idempotency (
			key TEXT PRIMARY KEY, fingerprint BYTEA NOT NULL, state TEXT NOT NULL,
			status INT NOT NULL, body BYTEA, trace TEXT NOT NULL DEFAULT '', expires_at TIMESTAMPTZ NOT NULL
		);
		ALTER TABLE cellglen_create_idempotency ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT '';
		ALTER TABLE cellglen_create_idempotency
			ADD COLUMN IF NOT EXISTS owner_node_id TEXT NOT NULL DEFAULT '',
			ADD COLUMN IF NOT EXISTS owner_incarnation TEXT NOT NULL DEFAULT '',
			ADD COLUMN IF NOT EXISTS sandbox_id TEXT NOT NULL DEFAULT '',
			ADD COLUMN IF NOT EXISTS operation_id TEXT NOT NULL DEFAULT '',
			ADD COLUMN IF NOT EXISTS retain_until TIMESTAMPTZ;
		UPDATE cellglen_create_idempotency
		SET retain_until = CASE WHEN state = 'completed' OR owner_node_id = '' THEN expires_at
			ELSE GREATEST(expires_at, now() + interval '1 hour') END
		WHERE retain_until IS NULL;
		DROP INDEX IF EXISTS cellglen_create_idempotency_expiry;
		CREATE INDEX IF NOT EXISTS cellglen_create_idempotency_reap_idx
			ON cellglen_create_idempotency (retain_until) WHERE retain_until IS NOT NULL`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	c.pg = db
	return nil
}

func (c *idempotencyStore) acquireClaimWrite(ctx context.Context) (func(time.Duration, error), error) {
	var guard controllerWriteGuard
	if c.guardFn != nil {
		guard = c.guardFn()
	}
	if guard == nil {
		return func(time.Duration, error) {}, nil
	}
	release, err := guard.Acquire(ctx)
	if err != nil {
		var shed *WriteCapacityExceededError
		if c.onShed != nil && errors.As(err, &shed) {
			c.onShed()
		}
		return nil, err
	}
	return release, nil
}

// While pending, trace holds the unique claim token, never a response header.
// Completion replaces it with the actual trace. Only the current owner can finish.
func (c *idempotencyStore) claimPostgres(ctx context.Context, e *createEntry, token string, ttl time.Duration) (bool, error) {
	var poll *time.Ticker
	for {
		// A retained binding transfers only the claim, never the execution
		// identity. A retry near the retention cutoff must not be reaped
		// while active, but does not get a new full retention window.
		release, guardErr := c.acquireClaimWrite(ctx)
		if guardErr != nil {
			return false, guardErr
		}
		insertStart := time.Now()
		err := c.pg.QueryRowContext(ctx, `INSERT INTO cellglen_create_idempotency AS old (key, fingerprint, state, status, trace, expires_at, retain_until)
			VALUES ($1, $2, 'pending', 0, $3, now() + $4 * interval '1 millisecond', now() + $5 * interval '1 millisecond')
			ON CONFLICT (key) DO UPDATE SET fingerprint = EXCLUDED.fingerprint, state = 'pending',
				status = 0, body = NULL, trace = EXCLUDED.trace, location = '', expires_at = EXCLUDED.expires_at,
				owner_node_id = CASE WHEN old.state = 'completed' OR old.retain_until <= now() THEN '' ELSE old.owner_node_id END,
				owner_incarnation = CASE WHEN old.state = 'completed' OR old.retain_until <= now() THEN '' ELSE old.owner_incarnation END,
				sandbox_id = CASE WHEN old.state = 'completed' OR old.retain_until <= now() THEN '' ELSE old.sandbox_id END,
				operation_id = CASE WHEN old.state = 'completed' OR old.retain_until <= now() THEN '' ELSE old.operation_id END,
				retain_until = CASE WHEN old.state = 'pending' AND old.owner_node_id <> '' AND old.retain_until > now()
					THEN GREATEST(old.retain_until, EXCLUDED.expires_at) ELSE EXCLUDED.retain_until END
			WHERE old.expires_at <= now() AND (old.state = 'completed' OR old.owner_node_id = ''
				OR old.fingerprint = EXCLUDED.fingerprint OR old.retain_until <= now())
			RETURNING owner_node_id, owner_incarnation, sandbox_id, operation_id`,
			e.key, e.fingerprint[:], token, ttl.Milliseconds(), c.boundRetention().Milliseconds()).
			Scan(&e.ownerNodeID, &e.ownerIncarnation, &e.sandboxID, &e.operationID)
		sampleErr := err
		if sampleErr == sql.ErrNoRows {
			sampleErr = nil // An existing claim is a successful PostgreSQL round trip.
		}
		release(time.Since(insertStart), sampleErr)
		if err != sql.ErrNoRows {
			e.claimToken = token
			return err == nil, err
		}
		// Poll without taking a write lock or holding a connection between reads.
		for {
			var matches, completed bool
			err = c.pg.QueryRowContext(ctx, `SELECT fingerprint = $2, state = 'completed', status, body, trace, location
				FROM cellglen_create_idempotency WHERE key = $1 AND (expires_at > now()
					OR (state = 'pending' AND owner_node_id <> '' AND fingerprint <> $2
						AND (retain_until > now() OR retain_until IS NULL)))`,
				e.key, e.fingerprint[:]).Scan(&matches, &completed, &e.status, &e.body, &e.trace, &e.location)
			if err == sql.ErrNoRows {
				break // Released or expired; compete for a fresh claim.
			}
			if err != nil {
				return false, err
			}
			if !matches {
				return false, errIdempotencyConflict
			}
			if completed {
				return false, nil
			}
			if poll == nil {
				poll = time.NewTicker(50 * time.Millisecond)
				defer poll.Stop()
			}
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-poll.C:
			}
		}
	}
}

// A stale controller must lose the right to dispatch if another controller
// reclaimed its lease during placement. A lost UPDATE reply authorizes no I/O.
func (c *idempotencyStore) bindPostgres(ctx context.Context, e *createEntry) error {
	var bound bool
	return c.pg.QueryRowContext(ctx, `UPDATE cellglen_create_idempotency
		SET owner_node_id = $3, owner_incarnation = $4, sandbox_id = $5, operation_id = $6,
			retain_until = now() + $7 * interval '1 millisecond'
		WHERE key = $1 AND state = 'pending' AND trace = $2 RETURNING true`,
		e.key, e.claimToken, e.ownerNodeID, e.ownerIncarnation, e.sandboxID, e.operationID, c.boundRetention().Milliseconds()).Scan(&bound)
}

const createFinalizeTimeout = 5 * time.Second

func (c *idempotencyStore) finishPostgres(ctx context.Context, e *createEntry, token string) error {
	// A disconnect must not strand a failed request or lose an issued descriptor.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), createFinalizeTimeout)
	defer cancel()
	if !e.completed() {
		if e.ownerNodeID != "" {
			// Release the worker lease immediately for a same-owner retry.
			_, err := c.pg.ExecContext(ctx, `UPDATE cellglen_create_idempotency SET expires_at = now()
				WHERE key = $1 AND state = 'pending' AND trace = $2`, e.key, token)
			return err
		}
		_, err := c.pg.ExecContext(ctx, `DELETE FROM cellglen_create_idempotency
			WHERE key = $1 AND state = 'pending' AND trace = $2`, e.key, token)
		return err
	}
	var saved bool
	return c.pg.QueryRowContext(ctx, `UPDATE cellglen_create_idempotency
		SET state = 'completed', status = $3, body = $4, trace = $5, location = $6,
			expires_at = now() + interval '10 minutes', retain_until = now() + interval '10 minutes'
		WHERE key = $1 AND state = 'pending' AND trace = $2 RETURNING true`,
		e.key, token, e.status, e.body, e.trace, e.location).Scan(&saved)
}

const reapExpiredIdempotencySQL = `WITH expired AS (
	SELECT key FROM cellglen_create_idempotency
	WHERE retain_until <= now()
	ORDER BY retain_until
	LIMIT $1
	FOR UPDATE SKIP LOCKED
)
DELETE FROM cellglen_create_idempotency
WHERE key IN (SELECT key FROM expired)`

func (c *idempotencyStore) ReapExpired(ctx context.Context, limit int) (int64, error) {
	result, err := c.pg.ExecContext(ctx, reapExpiredIdempotencySQL, limit)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (c *idempotencyStore) reapTick(ctx context.Context) {
	const batchSize, maxBatches = 256, 8
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for range maxBatches {
		if ctx.Err() != nil {
			return
		}
		deleted, err := c.ReapExpired(ctx, batchSize)
		if err != nil {
			if ctx.Err() == nil {
				slog.WarnContext(ctx, "failed to reap expired create idempotency records", "error", safePostgresError(err))
			}
			return
		}
		if deleted < batchSize {
			return
		}
	}
}

func (c *idempotencyStore) runReaper(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.reapTick(ctx)
		}
	}
}

func (s *sandboxGateway) postgresKeyedCreate(w http.ResponseWriter, r *http.Request, e *createEntry, raw []byte, next http.HandlerFunc) {
	timeout := time.Duration(s.cfg.Worker.OperationTimeoutSeconds) * time.Second
	parent := r.Context()
	async := asyncRequested(r)
	if async {
		parent = context.WithoutCancel(parent)
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if strings.EqualFold(r.Header.Get("X-Write-Priority"), "batch") {
		ctx = WithWritePriority(ctx, PriorityBatch)
	}
	var stopCaller func() bool
	if async {
		stopCaller = context.AfterFunc(r.Context(), cancel)
		defer stopCaller()
	}
	stop := context.AfterFunc(s.wakeBaseCtx, cancel)
	defer stop()
	token := rand.Text()
	claimed, err := s.idempotency.claimPostgres(ctx, e, token, timeout+createFinalizeTimeout)
	if err == errIdempotencyConflict {
		reject(w, http.StatusConflict, err.Error())
		return
	}
	var shed *WriteCapacityExceededError
	if errors.As(err, &shed) {
		seconds := shed.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeJSON(w, shed.HTTPStatus(), map[string]any{
			"code":              shed.HTTPStatus(),
			"message":           shed.Message,
			"reason":            string(shed.Reason),
			"retryAfterSeconds": seconds,
		})
		return
	}
	if err != nil {
		recordWriteError(w, err)
		reject(w, http.StatusServiceUnavailable, "creation idempotency unavailable")
		return
	}
	if claimed {
		// Once placement starts, finish the bounded async submission even if
		// its caller leaves. Losing an acceptance would free the key for a
		// different node; the node's deterministic identity is owner-local.
		if async && !stopCaller() {
			cancel()
		}
		req := r.WithContext(ctx)
		req.Body = io.NopCloser(bytes.NewReader(raw))
		e.capture(req, next)
		// The capture writer is isolated from the outer write guard.
		if e.bindErr != nil {
			recordWriteError(w, e.bindErr)
		}
		if err := s.idempotency.finishPostgres(ctx, e, token); err != nil {
			recordWriteError(w, err)
			if !e.completed() {
				reject(w, http.StatusServiceUnavailable, "creation result unavailable")
				return
			}
			slog.ErrorContext(r.Context(), "failed to persist completed create idempotency record", "key", e.key, "error", err)
		}
	}
	s.respondKeyedCreate(e, w, r)
}
