package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
)

const (
	MaxPGClusterEvents    = 100000
	pgClusterEventTimeout = 5 * time.Second
)

// PostgresClusterEventStore shares a bounded event history across controller replicas.
type PostgresClusterEventStore struct {
	db                             *sql.DB
	lockSequence, insert, reap     string
	count, watermark, list, byNode string
}

var _ observability.ClusterEventStore = (*PostgresClusterEventStore)(nil)

// NewPostgresClusterEventStore borrows db and qualifies its tables independently of search_path.
func NewPostgresClusterEventStore(ctx context.Context, db *sql.DB, schema string) (*PostgresClusterEventStore, error) {
	schema, err := store.NormalizeSchemaName(schema)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, pgClusterEventTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, safePGClusterEventError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "cellglen-cluster-events:"+schema); err != nil {
		return nil, safePGClusterEventError(err)
	}
	namespace := `"` + schema + `"`
	table := namespace + `.cellglen_cluster_events`
	seq := namespace + `.cellglen_cluster_events_seq`
	for _, stmt := range [...]string{
		`CREATE SCHEMA IF NOT EXISTS ` + namespace,
		`CREATE TABLE IF NOT EXISTS ` + seq + ` (
			singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
			last_id BIGINT NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS ` + table + ` (
			id BIGINT PRIMARY KEY,
			ts TIMESTAMPTZ NOT NULL,
			kind TEXT NOT NULL,
			node_id TEXT NOT NULL DEFAULT '',
			sandbox_id TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cluster_events_node ON ` + table + ` (node_id, id) WHERE node_id <> ''`,
		`INSERT INTO ` + seq + ` (singleton) VALUES (1) ON CONFLICT (singleton) DO NOTHING`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return nil, safePGClusterEventError(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, safePGClusterEventError(err)
	}
	list := `SELECT id, ts, kind, node_id, sandbox_id, reason, message FROM ` + table + ` WHERE id > $1`
	return &PostgresClusterEventStore{
		db:           db,
		lockSequence: `SELECT last_id FROM ` + seq + ` WHERE singleton = 1 FOR UPDATE`,
		insert: `WITH advanced AS (
			UPDATE ` + seq + ` SET last_id = last_id + 1 WHERE singleton = 1 RETURNING last_id
		)
		INSERT INTO ` + table + ` (id, ts, kind, node_id, sandbox_id, reason, message)
		SELECT last_id, COALESCE($1::timestamptz, clock_timestamp()), $2, $3, $4, $5, $6 FROM advanced
		RETURNING id, ts`,
		reap:      `DELETE FROM ` + table + ` WHERE id <= $1`,
		count:     `SELECT COUNT(*) FROM ` + table,
		watermark: `SELECT COALESCE((SELECT MIN(id) FROM ` + table + `), 0), COALESCE((SELECT last_id FROM ` + seq + ` WHERE singleton = 1), 0)`,
		list:      list + ` ORDER BY id LIMIT $2`,
		byNode:    list + ` AND node_id <> '' AND node_id = $3 ORDER BY id LIMIT $2`,
	}, nil
}

func (s *PostgresClusterEventStore) Append(ev observability.ClusterOpEvent) observability.ClusterOpEvent {
	ev.ID = 0
	ev.Message = observability.TrimClusterEventMessage(ev.Message)
	ctx, cancel := context.WithTimeout(context.Background(), pgClusterEventTimeout)
	defer cancel()
	id, ts, err := s.append(ctx, ev)
	if err != nil {
		logPGClusterEventError("append", err)
		return ev
	}
	ev.ID, ev.Time = id, ts.UTC()
	return ev
}

func (s *PostgresClusterEventStore) append(ctx context.Context, ev observability.ClusterOpEvent) (uint64, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, time.Time{}, err
	}
	defer tx.Rollback()
	// Serialize allocation, insertion, and reaping until commit. No later ID
	// can become visible while an earlier allocation can still roll back.
	if _, err := tx.ExecContext(ctx, s.lockSequence); err != nil {
		return 0, time.Time{}, err
	}
	var suppliedTime any
	if !ev.Time.IsZero() {
		suppliedTime = ev.Time
	}
	var id int64
	var ts time.Time
	if err := tx.QueryRowContext(ctx, s.insert, suppliedTime, ev.Kind, ev.NodeID, ev.SandboxID, ev.Reason, ev.Message).Scan(&id, &ts); err != nil {
		return 0, time.Time{}, err
	}
	if id > MaxPGClusterEvents {
		if _, err := tx.ExecContext(ctx, s.reap, id-MaxPGClusterEvents); err != nil {
			return 0, time.Time{}, err
		}
	}
	return uint64(id), ts, tx.Commit()
}

func (s *PostgresClusterEventStore) Len() int {
	ctx, cancel := context.WithTimeout(context.Background(), pgClusterEventTimeout)
	defer cancel()
	var count int
	if err := s.db.QueryRowContext(ctx, s.count).Scan(&count); err != nil {
		logPGClusterEventError("len", err)
		return 0
	}
	return count
}

func (s *PostgresClusterEventStore) List(limit int, sinceID uint64, nodeID string) []observability.ClusterOpEvent {
	if sinceID >= math.MaxInt64 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), pgClusterEventTimeout)
	defer cancel()
	page, err := s.readEvents(ctx, s.db, limit, sinceID, nodeID, false)
	if err != nil {
		logPGClusterEventError("list", err)
		return nil
	}
	return page.Events
}

func (s *PostgresClusterEventStore) ListPage(limit int, sinceID uint64, nodeID string) observability.ClusterEventPage {
	empty := observability.ClusterEventPage{NextSinceID: sinceID}
	if sinceID >= math.MaxInt64 {
		return empty
	}
	ctx, cancel := context.WithTimeout(context.Background(), pgClusterEventTimeout)
	defer cancel()
	page, err := s.listPage(ctx, limit, sinceID, nodeID)
	if err != nil {
		logPGClusterEventError("list_page", err)
		return empty
	}
	return page
}

func (s *PostgresClusterEventStore) listPage(ctx context.Context, limit int, sinceID uint64, nodeID string) (observability.ClusterEventPage, error) {
	page := observability.ClusterEventPage{NextSinceID: sinceID}
	// Keep the watermark and the page on one snapshot even if a concurrent
	// append reaps the oldest event between the two queries.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return page, err
	}
	defer tx.Rollback()
	var minID, lastID uint64
	if err := tx.QueryRowContext(ctx, s.watermark).Scan(&minID, &lastID); err != nil {
		return page, err
	}
	dropped := lastID
	if minID != 0 {
		dropped = minID - 1
		if sinceID < lastID {
			page, err = s.readEvents(ctx, tx, limit, sinceID, nodeID, true)
			if err != nil {
				return page, err
			}
		}
	}
	page.Truncated = sinceID < dropped
	return page, tx.Commit()
}

type pgClusterEventQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *PostgresClusterEventStore) readEvents(ctx context.Context, q pgClusterEventQueryer, limit int, sinceID uint64, nodeID string, lookAhead bool) (observability.ClusterEventPage, error) {
	page := observability.ClusterEventPage{NextSinceID: sinceID}
	if limit <= 0 || limit > MaxPGClusterEvents {
		limit = MaxPGClusterEvents
	}
	n := limit
	if lookAhead {
		n++
	}
	var rows *sql.Rows
	var err error
	if nodeID == "" {
		rows, err = q.QueryContext(ctx, s.list, int64(sinceID), n)
	} else {
		rows, err = q.QueryContext(ctx, s.byNode, int64(sinceID), n, nodeID)
	}
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Events) == limit {
			page.HasMore = true
			break
		}
		var ev observability.ClusterOpEvent
		if err := rows.Scan(&ev.ID, &ev.Time, &ev.Kind, &ev.NodeID, &ev.SandboxID, &ev.Reason, &ev.Message); err != nil {
			return page, err
		}
		ev.Time = ev.Time.UTC()
		page.Events = append(page.Events, ev)
		page.NextSinceID = ev.ID
	}
	if err := rows.Close(); err != nil {
		return page, err
	}
	return page, rows.Err()
}

func logPGClusterEventError(operation string, err error) {
	slog.Error("PostgreSQL cluster events operation failed", "operation", operation, "error", safePGClusterEventError(err))
}

// Driver errors can contain connection details or event data. Report the SQLSTATE
// or context failure without logging those details.
func safePGClusterEventError(err error) error {
	var state interface{ SQLState() string }
	switch {
	case errors.As(err, &state):
		return fmt.Errorf("postgres operation failed (SQLSTATE %s)", state.SQLState())
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return context.Canceled
	default:
		return errors.New("postgres operation failed")
	}
}
