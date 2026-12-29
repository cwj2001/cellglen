// Package store owns cluster policy and managed template metadata.
package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
)

var (
	ErrNotFound              = errors.New("resource not found")
	ErrConflict              = errors.New("resource operation conflicts with current state")
	ErrInUse                 = errors.New("state directory already has an active controller")
	ErrOwnerMismatch         = errors.New("execution owner fence mismatch")
	ErrPolicyActionConflict  = errors.New("node policy action identity conflicts with original request")
	ErrConfigurationConflict = errors.New("cluster configuration conflicts with publication")
)

type Store struct {
	// OnTemplateChange observes committed local transitions. Set before use.
	// An empty status means the reservation was removed.
	OnTemplateChange func(templatebuild.BuildRecord)
	// Set before use to override the template lease clock and stale threshold.
	Now              func() time.Time
	StaleTemplateTTL time.Duration

	db                              *sql.DB
	defaultStatementTimeoutInjected bool
	owner                           *os.File
	controller                      string // stable identity of this exclusively locked data directory
	local                           bool
	localMu                         sync.Mutex
	ociImports                      ociImportGate
	closeOnce                       sync.Once
	closeErr                        error
}

// PostgresDB lends the schema-scoped cluster pool until Store.Close.
// Local SQLite stores must never be used as shared PostgreSQL pools.
func (s *Store) PostgresDB() *sql.DB {
	if s.local {
		return nil
	}
	return s.db
}

// DefaultStatementTimeoutInjected reports the timeout provenance of PostgresDB.
func (s *Store) DefaultStatementTimeoutInjected() bool {
	return s.defaultStatementTimeoutInjected
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() { s.closeErr = errors.Join(s.db.Close(), s.owner.Close()) })
	return s.closeErr
}

func (s *Store) forUpdate() string {
	if s.local {
		return ""
	}
	return " FOR UPDATE"
}

func (s *Store) lockConfig(ctx context.Context, tx *sql.Tx) error {
	if s.local {
		return nil
	}
	return lockConfiguration(ctx, tx)
}

func (s *Store) checkUnpublished(ctx context.Context, tx *sql.Tx) error {
	if s.local {
		return nil
	}
	return requireUnpublished(ctx, tx)
}

func (s *Store) lockLocalWrite() func() {
	if !s.local {
		return func() {}
	}
	s.localMu.Lock()
	return s.localMu.Unlock
}

func databaseError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []error{ErrNotFound, ErrConflict, ErrInUse, ErrOwnerMismatch, ErrPolicyActionConflict, ErrConfigurationConflict} {
		if errors.Is(err, known) {
			return known
		}
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if pg.Code == "23505" {
			return ErrConflict
		}
		return errors.New("postgres operation failed (SQLSTATE " + pg.Code + ")")
	}
	var sq sqlite3.Error
	if errors.As(err, &sq) {
		if sq.ExtendedCode == sqlite3.ErrConstraintUnique || sq.ExtendedCode == sqlite3.ErrConstraintPrimaryKey {
			return ErrConflict
		}
		return errors.New("local policy store operation failed")
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New("postgres operation failed")
}
