package egressaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrPersistenceUnavailable = errors.New("egress audit persistence unavailable")

// Called with mu held. Loss accounting remains in memory when the disk cannot
// accept it; the next successful transaction checkpoints that unknown interval.
func (s *Store) persistenceUnavailable() {
	s.counterMu.Lock()
	s.counters.PersistenceAvailable = false
	s.counterMu.Unlock()
	if !s.persistenceFailed {
		s.persistenceFailed = true
		s.Loss("persistence_unavailable", 0, time.Now().UTC())
	}
}

// CheckPersistence proves a committed write with headroom for a bounded record
// and its indexes, not merely a small metadata update on an otherwise full DB.
// The scratch allocation is deleted in the same transaction; it is never an
// observation and consumes no audit IDs. Expiry work remains bounded.
func (s *Store) CheckPersistence(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkPersistenceLocked(ctx)
}

func (s *Store) checkPersistenceLocked(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			s.persistenceUnavailable()
			err = fmt.Errorf("%w: %v", ErrPersistenceUnavailable, err)
		}
	}()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "DELETE FROM records WHERE id IN (SELECT id FROM records WHERE last<? ORDER BY last,id LIMIT 256)", time.Now().Add(-Retention).UnixNano())
	if err != nil {
		return err
	}
	evicted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	capEvicted, err := s.evictForCapacityLocked(ctx, tx)
	if err != nil {
		return err
	}
	evicted += capEvicted
	if _, err = tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS persistence_probe(id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL)"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO persistence_probe VALUES(1,zeroblob(16384))"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM persistence_probe WHERE id=1"); err != nil {
		return err
	}
	counters := s.Snapshot()
	counters.PersistenceAvailable = true
	counters.Evicted += uint64(evicted)
	raw, err := json.Marshal(counters)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", raw); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.counterMu.Lock()
	s.counters.PersistenceAvailable = true
	s.counters.Evicted += uint64(evicted)
	s.counterMu.Unlock()
	s.persistenceFailed = false
	return nil
}
