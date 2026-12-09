package egressaudit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

func TestPersistenceFullFenceClearsOnlyAfterCapacityWriteProof(t *testing.T) {
	s, err := Open(privateAuditDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if !s.Snapshot().PersistenceAvailable {
		t.Fatal("initial write proof missing")
	}
	var pages int
	if err := s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", pages)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for range 128 {
		_, err = s.Put(ctx, Record{SandboxID: "full", First: now, Last: now, Count: 1, Class: strings.Repeat("x", 3000)})
		if err != nil {
			break
		}
	}
	var full sqlite3.Error
	if !errors.As(err, &full) || full.Code != sqlite3.ErrFull {
		t.Fatalf("fixture did not reach SQLite's actual capacity ceiling: %v", err)
	}
	if s.Snapshot().PersistenceAvailable {
		t.Fatal("known write failure left persistence available")
	}
	s.mu.Lock()
	checkpointErr := s.checkpoint()
	s.mu.Unlock()
	if checkpointErr != nil {
		t.Fatalf("small metadata-only write fixture failed: %v", checkpointErr)
	}
	if s.Snapshot().PersistenceAvailable {
		t.Fatal("small metadata write incorrectly cleared a full-store fence")
	}
	if _, err := s.Put(ctx, Record{ID: 1, SandboxID: "full", First: now, Last: now, Count: 2}); err != nil {
		t.Fatalf("existing record update fixture failed: %v", err)
	}
	if s.Snapshot().PersistenceAvailable {
		t.Fatal("existing record update incorrectly cleared a full-store fence")
	}
	if err := s.CheckPersistence(ctx); !errors.Is(err, ErrPersistenceUnavailable) {
		t.Fatalf("full-store probe reported healthy: %v", err)
	}
	if s.Snapshot().PersistenceAvailable {
		t.Fatal("capacity failure cleared its own fence")
	}
	unknown := s.Snapshot().Unknown
	if _, err := s.db.Exec("PRAGMA max_page_count=12288"); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPersistence(ctx); err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot(); !got.PersistenceAvailable || got.Unknown != unknown {
		t.Fatalf("successful write proof lost availability or unknown interval history: %+v", got)
	}
}

func TestPersistenceProbeDoesNotCreateObservationsOrConsumeIDs(t *testing.T) {
	s, err := Open(privateAuditDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 3 {
		if err := s.CheckPersistence(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	id, err := s.Put(context.Background(), Record{SandboxID: "real", First: now, Last: now, Count: 1})
	if err != nil || id != 1 {
		t.Fatalf("health proof manufactured an observation identity: id=%d err=%v", id, err)
	}
	var probes int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM persistence_probe").Scan(&probes); err != nil {
		t.Fatal(err)
	}
	if probes != 0 {
		t.Fatal("health proof left scratch data")
	}
}
