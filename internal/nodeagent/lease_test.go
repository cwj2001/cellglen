package nodeagent

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLeaseExtendsOnlyAcrossServices(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		created, err := s.Create(ctx, h.request())
		mustOK(t, err)
		now := created.CreatedAt.Add(time.Second)
		h.agent.mu.Lock()
		h.agent.wallNow = func() time.Time { return now }
		h.agent.mu.Unlock()
		for _, extendOnly := range []bool{false, true} {
			shorter, err := s.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: map[bool]string{false: "short", true: "short-connect"}[extendOnly], TimeoutSeconds: 60, ExtendOnly: extendOnly})
			mustOK(t, err)
			if !shorter.ExpiresAt.Equal(created.ExpiresAt) {
				t.Fatal("shorter request shortened journal lease")
			}
		}
		extended, err := s.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: "extend", TimeoutSeconds: 7200})
		mustOK(t, err)
		want := now.Add(2 * time.Hour)
		if !extended.ExpiresAt.Equal(want) {
			t.Fatalf("deadline=%s want=%s", extended.ExpiresAt, want)
		}
		current, err := s.Instance(ctx, created.ID)
		mustOK(t, err)
		if !current.ExpiresAt.Equal(want) || !current.CreatedAt.Equal(created.CreatedAt) || current.AccessToken != created.AccessToken || h.engine.starts != 1 {
			t.Fatal("extension did not update existing journal lease only")
		}
	})
}

func TestLeaseExactReplayRetainsOriginalDeadlineAfterExpiryAndRemoval(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		created, err := s.Create(ctx, h.request())
		mustOK(t, err)
		q := TimeoutRequest{ID: created.ID, OperationID: "exact", TimeoutSeconds: 7200}
		original, err := s.SetTimeout(ctx, q)
		mustOK(t, err)
		_, err = s.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: "later", TimeoutSeconds: 8000})
		mustOK(t, err)
		replayed, err := s.SetTimeout(ctx, q)
		mustOK(t, err)
		if !replayed.ExpiresAt.Equal(original.ExpiresAt) {
			t.Fatal("replay returned current rather than original deadline")
		}
		h.agent.mu.Lock()
		h.agent.wallNow = func() time.Time { return original.ExpiresAt.Add(24 * time.Hour) }
		h.agent.mu.Unlock()
		replayed, err = s.SetTimeout(ctx, q)
		mustOK(t, err)
		if !replayed.ExpiresAt.Equal(original.ExpiresAt) {
			t.Fatal("expiry changed exact replay")
		}
		mustOK(t, s.Remove(ctx, created.ID))
		replayed, err = s.SetTimeout(ctx, q)
		mustOK(t, err)
		if !replayed.ExpiresAt.Equal(original.ExpiresAt) || replayed.AccessToken != original.AccessToken || h.engine.starts != 1 {
			t.Fatal("removal changed original outcome or recreated execution")
		}
	})
}

func TestLeaseChangedTimeoutConflicts(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		created, err := s.Create(ctx, h.request())
		mustOK(t, err)
		q := TimeoutRequest{ID: created.ID, OperationID: "conflict", TimeoutSeconds: 7200}
		original, err := s.SetTimeout(ctx, q)
		mustOK(t, err)
		q.ExtendOnly = true
		replayed, err := s.SetTimeout(ctx, q)
		mustOK(t, err)
		if !replayed.ExpiresAt.Equal(original.ExpiresAt) {
			t.Fatal("legacy connect flag changed extend-only replay")
		}
		q.TimeoutSeconds++
		_, err = s.SetTimeout(ctx, q)
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("changed timeout must conflict: %v", err)
		}
		current, err := s.Instance(ctx, created.ID)
		mustOK(t, err)
		if !current.ExpiresAt.Equal(original.ExpiresAt) {
			t.Fatal("conflict changed lease")
		}
	})
}

func TestLeaseExpiredRemovedAndMissingAreNotFound(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		created, err := s.Create(ctx, h.request())
		mustOK(t, err)
		h.agent.mu.Lock()
		h.agent.wallNow = func() time.Time { return created.ExpiresAt }
		h.agent.mu.Unlock()
		q := TimeoutRequest{ID: created.ID, OperationID: "expired", TimeoutSeconds: 7200}
		_, err = s.SetTimeout(ctx, q)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired instance extended: %v", err)
		}
		h.agent.mu.Lock()
		h.agent.wallNow = nil
		h.agent.mu.Unlock()
		_, err = s.SetTimeout(ctx, q)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("original not_found was not replayed: %v", err)
		}
		mustOK(t, s.Remove(ctx, created.ID))
		q.OperationID = "removed"
		_, err = s.SetTimeout(ctx, q)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("removed instance extended: %v", err)
		}
		q.ID, err = h.agent.newID(false)
		mustOK(t, err)
		_, err = s.SetTimeout(ctx, q)
		if !errors.Is(err, ErrNotFound) || h.engine.starts != 1 {
			t.Fatalf("missing instance created: %v", err)
		}
	})
}

func TestLeasePersistsAcrossJournalReopen(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	created, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	q := TimeoutRequest{ID: created.ID, OperationID: "reopen", TimeoutSeconds: 7200}
	extended, err := h.client.SetTimeout(ctx, q)
	mustOK(t, err)
	h.stop()
	h.start()
	current, err := h.client.Instance(ctx, created.ID)
	mustOK(t, err)
	if !current.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatal("journal reopen lost extended binding")
	}
	replayed, err := h.client.SetTimeout(ctx, q)
	mustOK(t, err)
	if !replayed.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatal("journal reopen recomputed original operation deadline")
	}
	q.TimeoutSeconds++
	_, err = h.client.SetTimeout(ctx, q)
	if !errors.Is(err, ErrConflict) {
		t.Fatal("journal reopen lost operation identity")
	}
}

func TestLeaseOperationAndDeadlineCommitAtomically(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	created, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	_, err = h.agent.journal.db.Exec("CREATE TRIGGER reject_lease BEFORE INSERT ON operations WHEN NEW.key GLOB 'lifetimeSet:*' BEGIN SELECT RAISE(ABORT,'lease operation write failed'); END")
	mustOK(t, err)
	q := TimeoutRequest{ID: created.ID, OperationID: "atomic", TimeoutSeconds: 7200}
	_, err = h.client.SetTimeout(ctx, q)
	requirePending(t, err)
	current, err := h.client.Instance(ctx, created.ID)
	mustOK(t, err)
	if !current.ExpiresAt.Equal(created.ExpiresAt) {
		t.Fatal("failed operation commit leaked updated binding")
	}
	var deadline int64
	mustOK(t, h.agent.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", created.ID).Scan(&deadline))
	if deadline != created.ExpiresAt.UnixNano() {
		t.Fatal("failed operation commit leaked reaper deadline")
	}
	_, err = h.agent.journal.db.Exec("DROP TRIGGER reject_lease")
	mustOK(t, err)
	extended, err := h.client.SetTimeout(ctx, q)
	mustOK(t, err)
	if !extended.ExpiresAt.After(created.ExpiresAt) {
		t.Fatal("rolled back request could not be accepted")
	}
}

func TestLeaseExtensionUpdatesReaperDeadline(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	request := h.request()
	request.TimeoutSeconds = 1
	created, err := h.client.Create(ctx, request)
	mustOK(t, err)
	extended, err := h.client.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: "reaper", TimeoutSeconds: 60})
	mustOK(t, err)
	var deadline int64
	mustOK(t, h.agent.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", created.ID).Scan(&deadline))
	if deadline != extended.ExpiresAt.UnixNano() {
		t.Fatal("reaper index did not atomically adopt journal lease")
	}
	time.Sleep(time.Until(created.ExpiresAt) + 1500*time.Millisecond)
	current, err := h.client.Instance(ctx, created.ID)
	mustOK(t, err)
	if !current.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatal("reaper did not use extended deadline")
	}
}

func TestLeaseValidationMatchesMaximumTimeout(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	created, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	for _, seconds := range []int{0, -1, 86401} {
		_, err = h.client.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: "invalid", TimeoutSeconds: seconds})
		var e *Error
		if !errors.As(err, &e) || e.Code != "invalid_request" {
			t.Fatalf("timeout %d accepted: %v", seconds, err)
		}
	}
	_, err = h.client.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: "maximum", TimeoutSeconds: 86400})
	mustOK(t, err)
}
