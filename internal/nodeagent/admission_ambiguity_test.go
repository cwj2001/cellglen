package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func loseRolledBackAdmission(a *Agent) {
	a.mu.Lock()
	once := true
	a.journal.commitAdmission = func(tx *sql.Tx) error {
		if once {
			once = false
			_ = tx.Rollback()
			return errors.New("admission outcome uncertain without durable row")
		}
		return tx.Commit()
	}
	a.mu.Unlock()
}
func TestRolledBackAdmissionCannotReacceptSameSubject(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		loseRolledBackAdmission(h.agent)
		request := h.request()
		_, err := s.Create(ctx, request)
		requirePending(t, err)
		_, err = s.Create(ctx, request)
		requirePending(t, err)
		h.engine.mu.Lock()
		starts := h.engine.starts
		h.engine.mu.Unlock()
		if starts != 0 {
			t.Fatal("uncertain same-subject replay executed native startup")
		}
		live, err := s.Create(ctx, h.request())
		mustOK(t, err)
		mustOK(t, s.Remove(ctx, request.ID))
		if _, err = s.Instance(ctx, live.ID); err != nil {
			t.Fatal("cancelled uncertainty interfered with unrelated live subject")
		}
		mustOK(t, s.Remove(ctx, live.ID))
		h.engine.mu.Lock()
		remaining := len(h.engine.live)
		h.engine.mu.Unlock()
		if remaining != 0 {
			t.Fatal("same-subject uncertainty bypassed actual native cleanup")
		}
	})
}
func TestRolledBackCaptureKeepsStableOperationSubject(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		source, err := s.Create(ctx, h.request())
		mustOK(t, err)
		loseRolledBackAdmission(h.agent)
		first, err := s.Capture(ctx, source.ID, "stable-client-capture")
		requirePending(t, err)
		if first.ID == "" {
			t.Fatal("uncertain capture lost its assigned subject")
		}
		_, err = s.Capture(ctx, source.ID, "stable-client-capture")
		requirePending(t, err)
		h.engine.mu.Lock()
		created := len(h.engine.artifacts)
		h.engine.mu.Unlock()
		if created != 0 {
			t.Fatal("same capture operation started another native artifact")
		}
		other, err := s.Capture(ctx, source.ID, "independent-client-capture")
		mustOK(t, err)
		mustOK(t, s.RemoveSnapshot(ctx, first.ID))
		if _, err = s.Snapshot(ctx, other.ID); err != nil {
			t.Fatal("capture uncertainty cancellation removed an unrelated artifact")
		}
	})
}
