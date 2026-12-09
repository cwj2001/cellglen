package nodeagent

import (
	"context"
	"testing"
)

func TestLeaseExtensionPreservesSuspensionAndResumeDeadline(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		created, err := s.Create(ctx, h.request())
		mustOK(t, err)
		paused, err := s.(SuspensionService).Suspend(ctx, created.ID, "resident", "pause")
		mustOK(t, err)
		extended, err := s.SetTimeout(ctx, TimeoutRequest{ID: created.ID, OperationID: "paused-extension", TimeoutSeconds: 7200})
		mustOK(t, err)
		current, err := s.Instance(ctx, created.ID)
		mustOK(t, err)
		if current.State != paused.State || !current.ExpiresAt.Equal(extended.ExpiresAt) || !extended.ExpiresAt.After(created.ExpiresAt) {
			t.Fatal("extension resumed paused execution or lost deadline")
		}
		resumed, err := s.(SuspensionService).Resume(ctx, created.ID, "resume")
		mustOK(t, err)
		if !resumed.ExpiresAt.Equal(extended.ExpiresAt) || e.starts != 1 {
			t.Fatal("resume did not preserve journal lease")
		}
	})
}

func TestLeaseReplayDoesNotAuthorizeHistoricalGuestObservation(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		h.engine.version = "0.10.0-original"
		created, err := s.Create(ctx, h.request())
		mustOK(t, err)
		q := TimeoutRequest{ID: created.ID, OperationID: "metadata", TimeoutSeconds: 7200}
		original, err := s.SetTimeout(ctx, q)
		mustOK(t, err)
		requireEnvdVersion(t, original, h.engine.version)
		mustOK(t, s.Remove(ctx, created.ID))
		replay, err := s.SetTimeout(ctx, q)
		mustOK(t, err)
		requireEnvdVersion(t, replay, "")
		if !replay.ExpiresAt.Equal(original.ExpiresAt) {
			t.Fatal("observation projection changed original deadline")
		}
	})
}
