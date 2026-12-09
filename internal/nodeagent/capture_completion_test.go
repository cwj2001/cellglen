package nodeagent

import (
	"context"
	"errors"
	"testing"
)

func TestCaptureCancellationCannotRepublishDeletedArtifact(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		i, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		id, e := h.agent.newID(true)
		mustOK(t, e)
		probe := &protocolProbeEngine{Engine: h.engine, captureEntered: make(chan struct{}), captureRelease: make(chan struct{})}
		h.agent.engine = probe
		done := make(chan error, 1)
		go func() { _, e := s.Capture(context.Background(), i.ID, id); done <- e }()
		<-probe.captureEntered
		requirePending(t, s.RemoveSnapshot(context.Background(), id))
		close(probe.captureRelease)
		requirePending(t, <-done)
		if _, e = s.Snapshot(context.Background(), id); e == nil {
			t.Fatal("cancelled capture republished ready")
		}
		mustOK(t, s.RemoveSnapshot(context.Background(), id))
		h.engine.mu.Lock()
		artifacts := len(h.engine.artifacts)
		h.engine.mu.Unlock()
		if artifacts != 0 {
			t.Fatal("identified cancelled artifact not removed")
		}
		if _, e = s.Capture(context.Background(), i.ID, id); e == nil {
			t.Fatal("cancelled operation reexecuted")
		}
	})
}
func TestCompleteArtifactSurvivesSourceThawFailure(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		i, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		h.agent.engine = &protocolProbeEngine{Engine: h.engine, captureErr: errors.New("private thaw failure")}
		artifact, e := s.Capture(context.Background(), i.ID, "thaw-failure")
		requirePending(t, e)
		if artifact.ID == "" || artifact.EngineRef == "" {
			t.Fatal("complete artifact identity dropped")
		}
		retained, e := s.Snapshot(context.Background(), artifact.ID)
		mustOK(t, e)
		if retained.EngineRef != artifact.EngineRef {
			t.Fatal("artifact was deleted after source error")
		}
		_, e = s.Instance(context.Background(), i.ID)
		requirePending(t, e)
		mustOK(t, s.Remove(context.Background(), i.ID))
		_, e = s.RestoreSandbox(context.Background(), artifact.ID, h.request())
		mustOK(t, e)
	})
}

func TestCapturePublicationFaultRetainsArtifactAndDurableSubject(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		source, e := s.Create(ctx, h.request())
		mustOK(t, e)
		h.agent.mu.Lock()
		_, e = h.agent.journal.db.Exec("CREATE TRIGGER reject_capture_completion BEFORE UPDATE ON bindings WHEN NEW.kind='snapshot' AND NEW.phase='ready' BEGIN SELECT RAISE(FAIL,'private journal fault'); END")
		h.agent.mu.Unlock()
		mustOK(t, e)
		artifact, e := s.Capture(ctx, source.ID, "publication-fault")
		requirePending(t, e)
		if artifact.ID == "" {
			t.Fatal("publication fault lost accepted snapshot identity")
		}
		h.engine.mu.Lock()
		_, exists := h.engine.artifacts["platform-"+artifact.ID+":capture"]
		h.engine.mu.Unlock()
		if !exists {
			t.Fatal("node compensated a complete native artifact after publication failure")
		}
		replayed, e := s.Capture(ctx, source.ID, "publication-fault")
		requirePending(t, e)
		if replayed.ID != artifact.ID {
			t.Fatal("publication fault replay allocated another artifact")
		}
	})
}
