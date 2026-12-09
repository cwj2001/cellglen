package nodeagent

import (
	"context"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// witnessEngine records deletion of per-instance suspension evidence.
type witnessEngine struct {
	worker.Engine
	mu        sync.Mutex
	forgotten []string
}

func (e *witnessEngine) ForgetSuspension(_ context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.forgotten = append(e.forgotten, i.ID)
	return nil
}

// Hibernation also removes the VM yet must keep its witness for restore; only
// a completed deletion may discard it, and a failed removal must retain it.
func TestRemoveForgetsSuspensionWitnessOnlyAfterCompletedRemoval(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		i, err := s.Create(context.Background(), h.request())
		mustOK(t, err)
		probe := &witnessEngine{Engine: h.engine}
		h.agent.engine = probe
		h.engine.mu.Lock()
		h.engine.removeErr = true
		h.engine.mu.Unlock()
		if err = s.Remove(context.Background(), i.ID); err == nil {
			t.Fatal("fixture removal failure was not reported")
		}
		probe.mu.Lock()
		failed := len(probe.forgotten)
		probe.mu.Unlock()
		if failed != 0 {
			t.Fatal("witness discarded although native removal failed")
		}
		h.engine.mu.Lock()
		h.engine.removeErr = false
		h.engine.mu.Unlock()
		mustOK(t, s.Remove(context.Background(), i.ID))
		probe.mu.Lock()
		defer probe.mu.Unlock()
		if len(probe.forgotten) != 1 || probe.forgotten[0] != i.ID {
			t.Fatalf("completed removal did not forget exactly this witness: %v", probe.forgotten)
		}
	})
}
