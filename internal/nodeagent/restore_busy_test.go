package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"sync/atomic"
	"testing"
)

type restoreProbe struct {
	worker.Engine
	err      error
	attempts atomic.Int32
}

func (e *restoreProbe) Restore(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot) (core.LifecycleResult, error) {
	e.attempts.Add(1)
	return core.LifecycleResult{}, e.err
}
func TestRestoreBusyKeepsTypedCleanupAndNativeStartProof(t *testing.T) {
	for _, clean := range []bool{true, false} {
		testServices(t, func(t *testing.T, h *harness, s Service) {
			source, e := s.Create(context.Background(), h.request())
			mustOK(t, e)
			snapshot, e := s.Capture(context.Background(), source.ID, "restore-source")
			mustOK(t, e)
			mustOK(t, s.Remove(context.Background(), source.ID))
			probe := &restoreProbe{Engine: h.engine, err: errors.Join(worker.ErrStorageBusy, startupDisposition{clean: clean, started: true})}
			h.agent.engine = probe
			q := h.request()
			_, e = s.RestoreSandbox(context.Background(), snapshot.ID, q)
			var nodeErr *Error
			if !errors.Is(e, worker.ErrStorageBusy) || !errors.As(e, &nodeErr) || nodeErr.Cleaned != clean || !nodeErr.Started || nodeErr.Pending == clean {
				t.Fatal("restore startup busy proof lost")
			}
			_, e = s.RestoreSandbox(context.Background(), snapshot.ID, q)
			if e == nil || probe.attempts.Load() != 1 {
				t.Fatal("restore replay reexecuted")
			}
		})
	}
}
