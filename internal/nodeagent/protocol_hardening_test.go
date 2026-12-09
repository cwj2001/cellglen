package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"path/filepath"
	"sync"
	"testing"
)

type protocolProbeEngine struct {
	worker.Engine
	mu                                      sync.Mutex
	captureEntered, captureRelease          chan struct{}
	refreshErr, captureErr                  error
	captureCalls, removeCalls, refreshCalls int
}

func (e *protocolProbeEngine) Capture(ctx context.Context, i core.Instance, id string) (string, error) {
	e.mu.Lock()
	e.captureCalls++
	e.mu.Unlock()
	ref, err := e.Engine.Capture(ctx, i, id)
	if err != nil {
		return ref, err
	}
	if e.captureEntered != nil {
		close(e.captureEntered)
		select {
		case <-e.captureRelease:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return ref, e.captureErr
}
func (e *protocolProbeEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.mu.Lock()
	e.removeCalls++
	e.mu.Unlock()
	return e.Engine.RemoveSnapshot(ctx, s)
}
func (e *protocolProbeEngine) SyncCredentials(ctx context.Context, i core.Instance, s core.Storage) error {
	e.mu.Lock()
	e.refreshCalls++
	e.mu.Unlock()
	if e.refreshErr != nil {
		return e.refreshErr
	}
	return e.Engine.SyncCredentials(ctx, i, s)
}
func (e *protocolProbeEngine) SnapshotRefs(ctx context.Context) ([]string, error) {
	return e.Engine.(interface {
		SnapshotRefs(context.Context) ([]string, error)
	}).SnapshotRefs(ctx)
}
func protocolHarness(t *testing.T) *harness {
	t.Helper()
	r, e := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, e)
	t.Cleanup(func() { r.Close() })
	return newHarness(t, r)
}
func TestRefreshDispositionAndIndependentOperationKeys(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		i, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		probe := &protocolProbeEngine{Engine: h.engine, refreshErr: worker.ErrStorageBusy}
		h.agent.engine = probe
		_, e = s.RefreshStorage(context.Background(), i.ID, "busy")
		if !errors.Is(e, worker.ErrStorageBusy) {
			t.Fatal("busy identity lost")
		}
		var nodeErr *Error
		if !errors.As(e, &nodeErr) || nodeErr.Pending {
			t.Fatal("pure busy became unknown")
		}
		_, e = s.Instance(context.Background(), i.ID)
		mustOK(t, e)
		probe.refreshErr = nil
		_, e = s.RefreshStorage(context.Background(), i.ID, "fresh")
		mustOK(t, e)
		_, e = s.RefreshStorage(context.Background(), i.ID, "fresh")
		mustOK(t, e)
		probe.mu.Lock()
		calls := probe.refreshCalls
		probe.mu.Unlock()
		if calls != 2 {
			t.Fatal("distinct refresh or same-key replay broken")
		}
		probe.refreshErr = errors.Join(worker.ErrStorageBusy, worker.ErrStorageThawUncertain)
		_, e = s.RefreshStorage(context.Background(), i.ID, "uncertain")
		requirePending(t, e)
		_, e = s.Instance(context.Background(), i.ID)
		requirePending(t, e)
	})
}
