package nodeagent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/worker"
)

type spawnLeaseEngine struct {
	worker.Engine
	completed func()
}

func (e *spawnLeaseEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	result, err := e.Engine.Provision(ctx, i, storage)
	if err == nil {
		e.completed()
	}
	return result, err
}

func TestSpawnCapabilityNodeLeaseAtStartupAndExtension(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := t.Context()
		start := time.Now().UTC()
		setWallTime(h.agent, start)
		ready := start.Add(45 * time.Second)
		cut := start.Add(time.Minute)
		h.agent.engine = &spawnLeaseEngine{Engine: h.engine, completed: func() { setWallTime(h.agent, ready) }}
		q := h.request()
		q.StorageBindingID, q.StorageMode = "", "none"
		q.TimeoutSeconds = 30
		q.ExpiresNoLaterThan = cut
		q.SpawnNetworkCeiling = &egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}
		i, err := s.Create(ctx, q)
		mustOK(t, err)
		if !i.CreatedAt.Equal(ready) || !i.ExpiresAt.Equal(cut) {
			t.Fatalf("node ready escaped absolute cap: created %s, expiry %s, cap %s", i.CreatedAt, i.ExpiresAt, cut)
		}
		stored, err := s.Instance(ctx, i.ID)
		mustOK(t, err)
		if !stored.ExpiresAt.Equal(cut) {
			t.Fatal("bounded ready lease was not durable")
		}
		setWallTime(h.agent, start.Add(50*time.Second))
		extended, err := s.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "absolute-cut", TimeoutSeconds: 30, ExpiresNoLaterThan: cut})
		mustOK(t, err)
		if !extended.ExpiresAt.Equal(cut) {
			t.Fatal("lifetime extension ran beyond its absolute cap")
		}
	})
}

func TestSpawnCapabilityNodeDiscardsStartupCompletingAtDeadline(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := t.Context()
		start := time.Now().UTC()
		setWallTime(h.agent, start)
		cut := start.Add(time.Minute)
		h.agent.engine = &spawnLeaseEngine{Engine: h.engine, completed: func() { setWallTime(h.agent, cut) }}
		q := h.request()
		q.StorageBindingID, q.StorageMode = "", "none"
		q.ExpiresNoLaterThan = cut
		q.SpawnNetworkCeiling = &egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}
		if _, err := s.Create(ctx, q); err == nil {
			t.Fatal("startup was published at the parent deadline")
		}
		if i, err := s.Instance(ctx, q.ID); err == nil && i.State == "running" {
			t.Fatal("expired startup became observable as running")
		}
		// Uncertain effect retains cleanup custody, rather than dropping the binding.
		var phase string
		mustOK(t, h.agent.journal.reader().QueryRow("SELECT phase FROM bindings WHERE id=?", q.ID).Scan(&phase))
		if phase != "cancelling" && phase != "removing" && phase != "removed" && phase != "cancelled" {
			t.Fatalf("expired startup never entered cleanup: %s", phase)
		}
	})
}

type spawnEgressEngine struct{ worker.Engine }

func (spawnEgressEngine) PlanEgress(_ context.Context, _ string, req egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	return egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allow}, req)
}

func TestSpawnCapabilityRejectsBroaderNativeNetworkPlan(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		h.agent.engine = spawnEgressEngine{h.engine}
		q := h.request()
		q.StorageBindingID, q.StorageMode = "", "none"
		q.ExpiresNoLaterThan = time.Now().Add(time.Minute).UTC()
		q.Egress.Internet = new(true)
		q.SpawnNetworkCeiling = &egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}
		_, err := s.Create(t.Context(), q)
		var refused *Error
		if !NotAccepted(err) || !errors.As(err, &refused) || refused.Code != "egress_not_permitted" || h.engine.starts != 0 {
			t.Fatalf("overbroad node plan reached native execution: %v", err)
		}
	})
}
