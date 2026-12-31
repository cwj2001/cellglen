package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"os"
	"testing"
)

func TestExecutionIDsFitNativeAndDNSBudgets(t *testing.T) {
	tag := core.ExecutionRouteTag("node-a", "birth-a", "cluster-a")
	if tag == core.ExecutionRouteTag("node-a", "birth-b", "cluster-a") || tag == core.ExecutionRouteTag("node-a", "birth-a", "cluster-b") {
		t.Fatal("route tag omitted full lifetime identity")
	}
	seen := map[string]bool{}
	for _, snapshot := range []bool{false, true} {
		for range 100 {
			id, e := core.NewExecutionID(tag, snapshot)
			mustOK(t, e)
			decoded, ok := core.ExecutionIDTag(id)
			if !ok || decoded != tag || len(id) != 35 || seen[id] || len("49983-"+id) > 63 {
				t.Fatal("owner addressed execution identity invalid")
			}
			seen[id] = true
		}
	}
	for _, id := range []string{"legacy-opaque", "s" + tag + "-aaaaaaaaaaaaaaaaaaaaaaaaab", "S" + tag + "-aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if _, ok := core.ExecutionIDTag(id); ok {
			t.Fatal("noncanonical identity decoded")
		}
	}
}

type inventoryCounter struct {
	worker.Engine
	running, artifacts       int
	runningErr, artifactsErr error
}

func (e *inventoryCounter) RunningIDs(ctx context.Context) (map[string]bool, error) {
	e.running++
	if e.runningErr != nil {
		return nil, e.runningErr
	}
	return e.Engine.RunningIDs(ctx)
}
func (e *inventoryCounter) SnapshotRefs(ctx context.Context) ([]string, error) {
	e.artifacts++
	if e.artifactsErr != nil {
		return nil, e.artifactsErr
	}
	return e.Engine.(interface {
		SnapshotRefs(context.Context) ([]string, error)
	}).SnapshotRefs(ctx)
}
func TestRoutineInfoNeverRunsNativeInventory(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		probe := &inventoryCounter{Engine: h.engine}
		h.agent.engine = probe
		for range 20 {
			info, e := s.Info(context.Background())
			mustOK(t, e)
			if info.Quiescent {
				t.Fatal("routine Info claimed fresh native zero proof")
			}
		}
		if probe.running != 0 || probe.artifacts != 0 {
			t.Fatal("routine Info called native CLI")
		}
	})
}

func TestNodeInfoAdvertisesDynamicPlaceholderSubstitutions(t *testing.T) {
	testServices(t, func(t *testing.T, _ *harness, s Service) {
		info, err := s.Info(t.Context())
		mustOK(t, err)
		proof, err := ProveQuiescent(t.Context(), s)
		mustOK(t, err)
		if !info.DynamicPlaceholderSubstitutions || !proof.DynamicPlaceholderSubstitutions {
			t.Fatal("routine info and quiescence proof must both advertise placeholder substitutions")
		}
	})
}

func TestAdministrativeQuiescenceRequiresNativeAbsenceAndReadableCustody(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		probe := &inventoryCounter{Engine: h.engine}
		h.agent.engine = probe
		assertProof := func(want bool) {
			t.Helper()
			proof, err := ProveQuiescent(ctx, s)
			mustOK(t, err)
			if proof.Quiescent != want {
				t.Fatalf("administrative quiescence differs: got=%t want=%t", proof.Quiescent, want)
			}
		}
		assertProof(true)
		instance, err := s.Create(ctx, h.request())
		mustOK(t, err)
		snapshot, err := s.Capture(ctx, instance.ID, "quiescence-capture")
		mustOK(t, err)
		assertProof(false)
		mustOK(t, s.Remove(ctx, instance.ID))
		assertProof(false)
		mustOK(t, s.RemoveSnapshot(ctx, snapshot.ID))
		assertProof(true)
		probe.runningErr = errors.New("native resident inventory unavailable")
		_, err = ProveQuiescent(ctx, s)
		requirePending(t, err)
		probe.runningErr = nil
		probe.artifactsErr = errors.New("native artifact inventory unavailable")
		_, err = ProveQuiescent(ctx, s)
		requirePending(t, err)
		probe.artifactsErr = nil
		assertProof(true)
		orphan := core.Instance{ID: "untracked-native"}
		h.engine.mu.Lock()
		h.engine.live[orphan.ID] = orphan
		h.engine.mu.Unlock()
		assertProof(false)
		mustOK(t, h.engine.Remove(ctx, orphan))
		h.engine.mu.Lock()
		h.engine.artifacts["platform-untracked:capture"] = orphan
		h.engine.mu.Unlock()
		assertProof(false)
		mustOK(t, h.engine.RemoveSnapshot(ctx, core.Snapshot{EngineRef: "platform-untracked:capture"}))
		assertProof(true)
		mustOK(t, os.Chmod(h.cfg.Worker.Home, 0755))
		defer os.Chmod(h.cfg.Worker.Home, 0700)
		_, err = ProveQuiescent(ctx, s)
		requirePending(t, err)
		mustOK(t, os.Chmod(h.cfg.Worker.Home, 0700))
		assertProof(true)
	})
}
