package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"sync"
	"testing"
	"time"
)

type leaseBoundaryEngine struct {
	worker.Engine
	agent    *Agent
	mu       sync.Mutex
	observed []core.Instance
}

func (e *leaseBoundaryEngine) check(ctx context.Context, i core.Instance) error {
	if i.CreatedAt.IsZero() || !time.Now().Before(i.ExpiresAt) {
		return errors.New("native boundary received invalid provisional lease")
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > time.Duration(e.Config().OperationTimeoutSeconds)*time.Second+100*time.Millisecond {
		return errors.New("native operation budget changed")
	}
	e.agent.mu.Lock()
	persisted, phase, err := e.agent.journal.instance(i.ID)
	e.agent.mu.Unlock()
	if err != nil || phase != "starting" || !persisted.CreatedAt.Equal(i.CreatedAt) || !persisted.ExpiresAt.Equal(i.ExpiresAt) {
		return errors.New("native lease was not durable before effect")
	}
	timer := time.NewTimer(30 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	e.mu.Lock()
	e.observed = append(e.observed, i)
	e.mu.Unlock()
	return nil
}
func (e *leaseBoundaryEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	if err := e.check(ctx, i); err != nil {
		return core.LifecycleResult{}, err
	}
	return e.Engine.Provision(ctx, i, s)
}
func (e *leaseBoundaryEngine) Restore(ctx context.Context, i core.Instance, s core.Storage, p core.Snapshot) (core.LifecycleResult, error) {
	if err := e.check(ctx, i); err != nil {
		return core.LifecycleResult{}, err
	}
	return e.Engine.Restore(ctx, i, s, p)
}
func TestCreateRestorePersistValidLeaseBeforeNativeEffect(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		probe := &leaseBoundaryEngine{Engine: h.engine, agent: h.agent}
		h.agent.engine = probe
		q := h.request()
		q.TimeoutSeconds = 2
		source, e := s.Create(context.Background(), q)
		mustOK(t, e)
		snapshot, e := s.Capture(context.Background(), source.ID, "lease-boundary")
		mustOK(t, e)
		q = h.request()
		q.TimeoutSeconds = 2
		restored, e := s.RestoreSandbox(context.Background(), snapshot.ID, q)
		mustOK(t, e)
		probe.mu.Lock()
		observed := append([]core.Instance(nil), probe.observed...)
		probe.mu.Unlock()
		if len(observed) != 2 {
			t.Fatal("create and restore did not cross native lease seam")
		}
		for index, result := range []core.Instance{source, restored} {
			if !result.CreatedAt.After(observed[index].CreatedAt) || !result.ExpiresAt.Equal(result.CreatedAt.Add(2*time.Second)) {
				t.Fatal("ready result did not replace provisional lease with ready-based lifetime")
			}
		}
	})
}
func TestAmbiguousAdmissionCommitDoesNotBlockOtherSubjects(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		h.agent.mu.Lock()
		failNext := true
		h.agent.journal.commitAdmission = func(tx *sql.Tx) error {
			err := tx.Commit()
			if err == nil && failNext {
				failNext = false
				return errors.New("commit reply lost after real durable commit")
			}
			return err
		}
		h.agent.mu.Unlock()
		first := h.request()
		uncertain, e := s.Create(context.Background(), first)
		requirePending(t, e)
		if uncertain.ID != first.ID {
			t.Fatal("ambiguous acceptance lost stable subject")
		}
		second, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		replay, e := s.Create(context.Background(), first)
		requirePending(t, e)
		if replay.ID != first.ID {
			t.Fatal("ambiguous retry changed subject")
		}
		h.engine.mu.Lock()
		starts := h.engine.starts
		h.engine.mu.Unlock()
		if starts != 1 {
			t.Fatal("ambiguous admission reexecuted backend")
		}
		h.agent.mu.Lock()
		held, _, err := h.agent.journal.instance(first.ID)
		h.agent.mu.Unlock()
		mustOK(t, err)
		if sameTestPorts(held, second) {
			t.Fatal("ambiguous subject released its port")
		}
		mustOK(t, s.Remove(context.Background(), first.ID))
		h.agent.mu.Lock()
		stillReserved := len(h.agent.reservedPorts[first.ID])
		freeSet := make(map[int]bool, len(h.agent.freePorts))
		for _, p := range h.agent.freePorts {
			freeSet[p] = true
		}
		h.agent.mu.Unlock()
		if stillReserved != 0 {
			t.Fatal("positive no-effect cancellation retained reserved port")
		}
		for _, m := range held.Ports {
			if !freeSet[m.HostPort] {
				t.Fatal("positive no-effect cancellation did not return port to free pool")
			}
		}
		third, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		if sameTestPorts(third, second) {
			t.Fatal("subsequent create collided with live instance ports")
		}
	})
}
func TestCatalogContinuationMarksIncompletePageWithoutPoisoningOwner(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		for range 3 {
			source, e := s.Create(context.Background(), h.request())
			mustOK(t, e)
			_, e = s.Capture(context.Background(), source.ID, "")
			mustOK(t, e)
		}
		cursor := ""
		for index := range 3 {
			page, e := s.Instances(context.Background(), CatalogRequest{Cursor: cursor, Limit: 1})
			mustOK(t, e)
			if len(page.Items) != 1 || page.Running != 3 || page.Complete != (index == 2) || (page.NextCursor == "") != (index == 2) {
				t.Fatal("instance page continuation contract broken")
			}
			cursor = page.NextCursor
		}
		cursor = ""
		for index := range 3 {
			page, e := s.Snapshots(context.Background(), CatalogRequest{Cursor: cursor, Limit: 1})
			mustOK(t, e)
			if len(page.Items) != 1 || page.Complete != (index == 2) || (page.NextCursor == "") != (index == 2) {
				t.Fatal("snapshot page continuation contract broken")
			}
			cursor = page.NextCursor
		}
	})
}
