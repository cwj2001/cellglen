package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/worker"
	"path/filepath"
	"testing"
	"time"
)

func TestStartupResourceRefusalIsNotAccepted(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		h.agent.engine = &startupProbe{Engine: h.engine, err: errors.Join(worker.ErrResourceUnavailable, startupDisposition{clean: true, started: false, stage: "node resources"})}
		_, err := s.Create(context.Background(), h.request())
		var e *Error
		if !NotAccepted(err) || !errors.As(err, &e) || e.Started || !e.Cleaned || e.Pending {
			t.Fatalf("pre-native resource refusal became unknown: %v", err)
		}
		h.engine.mu.Lock()
		defer h.engine.mu.Unlock()
		if h.engine.starts != 0 {
			t.Fatal("resource refusal reached native creation")
		}
	})
}

type overflowObservation struct{}

func (overflowObservation) Observe(now time.Time) (worker.ResourceObservation, error) {
	return worker.ResourceObservation{CPUTime: now, CPUCount: 1, MemoryAvailableBytes: 16 << 30, MemoryTotalBytes: 32 << 30}, nil
}

func TestStartupOverflowAdvertisesQueueAndRejectAdmission(t *testing.T) {
	for _, mode := range []string{"queue", "reject"} {
		t.Run(mode, func(t *testing.T) {
			r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30, StartupOverflow: &worker.StartupOverflowConfig{Mode: mode, MaxQueued: 1, MaxWaitSeconds: 30}}, overflowObservation{})
			mustOK(t, err)
			t.Cleanup(func() { r.Close() })
			h := newHarness(t, r)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			claim, err := r.Acquire(ctx, "held", "/owned/home", 1000, 1<<20)
			mustOK(t, err)
			defer claim.Finish(false, false)
			info, err := h.client.Info(ctx)
			mustOK(t, err)
			if info.Heartbeat.Accepting != (mode == "queue") {
				t.Fatalf("exhausted CPU admission: mode=%s accepting=%t", mode, info.Heartbeat.Accepting)
			}
			if mode == "reject" {
				return
			}
			waitCtx, stop := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() {
				c, e := r.Acquire(waitCtx, "waiting", "/owned/home", 1000, 1<<20)
				if c != nil {
					c.Finish(false, false)
				}
				done <- e
			}()
			defer func() { stop(); <-done }()
			for r.Status().Waiting != 1 {
				select {
				case <-ctx.Done():
					t.Fatal("waiter did not enqueue")
				case <-time.After(time.Millisecond):
				}
			}
			info, err = h.client.Info(ctx)
			mustOK(t, err)
			v := info.Placement.Capacity.Values
			if info.Heartbeat.Accepting || v.StartupOverflowMode != "queue" || *v.StartupOverflowMaxQueued != 1 || *v.Waiting != 1 {
				t.Fatalf("full queue advertisement: %+v", info)
			}
		})
	}
}
