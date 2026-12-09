package nodeagent

import (
	"context"
	"testing"
	"time"
)

func TestAcceptedCreateCancellationRetainsIdentityAndNeverReexecutes(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		h.engine.entered = make(chan struct{}, 1)
		h.engine.release = make(chan struct{})
		q := h.request()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			i, e := s.Create(ctx, q)
			if i.ID != q.ID {
				t.Error("unknown create lost subject identity")
			}
			done <- e
		}()
		<-h.engine.entered
		_, e := s.Create(context.Background(), q)
		requirePending(t, e)
		changed := q
		changed.EnvVars = map[string]string{"PRIVATE_VALUE": "different"}
		_, e = s.Create(context.Background(), changed)
		if e == nil {
			t.Fatal("same operation accepted different specification")
		}
		cancel()
		requirePending(t, <-done)
		deadline := time.Now().Add(3 * time.Second)
		for {
			h.agent.mu.Lock()
			active := h.agent.active[q.ID]
			h.agent.mu.Unlock()
			if !active {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("cancelled native operation did not join")
			}
			time.Sleep(time.Millisecond)
		}
		_, e = s.Create(context.Background(), q)
		requirePending(t, e)
		h.engine.mu.Lock()
		starts := h.engine.starts
		h.engine.mu.Unlock()
		if starts != 1 {
			t.Fatal("unknown startup replayed native effect")
		}
		mustOK(t, s.Remove(context.Background(), q.ID))
	})
}

func TestDeleteFencesLateCreateCompletionAndRecoversCleanup(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		h.engine.entered = make(chan struct{}, 1)
		h.engine.release = make(chan struct{})
		q := h.request()
		done := make(chan error, 1)
		go func() { _, e := s.Create(context.Background(), q); done <- e }()
		<-h.engine.entered
		requirePending(t, s.Remove(context.Background(), q.ID))
		close(h.engine.release)
		requirePending(t, <-done)
		deadline := time.Now().Add(4 * time.Second)
		for {
			h.agent.mu.Lock()
			_, phase, e := h.agent.journal.instance(q.ID)
			count := h.agent.instanceCount
			h.agent.mu.Unlock()
			mustOK(t, e)
			if phase == "removed" {
				if count != 0 {
					t.Fatal("proved removal retained admission count")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("durable cancellation did not recover owned cleanup")
			}
			time.Sleep(10 * time.Millisecond)
		}
		h.engine.mu.Lock()
		_, exists := h.engine.live[q.ID]
		starts := h.engine.starts
		h.engine.mu.Unlock()
		if exists || starts != 1 {
			t.Fatal("late create escaped cancellation fence")
		}
	})
}
