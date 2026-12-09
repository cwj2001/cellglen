package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"testing"
	"time"
)

func TestPolicyShrinkDrainAndExpiryRemainNodeOwned(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		q := h.request()
		q.TimeoutSeconds = 1
		i, e := s.Create(ctx, q)
		mustOK(t, e)
		mustOK(t, s.ApplyPolicy(ctx, NodePolicy{Version: 1, Draining: true, MaxInstances: 1, MaxSnapshots: 1}))
		_, e = s.Create(ctx, h.request())
		if !NotAccepted(e) {
			t.Fatal("drain did not positively refuse admission")
		}
		_, e = s.Instance(ctx, i.ID)
		mustOK(t, e)
		if e = s.ApplyPolicy(ctx, NodePolicy{Version: 1, MaxInstances: 2, MaxSnapshots: 1}); !errors.Is(e, ErrConflict) {
			t.Fatal("same policy version rewrote durable limits")
		}
		time.Sleep(time.Until(i.ExpiresAt) + 10*time.Millisecond)
		if _, _, e = s.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort); e == nil {
			if s == h.agent {
				t.Fatal("local expiry gate ignored node deadline")
			}
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			h.engine.mu.Lock()
			_, exists := h.engine.live[i.ID]
			h.engine.mu.Unlock()
			if !exists {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("node expiry did not remove native guest")
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, e = s.Instance(ctx, i.ID)
		if !errors.Is(e, ErrNotFound) {
			t.Fatal("expired removed instance remains catalogued")
		}
		mustOK(t, s.ApplyPolicy(ctx, NodePolicy{Version: 2, MaxInstances: 1, MaxSnapshots: 1}))
		_, e = s.Create(ctx, h.request())
		mustOK(t, e)
	})
}
