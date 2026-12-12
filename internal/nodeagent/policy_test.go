package nodeagent

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestPolicyShrinkDrainAndExpiryRemainNodeOwned(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		q := h.request()
		q.TimeoutSeconds = 2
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
		isExpired := func(err error) bool {
			var refusal *Error
			return errors.As(err, &refusal) && refusal.Code == "expired"
		}
		if s == h.agent {
			_, _, err := s.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort)
			var gateErr *guestproxy.Error
			// The data gate uses HTTP dispositions, unlike Instance's command
			// errors. It conceals removed sandboxes as invalid credentials.
			if !errors.As(err, &gateErr) || (gateErr.Status != http.StatusGone && gateErr.Status != http.StatusUnauthorized) {
				t.Fatalf("local expiry gate returned %v, want expired or removed", err)
			}
			if gateErr.Status == http.StatusUnauthorized {
				if _, err := s.Instance(ctx, i.ID); !errors.Is(err, ErrNotFound) {
					t.Fatalf("local expiry gate denied credentials before catalog removal: %v", err)
				}
			}
		}
		// The reaper removes the native guest before it commits catalog removal.
		deadline := time.Now().Add(5 * time.Second)
		for {
			h.engine.mu.Lock()
			_, exists := h.engine.live[i.ID]
			h.engine.mu.Unlock()

			_, e = s.Instance(ctx, i.ID)
			notFound := errors.Is(e, ErrNotFound)
			if !exists && notFound {
				break
			}
			if !notFound && !isExpired(e) {
				t.Fatalf("unexpected Instance error while waiting for node expiry: %v", e)
			}
			if time.Now().After(deadline) {
				t.Fatalf("node expiry did not finish: native guest present=%t, last Instance error=%v", exists, e)
			}
			time.Sleep(10 * time.Millisecond)
		}
		mustOK(t, s.ApplyPolicy(ctx, NodePolicy{Version: 2, MaxInstances: 1, MaxSnapshots: 1}))
		_, e = s.Create(ctx, h.request())
		mustOK(t, e)
	})
}
