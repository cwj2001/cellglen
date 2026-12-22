package nodeagent

import (
	"errors"
	"testing"
)

func TestDrainInventoryIncludesProvisioning(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, svc Service) {
		ctx := t.Context()
		req := h.request()
		h.engine.entered, h.engine.release = make(chan struct{}, 1), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := svc.Create(ctx, req)
			done <- err
		}()
		select {
		case <-h.engine.entered:
		case err := <-done:
			t.Fatalf("create ended before provisioning: %v", err)
		}
		ordinary, err := svc.Instances(ctx, CatalogRequest{})
		mustOK(t, err)
		mustOK(t, svc.ApplyPolicy(ctx, NodePolicy{Version: 1, Draining: true, MaxInstances: 1, MaxSnapshots: 1}))
		inventory, err := svc.Instances(ctx, CatalogRequest{Drain: true})
		close(h.engine.release)
		mustOK(t, err)
		mustOK(t, <-done)
		if len(ordinary.Items) != 0 || !inventory.Complete || len(inventory.Items) != 1 || inventory.Items[0].ID != req.ID || inventory.Items[0].State != "starting" || inventory.Items[0].Owner != h.agent.owner(1) {
			t.Fatalf("ordinary=%d drain=%+v", len(ordinary.Items), inventory)
		}
		live, err := svc.Instances(ctx, CatalogRequest{Drain: true})
		mustOK(t, err)
		if len(live.Items) != 1 || live.Items[0].State != "running" {
			t.Fatalf("admitted create was lost: %+v", live)
		}
	})
}

func TestDrainCancelOnlyWhileStartupStillOwnsBinding(t *testing.T) {
	for _, phase := range []string{"queued", "starting", "running"} {
		t.Run(phase, func(t *testing.T) {
			h := asyncHarness(t, 41400, 41401)
			ctx := t.Context()
			release, err := h.resources.AcquireStartupSlot(ctx, 100000)
			mustOK(t, err)
			defer release()
			q := h.request()
			q.Async = true
			i, err := h.agent.Create(ctx, q)
			mustOK(t, err)
			if phase != "queued" {
				release()
				awaitAsyncStart(t, h)
			}
			mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: 2, Draining: true, MaxInstances: 2, MaxSnapshots: 2}))
			inventory, err := h.client.Instances(ctx, CatalogRequest{Drain: true})
			mustOK(t, err)
			want := "queued"
			if phase != "queued" {
				want = DrainAsyncStarting
			}
			if len(inventory.Items) != 1 || inventory.Items[0].State != want {
				t.Fatalf("expected a cancellable %s at drain planning: %+v", want, inventory.Items)
			}
			if err := h.client.CancelStartup(WithDrainPolicyVersion(ctx, 1), i.ID); !NotAccepted(err) {
				t.Fatalf("stale drain cancelled work: %v", err)
			}
			if phase == "running" {
				close(h.engine.release)
				_, err := h.agent.WaitReady(ctx, i.ID)
				mustOK(t, err)
			}
			err = h.client.CancelStartup(WithDrainPolicyVersion(ctx, 2), i.ID)
			if phase == "running" {
				if !errors.Is(err, ErrConflict) {
					t.Fatalf("conditional cancellation accepted a completed startup: %v", err)
				}
				current, err := h.client.Instance(ctx, i.ID)
				mustOK(t, err)
				if current.State != "running" {
					t.Fatal("late drain cancelled running guest")
				}
				mustOK(t, h.client.Remove(WithDrainPolicyVersion(ctx, 2), i.ID))
			} else {
				mustOK(t, err)
			}
			if _, err := h.agent.Instance(ctx, i.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("drain retained guest: %v", err)
			}
		})
	}
}

func TestDrainEvictionRequiresExactPolicy(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, svc Service) {
		ctx := t.Context()
		i, err := svc.Create(ctx, h.request())
		mustOK(t, err)
		pin := WithDrainPolicyVersion(ctx, 1)
		for _, policy := range []NodePolicy{
			{Version: 1, MaxInstances: 1, MaxSnapshots: 1},
			{Version: 2, Draining: true, MaxInstances: 1, MaxSnapshots: 1},
		} {
			mustOK(t, svc.ApplyPolicy(ctx, policy))
			_, suspendErr := svc.(SuspensionService).Suspend(pin, i.ID, "remote", "drain-stale")
			for _, err := range []error{suspendErr, svc.Remove(pin, i.ID)} {
				var refusal *Error
				if !errors.As(err, &refusal) || refusal.Code != "policy_version_conflict" || !NotAccepted(err) {
					t.Fatalf("stale eviction under policy %+v: %v", policy, err)
				}
			}
		}
		live, err := svc.Instance(ctx, i.ID)
		if err != nil || live.State != "running" {
			t.Fatalf("stale eviction changed sandbox: %s, %v", live.State, err)
		}
		mustOK(t, svc.Remove(ctx, i.ID))
	})
}
