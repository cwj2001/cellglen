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
