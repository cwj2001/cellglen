package nodeagent

import (
	"context"
	"errors"
	"testing"
)

func TestRestartRetainsForkSpecificationAfterSourceRemoval(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	q := h.request()
	source, e := h.client.Create(ctx, q)
	mustOK(t, e)
	snapshot, e := h.client.Capture(ctx, source.ID, "restart-fork")
	mustOK(t, e)
	mustOK(t, h.client.Remove(ctx, source.ID))
	inc := h.agent.Incarnation()
	h.stop()
	h.start()
	if inc != h.agent.Incarnation() {
		t.Fatal("persistent owner birth changed")
	}
	replay, e := h.client.Create(ctx, q)
	mustOK(t, e)
	if replay.ID != source.ID || replay.AccessToken != source.AccessToken {
		t.Fatal("durable create result lost")
	}
	restored, e := h.client.RestoreSandbox(ctx, snapshot.ID, h.request())
	mustOK(t, e)
	if restored.EnvVars["PRIVATE_VALUE"] != "restored-value" || restored.Metadata["source"] != "captured" {
		t.Fatal("source-independent full fork specification lost")
	}
	_, e = h.client.Instance(ctx, source.ID)
	if !errors.Is(e, ErrNotFound) {
		t.Fatal("retired source reappeared")
	}
}
func TestUnknownGuestDoesNotPoisonReadyCatalog(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ready, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		h.agent.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: false, started: true}}
		_, e = s.Create(context.Background(), h.request())
		requirePending(t, e)
		page, e := s.Instances(context.Background(), CatalogRequest{})
		mustOK(t, e)
		if !page.Complete || page.Running != 1 || len(page.Items) != 1 || page.Items[0].ID != ready.ID {
			t.Fatal("one unknown guest poisoned unrelated catalog")
		}
		_, e = s.Instance(context.Background(), ready.ID)
		mustOK(t, e)
	})
}
