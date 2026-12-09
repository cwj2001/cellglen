package worker

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestResourceResponsibilityRetainsLatchedLedgerError(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "pool"), Guaranteed, 1<<30, numericReader())
	n.mu.Lock()
	n.ledgerErr = errors.New("ledger read unknown")
	n.mu.Unlock()
	retained, err := n.HasResponsibility()
	if err == nil || !retained {
		t.Fatal("unknown durable ledger was treated as empty")
	}
}
func TestResourceResponsibilityRetainsEveryInMemoryClaim(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "pool"), Guaranteed, 1<<30, numericReader())
	assertRetained := func() {
		t.Helper()
		retained, err := n.HasResponsibility()
		if err != nil || !retained {
			t.Fatalf("live in-memory responsibility disappeared: retained=%t error=%v", retained, err)
		}
	}
	n.mu.Lock()
	n.pending = 1
	n.mu.Unlock()
	assertRetained()
	n.mu.Lock()
	n.pending = 0
	n.claims["unresolved"] = &StartupClaim{}
	n.mu.Unlock()
	assertRetained()
	n.mu.Lock()
	delete(n.claims, "unresolved")
	n.starting["unresolved"] = &startingRun{}
	n.mu.Unlock()
	assertRetained()
	n.mu.Lock()
	delete(n.starting, "unresolved")
	n.queue = append(n.queue, &resourceWaiter{ctx: context.Background(), cpu: 1 << 60, memory: 1 << 60, done: make(chan struct{})})
	n.mu.Unlock()
	assertRetained()
	n.mu.Lock()
	n.queue = nil
	n.mu.Unlock()
	retained, err := n.HasResponsibility()
	if err != nil || retained {
		t.Fatalf("cleared in-memory responsibility remained: retained=%t error=%v", retained, err)
	}
}
