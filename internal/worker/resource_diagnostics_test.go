package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

const resourceDiagnosticCanary = "private-resource-owner-reason-error-canary"

func diagnosticResourcePool(t *testing.T) (*NodeResources, *numericResources) {
	t.Helper()
	r := numericReader()
	// A long observer cadence makes the cached-frame provenance and absence of
	// diagnostic sampling deterministic without replacing the real ledger.
	n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: Guaranteed, MemoryPoolBytes: 2 << 30}, r, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	n.mu.Lock()
	n.frame = r.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	return n, r
}

func assertResourceDiagnosticSafe(t *testing.T, s diagnostics.Capacity) {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > diagnostics.MaxResponseBytes || bytes.Contains(b, []byte(resourceDiagnosticCanary)) {
		t.Fatal("capacity diagnostic exceeded its bound or disclosed private authority data")
	}
	if !reflect.DeepEqual(s.Unsupported, []string{"disk", "io", "processes", "file_descriptors", "network"}) {
		t.Fatal("unsupported physical bounds were hidden or advertised as enforced")
	}
	if (s.Availability == "unavailable" || s.ReasonCode == "ledger_unavailable") && s.TrackedResidents != nil {
		t.Fatal("missing or failed resident observation was exposed as a numeric count")
	}
}

func TestResourceDiagnosticSnapshotReadsCachedFrameAndAccountingOnly(t *testing.T) {
	n, reader := diagnosticResourcePool(t)
	ctx := context.Background()
	claim, err := n.Acquire(ctx, "tracked-private", "/"+resourceDiagnosticCanary, 1000, 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	// A resident reason is private per-SID bookkeeping, never a public reason.
	if _, err = n.db.Exec("UPDATE resident SET reason=?", resourceDiagnosticCanary); err != nil {
		t.Fatal(err)
	}
	before := n.Admission(1000, 512<<20)
	n.mu.Lock()
	frameAt, committed, pending, cpu := n.frame.at, n.committed, n.pending, n.cpu
	claims, starting, waiting := len(n.claims), len(n.starting), len(n.queue)
	n.mu.Unlock()
	reader.mu.Lock()
	lastSample := reader.old
	reader.mu.Unlock()
	var changes int64
	if err = n.db.QueryRow("SELECT total_changes()").Scan(&changes); err != nil {
		t.Fatal(err)
	}
	if _, err = n.db.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		for _, observe := range []func(context.Context) diagnostics.Capacity{n.ObserveCapacity, n.DiagnosticSnapshot} {
			s := observe(ctx)
			assertResourceDiagnosticSafe(t, s)
			if s.Availability != "available" || s.Stale || !s.ObservedAt.Equal(frameAt) || s.CommittedMemoryBytes != 512<<20 || s.PendingMemoryBytes != 512<<20 || s.ClaimedCPUMilli != 1000 || s.AvailableCPUMilli != 3000 || s.AvailableMemoryBytes != 1536<<20 {
				t.Fatalf("capacity projection sampled, lost accounting, or changed admission geometry: %+v", s)
			}
		}
		s := n.ObserveCapacity(ctx)
		if s.TrackedResidents != nil {
			t.Fatal("cached capacity inferred a resident count from claims")
		}
		s = n.DiagnosticSnapshot(ctx)
		if s.TrackedResidents == nil || *s.TrackedResidents != 1 {
			t.Fatalf("diagnostic lost separately observed resident count: %+v", s)
		}
	}
	var afterChanges int64
	if err = n.db.QueryRow("SELECT total_changes()").Scan(&afterChanges); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	unchanged := n.frame.at.Equal(frameAt) && n.committed == committed && n.pending == pending && n.cpu == cpu && len(n.claims) == claims && len(n.starting) == starting && len(n.queue) == waiting && n.ledgerErr == nil && n.claims["tracked-private"] == claim
	n.mu.Unlock()
	reader.mu.Lock()
	unsampled := reader.old == lastSample
	reader.mu.Unlock()
	if !unchanged || !unsampled || changes != afterChanges || n.Admission(1000, 512<<20) != before {
		t.Fatal("read-only capacity changed sampling/admission/ledger authority")
	}
}

func TestResourceDiagnosticSnapshotExplicitStaleMissingAndUnavailable(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	original := n.frame
	for _, tc := range []struct {
		name, reason string
		mutate       func()
		stale        bool
	}{
		{"stale", "resource_stale", func() { n.frame.at = time.Now().Add(-4 * n.cadence) }, true},
		{"missing", "resource_missing", func() { n.frame.at = time.Time{} }, true},
		{"reader-error", "resource_unavailable", func() { n.frame.err = errors.New(resourceDiagnosticCanary) }, false},
		{"private-reason", "resource_unavailable", func() { n.frame.reason = resourceDiagnosticCanary }, false},
		{"memory-shrink", "memory_limit_shrank", func() { n.frame.memoryTotal = systemReserveBytes + n.cfg.MemoryPoolBytes - 1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n.mu.Lock()
			n.frame = original
			tc.mutate()
			at := n.frame.at
			n.publishCapacityLocked()
			n.mu.Unlock()
			for _, observe := range []func(context.Context) diagnostics.Capacity{n.ObserveCapacity, n.DiagnosticSnapshot} {
				s := observe(context.Background())
				assertResourceDiagnosticSafe(t, s)
				if s.Availability != "partial" || s.ReasonCode != tc.reason || s.Stale != tc.stale || !s.ObservedAt.Equal(at) || s.AvailableCPUMilli != 4000 || s.AvailableMemoryBytes != 2<<30 {
					t.Fatalf("unavailable observation fabricated a fresh/complete sample or lost cached headroom: %+v", s)
				}
			}
		})
	}
	n.mu.Lock()
	n.frame = original
	n.publishCapacityLocked()
	n.mu.Unlock()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, observe := range []func(context.Context) diagnostics.Capacity{n.ObserveCapacity, n.DiagnosticSnapshot} {
		s := observe(cancelled)
		assertResourceDiagnosticSafe(t, s)
		if s.Availability != "unavailable" || s.ReasonCode != "request_cancelled" || !s.ObservedAt.IsZero() {
			t.Fatal("cancelled capacity read was not explicit")
		}
	}
	var absent *NodeResources
	for _, ctx := range []context.Context{context.Background(), cancelled} {
		for _, observe := range []func(context.Context) diagnostics.Capacity{absent.ObserveCapacity, absent.DiagnosticSnapshot} {
			s := observe(ctx)
			assertResourceDiagnosticSafe(t, s)
			if s.Availability != "unavailable" || s.ReasonCode != "resource_missing" || !s.ObservedAt.IsZero() {
				t.Fatal("absent authority became zero-capacity success")
			}
		}
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	s := n.ObserveCapacity(context.Background())
	assertResourceDiagnosticSafe(t, s)
	if s.Availability != "partial" || s.ReasonCode != "resource_closed" || !s.ObservedAt.Equal(original.at) || s.TrackedResidents != nil {
		t.Fatalf("closed cached authority lost its frame or looked available: %+v", s)
	}
	s = n.DiagnosticSnapshot(context.Background())
	assertResourceDiagnosticSafe(t, s)
	if s.Availability != "partial" || s.ReasonCode != "ledger_unavailable" || !s.ObservedAt.Equal(original.at) {
		t.Fatalf("closed diagnostic ledger changed its existing failure mapping: %+v", s)
	}
}

func TestResourceDiagnosticSQLFailureAndCancellationNeverLatchLedgerError(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	before := n.Admission(1000, 512<<20)
	conn, err := n.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	s := n.DiagnosticSnapshot(ctx)
	conn.Close()
	assertResourceDiagnosticSafe(t, s)
	if s.Availability != "partial" || s.ReasonCode != "ledger_unavailable" || s.ObservedAt.IsZero() || time.Since(start) > time.Second {
		t.Fatal("bounded ledger connection wait erased useful cached frame or exceeded budget")
	}
	if n.ledgerErr != nil || n.Admission(1000, 512<<20) != before {
		t.Fatal("cancelled diagnostic SQL latched an admission failure")
	}
	if _, err = n.db.Exec("ALTER TABLE resident RENAME TO hidden_resident"); err != nil {
		t.Fatal(err)
	}
	s = n.DiagnosticSnapshot(context.Background())
	assertResourceDiagnosticSafe(t, s)
	if s.Availability != "partial" || s.ReasonCode != "ledger_unavailable" || n.ledgerErr != nil || n.Admission(1000, 512<<20) != before {
		t.Fatal("failed diagnostic SQL changed sticky admission authority")
	}
	cached := n.ObserveCapacity(context.Background())
	assertResourceDiagnosticSafe(t, cached)
	if cached.Availability != "available" || cached.TrackedResidents != nil || cached.AvailableCPUMilli != 4000 || cached.AvailableMemoryBytes != 2<<30 {
		t.Fatalf("diagnostic SQL failure contaminated cached authority: %+v", cached)
	}
	// Existing sticky authority errors must also remain exactly as recorded.
	sentinel := errors.New(resourceDiagnosticCanary)
	n.mu.Lock()
	n.ledgerErr = sentinel
	n.publishCapacityLocked()
	n.mu.Unlock()
	for _, observe := range []func(context.Context) diagnostics.Capacity{n.ObserveCapacity, n.DiagnosticSnapshot} {
		s = observe(context.Background())
		assertResourceDiagnosticSafe(t, s)
		n.mu.Lock()
		unchanged := n.ledgerErr == sentinel
		n.mu.Unlock()
		if s.Availability != "partial" || s.ReasonCode != "ledger_unavailable" || !unchanged {
			t.Fatal("capacity observation replaced existing sticky ledger failure")
		}
	}
}
