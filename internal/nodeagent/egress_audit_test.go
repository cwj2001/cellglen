package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestEgressAuditCommandUnion(t *testing.T) {
	q := command{Operation: "egressAudit", Audit: &EgressAuditQuery{SandboxID: "sandbox-a", Limit: 25}}
	if !validCommand(q) {
		t.Fatal("valid audit query rejected")
	}
	b, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var decoded command
	if err = json.Unmarshal(b, &decoded); err != nil || decoded.Audit == nil || !validCommand(decoded) {
		t.Fatal("audit wire roundtrip", err)
	}
	q.ID = "sandbox-a"
	if validCommand(q) {
		t.Fatal("accepted mixed audit command")
	}
	for _, operation := range []string{"info", "create", "remove", "diagnostics"} {
		if validCommand(command{Operation: operation, Audit: &EgressAuditQuery{SandboxID: "sandbox-a"}}) {
			t.Fatal("audit payload crossed command union")
		}
	}
}
func TestEgressAuditResultBounds(t *testing.T) {
	q := EgressAuditQuery{SandboxID: "sandbox-a", Limit: 1}
	r := EgressAuditResult{Page: egressaudit.Page{Version: 1, Records: []egressaudit.Record{}}}
	if !ValidateEgressAudit(q, r) {
		t.Fatal("empty retained page rejected")
	}
	r.Page.NextCursor = string(make([]byte, 2049))
	if ValidateEgressAudit(q, r) {
		t.Fatal("oversized cursor accepted")
	}
	r.Page.NextCursor = ""
	r.Page.Counters.Intervals = []egressaudit.LossInterval{{Reason: "private raw error"}}
	if ValidateEgressAudit(q, r) {
		t.Fatal("unsafe loss projection accepted")
	}
}

func TestAuditDiagnosticsRetainPersistenceFailureAcrossRecovery(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	fault, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "egress-audit.sqlite"))
	mustOK(t, err)
	defer fault.Close()
	_, err = fault.Exec("CREATE TRIGGER audit_write_failure BEFORE INSERT ON metadata BEGIN SELECT RAISE(FAIL,'fixture write failure'); END")
	mustOK(t, err)
	now := time.Now().UTC()
	if _, err := h.agent.egressAudit.store.Put(ctx, egressaudit.Record{SandboxID: instance.ID, First: now, Last: now, Count: 1}); err == nil {
		t.Fatal("write-failure fixture did not fail persistence")
	}
	for _, available := range []bool{false, true} {
		if available {
			_, err := fault.Exec("DROP TRIGGER audit_write_failure")
			mustOK(t, err)
			mustOK(t, h.agent.egressAudit.store.CheckPersistence(ctx))
		}
		result, err := h.client.EgressAudit(ctx, EgressAuditQuery{SandboxID: instance.ID, Limit: 25})
		mustOK(t, err)
		if result.Page.Counters.PersistenceAvailable != available {
			t.Fatalf("persistence availability lost in authenticated diagnostic round trip: want %v", available)
		}
		retained := false
		for _, interval := range result.Page.Counters.Intervals {
			retained = retained || interval.Reason == "persistence_unavailable"
		}
		if !retained {
			t.Fatal("diagnostic page dropped the persistence-loss interval")
		}
		metric := "sandbox_node_egress_audit_persistence_available 0"
		if available {
			metric = "sandbox_node_egress_audit_persistence_available 1"
		}
		if !strings.Contains(egressaudit.RenderMetrics(result.Page.Counters), metric) {
			t.Fatal("diagnostic metrics unavailable after persistence failure/recovery")
		}
	}
}

func TestEgressCounterPollsStaggerAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A saturated pool records each attempted poll without spawning a helper.
		r := &egressAuditRuntime{store: &egressaudit.Store{}, counterSlots: make(chan struct{}, 1)}
		r.counterSlots <- struct{}{}
		a := &Agent{egressAudit: r}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		for _, slot := range []int{30, 31} {
			go a.pollEgressCounters(ctx, "", "", slot, firecracker.NetworkReceipt{})
		}
		delayed, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.pollEgressCounters(delayed, "", "", 29, firecracker.NetworkReceipt{})
		}()
		synctest.Wait()
		stop()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("poller did not exit during its initial delay")
		}
		// Slot 30 polls at 1s, 31s; slot 31 polls at 2s, 32s (both strictly within
		// the first 30s baseline period, staggered 1s apart).
		for i, seconds := range []int{1, 1, 29, 1} {
			time.Sleep(time.Duration(seconds) * time.Second)
			synctest.Wait()
			if got := r.store.Snapshot().Unknown; got != uint64(i+1) {
				t.Fatalf("got %d poll attempts, want %d", got, i+1)
			}
		}
	})
}

func TestEgressAuditPersistenceProbeToleratesBriefWriteContention(t *testing.T) {
	if egressAuditPersistenceProbeTimeout < time.Second {
		t.Fatalf("probe timeout %v too short under high-concurrency SQLite WAL contention", egressAuditPersistenceProbeTimeout)
	}
	h := recoveryHarness(t)
	ctx := context.Background()
	// Hold a brief SQLite IMMEDIATE transaction (>100ms old timeout, <1s new timeout)
	// to prove concurrent audit writes do not falsely trip egress_audit_unavailable.
	contender, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "egress-audit.sqlite")+"?_busy_timeout=5000")
	mustOK(t, err)
	defer contender.Close()
	tx, err := contender.Begin()
	mustOK(t, err)
	_, err = tx.Exec("UPDATE metadata SET body=body WHERE id=-1")
	mustOK(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(200 * time.Millisecond)
		_ = tx.Rollback()
	}()
	err = h.agent.checkEgressAuditPersistence(ctx)
	<-done
	if err != nil {
		t.Fatalf("persistence probe failed under 200ms write contention: %v", err)
	}
}
