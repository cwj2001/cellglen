package nodeagent

import (
	"context"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"strings"
	"testing"
)

func TestAcceptedEgressDigestReplay(t *testing.T) {
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	request := command{Operation: "create", Key: "egress-create", Create: &CreateRequest{ID: "instance"}}
	accepted := request
	accepted.AcceptedEgress = &policy
	raw, err := json.Marshal(accepted)
	if err != nil {
		t.Fatal(err)
	}
	restored, ok := acceptedCommand(raw, digestPayload(raw), request)
	if !ok || restored.AcceptedEgress == nil || restored.AcceptedEgress.Digest != policy.Digest {
		t.Fatal("replay lost accepted policy")
	}
	enabled := true
	changed := *request.Create
	changed.Egress.Internet = &enabled
	request.Create = &changed
	if _, ok := acceptedCommand(raw, digestPayload(raw), request); ok {
		t.Fatal("changed request reused accepted operation")
	}
}

func TestInstanceAndSnapshotEgressCodec(t *testing.T) {
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	instance := instanceWire(core.Instance{ID: "instance", AccessToken: "token", Egress: policy})
	raw, err := json.Marshal(instance)
	if err != nil {
		t.Fatal(err)
	}
	var got instanceDTO
	if err := json.Unmarshal(raw, &got); err != nil || got.Egress.Digest != policy.Digest {
		t.Fatalf("instance capture: %v", err)
	}
	snapshot := snapshotWire(core.Snapshot{ID: "snapshot", AccessToken: "token", Egress: policy})
	raw, err = json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var gotSnapshot snapshotDTO
	if err := json.Unmarshal(raw, &gotSnapshot); err != nil || gotSnapshot.Egress.Digest != policy.Digest {
		t.Fatalf("snapshot capture: %v", err)
	}
	instance.Egress.Digest = "tampered"
	raw, err = json.Marshal(instance)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &got) == nil {
		t.Fatal("tampered capture accepted")
	}
}

func TestEgressReceiptBindingRequiresBirthAndAcceptedPolicy(t *testing.T) {
	h := recoveryHarness(t)
	instance, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	receipt := firecracker.NetworkReceipt{Version: 1, Birth: "fixture-birth",
		BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1,
		PolicyDigest: instance.Egress.Digest, CompilerVersion: 1,
		PlanDigest: strings.Repeat("0", 64), EnforcementDigest: strings.Repeat("1", 64), Generation: 1}
	mustOK(t, h.agent.BindEgressReceipt(instance.ID, 1, receipt))
	id, digest, ok := h.agent.egressBindingForSlot(1, receipt.Birth)
	if !ok || id != instance.ID || digest != instance.Egress.Digest {
		t.Fatal("matching receipt lost its accepted journal binding")
	}
	if _, _, ok := h.agent.egressBindingForSlot(1, "another-birth"); ok {
		t.Fatal("reused slot attributed to an old birth")
	}
	draining, cancel := context.WithCancel(t.Context())
	cancel()
	collector := &Agent{journal: h.agent.journal, lifeCtx: draining}
	if id, digest, ok := collector.egressBindingForSlot(1, receipt.Birth); !ok || id != instance.ID || digest != receipt.PolicyDigest {
		t.Fatal("NFLOG drain lost a valid binding after agent cancellation")
	}
	receipt.PolicyDigest = strings.Repeat("f", 64)
	if h.agent.BindEgressReceipt(instance.ID, 1, receipt) == nil {
		t.Fatal("foreign policy receipt bound to accepted instance")
	}
	mustOK(t, h.client.Remove(context.Background(), instance.ID))
	if _, _, ok := h.agent.egressBindingForSlot(1, "fixture-birth"); ok {
		t.Fatal("retired binding remained attributable")
	}
}

func TestCeilingChangeFencesAdmissionButPreservesAcceptedWork(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	request := h.request()
	request.OperationID = "ceiling-custody"
	instance, err := h.client.Create(ctx, request)
	mustOK(t, err)
	var original []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressCustody'").Scan(&original))
	h.agent.mu.Lock()
	err = h.agent.acceptEgressCeilingWithEvidenceLocked(ctx, strings.Repeat("f", 64), nil)
	reason, slots := h.agent.egressAdmissionFence, h.agent.placementSlotsLocked()
	h.agent.mu.Unlock()
	mustOK(t, err)
	if reason != "egress_ceiling_changed_requires_drain" || slots != 0 {
		t.Fatal("ceiling change with retained execution did not close admission")
	}
	replayed, err := h.client.Create(ctx, request)
	mustOK(t, err)
	if replayed.ID != instance.ID || replayed.Egress.Digest != instance.Egress.Digest {
		t.Fatal("ceiling fence changed an accepted operation")
	}
	if _, err := h.client.Create(ctx, h.request()); !NotAccepted(err) {
		t.Fatal("new work bypassed ceiling fence")
	}
	var retained []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressCustody'").Scan(&retained))
	if string(original) != string(retained) {
		t.Fatal("fenced ceiling change rewrote accepting custody")
	}
	mustOK(t, h.client.Remove(ctx, instance.ID))
	h.agent.mu.Lock()
	err = h.agent.acceptEgressCeilingWithEvidenceLocked(ctx, strings.Repeat("f", 64), nil)
	reason = h.agent.egressAdmissionFence
	h.agent.mu.Unlock()
	mustOK(t, err)
	if reason != "" {
		t.Fatal("drained journal could not accept changed ceiling")
	}
}

func TestRetainedCapturePreventsCeilingCustodyChange(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	_, err = h.client.Capture(ctx, instance.ID, "ceiling-capture")
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, instance.ID))
	h.agent.mu.Lock()
	err = h.agent.acceptEgressCeilingWithEvidenceLocked(ctx, strings.Repeat("e", 64), nil)
	reason := h.agent.egressAdmissionFence
	h.agent.mu.Unlock()
	mustOK(t, err)
	if reason != "egress_ceiling_changed_requires_drain" {
		t.Fatal("retained local capture did not retain its ceiling custody")
	}
}

func TestUnavailableAuditPersistenceRefusesNewCreateBeforeExecution(t *testing.T) {
	h := recoveryHarness(t)
	mustOK(t, h.agent.egressAudit.store.Close())
	_, err := h.client.Create(context.Background(), h.request())
	if !NotAccepted(err) {
		t.Fatalf("known unavailable audit persistence admitted new execution: %v", err)
	}
	h.engine.mu.Lock()
	starts := h.engine.starts
	h.engine.mu.Unlock()
	if starts != 0 {
		t.Fatal("audit persistence refusal happened after guest execution")
	}
}

func TestAuditPersistenceFailureDoesNotDowngradeAcceptedExecution(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	request := h.request()
	request.OperationID = "audit-existing"
	original, err := h.client.Create(ctx, request)
	mustOK(t, err)
	mustOK(t, h.agent.egressAudit.store.Close())
	replayed, err := h.client.Create(ctx, request)
	mustOK(t, err)
	if replayed.ID != original.ID || replayed.Egress.Digest != original.Egress.Digest {
		t.Fatal("audit failure changed accepted execution or policy")
	}
	if _, err := h.client.Create(ctx, h.request()); !NotAccepted(err) {
		t.Fatal("new create ignored known persistence failure")
	}
	h.engine.mu.Lock()
	_, running := h.engine.live[original.ID]
	h.engine.mu.Unlock()
	if !running {
		t.Fatal("audit failure removed an existing guest")
	}
}

func TestStaleForegroundPlanCannotClearNewerDrainFence(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	_, err := h.client.Create(ctx, h.request())
	mustOK(t, err)

	h.agent.mu.Lock()
	staleGen := h.agent.egressCeilingGen
	saved, err := readEgressCustody(ctx, h.agent.journal.reader())
	mustOK(t, err)
	// Concurrent Create B observes an incompatible ceiling C2 and sets the drain fence
	// while retaining C1 in SQLite.
	mustOK(t, h.agent.acceptEgressCeilingWithEvidenceLocked(ctx, strings.Repeat("f", 64), nil))
	if h.agent.egressAdmissionFence != "egress_ceiling_changed_requires_drain" {
		h.agent.mu.Unlock()
		t.Fatalf("expected drain fence, got %q", h.agent.egressAdmissionFence)
	}
	// Stale Create A re-enters with its older C1 plan and older ceilingGen:
	// it must be rejected and MUST NOT clear the newer drain fence.
	err = h.agent.checkAdmissionCeilingLocked(ctx, saved.CeilingDigest, staleGen, saved, nil)
	fenceAfter := h.agent.egressAdmissionFence
	h.agent.mu.Unlock()
	if err == nil {
		t.Fatal("stale foreground plan was accepted across a newer drain fence")
	}
	if fenceAfter != "egress_ceiling_changed_requires_drain" {
		t.Fatalf("stale foreground plan cleared newer drain fence: got %q", fenceAfter)
	}
}
