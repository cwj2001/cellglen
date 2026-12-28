package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type restartAuditEngine struct {
	*stateEngine
	ceiling    egress.Ceiling
	id, helper string
	receipt    firecracker.NetworkReceipt
	attach     func(context.Context, string, string, int, firecracker.NetworkReceipt) error
}

func (e *restartAuditEngine) PlanEgress(_ context.Context, _ string, request egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	return egress.Resolve(e.ceiling, request)
}
func (e *restartAuditEngine) SetEgressAuditObserver(attach func(context.Context, string, string, int, firecracker.NetworkReceipt) error, _ func(int, string)) error {
	e.attach = attach
	return attach(context.Background(), e.helper, e.id, 1, e.receipt)
}

func auditRestartFixture(t *testing.T, helperError string) (*harness, *restartAuditEngine, core.Instance, CreateRequest) {
	h := recoveryHarness(t)
	ctx := context.Background()
	h.engine.mu.Lock()
	h.engine.version = "0.11.0"
	h.engine.mu.Unlock()
	engine := &restartAuditEngine{stateEngine: h.engine, ceiling: egress.Ceiling{Version: 1, Mode: egress.Allowlist, Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}}}
	h.agent.mu.Lock()
	h.agent.engine = engine
	err := h.agent.loadEgressCustody(ctx)
	h.agent.mu.Unlock()
	mustOK(t, err)
	request := h.request()
	enabled := true
	request.Egress.Internet = &enabled
	original, err := h.client.Create(ctx, request)
	mustOK(t, err)
	engine.id = original.ID
	engine.receipt = firecracker.NetworkReceipt{Version: 1, Birth: "original-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1, PolicyDigest: original.Egress.Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("a", 64), EnforcementDigest: strings.Repeat("b", 64), Generation: 1}
	bin := t.TempDir()
	mustOK(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nprintf '%s' \"$RESTART_AUDIT_ERROR\" >&2\nexit 1\n"), 0700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("RESTART_AUDIT_ERROR", helperError)
	engine.helper = filepath.Join(bin, "unavailable-helper")
	h.stop()
	engine.ceiling = egress.Ceiling{Version: 1, Mode: egress.Deny}
	return h, engine, original, request
}

type concurrentAuditEngine struct {
	*stateEngine
	instances []core.Instance
}

func (e *concurrentAuditEngine) SetEgressAuditObserver(attach func(context.Context, string, string, int, firecracker.NetworkReceipt) error, _ func(int, string)) error {
	return startup.Check(len(e.instances), 16, func(i int) error {
		instance := &e.instances[i]
		receipt := domainTestReceipt(instance.ID, instance.Egress.Digest)
		if i%2 == 0 {
			receipt.Generation = 0 // integrity failure, not just an unavailable reader
		}
		return attach(context.Background(), "/helper", instance.ID, i+1, receipt)
	})
}

func TestConcurrentStartupAuditFailuresKeepPerSlotFences(t *testing.T) {
	h := recoveryHarness(t)
	engine := &concurrentAuditEngine{stateEngine: h.engine}
	for range 6 {
		instance, err := h.client.Create(t.Context(), h.request())
		mustOK(t, err)
		engine.instances = append(engine.instances, instance)
	}
	before := h.agent.egressAudit.store.Snapshot().Unknown
	h.stop()
	t.Setenv("PATH", t.TempDir()) // make the audit helper unavailable
	a, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer a.Close()
	// Opening the store contributes one restart loss independently of attach.
	want := before + 1 + uint64(len(engine.instances))
	if got := a.egressAudit.store.Snapshot().Unknown; got != want {
		t.Fatalf("unknown losses: before=%d after=%d, want one restart and %d failed attachments", before, got, len(engine.instances))
	}
	for i, instance := range engine.instances {
		page, err := a.EgressAudit(t.Context(), EgressAuditQuery{SandboxID: instance.ID, Limit: 1})
		mustOK(t, err)
		if !page.Page.AttachmentUnavailable || page.Page.Counters.Unknown != want {
			t.Fatalf("missing attachment loss for slot %d", i+1)
		}
		a.mu.Lock()
		fenced := a.egressIntegrityFencedLocked(instance.ID)
		a.mu.Unlock()
		if fenced != (i%2 == 0) {
			t.Fatalf("slot %d: integrity fence = %t", i+1, fenced)
		}
	}
}

func TestChangedCeilingAndSlotAuditFailureDoNotAbortExistingAuthority(t *testing.T) {
	h, engine, original, request := auditRestartFixture(t, "")
	ctx := context.Background()
	reopened, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer reopened.Close()
	reopened.mu.Lock()
	reason := reopened.egressAdmissionFence
	reopened.mu.Unlock()
	if reason != "egress_ceiling_changed_requires_drain" {
		t.Fatal("changed ceiling did not fence new admission")
	}
	current, err := reopened.Instance(ctx, original.ID)
	mustOK(t, err)
	if current.ID != original.ID || current.Egress.Digest != original.Egress.Digest || current.AccessToken != original.AccessToken {
		t.Fatal("reopen replaced existing captured execution")
	}
	next := request
	next.ID, err = reopened.newID(false)
	mustOK(t, err)
	if _, err := reopened.Create(ctx, next); !NotAccepted(err) {
		t.Fatalf("new execution bypassed changed-ceiling custody: %v", err)
	}
	page, err := reopened.EgressAudit(ctx, EgressAuditQuery{SandboxID: original.ID, Limit: 25})
	mustOK(t, err)
	if !page.Page.AttachmentUnavailable || page.Page.LostCountKnown {
		t.Fatal("per-sandbox degraded audit state was not visible without revoking execution authority")
	}
	unknown := false
	for _, interval := range reopened.egressAudit.store.Snapshot().Intervals {
		unknown = unknown || interval.Reason == "attach"
	}
	if !unknown {
		t.Fatal("failed per-slot startup attachment lost its unknown interval")
	}
	if err := engine.attach(ctx, engine.helper, engine.id, 1, engine.receipt); err == nil {
		t.Fatal("startup tolerance leaked into future pre-boot attachment")
	}
	mustOK(t, reopened.Remove(ctx, original.ID))
	engine.mu.Lock()
	_, running := engine.live[original.ID]
	engine.mu.Unlock()
	if running {
		t.Fatal("audit-degraded existing execution could not be deleted")
	}
	reopened.egressAudit.mu.Lock()
	retained := len(reopened.egressAudit.degraded)
	reopened.egressAudit.mu.Unlock()
	if retained != 0 {
		t.Fatal("removed binding retained a degraded audit entry")
	}
}

type ceilingSuspensionEngine struct {
	*suspensionStateEngine
	ceiling egress.Ceiling
}

func (e *ceilingSuspensionEngine) PlanEgress(_ context.Context, _ string, request egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	return egress.Resolve(e.ceiling, request)
}

func TestResidentResumeKeepsAppliedPolicyButHibernateRestoreUsesCurrentCeiling(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, model *suspensionStateEngine, service Service, _ bool) {
		ctx := context.Background()
		engine := &ceilingSuspensionEngine{suspensionStateEngine: model,
			ceiling: egress.Ceiling{Version: 1, Mode: egress.Allowlist, Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}}}
		h.agent.mu.Lock()
		h.agent.engine = engine
		err := h.agent.loadEgressCustody(ctx)
		h.agent.mu.Unlock()
		mustOK(t, err)
		request := h.request()
		enabled := true
		request.Egress.Internet = &enabled
		original, err := service.Create(ctx, request)
		mustOK(t, err)
		extension := service.(SuspensionService)
		_, err = extension.Suspend(ctx, original.ID, "resident", "ceiling-pause")
		mustOK(t, err)
		engine.ceiling = egress.Ceiling{Version: 1, Mode: egress.Deny}
		h.agent.mu.Lock()
		err = h.agent.loadEgressCustody(ctx)
		h.agent.mu.Unlock()
		mustOK(t, err)
		resumed, err := extension.Resume(ctx, original.ID, "ceiling-resident-resume")
		mustOK(t, err)
		if resumed.Egress.Digest != original.Egress.Digest {
			t.Fatal("resident resume replaced the already applied capture")
		}
		_, err = extension.Suspend(ctx, original.ID, "hibernate", "ceiling-hibernate")
		mustOK(t, err)
		if _, err := extension.Resume(ctx, original.ID, "ceiling-new-restore"); !NotAccepted(err) {
			t.Fatalf("new hibernate restore bypassed incompatible current ceiling: %v", err)
		}
		mustOK(t, service.Remove(ctx, original.ID))
	})
}

func TestAuditIntegrityFailuresFenceBindingButKeepNodeAndDeletionAvailable(t *testing.T) {
	for _, helperError := range []string{
		"installed network policy mismatch\n",
		"network namespace identity mismatch\n",
		"network policy receipt missing or incompatible\n",
	} {
		t.Run(strings.TrimSpace(helperError), func(t *testing.T) {
			h, engine, original, _ := auditRestartFixture(t, helperError)
			ctx := context.Background()
			reopened, err := New(h.cfg, engine, h.resources)
			mustOK(t, err)
			defer reopened.Close()
			current, readErr := reopened.Instance(ctx, original.ID)
			if readErr == nil || current.State != "unknown" {
				t.Fatalf("integrity failure remained ready after startup recovery: state=%s err=%v", current.State, readErr)
			}
			if _, _, err := reopened.DataTarget(ctx, original.ID, original.AccessToken, core.EnvdPort); err == nil {
				t.Fatal("integrity-fenced binding retained data-plane access")
			}
			if _, err := reopened.Capture(ctx, original.ID, "integrity-blocked-capture"); err == nil {
				t.Fatal("integrity-fenced binding admitted a new effect")
			}
			engine.mu.Lock()
			captures := engine.captures
			engine.mu.Unlock()
			if captures != 0 {
				t.Fatal("integrity refusal happened after native capture")
			}
			mustOK(t, reopened.Remove(ctx, original.ID))
			engine.mu.Lock()
			_, running := engine.live[original.ID]
			engine.mu.Unlock()
			if running {
				t.Fatal("integrity-fenced execution could not be deleted")
			}
		})
	}
}

func TestRetiredBindingsDoNotAccumulateAuditDegradation(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	for range 20 {
		instance, err := h.client.Create(ctx, h.request())
		mustOK(t, err)
		h.agent.recordAuditAttachmentFailure(instance.ID, 1, "retired-birth", errors.New("reader unavailable"))
		mustOK(t, h.client.Remove(ctx, instance.ID))
		// A late callback after confirmed retirement may not recreate history.
		h.agent.recordAuditAttachmentFailure(instance.ID, 1, "retired-birth", errors.New("late reader error"))
		h.agent.egressAudit.mu.Lock()
		count := len(h.agent.egressAudit.degraded) + len(h.agent.egressAudit.integrity) + len(h.agent.egressAudit.streams)
		h.agent.egressAudit.mu.Unlock()
		if count != 0 {
			t.Fatal("audit maps grew with removed-binding history")
		}
	}
}

func TestPlannedAuditDetachIgnoresLateReaderEOF(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	life, cancel := context.WithCancel(ctx)
	stream := &egressAuditStream{id: instance.ID, slot: 1, birth: "planned-birth", cancel: cancel, life: life}
	r := h.agent.egressAudit
	r.mu.Lock()
	r.streams[stream.birth] = stream
	r.degraded[instance.ID] = egressAuditProblem{slot: 1, birth: stream.birth}
	r.mu.Unlock()
	h.agent.DetachEgressAudit(1, stream.birth)
	h.agent.finishEgressAuditStream(stream, io.EOF)
	r.mu.Lock()
	count := len(r.streams) + len(r.degraded)
	r.mu.Unlock()
	if count != 0 || life.Err() == nil {
		t.Fatal("planned detach/late EOF recreated degraded state")
	}
}

func TestCeilingFenceHasFixedPrivateAdmissionAndDiagnosticReason(t *testing.T) {
	h, engine, _, request := auditRestartFixture(t, "")
	ctx := context.Background()
	reopened, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer reopened.Close()
	info, err := reopened.Info(ctx)
	mustOK(t, err)
	raw, err := json.Marshal(info)
	mustOK(t, err)
	if !strings.Contains(string(raw), `"reasonCode":"egress_ceiling_changed_requires_drain"`) {
		t.Fatalf("private closed CreateGate omitted its fixed ceiling-custody reason: %s", raw)
	}
	bad := info
	bad.AdmissionReasonCode = "PRIVATE_UNBOUNDED_NOT_A_REASON"
	if ValidatePlacementInfo(bad) == nil {
		t.Fatal("private Info accepted an arbitrary admission-reason string")
	}
	observation, err := reopened.Diagnostics(ctx, diagnostics.Query{Kind: "summary"})
	mustOK(t, err)
	raw, err = json.Marshal(observation)
	mustOK(t, err)
	if !strings.Contains(string(raw), `"admissionReasonCode":"egress_ceiling_changed_requires_drain"`) {
		t.Fatalf("operator diagnostics omitted private admission reason: %s", raw)
	}
	request.ID, err = reopened.newID(false)
	mustOK(t, err)
	_, err = reopened.Create(ctx, request)
	var refusal *Error
	if !NotAccepted(err) || !errors.As(err, &refusal) || refusal.Code != "egress_ceiling_changed_requires_drain" {
		t.Fatalf("private create did not retain definite admission reason: %v", err)
	}
	snapshotID, err := reopened.newID(true)
	mustOK(t, err)
	request.ID, err = reopened.newID(false)
	mustOK(t, err)
	_, err = reopened.RestoreSandbox(ctx, snapshotID, request)
	if !NotAccepted(err) || !errors.As(err, &refusal) || refusal.Code != "egress_ceiling_changed_requires_drain" {
		t.Fatalf("private restore did not retain definite admission reason: %v", err)
	}
}

func TestNetworkIntegrityFenceSurvivesLaterReaderUnavailability(t *testing.T) {
	h, engine, original, _ := auditRestartFixture(t, "installed network policy mismatch\n")
	ctx := context.Background()
	first, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	var phase string
	mustOK(t, first.journal.db.QueryRow("SELECT phase FROM bindings WHERE id=?", original.ID).Scan(&phase))
	if phase != egressIntegrityUnknownPhase {
		t.Fatal("known enforcement mismatch was not durably fenced")
	}
	mustOK(t, first.Close())
	t.Setenv("RESTART_AUDIT_ERROR", "")
	second, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer second.Close()
	if current, err := second.Instance(ctx, original.ID); err == nil || current.State != "unknown" {
		t.Fatal("generic recovery promoted retained integrity uncertainty to ready")
	}
	if _, _, err := second.DataTarget(ctx, original.ID, original.AccessToken, core.EnvdPort); err == nil {
		t.Fatal("reader unavailability erased an existing integrity fence")
	}
	mustOK(t, second.Remove(ctx, original.ID))
}
