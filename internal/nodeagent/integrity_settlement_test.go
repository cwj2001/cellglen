package nodeagent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type captureIntegritySettlementEngine struct {
	*stateEngine
	agent *Agent
	audit *restartAuditEngine
}

func (e *captureIntegritySettlementEngine) Capture(ctx context.Context, i core.Instance, id string) (string, error) {
	ref, err := e.stateEngine.Capture(ctx, i, id)
	if err == nil {
		e.agent.mu.Lock()
		err = e.agent.fenceEgressIntegrityLocked(i.ID)
		e.agent.mu.Unlock()
	}
	return ref, err
}
func (e *captureIntegritySettlementEngine) SetEgressAuditObserver(attach func(context.Context, string, string, int, firecracker.NetworkReceipt) error, detach func(int, string)) error {
	return e.audit.SetEgressAuditObserver(attach, detach)
}

type suspensionIntegritySettlementEngine struct {
	*suspensionStateEngine
	agent *Agent
	audit *restartAuditEngine
}

func (e *suspensionIntegritySettlementEngine) PauseResident(ctx context.Context, i core.Instance, intent worker.SuspensionIntent) error {
	if err := e.suspensionStateEngine.PauseResident(ctx, i, intent); err != nil {
		return err
	}
	e.agent.mu.Lock()
	defer e.agent.mu.Unlock()
	return e.agent.fenceEgressIntegrityLocked(i.ID)
}
func (e *suspensionIntegritySettlementEngine) SetEgressAuditObserver(attach func(context.Context, string, string, int, firecracker.NetworkReceipt) error, detach func(int, string)) error {
	return e.audit.SetEgressAuditObserver(attach, detach)
}

func unavailableSettlementAudit(t *testing.T, h *harness, i core.Instance) *restartAuditEngine {
	t.Helper()
	bin := t.TempDir()
	mustOK(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nexit 1\n"), 0700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return &restartAuditEngine{stateEngine: h.engine, ceiling: egress.Ceiling{Version: 1, Mode: egress.Deny}, id: i.ID, helper: filepath.Join(bin, "unavailable-helper"), receipt: firecracker.NetworkReceipt{Version: 1, Birth: "settlement-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1, PolicyDigest: i.Egress.Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("a", 64), EnforcementDigest: strings.Repeat("b", 64), Generation: 1}}
}

func requireSettlementFence(t *testing.T, a *Agent, i core.Instance) {
	t.Helper()
	a.mu.Lock()
	fenced := a.egressIntegrityFencedLocked(i.ID)
	a.mu.Unlock()
	if !fenced {
		t.Fatal("settlement/restart erased independent network-integrity custody")
	}
	if _, _, err := a.DataTarget(context.Background(), i.ID, i.AccessToken, core.EnvdPort); err == nil {
		t.Fatal("settlement writer restored data access through a network integrity fence")
	}
}

func TestCaptureCompletionCannotEraseIntegrityFenceAcrossRestart(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	original, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	engine := &captureIntegritySettlementEngine{stateEngine: h.engine, agent: h.agent}
	h.agent.engine = engine
	_, err = h.client.Capture(ctx, original.ID, "integrity-in-capture")
	mustOK(t, err)
	engine.audit = unavailableSettlementAudit(t, h, original)
	h.stop()
	reopened, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer reopened.Close()
	requireSettlementFence(t, reopened, original)
	mustOK(t, reopened.Remove(ctx, original.ID))
}

func TestSuspensionCompletionCannotEraseIntegrityFenceAcrossRestart(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, model *suspensionStateEngine, s Service, _ bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		engine := &suspensionIntegritySettlementEngine{suspensionStateEngine: model, agent: h.agent}
		h.agent.engine = engine
		_, err = s.(SuspensionService).Suspend(ctx, original.ID, "resident", "integrity-in-pause")
		mustOK(t, err)
		engine.audit = unavailableSettlementAudit(t, h, original)
		h.stop()
		reopened, err := New(h.cfg, engine, h.resources)
		mustOK(t, err)
		defer reopened.Close()
		requireSettlementFence(t, reopened, original)
		if _, err := reopened.Resume(ctx, original.ID, "integrity-no-new-effect"); err == nil {
			t.Fatal("suspension settlement reenabled new effects")
		}
		mustOK(t, reopened.Remove(ctx, original.ID))
	})
}

func TestCompletionWitnessAdoptionCannotEraseIntegrityFenceAcrossRestart(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	request := h.request()
	faultCompletion(t, h)
	if _, err := h.client.Create(ctx, request); err == nil {
		t.Fatal("completion publication fault fixture did not fail")
	}
	clearCompletionFault(t, h)
	witness, err := h.agent.readCompletion("create:" + request.ID)
	mustOK(t, err)
	var raw []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", witness.Key).Scan(&raw))
	var q command
	mustOK(t, json.Unmarshal(raw, &q))
	h.agent.mu.Lock()
	err = h.agent.fenceEgressIntegrityLocked(request.ID)
	h.agent.mu.Unlock()
	mustOK(t, err)
	mustOK(t, h.agent.adoptCompletionLifetime(ctx, q, witness))
	original := witness.Result.Instance.core()
	engine := unavailableSettlementAudit(t, h, original)
	h.stop()
	reopened, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer reopened.Close()
	requireSettlementFence(t, reopened, original)
	mustOK(t, reopened.Remove(ctx, original.ID))
}

func TestEgressIntegrityFenceRevokesActiveDataStreams(t *testing.T) {
	const prefix = "guest stream prefix\n"
	guestCanceled := make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, prefix)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(guestCanceled)
	}))
	defer guest.Close()

	h, instance, _ := newBudgetAgent(t, guest.URL, 1, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := budgetDataRequest(t, ctx, h.agent, instance, "/files")
	mustOK(t, err)
	defer response.Body.Close()
	gotPrefix := make([]byte, len(prefix))
	_, err = io.ReadFull(response.Body, gotPrefix)
	mustOK(t, err)
	if string(gotPrefix) != prefix {
		t.Fatalf("stream prefix = %q, want %q", gotPrefix, prefix)
	}

	h.agent.mu.Lock()
	err = h.agent.fenceEgressIntegrityLocked(instance.ID)
	h.agent.mu.Unlock()
	mustOK(t, err)

	terminated := make(chan error, 1)
	go func() {
		_, readErr := io.ReadAll(response.Body)
		terminated <- readErr
	}()
	select {
	case <-terminated:
		if ctx.Err() != nil {
			t.Fatal("active data stream survived egress integrity fence until watchdog")
		}
	case <-ctx.Done():
		t.Fatal("active data stream did not terminate after egress integrity fence")
	}
	select {
	case <-guestCanceled:
	case <-ctx.Done():
		t.Fatal("guest stream handler was not canceled after egress integrity fence")
	}
	if _, _, err := h.agent.DataTarget(context.Background(), instance.ID, instance.AccessToken, core.EnvdPort); err == nil {
		t.Fatal("new data target admitted after egress integrity fence")
	}
}
