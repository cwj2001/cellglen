package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

// The middleware corrupts a real agent's response after its actual journal read;
// it does not implement a diagnostic service or manufacture a successful view.
func diagnosticCorruptingClient(t *testing.T, h *harness, mutate func(*response)) *Client {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded := &managementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}
		h.agent.Handler().ServeHTTP(recorded, r)
		var out response
		if json.Unmarshal(recorded.Body.Bytes(), &out) != nil || out.Diagnostic == nil {
			t.Error("real diagnostic producer did not return a projection")
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
			return
		}
		mutate(&out)
		answer(w, out)
	}))
	var err error
	server.TLS, err = tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg := h.client.cfg
	cfg.Address = server.URL
	client, err := NewClient(cfg)
	mustOK(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

func TestDiagnosticsRealMTLSConsumerRejectsMalformedRecordedResults(t *testing.T) {
	h := protocolHarness(t)
	instance, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	operation := diagnostics.Query{Kind: "operation", Key: "create:" + instance.ID}
	sandbox := diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID}
	page := diagnostics.Query{Kind: "operations", SandboxID: instance.ID, Limit: 1}
	for _, test := range []struct {
		name   string
		query  diagnostics.Query
		mutate func(*response)
	}{
		{"empty exact operation", operation, func(r *response) { r.Diagnostic.Operations = []diagnostics.Operation{} }},
		{"wrong exact key", operation, func(r *response) { r.Diagnostic.Operations[0].Key = "create:another" }},
		{"wrong node owner", operation, func(r *response) { r.Diagnostic.Owner.Generation++ }},
		{"wrong sandbox identity", sandbox, func(r *response) { r.Diagnostic.Sandbox.ID = "another" }},
		{"wrong sandbox owner", sandbox, func(r *response) { r.Diagnostic.Sandbox.Owner.Generation++ }},
		{"future sandbox state", sandbox, func(r *response) { r.Diagnostic.Sandbox.State = diagnosticCanary }},
		{"pending suspension claimed running", sandbox, func(r *response) {
			r.Diagnostic.Sandbox.Phase = "suspension-pending"
			r.Diagnostic.Sandbox.State = "running"
		}},
		{"unknown suspension claimed hibernated", sandbox, func(r *response) {
			r.Diagnostic.Sandbox.Phase = "suspension-unknown"
			r.Diagnostic.Sandbox.State = "hibernated"
		}},
		{"future operation kind", operation, func(r *response) { r.Diagnostic.Operations[0].Kind = diagnosticCanary }},
		{"future operation state", operation, func(r *response) { r.Diagnostic.Operations[0].State = diagnosticCanary }},
		{"future operation phase", operation, func(r *response) { r.Diagnostic.Operations[0].Phase = diagnosticCanary }},
		{"private startup stage", operation, func(r *response) { r.Diagnostic.Operations[0].Stage = diagnosticCanary }},
		{"private operation reason", operation, func(r *response) { r.Diagnostic.Operations[0].ReasonCode = diagnosticCanary }},
		{"private node reason", operation, func(r *response) { r.Diagnostic.Availability = "partial"; r.Diagnostic.ReasonCode = diagnosticCanary }},
		{"wrong page subject", page, func(r *response) { r.Diagnostic.Operations[0].SandboxID = "another" }},
		{"over count page", page, func(r *response) {
			r.Diagnostic.Operations = append(r.Diagnostic.Operations, r.Diagnostic.Operations[0])
		}},
		{"cursor without truncation", page, func(r *response) { r.Diagnostic.NextCursor = "private-cursor-" + diagnosticCanary }},
		{"truncation without continuation", page, func(r *response) { r.Diagnostic.Truncated = true }},
		{"extraneous sandbox", operation, func(r *response) { r.Diagnostic.Sandbox = &diagnostics.Sandbox{ID: instance.ID, Owner: instance.Owner} }},
		{"unrecorded summary count", diagnostics.Query{Kind: "summary"}, func(r *response) {
			if r.Diagnostic.Capacity != nil {
				r.Diagnostic.Capacity.TrackedResidents = nil
			} else {
				r.Diagnostic.Availability, r.Diagnostic.ReasonCode = "available", ""
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := diagnosticCorruptingClient(t, h, test.mutate)
			n, err := client.Diagnostics(context.Background(), test.query)
			if err == nil || strings.Contains(err.Error(), diagnosticCanary) || n.Version != 0 {
				t.Fatal("malformed authenticated result crossed the public diagnostic consumer")
			}
		})
	}
}

func TestDiagnosticsHTTPHeldAuthorityMutexRefusesBusyBeforeQueueing(t *testing.T) {
	h := protocolHarness(t)
	before := diagnosticChanges(t, h)
	h.agent.mu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := h.client.Diagnostics(context.Background(), diagnostics.Query{Kind: "operations"})
		done <- err
	}()
	select {
	case err := <-done:
		h.agent.mu.Unlock()
		var nodeErr *Error
		if !errors.As(err, &nodeErr) || nodeErr.Code != "diagnostics_busy" {
			t.Fatal("held authority mutex did not refuse diagnostic HTTP admission as busy")
		}
	case <-time.After(time.Second):
		h.agent.mu.Unlock()
		<-done
		t.Fatal("diagnostic HTTP request queued behind the authority mutex")
	}
	if diagnosticChanges(t, h) != before {
		t.Fatal("busy HTTP diagnostic admission changed journal authority")
	}
	// Failed admission must not add an unmatched lifetime wait-group entry.
	mustOK(t, h.agent.Close())
	_, err := h.client.Diagnostics(context.Background(), diagnostics.Query{Kind: "operations"})
	if err == nil {
		t.Fatal("closed agent accepted diagnostic HTTP work")
	}
}

func TestDiagnosticsCompletionUnknownPreservesRealLostCompletionEvidence(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		request := h.request()
		faultCompletion(t, h)
		_, err := service.Create(context.Background(), request)
		if err == nil {
			t.Fatal("fixture did not lose completion publication")
		}
		clearCompletionFault(t, h)
		_, phase, err := h.agent.journal.instance(request.ID)
		mustOK(t, err)
		if phase != "completion-unknown" {
			t.Fatal("fixture did not retain adopted completion lifetime")
		}
		before := diagnosticChanges(t, h)
		n, err := service.(DiagnosticService).Diagnostics(context.Background(), diagnostics.Query{Kind: "sandbox", SandboxID: request.ID})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "available" || n.ReasonCode != "" || n.Sandbox.Phase != "completion-unknown" || n.Sandbox.State != "unknown" || len(n.Operations) != 1 || n.Operations[0].State != "unknown" || diagnosticChanges(t, h) != before {
			t.Fatal("recorded completion uncertainty was corrupted, activated or reconciled by observation")
		}
	})
}

func TestDiagnosticsRealMTLSConsumerRejectsMalformedBacklogFacts(t *testing.T) {
	h := protocolHarness(t)
	instance, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	h.engine.mu.Lock()
	h.engine.removeErr = true
	h.engine.mu.Unlock()
	if err = h.client.Remove(context.Background(), instance.ID); err == nil {
		t.Fatal("fixture did not produce unsettled removal evidence")
	}
	query := diagnostics.Query{Kind: "backlog"}
	actual, err := h.client.Diagnostics(context.Background(), query)
	mustOK(t, err)
	if len(actual.Backlog) != 2 || actual.Backlog[0].Source != "bindings" || actual.Backlog[1].Source != "operations" {
		t.Fatal("real backlog fixture did not expose both durable source families")
	}
	for _, test := range []struct {
		name   string
		mutate func(*response)
	}{
		{"missing explicit page", func(r *response) { r.Diagnostic.Backlog = nil }},
		{"private source", func(r *response) { r.Diagnostic.Backlog[0].Source = diagnosticCanary }},
		{"private phase", func(r *response) { r.Diagnostic.Backlog[0].Phase = diagnosticCanary }},
		{"private state", func(r *response) { r.Diagnostic.Backlog[0].State = diagnosticCanary }},
		{"private kind", func(r *response) { r.Diagnostic.Backlog[0].Kind = diagnosticCanary }},
		{"private reason", func(r *response) { r.Diagnostic.Backlog[0].ReasonCode = diagnosticCanary }},
		{"wrong subject", func(r *response) { r.Diagnostic.Backlog[0].SubjectID = "another" }},
		{"missing observed owner", func(r *response) { r.Diagnostic.Backlog[0].Owner = nil }},
		{"foreign owner", func(r *response) { r.Diagnostic.Backlog[0].Owner.NodeID = "another" }},
		{"historical success", func(r *response) { r.Diagnostic.Backlog[1].Phase = "done"; r.Diagnostic.Backlog[1].State = "succeeded" }},
		{"intentional pause as backlog", func(r *response) { r.Diagnostic.Backlog[0].Phase = "paused"; r.Diagnostic.Backlog[0].State = "paused" }},
		{"intentional hibernation as backlog", func(r *response) {
			r.Diagnostic.Backlog[0].Phase = "hibernated"
			r.Diagnostic.Backlog[0].State = "hibernated"
		}},
		{"invented operation key", func(r *response) { r.Diagnostic.Backlog[1].Key = "virtual:" + instance.ID }},
		{"duplicate source fact", func(r *response) { r.Diagnostic.Backlog = append(r.Diagnostic.Backlog, r.Diagnostic.Backlog[1]) }},
		{"cross-query payload", func(r *response) { r.Diagnostic.Operations = []diagnostics.Operation{{Key: "create:" + instance.ID}} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := diagnosticCorruptingClient(t, h, test.mutate)
			n, err := client.Diagnostics(context.Background(), query)
			if err == nil || strings.Contains(err.Error(), diagnosticCanary) || n.Version != 0 {
				t.Fatal("malformed authenticated backlog crossed the canonical consumer")
			}
		})
	}
}
