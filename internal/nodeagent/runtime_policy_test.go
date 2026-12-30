package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

func runtimeRevision(a *Agent, rev uint64) controlstreams.PolicyBundle {
	return controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: a.cfg.ClusterID, Revision: rev,
		Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: a.cfg.ID}, IssuedAt: time.Now().UTC()}
}

func TestRuntimePolicyDataAndAdmissionPersistWithoutDisconnect(t *testing.T) {
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30,
	}, overflowObservation{})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 12000, 12003)
	h.cfg.HTTPPorts, h.cfg.PublicAppPorts = []int{8080}, []int{8080}
	h.start()
	ctx, a := t.Context(), h.agent
	waitBalloonCapacity(t, a)
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	a.mu.Lock()
	publicStream, stopPublic, errPublic := a.registerPortStreamLocked(ctx, i, 8080, true)
	privateStream, stopPrivate, errPrivate := a.registerPortStreamLocked(ctx, i, 8080, false)
	a.mu.Unlock()
	mustOK(t, errPublic)
	defer stopPublic()
	mustOK(t, errPrivate)
	defer stopPrivate()
	app := guestproxy.Request{ID: i.ID, GuestPort: 8080, PublicApp: true}
	owner := a.owner(1)
	if _, problem := a.guestTarget(ctx, app, owner, false); problem != nil {
		t.Fatalf("startup public port unavailable: %v", problem)
	}
	// Both transport budgets are live, including already-held permits.
	for range 2 {
		transport, err := a.guestTransport.acquire("", false)
		mustOK(t, err)
		if transport == nil {
			t.Fatal("startup transport capacity unavailable")
		}
	}
	defer a.guestTransport.release("")
	p := runtimeRevision(a, 1)
	p.DataPlane = &controlstreams.DataPlanePolicy{PublicAppPorts: []int{}, StorageBindings: []controlstreams.StorageBindingMetadata{}}
	p.Governance = &controlstreams.GovernancePolicy{MaxInstances: new(1), MaxConcurrentGuestRequests: new(1),
		AutoPauseRetentionSeconds: new(42), StartupOverflow: json.RawMessage(`{"mode":"reject"}`)}
	mustOK(t, h.client.ApplyStreamPolicy(ctx, p))
	if !errors.Is(context.Cause(publicStream), errDataStreamRevoked) || privateStream.Err() != nil {
		t.Fatal("public port removal did not revoke only the affected live stream")
	}
	stopPublic()
	stopPrivate()
	if _, problem := a.guestTarget(ctx, app, owner, false); problem == nil || problem.Status != http.StatusUnauthorized {
		t.Fatalf("retired port still authorizes public traffic: %v", problem)
	}
	app.Token, app.PublicApp = i.AccessToken, false
	if _, problem := a.guestTarget(ctx, app, owner, false); problem != nil {
		t.Fatalf("retiring public access also revoked authenticated traffic: %v", problem)
	}
	if transport, err := a.guestTransport.acquire("", false); err != nil || transport != nil {
		t.Fatalf("budget shrink ignored existing traffic: %v", err)
	}
	a.guestTransport.release("")
	if transport, err := a.guestTransport.acquire("", false); err != nil || transport != nil {
		t.Fatalf("budget admitted at the limit: %v", err)
	}
	// The live limit shrank from the default to one. Existing traffic
	// stays charged, but the health reserve must also resize from 16 to 8.
	for range 8 {
		if transport, err := a.guestTransport.acquire(i.ID, true); err != nil || transport == nil {
			t.Fatalf("live policy starved reserved calls: %v", err)
		}
	}
	if transport, err := a.guestTransport.acquire(i.ID, true); err != nil || transport != nil {
		t.Fatalf("live policy retained stale health headroom: %v", err)
	}
	for range 8 {
		a.guestTransport.release(i.ID)
	}
	info, err := h.client.Info(ctx)
	mustOK(t, err)
	if info.MaxInstances != 1 || info.Placement == nil || len(info.Placement.Storage.Bindings) != 0 ||
		info.Placement.Capacity.Values == nil || info.Placement.Capacity.Values.StartupOverflowMode != "reject" ||
		a.autoPauseRetention() != 42*time.Second {
		t.Fatalf("live admission policy not advertised: %+v", info)
	}
	unbound := h.request()
	unbound.StorageMode, unbound.StorageBindingID = "none", ""
	if _, err := h.client.Create(ctx, unbound); !NotAccepted(err) {
		t.Fatalf("instance limit did not fence new creation: %v", err)
	}
	_, err = h.client.RefreshStorage(ctx, i.ID, "retirement-preserves-custody")
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, i.ID))
	if _, err := h.client.Create(ctx, h.request()); !NotAccepted(err) {
		t.Fatalf("new orphan storage binding accepted: %v", err)
	}
	bad := runtimeRevision(a, 2)
	bad.Governance = &controlstreams.GovernancePolicy{MaxInstances: new(2), StartupOverflow: json.RawMessage(`{"mode":"queue","maxQueued":0}`)}
	if h.client.ApplyStreamPolicy(ctx, bad) == nil {
		t.Fatal("invalid queue configuration advanced stream")
	}
	h.stop()
	h.start()
	info, err = h.client.Info(ctx)
	mustOK(t, err)
	if info.MaxInstances != 1 || len(info.Placement.Storage.Bindings) != 0 || h.agent.autoPauseRetention() != 42*time.Second {
		t.Fatal("runtime admission did not restore the last valid policy offline")
	}
	mustOK(t, h.client.ApplyStreamPolicy(ctx, runtimeRevision(h.agent, 3)))
	if _, err := h.client.Create(ctx, h.request()); err != nil {
		t.Fatalf("omitted overrides did not return to startup grants: %v", err)
	}

	local := h.agent.cfg
	local.StorageBindings = slices.Clone(local.StorageBindings)
	local.StorageBindings[0].Storage.CredentialsFile = filepath.Join(t.TempDir(), "new-credentials.json")
	local.MaxInstances = 1
	if err := h.agent.ReloadLocalPolicy(local); err == nil {
		t.Fatal("SIGHUP changed a pinned dataset path")
	}
	local.StorageBindings = nil
	mustOK(t, h.agent.ReloadLocalPolicy(local))
	info, err = h.client.Info(ctx)
	mustOK(t, err)
	if info.MaxInstances != 1 || info.PolicyMaxInstances != 2 || len(info.Placement.Storage.Bindings) != 0 || h.agent.streams.revision() != 3 {
		t.Fatal("SIGHUP changed controller revision/custody or failed to update runtime policy")
	}
}

func TestRuntimePolicyReducesAsyncAndPlanningBudget(t *testing.T) {
	h := asyncHarness(t, 43410, 43419)
	a, ctx := h.agent, t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	p := runtimeRevision(a, 1)
	p.Governance = &controlstreams.GovernancePolicy{MaxAsyncQueued: new(1), StartupOverflow: json.RawMessage(`{"mode":"queue","maxQueued":2,"maxWaitSeconds":30}`)}
	mustOK(t, a.applyStreamPolicy(p))
	q := h.request()
	q.Async = true
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	if i.State != "queued" && i.State != "starting" {
		t.Fatalf("physical planning slot was not held: %s", i.State)
	}
	q = h.request()
	q.Async = true
	if _, err := a.Create(ctx, q); !NotAccepted(err) {
		t.Fatalf("async queue exceeded new bound: %v", err)
	}
	p.Revision++
	p.Governance.StartupOverflow = json.RawMessage(`{"mode":"reject"}`)
	mustOK(t, a.applyStreamPolicy(p))
	if _, err := h.resources.AcquireStartupSlot(ctx, 1000); !errors.Is(err, worker.ErrResourceUnavailable) {
		t.Fatalf("planning FIFO accepted new waiting work after reject: %v", err)
	}
	close(h.engine.release)
	release()
	if ready, err := a.WaitReady(ctx, i.ID); err != nil || ready.State != "running" {
		t.Fatalf("new reject mode invalidated an existing FIFO reservation: state=%s err=%v", ready.State, err)
	}
}

func TestRuntimePolicyTelemetrySwitchesExistingHandlerAndKeepsCredentialsPinned(t *testing.T) {
	type traceRequest struct{ auth, payload string }
	collector := func() (*httptest.Server, <-chan traceRequest) {
		requests := make(chan traceRequest, 16)
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			requests <- traceRequest{r.Header.Get("Authorization"), string(body)}
			_, _ = io.WriteString(w, "{}")
		}))
		t.Cleanup(s.Close)
		return s, requests
	}
	original, before := collector()
	replacement, after := collector()
	h := streamHarness(t)
	h.cfg.OTLP = &observability.OTLPConfig{Enabled: true, Endpoint: original.URL, FlushIntervalMs: 1,
		Headers: observability.OTLPHeaders{"Authorization": "Bearer local-collector"}}
	events := filepath.Join(t.TempDir(), "events.jsonl")
	h.cfg.EventSink = &EventSinkConfig{JSONLPath: events, MaxBytes: 1 << 20, MaxBackups: 1}
	h.start()
	a := h.agent
	create := func(wantBreakdown bool) core.Instance {
		t.Helper()
		q := h.request()
		cmd, err := json.Marshal(command{Operation: "create", Key: "create:" + q.ID, Create: &q})
		mustOK(t, err)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.server.URL+"/v1/commands", bytes.NewReader(cmd))
		mustOK(t, err)
		headers(r, h.cfg.ID, a.Incarnation(), h.cfg.ClusterID, 1)
		r.Header.Set(phaseTraceHeader, "1")
		res, err := h.client.http.Do(r)
		mustOK(t, err)
		defer res.Body.Close()
		if (res.Header.Get(phaseBreakdownHeader) != "") != wantBreakdown {
			t.Fatalf("phase trace response contradicted live policy: %v", res.Header)
		}
		var out response
		mustOK(t, json.NewDecoder(res.Body).Decode(&out))
		mustOK(t, remoteError(out))
		return out.Instance.core()
	}
	first := create(true)
	waitTrace := func(requests <-chan traceRequest, wantAuth string) {
		t.Helper()
		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		for {
			select {
			case req := <-requests:
				if req.auth != wantAuth {
					t.Fatal("collector received the wrong credential custody")
				}
				if strings.Contains(req.payload, `"name":"create"`) {
					return
				}
			case <-deadline.C:
				t.Fatal("no authenticated create reached live collector")
			}
		}
	}
	waitTrace(before, "Bearer local-collector")
	p := runtimeRevision(a, 1)
	p.Observability = &controlstreams.ObservabilityPolicy{PhaseTrace: new(false),
		OTLP:      json.RawMessage(fmt.Sprintf(`{"enabled":true,"endpoint":%q,"flushIntervalMs":1}`, replacement.URL)),
		EventSink: json.RawMessage(`{"queueSize":16,"maxBytes":1048576,"maxBackups":2}`)}
	mustOK(t, h.client.ApplyStreamPolicy(t.Context(), p))
	second := create(false)
	waitTrace(after, "")
	h.stop()
	data, err := os.ReadFile(events)
	mustOK(t, err)
	if !bytes.Contains(data, []byte(first.ID)) || !bytes.Contains(data, []byte(second.ID)) {
		t.Fatalf("same-destination hot swap lost accepted events: %s", data)
	}
}

func TestRuntimePolicyCredentialedEventSinkReloadKeepsPathsAndDestinationPinned(t *testing.T) {
	type delivery struct{ id, authorization string }
	deliveries := make(chan delivery, 8)
	collector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct{ Events []observability.RuntimeEvent }
		if r.URL.Path != "/events" || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&batch) != nil {
			t.Error("expected a POST to the pinned event destination")
		}
		for _, event := range batch.Events {
			deliveries <- delivery{event.EventID, r.Header.Get("Authorization")}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	root := t.TempDir()
	target := EventSinkConfig{HTTPEndpoint: collector.URL + "/events", BatchSize: 1,
		HeadersFile: filepath.Join(root, "headers.json"), CAFile: filepath.Join(root, "ca.pem")}
	writeHeaders := func(raw string) {
		t.Helper()
		mustOK(t, os.WriteFile(target.HeadersFile, []byte(raw), 0600))
	}
	writeHeaders(`{"Authorization":"Bearer initial"}`)
	mustOK(t, os.WriteFile(target.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: collector.Certificate().Raw}), 0644))
	h := streamHarness(t)
	h.cfg.EventSink = &target
	h.start()
	defer h.stop()

	emit := func(id, authorization string) {
		t.Helper()
		sink := h.agent.EventSink()
		if sink == nil || !sink.Emit(observability.RuntimeEvent{Type: observability.EventSandboxCreated, EventID: id}) {
			t.Fatalf("could not enqueue event %q", id)
		}
		select {
		case got := <-deliveries:
			if got != (delivery{id, authorization}) {
				t.Fatalf("wrong event or authorization: %+v", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no authenticated delivery of %q", id)
		}
	}
	apply := func(revision uint64, raw string) error {
		p := runtimeRevision(h.agent, revision)
		p.Observability = &controlstreams.ObservabilityPolicy{EventSink: json.RawMessage(raw)}
		return h.client.ApplyStreamPolicy(t.Context(), p)
	}

	emit("startup", "Bearer initial")
	if err := apply(1, fmt.Sprintf(`{"httpEndpoint":%q}`, collector.URL+"/different-path")); err == nil {
		t.Fatal("remote policy redirected a credentialed event sink")
	}
	for _, raw := range []string{`{"headersFile":"/untrusted"}`, `{"caFile":"/untrusted"}`} {
		if err := apply(1, raw); err == nil {
			t.Fatal("remote policy supplied an event export host path")
		}
	}
	mustOK(t, apply(1, `{"batchSize":1,"queueSize":16}`))
	emit("after-policy-tuning", "Bearer initial")

	for _, change := range []func(*EventSinkConfig){
		func(c *EventSinkConfig) { c.HTTPEndpoint = collector.URL + "/different-path" },
		func(c *EventSinkConfig) { c.CAFile = filepath.Join(root, "different.pem") },
		func(c *EventSinkConfig) { c.HeadersFile = "" },
	} {
		sink, next := target, h.cfg
		change(&sink)
		next.EventSink = &sink
		if err := h.agent.ReloadLocalPolicy(next); err == nil || !strings.Contains(err.Error(), "pinned eventSink credentials") {
			t.Fatalf("expected a pin violation, got %v", err)
		}
	}

	writeHeaders(`{"Authorization":"Bearer rotated"}`)
	// Reapply the same config twice: the second reload must re-read the file
	// even when the effective config has not changed.
	mustOK(t, h.agent.ReloadLocalPolicy(h.cfg))
	emit("after-local-reload", "Bearer rotated")
	writeHeaders(`{"Authorization":"Bearer refreshed"}`)
	mustOK(t, h.agent.ReloadLocalPolicy(h.cfg))
	emit("after-local-refresh", "Bearer refreshed")
}

func TestRuntimePolicyRejectsHostFilesAndInvalidNodeTypes(t *testing.T) {
	for _, raw := range []string{
		`{"governance":{"psi":{"enabled":true,"cgroupRoot":"/some/dir"}}}`,
		`{"governance":{"psi":{"enabled":true,"memoryElevatedEnter":10,"memoryHighEnter":3}}}`,
		`{"governance":{"balloonReclaim":{"maxReclaimRatio":1}}}`,
		`{"governance":{"tieredDemotion":{"sweepInterval":"invalid"}}}`,
		`{"governance":{"startupOverflow":{"mode":"queue","maxQueued":2,"maxQueued":1}}}`,
		`{"observability":{"eventSink":{"jsonlPath":"/some/file"}}}`,
		`{"observability":{"eventSink":{"outboxDir":"/some/dir","httpEndpoint":"https://example.test"}}}`,
		`{"observability":{"eventSink":{"headersFile":"/some/file"}}}`,
		`{"observability":{"eventSink":{"caFile":"/some/file"}}}`,
		`{"observability":{"eventSink":{"queueSize":99999999}}}`,
		`{"observability":{"sandboxMetrics":{"enabled":true,"jsonlPath":"/some/file"}}}`,
		`{"observability":{"otlp":{"enabled":true,"endpoint":"https://example.test","headersFile":"/some/file"}}}`,
		`{"observability":{"otlp":{"enabled":true,"endpoint":"https://example.test","headers":{"Authorization":"a"}}}}`,
	} {
		type wirePolicy controlstreams.PolicyBundle
		var p wirePolicy // Test the typed validator independently of wire filtering.
		mustOK(t, json.Unmarshal([]byte(raw), &p))
		if err := ValidateRuntimePolicy(controlstreams.PolicyBundle(p)); err == nil {
			t.Fatalf("accepted invalid runtime policy: %s", raw)
		}
	}
}
