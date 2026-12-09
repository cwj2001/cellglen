package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
)

const diagnosticCanary = "diagnostic-private-token-env-metadata-path-canary"

// This double isolates native execution only. Every diagnostic result still
// comes from the real journal/resource authority through the public service.
type diagnosticEngineGuard struct {
	worker.Engine
	calls atomic.Int32
}

func (g *diagnosticEngineGuard) Config() worker.Config {
	g.calls.Add(1)
	return g.Engine.Config()
}
func (g *diagnosticEngineGuard) RunningIDs(context.Context) (map[string]bool, error) {
	g.calls.Add(1)
	return nil, errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) IsRunning(context.Context, core.Instance) (bool, error) {
	g.calls.Add(1)
	return false, errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) Provision(context.Context, core.Instance, core.Storage) (core.LifecycleResult, error) {
	g.calls.Add(1)
	return core.LifecycleResult{}, errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) Restore(context.Context, core.Instance, core.Storage, core.Snapshot) (core.LifecycleResult, error) {
	g.calls.Add(1)
	return core.LifecycleResult{}, errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) Capture(context.Context, core.Instance, string) (string, error) {
	g.calls.Add(1)
	return "", errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) Remove(context.Context, core.Instance) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) RemoveSnapshot(context.Context, core.Snapshot) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) Unfreeze(context.Context, core.Instance) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) SyncCredentials(context.Context, core.Instance, core.Storage) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) BeginResidentResume(context.Context, core.Instance, worker.SuspensionIntent) (context.Context, func(), error) {
	g.calls.Add(1)
	return nil, nil, errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) PauseResident(context.Context, core.Instance, worker.SuspensionIntent) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ResumeResident(context.Context, core.Instance, core.Storage, worker.SuspensionIntent) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) CaptureSuspended(context.Context, core.Instance, string, worker.SuspensionIntent) (string, error) {
	g.calls.Add(1)
	return "", errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) RestoreSuspended(context.Context, core.Instance, core.Storage, core.Snapshot, worker.SuspensionIntent) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveResidentPaused(context.Context, core.Instance) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveResidentRunning(context.Context, core.Instance) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveSuspensionRunning(context.Context, core.Instance, core.Storage, worker.SuspensionIntent) (core.LifecycleResult, error) {
	g.calls.Add(1)
	return core.LifecycleResult{}, errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveInstance(context.Context, core.Instance, core.Storage) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveApplication(context.Context, core.Instance) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveInstanceAbsent(context.Context, string) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveSnapshot(context.Context, core.Snapshot) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}
func (g *diagnosticEngineGuard) ProveSnapshotAbsent(context.Context, string) error {
	g.calls.Add(1)
	return errors.New(diagnosticCanary)
}

func diagnosticBody(t *testing.T, n diagnostics.Node) []byte {
	t.Helper()
	b, err := json.Marshal(n)
	mustOK(t, err)
	if len(b) > diagnostics.MaxResponseBytes {
		t.Fatalf("diagnostic response exceeds byte limit: %d", len(b))
	}
	if bytes.Contains(b, []byte(diagnosticCanary)) {
		t.Fatal("private recorded data crossed diagnostic service")
	}
	return b
}

func diagnosticChanges(t *testing.T, h *harness) int64 {
	t.Helper()
	var changes int64
	mustOK(t, h.agent.journal.db.QueryRow("SELECT total_changes()").Scan(&changes))
	return changes
}

func diagnosticAdmission(t *testing.T, a *Agent) []byte {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := json.Marshal(struct {
		Policy                               NodePolicy
		Instances, Snapshots                 int
		Ports                                []int
		Reserved                             map[string][]core.PortMapping
		SnapshotsReserved, Active, Ambiguous map[string]bool
	}{a.policy, a.instanceCount, a.snapshotCount, a.freePorts, a.reservedPorts, a.reservedSnapshots, a.active, a.ambiguousAdmissions})
	mustOK(t, err)
	return b
}

func TestDiagnosticsServiceRecordedStateAndRedaction(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		ctx := context.Background()
		info, err := service.Info(ctx)
		mustOK(t, err)
		if !info.Diagnostics {
			t.Fatal("new service did not advertise diagnostic capability")
		}
		reader, ok := service.(DiagnosticService)
		if !ok {
			t.Fatal("advertised diagnostic interface missing")
		}
		readyRequest := h.request()
		readyRequest.EnvVars["SECRET"] = diagnosticCanary
		readyRequest.Metadata["private"] = diagnosticCanary
		ready, err := service.Create(ctx, readyRequest)
		mustOK(t, err)
		requests := []CreateRequest{readyRequest}
		for _, clean := range []bool{false, true} {
			h.agent.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: clean, started: true, stage: "application readiness"}}
			request := h.request()
			requests = append(requests, request)
			_, err = service.Create(ctx, request)
			if err == nil {
				t.Fatal("fixture did not record failed native startup")
			}
		}
		guard := &diagnosticEngineGuard{Engine: h.engine}
		h.agent.engine = guard
		// Query-only SQLite makes attempted lifecycle/index/identity writes fail;
		// total_changes and admission state also detect attempted successful writes.
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
		for index, state := range []string{"succeeded", "unknown", "failed"} {
			n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "operation", Key: "create:" + requests[index].ID})
			mustOK(t, err)
			diagnosticBody(t, n)
			if len(n.Operations) != 1 || n.Operations[0].State != state || n.Operations[0].SandboxID != requests[index].ID {
				t.Fatalf("recorded startup outcome collapsed: %+v", n)
			}
			if index > 0 && (n.Operations[0].Stage != "application readiness" || n.Operations[0].NativeStarted == nil || !*n.Operations[0].NativeStarted) {
				t.Fatal("recorded startup stage/evidence lost")
			}
			if index == 0 && (n.Operations[0].NativeStarted != nil || n.Operations[0].CleanupComplete != nil) {
				t.Fatal("unrecorded optional evidence was fabricated")
			}
		}
		n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "sandbox", SandboxID: ready.ID})
		mustOK(t, err)
		body := diagnosticBody(t, n)
		if n.Sandbox == nil || n.Sandbox.State != "running" || n.Sandbox.Phase != "ready" || n.Sandbox.Owner != ready.Owner || n.Owner != ready.Owner || len(n.Operations) != 1 {
			t.Fatal("sandbox lookup lost recorded binding or related operations")
		}
		for _, private := range []string{ready.AccessToken, h.engine.storage.CredentialsFile, h.engine.cfg.Home, "restored-value"} {
			if bytes.Contains(body, []byte(private)) {
				t.Fatal("private binding fields crossed diagnostic service")
			}
		}
		n, err = reader.Diagnostics(ctx, diagnostics.Query{Kind: "summary"})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Version != diagnostics.Version || n.Owner != h.agent.owner(1) || n.ObservedAt.IsZero() {
			t.Fatal("summary fabricated or omitted node provenance")
		}
		if n.Capacity != nil {
			if n.Capacity.ObservedAt.IsZero() || n.Capacity.TrackedResidents == nil || len(n.Capacity.Unsupported) != 5 {
				t.Fatal("summary fabricated capacity or resident-count provenance")
			}
		} else if n.Availability != "partial" || n.ReasonCode == "" {
			t.Fatal("missing/warmup resource observation was represented as measured zero")
		}
		if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
			t.Fatal("diagnostic read changed journal/admission authority or called native engine")
		}
	})
}

func TestDiagnosticsStablePagesBoundedBytesAndBoundCursor(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		reader := service.(DiagnosticService)
		ctx := context.Background()
		sid := h.request().ID
		tx, err := h.agent.journal.db.Begin()
		mustOK(t, err)
		keys := make([]string, 0, 125)
		for i := range 125 {
			key := fmt.Sprintf("create:%03d", i) + strings.Repeat("<>&\x01", 60)
			keys = append(keys, key)
			_, err = tx.Exec("INSERT INTO operations(key,sid,digest,result,phase) VALUES(?,?,?,?,'done')", key, sid, "fixture", `{"instance":{"accessToken":"`+diagnosticCanary+`"}}`)
			mustOK(t, err)
		}
		mustOK(t, tx.Commit())
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before := diagnosticChanges(t, h)
		first, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "operations", SandboxID: sid})
		mustOK(t, err)
		if len(first.Operations) != diagnostics.DefaultLimit || !first.Truncated || first.NextCursor == "" {
			t.Fatal("default row limit or continuation missing")
		}
		for _, bad := range []diagnostics.Query{
			{Kind: "operations", SandboxID: "another-sandbox", Cursor: first.NextCursor},
			{Kind: "sandbox", SandboxID: sid, Cursor: first.NextCursor},
			{Kind: "operations", SandboxID: sid, Cursor: first.NextCursor + "x"},
			{Kind: "operations", Cursor: "offset:25"},
		} {
			_, err := reader.Diagnostics(ctx, bad)
			if err == nil {
				t.Fatal("cursor escaped its filter/kind/signature binding")
			}
		}
		q := diagnostics.Query{Kind: "operations", SandboxID: sid, Limit: diagnostics.MaxLimit}
		var got []string
		pages := 0
		for {
			n, err := reader.Diagnostics(ctx, q)
			mustOK(t, err)
			diagnosticBody(t, n)
			pages++
			if n.Availability != "available" || len(n.Operations) == 0 || len(n.Operations) > diagnostics.MaxLimit {
				t.Fatal("bounded complete journal page became empty/unavailable")
			}
			if pages == 1 && len(n.Operations) == diagnostics.MaxLimit {
				t.Fatal("escaped key bytes did not constrain the first page")
			}
			for _, op := range n.Operations {
				got = append(got, op.Key)
			}
			if !n.Truncated {
				if n.NextCursor != "" {
					t.Fatal("complete page retained a cursor")
				}
				break
			}
			if len(n.NextCursor) == 0 || len(n.NextCursor) > diagnostics.MaxCursorBytes || n.NextCursor == q.Cursor || pages > 125 {
				t.Fatal("pagination made no bounded forward progress")
			}
			q.Cursor = n.NextCursor
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(got, keys) || pages < 2 {
			t.Fatal("stable indexed pagination lost, duplicated, or reordered operations")
		}
		empty, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "operations", SandboxID: "absent"})
		mustOK(t, err)
		if empty.Availability != "available" || empty.Operations == nil || len(empty.Operations) != 0 || empty.Truncated {
			t.Fatal("empty complete page was not explicit")
		}
		if diagnosticChanges(t, h) != before {
			t.Fatal("pagination changed journal authority")
		}
	})
}

func TestDiagnosticsRejectMixedUnknownAndOversizedQueries(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		reader := service.(DiagnosticService)
		for _, q := range []diagnostics.Query{
			{}, {Kind: "future"}, {Kind: "summary", Limit: 1}, {Kind: "summary", SandboxID: "sandbox"},
			{Kind: "summary", Cursor: "x"}, {Kind: "summary", Key: "x"},
			{Kind: "operations", Key: "x"}, {Kind: "operations", Limit: -1}, {Kind: "operations", Limit: diagnostics.MaxLimit + 1},
			{Kind: "operations", Cursor: strings.Repeat("x", diagnostics.MaxCursorBytes+1)},
			{Kind: "operations", SandboxID: strings.Repeat("x", 102)}, {Kind: "sandbox"},
			{Kind: "sandbox", SandboxID: "a/b"}, {Kind: "sandbox", SandboxID: "valid", Key: "mixed"},
			{Kind: "operation"}, {Kind: "operation", Key: "x", Limit: 1}, {Kind: "operation", Key: "x", Cursor: "x"},
			{Kind: "operation", Key: "x", SandboxID: "mixed"}, {Kind: "operation", Key: "a\nb"},
			{Kind: "operation", Key: strings.Repeat("é", 129)}, {Kind: "operation", Key: string([]byte{0xff})},
		} {
			_, err := reader.Diagnostics(context.Background(), q)
			var nodeErr *Error
			if !errors.As(err, &nodeErr) || nodeErr.Code != "invalid_request" {
				t.Fatal("malformed diagnostic query was not refused before execution")
			}
		}
		for _, q := range []command{
			{Operation: "info"}, {Operation: "proof"},
			{Operation: "instance", ID: "sandbox"}, {Operation: "instances"}, {Operation: "snapshots"},
			{Operation: "policy", Policy: &NodePolicy{Version: 1}},
		} {
			if !validCommand(q) {
				t.Fatal("old command fixture is not valid")
			}
			q.Diagnostic = &diagnostics.Query{Kind: "summary"}
			var err error
			if h.server != nil {
				_, err = h.client.call(context.Background(), q)
			} else {
				_, err = h.agent.invoke(context.Background(), q)
			}
			if err == nil || validCommand(q) {
				t.Fatal("mixed diagnostic payload weakened an old command validator")
			}
		}
	})
	h := protocolHarness(t)
	for _, payload := range []string{
		`{"format":3,"operation":"diagnostics","diagnostic":{"kind":"summary","unknown":true}}`,
		`{"format":3,"operation":"diagnostics","diagnostic":{"kind":"summary"},"unknown":true}`,
		`{"format":3,"operation":"diagnostics","diagnostic":{"kind":"summary"},"id":"mixed"}`,
		`{"format":3,"operation":"diagnostics","diagnostic":{"kind":"summary"},"key":"mixed"}`,
		`{"format":3,"operation":"diagnostics","diagnostic":{"kind":"summary"},"create":{}}`,
	} {
		request, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/commands", strings.NewReader(payload))
		mustOK(t, err)
		headers(request, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
		result, err := h.client.http.Do(request)
		mustOK(t, err)
		var out response
		mustOK(t, json.NewDecoder(result.Body).Decode(&out))
		result.Body.Close()
		if out.Code != "invalid_request" || out.Diagnostic != nil {
			t.Fatal("strict RPC diagnostic validation accepted unknown/mixed fields")
		}
	}
}

func TestDiagnosticsMTLSRoleAndOwnerFence(t *testing.T) {
	h := protocolHarness(t)
	h.agent.cfg.DataGatewayIdentities = []string{"gateway"}
	before := diagnosticChanges(t, h)
	for _, change := range []func(*ClientConfig){
		func(c *ClientConfig) { c.NodeID = "wrong-node" },
		func(c *ClientConfig) { c.Incarnation = "stale-incarnation" },
		func(c *ClientConfig) { c.Incarnation = "" },
		func(c *ClientConfig) { c.ClusterID = "wrong-cluster" },
		func(c *ClientConfig) { c.Generation = 7 },
		func(c *ClientConfig) { c.ControllerIdentity = "gateway"; c.TLS = h.ca.identity(t, "gateway") },
		func(c *ClientConfig) { c.ControllerIdentity = "foreign"; c.TLS = h.ca.identity(t, "foreign") },
		func(c *ClientConfig) { c.TLS = newCA(t).identity(t, "controller") },
	} {
		cfg := h.client.cfg
		change(&cfg)
		client, err := NewClient(cfg)
		mustOK(t, err)
		_, err = client.Diagnostics(context.Background(), diagnostics.Query{Kind: "summary"})
		client.Close()
		if err == nil {
			t.Fatal("diagnostic read accepted an untrusted role, certificate or stale owner")
		}
	}
	payload := `{"format":3,"operation":"diagnostics","diagnostic":{"kind":"summary"}}`
	request, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/commands", strings.NewReader(payload))
	mustOK(t, err)
	headers(request, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
	request.Header.Add(HeaderGeneration, "1")
	result, err := h.client.http.Do(request)
	mustOK(t, err)
	result.Body.Close()
	if result.StatusCode != http.StatusForbidden {
		t.Fatal("duplicate generation header bypassed diagnostic authentication")
	}
	if diagnosticChanges(t, h) != before || h.engine.starts != 0 {
		t.Fatal("denied diagnostic query changed execution authority")
	}
}

func TestDiagnosticsCorruptUnavailableAndCancelledReadsRemainPure(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		reader := service.(DiagnosticService)
		ctx := context.Background()
		request := h.request()
		instance, err := service.Create(ctx, request)
		mustOK(t, err)
		for key, fixture := range map[string]struct{ result, phase string }{
			"create:corrupt":              {diagnosticCanary, "done"},
			"create:future":               {`{"code":"` + diagnosticCanary + `","startupStage":"` + diagnosticCanary + `"}`, "done"},
			"create:future-phase":         {`{}`, diagnosticCanary},
			"create:invalid-evidence":     {`{"pending":{"private":"` + diagnosticCanary + `"}}`, "done"},
			"future-suspension:operation": {`{"pending":true,"code":"operation_pending"}`, "pending"},
		} {
			_, err = h.agent.journal.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?)", key, instance.ID, "fixture", fixture.result, fixture.phase)
			mustOK(t, err)
		}
		_, err = h.agent.journal.db.Exec("UPDATE bindings SET phase=? WHERE id=?", "future-"+diagnosticCanary, instance.ID)
		mustOK(t, err)
		guard := &diagnosticEngineGuard{Engine: h.engine}
		h.agent.engine = guard
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
		for _, key := range []string{"create:corrupt", "create:future", "create:future-phase", "create:invalid-evidence", "future-suspension:operation"} {
			n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "operation", Key: key})
			mustOK(t, err)
			diagnosticBody(t, n)
			if n.Availability != "partial" || len(n.Operations) != 1 || n.Operations[0].State != "unknown" {
				t.Fatal("corrupt/future data became successful or complete evidence")
			}
		}
		n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "partial" || n.Sandbox.State != "unknown" || n.Sandbox.Phase != "unknown" {
			t.Fatal("unknown binding phase was exported as raw data or readiness")
		}
		for _, q := range []diagnostics.Query{{Kind: "operation", Key: "absent"}, {Kind: "sandbox", SandboxID: "absent"}} {
			_, err = reader.Diagnostics(ctx, q)
			if !errors.Is(err, ErrNotFound) {
				t.Fatal("absent identity was fabricated as an empty successful lookup")
			}
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err = reader.Diagnostics(cancelled, diagnostics.Query{Kind: "operations"}); err == nil {
			t.Fatal("cancelled diagnostic read succeeded")
		}
		if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
			t.Fatal("error/cancellation diagnostic path changed execution authority")
		}
		// A failed journal read must not reconcile or release the retained binding.
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=OFF")
		mustOK(t, err)
		_, err = h.agent.journal.db.Exec("ALTER TABLE operations RENAME TO unavailable_operations")
		mustOK(t, err)
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before = diagnosticChanges(t, h)
		if _, err = reader.Diagnostics(ctx, diagnostics.Query{Kind: "operations"}); err == nil || strings.Contains(err.Error(), diagnosticCanary) {
			t.Fatal("journal read failure was hidden or leaked private error text")
		}
		if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
			t.Fatal("unreadable journal changed execution authority")
		}
	})
}

func TestDiagnosticsSandboxLegacyGenerationAndRecordedUnknown(t *testing.T) {
	h := protocolHarness(t)
	request := h.request()
	instance, err := h.client.Create(context.Background(), request)
	mustOK(t, err)
	instance.Owner.Generation = 7
	payload, err := json.Marshal(instanceWire(instance))
	mustOK(t, err)
	_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=?,phase='unknown' WHERE id=?", payload, instance.ID)
	mustOK(t, err)
	_, err = h.client.Diagnostics(context.Background(), diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID})
	if err == nil {
		t.Fatal("current node generation read a differently fenced legacy binding")
	}
	cfg := h.client.cfg
	cfg.Generation = 7
	legacy, err := NewClient(cfg)
	mustOK(t, err)
	defer legacy.Close()
	n, err := legacy.Diagnostics(context.Background(), diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID})
	mustOK(t, err)
	if n.Owner != instance.Owner || n.Sandbox.Owner != instance.Owner || n.Sandbox.State != "unknown" || n.Sandbox.Phase != "unknown" || n.Availability != "available" {
		t.Fatal("recorded UNKNOWN or exact legacy owner was changed by observation")
	}
	if _, err = legacy.Diagnostics(context.Background(), diagnostics.Query{Kind: "summary"}); err == nil {
		t.Fatal("legacy sandbox generation bypassed node summary fence")
	}
}

func TestDiagnosticsBoundConcurrentWorkAndJournalWait(t *testing.T) {
	h := protocolHarness(t)
	for range cap(h.agent.diagnosticSlots) {
		h.agent.diagnosticSlots <- struct{}{}
	}
	_, err := h.client.Diagnostics(context.Background(), diagnostics.Query{Kind: "summary"})
	var nodeErr *Error
	if !errors.As(err, &nodeErr) || nodeErr.Code != "diagnostics_busy" {
		t.Fatal("saturated diagnostic work was queued instead of refused")
	}
	for range cap(h.agent.diagnosticSlots) {
		<-h.agent.diagnosticSlots
	}
	conn, err := h.agent.journal.db.Conn(context.Background())
	mustOK(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = h.client.Diagnostics(ctx, diagnostics.Query{Kind: "operations"})
	conn.Close()
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("diagnostic connection wait exceeded the request budget")
	}
	// A cancelled deferred read transaction/connection wait must not poison the
	// next authority consumer or require a journal/agent restart.
	n, err := h.client.Diagnostics(context.Background(), diagnostics.Query{Kind: "operations"})
	mustOK(t, err)
	if n.Availability != "available" {
		t.Fatal("cancelled read poisoned subsequent journal observation")
	}
}

func TestDiagnosticsRPCResponseIsBoundedAndSecretFree(t *testing.T) {
	h := protocolHarness(t)
	_, err := h.agent.journal.db.Exec("INSERT INTO operations VALUES('create:rpc','sandbox','fixture',?,'done')", `{"instance":{"accessToken":"`+diagnosticCanary+`","envVars":{"PRIVATE":"`+diagnosticCanary+`"}},"error":"`+diagnosticCanary+`"}`)
	mustOK(t, err)
	request, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/commands", strings.NewReader(`{"format":3,"operation":"diagnostics","diagnostic":{"kind":"operations"}}`))
	mustOK(t, err)
	headers(request, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
	result, err := h.client.http.Do(request)
	mustOK(t, err)
	defer result.Body.Close()
	body, err := io.ReadAll(io.LimitReader(result.Body, diagnostics.MaxResponseBytes+1))
	mustOK(t, err)
	if result.StatusCode != http.StatusOK || len(body) > diagnostics.MaxResponseBytes || bytes.Contains(body, []byte(diagnosticCanary)) || result.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("private RPC diagnostics lost response limits or redaction")
	}
	var out response
	mustOK(t, json.Unmarshal(body, &out))
	if out.Diagnostic == nil || len(out.Diagnostic.Operations) != 1 || out.Diagnostic.Operations[0].State != "succeeded" {
		t.Fatal("RPC did not project the actual journal operation")
	}
}

func TestDiagnosticsMissingCapacityAndExpiredBindingAreExplicit(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		reader := service.(DiagnosticService)
		instance, err := service.Create(context.Background(), h.request())
		mustOK(t, err)
		instance.ExpiresAt = time.Now().Add(-time.Minute).UTC()
		payload, err := json.Marshal(instanceWire(instance))
		mustOK(t, err)
		_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", payload, instance.ID)
		mustOK(t, err)
		guard := &diagnosticEngineGuard{Engine: h.engine}
		h.agent.engine = guard
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before := diagnosticChanges(t, h)
		resources := h.agent.resources
		h.agent.resources = nil
		n, err := reader.Diagnostics(context.Background(), diagnostics.Query{Kind: "summary"})
		h.agent.resources = resources
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Capacity != nil || n.Availability != "partial" || n.ReasonCode != "resource_missing" {
			t.Fatal("absent capacity was exposed as measured zero")
		}
		n, err = reader.Diagnostics(context.Background(), diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "partial" || n.ReasonCode != "sandbox_stale" || n.Sandbox == nil || n.Sandbox.Phase != "ready" || n.Sandbox.State != "running" {
			t.Fatal("expired recorded readiness was hidden, reconciled, or claimed current")
		}
		if diagnosticChanges(t, h) != before || guard.calls.Load() != 0 {
			t.Fatal("missing/stale observation acquired execution authority")
		}
	})
}

func TestDiagnosticsStableSuspensionIsIntentionalRecordedState(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, service Service, _ bool) {
		ctx := context.Background()
		request := h.request()
		request.EnvVars["SECRET"] = diagnosticCanary
		request.Metadata["private"] = diagnosticCanary
		paused, err := service.Create(ctx, request)
		mustOK(t, err)
		ext := service.(SuspensionService)
		_, err = ext.Suspend(ctx, paused.ID, "resident", "before-resume")
		mustOK(t, err)
		_, err = ext.Resume(ctx, paused.ID, "wake")
		mustOK(t, err)
		_, err = ext.Suspend(ctx, paused.ID, "resident", "sleep")
		mustOK(t, err)
		hibernated, err := service.Create(ctx, h.request())
		mustOK(t, err)
		_, err = ext.Suspend(ctx, hibernated.ID, "hibernate", "sleep")
		mustOK(t, err)
		guard := &diagnosticEngineGuard{Engine: e}
		h.agent.engine = guard
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
		reader := service.(DiagnosticService)
		for _, test := range []struct {
			instance core.Instance
			state    string
			count    int
		}{{paused, "paused", 4}, {hibernated, "hibernated", 2}} {
			query := diagnostics.Query{Kind: "sandbox", SandboxID: test.instance.ID, Limit: 1}
			count := 0
			for {
				n, err := reader.Diagnostics(ctx, query)
				mustOK(t, err)
				body := diagnosticBody(t, n)
				if n.Availability != "available" || n.ReasonCode != "" || n.Sandbox == nil || n.Sandbox.Phase != test.state || n.Sandbox.State != test.state || n.Owner != test.instance.Owner || len(n.Operations) != 1 {
					t.Fatal("stable suspension became corruption, uncertainty or running")
				}
				if bytes.Contains(body, []byte(test.instance.AccessToken)) {
					t.Fatal("suspension observation disclosed its private binding")
				}
				if n.Operations[0].State != "succeeded" || n.Operations[0].NativeStarted != nil || n.Operations[0].CleanupComplete != nil {
					t.Fatal("suspension observation fabricated proof or lost historical completion")
				}
				count++
				if !n.Truncated {
					break
				}
				if n.NextCursor == "" || n.NextCursor == query.Cursor || count >= test.count {
					t.Fatal("suspension operation pagination did not make bounded progress")
				}
				query.Cursor = n.NextCursor
			}
			if count != test.count {
				t.Fatal("suspension observation lost related operation history")
			}
		}
		for _, test := range []struct{ key, kind string }{
			{"pause:" + paused.ID + ":sleep", "pause"},
			{"resume:" + paused.ID + ":wake", "resume"},
			{"hibernate:" + hibernated.ID + ":sleep", "hibernate"},
		} {
			n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "operation", Key: test.key})
			mustOK(t, err)
			diagnosticBody(t, n)
			if n.Availability != "available" || len(n.Operations) != 1 || n.Operations[0].Kind != test.kind || n.Operations[0].Phase != "done" || n.Operations[0].State != "succeeded" {
				t.Fatal("published suspension command kind was hidden or misdescribed")
			}
		}
		n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "backlog", Limit: 1})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "available" || n.Backlog == nil || len(n.Backlog) != 0 || n.Truncated || n.NextCursor != "" {
			t.Fatal("intentional sleeping bindings became cleanup backlog")
		}
		if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
			t.Fatal("stable suspension diagnostics proved, resumed or mutated authority")
		}
	})
}
