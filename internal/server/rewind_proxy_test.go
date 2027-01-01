package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestRewindEmbedded(t *testing.T) {
	f, engine := autoPauseHTTPFixture(t, false)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"base"}`, nil, 201)
	id := created["sandboxID"].(string)
	path := "/v2/sandboxes/" + id
	const body = `{"step":"before"}`
	step := f.request(f.public, "POST", path+"/checkpoints/step", body, nil, 201)
	list := f.request(f.public, "GET", path+"/checkpoints/steps", "", nil, 200)
	steps := list["steps"].([]any)
	if len(steps) != 1 || steps[0].(map[string]any)["artifactRef"] != step["artifactRef"] || step["name"] != "before" {
		t.Fatalf("captured step not listed: %v", list)
	}
	// Fail once after the source has been removed. Authorization for the
	// retry must resolve the pending owner, not require a running VM.
	engine.mu.Lock()
	engine.allowEmptyEnv = false
	engine.mu.Unlock()
	f.request(f.public, "POST", path+"/rewind", body, nil, 503)
	engine.mu.Lock()
	engine.allowEmptyEnv = true
	engine.mu.Unlock()
	result := f.request(f.public, "POST", path+"/rewind", body, nil, 200)
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if result["generation"] != float64(1) || result["identityPreserved"] != true || engine.live[id].AccessToken != created["envdAccessToken"] {
		t.Fatalf("local rewind lost sandbox identity: %v", result)
	}
}

func TestRewindAuthorizationWithOptionalRouteContext(t *testing.T) {
	f, _ := autoPauseHTTPFixture(t, false)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"base"}`, nil, http.StatusCreated)
	id := created["sandboxID"].(string)
	path := "/v2/sandboxes/" + id + "/checkpoints/"
	f.request(f.public, "POST", path+"step", `{"step":"before"}`, nil, http.StatusCreated)
	node, err := f.app.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	list := func() *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path+"steps", nil)
		r.Header.Set("X-API-KEY", f.key)
		w := httptest.NewRecorder()
		f.app.ServeHTTP(w, r)
		return w
	}

	route := node.routeCtx
	node.routeCtx = nil
	w := list()
	var checkpoints struct{ Steps []struct{ Name string } }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &checkpoints) != nil ||
		len(checkpoints.Steps) != 1 || checkpoints.Steps[0].Name != "before" {
		t.Fatalf("list without route context: %d %s", w.Code, w.Body)
	}

	node.routeCtx = route
	node.revokeRoute()
	if w := list(); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), `"before"`) {
		t.Fatalf("list on revoked route: %d %s", w.Code, w.Body)
	}
}

func TestRewindProxy(t *testing.T) {
	const cluster, key = "step-cluster", "step-key"
	svc := newE2BCompatMockService(t, "step-node", cluster)
	info, _ := svc.Info(t.Context())
	id, err := core.NewExecutionID(info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Create(t.Context(), nodeagent.CreateRequest{ID: id, TemplateID: "base", StorageMode: "none", TimeoutSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	foreign := inst
	foreign.ID, err = core.NewExecutionID(info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	foreign.Owner.Incarnation = "previous"
	svc.instances[foreign.ID] = foreign
	step := fmt.Sprintf(`{"sandboxID":%q,"name":"build","sequence":3,"active":true,"createdAt":"2026-01-02T03:04:05Z","artifactRef":"ref-3","evictedSteps":["old"]}`, id)
	list := fmt.Sprintf(`{"sandboxID":%q,"generation":4,"steps":[%s]}`, id, step)
	ca := newControllerCA(t)
	controller := ca.identity(t, "controller")
	var forkCalls atomic.Int32
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/2.0" {
			t.Errorf("node request negotiated %s", r.Proto)
		}
		if !verifiedRole(r, "controller") || r.Header.Get(nodeagent.HeaderNodeID) != info.Owner.NodeID || r.Header.Get(nodeagent.HeaderIncarnation) != info.Owner.Incarnation || r.Header.Get(nodeagent.HeaderClusterID) != cluster || r.Header.Get(nodeagent.HeaderGeneration) != "1" {
			t.Error("missing owner or controller identity")
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), inst.AccessToken) || r.Header.Get("X-API-KEY") != "" || r.Header.Get("X-Access-Token") != "" {
			t.Error("credentials forwarded to node")
		}
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/"+id) {
		case "POST /checkpoints/step":
			var req map[string]any
			if json.Unmarshal(b, &req) != nil || len(req) != 2 || req["step"] != "build" || req["overwrite"] != true {
				t.Errorf("capture body: %s", b)
			}
			w.WriteHeader(201)
			io.WriteString(w, step)
		case "POST /checkpoints/step/fork":
			forkCalls.Add(1)
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("missing fork content type")
			}
			serveTestStepFork(t, w, id, inst.AccessToken, b)
		case "GET /checkpoints/steps":
			if len(b) != 0 {
				t.Error("unexpected list body")
			}
			io.WriteString(w, list)
		case "POST /rewind":
			var req map[string]string
			if json.Unmarshal(b, &req) != nil || len(req) != 1 {
				t.Errorf("rewind body: %s", b)
			}
			name := req["step"]
			if name == "oom-race" || name == "malformed-gone" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusGone)
				if name == "oom-race" {
					io.WriteString(w, `{"code":410,"error_code":"sandbox_oom_killed","message":"private"}`)
				} else {
					io.WriteString(w, `{"code":410,"error_code":"unknown","message":"private"}`)
				}
				return
			}
			if name == "legacy" {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"retired_lifecycle_hooks"}`)
				return
			}
			if name == "volume-mismatch" {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"rewind_volume_mismatch"}`)
				return
			}
			if name == "volumes" || name == "oversized" {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"rewind_volumes_attached"}`)
				if name == "oversized" {
					io.WriteString(w, strings.Repeat(" ", rewindBodyLimit))
				}
				return
			}
			if status := map[string]int{"bad": 400, "missing": 404, "busy": 409, "outage": 500}[name]; status != 0 {
				http.Error(w, "private", status)
				return
			}
			fmt.Fprintf(w, `{"sandboxID":%q,"step":%q,"generation":5,"previousGeneration":4,"restoredAt":"2026-01-02T03:04:05Z","identityPreserved":%t}`, id, name, name == "build")
		default:
			t.Errorf("unexpected node call %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	var connections atomic.Int32
	node.EnableHTTP2 = true
	node.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	node.TLS, err = nodeagent.ServerTLS(ca.identity(t, info.Owner.NodeID))
	if err != nil {
		t.Fatal(err)
	}
	node.StartTLS()
	defer node.Close()
	cfg := Config{ClusterID: cluster, TLS: &controller, ControllerIdentity: "controller", ManagementBodyTimeoutSeconds: 2}
	cfg.Worker.OperationTimeoutSeconds = 3
	backend := &sandboxEventBackend{}
	app := &Server{sandboxGateway: &sandboxGateway{
		cfg: cfg, router: newExecutionRouter(time.Minute), apiKeyHash: sha256.Sum256([]byte(key)),
		eventSink: observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{}),
	}}
	t.Cleanup(func() { _ = app.closeEventSink() })
	defer app.closeRewindTransports()
	install := func(address string) {
		t.Helper()
		h := info.Heartbeat
		config := core.NodeConfig{ID: h.ID, Address: address, TemplateID: h.TemplateID, CPUCount: h.CPUCount, MemoryMB: h.MemoryMB, DiskSizeMB: h.DiskSizeMB}
		if err := app.router.install(&executionNode{config: config, info: info, service: svc, policyVersion: info.PolicyVersion}); err != nil {
			t.Fatal(err)
		}
		if err := app.router.observe(h); err != nil {
			t.Fatal(err)
		}
	}
	install(node.URL)
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	call := func(auth, method, path, body string, want int) string {
		t.Helper()
		resp, data := doE2BReq(t, srv, auth, method, "/v2/sandboxes/"+path, body)
		if resp.StatusCode != want || strings.Contains(string(data), inst.AccessToken) || strings.Contains(string(data), "private") {
			t.Fatalf("%s: status %d (want %d), response %s", path, resp.StatusCode, want, data)
		}
		return string(data)
	}
	for _, route := range []struct{ method, suffix string }{{"POST", "/checkpoints/step"}, {"GET", "/checkpoints/steps"}, {"POST", "/rewind"}, {"POST", "/checkpoints/step/fork"}} {
		call("", route.method, id+route.suffix, "", 401)
		call(key, route.method, "unknown"+route.suffix, "", 404)
	}
	rewindAPITestJSON(t, call(key, "POST", id+"/checkpoints/step", `{"step":"build","overwrite":true}`, 201), step)
	rewindAPITestJSON(t, call(key, "GET", id+"/checkpoints/steps", "", 200), list)
	got := call(key, "POST", id+"/rewind", `{"step":"build"}`, 200)
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"sandboxID":%q,"step":"build","generation":5,"previousGeneration":4,"restoredAt":"2026-01-02T03:04:05Z","identityPreserved":true,"templateID":"base","envdPort":49983,"leaseDeadline":%q}`, id, inst.ExpiresAt.Format(time.RFC3339Nano)))
	for name, message := range map[string]string{
		"legacy":    worker.ErrRetiredCheckpointHooks.Error(),
		"volumes":   "step checkpoints and rewind are not supported while writable volumes are attached",
		"busy":      "step already exists or sandbox is busy",
		"oversized": "step already exists or sandbox is busy",
	} {
		got := call(key, "POST", id+"/rewind", fmt.Sprintf(`{"step":%q}`, name), 409)
		rewindAPITestJSON(t, got, fmt.Sprintf(`{"code":409,"message":%q}`, message))
	}
	mismatch := call(key, "POST", id+"/rewind", `{"step":"volume-mismatch"}`, 409)
	rewindAPITestJSON(t, mismatch, `{"code":409,"message":"step volume identity does not match or cannot be verified"}`)
	if !strings.Contains(mismatch, `"error_code":"rewind_volume_mismatch"`) {
		t.Fatalf("remote volume mismatch lost its stable error code: %s", mismatch)
	}
	batch := fmt.Sprintf(`{"items":[{"op":"rewind","sandboxID":%q,"step":"volume-mismatch"}]}`, id)
	rewindAPITestJSON(t, call(key, "POST", "batch", batch, 200), `{"results":[
		{"index":0,"op":"rewind","status":409,"error":"step volume identity does not match or cannot be verified"}
	],"succeeded":0,"failed":1}`)
	gone := call(key, "POST", id+"/rewind", `{"step":"oom-race"}`, http.StatusGone)
	if !strings.Contains(gone, `"error_code":"sandbox_oom_killed"`) || !strings.Contains(gone, `"hint":`) {
		t.Fatalf("terminalization between authorization and the peer operation lost typed refusal: %s", gone)
	}
	for name, status := range map[string]int{"bad": 400, "missing": 404, "outage": 503, "changed": 503, "malformed-gone": 503} {
		call(key, "POST", id+"/rewind", fmt.Sprintf(`{"step":%q}`, name), status)
	}
	// A valid route tag alone cannot authorize another incarnation's sandbox.
	for op, extra := range map[string]string{"delete": "", "rewind": `,"step":"build"`} {
		body := fmt.Sprintf(`{"items":[{"op":"rewind","sandboxID":%q,"step":"build"},{"op":%q,"sandboxID":%q%s}]}`, id, op, foreign.ID, extra)
		rewindAPITestJSON(t, call(key, "POST", "batch", body, 200), fmt.Sprintf(`{"results":[
			{"index":0,"op":"rewind","status":200,"sandboxID":%q,"step":"build","generation":5},
			{"index":1,"op":%q,"status":404,"error":"step or sandbox not found"}
		],"succeeded":1,"failed":1}`, id, op))
	}
	if _, err := svc.Instance(t.Context(), foreign.ID); err != nil {
		t.Fatal("unauthorized delete reached the node")
	}
	call(key, "POST", foreign.ID+"/checkpoints/step/fork", `{"step":"build","count":1}`, 404)
	checkStepForkProxy(t, id, key, call)
	before := forkCalls.Load()
	if err := app.router.observe(info.Heartbeat, NodeCondition{Type: NodeConditionMemoryPressure, Status: ConditionTrue}); err != nil {
		t.Fatal(err)
	}
	rewindAPITestJSON(t, call(key, "POST", id+"/checkpoints/step/fork", `{"step":"build","count":1}`, 503), `{"code":503,"message":"no accepting execution node"}`)
	if forkCalls.Load() != before {
		t.Fatal("step fork reached node blocked by a pressure condition")
	}
	rewindAPITestJSON(t, call(key, "GET", id+"/checkpoints/steps", "", 200), list)
	rewindAPITestJSON(t, call(key, "POST", id+"/rewind", `{"step":"build"}`, 200), got)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r := httptest.NewRequest("GET", "/v2/sandboxes/"+id+"/checkpoints/steps", nil)
			r.Header.Set("X-API-KEY", key)
			w := httptest.NewRecorder()
			srv.Config.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ref-3") {
				t.Errorf("concurrent list: %d %s", w.Code, w.Body)
			}
		})
	}
	wg.Wait()
	if got := connections.Load(); got != 1 {
		t.Fatalf("sequential and concurrent rewind requests opened %d TLS connections", got)
	}

	// The replacement has a trusted issuer and valid IP SAN, but the wrong role.
	wrong := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("request reached the wrong node")
		io.WriteString(w, list)
	}))
	wrong.TLS, err = nodeagent.ServerTLS(ca.identity(t, "other-node"))
	if err != nil {
		t.Fatal(err)
	}
	wrong.StartTLS()
	defer wrong.Close()
	install(wrong.URL)
	call(key, "GET", id+"/checkpoints/steps", "", 503)
	call(key, "POST", id+"/checkpoints/step/fork", `{"step":"build","count":1}`, 503)
	checkStepForkEvents(t, app, backend, inst, "fork-a", "fork-survivor")

	// The failure outlives the original lease; only deletion may bypass it.
	for _, failed := range []core.Instance{inst, foreign} {
		failed.State, failed.ErrorCode = "failed", "oom_killed"
		failed.ExpiresAt = time.Now().Add(-time.Hour)
		svc.mu.Lock()
		svc.instances[failed.ID] = failed
		svc.mu.Unlock()
	}
	batch = fmt.Sprintf(`{"items":[{"op":"rewind","sandboxID":%q,"step":"build"},{"op":"delete","sandboxID":%q}]}`, id, foreign.ID)
	got = call(key, "POST", "batch", batch, 200)
	var refused batchResponse
	if json.Unmarshal([]byte(got), &refused) != nil || refused.Failed != 2 || len(refused.Results) != 2 ||
		refused.Results[0].Status != http.StatusGone || refused.Results[0].ErrorCode != "sandbox_oom_killed" || refused.Results[0].Hint == "" ||
		refused.Results[1].Status != http.StatusNotFound || refused.Results[1].ErrorCode != "" {
		t.Fatalf("batch confused failed and unowned sandboxes: %s", got)
	}
	batch = fmt.Sprintf(`{"items":[{"op":"delete","sandboxID":%q}]}`, id)
	rewindAPITestJSON(t, call(key, "POST", "batch", batch, 200), fmt.Sprintf(`{"results":[
		{"index":0,"op":"delete","status":204,"sandboxID":%q}
	],"succeeded":1,"failed":0}`, id))
	call(key, "GET", id, "", 404)
}

func TestRewindProxyPropagatesTraceparent(t *testing.T) {
	ca := newControllerCA(t)
	controller := ca.identity(t, "controller")
	g := &sandboxGateway{cfg: Config{TLS: &controller, ControllerIdentity: "controller", ClusterID: "test"}}
	g.cfg.Worker.OperationTimeoutSeconds = 3
	defer g.closeRewindTransports()

	seen := make(chan http.Header, 1)
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		io.WriteString(w, `{}`)
	}))
	var err error
	node.TLS, err = nodeagent.ServerTLS(ca.identity(t, "node"))
	if err != nil {
		t.Fatal(err)
	}
	node.StartTLS()
	defer node.Close()
	n := &executionNode{config: core.NodeConfig{Address: node.URL}}
	n.info.Owner = core.ExecutionOwner{NodeID: "node", Incarnation: "one", Generation: 1}
	proxy := &rewindProxy{gateway: g, node: n}
	for _, action := range []string{"checkpoints/step", "checkpoints/steps", "rewind", "checkpoints/step/fork"} {
		t.Run(action, func(t *testing.T) {
			parent, err := observability.NewTraceContext(action != "checkpoints/steps")
			if err != nil {
				t.Fatal(err)
			}
			var body any
			if action != "checkpoints/steps" {
				body = map[string]string{"step": "save"}
			}
			ctx := observability.WithTraceContext(t.Context(), parent)
			if _, err := proxy.call(ctx, "sb", action, body, http.StatusOK, &struct{}{}); err != nil {
				t.Fatal(err)
			}
			got, ok, err := observability.ExtractTraceparent(<-seen)
			if err != nil || !ok || got != parent {
				t.Fatalf("node received traceparent %v, want %v (err=%v)", got, parent, err)
			}
		})
	}
}

func TestRewindProxyRouteLifetime(t *testing.T) {
	ca := newControllerCA(t)
	controller := ca.identity(t, "controller")
	var connections atomic.Int32
	closed := make(chan struct{}, 10)
	// HTTP/1.1 requires draining the error payload before it can reuse a socket.
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/rewind") {
			http.Error(w, "step unavailable", http.StatusConflict)
			return
		}
		io.WriteString(w, `{"sandboxID":"sb","generation":3,"steps":[]}`)
	}))
	node.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			connections.Add(1)
		case http.StateClosed:
			closed <- struct{}{}
		}
	}
	var err error
	node.TLS, err = nodeagent.ServerTLS(ca.identity(t, "node"))
	if err != nil {
		t.Fatal(err)
	}
	node.StartTLS()
	defer node.Close()
	g := &sandboxGateway{cfg: Config{TLS: &controller, ControllerIdentity: "controller"}}
	g.cfg.Worker.OperationTimeoutSeconds = 3
	defer g.closeRewindTransports()
	n := &executionNode{config: core.NodeConfig{Address: node.URL}}
	n.info.Owner = core.ExecutionOwner{NodeID: "node", Incarnation: "one", Generation: 1}
	n.routeCtx, n.revokeRoute = context.WithCancel(t.Context())
	defer n.revokeRoute()
	p := &rewindProxy{gateway: g, node: n, ctx: t.Context()}
	list := func(want int32) {
		t.Helper()
		_, generation, err := p.ListStepsWithGeneration("sb")
		if err != nil || generation != 3 || connections.Load() != want {
			t.Fatalf("list: generation=%d connections=%d want=%d err=%v", generation, connections.Load(), want, err)
		}
	}
	list(1)
	for range 2 {
		_, err := p.Rewind(t.Context(), nodeagent.RewindRequest{Identity: nodeagent.SandboxIdentity{SandboxID: "sb"}, Step: "busy"})
		if !errors.Is(err, nodeagent.ErrStepExists) {
			t.Fatal(err)
		}
	}
	list(1)
	n.info.Owner.Incarnation = "two"
	list(2)
	awaitObserverEvent(t, closed)
	n.config.Address += "/"
	list(3)
	awaitObserverEvent(t, closed)
	p.node = &executionNode{info: n.info, config: n.config, routeCtx: n.routeCtx}
	list(4)
	awaitObserverEvent(t, closed)
	route, revoke := context.WithCancel(t.Context())
	p.node.routeCtx = route
	list(5)
	awaitObserverEvent(t, closed)
	n.revokeRoute() // An obsolete callback must not close the replacement.
	list(5)
	revoke()
	awaitObserverEvent(t, closed)
	if _, _, err := p.ListStepsWithGeneration("sb"); !errors.Is(err, nodeagent.ErrRewindBackendUnavailable) {
		t.Fatalf("revoked route: %v", err)
	}
	p.node.routeCtx = nil
	list(6)
	g.closeRewindTransports()
	awaitObserverEvent(t, closed)
	if _, _, err := p.ListStepsWithGeneration("sb"); !errors.Is(err, nodeagent.ErrRewindBackendUnavailable) {
		t.Fatalf("closed gateway: %v", err)
	}
}
