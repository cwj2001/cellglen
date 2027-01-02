package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The startup slot controls queued -> starting; the engine barrier controls
// starting -> ready. Neither depends on how quickly the test process runs.
type asyncHTTPEngine struct {
	*controllerStateEngine
	entered chan string
	boot    chan struct{}
	fail    bool
}

func (e *asyncHTTPEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	select {
	case e.entered <- i.ID:
	case <-ctx.Done():
		return core.LifecycleResult{}, ctx.Err()
	}
	select {
	case <-e.boot:
	case <-ctx.Done():
		return core.LifecycleResult{}, ctx.Err()
	}
	if e.fail {
		return core.LifecycleResult{}, settledIntentFailure{}
	}
	return e.controllerStateEngine.Provision(ctx, i, storage)
}

func asyncHTTPFixture(t *testing.T, name string, slots, depth int, remote, fail bool) (*controllerHTTPFixture, *asyncHTTPEngine, func()) {
	t.Helper()
	cfg, state := newJournalHTTPNode(t, "test", 10)
	cfg.ID, cfg.MaxInstances, cfg.MaxAsyncQueued = name, slots, depth
	cfg.PortMin, cfg.PortMax = 41000, 41000+slots-1
	engine := &asyncHTTPEngine{controllerStateEngine: state, entered: make(chan string, slots), boot: make(chan struct{}), fail: fail}
	f := newJournalHTTPFixture(t, cfg, engine, remote, httptest.NewServer)
	unblock := sync.OnceFunc(func() { close(engine.boot) })
	t.Cleanup(unblock)
	return f, engine, unblock
}

func holdAsyncSlot(t *testing.T, f *controllerHTTPFixture) func() {
	t.Helper()
	release, err := f.resources.AcquireStartupSlot(t.Context(), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return release
}

func submitAsync(f *controllerHTTPFixture, path, prefer, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("X-API-KEY", f.key)
	r.Header.Set("Content-Type", "application/json")
	if prefer != "" {
		r.Header.Set("Prefer", prefer)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	f.app.ServeHTTP(w, r)
	return w.ResponseRecorder
}

func acceptedSandbox(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var got struct {
		SandboxID, ClientID, TemplateID, EnvdAccessToken, TrafficAccessToken, State string
		StartedAt, EndAt                                                            time.Time
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.SandboxID == "" || got.ClientID != "test" || got.TemplateID != "test" || len(got.EnvdAccessToken) < 32 || got.State != "queued" || got.StartedAt.IsZero() || !got.EndAt.After(got.StartedAt) || w.Header().Get("Location") != "/v2/sandboxes/"+got.SandboxID || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("invalid acceptance: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	if got.TrafficAccessToken != guestproxy.DeriveTrafficAccessToken(got.EnvdAccessToken, got.SandboxID) {
		t.Fatal("missing or invalid traffic credential on async admission")
	}
	return got.SandboxID
}

type failedStartupCleanupEngine struct {
	*controllerStateEngine
	removing, release chan struct{}
}

func (e *failedStartupCleanupEngine) Provision(context.Context, core.Instance, core.Storage) (core.LifecycleResult, error) {
	return core.LifecycleResult{}, errors.New("startup needs native cleanup")
}

func (e *failedStartupCleanupEngine) Remove(ctx context.Context, i core.Instance) error {
	close(e.removing)
	select {
	case <-e.release:
		return e.controllerStateEngine.Remove(ctx, i)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestConnectAndExecObserveFailureDuringStartupCleanup(t *testing.T) {
	cfg, state := newJournalHTTPNode(t, "test", 10)
	cfg.PortMin, cfg.PortMax = 41000, 41000
	engine := &failedStartupCleanupEngine{state, make(chan struct{}), make(chan struct{})}
	f := newJournalHTTPFixture(t, cfg, engine, true, httptest.NewServer)
	defer close(engine.release)
	accepted := submitAsync(f, "/v2/sandboxes", "respond-async", "", `{}`)
	id := acceptedSandbox(t, accepted)
	var descriptor struct{ EnvdAccessToken string }
	if err := json.Unmarshal(accepted.Body.Bytes(), &descriptor); err != nil {
		t.Fatal(err)
	}
	select {
	case <-engine.removing:
	case <-time.After(3 * time.Second):
		t.Fatal("failed startup did not start cleanup")
	}
	for _, path := range []string{"/v2/sandboxes/" + id + "/connect", "/exec"} {
		headers := map[string]string{"Content-Type": "application/json"}
		if path == "/exec" {
			headers["E2b-Sandbox-Id"] = id
			headers["E2b-Sandbox-Port"] = "49983"
			headers["X-Access-Token"] = descriptor.EnvdAccessToken
		}
		problem := f.request(f.public, "POST", path, `{}`, headers, http.StatusGone)
		if problem["error_code"] != "sandbox_failed" || problem["hint"] == nil || problem["envdAccessToken"] != nil {
			t.Fatalf("%s: unexpected refusal %v", path, problem)
		}
	}
}

func TestAsyncCreateHTTPProgressAndConnect(t *testing.T) {
	for _, tc := range []struct {
		path, prefer, applied string
		remote, fail          bool
	}{
		{"/v2/sandboxes", "wait=1, respond-async", "respond-async", false, false},
		{"/v2/sandboxes?async=true", "", "", false, false},
		{"/sandboxes", "respond-async", "respond-async", true, false},
		{"/sandboxes?async=true", "", "", true, true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f, engine, boot := asyncHTTPFixture(t, "node-a", 2, 0, tc.remote, tc.fail)
			release := holdAsyncSlot(t, f)
			submitted := make(chan *httptest.ResponseRecorder, 1)
			go func() { submitted <- submitAsync(f, tc.path, tc.prefer, "", `{}`) }()
			var w *httptest.ResponseRecorder
			select {
			case w = <-submitted:
			case <-time.After(2 * time.Second):
				t.Fatal("admission waited for the held startup slot")
			}
			id := acceptedSandbox(t, w)
			if len(engine.entered) != 0 || w.Header().Get("Preference-Applied") != tc.applied {
				t.Fatalf("before slot release: starts=%d preference=%q", len(engine.entered), w.Header().Get("Preference-Applied"))
			}
			check := func(path, want string) {
				t.Helper()
				got := f.request(f.public, "GET", path+id, "", nil, 200)
				if got["state"] != want || got["sandboxID"] != id || got["envdAccessToken"] != nil ||
					(want == "failed" && (got["errorCode"] != "execution_failed" || got["failureReason"] == "" || got["failureReason"] == nil || got["exit"] != nil)) {
					t.Fatalf("want %s: %v", want, got)
				}
			}
			checkStartupInventory := func(want string) {
				t.Helper()
				items := suspensionList(t, f, "?state=queued,starting")
				if len(items) != 1 || items[0]["sandboxID"] != id || items[0]["state"] != want || len(items[0]) != 2 {
					t.Fatalf("wrong preflight inventory for %s: %v", want, items)
				}
				if normal := suspensionList(t, f, ""); len(normal) != 0 {
					t.Fatalf("provisional guest leaked to normal list: %v", normal)
				}
			}
			checkStartupInventory("queued")
			check("/v2/sandboxes/", "queued")
			release()
			select {
			case startedID := <-engine.entered:
				if startedID != id {
					t.Fatalf("started %s instead of %s", startedID, id)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no native start")
			}
			check("/sandboxes/", "starting")
			checkStartupInventory("starting")
			connected := make(chan *httptest.ResponseRecorder, 1)
			go func() { connected <- submitAsync(f, "/v2/sandboxes/"+id+"/connect", "", "", `{"timeout":400}`) }()
			select {
			case result := <-connected:
				t.Fatalf("connect returned before boot: %d %s", result.Code, result.Body)
			case <-time.After(15 * time.Millisecond):
			}
			boot()
			select {
			case result := <-connected:
				if tc.fail {
					var problem struct {
						ErrorCode string `json:"error_code"`
						Hint      string `json:"hint"`
					}
					if result.Code != http.StatusGone || json.Unmarshal(result.Body.Bytes(), &problem) != nil || problem.ErrorCode != "sandbox_failed" || problem.Hint == "" {
						t.Fatalf("failed connect: %d %s", result.Code, result.Body)
					}
					check("/v2/sandboxes/", "failed")
					check("/sandboxes/", "failed")
					if rows := suspensionList(t, f, "?state=failed"); len(rows) != 1 || rows[0]["sandboxID"] != id || rows[0]["errorCode"] != "execution_failed" || rows[0]["exit"] != nil {
						t.Fatalf("async failure missing from terminal catalog: %v", rows)
					}
				} else {
					if result.Code != 200 || !strings.Contains(result.Body.String(), id) || !strings.Contains(result.Body.String(), "envdAccessToken") {
						t.Fatalf("connect: %d %s", result.Code, result.Body)
					}
					check("/v2/sandboxes/", "running")
					check("/sandboxes/", "running")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("connect remained parked after boot")
			}
		})
	}
}

func TestAsyncLifecycleMetering(t *testing.T) {
	for _, tc := range []struct{ remote, fail bool }{{}, {true, false}, {false, true}, {true, true}} {
		t.Run(fmt.Sprintf("remote=%t/fail=%t", tc.remote, tc.fail), func(t *testing.T) {
			f, engine, boot := asyncHTTPFixture(t, "node-a", 2, 0, tc.remote, tc.fail)
			backend := &sandboxEventBackend{}
			f.app.eventSink = observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{})
			t.Cleanup(func() { f.app.closeEventSink() })
			if !tc.remote {
				f.app.wireEmbeddedEvents(f.app.router.nodes()[0].service)
			}
			release := holdAsyncSlot(t, f)
			post := func() *httptest.ResponseRecorder {
				return submitAsync(f, "/sandboxes", "respond-async", "meter", `{}`)
			}
			id := acceptedSandbox(t, post())
			if acceptedSandbox(t, post()) != id {
				t.Fatal("replay changed the metered sandbox")
			}
			release()
			select {
			case <-engine.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("native start did not arrive")
			}
			boot()
			waiter := f.app.router.nodes()[0].service.(interface {
				WaitReady(context.Context, string) (core.Instance, error)
			})
			ready, err := waiter.WaitReady(t.Context(), id)
			if tc.fail && (err == nil || ready.State != "failed") || !tc.fail && (err != nil || ready.State != "running") {
				t.Fatalf("unexpected startup result: %s %v", ready.State, err)
			}
			f.app.metering.Wait()
			want := []observability.EventType{observability.EventSandboxAccepted}
			var syncID string
			if !tc.fail {
				syncID = requireKeyedCreate(t, submitAsync(f, "/sandboxes", "", "sync", `{}`))
				f.request(f.public, "DELETE", "/sandboxes/"+syncID, "", nil, 204)
				want = append(want, observability.EventSandboxCreated, observability.EventSandboxCreated, observability.EventSandboxDeleted)
			}
			if err := f.app.closeEventSink(); err != nil {
				t.Fatal(err)
			}
			if len(backend.events) != len(want) {
				t.Fatalf("events: %+v, want %v", backend.events, want)
			}
			for n, kind := range want {
				event := backend.events[n]
				if n == 2 {
					id = syncID
				}
				if event.Type != kind || event.SandboxID != id || event.NodeID != "node-a" || event.Time.IsZero() {
					t.Fatalf("wrong event %d: %+v", n, event)
				}
				if kind == observability.EventSandboxAccepted && (event.TemplateID != "test" || event.Resources.VCPUs != 1 || event.Resources.MemoryMB != 128 || event.Resources.DiskMB != 256) {
					t.Fatalf("acceptance lost resource profile: %+v", event)
				}
			}
		})
	}
}

func TestDrainPlansOnlyCancellableStarts(t *testing.T) {
	for _, async := range []bool{false, true} {
		t.Run(fmt.Sprintf("async=%t", async), func(t *testing.T) {
			f, engine, boot := asyncHTTPFixture(t, "node-a", 2, 0, true, false)
			node := f.app.router.nodes()[0]
			path := "/sandboxes"
			if async {
				path += "?async=true"
			}
			submitted := make(chan *httptest.ResponseRecorder, 1)
			go func() { submitted <- submitAsync(f, path, "", "", `{}`) }()
			var id string
			select {
			case id = <-engine.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("startup never reached the engine")
			}
			ctx := nodeagent.WithDrainPolicyVersion(t.Context(), 2)
			if err := node.service.ApplyPolicy(ctx, nodeagent.NodePolicy{Version: 2, Draining: true, MaxInstances: 2, MaxSnapshots: 4}); err != nil {
				t.Fatal(err)
			}
			backend := startupDrainBackend{NodeAgentDrainBackend{ResolveNode: func(string) (nodeagent.Service, core.ExecutionOwner, error) {
				return node.service, node.info.Owner, nil
			}}}
			evictor, err := NewNodeDrainEvictor(NodeDrainEvictorConfig{Backend: backend})
			if err != nil {
				t.Fatal(err)
			}
			want := DrainEvictionReport{Remaining: 1, Skipped: 1}
			if async {
				want = DrainEvictionReport{Terminated: 1}
			}
			for _, dry := range []bool{true, false} {
				planCtx := context.WithValue(ctx, drainStartupsKey{}, make(map[string]bool))
				targets, err := f.app.listDrainTargets(planCtx, node.config.ID)
				if err != nil || len(targets) != 1 || targets[0].SandboxID != id {
					t.Fatalf("drain inventory: %+v %v", targets, err)
				}
				got, err := evictor.Drain(planCtx, node.config.ID, targets, NodeDrainOptions{DryRun: dry}, nil)
				if err != nil || got != want {
					t.Fatalf("dry=%t: %+v %v, want %+v", dry, got, err, want)
				}
			}
			boot()
			if w := <-submitted; async {
				if acceptedSandbox(t, w) != id {
					t.Fatal("drain retired the wrong startup")
				}
			} else if requireKeyedCreate(t, w) != id {
				t.Fatal("drain interfered with synchronous startup")
			}
		})
	}
}

func TestIntentAndForkMetering(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			f, _, boot := asyncHTTPFixture(t, "node-a", 5, 0, remote, false)
			backend := &sandboxEventBackend{}
			f.app.eventSink = observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{})
			t.Cleanup(func() { f.app.closeEventSink() })
			if !remote {
				f.app.wireEmbeddedEvents(f.app.router.nodes()[0].service)
			}
			release := holdAsyncSlot(t, f)
			post := func(async bool) string {
				t.Helper()
				path, status := "/v1/create-intents", 201
				if async {
					path, status = path+"?async=true", 202
				}
				body := asyncIntentBody(f, fmt.Sprintf("intent-%t", async))
				result := f.request(f.public, "POST", path, body, nil, status)
				replay := f.request(f.public, "POST", path, body, nil, status)
				if replay["sandboxID"] != result["sandboxID"] {
					t.Fatal("intent replay changed identity")
				}
				return result["sandboxID"].(string)
			}
			asyncID := post(true)
			release()
			boot()
			waitHTTPAutoPause(t, f, asyncID, "running")
			f.app.metering.Wait()
			syncID := post(false)
			wantCreated := map[string]int{syncID: 1, asyncID: 1}
			fork := submitAsync(f, "/sandboxes/"+syncID+"/fork", "", "", `{"count":1}`)
			var children []struct{ Sandbox struct{ SandboxID string } }
			if fork.Code != 201 || json.Unmarshal(fork.Body.Bytes(), &children) != nil || len(children) != 1 || children[0].Sandbox.SandboxID == "" {
				t.Fatalf("snapshot fork failed: status=%d", fork.Code)
			}
			wantCreated[children[0].Sandbox.SandboxID] = 1
			if !remote {
				path := "/v2/sandboxes/" + syncID + "/checkpoints/step"
				f.request(f.public, "POST", path, `{"step":"base"}`, nil, 201)
				w := submitAsync(f, path+"/fork", "", "", `{"step":"base","count":1}`)
				var result forkStepResponse
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Created != 1 {
					t.Fatalf("step fork failed: status=%d created=%d failed=%d", w.Code, result.Created, result.Failed)
				}
				wantCreated[result.Branches[0].SandboxID] = 1
			}
			if err := f.app.closeEventSink(); err != nil {
				t.Fatal(err)
			}
			accepted := 0
			for _, e := range backend.events {
				switch e.Type {
				case observability.EventSandboxCreated:
					if e.Resources.VCPUs <= 0 || e.Resources.MemoryMB != 128 || e.Resources.DiskMB <= 0 {
						t.Fatalf("missing creation resources: %+v", e)
					}
					wantCreated[e.SandboxID]--
				case observability.EventSandboxAccepted:
					if e.SandboxID != asyncID || e.Resources.MemoryMB != 128 {
						t.Fatalf("wrong acceptance: %+v", e)
					}
					accepted++
				}
			}
			if accepted != 1 {
				t.Fatalf("async intent emitted %d acceptances", accepted)
			}
			for id, missing := range wantCreated {
				if missing != 0 {
					t.Fatalf("expected one creation for %s: %+v", id, backend.events)
				}
			}
		})
	}
}

type meterObservationNode struct {
	nodeagent.Service
	instance core.Instance
	readyAt  time.Time
	waits    int
}

func (n *meterObservationNode) Instance(ctx context.Context, id string) (core.Instance, error) {
	i := n.instance
	if !time.Now().Before(n.readyAt) {
		i.State = "running"
		i.ExpiresAt = time.Now().Add(time.Minute)
	}
	return i, nil
}

func (n *meterObservationNode) WaitReady(ctx context.Context, id string) (core.Instance, error) {
	n.waits++
	<-ctx.Done()
	return core.Instance{}, ctx.Err()
}

func TestRemoteMeteringUsesStartupTimeoutNotClientWaiters(t *testing.T) {
	for _, ready := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			app, _ := keyedCreateServer(t)
			app.cfg.Worker.OperationTimeoutSeconds = 3
			node := app.router.nodes()[0]
			start := time.Now()
			id, err := core.NewExecutionID(node.info.RouteTag, false)
			if err != nil {
				t.Fatal(err)
			}
			i := core.Instance{ID: id, Owner: node.info.Owner, State: "starting", ExpiresAt: start.Add(time.Hour)}
			observe := &meterObservationNode{readyAt: start.Add(time.Hour)}
			if ready {
				i.ExpiresAt = start.Add(time.Second)
				observe.readyAt = start.Add(2 * time.Second)
			}
			observe.instance = i
			node.service = observe
			backend := &sandboxEventBackend{}
			app.eventSink = observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{})
			app.meterCreate(&i, true)
			app.metering.Wait()
			elapsed := time.Since(start)
			if err := app.closeEventSink(); err != nil {
				t.Fatal(err)
			}
			if observe.waits != 0 || elapsed > 3*time.Second || !ready && elapsed != 3*time.Second {
				t.Fatalf("client waits=%d metering duration=%s", observe.waits, elapsed)
			}
			if len(backend.events) == 0 || backend.events[0].Type != observability.EventSandboxAccepted ||
				ready && (len(backend.events) != 2 || backend.events[1].Type != observability.EventSandboxCreated) ||
				!ready && len(backend.events) != 1 {
				t.Fatalf("ready=%t, events=%+v", ready, backend.events)
			}
		})
	}
}

func TestFreshDefaultBindingIsCanonicalBeforeCapture(t *testing.T) {
	s, service := keyedCreateServer(t)
	s.cfg.DefaultStorageMode, s.cfg.DefaultStorageBindingID = "", "dataset"
	s.bindings = map[string]core.Storage{"dataset": {}}
	service.snapshots = make(map[string]core.Snapshot)
	id := requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "default", `{}`))
	snapshot, err := service.Capture(t.Context(), id, "snapshot")
	if err != nil || snapshot.StorageMode != "binding" || snapshot.StorageBindingID != "dataset" {
		t.Fatalf("captured selection: mode=%q binding=%q err=%v", snapshot.StorageMode, snapshot.StorageBindingID, err)
	}
}

func TestActiveDrainCancelsQueuedCreate(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 2)
	holdAsyncSlot(t, f)
	accepted := f.request(f.public, "POST", "/sandboxes?async=true", `{"envVars":{"PRIVATE":"retained"}}`, nil, 202)
	id := accepted["sandboxID"].(string)
	node, err := f.app.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v2/nodes/" + node.config.ID + "/drain"
	plan := f.request(f.public, "POST", path, `{"maxUnavailable":1,"dryRun":true}`, nil, 200)
	if plan["terminated"] != float64(1) || f.request(f.public, "GET", "/v2/sandboxes/"+id, "", nil, 200)["state"] != "queued" {
		t.Fatalf("dry run did not leave the planned startup queued: %v", plan)
	}
	result := f.request(f.public, "POST", path, `{"maxUnavailable":1}`, nil, 200)
	if result["terminated"] != float64(1) || result["remaining"] != float64(0) || result["status"] != "completed" {
		t.Fatalf("drain did not retire the queued guest: %v", result)
	}
	f.request(f.public, "GET", "/v2/sandboxes/"+id, "", nil, 404)
}

func TestAsyncPostgresCrossControllerReplay(t *testing.T) {
	var submissions atomic.Int32
	f := newControllerHTTPFixtureWithCapacity(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "create", func(w http.ResponseWriter, r *http.Request) {
			submissions.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 2, 1)
	peer, err := New(t.Context(), privatePublicationConfig(t, f.app.cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	other := &controllerHTTPFixture{app: peer, key: f.key}
	const body = `{"envVars":{"PRIVATE":"retained"}}`
	first := submitAsync(f, "/sandboxes?async=true", "", "shared", body)
	var accepted struct{ SandboxID string }
	if first.Code != 202 || json.Unmarshal(first.Body.Bytes(), &accepted) != nil || accepted.SandboxID == "" {
		t.Fatalf("first acceptance: %d %s", first.Code, first.Body)
	}
	waitHTTPAutoPause(t, f, accepted.SandboxID, "running")
	// The first node has no free ports. Even a controller which would place
	// new work elsewhere must replay without submitting to either journal.
	for _, tc := range []struct{ path, prefer string }{
		{"/v2/sandboxes", "respond-async"}, {"/sandboxes?async=true", ""},
	} {
		replay := submitAsync(other, tc.path, tc.prefer, "shared", body)
		if replay.Code != 202 || replay.Body.String() != first.Body.String() ||
			replay.Header().Get("Location") != "/v2/sandboxes/"+accepted.SandboxID ||
			replay.Header().Get("Preference-Applied") != tc.prefer || replay.Header().Get("Retry-After") != "1" {
			t.Fatalf("changed acceptance on peer: %d %v", replay.Code, replay.Header())
		}
	}
	for _, tc := range []struct{ prefer, body string }{{"", body}, {"", `{}`}, {"respond-async", body + " "}} {
		if w := submitAsync(other, "/sandboxes", tc.prefer, "shared", tc.body); w.Code != 409 {
			t.Fatalf("accepted changed preference or body: %d", w.Code)
		}
	}
	if n := submissions.Load(); n != 1 {
		t.Fatalf("retry submitted %d additional creates", n-1)
	}
	requireKeyedCreate(t, submitAsync(f, "/sandboxes", "", "sync", body))
	if w := submitAsync(other, "/sandboxes", "respond-async", "sync", body); w.Code != 409 {
		t.Fatalf("async request reused a synchronous key: %d", w.Code)
	}
}

func coldAsyncController(f *controllerHTTPFixture) *controllerHTTPFixture {
	peer := &Server{sandboxGateway: &sandboxGateway{
		cfg: f.app.cfg, router: f.app.router, apiKeyHash: f.app.apiKeyHash, wakeBaseCtx: f.app.wakeBaseCtx,
	}}
	peer.handler = peer.routes()
	return &controllerHTTPFixture{app: peer, key: f.key}
}

type asyncFailureReplayProbe struct {
	nodeagent.Service
	creates, removes atomic.Int32
}

func (p *asyncFailureReplayProbe) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	p.creates.Add(1)
	return p.Service.Create(ctx, q)
}

func (p *asyncFailureReplayProbe) RestoreSandbox(ctx context.Context, id string, q nodeagent.CreateRequest) (core.Instance, error) {
	p.creates.Add(1)
	return p.Service.RestoreSandbox(ctx, id, q)
}

func (p *asyncFailureReplayProbe) Remove(ctx context.Context, id string) error {
	p.removes.Add(1)
	return p.Service.Remove(ctx, id)
}

func TestColdAsyncCreateReplayAfterUnexpectedExit(t *testing.T) {
	for _, tc := range []struct {
		raw, public string
		snapshot    bool
	}{
		{"oom_killed", "sandbox_oom_killed", false},
		{"unexpected_exit", "sandbox_failed", false},
		{"oom_killed", "sandbox_oom_killed", true},
		{"unexpected_exit", "sandbox_failed", true},
	} {
		name := tc.raw
		if tc.snapshot {
			name = "snapshot_" + name
		}
		t.Run(name, func(t *testing.T) {
			cfg, state := newJournalHTTPNode(t, "test", 5)
			cfg.MaxInstances, cfg.PortMin, cfg.PortMax = 3, 41000, 41002
			cfg.UnexpectedExitSweepSeconds = 1
			engine := &diagnosticExitEngine{controllerStateEngine: state}
			f := newJournalHTTPFixture(t, cfg, engine, true, httptest.NewServer)
			body := `{}`
			if tc.snapshot {
				source := requireKeyedCreate(t, submitAsync(f, "/sandboxes", "", "", body))
				snap, err := f.app.router.nodes()[0].service.Capture(t.Context(), source, "")
				if err != nil {
					t.Fatal(err)
				}
				body = fmt.Sprintf(`{"templateID":%q}`, snap.ID)
			}
			post := func(controller *controllerHTTPFixture) *httptest.ResponseRecorder {
				return submitAsync(controller, "/v2/sandboxes", "respond-async", "guest-exit", body)
			}
			first := post(f)
			id := acceptedSandbox(t, first)
			waitHTTPAutoPause(t, f, id, "running")

			// A controller without a cached receipt can still replay a live guest.
			live := post(coldAsyncController(f))
			var running struct{ SandboxID, State string }
			if live.Code != http.StatusAccepted || json.Unmarshal(live.Body.Bytes(), &running) != nil ||
				running.SandboxID != id || running.State != "running" {
				t.Fatalf("cold replay of live guest: %d %s", live.Code, live.Body)
			}

			engine.mu.Lock()
			engine.exits = map[string]worker.UnexpectedExitObservation{
				id: {Reason: tc.raw, Exited: true, OOMKilled: tc.raw == "oom_killed", Signal: 9, ObservedAt: time.Now().UTC()},
			}
			engine.mu.Unlock()
			deadline := time.Now().Add(4 * time.Second)
			for {
				i, err := f.app.owned(t.Context(), id)
				if i.State == "failed" {
					var remote *nodeagent.Error
					if !errors.As(err, &remote) || remote.Code != tc.raw || i.ErrorCode != tc.raw {
						t.Fatalf("wrong terminal projection: state=%s cause=%s err=%v", i.State, i.ErrorCode, err)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("exit did not settle: state=%q err=%v", i.State, err)
				}
				time.Sleep(10 * time.Millisecond)
			}

			node := f.app.router.nodes()[0]
			probe := &asyncFailureReplayProbe{Service: node.service}
			node.service = probe
			cold := coldAsyncController(f)
			replay := post(cold)
			var problem struct {
				Code      int
				ErrorCode string `json:"error_code"`
				Message   string
				Hint      string
			}
			if replay.Code != http.StatusGone || replay.Header().Get("Content-Type") != "application/json" ||
				replay.Header().Get("Cache-Control") != "no-store" || replay.Header().Get("Retry-After") != "" ||
				json.Unmarshal(replay.Body.Bytes(), &problem) != nil || problem.Code != http.StatusGone ||
				problem.ErrorCode != tc.public || problem.Hint == "" || problem.Message == "" ||
				strings.Contains(replay.Body.String(), "outcome unknown") || strings.Contains(replay.Body.String(), "envdAccessToken") {
				t.Fatalf("cold replay of failed guest: %d %s", replay.Code, replay.Body)
			}
			if again := post(cold); again.Code != http.StatusGone || again.Body.String() != replay.Body.String() {
				t.Fatalf("settled failure replay changed: %d %s", again.Code, again.Body)
			}
			if warm := post(f); warm.Code != http.StatusAccepted || warm.Body.String() != first.Body.String() {
				t.Fatalf("historical acceptance changed: %d %s", warm.Code, warm.Body)
			}
			if creates, removes := probe.creates.Load(), probe.removes.Load(); creates != 1 || removes != 0 {
				t.Fatalf("failed replay dispatched %d creates and %d removals", creates, removes)
			}
		})
	}
}

func TestAsyncCreateRawExitErrorWithoutFailedInstanceIsUncertain(t *testing.T) {
	for _, code := range []string{"oom_killed", "unexpected_exit"} {
		t.Run(code, func(t *testing.T) {
			app, service := keyedCreateServer(t)
			app.router.nodes()[0].service = &failingKeyedNode{Service: service, failure: &nodeagent.Error{Code: code}}
			f := &controllerHTTPFixture{app: app, key: "test-key"}
			w := submitAsync(f, "/v2/sandboxes", "respond-async", "unknown", `{}`)
			if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "outcome unknown") {
				t.Fatalf("raw error without an instance: %d %s", w.Code, w.Body)
			}
		})
	}
}

type disconnectReplayNode struct {
	nodeagent.Service
	disconnect context.CancelFunc
	lostReply  bool
}

func (n *disconnectReplayNode) reply(ctx context.Context, i core.Instance, err error) (core.Instance, error) {
	if err == nil && i.State == "running" && n.disconnect != nil {
		cancel := n.disconnect
		n.disconnect = nil
		cancel()
		<-ctx.Done() // Last waiter has left the in-memory flight.
		if n.lostReply {
			return core.Instance{}, ctx.Err()
		}
	}
	return i, err
}

func (n *disconnectReplayNode) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	i, err := n.Service.Create(ctx, q)
	return n.reply(ctx, i, err)
}

func (n *disconnectReplayNode) RestoreSandbox(ctx context.Context, id string, q nodeagent.CreateRequest) (core.Instance, error) {
	i, err := n.Service.RestoreSandbox(ctx, id, q)
	return n.reply(ctx, i, err)
}

func TestDisconnectedKeyedReplayPreservesRunningSandbox(t *testing.T) {
	for _, restore := range []bool{false, true} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("restore=%t/lost=%t", restore, lost), func(t *testing.T) {
				f, _, boot := asyncHTTPFixture(t, "node-a", 3, 0, false, false)
				boot()
				node := f.app.router.nodes()[0]
				body := `{}`
				if restore {
					source := requireKeyedCreate(t, submitAsync(f, "/sandboxes", "", "", body))
					snap, err := node.service.Capture(t.Context(), source, "")
					if err != nil {
						t.Fatal(err)
					}
					body = fmt.Sprintf(`{"templateID":%q}`, snap.ID)
				}
				const path = "/sandboxes?async=true"
				id := acceptedSandbox(t, submitAsync(f, path, "", "retry", body))
				waitHTTPAutoPause(t, f, id, "running")
				cold := coldAsyncController(f)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				node.service = &disconnectReplayNode{Service: node.service, disconnect: cancel, lostReply: lost}
				r := httptest.NewRequestWithContext(ctx, "POST", path, strings.NewReader(body))
				r.Header.Set("X-API-KEY", f.key)
				r.Header.Set("Idempotency-Key", "retry")
				cold.app.ServeHTTP(httptest.NewRecorder(), r)
				if ctx.Err() != context.Canceled {
					t.Fatal("node did not replay the running sandbox")
				}
				// A second retry joins any remaining work before we inspect custody.
				w := submitAsync(cold, path, "", "retry", body)
				var result struct{ SandboxID, State string }
				if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.SandboxID != id || result.State != "running" {
					t.Fatalf("replay lost sandbox: %d %s", w.Code, w.Body)
				}
				if got := f.request(f.public, "GET", "/v2/sandboxes/"+id, "", nil, 200); got["state"] != "running" {
					t.Fatalf("disconnect retired running sandbox: %v", got)
				}
			})
		}
	}
}

func asyncIntentBody(f *controllerHTTPFixture, key string) string {
	owner := f.app.router.nodes()[0].info.Owner
	return fmt.Sprintf(`{"version":1,"clusterId":"test","owner":{"nodeId":%q,"incarnation":%q,"generation":1},"key":%q,"spec":{"templateID":"test","storageMode":"none","timeout":300}}`, owner.NodeID, owner.Incarnation, key)
}

func TestDeleteStartingIntentRetiresSandbox(t *testing.T) {
	f, engine, boot := asyncHTTPFixture(t, "node-a", 1, 0, true, false)
	accepted := f.request(f.public, "POST", "/v1/create-intents?async=true", asyncIntentBody(f, "cancel"), nil, 202)
	id := accepted["sandboxID"].(string)
	select {
	case <-engine.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("startup did not reach provision")
	}
	f.request(f.public, "DELETE", "/v2/sandboxes/"+id, "", nil, 204)
	for _, path := range []string{"/sandboxes/", "/v2/sandboxes/"} {
		f.request(f.public, "GET", path+id, "", nil, 404)
	}
	for _, body := range []string{`{}`, `{"timeout":400}`} {
		f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", body, nil, 404)
	}
	gone := f.request(f.public, "GET", "/v1/create-intents/"+accepted["descriptor"].(string), "", nil, 410)
	if gone["state"] != "gone" || gone["code"] != "instance_cancelled" || gone["sandbox"] != nil {
		t.Fatalf("cancelled intent: %v", gone)
	}
	boot()
	f.request(f.public, "POST", "/sandboxes", `{}`, nil, 201)
}

func TestCreateIntentSharesCreateLimitAfterReplay(t *testing.T) {
	f, engine, boot := asyncHTTPFixture(t, "node-a", 3, 0, false, false)
	f.app.cfg.MaxConcurrentCreates = 1
	f.app.handler = f.app.routes()
	const path = "/v1/create-intents"
	first, second := asyncIntentBody(f, "first"), asyncIntentBody(f, "second")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- submitAsync(f, path, "", "", first) }()
	select {
	case <-engine.entered:
	case w := <-done:
		t.Fatalf("first intent did not start: %d %s", w.Code, w.Body)
	case <-time.After(3 * time.Second):
		t.Fatal("first intent stalled")
	}
	replay := submitAsync(f, path, "respond-async", "", first)
	var envelope createIntentEnvelope
	if replay.Code != 202 || json.Unmarshal(replay.Body.Bytes(), &envelope) != nil || envelope.State != "pending" || envelope.Acceptance != "accepted" {
		t.Fatalf("in-flight replay consumed a slot: %d %s", replay.Code, replay.Body)
	}
	for _, w := range []*httptest.ResponseRecorder{
		submitAsync(f, path, "respond-async", "", second),
		submitAsync(f, "/sandboxes?async=true", "", "", `{}`),
	} {
		if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "too many in-flight") {
			t.Fatalf("new work bypassed limit: %d %s", w.Code, w.Body)
		}
	}
	boot()
	if w := <-done; w.Code != 201 {
		t.Fatalf("first intent: %d %s", w.Code, w.Body)
	}
	if w := submitAsync(f, path, "", "", second); w.Code != 201 {
		t.Fatalf("released slot not reusable: %d %s", w.Code, w.Body)
	}
}

type publishingNode struct {
	nodeagent.Service
	published chan struct{}
}

func (n *publishingNode) WaitReady(ctx context.Context, id string) (core.Instance, error) {
	select {
	case <-n.published:
		return n.Instance(ctx, id)
	case <-ctx.Done():
		return core.Instance{}, ctx.Err()
	}
}

func TestConnectWaitsThroughReadyPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, service := keyedCreateServer(t)
		f := &controllerHTTPFixture{app: s, key: "test-key"}
		id := requireKeyedCreate(t, submitAsync(f, "/sandboxes", "", "", `{}`))
		// Instance already reads running, but startup still owns the binding.
		node := &publishingNode{Service: service, published: make(chan struct{})}
		s.router.nodes()[0].service = node
		done := make(chan *httptest.ResponseRecorder, 2)
		for _, body := range []string{`{}`, `{"timeout":60}`} {
			go func() { done <- submitAsync(f, "/v2/sandboxes/"+id+"/connect", "", "", body) }()
		}
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("connect raced the still-active startup")
		}
		close(node.published)
		for range 2 {
			if w := <-done; w.Code != 200 || !strings.Contains(w.Body.String(), id) {
				t.Fatalf("connect after settlement: %d %s", w.Code, w.Body)
			}
		}
		instance, err := service.Instance(t.Context(), id)
		if err != nil || instance.ExpiresAt.Sub(instance.CreatedAt) != time.Minute {
			t.Fatalf("connect missed extension: %v %v", instance.ExpiresAt, err)
		}
	})
}

func TestAsyncBatchReplayPreservesRunningState(t *testing.T) {
	f, _, boot := asyncHTTPFixture(t, "node-a", 2, 0, false, false)
	boot()
	post := func(controller *controllerHTTPFixture) batchResult {
		t.Helper()
		w := submitAsync(controller, batchTestPath, "respond-async", "batch-retry", `{"items":[{"op":"create","templateID":"test"}]}`)
		var batch batchResponse
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &batch) != nil || len(batch.Results) != 1 || batch.Results[0].Status != 202 {
			t.Fatalf("batch acceptance: %d %s", w.Code, w.Body)
		}
		return batch.Results[0]
	}
	first := post(f)
	waitHTTPAutoPause(t, f, first.SandboxID, "running")
	replay := post(coldAsyncController(f))
	if replay.State != "running" || replay.SandboxID != first.SandboxID || replay.AccessToken != first.AccessToken {
		t.Fatalf("batch retry changed identity or lost running state: %q %q", replay.SandboxID, replay.State)
	}
}

func TestAsyncIdempotencyAndIntent(t *testing.T) {
	f, engine, boot := asyncHTTPFixture(t, "node-a", 2, 0, true, false)
	release := holdAsyncSlot(t, f)
	first := submitAsync(f, "/v2/sandboxes", "respond-async", "repeat", `{}`)
	id := acceptedSandbox(t, first)
	replay := submitAsync(f, "/sandboxes?async=true", "", "repeat", `{}`)
	if acceptedSandbox(t, replay) != id || replay.Body.String() != first.Body.String() || replay.Header().Get("Preference-Applied") != "" {
		t.Fatal("key replay changed acceptance or replayed a request-specific preference")
	}
	// Another gateway with an empty replay cache reaches the same journal.
	cold := coldAsyncController(f)
	if got := acceptedSandbox(t, submitAsync(cold, "/sandboxes?async=true", "", "repeat", `{}`)); got != id {
		t.Fatalf("new controller reminted %s as %s", id, got)
	}
	if conflict := submitAsync(f, "/sandboxes?async=true", "", "repeat", `{"timeout":2}`); conflict.Code != 409 {
		t.Fatalf("changed keyed request: %d", conflict.Code)
	}
	body := asyncIntentBody(f, "train")
	intent := submitAsync(f, "/v1/create-intents?async=true", "", "", body)
	var envelope createIntentEnvelope
	if intent.Code != 202 || json.Unmarshal(intent.Body.Bytes(), &envelope) != nil || envelope.Descriptor == "" || envelope.Acceptance != "accepted" || envelope.State != "pending" || envelope.Sandbox != nil {
		t.Fatalf("intent: %d %s", intent.Code, intent.Body)
	}
	again := submitAsync(f, "/v1/create-intents", "respond-async", "", body)
	if again.Code != 202 || again.Header().Get("Preference-Applied") != "respond-async" || again.Body.String() != intent.Body.String() {
		t.Fatalf("intent replay: %d %s", again.Code, again.Body)
	}
	lookup := "/v1/create-intents/" + envelope.Descriptor
	if got := f.request(f.public, "GET", lookup, "", nil, 200); got["state"] != "pending" || got["sandbox"] != nil {
		t.Fatalf("queued intent: %v", got)
	}
	release()
	boot()
	waitHTTPAutoPause(t, f, id, "running")
	waitHTTPAutoPause(t, f, envelope.SandboxID, "running")
	if got := f.request(f.public, "GET", lookup, "", nil, 200); got["state"] != "ready" || got["sandbox"] == nil || len(engine.entered) != 2 {
		t.Fatalf("settled intent: %v starts=%d", got, len(engine.entered))
	}
}

// The entire burst stays queued simultaneously. Supply enough physical
// headroom for those promises, not the small controller fixture's 1 GiB.
type burstResources int

func (n burstResources) Observe(now time.Time) (worker.ResourceObservation, error) {
	return worker.ResourceObservation{CPUTime: now, CPUCount: int(n), MemoryTotalBytes: 64 << 30, MemoryAvailableBytes: 48 << 30}, nil
}

func asyncBurstFixture(t *testing.T, slots int) (*controllerHTTPFixture, *asyncHTTPEngine) {
	t.Helper()
	cfg, state := newJournalHTTPNode(t, "test", 10)
	cfg.PortMin, cfg.PortMax, cfg.MaxInstances = 41000, 41000+slots-1, slots
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: int64(slots) * 128 << 20,
		StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: slots, MaxWaitSeconds: 30},
	}, burstResources(slots))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	engine := &asyncHTTPEngine{controllerStateEngine: state, entered: make(chan string, slots), boot: make(chan struct{})}
	svc, err := nodeagent.NewLocal(cfg, engine, r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	requireControllerResourceReady(t, r, cfg.Worker)
	info, err := svc.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	d := newExecutionRouter(time.Minute)
	c := core.NodeConfig{ID: cfg.ID, TemplateID: cfg.TemplateID, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256,
		PortMin: cfg.PortMin, PortMax: cfg.PortMax, MaxInstances: slots}
	if err := d.install(&executionNode{config: c, info: info, heartbeat: info.Heartbeat, service: svc, seen: time.Now(),
		policyVersion: info.PolicyVersion, maxSnapshots: info.MaxSnapshots, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	f := &controllerHTTPFixture{t: t, key: "test-key", resources: r}
	f.app = &Server{sandboxGateway: &sandboxGateway{router: d, wakeBaseCtx: t.Context(), apiKeyHash: sha256.Sum256([]byte(f.key)),
		cfg: Config{ClusterID: cfg.ClusterID, TemplateID: cfg.TemplateID, Worker: cfg.Worker, ManagementBodyTimeoutSeconds: 2, DefaultStorageMode: "none", DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600}}}
	f.app.handler = f.app.routes()
	return f, engine
}

func TestAsyncBatchAndConcurrentBurst(t *testing.T) {
	const burst = 128
	f, engine := asyncBurstFixture(t, burst+2*MaxBatchItems)
	holdAsyncSlot(t, f)
	const item = `{"op":"create","templateID":"test"}`
	body := `{"items":[` + strings.Repeat(item+",", MaxBatchItems-1) + item + `]}`
	seen := make(map[string]bool)
	for _, tc := range []struct{ path, prefer string }{{batchTestPath + "?async=true", ""}, {batchTestPath, "respond-async"}} {
		w := submitAsync(f, tc.path, tc.prefer, "", body)
		var batch batchResponse
		if w.Code != 202 || w.Header().Get("Preference-Applied") != tc.prefer || json.Unmarshal(w.Body.Bytes(), &batch) != nil || batch.Succeeded != MaxBatchItems || len(batch.Results) != MaxBatchItems {
			t.Fatalf("batch: %d %s", w.Code, w.Body)
		}
		for index, result := range batch.Results {
			if result.Index != index || result.Status != 202 || result.State != "queued" || result.SandboxID == "" || result.AccessToken == "" || seen[result.SandboxID] {
				t.Fatalf("bad batch result at index %d: status=%d error=%s", index, result.Status, result.Error)
			}
			seen[result.SandboxID] = true
		}
	}
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, burst)
	for range burst {
		go func() {
			<-start
			responses <- submitAsync(f, "/v2/sandboxes?async=true", "", "", `{}`)
		}()
	}
	close(start)
	for range burst {
		id := acceptedSandbox(t, <-responses)
		if seen[id] {
			t.Fatalf("duplicate execution %s", id)
		}
		seen[id] = true
	}
	if len(engine.entered) != 0 {
		t.Fatal("a create bypassed the held native startup slot")
	}
	if w := submitAsync(f, "/sandboxes?async=true", "", "", `{}`); w.Code != 503 || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("instance limit: %d %s", w.Code, w.Body)
	}
}

type countedAsyncNode struct {
	nodeagent.Service
	refusals atomic.Int32
}

func (n *countedAsyncNode) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	i, err := n.Service.Create(ctx, q)
	if nodeagent.NotAccepted(err) {
		n.refusals.Add(1)
	}
	return i, err
}

func TestAsyncQueueFullP2CSpillover(t *testing.T) {
	full, _, _ := asyncHTTPFixture(t, "node-full", 4, 1, true, false)
	other, _, _ := asyncHTTPFixture(t, "node-other", 4, 1, false, false)
	holdAsyncSlot(t, full)
	first := acceptedSandbox(t, submitAsync(full, "/sandboxes?async=true", "", "", `{}`))
	if w := submitAsync(full, "/sandboxes?async=true", "", "", `{}`); w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "node_capacity") {
		t.Fatalf("queue refusal: %d %s", w.Code, w.Body)
	}
	d := newExecutionRouter(time.Minute)
	d.cluster, d.placementProfile = "test", "capacity-v1"
	var counted *countedAsyncNode
	for index, f := range []*controllerHTTPFixture{full, other} {
		source := f.app.router.nodes()[0]
		n := &executionNode{
			config: source.config, service: source.service, info: source.info, heartbeat: source.heartbeat,
			seen: time.Now(), policyVersion: source.policyVersion, maxSnapshots: source.maxSnapshots, capabilityObserved: true,
		}
		if index == 0 {
			counted = &countedAsyncNode{Service: source.service}
			n.service, n.config.Address = counted, "https://node-full"
		}
		if err := d.install(n); err != nil {
			t.Fatal(err)
		}
		capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
			*info.Placement.Capacity.Values.AvailableCPUMilli = int64(7000 - index*5000)
		})
	}
	srv := controlPlaneHTTP(t, d, Config{ClusterID: "test", PlacementProfile: "capacity-v1", PlacementP2C: true})
	resp, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes?async=true", `{}`)
	var result struct{ SandboxID string }
	if resp.StatusCode != 202 || counted.refusals.Load() != 1 || json.Unmarshal(body, &result) != nil {
		t.Fatalf("spillover: status=%d refusals=%d body=%s", resp.StatusCode, counted.refusals.Load(), body)
	}
	if n, err := d.resolve(result.SandboxID); err != nil || n.config.ID != "node-other" {
		t.Fatalf("wrong spillover owner: %v", err)
	}
	full.request(full.public, "DELETE", "/sandboxes/"+first, "", nil, 204)
	acceptedSandbox(t, submitAsync(full, "/sandboxes?async=true", "", "", `{}`))
}
