package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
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
		SandboxID, ClientID, TemplateID, EnvdAccessToken, State string
		StartedAt, EndAt                                        time.Time
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.SandboxID == "" || got.ClientID != "test" || got.TemplateID != "test" || len(got.EnvdAccessToken) < 32 || got.State != "queued" || got.StartedAt.IsZero() || !got.EndAt.After(got.StartedAt) || w.Header().Get("Location") != "/v2/sandboxes/"+got.SandboxID || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("invalid acceptance: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	return got.SandboxID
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
			started := time.Now()
			w := submitAsync(f, tc.path, tc.prefer, "", `{}`)
			elapsed := time.Since(started)
			id := acceptedSandbox(t, w)
			if elapsed >= 50*time.Millisecond || w.Header().Get("Preference-Applied") != tc.applied {
				t.Fatalf("admission took %s, preference=%q", elapsed, w.Header().Get("Preference-Applied"))
			}
			check := func(path, want string) {
				t.Helper()
				got := f.request(f.public, "GET", path+id, "", nil, 200)
				if got["state"] != want || got["sandboxID"] != id || got["envdAccessToken"] != nil || (want == "failed" && got["errorCode"] != "execution_failed") {
					t.Fatalf("want %s: %v", want, got)
				}
			}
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
					if result.Code != 502 {
						t.Fatalf("failed connect: %d %s", result.Code, result.Body)
					}
					check("/v2/sandboxes/", "failed")
					check("/sandboxes/", "failed")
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
	peer := &Server{sandboxGateway: &sandboxGateway{cfg: f.app.cfg, router: f.app.router, apiKeyHash: f.app.apiKeyHash, wakeBaseCtx: t.Context()}}
	peer.handler = peer.routes()
	cold := &controllerHTTPFixture{app: peer, key: f.key}
	if got := acceptedSandbox(t, submitAsync(cold, "/sandboxes?async=true", "", "repeat", `{}`)); got != id {
		t.Fatalf("new controller reminted %s as %s", id, got)
	}
	if conflict := submitAsync(f, "/sandboxes?async=true", "", "repeat", `{"timeout":2}`); conflict.Code != 409 {
		t.Fatalf("changed keyed request: %d", conflict.Code)
	}
	owner := f.app.router.nodes()[0].info.Owner
	body := fmt.Sprintf(`{"version":1,"clusterId":"test","owner":{"nodeId":%q,"incarnation":%q,"generation":1},"key":"train","spec":{"templateID":"test","storageMode":"none","timeout":300}}`, owner.NodeID, owner.Incarnation)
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

func TestAsyncBatchAndConcurrentBurst(t *testing.T) {
	const burst = 128
	f, engine, _ := asyncHTTPFixture(t, "node-a", burst+2*MaxBatchItems, 0, false, false)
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
