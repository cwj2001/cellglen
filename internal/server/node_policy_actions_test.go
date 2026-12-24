package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestTieredDemotionPolicyLifecycle(t *testing.T) {
	f := newControllerHTTPFixtureWithEngine(t, nil, 1, 1, nil, func(_ int, c *nodeagent.Config) {
		c.TieredDemotion = &nodeagent.TieredDemoterConfig{SweepInterval: time.Hour}
	}, func(e *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
		return policyDirectPeerEngine{e}
	})
	const path = "/internal/nodes/node-a/policy"
	const set = `{"tieredDemotion":{"sweepInterval":"2m","tier1MaxIdleDuration":"5s"},"httpPortPolicy":{"mode":"any_app"}}`
	client := observerNodeClient(t, f)
	check := func(source string) {
		t.Helper()
		info, err := client.Info(t.Context())
		if err != nil || info.TieredDemotionSource != source || observerAdminNode(t, f).TieredDemotionSource != source {
			t.Fatalf("expected agent and controller source %s: %v, %q", source, err, info.TieredDemotionSource)
		}
	}
	check("config_file")
	before := readDesiredNodePolicy(t, f)
	f.request(f.public, "POST", path, set, nil, 403)
	for _, bad := range []string{
		`{}`, `{"tieredDemotion":[]}`, `{"tieredDemotion":{},"tieredDemotion":null}`,
		`{"tieredDemotion":{"unknown":5}}`, `{"tieredDemotion":{"sweepInterval":null}}`,
		`{"tieredDemotion":{"tier1LowRAMPercent":91,"tier1HighRAMPercent":90}}`,
		`{"tieredDemotion":{"sweepInterval":"-1s"},"httpPortPolicy":{"mode":"any_app"}}`,
		`{"tieredDemotion":{},"httpPortPolicy":null}`,
	} {
		f.request(f.admin, "POST", path, bad, nil, 400)
	}
	if readDesiredNodePolicy(t, f) != before {
		t.Fatal("invalid partial update consumed a policy revision")
	}
	f.request(f.admin, "POST", path, set, nil, 204)
	check("persisted_policy")
	f.state(0, "drain")
	f.request(f.admin, "POST", path, `{"httpPortPolicy":{"mode":"allowlist","ports":[8000]}}`, nil, 204)
	restartPolicyHTTPFixture(t, f)
	check("persisted_policy")
	desired := f.request(f.admin, "GET", path, "", nil, 200)
	demotion, ok := desired["tieredDemotion"].(map[string]any)
	if !ok || demotion["sweepInterval"] != float64(2*time.Minute) || desired["state"] != "draining" {
		t.Fatalf("lost durable demotion setting or cordon: %+v", desired)
	}
	f.request(f.admin, "POST", path, `{"tieredDemotion":null}`, nil, 204)
	check("config_file")
	restartPolicyHTTPFixture(t, f)
	check("config_file")
	desired = f.request(f.admin, "GET", path, "", nil, 200)
	if v, ok := desired["tieredDemotion"]; !ok || v != nil || desired["state"] != "draining" || desired["httpPortPolicy"] == nil {
		t.Fatalf("clear altered unrelated settings or was not durable: %+v", desired)
	}
	info, err := client.Info(t.Context())
	if err != nil || !info.AllowsHTTPPort(8000) || info.AllowsHTTPPort(9000) {
		t.Fatalf("clearing demotion changed application port authority: %v", err)
	}
}

func TestRegisteredNodeTieredDemotionWithoutDynamicPorts(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	row, resources := registryAgent(t, ca, "node-a")
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	f := serveRegistryController(t, app, resources)
	registerExecutionNode(t, f, row)
	pollDirectory(t, app, 1)
	awaitRegisteredLease(t, f, row.NodeID)
	const path = "/internal/nodes/node-a/policy"
	f.request(f.admin, "POST", path, `{"httpPortPolicy":{},"tieredDemotion":{}}`, nil, 409)
	f.request(f.admin, "POST", path, `{"tieredDemotion":{"sweepInterval":"1h"}}`, nil, 204)
	pollDirectory(t, app, 2)
	if observerAdminNode(t, f).TieredDemotionSource != "persisted_policy" {
		t.Fatal("registered node did not apply demotion override")
	}
	f.request(f.admin, "PUT", "/internal/nodes/node-a/labels", `{"expectedRevision":2,"labels":{"zone":"north"}}`, nil, 200)
	pollDirectory(t, app, 3)
	if got := f.request(f.admin, "GET", path, "", nil, 200); got["tieredDemotion"] == nil {
		t.Fatal("registry label update lost desired policy")
	}
	f.request(f.admin, "POST", path, `{"tieredDemotion":null}`, nil, 204)
	if observerAdminNode(t, f).TieredDemotionSource != "config_file" {
		t.Fatal("registered node did not clear the override")
	}
}

func TestNodePolicyActionRetainsDecisionAfterSupersession(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) { cfg.MaxSnapshots = 7 })
	initial := readDesiredNodePolicy(t, f)
	path := "/internal/nodes/" + initial.ID
	body := func(actionID string, observed desiredPolicy) string {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"actionId": actionID, "incarnation": observed.Incarnation,
			"expectedRevision": observed.Revision,
			"maxInstances":     observed.MaxInstances, "maxSnapshots": observed.MaxSnapshots,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	originalBody := body("original-drain", initial)
	f.request(f.admin, http.MethodPost, path+"/drain", originalBody, nil, http.StatusNoContent)
	draining := readDesiredNodePolicy(t, f)
	if draining.Revision != initial.Revision+1 || draining.State != "draining" {
		t.Fatalf("original drain was not committed once: before=%+v after=%+v", initial, draining)
	}
	f.request(f.admin, http.MethodPost, path+"/ready", body("subsequent-ready", draining), nil, http.StatusNoContent)
	ready := readDesiredNodePolicy(t, f)
	if ready.Revision != initial.Revision+2 || ready.State != "ready" {
		t.Fatalf("subsequent ready did not supersede drain: %+v", ready)
	}
	f.request(f.admin, http.MethodPost, path+"/drain", originalBody, nil, http.StatusNoContent)
	if after := readDesiredNodePolicy(t, f); after != ready {
		t.Fatalf("original-action recovery changed newer desired policy: before=%+v after=%+v", ready, after)
	}
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/original-drain", "", nil, http.StatusOK)
	if history["actionId"] != "original-drain" || history["decision"] != "committed" || history["application"] != "applied" || history["relevance"] != "superseded" || history["incarnation"] != initial.Incarnation {
		t.Fatalf("lookup lost original decision/application/owner after supersession: %+v", history)
	}
	var originalPolicy struct {
		Revision     uint64 `json:"revision"`
		Draining     bool   `json:"draining"`
		MaxInstances int    `json:"maxInstances"`
		MaxSnapshots int    `json:"maxSnapshots"`
	}
	data, err := json.Marshal(history["policy"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &originalPolicy); err != nil {
		t.Fatal(err)
	}
	if originalPolicy.Revision != uint64(initial.Revision+1) || !originalPolicy.Draining || originalPolicy.MaxInstances != 1 || originalPolicy.MaxSnapshots != 7 {
		t.Fatalf("historical lookup substituted current policy: %+v", originalPolicy)
	}
	conflict := body("original-drain", ready)
	f.request(f.admin, http.MethodPost, path+"/drain", conflict, nil, http.StatusConflict)
	if after := readDesiredNodePolicy(t, f); after != ready {
		t.Fatalf("conflicting identity reuse changed desired policy: %+v", after)
	}
}

func identifiedNodePolicyBody(t *testing.T, actionID string, observed desiredPolicy) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"actionId": actionID, "incarnation": observed.Incarnation, "expectedRevision": observed.Revision,
		"maxInstances": observed.MaxInstances, "maxSnapshots": observed.MaxSnapshots,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func restartPolicyHTTPFixture(t *testing.T, f *controllerHTTPFixture) {
	t.Helper()
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), f.app.cfg)
	if err != nil {
		t.Fatal(err)
	}
	tls, err := app.TLSConfig()
	if err != nil {
		app.Close()
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(app)
	endpoint.TLS = tls
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.app, f.server = app, endpoint
}

func TestNodePolicyActionHistorySurvivesRestartAndDirectoryRemoval(t *testing.T) {
	var requests atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	path := "/internal/nodes/" + initial.ID
	body := identifiedNodePolicyBody(t, "restart-original", initial)
	f.request(f.admin, http.MethodPost, path+"/drain", body, nil, http.StatusNoContent)
	restartPolicyHTTPFixture(t, f)
	draining := readDesiredNodePolicy(t, f)
	f.request(f.admin, http.MethodPost, path+"/ready", identifiedNodePolicyBody(t, "restart-newer", draining), nil, http.StatusNoContent)
	ready := readDesiredNodePolicy(t, f)
	before := requests.Load()
	f.app.router.mu.Lock()
	node := f.app.router.byID[initial.ID]
	delete(f.app.router.byID, initial.ID)
	f.app.router.mu.Unlock()
	defer func() {
		f.app.router.mu.Lock()
		f.app.router.byID[initial.ID] = node
		f.app.router.mu.Unlock()
	}()
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/restart-original", "", nil, http.StatusOK)
	if history["application"] != "applied" || history["relevance"] != "superseded" || history["incarnation"] != initial.Incarnation {
		t.Fatal("restart or directory removal replaced original historical evidence")
	}
	f.request(f.admin, http.MethodPost, path+"/drain", body, nil, http.StatusNoContent)
	f.request(f.admin, http.MethodGet, path+"/policy", "", nil, http.StatusNotFound)
	if after := requests.Load(); after != before {
		t.Fatal("historical lookup/reentry contacted a node with no installed original owner")
	}
	f.app.router.mu.Lock()
	f.app.router.byID[initial.ID] = node
	f.app.router.mu.Unlock()
	if after := readDesiredNodePolicy(t, f); after != ready {
		t.Fatal("historical reentry changed newer desired policy")
	}
}

func TestNodePolicyActionPrewriteRefusalIsImmutable(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	path := "/internal/nodes/" + initial.ID
	body := identifiedNodePolicyBody(t, "stale-lease-original", initial)
	f.app.router.mu.Lock()
	node := f.app.router.byID[initial.ID]
	node.seen = time.Now().Add(-time.Hour)
	f.app.router.updateEligible(node)
	f.app.router.mu.Unlock()
	f.request(f.admin, http.MethodPost, path+"/ready", body, nil, http.StatusConflict)
	refusal := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/stale-lease-original", "", nil, http.StatusOK)
	if refusal["decision"] != "refused" || refusal["reason"] != "lease_not_fresh" ||
		refusal["relevance"] != "not_applicable" || refusal["application"] != "unknown" || refusal["policy"] != nil {
		t.Fatal("original prewrite refusal did not retain a non-authorizing receipt")
	}
	f.heartbeat(0)
	f.request(f.admin, http.MethodPost, path+"/ready", body, nil, http.StatusConflict)
	if after := readDesiredNodePolicy(t, f); after != initial {
		t.Fatal("freshness after refusal turned original action into a new mutation")
	}
	f.request(f.admin, http.MethodPost, path+"/ready", identifiedNodePolicyBody(t, "fresh-distinct-action", initial), nil, http.StatusNoContent)
	again := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/stale-lease-original", "", nil, http.StatusOK)
	a, _ := json.Marshal(refusal)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("later authorized change altered the immutable refusal")
	}
}

func TestNodePolicyActionExactDecodeAndAuthorizationPrecedence(t *testing.T) {
	var requests atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	path := "/internal/nodes/" + initial.ID + "/drain"
	valid := identifiedNodePolicyBody(t, "exact-shape", initial)
	cases := []string{
		"null", "[]", `{"actionId":`,
		strings.Replace(valid, `"actionId"`, `"ActionId"`, 1),
		strings.Replace(valid, `"incarnation"`, `"Incarnation"`, 1),
		strings.Replace(valid, `"expectedRevision"`, `"ExpectedRevision"`, 1),
		strings.Replace(valid, `"maxInstances"`, `"MaxInstances"`, 1),
		strings.Replace(valid, `"maxSnapshots"`, `"MaxSnapshots"`, 1),
		strings.TrimSuffix(valid, "}") + `,"actionId":"duplicate"}`,
		strings.TrimSuffix(valid, "}") + `,"action\u0049d":"escaped-duplicate"}`,
		strings.TrimSuffix(valid, "}") + `,"state":"ready"}`,
		valid + " {}",
	}
	for _, field := range []string{"actionId", "incarnation", "expectedRevision", "maxInstances", "maxSnapshots"} {
		var values map[string]json.RawMessage
		if err := json.Unmarshal([]byte(valid), &values); err != nil {
			t.Fatal(err)
		}
		for _, value := range []json.RawMessage{json.RawMessage("null"), json.RawMessage("true"), json.RawMessage("{}"), json.RawMessage("[]")} {
			values[field] = value
			raw, _ := json.Marshal(values)
			cases = append(cases, string(raw))
		}
		delete(values, field)
		raw, _ := json.Marshal(values)
		cases = append(cases, string(raw))
	}
	for _, replacement := range []string{`"1"`, "0", "-1", "1.5", "2147483648"} {
		var values map[string]any
		_ = json.Unmarshal([]byte(valid), &values)
		values["maxInstances"] = json.RawMessage(replacement)
		raw, _ := json.Marshal(values)
		cases = append(cases, string(raw))
	}
	before := requests.Load()
	for _, body := range cases {
		for _, client := range []*http.Client{f.public, f.nodeClients[0]} {
			f.request(client, http.MethodPost, path, body, nil, http.StatusForbidden)
		}
		f.request(f.admin, http.MethodPost, path, body, nil, http.StatusBadRequest)
	}
	for _, client := range []*http.Client{f.public, f.nodeClients[0]} {
		f.request(client, http.MethodGet, "/internal/node-policy-actions/exact-shape", "", nil, http.StatusForbidden)
	}
	f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/exact-shape", "", nil, http.StatusNotFound)
	if requests.Load() != before || readDesiredNodePolicy(t, f) != initial {
		t.Fatal("malformed/unauthorized policy action had node or desired-policy effects")
	}
}

func TestNodePolicyActionLostNodeACKRecoversOnlyExactCurrentPayload(t *testing.T) {
	for _, route := range []string{"drain", "ready"} {
		t.Run(route, func(t *testing.T) {
			var armed atomic.Bool
			var deliveries atomic.Int64
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
					if !armed.Load() {
						next.ServeHTTP(w, r)
						return
					}
					deliveries.Add(1)
					response := httptest.NewRecorder()
					next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
					if deliveries.Load() == 1 && response.Code == http.StatusOK {
						// The real agent has persisted/applied the policy. Lose
						// its response, not its effect; do not fake an echo.
						http.Error(w, "node acknowledgement lost", http.StatusServiceUnavailable)
						return
					}
					writeObserverResponse(w, response)
				})
			}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
			initial := readDesiredNodePolicy(t, f)
			path := "/internal/nodes/" + initial.ID + "/" + route
			body := identifiedNodePolicyBody(t, "lost-node-ack", initial)
			armed.Store(true)
			want := http.StatusNoContent
			if route == "ready" {
				want = http.StatusServiceUnavailable
			}
			f.request(f.admin, http.MethodPost, path, body, nil, want)
			committed := readDesiredNodePolicy(t, f)
			if committed.Revision != initial.Revision+1 {
				t.Fatal("lost ACK lost or repeated the committed PG decision")
			}
			client := observerNodeClient(t, f)
			info, err := client.Info(context.Background())
			if err != nil || info.PolicyVersion != uint64(committed.Revision) {
				t.Fatal("fault did not retain the real agent's policy effect")
			}
			history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/lost-node-ack", "", nil, http.StatusOK)
			if history["decision"] != "committed" || history["application"] != "unknown" || history["relevance"] != "current" {
				t.Fatal("missing ACK was confused with nonexecution or application proof")
			}
			before := deliveries.Load()
			f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/lost-node-ack", "", nil, http.StatusOK)
			if deliveries.Load() != before {
				t.Fatal("lookup reapplied a pending action")
			}
			f.request(f.admin, http.MethodPost, path, body, nil, http.StatusNoContent)
			if deliveries.Load() != 2 || readDesiredNodePolicy(t, f) != committed {
				t.Fatal("same-ID recovery did not redeliver only the saved exact current policy")
			}
			history = f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/lost-node-ack", "", nil, http.StatusOK)
			if history["application"] != "applied" {
				t.Fatal("exact successful reentry ACK was not retained")
			}
		})
	}
}

// asyncPolicyPost keeps goroutine failures in the calling test and exercises the
// role-mTLS boundary while the real node response is deliberately held.
func asyncPolicyPost(f *controllerHTTPFixture, path, body string) <-chan int {
	done := make(chan int, 1)
	go func() {
		response, err := f.admin.Post(f.server.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			done <- 0
			return
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		done <- response.StatusCode
	}()
	return done
}

func awaitPolicyHTTP(t *testing.T, done <-chan int, want int) {
	t.Helper()
	select {
	case status := <-done:
		if status != want {
			t.Fatalf("policy POST status=%d want=%d", status, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("policy POST did not complete")
	}
}

func TestNodePolicyActionLateACKRetainsHistoryWithoutRollingBackNewerPolicy(t *testing.T) {
	var armed atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			response := httptest.NewRecorder()
			next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
			if armed.Load() && held.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
			writeObserverResponse(w, response)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	path := "/internal/nodes/" + initial.ID
	armed.Store(true)
	done := asyncPolicyPost(f, path+"/ready", identifiedNodePolicyBody(t, "late-original", initial))
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("original policy did not reach real node")
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	current := readDesiredNodePolicy(t, f)
	f.request(f.admin, http.MethodPost, path+"/drain", identifiedNodePolicyBody(t, "late-newer", current), nil, http.StatusNoContent)
	newer := readDesiredNodePolicy(t, f)
	nodeBefore := observerAdminNode(t, f)
	close(release)
	awaitPolicyHTTP(t, done, http.StatusNoContent)
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/late-original", "", nil, http.StatusOK)
	if history["application"] != "applied" || history["relevance"] != "superseded" {
		t.Fatal("late exact ACK lost its historical application evidence")
	}
	if after := readDesiredNodePolicy(t, f); after != newer {
		t.Fatal("late ACK rewrote newer PG policy")
	}
	nodeAfter := observerAdminNode(t, f)
	if nodeAfter.State != "draining" || !nodeAfter.LastHeartbeat.Equal(nodeBefore.LastHeartbeat) {
		t.Fatal("late ACK rolled back drain or renewed freshness")
	}
	f.create(http.StatusServiceUnavailable)
}

func TestNodePolicyActionHangingNodeDoesNotBlockUnrelatedAdministration(t *testing.T) {
	var armed atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	f := newControllerHTTPFixtureConfigured(t, func(index int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			if index == 0 && armed.Load() {
				close(entered)
				<-release
			}
			next.ServeHTTP(w, r)
		})
	}, 2, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	first := readDesiredNodePolicy(t, f)
	secondMap := f.request(f.admin, http.MethodGet, "/internal/nodes/"+f.heartbeats[1].ID+"/policy", "", nil, http.StatusOK)
	raw, _ := json.Marshal(secondMap)
	var second desiredPolicy
	if err := json.Unmarshal(raw, &second); err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	blocked := asyncPolicyPost(f, "/internal/nodes/"+first.ID+"/ready", identifiedNodePolicyBody(t, "hanging-owner", first))
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("policy did not enter hanging node RPC")
	}
	other := asyncPolicyPost(f, "/internal/nodes/"+second.ID+"/ready", identifiedNodePolicyBody(t, "unrelated-owner", second))
	select {
	case status := <-other:
		close(release)
		if status != http.StatusNoContent {
			t.Fatalf("unrelated policy status=%d", status)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("global policy lock remained held across node RPC")
	}
	awaitPolicyHTTP(t, blocked, http.StatusNoContent)
}

func TestNodePolicyActionFreshACKSurvivesReceiptBookkeepingFailure(t *testing.T) {
	var armed atomic.Bool
	var deliveries atomic.Int64
	var f *controllerHTTPFixture
	f = newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			deliveries.Add(1)
			if !armed.Load() {
				next.ServeHTTP(w, r)
				return
			}
			response := httptest.NewRecorder()
			next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
			if armed.CompareAndSwap(true, false) {
				// The PG decision and real node ACK have succeeded. Close
				// only the controller handle before derived receipt storage.
				_ = f.app.policy.db.Close()
			}
			writeObserverResponse(w, response)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	body := identifiedNodePolicyBody(t, "bookkeeping-loss", initial)
	path := "/internal/nodes/" + initial.ID + "/ready"
	armed.Store(true)
	f.request(f.admin, http.MethodPost, path, body, nil, http.StatusNoContent)
	f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/bookkeeping-loss", "", nil, http.StatusServiceUnavailable)
	cfg := f.app.cfg
	db, err := store.Open(context.Background(), store.Config{DataDir: cfg.DataDir, DSNFile: cfg.PostgresDSNFile, Schema: cfg.PostgresSchema})
	if err != nil {
		t.Fatal(err)
	}
	f.app.policy.db = db
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/bookkeeping-loss", "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "unknown" {
		t.Fatal("receipt failure fabricated nonexecution or durable ACK evidence")
	}
	before := deliveries.Load()
	f.request(f.admin, http.MethodPost, path, body, nil, http.StatusNoContent)
	if deliveries.Load() != before {
		t.Fatal("known exact current ACK caused unnecessary node redelivery")
	}
	history = f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/bookkeeping-loss", "", nil, http.StatusOK)
	if history["application"] != "applied" {
		t.Fatal("same-ID recovery failed to retain guarded exact current ACK")
	}
	// Lose a second receipt ACK record, then supersede it before recovery.
	// Current newer NodeInfo must never reconstruct historical evidence.
	current := readDesiredNodePolicy(t, f)
	unrecorded := identifiedNodePolicyBody(t, "bookkeeping-loss-superseded", current)
	armed.Store(true)
	f.request(f.admin, http.MethodPost, path, unrecorded, nil, http.StatusNoContent)
	db, err = store.Open(context.Background(), store.Config{DataDir: cfg.DataDir, DSNFile: cfg.PostgresDSNFile, Schema: cfg.PostgresSchema})
	if err != nil {
		t.Fatal(err)
	}
	f.app.policy.db = db
	current = readDesiredNodePolicy(t, f)
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain", identifiedNodePolicyBody(t, "bookkeeping-newer-drain", current), nil, http.StatusNoContent)
	before = deliveries.Load()
	f.request(f.admin, http.MethodPost, path, unrecorded, nil, http.StatusServiceUnavailable)
	history = f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/bookkeeping-loss-superseded", "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "unknown" || history["relevance"] != "superseded" || deliveries.Load() != before {
		t.Fatal("lost historical evidence was fabricated from newer application or triggered old delivery")
	}
}

func TestNodePolicyActionAppliedDrainStillFencesStaleControllerAdmission(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	// Controllers share PG policy authority, not the exclusive local state-dir
	// lock. Keep the same DSN/schema and give this controller its own directory.
	staleConfig := f.app.cfg
	staleConfig.DataDir = t.TempDir()
	if err := os.Chmod(staleConfig.DataDir, 0700); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), staleConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	tls, err := app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(app)
	endpoint.TLS = tls
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	stale := *f
	stale.app, stale.server = app, endpoint
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain", identifiedNodePolicyBody(t, "cross-controller-drain", initial), nil, http.StatusNoContent)
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/cross-controller-drain", "", nil, http.StatusOK)
	if history["application"] != "applied" {
		t.Fatal("drain lacks exact node ACK evidence")
	}
	// This controller retained its old ready directory; the actual node's
	// authoritative admission must still refuse execution after applied drain.
	stale.create(http.StatusServiceUnavailable)
}

func TestNodePolicyActionLateACKCannotClearUnknownOrReplacePinnedApplication(t *testing.T) {
	for _, fence := range []string{"unknown", "pointer", "owner", "pool", "home", "expected-pool", "expected-home", "draining", "instance-limit", "snapshot-limit"} {
		t.Run(fence, func(t *testing.T) {
			var armed atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
					response := httptest.NewRecorder()
					next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
					if armed.Load() {
						close(entered)
						<-release
					}
					writeObserverResponse(w, response)
				})
			}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
			initial := readDesiredNodePolicy(t, f)
			armed.Store(true)
			done := asyncPolicyPost(f, "/internal/nodes/"+initial.ID+"/ready", identifiedNodePolicyBody(t, "fenced-late-ack", initial))
			select {
			case <-entered:
			case <-time.After(time.Second):
				close(release)
				t.Fatal("policy did not reach the held real node ACK")
			}
			f.app.router.mu.Lock()
			n := f.app.router.byID[initial.ID]
			original := *n
			switch fence {
			case "unknown":
				n.policyUnknown, n.draining = true, true
			case "pointer":
				replacement := *n
				f.app.router.byID[initial.ID] = &replacement
			case "owner":
				n.info.Owner.Incarnation = "replacement-incarnation"
			case "pool":
				n.info.PoolIdentity = "replacement-pool"
			case "home":
				n.info.NativeHomeIdentity = "replacement-home"
			case "expected-pool":
				n.policyPoolIdentity = "replacement-expected-pool"
			case "expected-home":
				n.policyNativeHomeIdentity = "replacement-expected-home"
			case "draining":
				n.draining = true
			case "instance-limit":
				n.config.MaxInstances++
			case "snapshot-limit":
				n.maxSnapshots++
			}
			f.app.router.updateEligible(f.app.router.byID[initial.ID])
			before := *f.app.router.byID[initial.ID]
			f.app.router.mu.Unlock()
			close(release)
			awaitPolicyHTTP(t, done, http.StatusNoContent)
			f.app.router.mu.RLock()
			after := *f.app.router.byID[initial.ID]
			f.app.router.mu.RUnlock()
			if after.info.PolicyVersion != before.info.PolicyVersion || after.info.MaxInstances != before.info.MaxInstances ||
				after.info.MaxSnapshots != before.info.MaxSnapshots || after.policyUnknown != before.policyUnknown ||
				after.draining != before.draining || !after.seen.Equal(before.seen) {
				t.Fatal("late ACK crossed a pointer/owner/custody/full-payload/unknown fence")
			}
			history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/fenced-late-ack", "", nil, http.StatusOK)
			if history["application"] != "applied" {
				t.Fatal("projection fence incorrectly discarded exact original historical ACK")
			}
			// Restore only test-arranged directory fences before fixture closure.
			f.app.router.mu.Lock()
			*n = original
			f.app.router.byID[initial.ID] = n
			f.app.router.updateEligible(n)
			f.app.router.mu.Unlock()
		})
	}
}

func TestNodePolicyActionSupersededWithoutACKRemainsUnknownAndNeverReapplies(t *testing.T) {
	var lose atomic.Bool
	var deliveries atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			deliveries.Add(1)
			response := httptest.NewRecorder()
			next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
			if lose.CompareAndSwap(true, false) {
				http.Error(w, "ACK lost after real node effect", http.StatusServiceUnavailable)
				return
			}
			writeObserverResponse(w, response)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	path := "/internal/nodes/" + initial.ID
	body := identifiedNodePolicyBody(t, "unknown-original-ready", initial)
	lose.Store(true)
	f.request(f.admin, http.MethodPost, path+"/ready", body, nil, http.StatusServiceUnavailable)
	current := readDesiredNodePolicy(t, f)
	f.request(f.admin, http.MethodPost, path+"/drain", identifiedNodePolicyBody(t, "known-newer-drain", current), nil, http.StatusNoContent)
	before := deliveries.Load()
	f.request(f.admin, http.MethodPost, path+"/ready", body, nil, http.StatusServiceUnavailable)
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/unknown-original-ready", "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "unknown" || history["relevance"] != "superseded" || deliveries.Load() != before {
		t.Fatal("superseded unacknowledged original was reapplied or assigned newer application proof")
	}
}

func TestNodePolicyActionLookupRetainsOriginalOwnerAfterDurableReincarnation(t *testing.T) {
	var requests atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain", identifiedNodePolicyBody(t, "prior-incarnation", initial), nil, http.StatusNoContent)
	client := observerNodeClient(t, f)
	info, err := client.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	replacement := store.NodeProof{Owner: info.Owner, PoolIdentity: info.PoolIdentity, NativeHomeIdentity: info.NativeHomeIdentity, Quiescent: true, Heartbeat: info.Heartbeat}
	replacement.Owner.Incarnation = "durable-replacement"
	replacement.Heartbeat.Incarnation = replacement.Owner.Incarnation
	publication, err := f.app.policy.db.Configuration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.policy.db.RegisterPublishedNode(context.Background(), publication.Revision, replacement); err != nil {
		t.Fatal(err)
	}
	before := requests.Load()
	f.request(f.admin, http.MethodGet, "/internal/nodes/"+initial.ID+"/policy", "", nil, http.StatusConflict)
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/prior-incarnation", "", nil, http.StatusOK)
	if history["incarnation"] != initial.Incarnation || history["application"] != "applied" ||
		history["relevance"] != "superseded" || requests.Load() != before {
		t.Fatal("historical lookup depended on the current owner or contacted a node")
	}
}

func TestNodePolicyActionStorageUncertaintyCordonsOnlyOriginalCurrentOwner(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 2, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	if err := f.app.policy.db.Close(); err != nil {
		t.Fatal(err)
	}
	foreign := initial
	foreign.Incarnation = "not-the-current-owner"
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain", identifiedNodePolicyBody(t, "foreign-uncertainty", foreign), nil, http.StatusServiceUnavailable)
	f.app.router.mu.RLock()
	cordoned := f.app.router.byID[initial.ID].policyUnknown
	f.app.router.mu.RUnlock()
	if cordoned {
		t.Fatal("foreign action storage uncertainty cordoned the installed owner")
	}
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain", identifiedNodePolicyBody(t, "original-uncertainty", initial), nil, http.StatusServiceUnavailable)
	f.app.router.mu.RLock()
	first := f.app.router.byID[initial.ID]
	other := f.app.router.byID[f.heartbeats[1].ID]
	firstUnknown, otherUnknown := first.policyUnknown, other.policyUnknown
	f.app.router.mu.RUnlock()
	if !firstUnknown || otherUnknown {
		t.Fatal("storage uncertainty failed to isolate its original current owner")
	}
	created := f.create(http.StatusCreated)
	instance, err := f.app.owned(context.Background(), created["sandboxID"].(string))
	if err != nil || instance.Owner.NodeID != f.heartbeats[1].ID {
		t.Fatal("unrelated owner did not retain ordinary admission during storage uncertainty")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+instance.ID, "", nil, http.StatusNoContent)
}

func TestNodePolicyActionDrainBeforeStartupOwnerReturnsRetainsCommittedPayload(t *testing.T) {
	var unavailable, capturePolicy atomic.Bool
	appliedPolicies := make(chan nodeagent.NodePolicy, 8)
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		policy := interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				http.Error(w, "policy request unavailable", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var command struct {
				Policy *nodeagent.NodePolicy `json:"policy"`
			}
			if json.Unmarshal(raw, &command) != nil || command.Policy == nil {
				http.Error(w, "policy request invalid", http.StatusBadRequest)
				return
			}
			response := httptest.NewRecorder()
			// Forward the original request to the actual node agent and its
			// journal. Capture only a policy the real agent acknowledged.
			next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
			if capturePolicy.Load() && response.Code == http.StatusOK {
				select {
				case appliedPolicies <- *command.Policy:
				default:
				}
			}
			writeObserverResponse(w, response)
		})
		return interceptObserverInfo(policy, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 2, func(cfg *Config) {
		cfg.NodeLeaseSeconds = 3
		cfg.MaxSnapshots = 7
	})
	initial := readDesiredNodePolicy(t, f)
	unavailable.Store(true)
	// Reopen the same private fixture data directory only after releasing its
	// owner lock. The real agent remains running, but startup Info is unavailable.
	restartPolicyHTTPFixture(t, f)
	startup := observerAdminNode(t, f)
	if !startup.LastHeartbeat.IsZero() || startup.LeaseUntil.After(time.Now()) ||
		startup.Incarnation != initial.Incarnation {
		t.Fatal("unavailable-at-startup owner acquired an invented observation")
	}
	body := identifiedNodePolicyBody(t, "drain-before-startup-return", initial)
	path := "/internal/nodes/" + initial.ID
	f.request(f.admin, http.MethodPost, path+"/drain", body, nil, http.StatusNoContent)
	committed := readDesiredNodePolicy(t, f)
	want := initial
	want.Revision++
	want.State = "draining"
	if committed != want {
		t.Fatal("offline-startup drain did not commit the original complete desired policy")
	}
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/drain-before-startup-return", "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "unknown" || history["relevance"] != "current" {
		t.Fatal("unobserved startup custody was mistaken for application proof")
	}
	capturePolicy.Store(true)
	unavailable.Store(false)
	returned := awaitObserverFresh(t, f, startup.LastHeartbeat)
	if returned.Incarnation != initial.Incarnation {
		t.Fatal("returning observation replaced the original owner")
	}
	select {
	case applied := <-appliedPolicies:
		if applied.Version != uint64(committed.Revision) || !applied.Draining ||
			applied.MaxInstances != committed.MaxInstances || applied.MaxSnapshots != committed.MaxSnapshots {
			t.Fatalf("returning owner acknowledged stale policy instead of original committed drain: got=%+v want revision=%d draining=true maxInstances=%d maxSnapshots=%d",
				applied, committed.Revision, committed.MaxInstances, committed.MaxSnapshots)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("returning owner never acknowledged the committed drain")
	}
	client := observerNodeClient(t, f)
	info, err := client.Info(context.Background())
	if err != nil || info.PolicyVersion != uint64(committed.Revision) ||
		info.MaxInstances != committed.MaxInstances || info.MaxSnapshots != committed.MaxSnapshots || info.Heartbeat.Accepting {
		t.Fatal("real returning agent did not retain the exact committed drain and admission fence")
	}
	if after := readDesiredNodePolicy(t, f); after != committed {
		t.Fatal("returning observation changed the original PG drain decision")
	}
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	instance, err := client.Create(context.Background(), nodeagent.CreateRequest{
		TemplateID: f.app.cfg.TemplateID, StorageBindingID: f.app.cfg.DefaultStorageBindingID,
		TimeoutSeconds: f.app.cfg.DefaultTimeoutSeconds,
	})
	if err == nil {
		f.request(f.public, http.MethodDelete, "/sandboxes/"+instance.ID, "", nil, http.StatusNoContent)
		t.Fatal("real returning agent admitted new execution after its committed drain")
	}
	if !nodeagent.NotAccepted(err) {
		t.Fatal("new execution lacked a definite real-agent admission refusal")
	}
	f.create(http.StatusServiceUnavailable)
}

func TestNodePolicyActionReturningStartupInfoCannotBypassExpectedCustody(t *testing.T) {
	for _, mismatch := range []string{"pool", "home"} {
		t.Run(mismatch, func(t *testing.T) {
			// 0: actual Info; 1: unavailable; 2: actual Info with one
			// contradictory custody field. Policy commands always reach
			// the actual agent; no positive application response is invented.
			var mode atomic.Int32
			var policyDeliveries atomic.Int64
			contradictoryInfo := make(chan struct{}, 8)
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				policy := interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
					if mode.Load() != 0 {
						policyDeliveries.Add(1)
					}
					next.ServeHTTP(w, r)
				})
				return interceptObserverInfo(policy, func(w http.ResponseWriter, r *http.Request) {
					switch mode.Load() {
					case 1:
						http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
						return
					case 2:
						response := httptest.NewRecorder()
						next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
						var envelope map[string]json.RawMessage
						var info nodeagent.NodeInfo
						if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil ||
							json.Unmarshal(envelope["info"], &info) != nil {
							http.Error(w, "actual observation unavailable", http.StatusServiceUnavailable)
							return
						}
						if mismatch == "pool" {
							info.PoolIdentity = "contradictory-expected-pool"
						} else {
							info.NativeHomeIdentity = "contradictory-expected-home"
						}
						envelope["info"], _ = json.Marshal(info)
						raw, _ := json.Marshal(envelope)
						response.Body.Reset()
						_, _ = response.Body.Write(raw)
						writeObserverResponse(w, response)
						select {
						case contradictoryInfo <- struct{}{}:
						default:
						}
						return
					default:
						next.ServeHTTP(w, r)
					}
				})
			}, 1, 1, func(cfg *Config) {
				cfg.NodeLeaseSeconds = 3
				cfg.MaxSnapshots = 7
			})
			initial := readDesiredNodePolicy(t, f)
			mode.Store(1)
			restartPolicyHTTPFixture(t, f)
			f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain",
				identifiedNodePolicyBody(t, "startup-custody-fenced-drain", initial), nil, http.StatusNoContent)
			committed := readDesiredNodePolicy(t, f)
			mode.Store(2)
			// Sweeps never overlap one owner. A second real Info response
			// proves the first response's entire pending-policy path finished.
			awaitObserverEvent(t, contradictoryInfo)
			awaitObserverEvent(t, contradictoryInfo)
			node := observerAdminNode(t, f)
			if policyDeliveries.Load() != 0 || !node.LastHeartbeat.IsZero() ||
				node.LeaseUntil.After(time.Now()) || node.State != "draining" {
				t.Fatal("contradictory returning custody authorized background delivery or admission freshness")
			}
			history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/startup-custody-fenced-drain", "", nil, http.StatusOK)
			if history["decision"] != "committed" || history["application"] != "unknown" ||
				history["relevance"] != "current" || readDesiredNodePolicy(t, f) != committed {
				t.Fatal("contradictory observation changed original durable drain evidence")
			}
			f.create(http.StatusServiceUnavailable)
		})
	}
}
