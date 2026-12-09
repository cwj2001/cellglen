package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
)

// This is durable desired policy, not evidence that the node applied it.
type desiredPolicy struct {
	ID           string `json:"id"`
	Incarnation  string `json:"incarnation"`
	Revision     int64  `json:"revision"`
	State        string `json:"state"`
	MaxInstances int    `json:"maxInstances"`
	MaxSnapshots int    `json:"maxSnapshots"`
}

func readDesiredNodePolicy(t *testing.T, f *controllerHTTPFixture) desiredPolicy {
	t.Helper()
	path := "/internal/nodes/" + f.heartbeats[0].ID + "/policy"
	request, err := http.NewRequest(http.MethodGet, f.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := f.admin.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status=%d want=%d body=%s", path, response.StatusCode, http.StatusOK, data)
	}
	var policy desiredPolicy
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatalf("decode desired node policy: %v body=%s", err, data)
	}
	return policy
}

var nodePolicyTestActionSequence atomic.Uint64

func nextNodePolicyTestActionID() string {
	return "policy-" + strconv.FormatUint(nodePolicyTestActionSequence.Add(1), 10)
}

func nodePolicyRequestBody(policy desiredPolicy) string {
	return `{"actionId":` + strconv.Quote(nextNodePolicyTestActionID()) + `,"incarnation":` + strconv.Quote(policy.Incarnation) + `,"expectedRevision":` + strconv.FormatInt(policy.Revision, 10) + `,"maxInstances":` + strconv.Itoa(policy.MaxInstances) + `,"maxSnapshots":` + strconv.Itoa(policy.MaxSnapshots) + `}`
}

func TestNodePolicyConditionalWriteRejectsStaleRevision(t *testing.T) {
	var nodeRequests atomic.Int64
	// Count real node HTTP effects without replacing the agent's handler. A
	// single-node fixture makes a successful create prove this node is eligible.
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nodeRequests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.MaxSnapshots = 7 })

	nodePath := "/internal/nodes/" + f.heartbeats[0].ID
	readPolicy := func() desiredPolicy { return readDesiredNodePolicy(t, f) }
	writePolicy := func(state string, policy desiredPolicy, want int) {
		t.Helper()
		body := nodePolicyRequestBody(policy)
		f.request(f.admin, http.MethodPost, nodePath+"/"+state, body, nil, want)
	}

	initial := readPolicy()
	if initial.ID != f.heartbeats[0].ID || initial.Incarnation != f.heartbeats[0].Incarnation || initial.Revision <= 0 || initial.State != "ready" || initial.MaxInstances != 1 || initial.MaxSnapshots != 7 {
		t.Fatalf("initial desired policy differs from the registered fixture owner and limits: %+v", initial)
	}

	writePolicy("drain", initial, http.StatusNoContent)
	draining := readPolicy()
	wantDraining := initial
	wantDraining.State = "draining"
	wantDraining.Revision = initial.Revision + 1
	if draining != wantDraining || draining.Revision <= initial.Revision {
		t.Fatalf("drain must advance the desired revision without changing owner or limits: before=%+v after=%+v", initial, draining)
	}

	writePolicy("ready", draining, http.StatusNoContent)
	ready := readPolicy()
	wantReady := initial
	wantReady.Revision = draining.Revision + 1
	if ready != wantReady || ready.Revision <= draining.Revision {
		t.Fatalf("ready must advance the desired revision without changing owner or limits: before=%+v after=%+v", draining, ready)
	}

	// The drain revision was superseded by ready. A definite conflict must not
	// reach the real node or alter either durable policy or router eligibility.
	beforeStale := nodeRequests.Load()
	writePolicy("drain", draining, http.StatusConflict)
	if afterStale := nodeRequests.Load(); afterStale != beforeStale {
		t.Fatalf("stale drain reached the node: requests before=%d after=%d", beforeStale, afterStale)
	}
	if afterStale := readPolicy(); afterStale != ready {
		t.Fatalf("stale drain changed durable desired policy: before=%+v after=%+v", ready, afterStale)
	}

	created := f.create(http.StatusCreated)
	id := created["sandboxID"].(string)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestNodePolicyInvalidConditionalWritesHaveNoEffects(t *testing.T) {
	var nodeRequests atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nodeRequests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	nodePath := "/internal/nodes/" + initial.ID
	incarnation := strconv.Quote(initial.Incarnation)
	cases := []struct {
		name string
		body string
		want int
	}{
		{"empty body", "", http.StatusBadRequest},
		{"malformed JSON", `{"incarnation":`, http.StatusBadRequest},
		{"missing revision", `{"incarnation":` + incarnation + `}`, http.StatusBadRequest},
		{"null revision", `{"incarnation":` + incarnation + `,"expectedRevision":null}`, http.StatusBadRequest},
		{"zero revision", `{"incarnation":` + incarnation + `,"expectedRevision":0}`, http.StatusBadRequest},
		{"negative revision", `{"incarnation":` + incarnation + `,"expectedRevision":-1}`, http.StatusBadRequest},
		{"fractional revision", `{"incarnation":` + incarnation + `,"expectedRevision":1.5}`, http.StatusBadRequest},
		{"string revision", `{"incarnation":` + incarnation + `,"expectedRevision":"1"}`, http.StatusBadRequest},
		{"boolean revision", `{"incarnation":` + incarnation + `,"expectedRevision":true}`, http.StatusBadRequest},
		{"signed overflow", `{"incarnation":` + incarnation + `,"expectedRevision":9223372036854775808}`, http.StatusBadRequest},
		{"unsigned overflow", `{"incarnation":` + incarnation + `,"expectedRevision":18446744073709551616}`, http.StatusBadRequest},
		{"missing incarnation", `{"expectedRevision":1}`, http.StatusBadRequest},
		{"empty incarnation", `{"incarnation":"","expectedRevision":1}`, http.StatusBadRequest},
		{"null incarnation", `{"incarnation":null,"expectedRevision":1}`, http.StatusBadRequest},
		{"unknown field", `{"incarnation":` + incarnation + `,"expectedRevision":1,"revision":1}`, http.StatusBadRequest},
		// The largest signed BIGINT is a valid precondition, but not this
		// fixture's current revision. It must be a conflict, not bad input.
		{"signed upper bound", `{"incarnation":` + incarnation + `,"expectedRevision":9223372036854775807}`, http.StatusConflict},
	}
	for _, state := range []string{"drain", "ready"} {
		for _, tc := range cases {
			t.Logf("rejecting %s/%s", state, tc.name)
			body := tc.body
			if strings.HasSuffix(body, "}") {
				// Supply the other required fields so each case exercises
				// its named conditional-field defect, not missing identity.
				body = strings.TrimSuffix(body, "}") + `,"actionId":` + strconv.Quote(nextNodePolicyTestActionID()) + `,"maxInstances":` + strconv.Itoa(initial.MaxInstances) + `,"maxSnapshots":` + strconv.Itoa(initial.MaxSnapshots) + `}`
			}
			before := nodeRequests.Load()
			f.request(f.admin, http.MethodPost, nodePath+"/"+state, body, nil, tc.want)
			if after := nodeRequests.Load(); after != before {
				t.Fatalf("%s/%s reached node: before=%d after=%d", state, tc.name, before, after)
			}
			if after := readDesiredNodePolicy(t, f); after != initial {
				t.Fatalf("%s/%s changed desired policy: before=%+v after=%+v", state, tc.name, initial, after)
			}
		}
	}
	f.request(f.admin, http.MethodGet, "/internal/nodes/unknown/policy", "", nil, http.StatusNotFound)
	f.request(f.admin, http.MethodPost, "/internal/nodes/unknown/drain", nodePolicyRequestBody(initial), nil, http.StatusNotFound)
	created := f.create(http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestNodePolicyControllerAuthorizationAndOwnerRefusalHaveNoEffects(t *testing.T) {
	var nodeRequests atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nodeRequests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	nodePath := "/internal/nodes/" + initial.ID
	before := nodeRequests.Load()
	for _, client := range []*http.Client{f.public, f.nodeClients[0]} {
		// request supplies the valid public API key; it cannot grant a
		// controller role to a public caller or a node certificate.
		f.request(client, http.MethodGet, nodePath+"/policy", "", nil, http.StatusForbidden)
		for _, state := range []string{"drain", "ready"} {
			f.request(client, http.MethodPost, nodePath+"/"+state, nodePolicyRequestBody(initial), nil, http.StatusForbidden)
		}
	}
	// The controller certificate, not a public API key, grants this role.
	f.request(f.admin, http.MethodGet, nodePath+"/policy", "", map[string]string{"X-API-KEY": "wrong-public-key"}, http.StatusOK)
	foreign := initial
	foreign.Incarnation = "foreign-incarnation"
	for _, state := range []string{"drain", "ready"} {
		f.request(f.admin, http.MethodPost, nodePath+"/"+state, nodePolicyRequestBody(foreign), nil, http.StatusConflict)
	}
	if after := nodeRequests.Load(); after != before {
		t.Fatalf("read or refused administrative request reached node: before=%d after=%d", before, after)
	}
	if after := readDesiredNodePolicy(t, f); after != initial {
		t.Fatalf("refused administrative request changed desired policy: before=%+v after=%+v", initial, after)
	}
	created := f.create(http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestNodePolicyOfflineGETReportsDesiredNotAppliedPolicy(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.MaxSnapshots = 7
		cfg.NodeLeaseSeconds = 300
	})
	initial := readDesiredNodePolicy(t, f)
	nodePath := "/internal/nodes/" + initial.ID
	f.nodes[0].Close()
	if offline := readDesiredNodePolicy(t, f); offline != initial {
		t.Fatalf("offline node changed durable desired view: before=%+v after=%+v", initial, offline)
	}
	f.request(f.admin, http.MethodPost, nodePath+"/drain", identifiedNodePolicyBody(t, "offline-drain", initial), nil, http.StatusNoContent)
	draining := readDesiredNodePolicy(t, f)
	wantDraining := initial
	wantDraining.State = "draining"
	wantDraining.Revision++
	if draining != wantDraining {
		t.Fatalf("offline acknowledged drain not reflected in desired view: got=%+v want=%+v", draining, wantDraining)
	}
	// The last heartbeat is still fresh. Ready commits, but cannot claim
	// application to the stopped node; GET must nevertheless show that commit.
	f.request(f.admin, http.MethodPost, nodePath+"/ready", identifiedNodePolicyBody(t, "offline-ready", draining), nil, http.StatusServiceUnavailable)
	wantReady := initial
	wantReady.Revision += 2
	if ready := readDesiredNodePolicy(t, f); ready != wantReady {
		t.Fatalf("offline ready commit missing from desired view: got=%+v want=%+v", ready, wantReady)
	}
	drainHistory := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/offline-drain", "", nil, http.StatusOK)
	readyHistory := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/offline-ready", "", nil, http.StatusOK)
	if drainHistory["decision"] != "committed" || drainHistory["application"] != "unknown" || drainHistory["relevance"] != "superseded" ||
		readyHistory["decision"] != "committed" || readyHistory["application"] != "unknown" || readyHistory["relevance"] != "current" {
		t.Fatal("offline commit was confused with application or original relevance")
	}
}

func TestNodePolicyUnavailableStoreStillAuthorizesAndValidatesFirst(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, nil)
	initial := readDesiredNodePolicy(t, f)
	nodePath := "/internal/nodes/" + initial.ID
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	f.request(f.admin, http.MethodGet, nodePath+"/policy", "", nil, http.StatusServiceUnavailable)
	for _, client := range []*http.Client{f.public, f.nodeClients[0]} {
		f.request(client, http.MethodGet, nodePath+"/policy", "", nil, http.StatusForbidden)
		f.request(client, http.MethodPost, nodePath+"/drain", nodePolicyRequestBody(initial), nil, http.StatusForbidden)
	}
	f.request(f.admin, http.MethodPost, nodePath+"/drain", `{"incarnation":`+strconv.Quote(initial.Incarnation)+`}`, nil, http.StatusBadRequest)
	f.request(f.admin, http.MethodGet, "/internal/nodes/unknown/policy", "", nil, http.StatusNotFound)
	// A failed read or a malformed write must not cordon the node. Ordinary
	// execution remains independent of the unavailable policy store.
	created := f.create(http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestNodePolicyJoinedOwnerDisagreementIsARefusal(t *testing.T) {
	var nodeRequests atomic.Int64
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nodeRequests.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	cfg := f.app.cfg
	client, err := nodeagent.NewClient(nodeagent.ClientConfig{
		Address: f.nodes[0].URL, TLS: *cfg.TLS, NodeID: initial.ID,
		Incarnation: initial.Incarnation, Generation: 1,
		ControllerIdentity: cfg.ControllerIdentity, ClusterID: cfg.ClusterID, Worker: cfg.Worker,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	info, err := client.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Arrange a separately registered durable replacement using the real store
	// boundary while the running controller retains its original pinned owner.
	// This empty lifecycle fixture models quiescence, not native VM inventory.
	proof := store.NodeProof{Owner: info.Owner, PoolIdentity: info.PoolIdentity, NativeHomeIdentity: info.NativeHomeIdentity, Quiescent: true, Heartbeat: info.Heartbeat}
	replacement := proof
	replacement.Owner.Incarnation = "replacement-incarnation"
	replacement.Heartbeat.Incarnation = replacement.Owner.Incarnation
	publication, err := f.app.policy.db.Configuration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.policy.db.RegisterPublishedNode(context.Background(), publication.Revision, replacement); err != nil {
		t.Fatal(err)
	}
	nodePath := "/internal/nodes/" + initial.ID
	before := nodeRequests.Load()
	f.request(f.admin, http.MethodGet, nodePath+"/policy", "", nil, http.StatusConflict)
	for _, state := range []string{"drain", "ready"} {
		// The request matches the router, but the store's owner fence refuses it.
		f.request(f.admin, http.MethodPost, nodePath+"/"+state, nodePolicyRequestBody(initial), nil, http.StatusConflict)
	}
	if after := nodeRequests.Load(); after != before {
		t.Fatalf("durable owner refusal reached node: before=%d after=%d", before, after)
	}
	if _, err := f.app.policy.db.RegisterPublishedNode(context.Background(), publication.Revision, proof); err != nil {
		t.Fatal(err)
	}
	if after := readDesiredNodePolicy(t, f); after != initial {
		t.Fatalf("durable owner refusal changed policy: before=%+v after=%+v", initial, after)
	}
	created := f.create(http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestNodePolicySameStateWriteConsumesRevision(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, nil)
	initial := readDesiredNodePolicy(t, f)
	nodePath := "/internal/nodes/" + initial.ID
	f.request(f.admin, http.MethodPost, nodePath+"/ready", nodePolicyRequestBody(initial), nil, http.StatusNoContent)
	want := initial
	want.Revision++
	if after := readDesiredNodePolicy(t, f); after != want {
		t.Fatalf("same-state ready did not consume exactly one revision: got=%+v want=%+v", after, want)
	}
	f.request(f.admin, http.MethodPost, nodePath+"/ready", nodePolicyRequestBody(initial), nil, http.StatusConflict)
	if after := readDesiredNodePolicy(t, f); after != want {
		t.Fatalf("stale same-state write changed desired policy: got=%+v want=%+v", after, want)
	}
}
