package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestInitializedControllerServesAllOrdinaryRoutesWithoutPolicyStore(t *testing.T) {
	f := newControllerHTTPFixture(t)
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	// Closing the real initialized PG adapter makes every accidental policy call
	// fail, without substituting a successful fake store or altering node state.
	f.heartbeat(0)
	f.heartbeat(1)
	created := f.create(201)
	id := created["sandboxID"].(string)
	token := created["envdAccessToken"].(string)
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": token}
	f.request(f.public, "POST", "/files?path=pg-cutoff", "durable-node-owner", headers, 204)
	f.request(f.public, "GET", "/files?path=pg-cutoff", "", headers, 200)
	f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 200)
	f.request(f.public, "POST", "/v1/sandboxes/"+id+"/storage/refresh", `{}`, nil, 204)
	snapshot := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)
	sid := snapshot["id"].(string)
	f.request(f.public, "GET", "/v1/snapshots/"+sid, "", nil, 200)
	request, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes?limit=1", nil)
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	decodeErr := json.NewDecoder(response.Body).Decode(&rows)
	response.Body.Close()
	if response.StatusCode != 200 || decodeErr != nil || len(rows) != 1 || response.Header.Get("X-Total-Running") != "1" {
		t.Fatal("node catalog lost global running semantics")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	restored := f.request(f.public, "POST", "/v1/snapshots/"+sid+"/restore", `{}`, nil, 201)
	if restored["sandboxID"] == id || restored["envdAccessToken"] == token {
		t.Fatal("restore reused source identity")
	}
	f.request(f.public, "GET", "/files?path=pg-cutoff", "", headers, 401)
	f.request(f.public, "DELETE", "/sandboxes/"+restored["sandboxID"].(string), "", nil, 204)
	f.request(f.public, "DELETE", "/v1/snapshots/"+sid, "", nil, 204)
}

func TestControllerLostCompletionReplyIs502AndRetainsOriginalHandle(t *testing.T) {
	var armed atomic.Bool
	f := newControllerHTTPFixtureWithHandler(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/commands" && armed.CompareAndSwap(true, false) {
				completed := httptest.NewRecorder()
				next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: completed, writer: w}, r)
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	armed.Store(true)
	f.create(502)
	var accepted []core.Instance
	for _, engine := range f.engines {
		engine.mu.Lock()
		for _, i := range engine.live {
			accepted = append(accepted, i)
		}
		engine.mu.Unlock()
	}
	if len(accepted) != 1 {
		t.Fatalf("unknown completion changed execution count: %d", len(accepted))
	}
	f.request(f.public, "GET", "/sandboxes/"+accepted[0].ID, "", nil, 200)
	f.request(f.public, "DELETE", "/sandboxes/"+accepted[0].ID, "", nil, 204)
}

func TestControllerRoutingNeverScansOrFallsBackForUnknownIDs(t *testing.T) {
	f := newControllerHTTPFixture(t)
	f.request(f.public, "GET", "/sandboxes/opaque-unmapped", "", nil, 404)
	tag := core.ExecutionRouteTag("not-configured", "not-configured", "controller-test")
	id, err := core.NewExecutionID(tag, false)
	if err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 404)
	for _, engine := range f.engines {
		engine.mu.Lock()
		count := len(engine.live)
		engine.mu.Unlock()
		if count != 0 {
			t.Fatal("unknown route dispatched execution")
		}
	}
}

func TestControllerHeartbeatCannotUndoDrainAndExpiredObservationOnlyStopsAdmission(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	i, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	owner, other := f.ownerAndOtherNode(i.Owner)
	f.state(owner, "drain")
	f.state(other, "drain")
	f.heartbeat(owner)
	f.create(503)
	f.app.router.mu.Lock()
	n := f.app.router.byID[i.Owner.NodeID]
	n.seen = time.Now().Add(-time.Hour)
	f.app.router.updateEligible(n)
	f.app.router.mu.Unlock()
	// Observation freshness is not an ownership/authentication source. An exact
	// pinned, still-reachable node remains responsible for its existing guest.
	f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	desired := f.request(f.admin, http.MethodGet, "/internal/nodes/"+i.Owner.NodeID+"/policy", "", nil, http.StatusOK)
	readyBody, _ := json.Marshal(map[string]any{"actionId": nextNodePolicyTestActionID(), "incarnation": i.Owner.Incarnation, "expectedRevision": desired["revision"], "maxInstances": desired["maxInstances"], "maxSnapshots": desired["maxSnapshots"]})
	f.request(f.admin, "POST", "/internal/nodes/"+i.Owner.NodeID+"/ready", string(readyBody), nil, 409)
	f.heartbeat(owner)
	f.state(owner, "ready")
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestControllerDataAuthorizationDoesNotCachePositiveAccess(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": created["envdAccessToken"].(string)}
	f.request(f.public, "POST", "/files?path=auth-proof", "authorized", headers, 204)
	wrong := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": strings.Repeat("x", 64)}
	f.request(f.public, "GET", "/files?path=auth-proof", "", wrong, 401)
	wrong["X-Access-Token"] = "short"
	f.request(f.public, "GET", "/files?path=auth-proof", "", wrong, 401)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	f.request(f.public, "GET", "/files?path=auth-proof", "", headers, 401)
}

func TestNodeInfoRejectsProfileAndRouteMismatch(t *testing.T) {
	cfg := core.NodeConfig{ID: "node-a", TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, PortMin: 4000, PortMax: 4001}
	owner := core.ExecutionOwner{NodeID: cfg.ID, Incarnation: "birth", Generation: 1}
	info := nodeagent.NodeInfo{Owner: owner, PoolIdentity: "pool", RouteTag: core.ExecutionRouteTag(cfg.ID, owner.Incarnation, "cluster"), PortMin: cfg.PortMin, PortMax: cfg.PortMax, Heartbeat: core.NodeHeartbeat{ID: cfg.ID, Incarnation: owner.Incarnation, TemplateID: cfg.TemplateID, CPUCount: cfg.CPUCount, MemoryMB: cfg.MemoryMB, DiskSizeMB: cfg.DiskSizeMB}}
	info.NativeHomeIdentity = strings.Repeat("a", 64)
	if err := validateNodeInfo(cfg, info, "cluster"); err != nil {
		t.Fatal(err)
	}
	bad := info
	bad.Heartbeat.MemoryMB++
	if validateNodeInfo(cfg, bad, "cluster") == nil {
		t.Fatal("profile mismatch admitted")
	}
	bad = info
	bad.RouteTag = "invalid"
	if validateNodeInfo(cfg, bad, "cluster") == nil {
		t.Fatal("route mismatch admitted")
	}
	bad = info
	bad.NativeHomeIdentity = ""
	if validateNodeInfo(cfg, bad, "cluster") == nil {
		t.Fatal("unbound native home admitted")
	}
	bad = info
	bad.Heartbeat.ActiveInstances = -1
	if validateNodeInfo(cfg, bad, "cluster") == nil {
		t.Fatal("negative activeInstances admitted")
	}
	d := newExecutionRouter(time.Minute)
	first := &executionNode{config: cfg, info: info}
	if err := d.install(first); err != nil {
		t.Fatal(err)
	}
	hb := info.Heartbeat
	hb.ActiveInstances = 3
	if err := d.observe(hb); err != nil {
		t.Fatalf("observe valid activeInstances failed: %v", err)
	}
	srv := &Server{sandboxGateway: &sandboxGateway{router: d}}
	if view := srv.nodeView(first); view.ActiveInstances != 3 {
		t.Fatalf("nodeView did not propagate ActiveInstances: got %d want 3", view.ActiveInstances)
	}
	hb.ActiveInstances = -1
	if d.observe(hb) == nil {
		t.Fatal("observe admitted negative activeInstances")
	}
	bad = info
	bad.Owner.Incarnation = "different"
	cfg.ID = "node-b"
	if d.install(&executionNode{config: cfg, info: bad}) == nil {
		t.Fatal("route collision admitted")
	}
}

func TestControllerOfflineDrainIsCommittedBeforeAcknowledgement(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	instance, err := f.app.owned(context.Background(), created["sandboxID"].(string))
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := f.ownerAndOtherNode(instance.Owner)
	f.nodes[owner].Close()
	f.state(owner, "drain")
	policy, err := f.app.policy.db.NodePolicy(context.Background(), instance.Owner.NodeID)
	if err != nil || !policy.Draining {
		t.Fatal("acknowledged offline drain was not durable")
	}
	cfg := f.app.cfg
	if err = f.app.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	requireControllerResourceReady(t, f.resources, cfg.Worker)
	server := httptest.NewServer(restarted)
	defer server.Close()
	request, _ := http.NewRequest("POST", server.URL+"/v2/sandboxes", strings.NewReader(`{"templateID":"test","envVars":{"PRIVATE":"retained"}}`))
	request.Header.Set("X-API-KEY", f.key)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 201 {
		t.Fatalf("healthy placement blocked by offline drained owner: %d resources=%+v", response.StatusCode, f.resources.Admission(1000, 128<<20))
	}
	var body map[string]any
	if json.NewDecoder(response.Body).Decode(&body) != nil {
		t.Fatal("creation payload unavailable")
	}
	node, err := restarted.router.resolve(body["sandboxID"].(string))
	if err != nil || node.info.Owner == instance.Owner {
		t.Fatal("restarted controller forgot persisted offline drain")
	}
	if err = node.service.Remove(context.Background(), body["sandboxID"].(string)); err != nil {
		t.Fatal(err)
	}
}

func TestControllerListKeepsObservedGlobalCountWithUnknownOwner(t *testing.T) {
	f := newControllerHTTPFixture(t)
	first := f.create(201)
	f.create(201)
	instance, err := f.app.owned(context.Background(), first["sandboxID"].(string))
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := f.ownerAndOtherNode(instance.Owner)
	f.nodes[owner].Close()
	request, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes?limit=1", nil)
	request.Header.Set("X-API-KEY", f.key)
	started := time.Now()
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var rows []map[string]any
	if json.NewDecoder(response.Body).Decode(&rows) != nil || response.StatusCode != 200 || len(rows) != 1 || response.Header.Get("X-Total-Running") != "1" {
		t.Fatal("unknown owner corrupted observed global count")
	}
	if time.Since(started) > 3*time.Second {
		t.Fatal("list exceeded its overall observation budget")
	}
}

func TestControllerSnapshotLimitShrinkIsVersionedWithoutDeletingArtifacts(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	first := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)["id"].(string)
	second := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)["id"].(string)
	cfg := f.app.cfg
	cfg.MaxSnapshots = 1
	publication, err := f.app.policy.db.Configuration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishConfiguration(context.Background(), cfg, publication.Revision); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	tlsConfig, err := restarted.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(restarted)
	endpoint.TLS = tlsConfig
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.app = restarted
	f.server = endpoint
	f.request(f.public, "GET", "/v1/snapshots/"+first, "", nil, 200)
	f.request(f.public, "GET", "/v1/snapshots/"+second, "", nil, 200)
	f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 503)
	f.request(f.public, "DELETE", "/v1/snapshots/"+first, "", nil, 204)
	// One retained artifact still occupies the shrunken limit: deletion must not
	// reopen a slot until the node is strictly under its desired policy bound.
	f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 503)
	f.request(f.public, "DELETE", "/v1/snapshots/"+second, "", nil, 204)
	last := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)["id"].(string)
	f.request(f.public, "DELETE", "/v1/snapshots/"+last, "", nil, 204)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestControllerReadyAfterRealDrainedHeartbeat(t *testing.T) {
	f := newControllerHTTPFixture(t)
	f.state(0, "drain")
	node := f.app.router.byID[f.heartbeats[0].ID]
	info, err := node.service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Heartbeat.Accepting {
		t.Fatal("drained node advertised admission")
	}
	f.heartbeats[0] = info.Heartbeat
	f.heartbeat(0)
	// Establish the independent host-resource prerequisite before the single
	// asserted ready request; a drained heartbeat cannot promise CPU headroom.
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	f.state(0, "ready")
	info, err = node.service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !info.Heartbeat.Accepting {
		t.Fatalf("ready empty node did not restore admission: resources=%+v", f.resources.Admission(1000, 128<<20))
	}
	f.heartbeats[0] = info.Heartbeat
	f.heartbeat(0)
	f.state(1, "drain")
	created := f.create(201)
	instance, err := f.app.owned(context.Background(), created["sandboxID"].(string))
	if err != nil || instance.Owner != info.Owner {
		t.Fatal("undrained owner was not eligible")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+instance.ID, "", nil, 204)
}

func TestControllerListConsumesAllByteBoundedNodePages(t *testing.T) {
	var catalogRequests [2]atomic.Int64
	f := newControllerHTTPFixtureWithCapacity(t, func(index int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "instances", func(w http.ResponseWriter, r *http.Request) {
			catalogRequests[index].Add(1)
			next.ServeHTTP(w, r)
		})
	}, 2, 20)
	// Fill the original-record page budget with private environment data,
	// which catalogs redact. This tests continuation, not JSON throughput.
	environment := map[string]string{"PRIVATE": "retained"}
	for key := range 14 {
		environment[string(rune('a'+key))] = strings.Repeat("m", 4000)
	}
	body, err := json.Marshal(map[string]any{"templateID": "test", "envVars": environment, "metadata": map[string]string{"fixture": "byte-bounded"}})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 40)
	versions := make(map[string]string, 40)
	for range 40 {
		created := f.request(f.public, "POST", "/v2/sandboxes", string(body), nil, 201)
		id := created["sandboxID"].(string)
		ids = append(ids, id)
		versions[id] = created["envdVersion"].(string)
	}
	request, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes?limit=1000", nil)
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	err = json.NewDecoder(response.Body).Decode(&rows)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || len(rows) != 40 || response.Header.Get("X-Total-Running") != "40" {
		t.Fatalf("byte-bounded catalogs lost completed node pages: status=%d rows=%d total=%q decode=%v nodeRequests=[%d %d]", response.StatusCode, len(rows), response.Header.Get("X-Total-Running"), err, catalogRequests[0].Load(), catalogRequests[1].Load())
	}
	for index := range catalogRequests {
		if catalogRequests[index].Load() < 2 {
			t.Fatalf("node %d did not exercise byte-bounded continuation", index)
		}
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		id := row["sandboxID"].(string)
		seen[id] = true
		if row["envVars"] != nil || row["envdAccessToken"] != nil {
			t.Fatal("catalog pagination disclosed private execution data")
		}
		if row["envdVersion"] != versions[id] {
			t.Fatal("catalog pagination lost the accepted node version observation")
		}
	}
	for _, id := range ids {
		if !seen[id] {
			t.Fatal("catalog pagination omitted a running instance")
		}
		f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	}
}

// Return a real, authenticated first page, then model an owner whose next page
// remains unavailable until the controller's shared observation context expires.
type catalogContinuationDeadlineProbe struct {
	nodeagent.Service
	firstPage chan nodeagent.InstancePage
	cancelled chan error
}

func (p *catalogContinuationDeadlineProbe) Instances(ctx context.Context, request nodeagent.CatalogRequest) (nodeagent.InstancePage, error) {
	if request.Cursor != "" {
		<-ctx.Done()
		p.cancelled <- ctx.Err()
		return nodeagent.InstancePage{}, ctx.Err()
	}
	request.Limit = 1
	page, err := p.Service.Instances(ctx, request)
	if err == nil {
		p.firstPage <- page
	}
	return page, err
}

func TestControllerCatalogDeadlineExcludesIncompleteOwnerPages(t *testing.T) {
	for _, test := range []struct {
		name          string
		callerTimeout time.Duration
		expected      time.Duration
	}{
		{name: "production-budget", expected: 2 * time.Second},
		{name: "shorter-caller-deadline", callerTimeout: 500 * time.Millisecond, expected: 500 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
			versions := make(map[string]string, 2)
			for range 2 {
				created := f.create(http.StatusCreated)
				versions[created["sandboxID"].(string)] = created["envdVersion"].(string)
			}
			f.app.router.mu.Lock()
			node := f.app.router.byID[f.heartbeats[0].ID]
			probe := &catalogContinuationDeadlineProbe{
				Service:   node.service,
				firstPage: make(chan nodeagent.InstancePage, 1),
				cancelled: make(chan error, 1),
			}
			node.service = probe
			f.app.router.mu.Unlock()
			ctx := context.Background()
			if test.callerTimeout != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, test.callerTimeout)
				defer cancel()
			}
			started := time.Now()
			items, err := f.app.router.catalog(ctx)
			elapsed := time.Since(started)
			if err != nil || len(items) != 0 {
				t.Fatal("an incomplete owner contributed partial catalog rows")
			}
			select {
			case page := <-probe.firstPage:
				if len(page.Items) != 1 || page.NextCursor == "" || page.Complete || page.Running != 2 {
					t.Fatal("deadline fixture did not complete a genuine partial node page")
				}
				version, known := page.Items[0].EnvdVersion()
				if !known || version != versions[page.Items[0].ID] {
					t.Fatal("completed first page lost its accepted node observation")
				}
			default:
				t.Fatal("catalog expired before observing the owner's completed first page")
			}
			select {
			case err := <-probe.cancelled:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("continuation did not receive the shared deadline: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("catalog return left the owner's continuation uncancelled")
			}
			if elapsed < test.expected-100*time.Millisecond || elapsed > test.expected+time.Second {
				t.Fatalf("catalog observation deadline was not bounded by %s: elapsed=%s", test.expected, elapsed)
			}
			for id := range versions {
				f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
			}
		})
	}
}

func TestExpiredManagementLookupDoesNotWaitForPhysicalRemoval(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","timeout":1,"envVars":{"PRIVATE":"retained"}}`, nil, 201)
	id := created["sandboxID"].(string)
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	index, _ := f.ownerAndOtherNode(instance.Owner)
	engine := f.engines[index]
	engine.mu.Lock()
	defer engine.mu.Unlock()
	timer := time.NewTimer(time.Until(instance.ExpiresAt) + 10*time.Millisecond)
	defer timer.Stop()
	<-timer.C
	f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 404)
	f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 404)
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": created["envdAccessToken"].(string)}
	f.request(f.public, "GET", "/files?path=expired-proof", "", headers, 410)
	if _, stillLive := engine.live[id]; !stillLive {
		t.Fatal("expiry classification depended on completed physical cleanup")
	}
}
