package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	if response.Header.Get("X-CellGlen-Partial") != "" || response.Header.Get("X-CellGlen-Unreachable-Nodes") != "" {
		t.Fatal("complete catalog reported missing nodes")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	restored := f.request(f.public, "POST", "/v1/snapshots/"+sid+"/restore", `{}`, nil, 201)
	if restored["sandboxID"] == id || restored["envdAccessToken"] == token {
		t.Fatal("restore reused source identity")
	}
	f.request(f.public, "GET", "/files?path=pg-cutoff", "", headers, 502)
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

// Both loops can observe nodes. Join them before changing fixture router state;
// Close can still wait on the closed channels and release the live services.
func stopRoutingObservers(f *controllerHTTPFixture) {
	f.app.cancel()
	<-f.app.observeDone
	if f.app.policyDone != nil {
		<-f.app.policyDone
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
	stopRoutingObservers(f)
	func() {
		f.app.router.mu.Lock()
		defer f.app.router.mu.Unlock()
		n := f.app.router.byID[i.Owner.NodeID]
		if n == nil {
			t.Fatalf("missing fixture node %s", i.Owner.NodeID)
		}
		n.seen = time.Now().Add(-time.Hour)
		f.app.router.updateEligible(n)
	}()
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
	f.request(f.public, "GET", "/files?path=auth-proof", "", headers, 502)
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
	if response.Header.Get("X-CellGlen-Partial") != "true" || response.Header.Get("X-CellGlen-Unreachable-Nodes") != instance.Owner.NodeID {
		t.Fatal("partial catalog did not identify the unreachable owner")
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
			stopRoutingObservers(f)
			probe := &catalogContinuationDeadlineProbe{
				firstPage: make(chan nodeagent.InstancePage, 1),
				cancelled: make(chan error, 1),
			}
			func() {
				f.app.router.mu.Lock()
				defer f.app.router.mu.Unlock()
				node := f.app.router.byID[f.heartbeats[0].ID]
				if node == nil {
					t.Fatalf("missing fixture node %s", f.heartbeats[0].ID)
				}
				probe.Service = node.service
				node.service = probe
			}()
			ctx := context.Background()
			if test.callerTimeout != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, test.callerTimeout)
				defer cancel()
			}
			started := time.Now()
			res, err := f.app.router.catalogWithStatus(ctx, false, false)
			elapsed := time.Since(started)
			if strings.Join(res.UnreachableNodes, ",") != f.heartbeats[0].ID {
				t.Fatalf("partial owner missing from deadline status: %v", res.UnreachableNodes)
			}
			if err != nil || len(res.Instances) != 0 {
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
	f.request(f.public, "GET", "/files?path=expired-proof", "", headers, 502)
	if _, stillLive := engine.live[id]; !stillLive {
		t.Fatal("expiry classification depended on completed physical cleanup")
	}
}

type hungCatalogService struct {
	nodeagent.Service
}

func (h hungCatalogService) Instances(ctx context.Context, _ nodeagent.CatalogRequest) (nodeagent.InstancePage, error) {
	<-ctx.Done()
	return nodeagent.InstancePage{}, ctx.Err()
}

func TestCatalogMarksUndispatchedOwnersUnreachable(t *testing.T) {
	d := newExecutionRouter(time.Minute)
	for _, id := range []string{"j", "i", "h", "g", "f", "e", "d", "c", "b", "a", "bad,id"} {
		d.byID[id] = &executionNode{config: core.NodeConfig{ID: id}, service: hungCatalogService{}}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	res, err := d.catalogWithStatus(ctx, false, false)
	if err != nil || len(res.Instances) != 0 || strings.Join(res.UnreachableNodes, ",") != "a,b,c,d,e,f,g,h,i,j" {
		t.Fatalf("cancelled inventory: missing %v, err %v", res.UnreachableNodes, err)
	}
	if _, err := d.catalogWithStatus(ctx, true, false); err == nil {
		t.Fatal("incomplete startup inventory was not refused")
	}
}

func TestCatalogBoundsOfflineLeaseExpiredNodeLatency(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 2)
	stopRoutingObservers(f)
	// Expire node-b's lease and replace its service with a hung implementation
	// BEFORE creating a sandbox so creation lands on healthy node-a.
	func() {
		f.app.router.mu.Lock()
		defer f.app.router.mu.Unlock()
		nodeB := f.app.router.byID["node-b"]
		if nodeB == nil {
			t.Fatal("missing fixture node-b")
		}
		nodeB.seen = time.Now().Add(-2 * f.app.router.lease)
		nodeB.service = hungCatalogService{Service: nodeB.service}
		f.app.router.updateEligible(nodeB)
	}()

	created := f.create(http.StatusCreated)
	id := created["sandboxID"].(string)

	started := time.Now()
	res, err := f.app.router.catalogWithStatus(context.Background(), false, false)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("catalog returned error: %v", err)
	}
	if len(res.Instances) != 1 || res.Instances[0].ID != id || strings.Join(res.UnreachableNodes, ",") != "node-b" {
		t.Fatalf("expected healthy node-a sandbox %s and node-b unavailable, got %d rows, missing %v", id, len(res.Instances), res.UnreachableNodes)
	}
	if elapsed >= time.Second {
		t.Fatalf("lease-expired hung node stalled catalog for %s (want <%s)", elapsed, time.Second)
	}
}

func TestReadyzReflectsRouterEligibilityAndSupersession(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	stopRoutingObservers(f)
	checkReady := func(wantCode int, wantReady, wantAdmitting bool, wantReason string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		f.app.ServeHTTP(rec, req)
		if rec.Code != wantCode {
			t.Fatalf("GET /readyz status=%d want=%d body=%s", rec.Code, wantCode, rec.Body.String())
		}
		var body readinessStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode /readyz: %v", err)
		}
		if body.Ready != wantReady || body.Admitting != wantAdmitting || body.Reason != wantReason {
			t.Fatalf("/readyz=%+v want ready=%t admitting=%t reason=%q", body, wantReady, wantAdmitting, wantReason)
		}
	}

	// 1. Healthy eligible node -> 200 ready & admitting.
	checkReady(http.StatusOK, true, true, "")

	// 1b. Draining the last node keeps controller 200 ready (so existing
	// sandboxes stay reachable) while reporting admitting=false.
	nodeA := func() *executionNode {
		f.app.router.mu.Lock()
		defer f.app.router.mu.Unlock()
		n := f.app.router.byID["node-a"]
		if n == nil {
			t.Fatal("missing fixture node-a")
		}
		n.draining = true
		f.app.router.updateEligible(n)
		return n
	}()
	checkReady(http.StatusOK, true, false, "")

	// 2. Lease expired -> 503 no_eligible_nodes (while /healthz still returns 204).
	func() {
		f.app.router.mu.Lock()
		defer f.app.router.mu.Unlock()
		nodeA.draining = false
		nodeA.seen = time.Now().Add(-2 * f.app.router.lease)
		f.app.router.updateEligible(nodeA)
	}()
	checkReady(http.StatusServiceUnavailable, false, false, "no_eligible_nodes")

	hz := httptest.NewRecorder()
	f.app.ServeHTTP(hz, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hz.Code != http.StatusNoContent {
		t.Fatalf("/healthz=%d want 204", hz.Code)
	}

	// 3. Publication superseded -> 503 configuration_superseded.
	func() {
		f.app.router.mu.Lock()
		defer f.app.router.mu.Unlock()
		f.app.router.blockPolicyNode(nodeA)
	}()
	checkReady(http.StatusServiceUnavailable, false, false, "configuration_superseded")
}

func TestPreviousAPIKeyAllowsZeroDowntimeRotation(t *testing.T) {
	prevKey := strings.Repeat("p", 32)
	prevSum := sha256.Sum256([]byte(prevKey))
	prevHex := hex.EncodeToString(prevSum[:])

	f := newControllerHTTPFixtureConfigured(t, nil, 1, 2, func(cfg *Config) {
		cfg.PreviousAPIKeySHA256 = prevHex
	})

	for _, tc := range []struct {
		name string
		key  string
		want int
	}{
		{"primary", f.key, http.StatusOK},
		{"previous", prevKey, http.StatusOK},
		{"wrong", "cg_wrong_key", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/v2/sandboxes", nil)
			req.Header.Set("X-API-KEY", tc.key)
			f.app.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("key=%s status=%d want=%d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	badCfg := f.app.cfg
	badCfg.PreviousAPIKeySHA256 = "not-a-valid-sha256"
	if _, err := NormalizeConfigFields(badCfg); err == nil {
		t.Fatal("expected NormalizeConfigFields to reject malformed previousApiKeySha256")
	}
}

func TestAdminNodeSandboxesReturnsSingleNodeItems(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 2)
	c1 := f.create(http.StatusCreated)
	c2 := f.create(http.StatusCreated)
	id1 := c1["sandboxID"].(string)
	id2 := c2["sandboxID"].(string)

	gotA := f.request(f.admin, http.MethodGet, "/internal/nodes/node-a/sandboxes", "", nil, http.StatusOK)
	gotB := f.request(f.admin, http.MethodGet, "/internal/nodes/node-b/sandboxes", "", nil, http.StatusOK)
	if gotA["nodeId"] != "node-a" || gotB["nodeId"] != "node-b" {
		t.Fatalf("unexpected nodeId: a=%v b=%v", gotA["nodeId"], gotB["nodeId"])
	}
	itemsA := gotA["items"].([]any)
	itemsB := gotB["items"].([]any)
	if len(itemsA) != 1 || len(itemsB) != 1 {
		t.Fatalf("expected 1 sandbox per node, got a=%d b=%d", len(itemsA), len(itemsB))
	}
	seen := map[string]bool{
		itemsA[0].(map[string]any)["sandboxID"].(string): true,
		itemsB[0].(map[string]any)["sandboxID"].(string): true,
	}
	if !seen[id1] || !seen[id2] {
		t.Fatalf("node sandboxes missing created IDs: seen=%v want %s,%s", seen, id1, id2)
	}

	// Unknown node -> 404; non-controller cert -> 403.
	f.request(f.admin, http.MethodGet, "/internal/nodes/missing-node/sandboxes", "", nil, http.StatusNotFound)
	f.request(f.nodeClients[0], http.MethodGet, "/internal/nodes/node-a/sandboxes", "", nil, http.StatusForbidden)
}

func TestAdminNodesJSONExposesLeaseFresh(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 1)
	fetchRaw := func() []map[string]any {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, f.server.URL+"/internal/nodes", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := f.admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /internal/nodes status=%d", resp.StatusCode)
		}
		var rows []map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// Expire node-b lease while keeping node-a fresh.
	stopRoutingObservers(f)
	func() {
		f.app.router.mu.Lock()
		defer f.app.router.mu.Unlock()
		nodeA, nodeB := f.app.router.byID["node-a"], f.app.router.byID["node-b"]
		if nodeA == nil || nodeB == nil {
			t.Fatalf("missing fixture nodes: node-a=%t node-b=%t", nodeA != nil, nodeB != nil)
		}
		now := time.Now()
		nodeA.seen = now
		nodeB.seen = now.Add(-2 * f.app.router.lease)
	}()

	byID := map[string]map[string]any{}
	for _, r := range fetchRaw() {
		byID[r["id"].(string)] = r
	}
	if freshA, ok := byID["node-a"]["leaseFresh"].(bool); !ok || !freshA {
		t.Fatalf("expected node-a leaseFresh=true in JSON, got %v", byID["node-a"]["leaseFresh"])
	}
	if freshB, ok := byID["node-b"]["leaseFresh"].(bool); !ok || freshB {
		t.Fatalf("expected node-b leaseFresh=false in JSON, got %v", byID["node-b"]["leaseFresh"])
	}
}
