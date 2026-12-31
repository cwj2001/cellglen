package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

type keyedCreateNode struct {
	*e2bCompatMockService
	calls, canceled atomic.Int32
	full            atomic.Bool
	gate            chan struct{}
}

func (n *keyedCreateNode) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	n.calls.Add(1)
	if n.gate != nil {
		select {
		case <-n.gate:
		case <-ctx.Done():
			n.canceled.Add(1)
			return core.Instance{}, &nodeagent.Error{Code: "not_accepted", Cleaned: true}
		}
	}
	if n.full.Swap(false) {
		return core.Instance{}, &nodeagent.Error{Code: "capacity", Cleaned: true}
	}
	return n.e2bCompatMockService.Create(ctx, req)
}

func keyedCreateServer(t *testing.T) (*Server, *keyedCreateNode) {
	t.Helper()
	router, nodes := capacityTestRouter(t, 1)
	n := &keyedCreateNode{e2bCompatMockService: &e2bCompatMockService{owner: nodes[0].info.Owner, instances: make(map[string]core.Instance)}}
	nodes[0].service = n
	s := &Server{sandboxGateway: &sandboxGateway{router: router, apiKeyHash: sha256.Sum256([]byte("test-key")), wakeBaseCtx: t.Context(),
		cfg: Config{TemplateID: "test", DefaultStorageMode: "none", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, ManagementBodyTimeoutSeconds: 2}}}
	s.handler = s.routes()
	return s, n
}

func keyedCreate(ctx context.Context, s *Server, path, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, "POST", path, strings.NewReader(body))
	r.Header.Set("X-API-KEY", "test-key")
	r.Header.Set("Idempotency-Key", key)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func requireKeyedCreate(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var result struct{ SandboxID string }
	if w.Code != 201 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &result) != nil || result.SandboxID == "" {
		t.Fatalf("creation response: %d %v %s", w.Code, w.Header(), w.Body)
	}
	return result.SandboxID
}

func TestIdempotencyReplay(t *testing.T) {
	check := func(t *testing.T, a, b *Server, apiKey string) {
		post := func(s *Server, path, body string, trace bool) *httptest.ResponseRecorder {
			r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(body))
			r.Header.Set("X-API-KEY", apiKey)
			r.Header.Set("Idempotency-Key", "retry")
			if trace {
				r.Header.Set(phaseTraceHeader, "1")
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			return w
		}
		if w := post(b, "/sandboxes", `{"unknown":1}`, false); w.Code != 400 {
			t.Fatalf("invalid create: %d", w.Code)
		}
		const body = `{"envVars":{"PRIVATE":"retained"}}`
		first := post(a, "/v2/sandboxes", body, true)
		requireKeyedCreate(t, first)
		if a != b {
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			if a.idempotency.pg.PingContext(t.Context()) == nil {
				t.Fatal("controller left its PostgreSQL pool open")
			}
		}
		for _, trace := range []bool{true, false} {
			replay := post(b, "/sandboxes", body, trace)
			requireKeyedCreate(t, replay)
			want := first.Header().Get(phaseTraceHeader)
			if want == "" || replay.Body.String() != first.Body.String() {
				t.Fatal("missing original trace or changed creation response")
			}
			if !trace {
				want = ""
			}
			if replay.Header().Get(phaseTraceHeader) != want {
				t.Fatalf("incorrect replay trace (requested=%v)", trace)
			}
		}
		if w := post(b, "/sandboxes", body+" ", false); w.Code != 409 {
			t.Fatalf("different body: %d", w.Code)
		}
	}
	t.Run("memory", func(t *testing.T) {
		s, _ := keyedCreateServer(t)
		s.cfg.PhaseTrace = true
		check(t, s, s, "test-key")
	})
	t.Run("postgres", func(t *testing.T) {
		f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) { c.PhaseTrace = true })
		peer, err := New(t.Context(), privatePublicationConfig(t, f.app.cfg))
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		check(t, f.app, peer, f.key)
	})
}

// Lose the response *after* the real journal has accepted the command. A
// retry must still find the owner even if it has no capacity for new work.
type lostCreateReply struct {
	nodeagent.Service
	before func(nodeagent.CreateRequest)
	first  nodeagent.CreateRequest
	calls  int
	err    error
}

func (n *lostCreateReply) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	n.calls++
	if n.calls == 1 {
		n.first = q
		n.before(q)
	}
	i, err := n.Service.Create(ctx, q)
	if err == nil && n.calls == 1 {
		return core.Instance{}, n.err
	}
	if q.ID != n.first.ID || q.OperationID != n.first.OperationID {
		return core.Instance{}, errors.New("retry changed the execution identity")
	}
	return i, err
}

func TestKeyedCreateLostResponseKeepsOwner(t *testing.T) {
	for _, async := range []bool{false, true} {
		for _, failure := range []error{io.ErrUnexpectedEOF, context.DeadlineExceeded, context.Canceled, &nodeagent.Error{Code: "transport_uncertain", Pending: true}} {
			t.Run(fmt.Sprintf("async=%t/%v", async, failure), func(t *testing.T) {
				f, engine, boot := asyncHTTPFixture(t, "owner", 1, 0, false, false)
				boot()
				d := f.app.router
				owner := d.nodes()[0]
				f.app.idempotency.maxEntries = 1
				lost := &lostCreateReply{Service: owner.service, err: failure, before: func(q nodeagent.CreateRequest) {
					entry := f.app.idempotency.entries["key"]
					if entry.ownerNodeID != owner.config.ID || entry.ownerIncarnation != owner.info.Owner.Incarnation ||
						entry.sandboxID != q.ID || entry.operationID != q.OperationID || q.OperationID == "" {
						t.Error("dispatch preceded owner binding")
					}
				}}
				owner.service = lost
				path, want := "/sandboxes", 201
				if async {
					path, want = "/sandboxes?async=true", 202
				}
				post := func(key, body string, status int) *httptest.ResponseRecorder {
					t.Helper()
					w := submitAsync(f, path, "", key, body)
					if w.Code != status {
						t.Fatalf("POST %s: %d %s, want %d", key, w.Code, w.Body, status)
					}
					return w
				}
				post("key", `{}`, 502)
				waitHTTPAutoPause(t, f, lost.first.ID, "running")
				d.mu.Lock()
				owner.draining = true
				d.updateEligible(owner)
				d.mu.Unlock()
				alternate, _, start := asyncHTTPFixture(t, "alternate", 1, 0, false, false)
				start()
				second := alternate.app.router.nodes()[0]
				counted := &keyedCreateNode{e2bCompatMockService: &e2bCompatMockService{owner: second.info.Owner, instances: make(map[string]core.Instance)}}
				if err := d.install(&executionNode{config: second.config, service: counted, info: second.info, heartbeat: second.heartbeat,
					seen: time.Now(), policyVersion: 1, maxSnapshots: 4, capabilityObserved: true}); err != nil {
					t.Fatal(err)
				}
				post("key", `{ }`, 409)
				incarnation := owner.info.Owner.Incarnation
				owner.info.Owner.Incarnation = "replacement"
				post("key", `{}`, 503)
				owner.info.Owner.Incarnation = incarnation
				recovered := post("key", `{}`, want)
				var result struct{ SandboxID string }
				if json.Unmarshal(recovered.Body.Bytes(), &result) != nil || result.SandboxID != lost.first.ID ||
					post("key", `{}`, want).Body.String() != recovered.Body.String() || counted.calls.Load() != 0 || len(engine.entered) != 1 {
					t.Fatalf("retry changed custody: id=%s starts=%d alternate=%d", result.SandboxID, len(engine.entered), counted.calls.Load())
				}
			})
		}
	}
}

func TestKeyedCreatePostgresLostReply(t *testing.T) {
	for _, async := range []bool{false, true} {
		t.Run(fmt.Sprintf("async=%t", async), func(t *testing.T) {
			var first atomic.Int32
			var calls [2]atomic.Int32
			var controller atomic.Pointer[Server]
			f := newControllerHTTPFixtureWithCapacity(t, func(index int, next http.Handler) http.Handler {
				return interceptObserverOperation(next, "create", func(w http.ResponseWriter, r *http.Request) {
					calls[index].Add(1)
					if !first.CompareAndSwap(0, int32(index+1)) {
						next.ServeHTTP(w, r)
						return
					}
					app := controller.Load()
					var owner, incarnation, id, op string
					err := app.idempotency.pg.QueryRowContext(r.Context(), `SELECT owner_node_id, owner_incarnation, sandbox_id, operation_id
						FROM cellglen_create_idempotency WHERE key='lost' AND state='pending'`).Scan(&owner, &incarnation, &id, &op)
					if err != nil || owner != app.cfg.Nodes[index].ID || incarnation == "" || id == "" || op == "" {
						t.Errorf("dispatch preceded PostgreSQL binding: %v owner=%s", err, owner)
					}
					accepted := &intentDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}
					next.ServeHTTP(accepted, r)
					var result struct {
						Code     string
						Instance struct{ ID string }
					}
					if accepted.Code != http.StatusOK || json.Unmarshal(accepted.Body.Bytes(), &result) != nil || result.Code != "" || result.Instance.ID != id {
						t.Errorf("node did not accept bound sandbox: status=%d code=%s", accepted.Code, result.Code)
					}
					w.WriteHeader(http.StatusGatewayTimeout)
				})
			}, 2, 1)
			app := f.app
			controller.Store(app)
			path, want := "/sandboxes", 201
			if async {
				path, want = "/sandboxes?async=true", 202
			}
			const body = `{"envVars":{"PRIVATE":"retained"}}`
			if w := submitAsync(f, path, "", "lost", body); w.Code != 502 {
				t.Fatalf("lost response: %d %s", w.Code, w.Body)
			}
			var id string
			if err := app.idempotency.pg.QueryRow(`SELECT sandbox_id FROM cellglen_create_idempotency WHERE key='lost'`).Scan(&id); err != nil {
				t.Fatal(err)
			}
			waitHTTPAutoPause(t, f, id, "running")
			peer, err := New(t.Context(), privatePublicationConfig(t, app.cfg))
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			other := &controllerHTTPFixture{app: peer, key: f.key}
			if w := submitAsync(other, path, "", "lost", `{}`); w.Code != 409 {
				t.Fatalf("changed request: %d", w.Code)
			}
			owner, err := peer.router.resolve(id)
			if err != nil {
				t.Fatal(err)
			}
			peer.router.mu.Lock()
			owner.draining = true
			peer.router.updateEligible(owner)
			peer.router.mu.Unlock()
			// A successful unrelated claim runs the expired-row sweeper.
			requireKeyedCreate(t, submitAsync(other, "/sandboxes", "", "unrelated", body))
			before := [2]int32{calls[0].Load(), calls[1].Load()}
			w := submitAsync(other, path, "", "lost", body)
			var got struct{ SandboxID string }
			if w.Code != want || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.SandboxID != id {
				t.Fatalf("cross-controller retry: %d id=%s want %s", w.Code, got.SandboxID, id)
			}
			before[first.Load()-1]++
			if replay := submitAsync(f, path, "", "lost", body); replay.Body.String() != w.Body.String() ||
				calls[0].Load() != before[0] || calls[1].Load() != before[1] {
				t.Fatal("retry did not replay only the original owner's result")
			}
		})
	}
}

type failingKeyedNode struct {
	nodeagent.Service
	failure error
	calls   int
}

func (n *failingKeyedNode) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	n.calls++
	if n.failure != nil {
		return core.Instance{}, n.failure
	}
	return n.Service.Create(ctx, req)
}

func TestKeyedTerminalFailureRetention(t *testing.T) {
	s, service := keyedCreateServer(t)
	now := time.Now()
	s.idempotency.now = func() time.Time { return now }
	s.idempotency.maxEntries = 2
	node := s.router.nodes()[0]
	failed := &failingKeyedNode{Service: service, failure: &nodeagent.Error{Code: "execution_failed", Started: true, Cleaned: true}}
	node.service = failed
	post := func(key, body string, status int) {
		t.Helper()
		if w := keyedCreate(t.Context(), s, "/sandboxes", key, body); w.Code != status {
			t.Fatalf("%s: got %d, want %d: %s", key, w.Code, status, w.Body)
		}
	}
	post("first", `{}`, 502)
	post("second", `{}`, 502)
	now = now.Add(9 * time.Minute)
	post("first", `{}`, 502)
	post("first", `{ }`, 409)
	if failed.calls != 2 {
		t.Fatal("terminal replay dispatched a new operation")
	}
	post("third", `{}`, 502) // Evict the oldest completion even though it was replayed.
	failed.failure = nil
	post("first", `{}`, 201)
	post("third", `{}`, 502)
	now = now.Add(10 * time.Minute)
	post("third", `{ }`, 201)
}

func TestKeyedAmbiguityRequiresAuthoritativeSettlement(t *testing.T) {
	s, service := keyedCreateServer(t)
	node := s.router.nodes()[0]
	node.config.Address = "https://node.example"
	failed := &failingKeyedNode{Service: service, failure: io.ErrUnexpectedEOF}
	node.service = failed
	now := time.Now()
	s.idempotency.now = func() time.Time { return now }
	post := func(body string) int { return keyedCreate(t.Context(), s, "/sandboxes", "bound", body).Code }
	for _, err := range []error{io.ErrUnexpectedEOF, &nodeagent.Error{Code: "execution_failed", Started: true, Cleaned: true}, &nodeagent.Error{Code: "execution_failed", Pending: true, Cleaned: true}} {
		failed.failure = err
		if post(`{}`) != 502 {
			t.Fatal("unexpected uncertain dispatch status")
		}
		now = now.Add(time.Hour - time.Nanosecond)
		if post(`{ }`) != 409 {
			t.Fatal("unverified disposition released the bound key")
		}
	}
	if failed.calls != 3 {
		t.Fatalf("expected three attempts at the same owner, got %d", failed.calls)
	}
	node.info.Owner.Incarnation, node.info.Heartbeat.Incarnation = "new-birth", "new-birth"
	node.info.RouteTag = core.ExecutionRouteTag(node.config.ID, "new-birth", s.router.cluster)
	if post(`{}`) != 503 || failed.calls != 3 {
		t.Fatal("retry dispatched on a replacement incarnation")
	}
	now = now.Add(10 * time.Minute)
	failed.failure = nil
	if post(`{ }`) != 201 {
		t.Fatal("confirmed incarnation replacement pinned the key forever")
	}
}

func TestKeyedPostgresTerminalFailureRetention(t *testing.T) {
	var calls atomic.Int32
	f := newControllerHTTPFixtureWithEngine(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "create", func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			next.ServeHTTP(w, r)
		})
	}, 1, 2, nil, nil, func(e *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
		return &settledIntentFailureEngine{controllerStateEngine: e}
	})
	post := func(key, body string, status int) {
		t.Helper()
		if w := submitAsync(f, "/sandboxes", "", key, body); w.Code != status {
			t.Fatalf("%s: %d, want %d: %s", key, w.Code, status, w.Body)
		}
	}
	const body = `{"envVars":{"PRIVATE":"retained"}}`
	post("first", body, 502)
	post("first", body, 502)
	post("first", `{}`, 409)
	db := f.app.idempotency.pg
	var retained bool
	if err := db.QueryRow(`SELECT state='completed' AND expires_at > now() AND owner_node_id<>'' AND operation_id<>''
		FROM cellglen_create_idempotency WHERE key='first'`).Scan(&retained); err != nil || !retained || calls.Load() != 1 {
		t.Fatalf("terminal owner replay: retained=%t calls=%d err=%v", retained, calls.Load(), err)
	}
}

func TestPostgresBoundCreateLeaseTakeover(t *testing.T) {
	f := newControllerHTTPFixture(t)
	c := &f.app.idempotency
	ctx := t.Context()
	e := &createEntry{key: "bound", fingerprint: sha256.Sum256([]byte(`{}`))}
	if claimed, err := c.claimPostgres(ctx, e, "first", time.Minute); !claimed || err != nil {
		t.Fatalf("first claim: %t %v", claimed, err)
	}
	e.createOwner = createOwner{"node-a", "first-birth", "sandbox-a", "op-a"}
	if err := c.bindPostgres(ctx, e); err != nil {
		t.Fatal(err)
	}
	// Simulate a controller crash after binding, with no finalization call.
	if _, err := c.pg.Exec(`UPDATE cellglen_create_idempotency SET expires_at=now() WHERE key='bound'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.claimPostgres(ctx, &createEntry{key: e.key}, "wrong", time.Minute); err != errIdempotencyConflict {
		t.Fatalf("lease expiry lost fingerprint: %v", err)
	}
	retry := &createEntry{key: e.key, fingerprint: e.fingerprint}
	if claimed, err := c.claimPostgres(ctx, retry, "second", time.Minute); err != nil || !claimed || retry.createOwner != e.createOwner {
		t.Fatalf("lease takeover lost owner: %+v %v", retry.createOwner, err)
	}
	e.ownerNodeID = "other"
	if err := c.bindPostgres(ctx, e); err == nil {
		t.Fatal("stale controller rebound the dispatch")
	}
	e.status = http.StatusCreated
	if err := c.finishPostgres(ctx, e, "first"); err == nil {
		t.Fatal("stale controller finalized the dispatch")
	}
	retry.status = http.StatusCreated
	disconnected, cancel := context.WithCancel(ctx)
	cancel()
	if err := c.finishPostgres(disconnected, retry, "second"); err != nil {
		t.Fatalf("caller cancellation prevented finalization: %v", err)
	}
	result := &createEntry{key: retry.key, fingerprint: retry.fingerprint}
	if claimed, err := c.claimPostgres(ctx, result, "replay", time.Minute); claimed || err != nil || result.status != http.StatusCreated {
		t.Fatalf("replay after finalization: claimed=%v status=%d err=%v", claimed, result.status, err)
	}
	if _, err := c.pg.Exec(`UPDATE cellglen_create_idempotency SET expires_at=now(), retain_until=now() WHERE key='bound'`); err != nil {
		t.Fatal(err)
	}
	fresh := &createEntry{key: e.key}
	if claimed, err := c.claimPostgres(ctx, fresh, "third", time.Minute); err != nil || !claimed || fresh.createOwner != (createOwner{}) {
		t.Fatalf("completed TTL retained stale owner: %+v %v", fresh.createOwner, err)
	}
}

func TestIdempotencyPostgresPending(t *testing.T) {
	f := newControllerHTTPFixture(t)
	c := &f.app.idempotency
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	e := createEntry{key: "pending", fingerprint: sha256.Sum256([]byte(`{}`))}
	claim := func(token string, ttl time.Duration) {
		t.Helper()
		if claimed, err := c.claimPostgres(ctx, &e, token, ttl); err != nil || !claimed {
			t.Fatalf("claim %s: claimed=%v err=%v", token, claimed, err)
		}
	}
	claim("expired", 75*time.Millisecond)
	claim("current", time.Minute)
	e.status = 201
	if err := c.finishPostgres(ctx, &e, "expired"); err == nil {
		t.Fatal("stale owner completed a replacement claim")
	}
	e.status = 400
	if err := c.finishPostgres(ctx, &e, "expired"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.claimPostgres(ctx, &createEntry{key: e.key}, "different", time.Minute); err != errIdempotencyConflict {
		t.Fatalf("pending fingerprint mismatch: %v", err)
	}
	waiter := createEntry{key: e.key, fingerprint: e.fingerprint}
	wait, stop := context.WithTimeout(ctx, 75*time.Millisecond)
	defer stop()
	if _, err := c.claimPostgres(wait, &waiter, "waiter", time.Minute); err == nil || wait.Err() != context.DeadlineExceeded {
		t.Fatalf("pending waiter did not honor deadline: %v", err)
	}
	// Even after the owner's request is canceled, a failure must release the key.
	released := make(chan error, 1)
	time.AfterFunc(75*time.Millisecond, func() { released <- c.finishPostgres(wait, &e, "current") })
	claimed, err := c.claimPostgres(ctx, &waiter, "retry", time.Minute)
	if releaseErr := <-released; releaseErr != nil || err != nil || !claimed {
		t.Fatalf("waiting retry: claimed=%v err=%v release=%v", claimed, err, releaseErr)
	}
	waiter.status, waiter.body, waiter.trace = 201, []byte(`{"sandboxID":"new"}`), ""
	time.AfterFunc(75*time.Millisecond, func() { released <- c.finishPostgres(ctx, &waiter, "retry") })
	claimed, err = c.claimPostgres(ctx, &e, "duplicate", time.Minute)
	if finishErr := <-released; finishErr != nil || err != nil || claimed || e.status != 201 || string(e.body) != string(waiter.body) {
		t.Fatalf("waiting replay: claimed=%v status=%d err=%v finish=%v", claimed, e.status, err, finishErr)
	}
}

type observedClaimAdmission struct {
	controllerWriteGuard
	onRelease func(context.Context, error)
}

func (g observedClaimAdmission) Acquire(ctx context.Context) (func(time.Duration, error), error) {
	release, err := g.controllerWriteGuard.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	return func(rtt time.Duration, err error) {
		release(rtt, err)
		g.onRelease(ctx, err)
	}, nil
}

func TestPostgresKeyedCreateMetadataGuardScopesStrictlyToClaimInsert(t *testing.T) {
	const creates = 32
	pg := testpg.New(t)
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
	cfg.TemplateID = "base"
	cfg.MaxInstances, cfg.NodeLeaseSeconds = creates, 30
	cfg.Worker.OperationTimeoutSeconds = 10
	cfg.WriteGuard = &WriteGuardConfig{Mode: "aimd", MinLimit: 1, InitialLimit: 2, MaxLimit: 4}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })

	// Replace only the execution boundary. Requests still traverse the actual
	// controller's routes, placement, and PostgreSQL claim/bind/finish path.
	started, booted := make(chan struct{}, creates), make(chan struct{})
	owner := core.ExecutionOwner{NodeID: "node-a", Incarnation: "birth-a", Generation: 1}
	vm := &e2bCompatMockService{
		owner: owner, routeTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, cfg.ClusterID),
		instances: make(map[string]core.Instance),
	}
	info, _ := vm.Info(t.Context())
	node := &executionNode{
		config: core.NodeConfig{
			ID: owner.NodeID, TemplateID: info.Heartbeat.TemplateID, MaxInstances: info.MaxInstances,
			PortMin: info.PortMin, PortMax: info.PortMax, CPUCount: info.Heartbeat.CPUCount,
			MemoryMB: info.Heartbeat.MemoryMB, DiskSizeMB: info.Heartbeat.DiskSizeMB,
		},
		info: info, heartbeat: info.Heartbeat, seen: time.Now(), capabilityObserved: true,
		policyVersion: info.PolicyVersion, maxSnapshots: info.MaxSnapshots,
		service: observedCreateService{vm, func(ctx context.Context) {
			started <- struct{}{}
			select {
			case <-booted:
			case <-ctx.Done():
			}
		}},
	}
	if err := app.router.install(node); err != nil {
		t.Fatal(err)
	}

	// Warm the pool and pgx statement cache before collecting local SQL RTTs.
	for range 6 {
		if w := keyedCreate(t.Context(), app, "/v2/sandboxes", "warmup", `{"unknown":1}`); w.Code != http.StatusBadRequest {
			t.Fatalf("warmup: %d %s", w.Code, w.Body)
		}
	}
	metadata := newTestWriteGuard(t, WriteGuardConfig{MaxConcurrentWrites: 2})
	type afterClaimKey struct{}
	app.metadataGuard = observedClaimAdmission{staticAdmission{metadata}, func(ctx context.Context, err error) {
		if err != nil {
			t.Errorf("failed INSERT RTT sample: %v", err)
		}
		if after, ok := ctx.Value(afterClaimKey{}).(func(context.Context)); ok {
			after(ctx)
		}
	}}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	var work sync.WaitGroup
	defer func() {
		cancel()
		work.Wait()
	}()
	post := func(ctx context.Context, key, priority string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v2/sandboxes", strings.NewReader(`{}`))
		r.Header.Set("X-API-KEY", "test-key")
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("X-Write-Priority", priority)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	launch := func(ctx context.Context, key, priority string) <-chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		work.Go(func() { done <- post(ctx, key, priority) })
		return done
	}
	await := func(signal <-chan struct{}, done <-chan *httptest.ResponseRecorder, phase string) {
		t.Helper()
		select {
		case <-signal:
		case w := <-done:
			t.Fatalf("create ended before %s: %d %s", phase, w.Code, w.Body)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", phase)
		}
	}
	var owners [creates]<-chan *httptest.ResponseRecorder
	// Pace INSERT admission, not startup: a third simultaneous INSERT may
	// legitimately shed. No startup completes until all 32 have entered.
	for i := range creates - 1 {
		owners[i] = launch(ctx, fmt.Sprintf("owner-%d", i), "")
		await(started, owners[i], "startup")
	}

	var duplicates [2]<-chan *httptest.ResponseRecorder
	for i, header := range []string{"BaTcH", "interactive"} {
		released := make(chan struct{}, 1)
		parent := ctx
		if i == 1 {
			parent = WithWritePriority(ctx, PriorityBatch)
		}
		request := context.WithValue(parent, afterClaimKey{}, func(claim context.Context) {
			if p := WritePriorityFromContext(claim); p != PriorityBatch {
				t.Errorf("duplicate priority = %v, want batch", p)
			}
			released <- struct{}{}
		})
		duplicates[i] = launch(request, "owner-0", header)
		await(released, duplicates[i], "duplicate claim release")
	}

	beforeBind, allowBind := make(chan struct{}, 1), make(chan struct{})
	last := context.WithValue(ctx, afterClaimKey{}, func(claim context.Context) {
		beforeBind <- struct{}{}
		select {
		case <-allowBind:
		case <-claim.Done():
		}
	})
	owners[creates-1] = launch(last, "owner-last", "")
	await(beforeBind, owners[creates-1], "last claim release")
	if m := metadata.Snapshot(); m.InFlight != 0 || m.Allowed != creates+uint64(len(duplicates)) || m.ShedConcurrency != 0 ||
		m.LatencyP95 <= 0 || m.LatencyP95 >= 10*time.Millisecond {
		t.Fatalf("metadata occupancy or warmed INSERT RTT includes work outside the claim: %+v", m)
	}
	if m := app.writeGuard.Snapshot(); m.Allowed != 0 || m.InFlight != 0 {
		t.Fatalf("adaptive write guard covered keyed creates: %+v", m)
	}

	defer acquireTestWrite(t, metadata)(0)
	defer acquireTestWrite(t, metadata)(0)
	w := post(ctx, "shed", "")
	var rejection struct {
		Code, RetryAfterSeconds int
		Message, Reason         string
	}
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" ||
		json.Unmarshal(w.Body.Bytes(), &rejection) != nil || rejection.Code != w.Code ||
		rejection.RetryAfterSeconds != 1 || rejection.Reason != "concurrency" ||
		rejection.Message != "controller write concurrency limit reached" {
		t.Fatalf("new claim was not shed with the write guard response: %d %v %s", w.Code, w.Header(), w.Body)
	}
	close(allowBind)
	await(started, owners[creates-1], "startup after bind under saturation")
	// Force a 500 ms overlap (and several polling intervals) even if the
	// scheduler delayed one request's entry into the startup barrier.
	time.Sleep(500 * time.Millisecond)
	close(booted)

	var original string
	for i, done := range owners {
		w := <-done
		requireKeyedCreate(t, w)
		if i == 0 {
			original = w.Body.String()
		}
	}
	for _, done := range duplicates {
		w := <-done
		requireKeyedCreate(t, w)
		if got := w.Body.String(); got != original {
			t.Fatalf("duplicate did not replay the original response: %s", got)
		}
	}
	var bound, completed, shed int
	err = app.idempotency.pg.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE owner_node_id = $1 AND sandbox_id <> '' AND operation_id <> ''),
		count(*) FILTER (WHERE state = 'completed' AND status = 201),
		count(*) FILTER (WHERE key = 'shed')
		FROM cellglen_create_idempotency`, owner.NodeID).Scan(&bound, &completed, &shed)
	if err != nil || bound != creates || completed != creates || shed != 0 {
		t.Fatalf("claim records after saturated bind/finalize: bound=%d completed=%d shed=%d err=%v", bound, completed, shed, err)
	}
	if m := metadata.Snapshot(); m.InFlight != 2 || m.Allowed != creates+uint64(len(duplicates))+2 || m.ShedConcurrency != 1 {
		t.Fatalf("duplicate polling, bind or finalize touched metadata admission: %+v", m)
	}
	var metrics strings.Builder
	if err := app.red.WritePrometheus(&metrics); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metrics.String(), `sandbox_admission_rejections_total{reason="write_guard"} 1`+"\n") {
		t.Fatal("metadata claim shedding did not report one write guard rejection")
	}

	// Both old slots remain occupied. A policy reload must move claims to
	// the new metadata guard without gating the replay on the startup guard.
	next := *app.liveConfig()
	next.WriteGuard = &WriteGuardConfig{Mode: "aimd", MinLimit: 1, InitialLimit: 3, MaxLimit: 4}
	install, _, err := app.prepareControllerPolicy(controlstreams.PolicyBundle{}, &next, nil)
	if err != nil {
		t.Fatal(err)
	}
	install()
	replay := post(ctx, "owner-0", "")
	requireKeyedCreate(t, replay)
	live := app.runtime.Load()
	if replay.Body.String() != original || live.metadata.Snapshot().Allowed != 1 || live.writes.Snapshot().Allowed != 0 {
		t.Fatal("replayed claim did not use the reloaded metadata admission policy")
	}
}

func TestIdempotencyPostgresFinishError(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"created", `{"envVars":{"PRIVATE":"retained"}}`, 201},
		{"rejected", `{"unknown":1}`, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1).app
			var logs strings.Builder
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))

			r := httptest.NewRequestWithContext(t.Context(), "POST", "/sandboxes", strings.NewReader(tc.body))
			r.Header.Set("Idempotency-Key", "finish")
			w := httptest.NewRecorder()
			g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{TargetRTT: time.Hour})
			handler := s.withCreateIdempotency(func(w http.ResponseWriter, r *http.Request) {
				s.create(w, r)
				if err := s.idempotency.pg.Close(); err != nil {
					t.Fatal(err)
				}
			})
			s.managementInput(g.WrapWriteHandler(handler))(w, r)
			if g.Snapshot().Decreases != 1 {
				t.Fatal("store failure hidden by the public create status")
			}
			if w.Code != tc.want {
				t.Fatalf("finish failure: status=%d want=%d", w.Code, tc.want)
			}
			if tc.want == 503 {
				if !strings.Contains(w.Body.String(), "creation result unavailable") {
					t.Fatalf("unexpected error: %s", w.Body)
				}
				return
			}
			id := requireKeyedCreate(t, w)
			if _, err := s.owned(t.Context(), id); err != nil {
				t.Fatalf("returned sandbox is not live: %v", err)
			}
			if log := logs.String(); !strings.Contains(log, "failed to persist completed create idempotency record") ||
				!strings.Contains(log, "level=ERROR") || !strings.Contains(log, "key=finish") || !strings.Contains(log, "error=") || strings.Contains(log, id) {
				t.Fatal("expected a finalize error with the key but no sandbox descriptor")
			}
		})
	}
}

func TestCreateIdempotencyHeaders(t *testing.T) {
	s, n := keyedCreateServer(t)
	for _, values := range [][]string{{""}, {"   "}, {strings.Repeat("a", 129)}, {"a\nb"}, {"a\x00"}, {"\x7f"}, {"café"}, {"same", "same"}} {
		r := httptest.NewRequest("POST", "/sandboxes", strings.NewReader(`{}`))
		r.Header.Set("X-API-KEY", "test-key")
		r.Header["Idempotency-Key"] = values
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid Idempotency-Key header") {
			t.Errorf("header %q: %d %s", values, w.Code, w.Body)
		}
	}
	r := httptest.NewRequest("POST", "/v2/sandboxes", strings.NewReader(`{}`))
	r.Header.Set("X-API-KEY", "bad")
	r.Header.Set("Idempotency-Key", "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 || n.calls.Load() != 0 {
		t.Fatalf("unauthenticated create: status=%d creates=%d", w.Code, n.calls.Load())
	}
	requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", " ~"+strings.Repeat("a", 126), `{}`))
}

func TestCreateIdempotencyHTTP(t *testing.T) {
	s, n := keyedCreateServer(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	post := func(key, body string, status int) string {
		t.Helper()
		r, err := http.NewRequest("POST", srv.URL+"/v2/sandboxes", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-API-KEY", "test-key")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || status == 400 && !resp.Close {
			t.Fatalf("POST: %d close=%v body=%s err=%v", resp.StatusCode, resp.Close, data, err)
		}
		return string(data)
	}
	if post("", `{}`, 201) == post("", `{}`, 201) {
		t.Fatal("unkeyed requests were coalesced")
	}
	limit := `{}` + strings.Repeat(" ", (64<<10)-2)
	first := post("k", limit, 201)
	if got := post("k", limit+" ", 400); !strings.Contains(got, "invalid creation request") {
		t.Fatalf("oversized body hit cache: %s", got)
	}
	if post("k", limit, 201) != first || n.calls.Load() != 3 {
		t.Fatal("exact-limit request not replayed")
	}
	for _, proto := range []int{1, 2} {
		r := httptest.NewRequest("POST", "/sandboxes", iotest.ErrReader(io.ErrUnexpectedEOF))
		r.ProtoMajor = proto
		r.Header.Set("X-API-KEY", "test-key")
		r.Header.Set("Idempotency-Key", "k")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 400 || (w.Header().Get("Connection") == "close") != (proto == 1) {
			t.Errorf("HTTP/%d read failure: %d %v", proto, w.Code, w.Header())
		}
	}
}

type createDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *createDeadlineWriter) SetReadDeadline(d time.Time) error {
	w.deadlines = append(w.deadlines, d)
	return nil
}

func TestCreateIdempotencyBodyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		for _, slow := range []bool{true, false} {
			start := time.Now()
			rd, wr := io.Pipe()
			go func() {
				io.WriteString(wr, `{}`)
				if slow {
					time.Sleep(3 * time.Second) // The final framing is late.
				}
				wr.Close()
			}()
			r := httptest.NewRequest("POST", "/sandboxes", rd)
			r.Header.Set("X-API-KEY", "test-key")
			r.Header.Set("Idempotency-Key", "deadline")
			w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(w, r)
			if len(w.deadlines) != 2 || !w.deadlines[0].Equal(start.Add(2*time.Second)) || w.deadlines[1].IsZero() == slow {
				t.Fatalf("slow=%v read deadlines=%v", slow, w.deadlines)
			}
			if slow {
				if w.Code != 400 || n.calls.Load() != 0 || w.Header().Get("Connection") != "close" {
					t.Fatalf("late body accepted: %d %v", w.Code, w.Header())
				}
			} else {
				requireKeyedCreate(t, w.ResponseRecorder)
			}
		}
	})
}

func TestCreateIdempotencyConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		n.gate = make(chan struct{})
		const count = 16
		done := make(chan *httptest.ResponseRecorder, count)
		for i := range count {
			go func() {
				done <- keyedCreate(t.Context(), s, []string{"/sandboxes", "/v2/sandboxes"}[i%2], "shared", `{}`)
			}()
		}
		synctest.Wait()
		if n.calls.Load() != 1 || len(done) != 0 {
			t.Fatalf("blocked creates=%d early replies=%d", n.calls.Load(), len(done))
		}
		conflict := func() {
			t.Helper()
			w := keyedCreate(t.Context(), s, "/sandboxes", "shared", `{ }`)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "Idempotency-Key already used with a different request body") {
				t.Fatalf("raw body mismatch: %d %s", w.Code, w.Body)
			}
		}
		conflict()
		close(n.gate)
		var first string
		for range count {
			w := <-done
			requireKeyedCreate(t, w)
			if first == "" {
				first = w.Body.String()
			} else if first != w.Body.String() {
				t.Fatal("duplicate did not receive the exact creation response")
			}
		}
		conflict()
		if n.calls.Load() != 1 {
			t.Fatalf("created %d sandboxes", n.calls.Load())
		}
	})
}

func TestCreateIdempotencyCallerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		n.gate = make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
		go func() { first <- keyedCreate(ctx, s, "/sandboxes", "key", `{}`) }()
		synctest.Wait()
		go func() { second <- keyedCreate(t.Context(), s, "/v2/sandboxes", "key", `{}`) }()
		synctest.Wait()
		cancel()
		<-first
		synctest.Wait()
		if n.canceled.Load() != 0 || len(second) != 0 {
			t.Fatal("first disconnect canceled shared work")
		}
		close(n.gate)
		created := <-second
		requireKeyedCreate(t, created)
		replay := keyedCreate(t.Context(), s, "/sandboxes", "key", `{}`)
		requireKeyedCreate(t, replay)
		if n.calls.Load() != 1 || replay.Body.String() != created.Body.String() {
			t.Fatal("surviving caller's create was not replayed")
		}
	})
}

func TestCreateIdempotencyLastWaiterCancelsAfterCreate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		finish := make(chan struct{})
		s.handler = s.writeAPI(s.withCreateIdempotency(func(w http.ResponseWriter, r *http.Request) {
			s.create(w, r)
			<-finish // The sandbox is live, but the worker has not published its result.
		}))
		done := make(chan *httptest.ResponseRecorder, 1)
		cancelWaiter := func(body string) {
			t.Helper()
			ctx, cancel := context.WithCancel(t.Context())
			go func() { done <- keyedCreate(ctx, s, "/sandboxes", "key", body) }()
			synctest.Wait()
			cancel()
			if w := <-done; w.Body.Len() != 0 {
				t.Fatalf("canceled waiter received a response: %d", w.Code)
			}
		}
		cancelWaiter(`{}`)
		cancelWaiter(`{ }`) // A retry can disconnect while waiting for the original outcome.
		go func() { done <- keyedCreate(t.Context(), s, "/sandboxes", "key", `{}`) }()
		synctest.Wait()
		if n.calls.Load() != 1 || len(done) != 0 {
			t.Fatalf("before completion: creates=%d replies=%d", n.calls.Load(), len(done))
		}
		close(finish)
		created := <-done
		id := requireKeyedCreate(t, created)
		if _, err := n.Instance(t.Context(), id); err != nil {
			t.Fatalf("retry did not receive the live sandbox: %v", err)
		}
		replay := keyedCreate(t.Context(), s, "/sandboxes", "key", `{}`)
		requireKeyedCreate(t, replay)
		if n.calls.Load() != 1 || replay.Body.String() != created.Body.String() {
			t.Fatalf("expected exact replay of one create, got %d creates", n.calls.Load())
		}
	})
}

func TestCreateIdempotencyAbandonedOrShutdown(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s, n := keyedCreateServer(t)
			n.gate = make(chan struct{})
			ctx, cancel := context.WithCancel(t.Context())
			if shutdown {
				s.wakeBaseCtx, ctx = ctx, t.Context()
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- keyedCreate(ctx, s, "/sandboxes", "key", `{}`) }()
			synctest.Wait()
			cancel()
			w := <-done
			synctest.Wait()
			if n.canceled.Load() != 1 || shutdown && w.Code != 503 {
				t.Fatalf("shutdown=%v cancellations=%d status=%d", shutdown, n.canceled.Load(), w.Code)
			}
			if !shutdown {
				close(n.gate)
				requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "key", `{ }`))
			}
		})
	}
}

func TestCreateIdempotencyInFlightCapacityAndFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		s.idempotency.maxEntries = 1
		n.gate = make(chan struct{})
		n.full.Store(true)
		done := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { done <- keyedCreate(t.Context(), s, "/sandboxes", "busy", `{}`) }()
		}
		synctest.Wait()
		w := keyedCreate(t.Context(), s, "/sandboxes", "other", `{}`)
		if w.Code != 503 || n.calls.Load() != 1 {
			t.Fatalf("active key evicted: status=%d creates=%d", w.Code, n.calls.Load())
		}
		close(n.gate)
		a, b := <-done, <-done
		if a.Code != 503 || b.Code != 503 || a.Body.String() != b.Body.String() {
			t.Fatalf("node refusal not shared: %d %s; %d %s", a.Code, a.Body, b.Code, b.Body)
		}
		requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "busy", `{}`))
	})
}

func TestCreateIdempotencyTTLAndFailures(t *testing.T) {
	s, n := keyedCreateServer(t)
	now := time.Unix(1700000000, 0)
	s.idempotency.now = func() time.Time { return now }
	post := func(body string) *httptest.ResponseRecorder {
		return keyedCreate(t.Context(), s, "/sandboxes", "k", body)
	}
	if w := post(`{"unknown":1}`); w.Code != 400 {
		t.Fatalf("unknown create field: %d", w.Code)
	}
	first := requireKeyedCreate(t, post(`{}`))
	now = now.Add(10*time.Minute - time.Nanosecond)
	if replay := requireKeyedCreate(t, post(`{}`)); replay != first {
		t.Fatal("cached create expired early")
	}
	now = now.Add(2 * time.Nanosecond)
	if next := requireKeyedCreate(t, post(`{}`)); next == first || n.calls.Load() != 2 {
		t.Fatal("replay extended the creation TTL")
	}
}

func TestCreateIdempotencyCapacity(t *testing.T) {
	s, _ := keyedCreateServer(t)
	s.idempotency.maxEntries = 2
	create := func(key string) string {
		t.Helper()
		return requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", key, `{}`))
	}
	a, b := create("a"), create("b")
	if create("a") != a {
		t.Fatal("replay at capacity evicted its own key")
	}
	create("c")
	if create("b") != b || create("a") == a {
		t.Fatal("capacity did not evict the oldest completed create")
	}
}
