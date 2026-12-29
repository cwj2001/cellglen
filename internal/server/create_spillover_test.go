package server

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestCreateSpilloverDisposition(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"node_capacity", 201}, {"node_draining", 201}, {"policy_version_conflict", 201},
		{"template_unavailable", 201}, {"template_manifest_mismatch", 201}, {"closed", 201},
		{"invalid_request", 503}, {"egress_not_permitted", 400}, {"egress_restore_incompatible", 400},
		{"storage_binding_missing", 503}, {"suspension_unsupported", 503}, {"volumes_unavailable", 503},
		{"execution_failed", 503}, {"future_code", 503},
	} {
		t.Run(tc.code, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 2)
			nodes[0].service = selectionRejectedCreate{err: &nodeagent.Error{Code: tc.code, Cleaned: true}}
			alternate := &keyedCreateNode{e2bCompatMockService: &e2bCompatMockService{owner: nodes[1].info.Owner, instances: make(map[string]core.Instance)}}
			nodes[1].service = alternate
			srv := controlPlaneHTTP(t, d, Config{})
			res, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", `{}`)
			if res.StatusCode != tc.status || (alternate.calls.Load() == 1) != (tc.status == 201) {
				t.Fatalf("status=%d alternate calls=%d: %s", res.StatusCode, alternate.calls.Load(), body)
			}
		})
	}
}

func TestCreateSpilloverNeverReplaysUncertainWork(t *testing.T) {
	for _, err := range []error{
		context.DeadlineExceeded, &nodeagent.Error{Code: "transport_uncertain", Pending: true, Started: true},
		&nodeagent.Error{Code: "node_capacity", Cleaned: true, Pending: true},
		&nodeagent.Error{Code: "node_capacity", Cleaned: true, Started: true},
		&nodeagent.Error{Code: "node_capacity"},
	} {
		d, nodes := capacityTestRouter(t, 2)
		nodes[0].service = selectionRejectedCreate{err: err}
		nodes[1].service = &e2bCompatMockService{owner: nodes[1].info.Owner, instances: make(map[string]core.Instance)}
		res, body := doE2BReq(t, controlPlaneHTTP(t, d, Config{}), "test-key", "POST", "/sandboxes", `{}`)
		if res.StatusCode != 502 || res.Header.Get("Retry-After") != "" {
			t.Fatalf("%v: status=%d body=%s", err, res.StatusCode, body)
		}
	}
	remote := &executionNode{config: core.NodeConfig{Address: "https://worker"}}
	if remote.isSpilloverRefusal(&nodeagent.Error{Code: "node_capacity", Cleaned: true}) {
		t.Fatal("trusted a remote refusal without authenticated disposition")
	}
}

func TestCreateSpilloverBudgetAndRetryAfter(t *testing.T) {
	d, nodes := capacityTestRouter(t, 6)
	authority := &orphanReclaimMock{createErr: &nodeagent.Error{Code: "node_capacity", Cleaned: true}}
	for _, n := range nodes {
		n.service = authority
	}
	srv := controlPlaneHTTP(t, d, Config{})
	for primary := 1; primary <= 100; primary++ {
		res, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", `{}`)
		if res.StatusCode != 503 || res.Header.Get("Retry-After") != "1" {
			t.Fatalf("status=%d headers=%v body=%s", res.StatusCode, res.Header, body)
		}
		authority.mu.Lock()
		calls := len(authority.createdIDs)
		authority.mu.Unlock()
		if want := primary + min(primary, max(4, primary*15/100)); calls != want {
			t.Fatalf("%d primaries sent %d creates, want %d", primary, calls, want)
		}
	}
	var budget RetryBudget
	for range 1000 {
		budget.Deposit()
	}
	var wg sync.WaitGroup
	var retries atomic.Int32
	for range 100 {
		wg.Go(func() {
			if budget.TryRetry() {
				retries.Add(1)
			}
		})
	}
	wg.Wait()
	if retries.Load() != 32 {
		t.Fatalf("concurrent retries spent %d credits", retries.Load())
	}
}

func TestCapacityP2CFullEligiblePool(t *testing.T) {
	d, nodes := capacityTestRouter(t, 12)
	d.p2cDraw = rand.New(rand.NewPCG(1, 2)).IntN
	labels := make(labelScores)
	for i, n := range nodes {
		if i != 0 {
			labels[n] = 1
		}
		capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
			*info.Placement.Capacity.Values.AvailableCPUMilli = int64(7000 - 100*i)
		})
	}
	nodes[1].draining = true
	nodes[2].cooldownUntil = time.Now().Add(time.Minute)
	capacityObserve(t, d, nodes[3], func(info *nodeagent.NodeInfo) { *info.Placement.Capacity.Values.AvailableMemoryBytes = 0 })
	var sampled [12]int
	for range 4000 {
		r := capacityRequest{templateID: "test", labels: labels, storage: placementStorage{Mode: "none"}, p2c: true}
		chosen, complete, err := d.capacityCandidate(t.Context(), &r)
		if err != nil {
			t.Fatal(err)
		}
		complete()
		a, b := r.nodes[0].placementOrdinal, r.nodes[1].placementOrdinal
		if a == b || min(a, b) < 4 || chosen != nodes[min(a, b)] {
			t.Fatalf("invalid pair (%d,%d) or ignored pressure: %s", a, b, chosen.config.ID)
		}
		sampled[a]++
		sampled[b]++
	}
	for _, count := range sampled[4:] {
		if count < 850 || count > 1150 {
			t.Fatalf("draws did not span the eligible pool uniformly: %v", sampled)
		}
	}
}

func TestPlacementHintOrderingAndCooldown(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	n := nodes[0]
	before := time.Now()
	d.coolDown(n, nil)
	if n.cooldownUntil.Before(before.Add(250*time.Millisecond)) || n.cooldownUntil.After(time.Now().Add(500*time.Millisecond)) {
		t.Fatalf("cooldown deadline %v", n.cooldownUntil)
	}
	h := nodeagent.PlacementCapacityHint{ResourceEpoch: n.placement.epoch, ResourceSequence: 3, PolicyVersion: 1}
	d.acceptPlacementHint(n, &h, time.Millisecond)
	r := capacityRequest{templateID: "test", storage: placementStorage{Mode: "none"}}
	h.CreateGateOpen, h.AvailableSlots, h.AvailableCPUMilli, h.AvailableMemoryBytes = true, 1, 1000, 128<<20
	for _, invalid := range []func(*nodeagent.PlacementCapacityHint){
		func(h *nodeagent.PlacementCapacityHint) { h.ResourceSequence = 2 },
		func(h *nodeagent.PlacementCapacityHint) { h.ResourceSequence = 3 },
		func(h *nodeagent.PlacementCapacityHint) { h.ResourceEpoch = strings.Repeat("b", 32) },
		func(h *nodeagent.PlacementCapacityHint) { h.PolicyVersion++ },
		func(h *nodeagent.PlacementCapacityHint) { h.AvailableSlots = -1 },
	} {
		bad := h
		bad.ResourceSequence++
		invalid(&bad)
		d.acceptPlacementHint(n, &bad, time.Millisecond)
		if _, ok := d.capacityDemand(n, &r, time.Now()); ok || n.cooldownUntil.IsZero() {
			t.Fatal("stale or invalid hint reopened admission")
		}
	}
	h.ResourceSequence++
	n.outstanding = 1
	d.acceptPlacementHint(n, &h, time.Millisecond)
	if _, ok := d.capacityDemand(n, &r, time.Now()); !ok || !n.cooldownUntil.IsZero() || n.outstanding != 1 {
		t.Fatal("fresh hint failed to reopen or was double charged")
	}
	d.coolDown(n, nil)
	capacityObserve(t, d, n, nil)
	if !n.cooldownUntil.IsZero() {
		t.Fatal("new full observation did not clear cooldown")
	}
}

func TestCommandPlacementFeedbackReopensFreedSlot(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	d := f.app.router
	n := d.nodes()[0]
	info, err := n.service.Info(t.Context())
	if err != nil || !d.refreshAdmission(n, info) {
		t.Fatalf("initial observation: %v", err)
	}
	var id string
	for range n.config.MaxInstances {
		id = f.request(f.public, "POST", "/sandboxes", `{}`, nil, 201)["sandboxID"].(string)
	}
	r := capacityRequest{templateID: "base", storage: placementStorage{Mode: "none"}}
	if _, ok := d.capacityDemand(n, &r, time.Now()); ok {
		t.Fatal("command response left a full node selectable")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	if _, ok := d.capacityDemand(n, &r, time.Now()); !ok {
		t.Fatal("remove did not restore available capacity without an Info probe")
	}
}

func TestPostgresCreateLimitAndReplay(t *testing.T) {
	started, gate := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	defer release()
	var calls atomic.Int32
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "create", func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 2 {
				close(started)
				<-gate
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 3, func(cfg *Config) {
		cfg.MaxConcurrentCreates = 1
		cfg.WriteGuard = &WriteGuardConfig{Mode: "aimd"}
	})
	post := func(key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/sandboxes", strings.NewReader(`{"envVars":{"PRIVATE":"retained"}}`))
		r.Header.Set("X-API-KEY", f.key)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		f.app.ServeHTTP(w, r)
		return w.ResponseRecorder
	}
	first := requireKeyedCreate(t, post("completed"))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post("busy") }()
	select {
	case <-started:
	case w := <-done:
		t.Fatalf("second create did not reach node: %d %s", w.Code, w.Body)
	}
	if replay := requireKeyedCreate(t, post("completed")); replay != first {
		t.Fatal("replay did not return the original sandbox")
	}
	for _, key := range []string{"new", ""} {
		if w := post(key); w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "too many in-flight creation requests") {
			t.Fatalf("key %q: %d %v %s", key, w.Code, w.Header(), w.Body)
		}
	}
	release()
	requireKeyedCreate(t, <-done)
	requireKeyedCreate(t, post("new"))
}

func TestCreateLimitPreservesStaticWriteRate(t *testing.T) {
	s, _ := keyedCreateServer(t)
	s.cfg.MaxConcurrentCreates = 1
	s.cfg.WriteGuard = &WriteGuardConfig{WritesPerSecond: 1, Burst: 1, Now: func() time.Time { return time.Unix(1, 0) }}
	s.writeGuard = staticAdmission{newTestWriteGuard(t, *s.cfg.WriteGuard)}
	srv := httptest.NewServer(s.routes())
	defer srv.Close()
	if resp, body := doE2BReq(t, srv, "test-key", "POST", "/sandboxes", `{}`); resp.StatusCode != 201 {
		t.Fatalf("first create: %d %s", resp.StatusCode, body)
	}
	resp, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", `{}`)
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "1" || !strings.Contains(string(body), `"reason":"rate"`) {
		t.Fatalf("burst exhausted: %d %v %s", resp.StatusCode, resp.Header, body)
	}
}

func TestCreateAdmissionSeparateFromAIMD(t *testing.T) {
	for _, limit := range []int{0, 2} {
		synctest.Test(t, func(t *testing.T) {
			s, node := keyedCreateServer(t)
			s.cfg.WriteGuard = &WriteGuardConfig{Mode: "aimd", InitialLimit: 16}
			s.cfg.MaxConcurrentCreates = limit
			var err error
			s.writeGuard, err = newControllerWriteGuard(*s.cfg.WriteGuard)
			if err != nil {
				t.Fatal(err)
			}
			s.router.eligible[0].config.MaxInstances = 20
			s.handler = s.routes()
			node.gate = make(chan struct{})
			if limit == 0 {
				limit = 20
			}
			create := func() *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", "/sandboxes", strings.NewReader(`{}`))
				r.Header.Set("X-API-KEY", "test-key")
				w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
				s.ServeHTTP(w, r)
				return w.ResponseRecorder
			}
			results := make(chan int, limit)
			for range limit {
				go func() { results <- create().Code }()
			}
			synctest.Wait()
			if int(node.calls.Load()) != limit || s.writeGuard.Snapshot().InFlight != 0 {
				t.Fatalf("DB-free creates admitted=%d guard=%+v", node.calls.Load(), s.writeGuard.Snapshot())
			}
			if w := create(); w.Code != 503 || w.Header().Get("Retry-After") != "1" {
				t.Fatalf("create limit: %d %v", w.Code, w.Header())
			}
			close(node.gate)
			for range limit {
				if status := <-results; status != 201 {
					t.Fatalf("admitted create: %d", status)
				}
			}
			node.full.Store(true)
			if w := keyedCreate(t.Context(), s, "/sandboxes", "full", `{}`); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
				t.Fatalf("keyed capacity rejection: %d %v", w.Code, w.Header())
			}
		})
	}
}
