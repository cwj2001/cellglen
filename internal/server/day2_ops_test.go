package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

const day2TestKey = "operator-test-key"

// The recorder supports the management input deadline API without a socket.
type day2Recorder struct{ *httptest.ResponseRecorder }

func (day2Recorder) SetReadDeadline(time.Time) error { return nil }

func day2Request(mux http.Handler, method, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("X-API-KEY", key)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(day2Recorder{w}, r)
	return w
}

func day2Post(mux http.Handler, nodeID, body string) *httptest.ResponseRecorder {
	return day2Request(mux, http.MethodPost, "/v2/nodes/"+nodeID+"/drain", body, day2TestKey)
}

func day2Result(t *testing.T, w *httptest.ResponseRecorder, code int) day2DrainResult {
	t.Helper()
	var result day2DrainResult
	if w.Code != code || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatalf("drain response status=%d, body=%s; want %d JSON", w.Code, w.Body, code)
	}
	return result
}

func day2Mount(t *testing.T, cfg Day2OpsConfig) http.Handler {
	t.Helper()
	h, err := NewDay2OpsHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 1}, apiKeyHash: sha256.Sum256([]byte(day2TestKey))}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, s.api, s.writeAPI)
	return mux
}

type day2TestCluster struct {
	mu      sync.Mutex
	nodes   map[string]Day2DrainState
	cordons int
}

func (c *day2TestCluster) snapshot(id string) (Day2DrainState, error) {
	state, ok := c.nodes[id]
	if !ok {
		return Day2DrainState{}, nodeagent.ErrNotFound
	}
	state.TotalNodes = len(c.nodes)
	for _, n := range c.nodes {
		if n.Draining || n.NodeUnavailable {
			state.UnavailableNodes++
		}
	}
	return state, nil
}

func (c *day2TestCluster) lookup(_ context.Context, id string) (Day2DrainState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot(id)
}

func (c *day2TestCluster) begin(_ context.Context, id string, admit func(Day2DrainState) error) (bool, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state, err := c.snapshot(id)
	if err != nil {
		return false, 0, err
	}
	if err := admit(state); err != nil || state.Draining {
		return false, 1, err
	}
	state = c.nodes[id]
	state.Draining = true
	c.nodes[id] = state
	c.cordons++
	return true, 1, nil
}

func (c *day2TestCluster) config(t *testing.T, sandboxes []DrainSandbox, backend drainTestBackend) Day2OpsConfig {
	t.Helper()
	if backend == nil {
		backend = func(context.Context, string, string, DrainAction) error {
			t.Error("unexpected sandbox eviction")
			return nil
		}
	}
	return Day2OpsConfig{
		Events: observability.NewClusterEventLog(16), Evictor: newTestDrainEvictor(t, NodeDrainEvictorConfig{Backend: backend, MaxConcurrent: 1}),
		LookupNode: c.lookup, BeginDrain: c.begin,
		ListSandboxes: func(context.Context, string) ([]DrainSandbox, error) { return sandboxes, nil },
	}
}

func TestDay2DrainSuccessAndEvents(t *testing.T) {
	c := day2TestCluster{nodes: map[string]Day2DrainState{"node-a": {}, "node-b": {}}}
	actions := map[string]DrainAction{}
	cfg := c.config(t, []DrainSandbox{{SandboxID: "pause", Pausable: true}, {SandboxID: "plain"},
		{SandboxID: "pause"}, {SandboxID: "gone", State: "remote-hibernated"}},
		func(ctx context.Context, nodeID, sandboxID string, action DrainAction) error {
			state, _ := c.lookup(ctx, nodeID)
			if nodeID != "node-a" || !state.Draining {
				t.Errorf("eviction before cordon: node=%s state=%+v", nodeID, state)
			}
			actions[sandboxID] = action
			return nil
		})
	list := cfg.ListSandboxes
	cfg.ListSandboxes = func(ctx context.Context, id string) ([]DrainSandbox, error) {
		if len(actions) == 0 {
			return list(ctx, id)
		}
		return []DrainSandbox{{SandboxID: "pause", State: "remote-hibernated"}}, nil
	}
	w := day2Post(day2Mount(t, cfg), "node-a", `{"maxUnavailable":1,"maxUnavailablePercent":50}`)
	want := day2DrainResult{NodeID: "node-a", Status: "completed", Hibernated: 1, Terminated: 1, Skipped: 1,
		Progress: day2DrainProgress{Processed: 3, Evicted: 2}}
	if got := day2Result(t, w, http.StatusOK); got != want {
		t.Fatalf("result=%+v; want %+v", got, want)
	}
	if c.cordons != 1 || !reflect.DeepEqual(actions, map[string]DrainAction{"pause": DrainActionHibernateRemote, "plain": DrainActionTerminate}) {
		t.Fatalf("cordons=%d actions=%v", c.cordons, actions)
	}
	events := cfg.Events.List(0, 0, "node-a")
	if len(events) != 6 || events[0].Kind != observability.EventNodeCordoned || events[1].Kind != observability.EventNodeDrainStarted ||
		events[5].Kind != observability.EventNodeDrainCompleted || events[5].Reason != "completed" {
		t.Fatalf("drain events=%+v", events)
	}
	kinds := map[string]string{}
	for _, event := range events[2:5] {
		kinds[event.SandboxID] = event.Kind
	}
	if !reflect.DeepEqual(kinds, map[string]string{"pause": observability.EventSandboxRemoteHibernated,
		"plain": string(observability.EventSandboxTerminated), "gone": "sandbox.drain.skipped"}) {
		t.Fatalf("sandbox event types=%v", kinds)
	}
}

func TestDay2DrainFinalInventory(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		c := day2TestCluster{nodes: map[string]Day2DrainState{"a": {}, "b": {}}}
		evicted := false
		cfg := c.config(t, nil, func(context.Context, string, string, DrainAction) error {
			evicted = true
			return nil
		})
		cfg.ListSandboxes = func(context.Context, string) ([]DrainSandbox, error) {
			if !evicted {
				return []DrainSandbox{{SandboxID: "old", State: "running"}}, nil
			}
			if unavailable {
				return nil, errors.New("inventory lost")
			}
			return []DrainSandbox{{SandboxID: "starting", State: "starting", Skip: true},
				{SandboxID: "admitted", State: "running"}, {SandboxID: "saved", State: "remote-hibernated"}}, nil
		}
		got := day2Result(t, day2Post(day2Mount(t, cfg), "a", `{"maxUnavailable":1}`), 200)
		if got.Status != "partial" || got.Terminated != 1 || !unavailable && got.Remaining != 2 || unavailable && got.Message == "" {
			t.Fatalf("final inventory unavailable=%v: %+v", unavailable, got)
		}
	}
}

func TestDay2DrainDryRunDoesNotMutate(t *testing.T) {
	c := day2TestCluster{nodes: map[string]Day2DrainState{"node-a": {}, "node-b": {}}}
	cfg := c.config(t, []DrainSandbox{{SandboxID: "pause", Pausable: true}, {SandboxID: "plain"},
		{SandboxID: "held", Skip: true}, {SandboxID: "stopped", State: "stopped"}, {SandboxID: "plain", Pausable: true}}, nil)
	cfg.BeginDrain = func(context.Context, string, func(Day2DrainState) error) (bool, uint64, error) {
		t.Fatal("dry run attempted drain admission")
		return false, 0, nil
	}
	w := day2Post(day2Mount(t, cfg), "node-a", `{"dryRun":true,"maxUnavailable":1,"gracePeriodSeconds":9223372036}`)
	want := day2DrainResult{NodeID: "node-a", DryRun: true, Status: "planned", Hibernated: 1, Terminated: 1, Skipped: 2, Remaining: 1,
		Progress: day2DrainProgress{Processed: 4, Evicted: 2}}
	if got := day2Result(t, w, http.StatusOK); got != want {
		t.Fatalf("result=%+v; want %+v", got, want)
	}
	if cfg.Events.Len() != 0 || c.cordons != 0 {
		t.Fatalf("dry run mutated events or node: events=%d cordons=%d", cfg.Events.Len(), c.cordons)
	}
}

func TestDay2DrainValidationAndGuards(t *testing.T) {
	c := day2TestCluster{nodes: map[string]Day2DrainState{"node-a": {}, "node-b": {}}}
	cfg := c.config(t, nil, nil)
	for _, body := range []string{
		``, `null`, `[]`, `{"secret":"never-echo"}`, `{} {}`, `{"DryRun":true}`, `{"dryRun":null}`, `{"dryRun":"yes"}`,
		`{"dryRun":true,"dryRun":false}`, `{"maxUnavailable":-1}`, `{"maxUnavailable":1.0}`, `{"maxUnavailable":9223372036854775808}`,
		`{"maxUnavailablePercent":-1}`, `{"maxUnavailablePercent":101}`, `{"gracePeriodSeconds":-1}`, `{"gracePeriodSeconds":9223372037}`,
		`{"gracePeriodSeconds":9223372036854775808}`, `{}` + strings.Repeat(" ", 4<<10),
	} {
		w := day2Post(day2Mount(t, cfg), "node-a", body)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "never-echo") {
			t.Fatalf("invalid body of %d bytes: status=%d body=%s", len(body), w.Code, w.Body)
		}
	}
	mux := day2Mount(t, cfg)
	for _, tc := range []struct {
		method, path, key string
		code              int
	}{
		{http.MethodPost, "/v2/nodes/node-a/drain", "not-authorized", http.StatusUnauthorized},
		{http.MethodGet, "/v2/cluster/events", "not-authorized", http.StatusUnauthorized},
		{http.MethodPost, "/v2/nodes/bad%2Fnode/drain", day2TestKey, http.StatusBadRequest},
		{http.MethodGet, "/v2/nodes/node-a/drain", day2TestKey, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v2/cluster/events", day2TestKey, http.StatusMethodNotAllowed},
	} {
		w := day2Request(mux, tc.method, tc.path, `{"maxUnavailable":1}`, tc.key)
		if w.Code != tc.code || strings.Contains(w.Body.String(), tc.key) {
			t.Errorf("%s %s: status=%d body=%s", tc.method, tc.path, w.Code, w.Body)
		}
	}
	guarded := http.NewServeMux()
	h, err := NewDay2OpsHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &sandboxGateway{apiKeyHash: sha256.Sum256([]byte(day2TestKey))}
	h.RegisterRoutes(guarded, s.api, func(http.HandlerFunc) http.HandlerFunc {
		return s.api(func(w http.ResponseWriter, _ *http.Request) {
			reject(w, http.StatusServiceUnavailable, "writes disabled")
		})
	})
	if w := day2Post(guarded, "node-a", `{"maxUnavailable":1}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("write guard bypassed: %d %s", w.Code, w.Body)
	}
	if w := day2Request(guarded, http.MethodGet, "/v2/cluster/events", "", day2TestKey); w.Code != http.StatusOK {
		t.Fatalf("write guard applied to read: %d %s", w.Code, w.Body)
	}
	if c.cordons != 0 || cfg.Events.Len() != 0 {
		t.Fatalf("invalid requests mutated state: cordons=%d events=%d", c.cordons, cfg.Events.Len())
	}
}

func TestDay2DrainBudget(t *testing.T) {
	for _, tc := range []struct {
		name          string
		nodes         map[string]Day2DrainState
		body          string
		code, cordons int
	}{
		{"zero budget", map[string]Day2DrainState{"a": {}, "b": {}}, `{}`, 409, 0},
		{"last healthy", map[string]Day2DrainState{"a": {}, "b": {NodeUnavailable: true}}, `{"maxUnavailable":99,"maxUnavailablePercent":100}`, 409, 0},
		{"percentage stricter", map[string]Day2DrainState{"a": {}, "b": {Draining: true}, "c": {}, "d": {}}, `{"maxUnavailable":4,"maxUnavailablePercent":25}`, 409, 0},
		{"count stricter", map[string]Day2DrainState{"a": {}, "b": {Draining: true}, "c": {}, "d": {}}, `{"maxUnavailable":1,"maxUnavailablePercent":100}`, 409, 0},
		{"dry run still checks budget", map[string]Day2DrainState{"a": {}, "b": {}}, `{"maxUnavailablePercent":49,"dryRun":true}`, 409, 0},
		{"already cordoned not double counted", map[string]Day2DrainState{"a": {Draining: true}, "b": {}}, `{"maxUnavailable":1}`, 200, 0},
		{"already unavailable not double counted", map[string]Day2DrainState{"a": {NodeUnavailable: true}, "b": {}}, `{"maxUnavailable":1}`, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := day2TestCluster{nodes: tc.nodes}
			cfg := c.config(t, nil, nil)
			w := day2Post(day2Mount(t, cfg), "a", tc.body)
			if w.Code != tc.code || c.cordons != tc.cordons || (w.Code == 409 && cfg.Events.Len() != 0) {
				t.Fatalf("status=%d cordons=%d events=%d body=%s", w.Code, c.cordons, cfg.Events.Len(), w.Body)
			}
		})
	}
}

func TestDay2DrainConcurrentAdmission(t *testing.T) {
	c := day2TestCluster{nodes: map[string]Day2DrainState{"a": {}, "b": {}, "c": {}}}
	entered, unblock := make(chan struct{}), make(chan struct{})
	cfg := c.config(t, nil, func(_ context.Context, id, _ string, _ DrainAction) error {
		if id != "a" {
			t.Errorf("second drain reached backend for %q", id)
			return nil
		}
		// A duplicate reaching this point should produce a useful failure,
		// rather than closing entered twice or blocking the test.
		select {
		case <-entered:
			t.Error("same node reached backend twice")
		default:
			close(entered)
			<-unblock
		}
		return nil
	})
	cfg.ListSandboxes = func(context.Context, string) ([]DrainSandbox, error) {
		select {
		case <-unblock:
			return nil, nil
		default:
			return []DrainSandbox{{SandboxID: "sb-a"}}, nil
		}
	}
	mux := day2Mount(t, cfg)
	first := make(chan *httptest.ResponseRecorder, 1)
	const body = `{"maxUnavailable":1}`
	go func() { first <- day2Post(mux, "a", body) }()
	select {
	case <-entered:
	case w := <-first:
		t.Fatalf("first drain failed before eviction: %d %s", w.Code, w.Body)
	}
	same, other := day2Post(mux, "a", body), day2Post(mux, "b", body)
	close(unblock)
	if got := day2Result(t, <-first, http.StatusOK); got.Status != "completed" {
		t.Fatalf("first drain: %+v", got)
	}
	if same.Code != http.StatusConflict || !strings.Contains(same.Body.String(), "already in progress") ||
		other.Code != http.StatusConflict || !strings.Contains(other.Body.String(), "disruption budget") || c.cordons != 1 {
		t.Fatalf("same: %d %s; other: %d %s; cordons=%d", same.Code, same.Body, other.Code, other.Body, c.cordons)
	}
}

func TestDay2DrainPartialResumeAndSafeErrors(t *testing.T) {
	const secret = "postgres://admin:private@host/db"
	c := day2TestCluster{nodes: map[string]Day2DrainState{"a": {Draining: true}, "b": {}}}
	var attempts int
	list := []DrainSandbox{{SandboxID: "retry", Pausable: true}, {SandboxID: "disappeared"}}
	cfg := c.config(t, nil, func(_ context.Context, _, id string, _ DrainAction) error {
		if id == "disappeared" {
			list = list[:1]
			return ErrDrainSandboxGone
		}
		attempts++
		if attempts == 1 {
			return errors.New(secret)
		}
		list = nil
		return nil
	})
	cfg.ListSandboxes = func(context.Context, string) ([]DrainSandbox, error) { return list, nil }
	mux := day2Mount(t, cfg)
	const body = `{"maxUnavailable":1}`
	w := day2Post(mux, "a", body)
	if got := day2Result(t, w, http.StatusOK); got.Status != "partial" || got.Failed != 1 || got.Skipped != 1 || got.Remaining != 1 || strings.Contains(w.Body.String(), secret) {
		t.Fatalf("partial drain: %s", w.Body)
	}
	if got := day2Result(t, day2Post(mux, "a", body), http.StatusOK); got.Status != "completed" || got.Hibernated != 1 || got.Remaining != 0 || attempts != 2 || c.cordons != 0 {
		t.Fatalf("resume drain: %+v attempts=%d cordons=%d", got, attempts, c.cordons)
	}
	w = day2Request(mux, http.MethodGet, "/v2/cluster/events?node=a", "", day2TestKey)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), secret) || !strings.Contains(w.Body.String(), "sandbox.drain.failed") || !strings.Contains(w.Body.String(), "resumed") {
		t.Fatalf("unsafe or missing events: %d %s", w.Code, w.Body)
	}

	cfg.ListSandboxes = func(context.Context, string) ([]DrainSandbox, error) { return nil, errors.New(secret) }
	mux = day2Mount(t, cfg)
	w = day2Post(mux, "a", body)
	if got := day2Result(t, w, http.StatusServiceUnavailable); got.Status != "failed" || got.Message != "node sandboxes unavailable" || strings.Contains(w.Body.String(), secret) {
		t.Fatalf("inventory error: %s", w.Body)
	}
	for _, pathBody := range []string{body, `{"dryRun":true,"maxUnavailable":1}`} {
		if w := day2Post(mux, "missing", pathBody); w.Code != http.StatusNotFound {
			t.Fatalf("missing node: %d %s", w.Code, w.Body)
		}
	}
	cfg.LookupNode = func(context.Context, string) (Day2DrainState, error) { return Day2DrainState{}, errors.New(secret) }
	cfg.BeginDrain = func(context.Context, string, func(Day2DrainState) error) (bool, uint64, error) {
		return false, 0, errors.New(secret)
	}
	mux = day2Mount(t, cfg)
	for _, pathBody := range []string{body, `{"dryRun":true,"maxUnavailable":1}`} {
		w = day2Post(mux, "a", pathBody)
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("unsafe dependency rejection: %d %s", w.Code, w.Body)
		}
	}
}

func TestDay2DrainGracePeriodOverride(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var durations []time.Duration
		e := newTestDrainEvictor(t, NodeDrainEvictorConfig{
			GracePeriod: 11 * time.Second,
			Backend: drainTestBackend(func(ctx context.Context, _, _ string, _ DrainAction) error {
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Error("eviction context missing deadline")
				}
				durations = append(durations, time.Until(deadline))
				return nil
			}),
		})
		c := day2TestCluster{nodes: map[string]Day2DrainState{"a": {}, "b": {}}}
		cfg := c.config(t, []DrainSandbox{{SandboxID: "sb-a"}}, nil)
		cfg.Evictor = e
		mux := day2Mount(t, cfg)
		for _, body := range []string{`{"maxUnavailable":1,"gracePeriodSeconds":2}`, `{"maxUnavailable":1,"gracePeriodSeconds":0}`} {
			if got := day2Result(t, day2Post(mux, "a", body), http.StatusOK); got.Terminated != 1 {
				t.Fatalf("did not evict: %+v", got)
			}
		}
		if want := []time.Duration{2 * time.Second, 11 * time.Second}; !reflect.DeepEqual(durations, want) {
			t.Fatalf("eviction deadlines %v; want %v", durations, want)
		}
	})
}

func TestDay2ClusterEventPagination(t *testing.T) {
	c := day2TestCluster{}
	cfg := c.config(t, nil, nil)
	cfg.Events = observability.NewClusterEventLog(3)
	for _, id := range []string{"node-a", "node-a", "node-b", "node-a"} {
		cfg.Events.Append(observability.ClusterOpEvent{NodeID: id, Kind: observability.EventNodeRegistered})
	}
	mux := day2Mount(t, cfg)
	for _, tc := range []struct {
		query      string
		ids        []uint64
		next       uint64
		more, lost bool
	}{
		{"?node=node-a&limit=1", []uint64{2}, 2, true, true},
		{"?node=node-a&limit=1&after=2", []uint64{4}, 4, false, false},
		{"?limit=1000&after=2", []uint64{3, 4}, 4, false, false},
		{"?after=18446744073709551615", []uint64{}, ^uint64(0), false, false},
		{"?node=other&after=1", []uint64{}, 1, false, false},
	} {
		w := day2Request(mux, http.MethodGet, "/v2/cluster/events"+tc.query, "", day2TestKey)
		var page observability.ClusterEventPage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Events == nil {
			t.Fatalf("%s invalid event page: %d %s", tc.query, w.Code, w.Body)
		}
		ids := make([]uint64, 0, len(page.Events))
		for _, event := range page.Events {
			ids = append(ids, event.ID)
		}
		if !reflect.DeepEqual(ids, tc.ids) || page.NextSinceID != tc.next || page.HasMore != tc.more || page.Truncated != tc.lost {
			t.Errorf("%s unexpected event page: %s", tc.query, w.Body)
		}
	}
	for _, invalid := range []string{"limit=0", "limit=1001", "limit=", "limit=1&limit=2", "after=-1", "after=18446744073709551616",
		"after=1.5", "after=", "node=", "node=a%2Fb", "node=a&node=b", "node=%ZZ", "after=1;limit=2", "unknown=never-echo"} {
		w := day2Request(mux, http.MethodGet, "/v2/cluster/events?"+invalid, "", day2TestKey)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "never-echo") {
			t.Errorf("invalid query %q: %d %s", invalid, w.Code, w.Body)
		}
	}
}

func TestControllerActiveDrain(t *testing.T) {
	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var commandTrace atomic.Value
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if trace := r.Header.Get("traceparent"); strings.HasPrefix(trace, parent[:36]) {
				commandTrace.Store(trace)
			}
			next.ServeHTTP(w, r)
		})
	}, 2, 1, func(c *Config) {
		c.NodeLeaseSeconds = 300
		c.NodeLabels = map[string]map[string]string{"node-a": {"pool": "a"}}
	})
	peer := policyReconcilerPeer(t, f, 300)
	const drain, events = "/v2/nodes/node-a/drain", "/v2/cluster/events"
	const body = `{"maxUnavailable":1}`
	for path, method := range map[string]string{drain: "POST", events: "GET"} {
		f.request(f.public, method, path, "", map[string]string{"X-API-KEY": "wrong"}, 401)
	}
	f.request(f.public, "POST", "/v2/nodes/absent/drain", body, nil, 404)
	f.request(f.public, "POST", drain, `{}`, nil, 409)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"nodeSelector":{"matchLabels":{"pool":"a"}},"envVars":{"PRIVATE":"retained"}}`, nil, 201)
	initial := readDesiredNodePolicy(t, f)
	plan := f.request(f.public, "POST", drain, `{"maxUnavailable":1,"dryRun":true}`, map[string]string{"traceparent": parent}, 200)
	trace, _ := commandTrace.Load().(string)
	if plan["terminated"] != float64(1) || trace == "" || trace == parent || readDesiredNodePolicy(t, f) != initial {
		t.Fatalf("incorrect preview or missing child span: %v %q", plan, trace)
	}
	if page := f.request(f.public, "GET", events, "", nil, 200); len(page["events"].([]any)) != 0 {
		t.Fatal("preview emitted drain events")
	}
	result := f.request(f.public, "POST", drain, body, nil, 200)
	after := readDesiredNodePolicy(t, f)
	if result["status"] != "completed" || result["terminated"] != float64(1) || after.State != "draining" || after.Revision != initial.Revision+1 {
		t.Fatalf("drain did not commit and evict: %v %+v", result, after)
	}
	f.request(f.public, "GET", "/sandboxes/"+created["sandboxID"].(string), "", nil, 404)
	// The peer has not reconciled its cached directory since the decision.
	peer.request(peer.public, "POST", "/v2/nodes/node-b/drain", body, nil, 409)
	f.request(f.public, "POST", drain, body, nil, 200)
	page := f.request(f.public, "GET", events+"?node=node-a", "", nil, 200)
	if readDesiredNodePolicy(t, f) != after || page["events"].([]any)[0].(map[string]any)["kind"] != observability.EventNodeCordoned {
		t.Fatalf("resumed drain changed policy or lost events: %v", page)
	}
	f.request(f.public, "POST", "/v2/nodes/node-a/ready", `{}`, nil, 200)
	if ready := readDesiredNodePolicy(t, f); ready.State != "ready" || ready.Revision != after.Revision+1 {
		t.Fatalf("static ready policy: %+v", ready)
	}
}

func TestNodeHardwareAdminView(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) { c.NodeLeaseSeconds = 300 })
	f.heartbeats[0].Hardware = &core.NodeHardwareFingerprint{Architecture: "amd64", VCPUs: 8, CPUModel: "CPU 192.0.2.2", StateFilesystem: "xfs"}
	f.heartbeat(0)
	if hw := observerAdminNode(t, f).Hardware; hw == nil || hw.Architecture != "amd64" || hw.VCPUs != 8 || hw.StateFilesystem != "xfs" || hw.CPUModel != "" {
		t.Fatalf("admin hardware projection: %+v", hw)
	}
}

func TestDay2NodeHardwareObservations(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	s := &Server{sandboxGateway: &sandboxGateway{router: d}}
	h := n.heartbeat
	h.Hardware = &core.NodeHardwareFingerprint{Architecture: "amd64", VCPUs: 4, CPUModel: "Intel(R) Xeon @ 2.50GHz", KernelRelease: "6.8.0-test", StateFilesystem: "ext4"}
	want := *h.Hardware
	if err := d.observe(h); err != nil {
		t.Fatal(err)
	}
	h.Hardware.CPUModel = "mutated"
	view := s.nodeView(n)
	if view.Hardware == nil || *view.Hardware != want {
		t.Fatalf("heartbeat hardware: %+v", view.Hardware)
	}
	view.Hardware.KernelRelease = "mutated"
	if *n.heartbeat.Hardware != want {
		t.Fatal("node view aliases the stored heartbeat")
	}
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		info.Heartbeat.Hardware = &core.NodeHardwareFingerprint{Architecture: "arm64", VCPUs: 8,
			CPUModel: strings.Repeat("x", 129), KernelRelease: "6.8.0\nprivate", StateFilesystem: "/private"}
	})
	if got := s.nodeView(n).Hardware; got == nil || *got != (core.NodeHardwareFingerprint{Architecture: "arm64", VCPUs: 8}) {
		t.Fatalf("unsafe Info projection: %+v", got)
	}
	h.Hardware.Architecture = "bad\narch"
	if err := d.observe(h); err != nil || s.nodeView(n).Hardware != nil {
		t.Fatalf("unsafe heartbeat hardware retained or heartbeat rejected: %v", err)
	}
}

func TestDay2Traceparent(t *testing.T) {
	const header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	parent, err := observability.ParseTraceparent(header)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		headers []string
		inherit bool
	}{
		{"valid", []string{header}, true}, {"absent", nil, false},
		{"invalid", []string{"malformed"}, false}, {"repeated", []string{header, header}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var span observability.TraceContext
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ok bool
				span, ok = observability.TraceContextFromContext(r.Context())
				if !ok {
					t.Error("no server trace context")
				}
				out := httptest.NewRequestWithContext(r.Context(), http.MethodPost, "/v1/commands", nil)
				nodeagent.InjectTraceparent(out)
				if out.Header.Get("traceparent") != span.String() {
					t.Error("outbound node request lost the server span")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			r := httptest.NewRequest(http.MethodGet, "/v2/cluster/events", nil)
			for _, value := range tc.headers {
				r.Header.Add(observability.HeaderTraceparent, value)
			}
			w := httptest.NewRecorder()
			WrapTraceparent(next).ServeHTTP(w, r)
			wire, ok, err := observability.ExtractTraceparent(w.Header())
			if w.Code != http.StatusNoContent || !ok || err != nil || wire.String() != span.String() {
				t.Fatalf("trace header=%+v context=%+v status=%d error=%v", wire, span, w.Code, err)
			}
			if tc.inherit {
				if span.TraceID != parent.TraceID || span.ParentID != parent.SpanID || span.SpanID == parent.SpanID || !span.IsSampled() {
					t.Fatalf("invalid child span: %+v", span)
				}
			} else if span.TraceID == parent.TraceID || span.ParentID.IsValid() || span.IsSampled() {
				t.Fatalf("invalid fresh span: %+v", span)
			}
		})
	}
}
