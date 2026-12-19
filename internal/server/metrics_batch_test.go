package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestBatchSandboxMetricsParse(t *testing.T) {
	for _, query := range []url.Values{
		nil, {"other": {"a"}}, {"sandbox_ids": nil}, {"sandbox_ids": {""}}, {"sandbox_ids": {"a", ""}},
		{"sandbox_ids": {",a"}}, {"sandbox_ids": {"a,,b"}}, {"sandbox_ids": {"a,"}}, {"sandbox_ids": {"a, \t,b"}},
		{"sandbox_ids": {"a b"}}, {"sandbox_ids": {"a/b"}}, {"sandbox_ids": {"-bad"}}, {"sandbox_ids": {strings.Repeat("a", 65)}},
		{"sandbox_ids": {strings.Repeat("dup,", 100) + "dup"}}, {"sandbox_ids": slices.Repeat([]string{"dup"}, 101)},
	} {
		if ids, err := ParseBatchMetricsSandboxIDs(query); err == nil || ids != nil {
			t.Errorf("accepted %v: %v", query, ids)
		}
	}
	query, err := url.ParseQuery("sandbox_ids=b,a,b&sandbox_ids=c.d,a&sandbox_ids=D_1-2")
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := ParseBatchMetricsSandboxIDs(query); err != nil || !slices.Equal(ids, []string{"b", "a", "c.d", "D_1-2"}) {
		t.Fatalf("mixed parameters: %v, %v", ids, err)
	}
	var hundred []string
	for i := range 100 {
		hundred = append(hundred, fmt.Sprintf("sandbox-%d", i))
	}
	query = url.Values{"sandbox_ids": {strings.Join(hundred[:50], ","), strings.Join(hundred[50:], ",")}}
	if ids, err := ParseBatchMetricsSandboxIDs(query); err != nil || !slices.Equal(ids, hundred) {
		t.Fatalf("100 IDs: %v, %v", ids, err)
	}
	query.Add("sandbox_ids", "extra")
	if _, err := ParseBatchMetricsSandboxIDs(query); err == nil {
		t.Fatal("accepted 101 IDs across query parameters")
	}
}

// The router uses real execution tags. Only the owner RPC and its envd
// transport are substituted, so deadlines cover the same path as real calls.
type batchMetricsTestNode struct {
	nodeagent.Service
	tag       string
	states    map[string]string
	onLookup  func(context.Context, string) error
	onRequest func(*http.Request) (*http.Response, error)
}

func installBatchMetricsNode(t *testing.T, router *executionRouter, name string) *batchMetricsTestNode {
	t.Helper()
	owner := core.ExecutionOwner{NodeID: name, Incarnation: "inc-" + name, Generation: 1}
	tag := core.ExecutionRouteTag(name, owner.Incarnation, "batch-metrics")
	service := &batchMetricsTestNode{tag: tag, states: make(map[string]string)}
	if err := router.install(&executionNode{
		config: core.NodeConfig{ID: name}, info: nodeagent.NodeInfo{Owner: owner, RouteTag: tag}, service: service,
	}); err != nil {
		t.Fatal(err)
	}
	return service
}

func (n *batchMetricsTestNode) add(t *testing.T, state string) string {
	t.Helper()
	id, err := core.ExecutionIDForOperation(n.tag, false, strconv.Itoa(len(n.states)))
	if err != nil {
		t.Fatal(err)
	}
	n.states[id] = state
	return id
}

func (n *batchMetricsTestNode) Instance(ctx context.Context, id string) (core.Instance, error) {
	if n.onLookup != nil {
		if err := n.onLookup(ctx, id); err != nil {
			return core.Instance{}, err
		}
	}
	state, ok := n.states[id]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	return core.Instance{ID: id, State: state, AccessToken: "token-" + id}, nil
}

func (n *batchMetricsTestNode) DataTarget(_ context.Context, id, token string, port int) (url.URL, http.RoundTripper, error) {
	if port != core.EnvdPort || token != "token-"+id || n.states[id] != "running" {
		return url.URL{}, nil, nodeagent.ErrDenied
	}
	return url.URL{Scheme: "http", Host: "envd.test", Path: "/v1/executions/" + id + "/"}, n, nil
}

func (n *batchMetricsTestNode) RoundTrip(r *http.Request) (*http.Response, error) {
	id := r.Header.Get("E2b-Sandbox-Id")
	if r.Method != http.MethodGet || n.states[id] != "running" || r.URL.Path != "/v1/executions/"+id+"/metrics" ||
		r.Header.Get("E2b-Sandbox-Port") != strconv.Itoa(core.EnvdPort) || r.Header.Get("X-Access-Token") != "token-"+id {
		return nil, errors.New("incorrect envd metrics request")
	}
	if n.onRequest != nil {
		return n.onRequest(r)
	}
	return batchMetricsResponse(200, `{"ts":1700000000,"cpu_count":2,"cpu_used_pct":12.5,"mem_total":1024,"mem_used":256,"mem_cache":64,"disk_total":4096,"disk_used":512}`), nil
}

func batchMetricsResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func TestBatchSandboxMetricsHTTP(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	a := installBatchMetricsNode(t, router, "a")
	b := installBatchMetricsNode(t, router, "b")
	first, second := a.add(t, "running"), b.add(t, "running")
	b.onRequest = func(*http.Request) (*http.Response, error) {
		return batchMetricsResponse(200, `{"ts":1700000001,"cpu_count":8,"cpu_used_pct":0.125,"mem_total":2048,"mem_used":512,"mem_cache":128,"disk_total":8192,"disk_used":1024}`), nil
	}
	ids := []string{second, "unknown", first}
	for _, state := range []string{"suspended", "paused", "hibernated", "remote-hibernated", "stopped"} {
		ids = append(ids, a.add(t, state))
	}
	const key = "test-key"
	gw := &sandboxGateway{router: router, apiKeyHash: sha256.Sum256([]byte(key)), cfg: Config{ManagementBodyTimeoutSeconds: 10}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sandboxes/metrics", gw.api(gw.e2bBatchMetrics))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	for _, query := range []string{"", "?sandbox_ids=a,,b", "?sandbox_ids=bad%2Fid"} {
		resp, raw := doE2BReq(t, srv, key, http.MethodGet, "/sandboxes/metrics"+query, "")
		var body map[string]any
		if resp.StatusCode != 400 || json.Unmarshal(raw, &body) != nil || body["code"] != float64(400) || body["message"] == nil {
			t.Fatalf("bad query %q: %d %s", query, resp.StatusCode, raw)
		}
	}
	resp, raw := doE2BReq(t, srv, key, http.MethodGet, "/sandboxes/metrics?sandbox_ids="+strings.Join(ids, ","), "")
	var got map[string][]map[string]any
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &got) != nil {
		t.Fatalf("batch metrics: %d %s", resp.StatusCode, raw)
	}
	want := map[string][]map[string]any{
		first: {{
			"timestamp": "2023-11-14T22:13:20Z", "timestampUnix": 1700000000.0, "cpuCount": 2.0, "cpuUsedPct": 12.5,
			"memTotal": 1024.0, "memUsed": 256.0, "memCache": 64.0, "diskTotal": 4096.0, "diskUsed": 512.0,
		}},
		second: {{
			"timestamp": "2023-11-14T22:13:21Z", "timestampUnix": 1700000001.0, "cpuCount": 8.0, "cpuUsedPct": 0.125,
			"memTotal": 2048.0, "memUsed": 512.0, "memCache": 128.0, "diskTotal": 8192.0, "diskUsed": 1024.0,
		}},
	}
	for _, id := range ids[3:] {
		want[id] = []map[string]any{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected E2B response, including inactive states: %s", raw)
	}
	slices.Reverse(ids)
	resp, repeated := doE2BReq(t, srv, key, http.MethodGet, "/sandboxes/metrics?sandbox_ids="+strings.Join(ids, "&sandbox_ids="), "")
	if resp.StatusCode != 200 || !bytes.Equal(raw, repeated) {
		t.Fatalf("non-deterministic response for repeated parameters: %d %s", resp.StatusCode, repeated)
	}
	resp, raw = doE2BReq(t, srv, key, http.MethodGet, "/sandboxes/metrics?sandbox_ids=unknown", "")
	if resp.StatusCode != 200 || strings.TrimSpace(string(raw)) != "{}" {
		t.Fatalf("all failures should yield an empty object: %d %s", resp.StatusCode, raw)
	}
}

func TestBatchSandboxMetricsPartialFailures(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	good := installBatchMetricsNode(t, router, "good")
	rpc := installBatchMetricsNode(t, router, "rpc-error")
	bad := installBatchMetricsNode(t, router, "envd-error")
	ok, paused := good.add(t, "running"), good.add(t, "paused")
	missing := good.add(t, "running")
	delete(good.states, missing)
	failedRPC, failedHTTP, invalidJSON := rpc.add(t, "running"), bad.add(t, "running"), bad.add(t, "running")
	var lookups atomic.Int32
	good.onLookup = func(_ context.Context, id string) error {
		if id == ok {
			lookups.Add(1)
		}
		return nil
	}
	down := errors.New("node unavailable")
	rpc.onLookup = func(context.Context, string) error { return down }
	bad.onRequest = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("E2b-Sandbox-Id") == failedHTTP {
			return batchMetricsResponse(500, `{}`), nil
		}
		return batchMetricsResponse(200, `{invalid`), nil
	}
	agg := NewBatchSandboxMetricsAggregator(router, BatchSandboxMetricsConfig{})
	result := agg.Collect(t.Context(), []string{ok, failedRPC, invalidJSON, ok, paused, failedHTTP, missing, "unknown", "bad/id", ""})
	if lookups.Load() != 1 || len(result.Metrics) != 2 || len(result.Metrics[ok]) != 1 || result.Metrics[ok][0].CPUCount != 2 ||
		result.Metrics[paused] == nil || len(result.Metrics[paused]) != 0 {
		t.Fatalf("lost healthy metrics or duplicated lookups: %+v, %d lookups", result, lookups.Load())
	}
	failed := []string{failedRPC, failedHTTP, invalidJSON, missing, "unknown", "bad/id", ""}
	for _, id := range failed {
		if _, included := result.Metrics[id]; included || result.Errors[id] == nil {
			t.Errorf("failure %q was not isolated: %+v", id, result)
		}
	}
	if len(result.Errors) != len(failed) || !errors.Is(result.Errors[failedRPC], down) || !errors.Is(result.Errors[missing], nodeagent.ErrNotFound) ||
		!errors.Is(result.Errors["unknown"], nodeagent.ErrNotFound) {
		t.Fatalf("lost owner or RPC errors: %v", result.Errors)
	}
	result = agg.Collect(t.Context(), slices.Repeat([]string{ok}, 101))
	if lookups.Load() != 1 || result.Errors[ok] == nil || len(result.Metrics) != 0 {
		t.Fatalf("oversized direct batch reached a node: %+v", result)
	}
}

func TestBatchSandboxMetricsConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		router := newExecutionRouter(time.Minute)
		var ids []string
		var mu sync.Mutex
		active := make(map[string]int)
		peak := make(map[string]int)
		peakNodes := 0
		for i := range 5 {
			name := fmt.Sprintf("node-%d", i)
			n := installBatchMetricsNode(t, router, name)
			for range 7 {
				ids = append(ids, n.add(t, "running"))
			}
			n.onLookup = func(context.Context, string) error {
				mu.Lock()
				active[name]++
				peak[name] = max(peak[name], active[name])
				peakNodes = max(peakNodes, len(active))
				mu.Unlock()
				time.Sleep(time.Millisecond) // virtual time advances only after all workers block
				mu.Lock()
				active[name]--
				if active[name] == 0 {
					delete(active, name)
				}
				mu.Unlock()
				return nil
			}
		}
		agg := NewBatchSandboxMetricsAggregator(router, BatchSandboxMetricsConfig{PerNodeConcurrency: 2, MaxNodeConcurrency: 3})
		result := agg.Collect(t.Context(), ids)
		if len(result.Errors) != 0 || len(result.Metrics) != len(ids) || len(active) != 0 || peakNodes != 3 || len(peak) != 5 {
			t.Fatalf("node fan-out: peak=%d active=%v peak-by-node=%v errors=%v", peakNodes, active, peak, result.Errors)
		}
		for node, n := range peak {
			if n != 2 {
				t.Errorf("%s: peak concurrent requests = %d, want 2", node, n)
			}
		}
	})
}

func TestBatchSandboxMetricsDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  BatchSandboxMetricsConfig
		want time.Duration
	}{
		{"default sandbox timeout", BatchSandboxMetricsConfig{}, 2 * time.Second},
		{"overall cap", BatchSandboxMetricsConfig{Timeout: time.Second, PerSandboxTimeout: time.Minute}, time.Second},
		{"default overall timeout", BatchSandboxMetricsConfig{PerSandboxTimeout: time.Minute}, 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				router := newExecutionRouter(time.Minute)
				slowRPC := installBatchMetricsNode(t, router, "a")
				slowHTTP := installBatchMetricsNode(t, router, "b")
				good := installBatchMetricsNode(t, router, "c")
				rpcID, httpID, ok := slowRPC.add(t, "running"), slowHTTP.add(t, "running"), good.add(t, "running")
				var done atomic.Int32
				slowRPC.onLookup = func(ctx context.Context, _ string) error {
					<-ctx.Done()
					done.Add(1)
					return ctx.Err()
				}
				slowHTTP.onRequest = func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					done.Add(1)
					return nil, r.Context().Err()
				}
				good.onRequest = func(*http.Request) (*http.Response, error) {
					return batchMetricsResponse(200, `{"ts":0,"cpu_count":4}`), nil
				}
				start := time.Now()
				result := NewBatchSandboxMetricsAggregator(router, tc.cfg).Collect(t.Context(), []string{rpcID, httpID, ok})
				if elapsed := time.Since(start); elapsed != tc.want || done.Load() != 2 || len(result.Errors) != 2 ||
					!errors.Is(result.Errors[rpcID], context.DeadlineExceeded) || !errors.Is(result.Errors[httpID], context.DeadlineExceeded) {
					t.Fatalf("deadline isolation: elapsed=%v completed=%d errors=%v", elapsed, done.Load(), result.Errors)
				}
				if got := result.Metrics[ok]; len(result.Metrics) != 1 || len(got) != 1 || got[0].CPUCount != 4 ||
					got[0].TimestampUnix != start.Unix() || got[0].Timestamp != start.UTC().Format(time.RFC3339) {
					t.Fatalf("healthy node delayed or lost: %+v", result.Metrics)
				}
			})
		})
	}
}

type batchMetricsBody struct {
	*strings.Reader
	closed bool
}

func (b *batchMetricsBody) Close() error {
	b.closed = true
	return nil
}

func TestBatchSandboxMetricsResponseBounds(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	n := installBatchMetricsNode(t, router, "envd")
	id := n.add(t, "running")
	agg := NewBatchSandboxMetricsAggregator(router, BatchSandboxMetricsConfig{})
	for _, status := range []int{200, 500} {
		body := &batchMetricsBody{Reader: strings.NewReader(strings.Repeat(" ", 64<<10) + "{}")}
		n.onRequest = func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: body}, nil
		}
		result := agg.Collect(t.Context(), []string{id})
		if result.Errors[id] == nil || len(result.Metrics) != 0 || !body.closed || body.Len() < 2 {
			t.Fatalf("HTTP %d: closed=%v unread=%d result=%+v", status, body.closed, body.Len(), result)
		}
	}
}
