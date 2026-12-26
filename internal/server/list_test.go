package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Only the node catalog authority is substituted; routing, authentication and
// public list projection run through the real HTTP handler.
type listHTTPAuthority struct {
	nodeagent.Service
	instances []core.Instance
}

func (a *listHTTPAuthority) Instances(_ context.Context, _ nodeagent.CatalogRequest) (nodeagent.InstancePage, error) {
	running := 0
	for _, instance := range a.instances {
		if instance.State == "running" {
			running++
		}
	}
	return nodeagent.InstancePage{Items: a.instances, Running: running, Complete: true}, nil
}

func listHTTPInstance(t testing.TB, operation string, offset time.Duration) core.Instance {
	t.Helper()
	owner := core.ExecutionOwner{NodeID: "list-node", Incarnation: "list-incarnation", Generation: 1}
	tag := core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")
	id, err := core.ExecutionIDForOperation(tag, false, operation)
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC).Add(offset)
	instance := core.Instance{
		ID: id, Owner: owner, TemplateID: "template", State: "running",
		CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024,
		CreatedAt: created, ExpiresAt: created.Add(time.Hour),
		Metadata: map[string]string{"group": "selected"},
	}
	origin := core.EnvdObservationOrigin{Owner: owner, SandboxID: id, OperationKey: "create:" + operation}
	instance.EnvdObservation = core.EnvdObservation{Version: "0.12.4-fixture.list", Origin: origin}
	if !instance.AcceptEnvdObservation(origin) {
		t.Fatal("invalid accepted catalog observation fixture")
	}
	return instance
}

func listHTTPServer(t testing.TB, instances ...core.Instance) *httptest.Server {
	t.Helper()
	owner := instances[0].Owner
	tag := core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")
	authority := &listHTTPAuthority{instances: instances}
	router := newExecutionRouter(time.Minute)
	if err := router.install(&executionNode{
		config: core.NodeConfig{ID: owner.NodeID, TemplateID: "template"},
		info:   nodeagent.NodeInfo{Owner: owner, RouteTag: tag}, service: authority,
	}); err != nil {
		t.Fatal(err)
	}
	const key = "list-fixture-management-key"
	gateway := &sandboxGateway{
		cfg:    Config{ClusterID: "cluster", TemplateID: "template"},
		router: router, apiKeyHash: sha256.Sum256([]byte(key)),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/sandboxes", gateway.api(gateway.list))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func listHTTPGet(t testing.TB, server *httptest.Server, query url.Values) (int, http.Header, []byte) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, server.URL+"/v2/sandboxes?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", "list-fixture-management-key")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header, body
}

func listHTTPPage(t testing.TB, server *httptest.Server, query url.Values, total string, wantIDs []string) string {
	t.Helper()
	status, headers, body := listHTTPGet(t, server, query)
	if status != http.StatusOK {
		t.Fatalf("list status=%d want=%d body=%s", status, http.StatusOK, body)
	}
	// Assert the count first: the original regression must fail on the total,
	// not on an incidental row or continuation-token assertion.
	if total == "" {
		if values := headers.Values("X-Total-Running"); len(values) != 0 {
			t.Fatalf("suspended-only response included X-Total-Running=%q", values)
		}
	} else if got := headers.Get("X-Total-Running"); got != total {
		t.Fatalf("X-Total-Running=%q want=%s matching running sandboxes before pagination", got, total)
	}
	var rows []struct {
		ID string `json:"sandboxID"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatal(err)
	}
	if rows == nil || len(rows) != len(wantIDs) {
		t.Fatalf("rows=%s want sandbox IDs=%q", body, wantIDs)
	}
	for i, id := range wantIDs {
		if rows[i].ID != id {
			t.Fatalf("row %d sandboxID=%q want=%q", i, rows[i].ID, id)
		}
	}
	return headers.Get("X-Next-Token")
}

func BenchmarkSandboxListPaginated1000(b *testing.B) {
	instances := make([]core.Instance, 1000)
	ids := make([]string, len(instances))
	for n := range instances {
		instances[n] = listHTTPInstance(b, "list-"+strconv.Itoa(n), time.Duration(len(instances)-n)*time.Second)
		ids[n] = instances[n].ID
	}
	server := listHTTPServer(b, instances...)
	query := url.Values{"limit": {"100"}, "template": {"template"}}
	b.ReportAllocs()
	for b.Loop() {
		query.Del("nextToken")
		for start := 0; start < len(ids); start += 100 {
			next := listHTTPPage(b, server, query, "1000", ids[start:start+100])
			if (next == "") != (start+100 == len(ids)) {
				b.Fatalf("unexpected continuation after %d sandboxes: %q", start+100, next)
			}
			query.Set("nextToken", next)
		}
	}
}

func TestSandboxListFilteredRunningTotalBeforePagination(t *testing.T) {
	first := listHTTPInstance(t, "list-first-match", 2*time.Minute)
	mismatch := listHTTPInstance(t, "list-mismatch", time.Minute)
	mismatch.Metadata["group"] = "other"
	second := listHTTPInstance(t, "list-second-match", 0)
	server := listHTTPServer(t, second, mismatch, first)
	query := url.Values{
		"state": {"running"}, "metadata": {url.Values{"group": {"selected"}}.Encode()}, "limit": {"1"},
	}
	for page, wantID := range []string{first.ID, second.ID} {
		next := listHTTPPage(t, server, query, "2", []string{wantID})
		if page == 0 {
			if next == "" {
				t.Fatal("first page omitted the continuation token for the second match")
			}
			query.Set("nextToken", next)
		} else if next != "" {
			t.Fatalf("second page must be terminal, got X-Next-Token=%q", next)
		}
	}
}

func TestSandboxListTemplateAndInclusiveStartedAfterFilters(t *testing.T) {
	boundary := listHTTPInstance(t, "filter-boundary", 0)
	older := listHTTPInstance(t, "filter-older", -time.Nanosecond)
	newer := listHTTPInstance(t, "filter-newer", time.Minute)
	otherTemplate := listHTTPInstance(t, "filter-other-template", 2*time.Minute)
	otherTemplate.TemplateID = "other-template"
	server := listHTTPServer(t, older, otherTemplate, boundary, newer)
	for _, test := range []struct {
		name    string
		query   url.Values
		total   string
		wantIDs []string
	}{
		{
			name:  "exact template",
			query: url.Values{"state": {"running"}, "template": {"template"}},
			total: "3", wantIDs: []string{newer.ID, boundary.ID, older.ID},
		},
		{
			name:  "inclusive startedAfter",
			query: url.Values{"state": {"running"}, "startedAfter": {"2026-11-01T12:00:00Z"}},
			total: "3", wantIDs: []string{otherTemplate.ID, newer.ID, boundary.ID},
		},
		{
			name:  "template and startedAfter intersect",
			query: url.Values{"state": {"running"}, "template": {"template"}, "startedAfter": {"2026-11-01T12:00:00Z"}},
			total: "2", wantIDs: []string{newer.ID, boundary.ID},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if next := listHTTPPage(t, server, test.query, test.total, test.wantIDs); next != "" {
				t.Fatalf("complete filtered page has X-Next-Token=%q", next)
			}
		})
	}
}

func TestSandboxListMetadataANDWithSDKReservedUnicodeEncoding(t *testing.T) {
	const key = "scope+&=% 雪"
	const value = "space +&/雪"
	match := listHTTPInstance(t, "metadata-both-match", 0)
	match.Metadata[key] = value
	firstOnly := listHTTPInstance(t, "metadata-first-only", time.Minute)
	firstOnly.Metadata["group"] = "other"
	firstOnly.Metadata[key] = value
	secondOnly := listHTTPInstance(t, "metadata-second-only", 2*time.Minute)
	secondOnly.Metadata[key] = "different"
	server := listHTTPServer(t, firstOnly, match, secondOnly)
	// SDK 2.55 applies encodeURIComponent to each component before the inner
	// URLSearchParams encoding and the outer request-query encoding.
	metadata := url.Values{
		"scope%2B%26%3D%25%20%E9%9B%AA": {"space%20%2B%26%2F%E9%9B%AA"},
		"group":                         {"selected"},
	}
	query := url.Values{"state": {"running"}, "metadata": {metadata.Encode()}}
	if next := listHTTPPage(t, server, query, "1", []string{match.ID}); next != "" {
		t.Fatalf("single metadata intersection has X-Next-Token=%q", next)
	}
}

func TestSandboxListZeroMatchesHasZeroRunningTotal(t *testing.T) {
	server := listHTTPServer(t,
		listHTTPInstance(t, "zero-match-first", 0),
		listHTTPInstance(t, "zero-match-second", time.Minute),
	)
	query := url.Values{
		"state": {"running"}, "metadata": {url.Values{"group": {"absent"}}.Encode()}, "limit": {"1"},
	}
	if next := listHTTPPage(t, server, query, "0", nil); next != "" {
		t.Fatalf("empty filtered result has X-Next-Token=%q", next)
	}
}

func TestSandboxListMixedStatesCountOnlyMatchingRunning(t *testing.T) {
	runningFirst := listHTTPInstance(t, "mixed-running-first", 5*time.Minute)
	paused := listHTTPInstance(t, "mixed-paused", 4*time.Minute)
	paused.State, paused.EnvdObservation = "paused", core.EnvdObservation{}
	hibernated := listHTTPInstance(t, "mixed-hibernated", 3*time.Minute)
	hibernated.State, hibernated.EnvdObservation = "hibernated", core.EnvdObservation{}
	remote := listHTTPInstance(t, "mixed-remote-hibernated", 2*time.Minute)
	remote.State, remote.EnvdObservation = "remote-hibernated", core.EnvdObservation{}
	runningSecond := listHTTPInstance(t, "mixed-running-second", time.Minute)
	mismatch := listHTTPInstance(t, "mixed-running-mismatch", 6*time.Minute)
	mismatch.Metadata["group"] = "other"
	server := listHTTPServer(t, remote, mismatch, paused, runningSecond, hibernated, runningFirst)
	for _, test := range []struct {
		name, states, total string
		wantIDs             []string
	}{
		{
			name: "all completed states", states: "running,paused,hibernated,remote-hibernated", total: "2",
			wantIDs: []string{runningFirst.ID, paused.ID, hibernated.ID, remote.ID, runningSecond.ID},
		},
		{
			name: "SDK paused includes both native hibernation states", states: "paused",
			wantIDs: []string{paused.ID, hibernated.ID, remote.ID},
		},
		{
			name: "running only", states: "running", total: "2",
			wantIDs: []string{runningFirst.ID, runningSecond.ID},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := url.Values{
				"state": {test.states}, "metadata": {url.Values{"group": {"selected"}}.Encode()},
			}
			if next := listHTTPPage(t, server, query, test.total, test.wantIDs); next != "" {
				t.Fatalf("complete state-filtered page has X-Next-Token=%q", next)
			}
		})
	}
}

func TestSandboxListPaginationPreservesTimestampTieOrder(t *testing.T) {
	older := listHTTPInstance(t, "tie-older", -time.Minute)
	a := listHTTPInstance(t, "tie-a", 0)
	b := listHTTPInstance(t, "tie-b", 0)
	newer := listHTTPInstance(t, "tie-newer", time.Minute)
	tag := core.ExecutionRouteTag(a.Owner.NodeID, a.Owner.Incarnation, "cluster")
	a.ID = "s" + tag + "-" + strings.Repeat("a", 26)
	b.ID = "s" + tag + "-b" + strings.Repeat("a", 25)
	for _, instance := range []*core.Instance{&a, &b} {
		origin := instance.EnvdObservation.Origin
		origin.SandboxID = instance.ID
		instance.EnvdObservation.Origin = origin
		if !instance.AcceptEnvdObservation(origin) {
			t.Fatal("invalid accepted timestamp-tie observation fixture")
		}
	}
	server := listHTTPServer(t, b, older, newer, a)
	for _, test := range []struct {
		order   string
		wantIDs []string
	}{
		{order: "desc", wantIDs: []string{newer.ID, a.ID, b.ID, older.ID}},
		{order: "asc", wantIDs: []string{older.ID, b.ID, a.ID, newer.ID}},
	} {
		t.Run(test.order, func(t *testing.T) {
			query := url.Values{"state": {"running"}, "order": {test.order}, "limit": {"1"}}
			for page, wantID := range test.wantIDs {
				next := listHTTPPage(t, server, query, "4", []string{wantID})
				if page == 3 {
					if next != "" {
						t.Fatalf("terminal page has X-Next-Token=%q", next)
					}
				} else {
					if next == "" {
						t.Fatalf("page %d omitted continuation", page+1)
					}
					query.Set("nextToken", next)
				}
			}
		})
	}
}

func TestSandboxListMissingVersionOnlyDegradesItsRow(t *testing.T) {
	first := listHTTPInstance(t, "version-first", 2*time.Minute)
	last := listHTTPInstance(t, "version-last", 0)
	missing := listHTTPInstance(t, "version-missing", time.Minute)
	missing.EnvdObservation = core.EnvdObservation{}
	server := listHTTPServer(t, last, missing, first)
	query := url.Values{
		"state": {"running"}, "metadata": {url.Values{"group": {"selected"}}.Encode()}, "limit": {"1"},
	}
	next := listHTTPPage(t, server, query, "3", []string{first.ID})
	if next == "" {
		t.Fatal("missing version behind page hid continuation")
	}
	query.Set("nextToken", next)
	status, headers, body := listHTTPGet(t, server, query)
	var rows []map[string]any
	if status != http.StatusOK || json.Unmarshal(body, &rows) != nil || len(rows) != 1 {
		t.Fatalf("missing version inside page: status=%d body=%s", status, body)
	}
	row := rows[0]
	if row["sandboxID"] != missing.ID || row["state"] != "running" || row["warning"] != "runtime_version_unavailable" {
		t.Fatalf("missing version hid execution state: %s", body)
	}
	if _, ok := row["envdVersion"]; ok || row["envdAccessToken"] != nil {
		t.Fatalf("degraded list entry fabricated a version or leaked credentials: %s", body)
	}
	next = headers.Get("X-Next-Token")
	if next == "" || headers.Get("X-Total-Running") != "3" {
		t.Fatal("degraded list entry hid continuation or changed the matching total")
	}
	query.Set("nextToken", next)
	if next := listHTTPPage(t, server, query, "3", []string{last.ID}); next != "" {
		t.Fatalf("last page has next token %q", next)
	}
}
