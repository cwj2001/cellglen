package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestExpiredSelectionCompletionCannotRetireReplacement(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	node := checkpointHTTPNode("node", &checkpointHTTPAuthority{})
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	lateComplete, err := router.trackSelection(node)
	if err != nil {
		t.Fatal(err)
	}
	router.selections[0].expires = time.Now().Add(-time.Second)
	router.expireSelections(time.Now())
	complete, err := router.trackSelection(node)
	if err != nil {
		t.Fatal(err)
	}
	defer complete()
	lateComplete()
	lateComplete()
	if node.outstanding != 1 || len(router.selections) != 1 {
		t.Fatal("late completion retired replacement work on the same owner")
	}
}

func selectionCreateHTTP(t *testing.T, gateway *sandboxGateway, body string) *httptest.ResponseRecorder {
	t.Helper()
	server := httptest.NewServer(gateway.managementInput(gateway.create))
	defer server.Close()
	response, err := server.Client().Post(server.URL, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	recorded := httptest.NewRecorder()
	recorded.WriteHeader(response.StatusCode)
	if _, err := io.Copy(recorded, response.Body); err != nil {
		t.Fatal(err)
	}
	return recorded
}

func TestOrdinaryCreateAccountsForConcurrentSelectedWork(t *testing.T) {
	entered, unhold := make(chan struct{}), make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(unhold) }) }
	defer release()
	f := newControllerHTTPFixtureWithCapacity(t, func(index int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if index == 0 && r.URL.Path == "/v1/commands" {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "request unavailable", http.StatusBadRequest)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				var command struct {
					Operation string `json:"operation"`
				}
				if json.Unmarshal(raw, &command) == nil && command.Operation == "create" {
					enterOnce.Do(func() { close(entered) })
					select {
					case <-unhold:
					case <-r.Context().Done():
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}, 2, 1)
	router := f.app.router
	router.mu.Lock()
	firstNode := router.byID[f.heartbeats[0].ID]
	start := uint64(firstNode.slot)
	router.next = start
	router.mu.Unlock()
	create := func() *httptest.ResponseRecorder {
		return selectionCreateHTTP(t, f.app.sandboxGateway, `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`)
	}
	firstResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResult <- create() }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first ordinary creation did not reach its selected owner")
	}
	// The same rotation start rules out round-robin alone explaining the
	// second destination. No capacity heartbeat has changed while Create waits.
	router.mu.Lock()
	router.next = start
	router.mu.Unlock()
	secondResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondResult <- create() }()
	var second *httptest.ResponseRecorder
	select {
	case second = <-secondResult:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent ordinary create concentrated on the held owner")
	}
	if second.Code != http.StatusCreated {
		t.Fatalf("second create: %d %s", second.Code, second.Body.String())
	}
	var descriptor map[string]any
	if err := json.Unmarshal(second.Body.Bytes(), &descriptor); err != nil {
		t.Fatal(err)
	}
	selected, err := router.resolve(descriptor["sandboxID"].(string))
	if err != nil || selected == firstNode {
		t.Fatal("concurrent ordinary create did not use the other accepting owner")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+descriptor["sandboxID"].(string), "", nil, 204)
	release()
	select {
	case first := <-firstResult:
		if first.Code != http.StatusCreated {
			t.Fatalf("held create: %d %s", first.Code, first.Body.String())
		}
		if err := json.Unmarshal(first.Body.Bytes(), &descriptor); err != nil {
			t.Fatal(err)
		}
		f.request(f.public, http.MethodDelete, "/sandboxes/"+descriptor["sandboxID"].(string), "", nil, 204)
	case <-time.After(5 * time.Second):
		t.Fatal("held ordinary creation did not finish")
	}
	router.mu.Lock()
	router.next = start
	router.mu.Unlock()
	selected, complete, err := router.automaticCandidate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer complete()
	if selected != firstNode {
		t.Fatal("finished ordinary creation retained its advisory placement work")
	}
}

type selectionRejectedCreate struct {
	nodeagent.Service
	err error
}

func (s selectionRejectedCreate) Create(context.Context, nodeagent.CreateRequest) (core.Instance, error) {
	return core.Instance{}, s.err
}

func (s selectionRejectedCreate) Remove(context.Context, string) error { return nil }

func TestSelectionIdentityAndOrdinaryFailureRetireWork(t *testing.T) {
	for _, test := range []struct {
		name     string
		identity bool
		err      error
		status   int
	}{
		{name: "ordinary-identity", identity: true, status: http.StatusServiceUnavailable},
		{name: "ordinary-not-accepted-and-duplicate", err: &nodeagent.Error{Code: "not_accepting", Cleaned: true}, status: http.StatusServiceUnavailable},
		{name: "ordinary-terminal", err: &nodeagent.Error{Code: "startup_failed", Started: true, Cleaned: true}, status: http.StatusBadGateway},
		{name: "ordinary-ambiguous", err: errors.New("create reply lost"), status: http.StatusBadGateway},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := newExecutionRouter(time.Minute)
			warm := checkpointHTTPNode("warm", &checkpointHTTPAuthority{})
			cold := checkpointHTTPNode("cold", &checkpointHTTPAuthority{})
			for _, node := range []*executionNode{warm, cold} {
				node.service = selectionRejectedCreate{err: test.err}
				if err := router.install(node); err != nil {
					t.Fatal(err)
				}
			}
			tag := warm.info.RouteTag
			if test.identity {
				warm.info.RouteTag = ""
			}
			gateway := &sandboxGateway{router: router, cfg: Config{ManagementBodyTimeoutSeconds: 2, TemplateID: "template", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60}}
			w := selectionCreateHTTP(t, gateway, `{"templateID":"template","storageMode":"none"}`)
			if w.Code != test.status {
				t.Fatalf("ordinary refusal changed classification: %d %s", w.Code, w.Body.String())
			}
			warm.info.RouteTag = tag
			if len(router.selections) != 0 || warm.outstanding != 0 || cold.outstanding != 0 {
				t.Fatal("failed attempt retained its advisory selection work")
			}
		})
	}
}

func TestOrdinaryNotAcceptedRetryReachesUntriedOutstandingOwner(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 1)
	router := f.app.router
	a := router.byID[f.heartbeats[0].ID]
	b := router.byID[f.heartbeats[1].ID]
	router.mu.Lock()
	router.next = uint64(a.slot)
	router.mu.Unlock()
	occupied := f.create(http.StatusCreated)["sandboxID"].(string)
	defer f.request(f.public, http.MethodDelete, "/sandboxes/"+occupied, "", nil, http.StatusNoContent)
	occupiedOwner, err := router.resolve(occupied)
	if err != nil || occupiedOwner != a {
		t.Fatal("fixture did not occupy the intended first destination")
	}
	// Keep B accepting but already doing local work. A's last advertised
	// capacity remains positive although its real node now has no free slot.
	router.mu.Lock()
	router.next = uint64(b.slot)
	router.mu.Unlock()
	selected, complete, err := router.automaticCandidate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer complete()
	if selected != b {
		t.Fatal("fixture did not hold outstanding work on the retry destination")
	}
	router.mu.Lock()
	router.next = uint64(a.slot)
	router.mu.Unlock()
	created := f.create(http.StatusCreated)["sandboxID"].(string)
	defer f.request(f.public, http.MethodDelete, "/sandboxes/"+created, "", nil, http.StatusNoContent)
	destination, err := router.resolve(created)
	if err != nil || destination != b {
		t.Fatal("conclusive refusal did not retry the untried accepting owner")
	}
}

type heldSelectionInfo struct {
	nodeagent.Service
	info    nodeagent.NodeInfo
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *heldSelectionInfo) Info(ctx context.Context) (nodeagent.NodeInfo, error) {
	s.once.Do(func() { close(s.entered) })
	select {
	case <-s.release:
		return s.info, nil
	case <-ctx.Done():
		return nodeagent.NodeInfo{}, ctx.Err()
	}
}

func TestTrackedNegativeProbeRanksFreshAcceptingSample(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	warm := checkpointHTTPNode("warm", &checkpointHTTPAuthority{})
	cold := checkpointHTTPNode("cold", &checkpointHTTPAuthority{})
	probes := make([]*heldSelectionInfo, 0, 2)
	for _, node := range []*executionNode{warm, cold} {
		info := node.info
		info.PoolIdentity = "shared-pool"
		info.NativeHomeIdentity = strings.Repeat("a", 64)
		info.MaxInstances = node.config.MaxInstances
		info.Heartbeat = core.NodeHeartbeat{
			ID: node.config.ID, Incarnation: info.Owner.Incarnation,
			TemplateID: node.config.TemplateID, CPUCount: node.config.CPUCount,
			MemoryMB: node.config.MemoryMB, DiskSizeMB: node.config.DiskSizeMB,
			Accepting: true,
		}
		probe := &heldSelectionInfo{info: info, entered: make(chan struct{}), release: make(chan struct{})}
		probes = append(probes, probe)
		node.service = probe
		if err := router.install(node); err != nil {
			t.Fatal(err)
		}
	}
	var releaseWarmOnce sync.Once
	releaseWarm := func() { releaseWarmOnce.Do(func() { close(probes[0].release) }) }
	defer releaseWarm()
	defer close(probes[1].release)
	selected, heldComplete, err := router.automaticCandidate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer heldComplete()
	if selected != warm {
		t.Fatal("fixture did not hold warm outstanding work")
	}
	router.mu.Lock()
	warm.heartbeat.Accepting, cold.heartbeat.Accepting = false, false
	router.next = 0
	router.mu.Unlock()
	type selectionResult struct {
		node     *executionNode
		complete func()
		err      error
	}
	result := make(chan selectionResult, 1)
	go func() {
		node, complete, err := router.automaticCandidate(context.Background(), nil)
		result <- selectionResult{node, complete, err}
	}()
	for _, probe := range probes {
		select {
		case <-probe.entered:
		case <-time.After(time.Second):
			t.Fatal("negative sample did not issue its bounded probes")
		}
	}
	// A separate valid observation makes the sampled cold owner
	// accepting while both original Info calls are still held.
	if !router.refreshAdmission(cold, probes[1].info) {
		t.Fatal("fresh cold admission observation was not valid")
	}
	// Release only warm's positive response. Ranking the now-valid
	// bounded sample must not wait for cold's original slow probe.
	releaseWarm()
	select {
	case selected := <-result:
		if selected.complete != nil {
			defer selected.complete()
		}
		if selected.err != nil || selected.node != cold {
			t.Fatalf("probe completion ignored the fresh preferred-local-work owner: node=%v err=%v", selected.node, selected.err)
		}
	case <-time.After(time.Second):
		t.Fatal("selection waited for a probe despite a fresh accepting sample owner")
	}
}

func TestSelectionExpiryBacklogIsBoundedAndLateCompletionsStayExact(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	warm := checkpointHTTPNode("warm", &checkpointHTTPAuthority{})
	if err := router.install(warm); err != nil {
		t.Fatal(err)
	}
	late := make([]func(), 65)
	for i := range late {
		complete, err := router.trackSelection(warm)
		if err != nil {
			t.Fatal(err)
		}
		late[i] = complete
		defer complete()
	}
	// Equal expired deadlines preserve heap order while creating more than
	// two lazy-expiry batches, without changing lease or execution custody.
	router.mu.Lock()
	expired := time.Now().Add(-time.Second)
	for i := range router.selections {
		router.selections[i].expires = expired
	}
	router.mu.Unlock()
	cold := checkpointHTTPNode("cold", &checkpointHTTPAuthority{})
	if err := router.install(cold); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		node, complete, err := router.automaticCandidate(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		complete()
		if node != cold {
			t.Fatal("one selection drained more than its bounded expiry batch")
		}
	}
	replacement, complete, err := router.automaticCandidate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer complete()
	if replacement != warm {
		t.Fatal("successive selections did not drain the expired backlog")
	}
	for _, lateComplete := range late {
		lateComplete()
		lateComplete()
	}
	next, nextComplete, err := router.automaticCandidate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nextComplete()
	if next != cold {
		t.Fatal("late expired callbacks retired replacement work after backlog drainage")
	}
}
