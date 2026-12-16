package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Numeric frames in these controller tests are protocol fixtures, not evidence
// of physical host protection. The HTTP tests retain real mTLS and node SQL.
func capacityTestProjection(info nodeagent.NodeInfo, sequence uint64, availableCPU int64) *nodeagent.PlacementInfo {
	values := &struct{ age, maxAge, cpu, available, claimed, pool, committed, pending, memory, claims, waiting int64 }{maxAge: 10000, cpu: 8000, available: availableCPU, pool: 1 << 30, memory: 1 << 30}
	slots := 1
	policy := info.PolicyVersion
	p := &nodeagent.PlacementInfo{Version: 1, ResourceEpoch: strings.Repeat("a", 32), ResourceSequence: sequence,
		Capacity:   &nodeagent.PlacementCapacity{Availability: "available", Values: &nodeagent.PlacementCapacityValues{SampleAgeMillis: &values.age, SourceMaxAgeMillis: &values.maxAge, CapacityCPUMilli: &values.cpu, AvailableCPUMilli: &values.available, ClaimedCPUMilli: &values.claimed, StartupCPUMilliPerVCPU: 1000, MemoryPolicy: "guaranteed", MemoryPoolBytes: &values.pool, CommittedMemoryBytes: &values.committed, PendingMemoryBytes: &values.pending, AvailableMemoryBytes: &values.memory, ActiveStartupClaims: &values.claims, Waiting: &values.waiting}},
		CreateGate: &nodeagent.PlacementCreateGate{State: "open", AvailableSlots: &slots, PolicyVersion: &policy},
		Storage:    &nodeagent.PlacementStorage{None: true, Bindings: []string{"dataset-a", "dataset-b"}, Complete: true},
	}
	p.Capacity.Values.StartupMemoryPercent = 100
	p.Capacity.Values.StartupOverflowMode = "reject"
	p.Capacity.Values.StartupOverflowMaxQueued = new(int)
	return p
}

type capacityTestService struct {
	nodeagent.Service
	info  nodeagent.NodeInfo
	calls atomic.Int32
	delay time.Duration
	err   error
}

func (s *capacityTestService) Info(context.Context) (nodeagent.NodeInfo, error) {
	s.calls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.info, s.err
}
func capacityTestRouter(t *testing.T, count int) (*executionRouter, []*executionNode) {
	t.Helper()
	d := newExecutionRouter(time.Minute)
	d.placementProfile = "capacity-v1"
	d.cluster = "capacity-test"
	d.defaultProfile = imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}
	nodes := make([]*executionNode, 0, count)
	for index := range count {
		id := fmt.Sprintf("node-%02d", index)
		owner := core.ExecutionOwner{NodeID: id, Incarnation: "birth-" + id, Generation: 1}
		config := core.NodeConfig{ID: id, TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, MaxInstances: 10, PortMin: 40000, PortMax: 40009}
		info := nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(id, owner.Incarnation, d.cluster), PoolIdentity: "pool", NativeHomeIdentity: "native-home", PortMin: config.PortMin, PortMax: config.PortMax, MaxInstances: 10, MaxSnapshots: 32, PolicyVersion: 1, Heartbeat: core.NodeHeartbeat{ID: id, Incarnation: owner.Incarnation, TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, Accepting: true}}
		info.Placement = capacityTestProjection(info, 1, 7000)
		service := &capacityTestService{info: info, err: errors.New("fixture refresh unavailable")}
		n := &executionNode{config: config, info: info, service: service, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 32, capabilityObserved: true}
		if err := d.install(n); err != nil {
			t.Fatal(err)
		}
		start, ok := d.beginObservation(n)
		if !ok || !d.recordObservation(n, info, d.cluster, start) {
			t.Fatal("complete fixture observation rejected")
		}
		nodes = append(nodes, n)
	}
	return d, nodes
}
func capacityObserve(t *testing.T, d *executionRouter, n *executionNode, change func(*nodeagent.NodeInfo)) {
	t.Helper()
	info := n.info
	info.Placement = capacityTestProjection(info, n.placement.sequence+1, 7000)
	if change != nil {
		change(&info)
	}
	start, ok := d.beginObservation(n)
	if !ok || !d.recordObservation(n, info, d.cluster, start) {
		t.Fatal("fixture observation rejected")
	}
}

func TestCapacityBurstSharesStartupSlots(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capacity [2]int64
		want     [2]int
	}{
		{"homogeneous", [2]int64{16000, 16000}, [2]int{6, 6}},
		{"heterogeneous", [2]int64{16000, 32000}, [2]int{4, 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 2)
			for i, n := range nodes {
				capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
					v := info.Placement.Capacity.Values
					*v.CapacityCPUMilli, *v.AvailableCPUMilli = tc.capacity[i], tc.capacity[i]
				})
			}
			// Keep all selections outstanding against the same idle observation.
			for range 12 {
				r := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
				_, complete, err := d.capacityCandidate(t.Context(), &r)
				if err != nil {
					t.Fatal(err)
				}
				defer complete()
			}
			if got := [2]int{nodes[0].outstanding, nodes[1].outstanding}; got != tc.want {
				t.Fatalf("burst distribution = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCapacityStartupRatioDoesNotOverflow(t *testing.T) {
	// The smaller node's cross product is 2^64, which would wrap to zero.
	small := capacityRank{node: &executionNode{outstanding: 2048}, startupSlots: 1 << 50}
	large := capacityRank{node: &executionNode{outstanding: 2048}, startupSlots: 1 << 53}
	if !betterCapacity(large, small) || betterCapacity(small, large) {
		t.Fatal("equal outstanding work should favor the larger node")
	}
}

func TestCapacityRankingUsesAdvertisedStartupCPUReservation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		perVCPU int64
		vCPUs   int
		freeCPU int64
		wantFit bool
	}{
		{name: "full-reservation-refused", perVCPU: 1000, vCPUs: 1, freeCPU: 250},
		{name: "reduced-reservation-admitted", perVCPU: 250, vCPUs: 1, freeCPU: 250, wantFit: true},
		{name: "two-vcpus-admitted", perVCPU: 250, vCPUs: 2, freeCPU: 500, wantFit: true},
		{name: "two-vcpus-refused", perVCPU: 250, vCPUs: 2, freeCPU: 499},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			d.defaultProfile.CPUCount = tc.vCPUs
			capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
				v := info.Placement.Capacity.Values
				v.StartupCPUMilliPerVCPU = tc.perVCPU
				*v.AvailableCPUMilli = tc.freeCPU
			})
			request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
			if _, fit := d.rankCapacity(n, &request, time.Now()); fit != tc.wantFit {
				t.Fatalf("startup reservation fit=%t want=%t", fit, tc.wantFit)
			}
		})
	}
}

func TestCapacityRankingUsesAdvertisedStartupMemoryForecast(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		percent      int
		available    int64
		wantFit      bool
	}{
		{name: "full-forecast-refused", policy: "measured-headroom", percent: 100, available: 52 << 20},
		{name: "reduced-forecast-admitted", policy: "measured-headroom", percent: 10, available: 52 << 20, wantFit: true},
		{name: "rounded-forecast-refused", policy: "measured-headroom", percent: 10, available: (52 << 20) - 1},
		{name: "guaranteed-full-forecast", policy: "guaranteed", percent: 100, available: 512 << 20, wantFit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			d.defaultProfile.MemoryMB = 512
			capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
				v := info.Placement.Capacity.Values
				v.MemoryPolicy, v.StartupMemoryPercent = tc.policy, tc.percent
				*v.AvailableMemoryBytes = tc.available
			})
			request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
			if _, fit := d.rankCapacity(n, &request, time.Now()); fit != tc.wantFit {
				t.Fatalf("startup memory forecast fit=%t want=%t", fit, tc.wantFit)
			}
		})
	}
}

func TestCapacityObservationOrderingAgeAndHeartbeatInvalidation(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	old, _ := d.beginObservation(n)
	latest, _ := d.beginObservation(n)
	info := n.info
	info.Placement = capacityTestProjection(info, 20, 7000)
	if !d.recordObservation(n, info, d.cluster, latest) {
		t.Fatal("newest observation rejected")
	}
	deadline := n.placement.resourceDeadline
	older := info
	older.Placement = capacityTestProjection(older, 19, 7000)
	if d.recordObservation(n, older, d.cluster, old) {
		t.Fatal("older request accepted")
	}
	d.observationFailed(n, old)
	if n.placement.info == nil || n.placement.sequence != 20 {
		t.Fatal("late request error invalidated latest capacity")
	}
	start, _ := d.beginObservation(n)
	if !d.recordObservation(n, info, d.cluster, start) || n.placement.resourceDeadline != deadline {
		t.Fatal("same sequence renewed resource lifetime")
	}
	// A coarse heartbeat advances seen but cannot hide the latest Info error.
	if err := d.observe(n.heartbeat); err != nil {
		t.Fatal(err)
	}
	start, _ = d.beginObservation(n)
	d.observationFailed(n, start)
	if n.placement.info != nil {
		t.Fatal("heartbeat retained a positive after latest Info error")
	}
	start, _ = d.beginObservation(n)
	d.recordObservation(n, info, d.cluster, start)
	if n.placement.info != nil {
		t.Fatal("replayed sequence restored invalidated capacity")
	}
	info.Placement = capacityTestProjection(info, 1, 7000)
	info.Placement.ResourceEpoch = strings.Repeat("c", 32)
	start, _ = d.beginObservation(n)
	if !d.recordObservation(n, info, d.cluster, start) || n.placement.epoch != strings.Repeat("c", 32) || n.placement.sequence != 1 {
		t.Fatal("latest authority epoch failed to recover")
	}
	request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		*info.Placement.Capacity.Values.SourceMaxAgeMillis = 24 * 60 * 60 * 1000
		*info.Placement.Capacity.Values.SampleAgeMillis = 10001
	})
	if _, ok := d.rankCapacity(n, &request, time.Now()); ok {
		t.Fatal("peer source TTL bypassed the ten-second ranking-age cap")
	}
}
func TestCapacityMissingUnknownPolicyAndMalformedRefuseWithoutAcceptingFallback(t *testing.T) {
	for _, change := range []struct {
		name   string
		mutate func(*nodeagent.NodeInfo)
	}{
		{"missing", func(i *nodeagent.NodeInfo) { i.Placement = nil }},
		{"unknown", func(i *nodeagent.NodeInfo) { i.Placement.CreateGate = &nodeagent.PlacementCreateGate{State: "unknown"} }},
		{"unavailable", func(i *nodeagent.NodeInfo) {
			i.Placement.ResourceEpoch = ""
			i.Placement.ResourceSequence = 0
			i.Placement.Capacity = &nodeagent.PlacementCapacity{Availability: "unavailable", ReasonCode: "resource_unavailable"}
		}},
		{"stale", func(i *nodeagent.NodeInfo) {
			*i.Placement.Capacity.Values.SampleAgeMillis = *i.Placement.Capacity.Values.SourceMaxAgeMillis
		}},
		{"malformed", func(i *nodeagent.NodeInfo) { i.Placement.Capacity.Values.Waiting = nil }},
		{"missing-overflow-mode", func(i *nodeagent.NodeInfo) { i.Placement.Capacity.Values.StartupOverflowMode = "" }},
		{"missing-overflow-bound", func(i *nodeagent.NodeInfo) { i.Placement.Capacity.Values.StartupOverflowMaxQueued = nil }},
		{"policy", func(i *nodeagent.NodeInfo) {
			i.PolicyVersion++
			*i.Placement.CreateGate.PolicyVersion = i.PolicyVersion
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			info := n.info
			info.Placement = capacityTestProjection(info, 2, 7000)
			change.mutate(&info)
			start, _ := d.beginObservation(n)
			d.recordObservation(n, info, d.cluster, start)
			request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
			node, complete, err := d.capacityCandidate(context.Background(), &request)
			if err == nil || node != nil || complete != nil || !n.heartbeat.Accepting {
				t.Fatal("unsupported/negative capacity used coarse Accepting fallback")
			}
			capacityObserve(t, d, n, nil)
			node, complete, err = d.capacityCandidate(context.Background(), &capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}})
			if err != nil || node != n {
				t.Fatalf("fresh policy-compatible capacity did not recover: %v", err)
			}
			complete()
		})
	}
}
func TestCapacitySharedFourOwnerBudget(t *testing.T) {
	d, _ := capacityTestRouter(t, 8)
	request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	seen := make(map[*executionNode]bool)
	for attempt := range placementCandidates {
		node, complete, err := d.capacityCandidate(context.Background(), &request)
		if err != nil || seen[node] {
			t.Fatalf("distinct owner %d unavailable: %v", attempt, err)
		}
		seen[node] = true
		complete()
	}
	if node, _, err := d.capacityCandidate(context.Background(), &request); err == nil || node != nil {
		t.Fatal("retry expanded the original four-owner budget")
	}
	negative, owners := capacityTestRouter(t, 8)
	for _, owner := range owners {
		owner.placement.resourceDeadline = time.Now().Add(-time.Second)
	}
	refresh := capacityRequest{profile: negative.defaultProfile, storage: placementStorage{Mode: "none"}}
	for range 2 {
		if _, _, err := negative.capacityCandidate(context.Background(), &refresh); err == nil {
			t.Fatal("latest negative observation was accepted")
		}
	}
	probes := int32(0)
	for _, owner := range owners {
		count := owner.service.(*capacityTestService).calls.Load()
		if count > 1 {
			t.Fatal("same request repeated a negative owner refresh")
		}
		probes += count
	}
	if probes != placementCandidates || bits.OnesCount64(negative.placementRecovery.mask) != len(owners) {
		t.Fatal("negative refresh escaped shared owner budget or discarded recovery owners")
	}
}

func capacityHTTPInfo(next http.Handler, sequence *atomic.Uint64, change func(*nodeagent.NodeInfo)) http.Handler {
	return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
		response := httptest.NewRecorder()
		next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
		if response.Code != http.StatusOK {
			for key, values := range response.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(response.Code)
			_, _ = w.Write(response.Body.Bytes())
			return
		}
		var envelope map[string]json.RawMessage
		var info nodeagent.NodeInfo
		if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || json.Unmarshal(envelope["info"], &info) != nil {
			http.Error(w, "invalid fixture response", 500)
			return
		}
		info.Placement = capacityTestProjection(info, sequence.Add(1), 7000)
		if change != nil {
			change(&info)
		}
		envelope["info"], _ = json.Marshal(info)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(envelope)
	})
}
func TestCapacityOrdinaryHTTPUsesBudgetsAndStorageBeforeIdentity(t *testing.T) {
	var sequences [2]atomic.Uint64
	f := newControllerHTTPFixtureConfigured(t, func(index int, next http.Handler) http.Handler {
		return capacityHTTPInfo(next, &sequences[index], func(info *nodeagent.NodeInfo) {
			if index == 0 {
				info.Placement.Storage.Bindings = []string{"dataset-a"}
			}
		})
	}, 2, 2, func(cfg *Config) { cfg.PlacementProfile = "capacity-v1" })
	result := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-b","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	node, err := f.app.router.resolve(result["sandboxID"].(string))
	if err != nil || node.config.ID != "node-b" {
		t.Fatal("ordinary HTTP create ignored named storage eligibility")
	}
	f.engines[0].mu.Lock()
	count := len(f.engines[0].live)
	f.engines[0].mu.Unlock()
	if count != 0 {
		t.Fatal("ineligible owner received a node create")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+result["sandboxID"].(string), "", nil, http.StatusNoContent)
	f.app.router.mu.RLock()
	hints := len(f.app.router.selections)
	f.app.router.mu.RUnlock()
	if hints != 0 {
		t.Fatal("ordinary HTTP create retained selection beyond original completion boundary")
	}
}

func TestCapacityOrdinaryHTTPNotAcceptedUsesOnlyFourDistinctOwners(t *testing.T) {
	var sequences [6]atomic.Uint64
	var creates [6]atomic.Int32
	f := newControllerHTTPFixtureConfigured(t, func(index int, next http.Handler) http.Handler {
		observed := capacityHTTPInfo(next, &sequences[index], nil)
		return interceptObserverOperation(observed, "create", func(w http.ResponseWriter, r *http.Request) { creates[index].Add(1); observed.ServeHTTP(w, r) })
	}, 6, 1, func(cfg *Config) { cfg.PlacementProfile = "capacity-v1" })
	// Occupy the actual node gates while retaining the earlier advisory frames.
	// Every refusal below comes from real node admission, not a mocked verdict.
	for _, n := range f.app.router.nodes() {
		command, err := f.app.requestFor(n, 300)
		if err != nil {
			t.Fatal(err)
		}
		command.StorageMode = "none"
		command.EnvVars = map[string]string{"PRIVATE": "retained"}
		instance, err := n.service.Create(context.Background(), command)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := n.service.Remove(context.Background(), instance.ID); err != nil {
				t.Error(err)
			}
		})
	}
	for index := range creates {
		creates[index].Store(0)
	}
	f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusServiceUnavailable)
	total, distinct := int32(0), 0
	for index := range creates {
		count := creates[index].Load()
		total += count
		if count > 1 {
			t.Fatal("a definitively refused owner was retried")
		}
		if count == 1 {
			distinct++
		}
	}
	if total != placementCandidates || distinct != placementCandidates {
		t.Fatalf("ordinary retry escaped shared sample: total=%d distinct=%d", total, distinct)
	}
	f.app.router.mu.RLock()
	hints := len(f.app.router.selections)
	f.app.router.mu.RUnlock()
	if hints != 0 {
		t.Fatal("definitive ordinary refusals leaked selected work")
	}
}

func TestCapacityExactFitDoesNotDoubleDebitClaimsOrLocalWork(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		*v.AvailableCPUMilli = 1000
		*v.ClaimedCPUMilli = 1000
		*v.ActiveStartupClaims = 1
		*v.MemoryPoolBytes = 256 << 20
		*v.CommittedMemoryBytes = 128 << 20
		*v.PendingMemoryBytes = 128 << 20
		*v.AvailableMemoryBytes = 128 << 20
	})
	for range 2 {
		selected, complete, err := d.capacityCandidate(context.Background(), &capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}})
		if err != nil || selected != n {
			t.Fatalf("exact prospective fit was debited again: %v", err)
		}
		defer complete()
	}
	if n.outstanding != 2 || *n.placement.info.Capacity.Values.AvailableCPUMilli != 1000 || *n.placement.info.Capacity.Values.AvailableMemoryBytes != 128<<20 {
		t.Fatal("advisory selection mutated source budget")
	}
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		*v.CapacityCPUMilli = 1<<63 - 1
		*v.AvailableCPUMilli = (1<<63 - 1) / 2
		*v.MemoryPoolBytes = 1<<63 - 1
		*v.AvailableMemoryBytes = (1<<63 - 1) / 2
	})
	request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	rank, ok := d.rankCapacity(n, &request, time.Now())
	if !ok || rank.pressure != 5001 {
		t.Fatalf("checked fixed-point ranking overflowed: %+v %v", rank, ok)
	}
}

func TestCapacityObserverHTTPHeartbeatCannotMaskLatestInfoError(t *testing.T) {
	var sequence atomic.Uint64
	var armed atomic.Bool
	entered, unhold := make(chan struct{}), make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(unhold) }) }
	defer release()
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		observed := capacityHTTPInfo(next, &sequence, nil)
		return interceptObserverInfo(observed, func(w http.ResponseWriter, r *http.Request) {
			if armed.Load() {
				enterOnce.Do(func() { close(entered) })
				select {
				case <-unhold:
				case <-r.Context().Done():
					return
				}
				http.Error(w, "latest observation unavailable", 503)
				return
			}
			observed.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.PlacementProfile = "capacity-v1" })
	n := f.app.router.byID["node-a"]
	f.app.observeNode(context.Background(), n)
	armed.Store(true)
	done := make(chan struct{})
	go func() { f.app.observeNode(context.Background(), n); close(done) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("latest Info did not enter")
	}
	f.heartbeat(0)
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("latest Info error did not settle")
	}
	f.app.router.mu.RLock()
	positive := n.placement.info != nil
	f.app.router.mu.RUnlock()
	if positive {
		t.Fatal("heartbeat seen fence hid latest capacity error")
	}
	f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusServiceUnavailable)
	armed.Store(false)
	f.app.observeNode(context.Background(), n)
	created := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestCapacityObserverHTTPLateErrorCannotInvalidateNewerGeneration(t *testing.T) {
	var sequence atomic.Uint64
	var armed, held, blockRecovery atomic.Bool
	entered, unhold := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(unhold) }) }
	defer release()
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		observed := capacityHTTPInfo(next, &sequence, nil)
		return interceptObserverInfo(observed, func(w http.ResponseWriter, r *http.Request) {
			if blockRecovery.Load() {
				http.Error(w, "no recovery probe allowed", 503)
				return
			}
			if armed.Load() && held.CompareAndSwap(false, true) {
				close(entered)
				select {
				case <-unhold:
				case <-r.Context().Done():
					return
				}
				http.Error(w, "older request failed", 503)
				return
			}
			observed.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) { cfg.PlacementProfile = "capacity-v1" })
	n := f.app.router.byID["node-a"]
	armed.Store(true)
	done := make(chan struct{})
	go func() { f.app.observeNode(context.Background(), n); close(done) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("old Info did not enter")
	}
	f.app.observeNode(context.Background(), n)
	blockRecovery.Store(true)
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("older request did not settle")
	}
	created := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestCapacityProfileActivationAndFiniteConfiguration(t *testing.T) {
	base := Config{Listen: "127.0.0.1:0", ManagementBodyTimeoutSeconds: 2, TemplateID: "test", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, MaxInstances: 1, PortMin: 40000, PortMax: 40099, Worker: worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}, APIKeySHA256: strings.Repeat("a", 64)}
	for _, profile := range []string{"", "capacity-v1"} {
		cfg := base
		cfg.PlacementProfile = profile
		normalized, err := NormalizeConfigFields(cfg)
		if err != nil || normalized.PlacementProfile != profile {
			t.Fatalf("intentional placement activation changed: %q %v", profile, err)
		}
	}
	unsupported := base
	unsupported.PlacementProfile = "capacity-v2"
	if _, err := NormalizeConfigFields(unsupported); err == nil {
		t.Fatal("unsupported profile was silently enabled")
	}
	tooMany := base
	tooMany.PlacementProfile = "capacity-v1"
	tooMany.Nodes = make([]core.NodeConfig, nodeagent.PlacementMaxNodes+1)
	if _, err := NormalizeConfigFields(tooMany); err == nil {
		t.Fatal("capacity-v1 accepted an unbounded owner directory")
	}
	ports := base
	ports.PlacementProfile = "capacity-v1"
	for index := range nodeagent.PlacementMaxHTTPPorts + 1 {
		ports.HTTPPorts = append(ports.HTTPPorts, 8000+index)
	}
	if _, err := NormalizeConfigFields(ports); err == nil {
		t.Fatal("capacity-v1 accepted unsupported guest declarations")
	}
	bindings := base
	bindings.PlacementProfile = "capacity-v1"
	bindings.StorageBindings = make([]core.StorageBinding, nodeagent.PlacementMaxStorageBindings+1)
	if _, err := NormalizeConfigFields(bindings); err == nil {
		t.Fatal("capacity-v1 accepted unsupported storage declarations")
	}
}

func TestCapacityRankingLifetimeIsIndependentOfProducerSourceValidity(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		rtt        time.Duration
		receiptAge time.Duration
	}{
		{name: "Info RTT exceeds producer sampling window", rtt: 500 * time.Millisecond},
		{name: "receipt remains usable between five-second observer sweeps", rtt: 50 * time.Millisecond, receiptAge: 5 * time.Second},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			info := n.info
			info.Placement = capacityTestProjection(info, n.placement.sequence+1, 7000)
			*info.Placement.Capacity.Values.SourceMaxAgeMillis = 300
			*info.Placement.Capacity.Values.SampleAgeMillis = 50
			if err := nodeagent.ValidatePlacementInfo(info); err != nil {
				t.Fatal(err)
			}
			start, ok := d.beginObservation(n)
			if !ok {
				t.Fatal("fixture observation did not begin")
			}
			// The producer captured a valid 50 ms-old frame. Model transport
			// and local receipt age monotonically, without sleeping or implying
			// that these numeric protocol fixtures describe physical capacity.
			finished := time.Now().Add(-scenario.receiptAge)
			start.started = finished.Add(-scenario.rtt)
			d.mu.Lock()
			n.seen = finished
			d.acceptPlacement(n, info, start, finished)
			d.updatePlacementIndexes(n)
			d.mu.Unlock()
			request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
			selected, complete, err := d.capacityCandidate(context.Background(), &request)
			if err != nil || selected != n {
				t.Fatalf("valid captured capacity became UNKNOWN before ranking TTL: selected=%v err=%v negativeInfo=%d", selected, err, n.service.(*capacityTestService).calls.Load())
			}
			defer complete()
			if calls := n.service.(*capacityTestService).calls.Load(); calls != 0 {
				t.Fatalf("ranking within its own TTL required %d negative Info RPCs", calls)
			}
		})
	}
}

func TestCapacityRegisteredOwnerRecoveryPinsNonemptyHTTPDeclarations(t *testing.T) {
	var sequence atomic.Uint64
	var unavailable, mismatch atomic.Bool
	f := newControllerHTTPFixtureWithNodeConfiguration(t, func(_ int, next http.Handler) http.Handler {
		observed := capacityHTTPInfo(next, &sequence, func(info *nodeagent.NodeInfo) {
			if mismatch.Load() {
				info.HTTPPorts = []int{8081}
			}
		})
		return interceptObserverInfo(observed, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "registered owner temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			observed.ServeHTTP(w, r)
		})
	}, 1, 2, func(cfg *Config) {
		cfg.PlacementProfile = "capacity-v1"
	}, func(_ int, cfg *nodeagent.Config) {
		cfg.HTTPPorts = []int{8080}
		cfg.MaxInstances = 1
	})
	unavailable.Store(true)
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(context.Background(), f.app.cfg)
	if err != nil {
		t.Fatal(err)
	}
	tls, err := restarted.TLSConfig()
	if err != nil {
		restarted.Close()
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(restarted)
	endpoint.TLS = tls
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.app, f.server = restarted, endpoint
	n := restarted.router.byID["node-a"]
	restarted.router.mu.RLock()
	startupUnknown := !n.capabilityObserved && n.info.PoolIdentity == "" && n.info.NativeHomeIdentity == ""
	owner := n.info.Owner
	restarted.router.mu.RUnlock()
	if !startupUnknown || owner.Incarnation != f.heartbeats[0].Incarnation {
		t.Fatal("unavailable startup did not preserve the registered owner with unknown capabilities")
	}
	unavailable.Store(false)
	// First authenticate the returning node's custody/capabilities. Expected
	// PG pins alone cannot authorize pending-policy delivery.
	restarted.observeNode(context.Background(), n)
	restarted.applyPendingPolicy(context.Background(), n.config.ID)
	for range 3 {
		restarted.observeNode(context.Background(), n)
		restarted.router.mu.RLock()
		pinned := n.capabilityObserved && slices.Equal(n.info.HTTPPorts, []int{8080}) && n.info.Owner == owner && n.info.PoolIdentity != "" && n.info.NativeHomeIdentity != "" && n.placement.info != nil
		restarted.router.mu.RUnlock()
		if !pinned {
			t.Fatal("current-policy Info failed to establish or preserve nonempty HTTP capability pins")
		}
		created := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
		f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
	}
	mismatch.Store(true)
	restarted.observeNode(context.Background(), n)
	f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusServiceUnavailable)
	restarted.router.mu.RLock()
	unchanged := slices.Equal(n.info.HTTPPorts, []int{8080}) && n.info.Owner == owner && n.placement.info == nil
	restarted.router.mu.RUnlock()
	if !unchanged {
		t.Fatal("later mismatched HTTP declarations replaced the acquired pins or retained positive placement")
	}
	mismatch.Store(false)
	restarted.observeNode(context.Background(), n)
	created := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestCapacitySameIDReplacementRetiresOldSampleAndUsesFreshOwner(t *testing.T) {
	d, nodes := capacityTestRouter(t, nodeagent.PlacementMaxNodes)
	old := nodes[0]
	oldService := old.service.(*capacityTestService)
	for _, n := range nodes {
		if n != old {
			capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
				*info.Placement.Capacity.Values.AvailableCPUMilli = 999
			})
		}
	}
	stale := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	d.mu.Lock()
	d.sampleCapacity(&stale)
	d.mu.Unlock()
	if !slices.Contains(stale.nodes[:stale.count], old) {
		t.Fatal("fixture did not retain the old known-fit pointer in its bounded request sample")
	}

	info := old.info
	info.Placement = capacityTestProjection(info, 1, 7000)
	info.Placement.ResourceEpoch = strings.Repeat("c", 32)
	service := &capacityTestService{info: info, err: errors.New("replacement must not need a demand refresh")}
	replacement := &executionNode{config: old.config, info: info, service: service, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: old.policyVersion, maxSnapshots: old.maxSnapshots, capabilityObserved: true}
	// The directory is already full: replacement must reuse the configured
	// owner's slot rather than consuming a sixty-fifth membership.
	if err := d.install(replacement); err != nil {
		t.Fatal(err)
	}
	start, ok := d.beginObservation(replacement)
	if !ok || !d.recordObservation(replacement, info, d.cluster, start) {
		t.Fatal("replacement did not accept its fresh fully pinned observation")
	}
	selected, complete, err := d.capacityCandidate(context.Background(), &stale)
	if err == nil || selected != nil || complete != nil {
		if complete != nil {
			complete()
		}
		t.Fatal("request sampled before replacement dispatched its old known-fit pointer")
	}
	if oldService.calls.Load() != 0 || service.calls.Load() != 0 || old.outstanding != 0 || replacement.outstanding != 0 {
		t.Fatal("stale request redirected its owner budget or acquired work on a superseded pointer")
	}
	probes := int32(0)
	for _, n := range nodes {
		count := n.service.(*capacityTestService).calls.Load()
		if count > 1 {
			t.Fatal("stale request repeated a sampled owner's negative Info")
		}
		probes += count
	}
	if probes > placementCandidates || replacement.placementOrdinal != old.placementOrdinal || d.placementOwnerCount != nodeagent.PlacementMaxNodes || bits.OnesCount64(d.placementRecovery.mask) != nodeagent.PlacementMaxNodes {
		t.Fatal("replacement expanded configured-owner membership or the original bounded request")
	}

	// Start this independent sample at the replaced configured owner.
	d.placementDefault.next = uint64(replacement.placementOrdinal)
	fresh := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	selected, complete, err = d.capacityCandidate(context.Background(), &fresh)
	if err != nil || selected != replacement {
		t.Fatalf("new request did not use the replacement's fresh capacity: selected=%v err=%v", selected, err)
	}
	defer complete()
	rankingRequest := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	rank, fit := d.rankCapacity(replacement, &rankingRequest, time.Now())
	if !fit || rank.node != replacement {
		t.Fatal("replacement's fresh capacity was not ranked")
	}
	if oldService.calls.Load() != 0 || service.calls.Load() != 0 || old.outstanding != 0 || replacement.outstanding != 1 {
		t.Fatal("fresh replacement selection probed or retained work on the superseded pointer")
	}
}

func TestCapacityPublicPolicyActionsRequireFreshEvidenceAfterAppliedPolicyChanges(t *testing.T) {
	for _, test := range []struct{ name, profile string }{
		{name: "controller-first", profile: ""},
		{name: "capacity-v1", profile: "capacity-v1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			testPublicPolicyActionsAfterAppliedPolicyChanges(t, test.profile)
		})
	}
}

func testPublicPolicyActionsAfterAppliedPolicyChanges(t *testing.T, profile string) {
	// Numeric placement frames are protocol fixtures; owner, custody, policy
	// application, PG decisions and both HTTP roles remain real.
	var sequence, replaySequence atomic.Uint64
	var unavailable atomic.Bool
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		observed := capacityHTTPInfo(next, &sequence, func(info *nodeagent.NodeInfo) {
			if replay := replaySequence.Load(); replay != 0 {
				info.Placement.ResourceSequence = replay
			}
		})
		return interceptObserverInfo(observed, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "fresh placement temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			observed.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) {
		cfg.PlacementProfile = profile
		// Keep scheduled sweeps outside this explicit observation sequence.
		cfg.NodeLeaseSeconds = 300
	})
	n := f.app.router.byID["node-a"]
	// Startup applied policy after receiving its initial Info. Acquire genuine
	// current-policy v1 evidence without replacing the mutable cached envelope.
	f.app.observeNode(context.Background(), n)
	observed, err := n.service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNodeInfo(n.config, observed, f.app.cfg.ClusterID); err != nil {
		t.Fatalf("authenticated current-policy wire Info was invalid: %v", err)
	}
	initial := readDesiredNodePolicy(t, f)
	if observed.PolicyVersion != uint64(initial.Revision) || observed.Placement == nil {
		t.Fatal("fixture did not expose current applied capacity-v1 evidence")
	}
	created := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, http.StatusCreated)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
	f.app.router.mu.RLock()
	owner, pool, home := n.info.Owner, n.info.PoolIdentity, n.info.NativeHomeIdentity
	seen, resourceDeadline := n.seen, n.placement.resourceDeadline
	envelopeDeadline, acceptedSequence := n.placement.envelopeDeadline, n.placement.sequence
	f.app.router.mu.RUnlock()
	if owner != observed.Owner || pool != observed.PoolIdentity || home != observed.NativeHomeIdentity {
		t.Fatal("accepted placement did not retain the authenticated owner/custody")
	}
	unavailable.Store(true)
	path := "/internal/nodes/" + initial.ID
	assertApplied := func(actionID string, revision int64, draining bool) {
		t.Helper()
		history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/"+actionID, "", nil, http.StatusOK)
		if history["decision"] != "committed" || history["application"] != "applied" || history["relevance"] != "current" ||
			history["incarnation"] != owner.Incarnation || history["generation"] != float64(owner.Generation) ||
			history["poolIdentity"] != pool || history["nativeHomeIdentity"] != home {
			t.Fatalf("valid current-policy owner lost authoritative action ACK/custody after applied policy changes: %+v", history)
		}
		policy, ok := history["policy"].(map[string]any)
		if !ok || policy["revision"] != float64(revision) || policy["draining"] != draining {
			t.Fatalf("action lost its exact committed policy: %+v", history)
		}
		f.app.router.mu.RLock()
		unchanged := n.info.Owner == owner && n.info.PoolIdentity == pool && n.info.NativeHomeIdentity == home &&
			n.info.PolicyVersion == uint64(revision) && n.placement.info == nil && n.seen == seen &&
			n.placement.resourceDeadline == resourceDeadline && n.placement.envelopeDeadline == envelopeDeadline &&
			n.placement.sequence == acceptedSequence
		f.app.router.mu.RUnlock()
		if !unchanged {
			t.Fatal("policy ACK replaced observed pins, renewed freshness, or retained old-policy placement")
		}
	}
	f.request(f.admin, http.MethodPost, path+"/drain", identifiedNodePolicyBody(t, "capacity-current-drain", initial), nil, http.StatusNoContent)
	draining := readDesiredNodePolicy(t, f)
	if draining.Revision != initial.Revision+1 || draining.State != "draining" {
		t.Fatal("drain did not commit exactly one new desired revision")
	}
	assertApplied("capacity-current-drain", draining.Revision, true)
	body := `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`
	f.request(f.public, http.MethodPost, "/v2/sandboxes", body, nil, http.StatusServiceUnavailable)
	f.request(f.admin, http.MethodPost, path+"/ready", identifiedNodePolicyBody(t, "capacity-current-ready", draining), nil, http.StatusNoContent)
	ready := readDesiredNodePolicy(t, f)
	if ready.Revision != draining.Revision+1 || ready.State != "ready" {
		t.Fatal("ready did not commit exactly one new desired revision")
	}
	assertApplied("capacity-current-ready", ready.Revision, false)
	if profile == "" {
		// Controller-first rollout still receives versioned wire Placement,
		// but the existing selector must not start consuming its freshness.
		// A successful ready ACK is sufficient while new Info is unavailable.
		recovered := f.request(f.public, http.MethodPost, "/v2/sandboxes", body, nil, http.StatusCreated)
		resolved, err := f.app.router.resolve(recovered["sandboxID"].(string))
		if err != nil || resolved != n {
			t.Fatal("controller-first ready changed the selected owner")
		}
		f.request(f.public, http.MethodDelete, "/sandboxes/"+recovered["sandboxID"].(string), "", nil, http.StatusNoContent)
		return
	}
	f.request(f.public, http.MethodPost, "/v2/sandboxes", body, nil, http.StatusServiceUnavailable)
	// A new current-policy gate on a replayed resource frame cannot restore
	// capacity invalidated by either policy transition.
	replaySequence.Store(acceptedSequence)
	unavailable.Store(false)
	f.app.observeNode(context.Background(), n)
	f.request(f.public, http.MethodPost, "/v2/sandboxes", body, nil, http.StatusServiceUnavailable)
	replaySequence.Store(0)
	f.app.observeNode(context.Background(), n)
	recovered := f.request(f.public, http.MethodPost, "/v2/sandboxes", body, nil, http.StatusCreated)
	resolved, err := f.app.router.resolve(recovered["sandboxID"].(string))
	if err != nil || resolved != n {
		t.Fatal("fresh current-policy evidence changed the selected owner")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+recovered["sandboxID"].(string), "", nil, http.StatusNoContent)
}

func TestCapacityCandidateCoalescesConcurrentDemandRefreshes(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	// Mark cached capacity saturated (0 available RAM) so all concurrent creates
	// enter the on-demand refresh path simultaneously.
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		*info.Placement.Capacity.Values.AvailableMemoryBytes = 0
	})
	fresh := n.info
	fresh.Placement = capacityTestProjection(fresh, n.placement.sequence+1, 7000)
	svc := n.service.(*capacityTestService)
	svc.info = fresh
	svc.err = nil
	svc.delay = 25 * time.Millisecond

	const concurrency = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
			got, complete, err := d.capacityCandidate(context.Background(), &req)
			if err != nil {
				errs <- err
				return
			}
			if got != n {
				errs <- fmt.Errorf("unexpected node %v", got)
				complete()
				return
			}
			complete()
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent demand refresh failed: %v", err)
	}
	if calls := svc.calls.Load(); calls != 1 {
		t.Fatalf("expected coalesced single Info() call, got %d", calls)
	}
}
