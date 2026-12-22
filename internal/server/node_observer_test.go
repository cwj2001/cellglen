package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

// Intercept only Info at the authenticated node transport boundary. Execution
// requests still reach the real node journal and controller fixture engine.
func interceptObserverInfo(next http.Handler, info http.HandlerFunc) http.Handler {
	return interceptObserverOperation(next, "info", info)
}

func interceptObserverOperation(next http.Handler, operation string, intercept http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/commands" {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			http.Error(w, "request unavailable", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var command struct {
			Operation string `json:"operation"`
		}
		if json.Unmarshal(body, &command) == nil && command.Operation == operation {
			intercept(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestControllerRemoteObservationRenewsAndRecoversExpiredAdmissionWithoutHeartbeat(t *testing.T) {
	var unavailable atomic.Bool
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(cfg *Config) {
		cfg.NodeLeaseSeconds = 3
	})

	registered := observerAdminNode(t, f).LastHeartbeat
	// The fixture supplies explicit real host-admission inputs. After its single
	// registration heartbeat, freshness must come from controller-initiated Info.
	time.Sleep(4 * time.Second)
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	first := f.create(http.StatusCreated)["sandboxID"].(string)
	renewed := observerAdminNode(t, f)
	if !renewed.LastHeartbeat.After(registered) || !renewed.LeaseUntil.After(time.Now()) {
		t.Fatal("controller admission succeeded without advancing its public observation lease")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+first, "", nil, http.StatusNoContent)

	unavailable.Store(true)
	// Include the observation deadline as well as the full lease, so an Info
	// already in flight cannot leave an accidentally fresh owner at assertion.
	time.Sleep(6 * time.Second)
	f.create(http.StatusServiceUnavailable)

	before := observerAdminNode(t, f).LastHeartbeat
	unavailable.Store(false)
	awaitObserverFresh(t, f, before)
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	second := f.create(http.StatusCreated)["sandboxID"].(string)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+second, "", nil, http.StatusNoContent)
}

func observerAdminNode(t *testing.T, f *controllerHTTPFixture) core.Node {
	t.Helper()
	nodes := observerAdminNodes(t, f)
	if len(nodes) != 1 {
		t.Fatal("fixture does not have exactly one installed owner")
	}
	return nodes[0]
}

func observerAdminNodes(t *testing.T, f *controllerHTTPFixture) []core.Node {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, f.server.URL+"/internal/nodes", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := f.admin.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var nodes []core.Node
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&nodes) != nil {
		t.Fatal("authenticated node observation view unavailable")
	}
	return nodes
}

func awaitObserverFresh(t *testing.T, f *controllerHTTPFixture, before time.Time) core.Node {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for {
		node := observerAdminNode(t, f)
		if node.Incarnation != f.heartbeats[0].Incarnation {
			t.Fatal("authenticated observation replaced the installed owner")
		}
		if node.LastHeartbeat.After(before) && node.LeaseUntil.After(time.Now()) {
			return node
		}
		if time.Now().After(deadline) {
			t.Fatal("authenticated observation did not restore public admission freshness")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func awaitObserverEvent(t *testing.T, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(6 * time.Second):
		t.Fatal("authenticated observation did not reach the expected transport boundary")
	}
}

func writeObserverResponse(w http.ResponseWriter, response *httptest.ResponseRecorder) {
	for key, values := range response.Header() {
		w.Header()[key] = values
	}
	w.WriteHeader(response.Code)
	_, _ = w.Write(response.Body.Bytes())
}

func TestControllerUnavailableRemoteObservationExpiresAdmissionButPreservesExistingRoute(t *testing.T) {
	var unavailable atomic.Bool
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	unavailable.Store(true)
	time.Sleep(6 * time.Second)
	if observerAdminNode(t, f).LeaseUntil.After(time.Now()) {
		t.Fatal("unavailable observation retained a fresh admission lease")
	}
	f.create(http.StatusServiceUnavailable)
	f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestControllerRemoteObservationRejectsMismatchedEvidence(t *testing.T) {
	cases := []struct {
		name   string
		change func(*nodeagent.NodeInfo)
	}{
		{"owner-node", func(info *nodeagent.NodeInfo) { info.Owner.NodeID = "replacement" }},
		{"owner-incarnation", func(info *nodeagent.NodeInfo) { info.Owner.Incarnation = "replacement" }},
		{"owner-generation", func(info *nodeagent.NodeInfo) { info.Owner.Generation++ }},
		{"route", func(info *nodeagent.NodeInfo) { info.RouteTag = "replacement" }},
		{"pool", func(info *nodeagent.NodeInfo) { info.PoolIdentity = "replacement" }},
		{"missing-pool", func(info *nodeagent.NodeInfo) { info.PoolIdentity = "" }},
		{"native-home", func(info *nodeagent.NodeInfo) { info.NativeHomeIdentity = "replacement" }},
		{"missing-native-home", func(info *nodeagent.NodeInfo) { info.NativeHomeIdentity = "" }},
		{"heartbeat-owner", func(info *nodeagent.NodeInfo) { info.Heartbeat.ID = "replacement" }},
		{"heartbeat-incarnation", func(info *nodeagent.NodeInfo) { info.Heartbeat.Incarnation = "replacement" }},
		{"template", func(info *nodeagent.NodeInfo) { info.Heartbeat.TemplateID = "replacement" }},
		{"cpu", func(info *nodeagent.NodeInfo) { info.Heartbeat.CPUCount++ }},
		{"memory", func(info *nodeagent.NodeInfo) { info.Heartbeat.MemoryMB++ }},
		{"disk", func(info *nodeagent.NodeInfo) { info.Heartbeat.DiskSizeMB++ }},
		{"port-min", func(info *nodeagent.NodeInfo) { info.PortMin++ }},
		{"port-max", func(info *nodeagent.NodeInfo) { info.PortMax++ }},
		{"policy-revision", func(info *nodeagent.NodeInfo) { info.PolicyVersion++ }},
		{"instance-limit", func(info *nodeagent.NodeInfo) { info.MaxInstances++ }},
		{"snapshot-limit", func(info *nodeagent.NodeInfo) { info.MaxSnapshots++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var armed atomic.Bool
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
					if !armed.Load() {
						next.ServeHTTP(w, r)
						return
					}
					response := httptest.NewRecorder()
					next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
					var envelope map[string]json.RawMessage
					var info nodeagent.NodeInfo
					if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || json.Unmarshal(envelope["info"], &info) != nil {
						http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
						return
					}
					tc.change(&info)
					envelope["info"], _ = json.Marshal(info)
					body, _ := json.Marshal(envelope)
					response.Body.Reset()
					_, _ = response.Body.Write(body)
					writeObserverResponse(w, response)
				})
			}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
			id := f.create(http.StatusCreated)["sandboxID"].(string)
			armed.Store(true)
			time.Sleep(6 * time.Second)
			node := observerAdminNode(t, f)
			if node.LeaseUntil.After(time.Now()) || node.Incarnation != f.heartbeats[0].Incarnation {
				t.Fatal("mismatched evidence renewed freshness or replaced the installed owner")
			}
			f.create(http.StatusServiceUnavailable)
			f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
			f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
		})
	}
}

func TestControllerDelayedRemoteInfoCannotUndoDrainOrUnknownPolicy(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		name := "drain"
		if unknown {
			name = "unknown-policy"
		}
		t.Run(name, func(t *testing.T) {
			var armed, held, following atomic.Bool
			captured := make(chan nodeagent.NodeInfo, 1)
			release := make(chan struct{})
			delivered := make(chan struct{})
			nextSweep := make(chan struct{})
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
					if !armed.Load() {
						next.ServeHTTP(w, r)
						return
					}
					if !held.CompareAndSwap(false, true) {
						if following.CompareAndSwap(false, true) {
							close(nextSweep)
						}
						http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
						return
					}
					response := httptest.NewRecorder()
					next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
					var envelope struct {
						Info nodeagent.NodeInfo `json:"info"`
					}
					_ = json.Unmarshal(response.Body.Bytes(), &envelope)
					captured <- envelope.Info
					select {
					case <-release:
						writeObserverResponse(w, response)
						close(delivered)
					case <-r.Context().Done():
					}
				})
			}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
			id := f.create(http.StatusCreated)["sandboxID"].(string)
			requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
			armed.Store(true)
			select {
			case info := <-captured:
				if !info.Heartbeat.Accepting {
					t.Fatal("fixture did not supply admissible pre-drain evidence")
				}
			case <-time.After(6 * time.Second):
				t.Fatal("controller did not begin a delayed authenticated observation")
			}
			before := observerAdminNode(t, f).LastHeartbeat
			if unknown {
				policy := readDesiredNodePolicy(t, f)
				if err := f.app.policy.Close(); err != nil {
					t.Fatal(err)
				}
				f.request(f.admin, http.MethodPost, "/internal/nodes/"+policy.ID+"/drain", nodePolicyRequestBody(policy), nil, http.StatusServiceUnavailable)
			} else {
				f.state(0, "drain")
			}
			close(release)
			awaitObserverEvent(t, delivered)
			awaitObserverEvent(t, nextSweep)
			node := observerAdminNode(t, f)
			if node.State != core.NodeDraining {
				t.Fatal("delayed Info cleared the drain/unknown-policy guard")
			}
			if !unknown && !node.LastHeartbeat.Equal(before) {
				t.Fatal("old applied-policy Info renewed newer admission evidence")
			}
			f.create(http.StatusServiceUnavailable)
			f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
			f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
		})
	}
}

func TestObserveNodesSlowSiblingAndDirectoryChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, nodes := capacityTestRouter(t, 2)
		s := &Server{sandboxGateway: &sandboxGateway{router: d, cfg: Config{ClusterID: d.cluster, NodeLeaseSeconds: 3}}, observeDone: make(chan struct{})}
		healthy := nodes[1].service.(*capacityTestService)
		healthy.err = nil
		started, stopped := make(chan struct{}), make(chan struct{})
		nodes[0].service = &catalogInfoService{info: func(ctx context.Context) (nodeagent.NodeInfo, error) {
			if tc, ok := observability.TraceContextFromContext(ctx); !ok || tc.IsSampled() {
				t.Error("background Info needs an explicit unsampled trace")
			}
			close(started)
			<-ctx.Done()
			close(stopped)
			return nodeagent.NodeInfo{}, ctx.Err()
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go s.observeNodes(ctx)
		<-started
		time.Sleep(1400 * time.Millisecond)
		synctest.Wait()
		if healthy.calls.Load() < 2 {
			t.Fatal("healthy owner waited for the hung owner's first Info")
		}
		d.mu.Lock()
		d.removeRegisteredNode(nodes[0])
		d.mu.Unlock()
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("removal did not cancel in-flight Info")
		}
		replacement := &capacityTestService{info: healthy.info}
		n := &executionNode{config: nodes[1].config, info: healthy.info, service: replacement, registered: true}
		if err := d.install(n); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if replacement.calls.Load() != 1 {
			t.Fatal("new owner did not receive an immediate observation")
		}
		before := healthy.calls.Load()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if healthy.calls.Load() != before || replacement.calls.Load() < 2 {
			t.Fatal("observer did not follow the replacement owner")
		}
		cancel()
		<-s.observeDone
	})
}

func TestControllerRemoteObservationBoundsSlowOwnersWithoutOverlapOrRoutingLock(t *testing.T) {
	const owners = 10
	var armed atomic.Bool
	var active, maximum atomic.Int32
	var overlap atomic.Bool
	var perOwner [owners]atomic.Int32
	var visits [owners]atomic.Int32
	entered := make(chan struct{}, 64)
	f := newControllerHTTPFixtureConfigured(t, func(index int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if !armed.Load() {
				next.ServeHTTP(w, r)
				return
			}
			visits[index].Add(1)
			if perOwner[index].Add(1) != 1 {
				overlap.Store(true)
			}
			defer perOwner[index].Add(-1)
			current := active.Add(1)
			defer active.Add(-1)
			for previous := maximum.Load(); current > previous; previous = maximum.Load() {
				if maximum.CompareAndSwap(previous, current) {
					break
				}
			}
			select {
			case entered <- struct{}{}:
			default:
			}
			delay := time.NewTimer(1500 * time.Millisecond)
			defer delay.Stop()
			select {
			case <-delay.C:
				next.ServeHTTP(w, r)
			case <-r.Context().Done():
			}
		})
	}, owners, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	armed.Store(true)
	for range owners {
		awaitObserverEvent(t, entered)
	}
	// Existing ownership routing must remain usable while every owner is
	// blocked on Info. The management request has its own short deadline.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, f.server.URL+"/sandboxes/"+id, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal("slow observation obstructed pinned ownership routing:", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("existing route status=%d", response.StatusCode)
	}
	// Exercise multiple lease ticks, not just startup fanout.
	time.Sleep(6 * time.Second)
	if maximum.Load() > owners || overlap.Load() {
		t.Fatalf("unbounded or overlapping Info: maximum=%d overlap=%v", maximum.Load(), overlap.Load())
	}
	for index := range owners {
		if visits[index].Load() == 0 {
			t.Fatalf("slow sweep never visited installed owner %d", index)
		}
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestControllerRemoteObservationCancellationAndCloseJoinActiveRequests(t *testing.T) {
	for _, parentCancellation := range []bool{false, true} {
		name := "close"
		if parentCancellation {
			name = "parent-cancellation"
		}
		t.Run(name, func(t *testing.T) {
			var armed atomic.Bool
			entered := make(chan struct{}, 1)
			cancelled := make(chan struct{}, 1)
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
					if !armed.Load() {
						next.ServeHTTP(w, r)
						return
					}
					entered <- struct{}{}
					<-r.Context().Done()
					cancelled <- struct{}{}
				})
			}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
			var cancelParent context.CancelFunc
			if parentCancellation {
				if err := f.app.Close(); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				cancelParent = cancel
				t.Cleanup(cancel)
				app, err := New(ctx, f.app.cfg)
				if err != nil {
					t.Fatal(err)
				}
				tls, err := app.TLSConfig()
				if err != nil {
					app.Close()
					t.Fatal(err)
				}
				endpoint := httptest.NewUnstartedServer(app)
				endpoint.TLS = tls
				endpoint.StartTLS()
				t.Cleanup(endpoint.Close)
				f.app, f.server = app, endpoint
			}
			id := f.create(http.StatusCreated)["sandboxID"].(string)
			// Remove while the owner is still reachable: Close only concerns
			// observation lifecycle, not an invented guest-shutdown operation.
			f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
			armed.Store(true)
			awaitObserverEvent(t, entered)
			if cancelParent != nil {
				cancelParent()
			}
			closed := make(chan error, 1)
			go func() { closed <- f.app.Close() }()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("Close waited for the observation timeout instead of cancellation")
			}
			awaitObserverEvent(t, cancelled)
			select {
			case <-entered:
				t.Fatal("a new authenticated observation started after shutdown")
			case <-time.After(1200 * time.Millisecond):
			}
		})
	}
}

func observerNodeClient(t *testing.T, f *controllerHTTPFixture) *nodeagent.Client {
	t.Helper()
	cfg := f.app.cfg
	node := cfg.Nodes[0]
	client, err := nodeagent.NewClient(nodeagent.ClientConfig{
		Address: node.Address, NodeID: node.ID, Incarnation: f.heartbeats[0].Incarnation, Generation: 1,
		ClusterID: cfg.ClusterID, ControllerIdentity: cfg.ControllerIdentity, TLS: *cfg.TLS, Worker: cfg.Worker,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestControllerRemoteObservationAppliesPendingPolicyOnlyForPinnedIdentity(t *testing.T) {
	for _, wrongPool := range []bool{false, true} {
		name := "old-revision-and-limits"
		if wrongPool {
			name = "wrong-pool"
		}
		t.Run(name, func(t *testing.T) {
			var failPolicy, armed atomic.Bool
			var oldRevision atomic.Uint64
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				policy := interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
					if failPolicy.Load() {
						http.Error(w, "policy unavailable", http.StatusServiceUnavailable)
						return
					}
					next.ServeHTTP(w, r)
				})
				return interceptObserverInfo(policy, func(w http.ResponseWriter, r *http.Request) {
					if !armed.Load() {
						next.ServeHTTP(w, r)
						return
					}
					response := httptest.NewRecorder()
					next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
					var envelope map[string]json.RawMessage
					var info nodeagent.NodeInfo
					if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || json.Unmarshal(envelope["info"], &info) != nil {
						http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
						return
					}
					if wrongPool {
						info.PoolIdentity = "replacement"
					}
					// Old policy limits are not an identity mismatch. They must
					// not prevent the stored desired policy from being applied.
					if info.PolicyVersion == oldRevision.Load() {
						info.MaxSnapshots++
					}
					envelope["info"], _ = json.Marshal(info)
					body, _ := json.Marshal(envelope)
					response.Body.Reset()
					_, _ = response.Body.Write(body)
					writeObserverResponse(w, response)
				})
			}, 1, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
			client := observerNodeClient(t, f)
			before, err := client.Info(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			oldRevision.Store(before.PolicyVersion)
			failPolicy.Store(true)
			armed.Store(true)
			f.state(0, "drain")
			failPolicy.Store(false)
			f.create(http.StatusServiceUnavailable)
			if wrongPool {
				time.Sleep(6 * time.Second)
				info, err := client.Info(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if info.PolicyVersion != before.PolicyVersion {
					t.Fatal("controller applied pending policy using a mismatched physical pool")
				}
				return
			}
			deadline := time.Now().Add(6 * time.Second)
			for {
				info, err := client.Info(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if info.PolicyVersion > before.PolicyVersion {
					if info.Heartbeat.Accepting {
						t.Fatal("real node applied revision without its pending drain payload")
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("old revision/limits prevented pending policy convergence")
				}
				time.Sleep(20 * time.Millisecond)
			}
			f.create(http.StatusServiceUnavailable)
		})
	}
}

func TestControllerRemoteObservationRecoversRegisteredOwnerUnavailableAtStartup(t *testing.T) {
	var unavailable atomic.Bool
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	unavailable.Store(true)
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), f.app.cfg)
	if err != nil {
		t.Fatal(err)
	}
	tls, err := app.TLSConfig()
	if err != nil {
		app.Close()
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(app)
	endpoint.TLS = tls
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.app, f.server = app, endpoint
	node := observerAdminNode(t, f)
	if !node.LastHeartbeat.IsZero() || node.LeaseUntil.After(time.Now()) || node.Incarnation != f.heartbeats[0].Incarnation {
		t.Fatal("startup invented fresh evidence or replaced the registered owner")
	}
	f.create(http.StatusServiceUnavailable)
	f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	unavailable.Store(false)
	node = awaitObserverFresh(t, f, node.LastHeartbeat)
	f.request(f.public, http.MethodGet, "/v1/diagnostics/nodes/"+node.ID, "", nil, http.StatusOK)
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	second := f.create(http.StatusCreated)["sandboxID"].(string)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+second, "", nil, http.StatusNoContent)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestControllerSlowRemoteObservationDoesNotExpireHealthyAdmission(t *testing.T) {
	var armed atomic.Bool
	entered := make(chan struct{}, 8)
	f := newControllerHTTPFixtureConfigured(t, func(index int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if index == 0 && armed.Load() {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 2, 1, func(cfg *Config) { cfg.NodeLeaseSeconds = 3 })
	f.state(0, "drain")
	armed.Store(true)
	awaitObserverEvent(t, entered)
	time.Sleep(4 * time.Second)
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	// The slow owner is explicitly drained, so success proves the other
	// authenticated owner remained admissible without registration heartbeats.
	f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestControllerAdminNodesTracksActiveInstancesAndRejectsNegativeHeartbeat(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)

	node := observerAdminNode(t, f)
	if node.ActiveInstances != 0 {
		t.Fatalf("expected 0 active instances before create, got %d", node.ActiveInstances)
	}
	// Reject negative activeInstances on /internal/nodes/heartbeat.
	badHB := f.heartbeats[0]
	badHB.ActiveInstances = -1
	rawBad, _ := json.Marshal(badHB)
	req, err := http.NewRequest(http.MethodPost, f.server.URL+"/internal/nodes/heartbeat", bytes.NewReader(rawBad))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(nodeagent.HeaderClusterID, f.app.cfg.ClusterID)
	req.Header.Set(nodeagent.HeaderNodeID, badHB.ID)
	req.Header.Set(nodeagent.HeaderIncarnation, badHB.Incarnation)
	req.Header.Set(nodeagent.HeaderGeneration, "0")
	resp, err := f.nodeClients[0].Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for negative activeInstances heartbeat, got %d", resp.StatusCode)
	}

	id := f.create(http.StatusCreated)["sandboxID"].(string)
	// Refresh via observer and verify ActiveInstances == 1 in /internal/nodes.
	n := f.app.router.nodes()[0]
	f.app.observeNode(context.Background(), n)
	node = observerAdminNode(t, f)
	if node.ActiveInstances != 1 {
		t.Fatalf("expected activeInstances=1 while sandbox is running, got %d", node.ActiveInstances)
	}
	// ProveQuiescent / describe(prove=true) must also report ActiveInstances == 1.
	proved, err := nodeagent.ProveQuiescent(context.Background(), n.service)
	if err != nil || proved.Heartbeat.ActiveInstances != 1 || proved.Quiescent {
		t.Fatalf("expected ProveQuiescent Heartbeat.ActiveInstances=1 Quiescent=false, got %+v err=%v", proved, err)
	}
	// Also verify POST /internal/nodes/heartbeat updates ActiveInstances directly.
	hb := proved.Heartbeat
	rawHB, _ := json.Marshal(hb)
	hbReq, err := http.NewRequest(http.MethodPost, f.server.URL+"/internal/nodes/heartbeat", bytes.NewReader(rawHB))
	if err != nil {
		t.Fatal(err)
	}
	hbReq.Header.Set("Content-Type", "application/json")
	hbReq.Header.Set(nodeagent.HeaderClusterID, f.app.cfg.ClusterID)
	hbReq.Header.Set(nodeagent.HeaderNodeID, hb.ID)
	hbReq.Header.Set(nodeagent.HeaderIncarnation, hb.Incarnation)
	hbReq.Header.Set(nodeagent.HeaderGeneration, "0")
	hbResp, err := f.nodeClients[0].Do(hbReq)
	if err != nil {
		t.Fatal(err)
	}
	var hbNode core.Node
	if hbResp.StatusCode != http.StatusOK || json.NewDecoder(hbResp.Body).Decode(&hbNode) != nil || hbNode.ActiveInstances != 1 {
		hbResp.Body.Close()
		t.Fatalf("expected heartbeat response activeInstances=1, got status=%d node=%+v", hbResp.StatusCode, hbNode)
	}
	hbResp.Body.Close()

	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
	f.app.observeNode(context.Background(), n)
	node = observerAdminNode(t, f)
	if node.ActiveInstances != 0 {
		t.Fatalf("expected activeInstances=0 after sandbox delete, got %d", node.ActiveInstances)
	}
}
