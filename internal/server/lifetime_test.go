package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

func lifetimeHTTP(t *testing.T, f *controllerHTTPFixture, path, body string, ids []string, want int) http.Header {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", f.key)
	for _, id := range ids {
		request.Header.Add(lifetimeOperationHeader, id)
	}
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != want {
		t.Fatalf("lifetime status=%d want=%d read=%v", response.StatusCode, want, err)
	}
	if want == 204 && len(data) != 0 {
		t.Fatal("timeout 204 carried a body")
	}
	return response.Header
}

type connectRefreshFailureService struct {
	*spawnNodeFixture
}

func (s *connectRefreshFailureService) SetTimeout(ctx context.Context, q nodeagent.TimeoutRequest) (core.Instance, error) {
	i, err := s.spawnNodeFixture.SetTimeout(ctx, q)
	if err != nil {
		return i, err
	}
	failed := i
	failed.State, failed.ErrorCode, failed.AccessToken = "failed", "oom_killed", ""
	s.mu.Lock()
	s.instances[q.ID] = failed
	s.mu.Unlock()
	return i, nil
}

func TestConnectRefusesFailureAfterLifetimeUpdate(t *testing.T) {
	for _, state := range []string{"running", "paused"} {
		t.Run(state, func(t *testing.T) {
			s, svc := newSpawnFixture(t)
			id := spawnAdminCreate(t, s, `{}`)
			guest := svc.instances[id]
			guest.State = state
			svc.instances[id] = guest
			s.router.nodes()[0].service = &connectRefreshFailureService{spawnNodeFixture: svc}

			w := spawnRequest(t, s, "POST", "/v2/sandboxes/"+id+"/connect", `{"timeout":20}`, http.StatusGone, "X-API-KEY", spawnTestAPIKey)
			var body struct {
				ErrorCode string `json:"error_code"`
				Token     string `json:"envdAccessToken"`
			}
			if w.Header().Get(lifetimeOutcomeHeader) != "succeeded" || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
				body.ErrorCode != "sandbox_oom_killed" || body.Token != "" {
				t.Fatalf("connect lost the lifetime outcome or returned a stale descriptor: %v %s", w.Header(), w.Body)
			}
		})
	}
}

func TestLifetimeHTTPSValidatesLeaseUpdates(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	path := "/sandboxes/" + id + "/timeout"
	before := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	f.request(f.public, "POST", path, `{"timeout":60}`, map[string]string{"X-API-KEY": "wrong"}, 401)
	for _, body := range []string{`{}`, `{"timeout":null}`, `{"timeout":0}`, `{"timeout":601}`, `{"timeout":1.5}`, `{"timeout":60,"memory":false}`} {
		lifetimeHTTP(t, f, path, body, nil, 400)
	}
	for _, ids := range [][]string{{""}, {"bad id"}, {strings.Repeat("a", 201)}, {"a", "b"}} {
		lifetimeHTTP(t, f, path, `{"timeout":60}`, ids, 400)
	}
	header := lifetimeHTTP(t, f, path, `{"timeout":60}`, nil, 204)
	if !lifetimeOperationIdentity.MatchString(header.Get(lifetimeOperationHeader)) {
		t.Fatal("generated operation identity missing on success")
	}
	lifetimeHTTP(t, f, "/v2/sandboxes/"+id+"/connect", `{"timeout":60}`, []string{"supported-shape"}, 200)
	lifetimeHTTP(t, f, "/v2/sandboxes/"+id+"/connect", `{"memory":false}`, nil, 400)
	f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 200)
	after := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	if before["endAt"] != after["endAt"] || before["startedAt"] != after["startedAt"] {
		t.Fatal("shorter requests changed the existing lease")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestLifetimeHTTPSExtendConnectAndReplay(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	path, connect := "/sandboxes/"+id+"/timeout", "/v2/sandboxes/"+id+"/connect"
	before, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	// Both timeout and connect extend the same journal-backed lease.
	lifetimeHTTP(t, f, connect, `{"timeout":1}`, []string{"bridge"}, 200)
	bridged, err := f.app.owned(context.Background(), id)
	if err != nil || !bridged.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatal("connect shortened the existing lease")
	}
	header := lifetimeHTTP(t, f, path, `{"timeout":5}`, []string{"replace"}, 204)
	if header.Get(lifetimeOperationHeader) != "replace" || header.Get(lifetimeOutcomeHeader) != "succeeded" {
		t.Fatal("successful timeout identity/outcome missing")
	}
	short, err := f.app.owned(context.Background(), id)
	if err != nil || !short.ExpiresAt.Equal(before.ExpiresAt) || short.ID != before.ID || short.Owner != before.Owner || short.AccessToken != before.AccessToken || !short.CreatedAt.Equal(before.CreatedAt) {
		t.Fatal("short timeout changed the existing execution or lease")
	}
	want := before
	want.ExpiresAt = short.ExpiresAt
	if !reflect.DeepEqual(short, want) {
		t.Fatal("lifetime update changed owner, ports, maps, geometry or canonical creation identity")
	}
	lifetimeHTTP(t, f, path, `{"timeout":5}`, []string{"replace"}, 204)
	lifetimeHTTP(t, f, path, `{"timeout":6}`, []string{"replace"}, 409)
	lifetimeHTTP(t, f, connect, `{"timeout":5}`, []string{"replace"}, 200)
	replayed, err := f.app.owned(context.Background(), id)
	if err != nil || !replayed.ExpiresAt.Equal(short.ExpiresAt) {
		t.Fatal("replay recalculated target")
	}
	lifetimeHTTP(t, f, connect, `{"timeout":400}`, []string{"extend"}, 200)
	extended, err := f.app.owned(context.Background(), id)
	if err != nil || !extended.ExpiresAt.After(short.ExpiresAt) {
		t.Fatal("connect did not extend")
	}
	lifetimeHTTP(t, f, connect, `{"timeout":1}`, []string{"no-shorten"}, 200)
	f.request(f.public, "POST", connect, `{}`, nil, 200)
	unchanged, err := f.app.owned(context.Background(), id)
	if err != nil || !unchanged.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatal("short/omitted connect changed expiry")
	}
	active, err := f.app.router.catalogWithStatus(context.Background(), false, false)
	if err != nil || len(active.Instances) != 1 {
		t.Fatal("lifetime changes allocated or hid the running SID")
	}
	header = lifetimeHTTP(t, f, path, `{"timeout":1}`, nil, 204)
	operation := header.Get(lifetimeOperationHeader)
	if !lifetimeOperationIdentity.MatchString(operation) {
		t.Fatal("missing generated operation identity")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestLifetimeHTTPSMissingVersionPreservesKnownSuccess(t *testing.T) {
	f := newControllerHTTPFixture(t)
	native := f.engines[0]
	native.mu.Lock()
	native.version = ""
	native.mu.Unlock()
	f.create(http.StatusConflict)
	native.mu.Lock()
	var id string
	for candidate := range native.live {
		id = candidate
	}
	native.mu.Unlock()
	if id == "" {
		t.Fatal("descriptor refusal lost accepted execution")
	}
	before, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	header := lifetimeHTTP(t, f, "/sandboxes/"+id+"/timeout", `{"timeout":60}`, []string{"missing-version-timeout"}, http.StatusNoContent)
	if header.Get(lifetimeOutcomeHeader) != "succeeded" {
		t.Fatal("optional version erased known timeout success")
	}
	path := "/v2/sandboxes/" + id + "/connect"
	for range 2 {
		header = lifetimeHTTP(t, f, path, `{"timeout":400}`, []string{"missing-version-connect"}, http.StatusConflict)
		if header.Get(lifetimeOutcomeHeader) != "succeeded" {
			t.Fatal("descriptor refusal erased known connect lifetime success")
		}
	}
	refusal := f.request(f.public, http.MethodPost, path, `{}`, nil, http.StatusConflict)
	message, _ := refusal["message"].(string)
	if !strings.Contains(message, "runtime_version_unavailable") || strings.Contains(message, before.AccessToken) || refusal["envdAccessToken"] != nil {
		t.Fatal("read-only connect fabricated a descriptor or disclosed credentials")
	}
	after, err := f.app.owned(context.Background(), id)
	if err != nil || !after.ExpiresAt.After(before.ExpiresAt) {
		t.Fatal("missing optional version undid accepted lifetime extension")
	}
	want := before
	want.ExpiresAt = after.ExpiresAt
	if !reflect.DeepEqual(after, want) {
		t.Fatal("lifetime update changed execution identity or invented a version")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

// Lifecycle handlers own no PostgreSQL calls. Exercise their existing gateway
// seam directly, retaining real node journals, mTLS Service and API-authenticated
// public HTTPS rather than making these policy tests depend on admin storage.
func lifetimeReaderGatewayFixture(t *testing.T, wrap func(int, http.Handler) http.Handler) *controllerHTTPFixture {
	t.Helper()
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal("cannot protect fixture native home")
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset-a", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: filepath.Join(t.TempDir(), "node-only.json"), ReadinessSHA256: strings.Repeat("a", 64)}
	engine := &controllerStateEngine{version: "0.11.7-fixture.node", cfg: profile, storage: map[string]core.Storage{"dataset-a": storage}, live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: make(map[string]string)}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	ca := newControllerCA(t)
	controller, nodeTLS := ca.identity(t, "controller"), ca.identity(t, "node-a")
	cfg := nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: "node-a", StateDir: filepath.Join(t.TempDir(), "journal"), ClusterID: "controller-test", ControllerIdentity: "controller", Listen: "127.0.0.1:0", ControlPlaneURL: "https://127.0.0.1:1", TemplateID: "test", TLS: nodeTLS, Worker: profile, StorageBindings: []core.StorageBinding{{ID: "dataset-a", Storage: storage}}, PortMin: 40000, PortMax: 40000, MaxInstances: 1, MaxSnapshots: 4}
	agent, err := nodeagent.New(cfg, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Close() })
	node := httptest.NewUnstartedServer(wrap(0, agent.Handler()))
	node.TLS, err = nodeagent.ServerTLS(nodeTLS)
	if err != nil {
		t.Fatal(err)
	}
	node.StartTLS()
	t.Cleanup(node.Close)
	client, err := nodeagent.NewClient(nodeagent.ClientConfig{Address: node.URL, TLS: controller, NodeID: cfg.ID, Incarnation: agent.Incarnation(), ControllerIdentity: cfg.ControllerIdentity, ClusterID: cfg.ClusterID, Worker: profile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	ctx := context.Background()
	if err = client.ApplyPolicy(ctx, nodeagent.NodePolicy{Version: 1, MaxInstances: 1, MaxSnapshots: 4}); err != nil {
		t.Fatal(err)
	}
	requireControllerResourceReady(t, resources, profile)
	info, err := client.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := "lifetime-reader-management-key"
	gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 2, ClusterID: cfg.ClusterID, TemplateID: "test", DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600, DefaultStorageBindingID: "dataset-a"}, router: newExecutionRouter(time.Minute), bindings: map[string]core.Storage{"dataset-a": storage}, apiKeyHash: sha256.Sum256([]byte(key))}
	nodeConfig := core.NodeConfig{ID: cfg.ID, Address: node.URL, TemplateID: "test", CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB, PortMin: cfg.PortMin, PortMax: cfg.PortMax, MaxInstances: 1}
	if err = gateway.router.install(&executionNode{config: nodeConfig, info: info, service: client, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 4, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := gateway.router.close(); err != nil {
			t.Error(err)
		}
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/sandboxes", gateway.api(gateway.list))
	mux.HandleFunc("POST /v1/create-intents", gateway.api(gateway.postCreateIntent))
	mux.HandleFunc("GET /v1/create-intents/{descriptor}", gateway.api(gateway.getCreateIntent))
	public := httptest.NewTLSServer(mux)
	t.Cleanup(public.Close)
	httpClient := public.Client()
	httpClient.Timeout = 5 * time.Second
	return &controllerHTTPFixture{t: t, key: key, resources: resources, app: &Server{sandboxGateway: gateway}, server: public, public: httpClient, heartbeats: []core.NodeHeartbeat{info.Heartbeat}}
}

// This is an authenticated protocol-consumer fixture, not a native clock/VM
// qualification. Only transmitted lifecycle projections change, after the real
// node handler reads its real journal; accepted plans/receipts are never edited.
func lifetimeNodeProjectionFixture(t *testing.T) (*controllerHTTPFixture, *atomic.Int32, string, map[string]any) {
	t.Helper()
	mode := &atomic.Int32{}
	wrap := func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			projection := mode.Load()
			if projection == 0 || r.URL.Path != "/v1/commands" {
				next.ServeHTTP(w, r)
				return
			}
			raw, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				http.Error(w, "fixture request unavailable", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var command struct {
				Operation string `json:"operation"`
			}
			if json.Unmarshal(raw, &command) != nil || command.Operation != "instances" && command.Operation != "createResult" {
				next.ServeHTTP(w, r)
				return
			}
			recorded := httptest.NewRecorder()
			next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: recorded, writer: w}, r)
			for key, values := range recorded.Header() {
				w.Header()[key] = values
			}
			var reply map[string]any
			if recorded.Code != http.StatusOK || json.Unmarshal(recorded.Body.Bytes(), &reply) != nil {
				w.WriteHeader(recorded.Code)
				_, _ = w.Write(recorded.Body.Bytes())
				return
			}
			project := func(instance map[string]any) {
				instance["createdAt"] = "2099-01-01T00:00:00Z"
				instance["expiresAt"] = "2099-01-01T00:05:00Z"
				switch projection {
				case 4:
					instance["owner"].(map[string]any)["nodeId"] = "wrong-node"
				case 5:
					instance["createdAt"] = "2099-01-01T00:10:00Z"
				case 6:
					instance["state"] = "paused"
				}
			}
			if command.Operation == "instances" {
				if projection == 2 {
					reply["instances"], reply["running"] = []any{}, 0
				} else {
					for _, instance := range reply["instances"].([]any) {
						project(instance.(map[string]any))
					}
				}
			} else {
				result := reply["createResult"].(map[string]any)
				switch projection {
				case 2:
					result["state"] = "gone"
					delete(result, "instance")
				case 3:
					result["state"], result["code"] = "unknown", "operation_pending"
					delete(result, "instance")
				default:
					project(result["instance"].(map[string]any))
				}
			}
			writeJSON(w, recorded.Code, reply)
		})
	}
	f := lifetimeReaderGatewayFixture(t, wrap)
	body := intentFixtureBody(t, f, "wall-projection")
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, http.StatusCreated)
	return f, mode, body, created
}

func TestLifetimeHTTPSCatalogTrustsValidatedNodeLifecycle(t *testing.T) {
	f, mode, _, _ := lifetimeNodeProjectionFixture(t)
	mode.Store(1)
	requireAdmissionRunningCount(t, f, 1)
	// A Node that classifies its own execution Gone contributes
	// no running row; no controller fallback resurrects it from timestamps.
	mode.Store(2)
	requireAdmissionRunningCount(t, f, 0)
}

func TestLifetimeHTTPSCreateIntentTrustsValidatedNodeLifecycle(t *testing.T) {
	f, mode, body, created := lifetimeNodeProjectionFixture(t)
	path := "/v1/create-intents/" + created["descriptor"].(string)
	mode.Store(1)
	for _, actual := range []map[string]any{
		f.request(f.public, "GET", path, "", nil, http.StatusOK),
		f.request(f.public, "POST", "/v1/create-intents", body, nil, http.StatusCreated),
	} {
		if actual["state"] != "ready" || actual["expiresAt"] != "2099-01-01T00:05:00Z" || actual["sandboxID"] != created["sandboxID"] || actual["sandbox"].(map[string]any)["envdAccessToken"] != created["sandbox"].(map[string]any)["envdAccessToken"] {
			t.Fatal("authenticated Node Ready projection was discarded or rewritten")
		}
	}
	for _, boundary := range []struct {
		name   string
		mode   int32
		status int
		state  string
	}{
		{"node-gone", 2, http.StatusGone, "gone"},
		{"node-unknown", 3, http.StatusOK, "unknown"},
		{"wrong-owner", 4, http.StatusServiceUnavailable, "unknown"},
		{"invalid-time-order", 5, http.StatusServiceUnavailable, "unknown"},
		{"invalid-readiness", 6, http.StatusServiceUnavailable, "unknown"},
	} {
		t.Run(boundary.name, func(t *testing.T) {
			mode.Store(boundary.mode)
			actual := f.request(f.public, "GET", path, "", nil, boundary.status)
			if actual["state"] != boundary.state {
				t.Fatal("Node lifecycle/shape boundary was weakened")
			}
			requireIntentNoSandbox(t, actual)
		})
	}
}
