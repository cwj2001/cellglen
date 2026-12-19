package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestRewindEmbedded(t *testing.T) {
	f, engine := autoPauseHTTPFixture(t, false)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"base"}`, nil, 201)
	id := created["sandboxID"].(string)
	path := "/v2/sandboxes/" + id
	const body = `{"step":"before"}`
	step := f.request(f.public, "POST", path+"/checkpoints/step", body, nil, 201)
	list := f.request(f.public, "GET", path+"/checkpoints/steps", "", nil, 200)
	steps := list["steps"].([]any)
	if len(steps) != 1 || steps[0].(map[string]any)["artifactRef"] != step["artifactRef"] || step["name"] != "before" {
		t.Fatalf("captured step not listed: %v", list)
	}
	// Fail once after the source has been removed. Authorization for the
	// retry must resolve the pending owner, not require a running VM.
	engine.mu.Lock()
	engine.allowEmptyEnv = false
	engine.mu.Unlock()
	f.request(f.public, "POST", path+"/rewind", body, nil, 503)
	engine.mu.Lock()
	engine.allowEmptyEnv = true
	engine.mu.Unlock()
	result := f.request(f.public, "POST", path+"/rewind", body, nil, 200)
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if result["generation"] != float64(1) || result["identityPreserved"] != true || engine.live[id].AccessToken != created["envdAccessToken"] {
		t.Fatalf("local rewind lost sandbox identity: %v", result)
	}
}

func TestRewindProxy(t *testing.T) {
	const cluster, key = "step-cluster", "step-key"
	svc := newE2BCompatMockService(t, "step-node", cluster)
	info, _ := svc.Info(t.Context())
	id, err := core.NewExecutionID(info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Create(t.Context(), nodeagent.CreateRequest{ID: id, TemplateID: "base", StorageMode: "none", TimeoutSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	step := fmt.Sprintf(`{"sandboxID":%q,"name":"build","sequence":3,"active":true,"createdAt":"2026-01-02T03:04:05Z","artifactRef":"ref-3","evictedSteps":["old"]}`, id)
	list := fmt.Sprintf(`{"sandboxID":%q,"generation":4,"steps":[%s]}`, id, step)
	ca := newControllerCA(t)
	controller := ca.identity(t, "controller")
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifiedRole(r, "controller") || r.Header.Get(nodeagent.HeaderNodeID) != info.Owner.NodeID || r.Header.Get(nodeagent.HeaderIncarnation) != info.Owner.Incarnation || r.Header.Get(nodeagent.HeaderClusterID) != cluster || r.Header.Get(nodeagent.HeaderGeneration) != "1" {
			t.Error("missing owner or controller identity")
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), inst.AccessToken) || r.Header.Get("X-API-KEY") != "" || r.Header.Get("X-Access-Token") != "" {
			t.Error("credentials forwarded to node")
		}
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/"+id) {
		case "POST /checkpoints/step":
			var req map[string]any
			if json.Unmarshal(b, &req) != nil || len(req) != 2 || req["step"] != "build" || req["overwrite"] != true {
				t.Errorf("capture body: %s", b)
			}
			w.WriteHeader(201)
			io.WriteString(w, step)
		case "GET /checkpoints/steps":
			if len(b) != 0 {
				t.Error("unexpected list body")
			}
			io.WriteString(w, list)
		case "POST /rewind":
			var req map[string]string
			if json.Unmarshal(b, &req) != nil || len(req) != 1 {
				t.Errorf("rewind body: %s", b)
			}
			name := req["step"]
			if status := map[string]int{"bad": 400, "missing": 404, "busy": 409, "outage": 500}[name]; status != 0 {
				http.Error(w, "private", status)
				return
			}
			fmt.Fprintf(w, `{"sandboxID":%q,"step":%q,"generation":5,"previousGeneration":4,"restoredAt":"2026-01-02T03:04:05Z","identityPreserved":%t}`, id, name, name == "build")
		default:
			t.Errorf("unexpected node call %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	node.TLS, err = nodeagent.ServerTLS(ca.identity(t, info.Owner.NodeID))
	if err != nil {
		t.Fatal(err)
	}
	node.StartTLS()
	defer node.Close()
	cfg := Config{ClusterID: cluster, TLS: &controller, ControllerIdentity: "controller", ManagementBodyTimeoutSeconds: 2}
	cfg.Worker.OperationTimeoutSeconds = 3
	app := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: newExecutionRouter(time.Minute), apiKeyHash: sha256.Sum256([]byte(key))}}
	if err := app.router.install(&executionNode{config: core.NodeConfig{ID: info.Owner.NodeID, Address: node.URL}, info: info, service: svc}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	call := func(auth, method, path, body string, want int) string {
		t.Helper()
		resp, data := doE2BReq(t, srv, auth, method, "/v2/sandboxes/"+path, body)
		if resp.StatusCode != want || strings.Contains(string(data), inst.AccessToken) || strings.Contains(string(data), "private") {
			t.Fatalf("%s: status %d (want %d), response %s", path, resp.StatusCode, want, data)
		}
		return string(data)
	}
	for _, route := range []struct{ method, suffix string }{{"POST", "/checkpoints/step"}, {"GET", "/checkpoints/steps"}, {"POST", "/rewind"}} {
		call("", route.method, id+route.suffix, "", 401)
		call(key, route.method, "unknown"+route.suffix, "", 404)
	}
	rewindAPITestJSON(t, call(key, "POST", id+"/checkpoints/step", `{"step":"build","overwrite":true}`, 201), step)
	rewindAPITestJSON(t, call(key, "GET", id+"/checkpoints/steps", "", 200), list)
	got := call(key, "POST", id+"/rewind", `{"step":"build"}`, 200)
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"sandboxID":%q,"step":"build","generation":5,"previousGeneration":4,"restoredAt":"2026-01-02T03:04:05Z","identityPreserved":true,"templateID":"base","envdPort":49983,"leaseDeadline":%q}`, id, inst.ExpiresAt.Format(time.RFC3339Nano)))
	for name, status := range map[string]int{"bad": 400, "missing": 404, "busy": 409, "outage": 503, "changed": 503} {
		call(key, "POST", id+"/rewind", fmt.Sprintf(`{"step":%q}`, name), status)
	}
}
