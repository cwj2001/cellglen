package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func cleanupController(t *testing.T, ca *controllerCA, configure func(*Server)) *controllerHTTPFixture {
	t.Helper()
	cfg := registryControllerConfig(t, ca)
	s := &Server{sandboxGateway: &sandboxGateway{
		cfg: cfg, router: configurationRouter(cfg), apiKeyHash: sha256.Sum256([]byte("test-key")),
	}}
	t.Cleanup(s.closeExecution)
	if err := s.configureNodeRegistry(t.Context()); err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(s)
	}
	s.handler = s.routes()
	return serveRegistryController(t, s, nil)
}

func cleanupRequest(t *testing.T, client *http.Client, method, url, body string, headers map[string]string, want int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want {
		t.Fatalf("%s %s returned %d (%s, %v), want %d", method, url, resp.StatusCode, data, err, want)
	}
	return data
}

func cleanupRegister(t *testing.T, f *controllerHTTPFixture, id, incarnation, address string, revision uint64) RegisteredNode {
	t.Helper()
	body, err := json.Marshal(registerNodeRequest{NodeID: id, Identity: id, Incarnation: incarnation, Address: address, ExpectedRevision: revision})
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusCreated
	if revision != 0 {
		status = http.StatusOK
	}
	data := cleanupRequest(t, f.admin, http.MethodPost, f.server.URL+"/internal/nodes/register", string(body), nil, status)
	var n RegisteredNode
	if err := json.Unmarshal(data, &n); err != nil {
		t.Fatalf("register response %s: %v", data, err)
	}
	return n
}

func cleanupFence(t *testing.T, f *controllerHTTPFixture, n RegisteredNode) RegisteredNode {
	t.Helper()
	data := cleanupRequest(t, f.admin, http.MethodPost, f.server.URL+"/internal/nodes/"+n.NodeID+"/fence", fmt.Sprintf(`{"incarnation":%q}`, n.Incarnation), nil, http.StatusOK)
	var fenced RegisteredNode
	if err := json.Unmarshal(data, &fenced); err != nil || fenced.FencedIncarnation != n.Incarnation {
		t.Fatalf("fence response %s: %v", data, err)
	}
	return fenced
}

func requireCleanupCode(t *testing.T, data []byte, code int, errorCode string) {
	t.Helper()
	var out struct {
		Code      int
		ErrorCode string `json:"error_code"`
		Message   string
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Code != code || out.ErrorCode != errorCode || out.Message == "" {
		t.Fatalf("unexpected error: %s, want %d/%s (%v)", data, code, errorCode, err)
	}
}

func TestDeleteRegisteredNodeGatedOnFenceInactiveOrForce(t *testing.T) {
	for _, tc := range []struct {
		name, query, body string
		seen              string
		fence             bool
	}{
		{name: "query revision and force", query: "?expectedRevision=%d&force=true", seen: "fresh"},
		{name: "force query and body revision", query: "?force=true", body: `{"expectedRevision":%d}`, seen: "fresh"},
		{name: "force and revision in body", body: `{"expectedRevision":%d,"force":true}`, seen: "fresh"},
		{name: "fenced", query: "?expectedRevision=%d", seen: "fresh", fence: true},
		{name: "lease expired", query: "?expectedRevision=%d&force=false", seen: "stale"},
		{name: "never heartbeated", query: "?expectedRevision=%d"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cleanupController(t, newControllerCA(t), nil)
			n := cleanupRegister(t, f, "node-1", "boot-1", "https://node.example", 0)
			d := f.app.router
			d.mu.Lock()
			switch tc.seen {
			case "fresh":
				d.byID[n.NodeID].seen = time.Now()
			case "stale":
				d.byID[n.NodeID].seen = time.Now().Add(-2 * d.lease)
			}
			d.mu.Unlock()
			url := f.server.URL + "/internal/nodes/" + n.NodeID
			if tc.seen == "fresh" {
				data := cleanupRequest(t, f.admin, http.MethodDelete, url+fmt.Sprintf("?expectedRevision=%d&force=false", n.Revision), "", nil, http.StatusConflict)
				requireCleanupCode(t, data, http.StatusConflict, "node_active_unfenced")
			}
			if tc.fence {
				n = cleanupFence(t, f, n)
			}
			query, body := tc.query, tc.body
			if strings.Contains(query, "%d") {
				query = fmt.Sprintf(query, n.Revision)
			}
			if body != "" {
				body = fmt.Sprintf(body, n.Revision)
			}
			cleanupRequest(t, f.admin, http.MethodDelete, url+query, body, nil, http.StatusNoContent)
			snap, ok := f.app.directory.Snapshot()
			if !ok || snap.Revision != n.Revision+1 || len(snap.Nodes) != 0 || len(f.app.router.nodes()) != 0 {
				t.Fatalf("removed owner retained after response: %+v", snap)
			}
		})
	}
}
