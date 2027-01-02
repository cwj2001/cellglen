package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

func cleanupController(t *testing.T, ca *controllerCA, configure func(*Server)) *controllerHTTPFixture {
	t.Helper()
	cfg := registryControllerConfig(t, ca)
	s := &Server{sandboxGateway: &sandboxGateway{
		cfg: cfg, router: configurationRouter(cfg), apiKeyHash: sha256.Sum256([]byte("test-key")),
	}}
	t.Cleanup(func() {
		if err := s.closeExecution(); err != nil {
			t.Error(err)
		}
	})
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

func TestDeleteRegisteredNodeRequiresExactFenceOrForce(t *testing.T) {
	for _, tc := range []struct {
		name, query, body string
		seen, staticFence string
		fence             bool
		status            int
	}{
		{name: "query revision and force", query: "?expectedRevision=%d&force=true", seen: "fresh", status: 204},
		{name: "force query and body revision", query: "?force=true", body: `{"expectedRevision":%d}`, seen: "fresh", status: 204},
		{name: "force and revision in body", body: `{"expectedRevision":%d,"force":true}`, seen: "fresh", status: 204},
		{name: "registry fence", query: "?expectedRevision=%d", seen: "fresh", fence: true, status: 204},
		{name: "static fence", query: "?expectedRevision=%d", seen: "fresh", staticFence: "boot-1", status: 204},
		{name: "different static fence", query: "?expectedRevision=%d", staticFence: "other", status: 409},
		{name: "lease fresh", query: "?expectedRevision=%d", seen: "fresh", status: 409},
		{name: "lease expired", query: "?expectedRevision=%d&force=false", seen: "stale", status: 409},
		{name: "never heartbeated", query: "?expectedRevision=%d", status: 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cleanupController(t, newControllerCA(t), func(s *Server) {
				if tc.staticFence != "" {
					s.cfg.NodeFailover = &NodeFailoverConfig{FencedIncarnations: map[string]string{"node-1": tc.staticFence}}
				}
			})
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
			data := cleanupRequest(t, f.admin, http.MethodDelete, url+query, body, nil, tc.status)
			snap, ok := f.app.directory.Snapshot()
			if tc.status == http.StatusConflict {
				requireCleanupCode(t, data, http.StatusConflict, "node_active_unfenced")
				if !ok || snap.Revision != n.Revision || len(snap.Nodes) != 1 || len(snap.RecentTombstones) != 0 {
					t.Fatalf("refused removal changed ownership: %+v", snap)
				}
				return
			}
			if !ok || snap.Revision != n.Revision+1 || len(snap.Nodes) != 0 || len(f.app.router.nodes()) != 0 ||
				len(snap.RecentTombstones) != 1 || snap.FencedIncarnations[n.NodeID] != n.Incarnation {
				t.Fatalf("successful removal retained owner or lost fence: %+v", snap)
			}
		})
	}
}

func TestRegistryRemovalImmediatelyPublishesSignedRevocation(t *testing.T) {
	ca := newControllerCA(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signer")
	if err := os.WriteFile(path, key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	f := cleanupController(t, ca, func(s *Server) {
		s.cfg.StreamSigningKeyFile, s.cfg.StreamSigningKeyID = path, "default"
		s.cfg.ControlPlaneURLs = []string{"https://controller.test"}
		policy, err := openClusterPolicy(t.Context(), s.cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = policy.Close() })
		t.Cleanup(s.identityStream.close)
		s.policy = policy
		if err := s.refreshIdentity(t.Context(), &s.cfg); err != nil {
			t.Fatal(err)
		}
	})
	// This fixture has no identity refresh loop. The mutation must publish
	// synchronously before the retired peer requests its revocation.
	n := cleanupRegister(t, f, "node-1", "boot-1", "https://node.example", 0)
	before := f.app.membership()
	if before.DirectoryRevision != n.Revision || len(before.NodeDirectory) != 1 {
		t.Fatalf("registered owner absent from signed directory: %+v", before)
	}
	cleanupRequest(t, f.admin, http.MethodDelete, f.server.URL+"/internal/nodes/"+n.NodeID+
		fmt.Sprintf("?expectedRevision=%d&force=true", n.Revision), "", nil, http.StatusNoContent)
	if head := f.app.membership(); head.DirectoryRevision != n.Revision+1 || head.FencedIncarnations[n.NodeID] != n.Incarnation {
		t.Fatalf("removal replied before publishing the revocation: %+v", head)
	}
	client := controllerHTTPClient(t, ca.identity(t, n.NodeID), n.NodeID)
	data := cleanupRequest(t, client, http.MethodGet, f.server.URL+"/internal/streams/identity", "", nil, http.StatusOK)
	var after controlstreams.IdentityTopologySnapshot
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	if err := after.Verify(map[string]string{"default": base64.StdEncoding.EncodeToString(pub)}, f.app.cfg.ClusterID); err != nil {
		t.Fatal(err)
	}
	if after.Revision <= before.Revision || after.DirectoryRevision != n.Revision+1 ||
		len(after.NodeDirectory) != 0 || after.FencedIncarnations[n.NodeID] != n.Incarnation {
		t.Fatalf("retired owner did not receive its signed revocation: %+v", after)
	}
}
