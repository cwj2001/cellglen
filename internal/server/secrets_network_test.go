package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type secretsNetworkMockService struct {
	*e2bCompatMockService
	lastCreateCreds []egressbroker.DynamicRoute
	lastUpdateCreds []egressbroker.DynamicRoute
	lastUpdateReq   *nodeagent.UpdateNetworkRequest
}

func (m *secretsNetworkMockService) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	m.mu.Lock()
	egressbroker.ClearDynamicRoutes(m.lastCreateCreds)
	m.lastCreateCreds = egressbroker.CloneDynamicRoutes(req.DynamicCredentials)
	m.mu.Unlock()

	inst, err := m.e2bCompatMockService.Create(ctx, req)
	if err != nil {
		return core.Instance{}, err
	}
	if len(req.DynamicCredentials) > 0 {
		capWithHosts, err := egress.WithBrokerHosts(inst.Egress, egressbroker.DynamicRouteHosts(req.DynamicCredentials))
		if err != nil {
			m.mu.Lock()
			delete(m.instances, inst.ID)
			m.mu.Unlock()
			return core.Instance{}, &nodeagent.Error{Code: "egress_not_permitted", Cleaned: true}
		}
		inst.Egress = capWithHosts
		m.mu.Lock()
		m.instances[inst.ID] = inst
		m.mu.Unlock()
	}
	return inst, nil
}

func (m *secretsNetworkMockService) UpdateNetwork(_ context.Context, req nodeagent.UpdateNetworkRequest) (core.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[req.ID]
	if !ok {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	if inst.State != "running" {
		return core.Instance{}, &nodeagent.Error{Code: "invalid_state", Cleaned: true}
	}
	cap, err := egress.Resolve(egress.Ceiling{
		Version:    1,
		Mode:       egress.Allow,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}, req.Egress)
	if err != nil {
		return core.Instance{}, &nodeagent.Error{Code: "egress_not_permitted", Cleaned: true}
	}
	if len(req.DynamicCredentials) > 0 {
		cap, err = egress.WithBrokerHosts(cap, egressbroker.DynamicRouteHosts(req.DynamicCredentials))
		if err != nil {
			return core.Instance{}, &nodeagent.Error{Code: "egress_not_permitted", Cleaned: true}
		}
	}
	egressbroker.ClearDynamicRoutes(m.lastUpdateCreds)
	m.lastUpdateCreds = egressbroker.CloneDynamicRoutes(req.DynamicCredentials)
	reqCopy := req
	reqCopy.DynamicCredentials = nil
	m.lastUpdateReq = &reqCopy
	inst.Egress = cap
	m.instances[inst.ID] = inst
	return inst, nil
}

var _ nodeagent.NetworkUpdateService = (*secretsNetworkMockService)(nil)

func newSecretsNetworkTestServer(t *testing.T) (*httptest.Server, *secretsNetworkMockService, string, string) {
	t.Helper()
	dataDir := t.TempDir()
	apiKey := "cg_test_secrets_network_key"
	hash := sha256.Sum256([]byte(apiKey))
	clusterID := "e2b-secrets-test"
	base := newE2BCompatMockService(t, "node-1", clusterID)
	svc := &secretsNetworkMockService{e2bCompatMockService: base}
	t.Cleanup(func() {
		egressbroker.ClearDynamicRoutes(svc.lastCreateCreds)
		egressbroker.ClearDynamicRoutes(svc.lastUpdateCreds)
	})
	info, _ := svc.Info(context.Background())

	router := newExecutionRouter(time.Minute)
	router.cluster = clusterID
	nodeCfg := core.NodeConfig{ID: "node-1", TemplateID: "base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, MaxInstances: 32, PortMin: 24000, PortMax: 24100}
	n := &executionNode{config: nodeCfg, info: info, service: svc, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 32, capabilityObserved: true}
	if err := router.install(n); err != nil {
		t.Fatal(err)
	}
	start, ok := router.beginObservation(n)
	if !ok || !router.recordObservation(n, info, clusterID, start) {
		t.Fatal("failed to record node observation")
	}

	vault, err := openSecretVault(context.Background(), Config{DataDir: dataDir})
	if err != nil {
		t.Fatalf("openSecretVault failed: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	gw := &sandboxGateway{
		cfg: Config{
			ClusterID:                    clusterID,
			DataDir:                      dataDir,
			TemplateID:                   "base",
			DefaultStorageMode:           "none",
			DefaultTimeoutSeconds:        300,
			MaxTimeoutSeconds:            3600,
			ManagementBodyTimeoutSeconds: 10,
			APIKeySHA256:                 hex.EncodeToString(hash[:]),
		},
		apiKeyHash: hash,
		router:     router,
		secrets:    vault,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/sandboxes", gw.api(gw.create))
	mux.HandleFunc("GET /sandboxes/{id}", gw.api(gw.info))
	mux.HandleFunc("POST /sandboxes/{id}/pause", gw.api(gw.e2bPause))
	mux.HandleFunc("PUT /sandboxes/{id}/network", gw.api(gw.e2bUpdateNetwork))
	mux.HandleFunc("DELETE /sandboxes/{id}", gw.api(gw.kill))
	mux.HandleFunc("POST /secrets", gw.api(gw.e2bCreateSecret))
	mux.HandleFunc("GET /secrets", gw.api(gw.e2bListSecrets))
	mux.HandleFunc("GET /secrets/{secretID}", gw.api(gw.e2bGetSecret))
	mux.HandleFunc("POST /secrets/{secretID}", gw.api(gw.e2bUpdateSecret))
	mux.HandleFunc("DELETE /secrets/{secretID}", gw.api(gw.e2bDeleteSecret))
	mux.HandleFunc("/", gw.unmatched)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, svc, apiKey, dataDir
}

func TestE2BSecretsCRUDAndEncryptionAtRest(t *testing.T) {
	srv, _, apiKey, dataDir := newSecretsNetworkTestServer(t)
	do := func(method, path, body string) (*http.Response, string) {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, r)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-KEY", apiKey)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(raw)
	}

	secretPlain := "fixture-vault-token-alpha-987654321"

	// 1. Create secret (mixed case name canonicalized to lowercase).
	resp, raw := do("POST", "/secrets", `{"name":"OpenAI-Key","value":"`+secretPlain+`","metadata":{"env":"prod"}}`)
	if resp.StatusCode != 201 {
		t.Fatalf("POST /secrets expected 201, got %d: %s", resp.StatusCode, raw)
	}
	if strings.Contains(raw, secretPlain) {
		t.Fatalf("POST /secrets leaked secret value: %s", raw)
	}
	var created SecretInfo
	if err := json.Unmarshal([]byte(raw), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.SecretID, "sec_") || created.Name != "openai-key" || created.CurrentVersion != 1 || created.Metadata["env"] != "prod" {
		t.Fatalf("unexpected created secret: %+v", created)
	}

	// Verify encryption at rest on disk: plaintext NEVER appears in secrets.sqlite!
	dbBytes, err := os.ReadFile(filepath.Join(dataDir, "secrets.sqlite"))
	if err != nil {
		t.Fatalf("read secrets.sqlite: %v", err)
	}
	if strings.Contains(string(dbBytes), secretPlain) {
		t.Fatal("plaintext secret appeared in secrets.sqlite on disk!")
	}
	// Verify secrets.key is 0600.
	keyInfo, err := os.Stat(filepath.Join(dataDir, "secrets.key"))
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("secrets.key must be 0600, got mode=%v err=%v", keyInfo.Mode().Perm(), err)
	}

	// 2. Duplicate name returns 409; reserved sec_ prefix returns 400.
	resp, _ = do("POST", "/secrets", `{"name":"openai-key","value":"other"}`)
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate secret expected 409, got %d", resp.StatusCode)
	}
	resp, _ = do("POST", "/secrets", `{"name":"sec_reserved","value":"other"}`)
	if resp.StatusCode != 400 {
		t.Fatalf("sec_ prefix expected 400, got %d", resp.StatusCode)
	}

	// 3. Get by ID and by name; never leaks value.
	for _, sel := range []string{created.SecretID, "OpenAI-Key"} {
		resp, raw = do("GET", "/secrets/"+sel, "")
		if resp.StatusCode != 200 || strings.Contains(raw, secretPlain) {
			t.Fatalf("GET /secrets/%s failed: status=%d body=%s", sel, resp.StatusCode, raw)
		}
	}

	// 4. Update by name increments currentVersion and preserves metadata when omitted.
	secretPlain2 := "fixture-vault-token-beta-111222333"
	resp, raw = do("POST", "/secrets/openai-key", `{"value":"`+secretPlain2+`"}`)
	if resp.StatusCode != 200 || strings.Contains(raw, secretPlain2) {
		t.Fatalf("POST /secrets/openai-key expected 200 without value leak, got %d: %s", resp.StatusCode, raw)
	}
	var updated SecretInfo
	_ = json.Unmarshal([]byte(raw), &updated)
	if updated.CurrentVersion != 2 || updated.Metadata["env"] != "prod" {
		t.Fatalf("expected version=2 and preserved metadata, got %+v", updated)
	}

	// 5. Create second secret and test pagination (limit=1 + X-Next-Token).
	resp, _ = do("POST", "/secrets", `{"name":"anthropic-key","value":"fixture-provider-b-999"}`)
	if resp.StatusCode != 201 {
		t.Fatalf("second secret create failed: %d", resp.StatusCode)
	}
	resp, raw = do("GET", "/secrets?limit=1", "")
	if resp.StatusCode != 200 || resp.Header.Get("X-Next-Token") == "" {
		t.Fatalf("GET /secrets?limit=1 expected 200 + X-Next-Token, got %d hdr=%q body=%s", resp.StatusCode, resp.Header.Get("X-Next-Token"), raw)
	}
	nextTok := resp.Header.Get("X-Next-Token")
	resp, raw = do("GET", "/secrets?limit=1&nextToken="+nextTok, "")
	if resp.StatusCode != 200 {
		t.Fatalf("second page failed: %d %s", resp.StatusCode, raw)
	}
	var page2 []SecretInfo
	_ = json.Unmarshal([]byte(raw), &page2)
	if len(page2) != 1 {
		t.Fatalf("expected 1 secret on page 2, got %d", len(page2))
	}

	// 6. Reopen vault from disk and confirm persisted secret decrypts to version 2.
	reopened, err := openSecretVault(context.Background(), Config{DataDir: dataDir})
	if err != nil {
		t.Fatalf("reopen vault failed: %v", err)
	}
	defer reopened.Close()
	resolved, err := reopened.Resolve(context.Background(), "openai-key")
	if err != nil {
		t.Fatalf("Resolve after reopen failed: %v", err)
	}
	defer clear(resolved)
	if string(resolved) != secretPlain2 {
		t.Fatalf("expected rotated secret %q, got %q", secretPlain2, string(resolved))
	}

	// 7. Delete by ID -> 204, subsequent GET -> 404.
	resp, _ = do("DELETE", "/secrets/"+created.SecretID, "")
	if resp.StatusCode != 204 {
		t.Fatalf("DELETE expected 204, got %d", resp.StatusCode)
	}
	resp, _ = do("GET", "/secrets/openai-key", "")
	if resp.StatusCode != 404 {
		t.Fatalf("GET after DELETE expected 404, got %d", resp.StatusCode)
	}
}

func TestE2BNetworkRulesSecretResolutionAndDynamicUpdate(t *testing.T) {
	srv, svc, apiKey, _ := newSecretsNetworkTestServer(t)
	do := func(method, path, body string) (*http.Response, string) {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, r)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-KEY", apiKey)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(raw)
	}

	// Register secret in vault.
	resp, raw := do("POST", "/secrets", `{"name":"openai","value":"fixture-provider-a-val"}`)
	if resp.StatusCode != 201 {
		t.Fatalf("create secret failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = do("POST", "/secrets", `{"name":"anthropic","value":"fixture-provider-b-val"}`)
	if resp.StatusCode != 201 {
		t.Fatalf("create second secret failed: %d %s", resp.StatusCode, raw)
	}

	// Unknown secret placeholder fails closed with 400.
	resp, raw = do("POST", "/v2/sandboxes", `{
		"templateID":"base",
		"network":{
			"allowOut":["api.openai.com"],
			"rules":{"api.openai.com":[{"transform":{"headers":{"Authorization":"Bearer ${e2b.secrets.missing}"}}}]}
		}
	}`)
	if resp.StatusCode != 400 {
		t.Fatalf("unknown secret expected 400, got %d: %s", resp.StatusCode, raw)
	}

	// Rule targeting a host NOT permitted by allowOut fails closed with 400.
	resp, raw = do("POST", "/v2/sandboxes", `{
		"templateID":"base",
		"network":{
			"allowOut":["api.github.com"],
			"rules":{"api.openai.com":[{"transform":{"headers":{"Authorization":"Bearer ${e2b.secrets.openai}"}}}]}
		}
	}`)
	if resp.StatusCode != 400 {
		t.Fatalf("rule outside allowOut expected 400, got %d: %s", resp.StatusCode, raw)
	}

	// Create sandbox with allowOut + network.rules resolving ${e2b.secrets.openai}.
	resp, raw = do("POST", "/v2/sandboxes", `{
		"templateID":"base",
		"network":{
			"allowOut":["api.openai.com"],
			"rules":{"api.openai.com":[{"transform":{"headers":{"Authorization":"Bearer ${e2b.secrets.openai}"}}}]}
		}
	}`)
	if resp.StatusCode != 201 {
		t.Fatalf("create with network.rules expected 201, got %d: %s", resp.StatusCode, raw)
	}
	if strings.Contains(raw, "fixture-provider-a-val") {
		t.Fatalf("create response leaked secret: %s", raw)
	}
	var created map[string]any
	_ = json.Unmarshal([]byte(raw), &created)
	sbID := created["sandboxID"].(string)

	// Confirm mock nodeagent received resolved header bytes.
	svc.mu.Lock()
	if len(svc.lastCreateCreds) != 1 || svc.lastCreateCreds[0].Host != "api.openai.com" || string(svc.lastCreateCreds[0].Headers["Authorization"]) != "Bearer fixture-provider-a-val" {
		t.Fatalf("unexpected dynamic creds delivered to nodeagent: %+v", svc.lastCreateCreds)
	}
	svc.mu.Unlock()

	// GET /sandboxes/{id} projects network.rules host metadata WITHOUT leaking secret values.
	resp, raw = do("GET", "/sandboxes/"+sbID, "")
	if resp.StatusCode != 200 || strings.Contains(raw, "fixture-provider-a-val") {
		t.Fatalf("GET /sandboxes/{id} failed or leaked secret: %d %s", resp.StatusCode, raw)
	}
	if !strings.Contains(raw, `"api.openai.com"`) {
		t.Fatalf("GET /sandboxes/{id} missing broker host readback: %s", raw)
	}

	// PUT /sandboxes/{id}/network dynamically switches egress + wildcard rule + new secret!
	resp, raw = do("PUT", "/sandboxes/"+sbID+"/network", `{
		"allowOut":["*.anthropic.com"],
		"rules":{"*.anthropic.com":[{"transform":{"headers":{"x-api-key":"${e2b.secrets.anthropic}"}}}]}
	}`)
	if resp.StatusCode != 204 {
		t.Fatalf("PUT /sandboxes/{id}/network expected 204, got %d: %s", resp.StatusCode, raw)
	}
	svc.mu.Lock()
	if len(svc.lastUpdateCreds) != 1 || svc.lastUpdateCreds[0].Host != "*.anthropic.com" || string(svc.lastUpdateCreds[0].Headers["x-api-key"]) != "fixture-provider-b-val" {
		t.Fatalf("unexpected updated dynamic creds: %+v", svc.lastUpdateCreds)
	}
	svc.mu.Unlock()

	// PUT /sandboxes/{id}/network with empty {} clears all egress and dynamic rules atomically.
	resp, raw = do("PUT", "/sandboxes/"+sbID+"/network", `{}`)
	if resp.StatusCode != 204 {
		t.Fatalf("PUT clear network expected 204, got %d: %s", resp.StatusCode, raw)
	}
	svc.mu.Lock()
	if len(svc.lastUpdateCreds) != 0 {
		t.Fatalf("expected dynamic creds cleared, got %+v", svc.lastUpdateCreds)
	}
	svc.mu.Unlock()

	// Pause sandbox -> PUT /sandboxes/{id}/network returns 409 Conflict.
	resp, _ = do("POST", "/sandboxes/"+sbID+"/pause", `{}`)
	if resp.StatusCode != 204 {
		t.Fatalf("pause expected 204, got %d", resp.StatusCode)
	}
	resp, raw = do("PUT", "/sandboxes/"+sbID+"/network", `{"allow_internet_access":true}`)
	if resp.StatusCode != 409 {
		t.Fatalf("PUT network on paused sandbox expected 409, got %d: %s", resp.StatusCode, raw)
	}
}
