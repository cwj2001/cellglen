package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestCreateAndRestoreEgressCredentialRoutesAPI(t *testing.T) {
	// 1. Strict request decoding accepts egress.credentialRoutes and rejects invalid/mixed inputs.
	for _, body := range []string{
		`{"egress":{"mode":"deny","credentialRoutes":["openai"]}}`,
		`{"egress":{"credentialRoutes":["openai","github"]}}`,
		`{"egress":{"mode":"allowlist","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}],"credentialRoutes":["openai"]}}`,
	} {
		var req createRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("valid credentialRoutes create body rejected (%s): %v", body, err)
		}
		if !req.egress.HasCredentialRoutes() {
			t.Fatalf("credentialRoutes lost during decode: %s", body)
		}
	}
	for _, body := range []string{
		`{"credentialRoutes":["openai"]}`,
		`{"egress":{"credentialRoutes":["openai"]},"allow_internet_access":true}`,
		`{"egress":{"mode":"deny","credentialRoutes":["BAD_UPPER"]}}`,
		`{"egress":{"mode":"deny","credentialRoutes":["../escape"]}}`,
		`{"egress":{"mode":"deny","credentialRoutes":[null]}}`,
	} {
		var req createRequest
		if json.Unmarshal([]byte(body), &req) == nil {
			t.Fatalf("invalid credentialRoutes create body accepted: %s", body)
		}
	}

	// 2. Remote controller rejects top-level egressBroker in NormalizeConfigFields.
	remoteCfg := Config{
		Listen:                       "127.0.0.1:8443",
		DataDir:                      "/srv/data",
		PostgresDSNFile:              "/srv/pg.dsn",
		ManagementBodyTimeoutSeconds: 2,
		DefaultTimeoutSeconds:        60,
		MaxTimeoutSeconds:            300,
		MaxInstances:                 4,
		Worker:                       worker.Config{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 30},
		APIKeySHA256:                 strings.Repeat("a", 64),
		ClusterID:                    "cluster-1",
		ControllerIdentity:           "controller",
		TLS:                          &nodeagent.TLSFiles{CertFile: "/srv/c.crt", KeyFile: "/srv/c.key", CAFile: "/srv/ca.crt"},
		Nodes:                        []core.NodeConfig{{ID: "node-1", Address: "https://127.0.0.1:9443", TemplateID: "base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, MaxInstances: 4, PortMin: 20000, PortMax: 20010}},
		TemplateID:                   "base",
		EgressBroker: &egressbroker.Config{
			Routes: []egressbroker.CredentialRouteConfig{{
				Name:       "openai",
				Origin:     "https://api.openai.com",
				HeaderName: "Authorization",
				SecretFile: "/srv/secrets/openai.secret",
			}},
		},
	}
	if _, err := NormalizeConfigFields(remoteCfg); err == nil {
		t.Fatal("remote controller accepted top-level egressBroker")
	}

	// 3. Verify effectiveEgress projection exposes ONLY canonical route names.
	ceil := egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny, CredentialRoutes: []string{"github", "openai"}}
	capBroker, err := egress.Resolve(ceil, egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}})
	if err != nil {
		t.Fatal(err)
	}
	proj := effectiveEgress(capBroker)
	routes, ok := proj["credentialRoutes"].([]string)
	if !ok || !slices.Equal(routes, []string{"openai"}) {
		t.Fatalf("effectiveEgress missing credentialRoutes: %+v", proj)
	}

	// 4. Full offline HTTP sandboxGateway + local nodeagent lifecycle (zero skips):
	dir := t.TempDir()
	const openaiSecret = "test-example-srv-alpha-aaaa"
	const githubSecret = "test-example-srv-beta-bbbb"
	openaiPath := filepath.Join(dir, "openai.secret")
	githubPath := filepath.Join(dir, "github.secret")
	if err := os.WriteFile(openaiPath, []byte(openaiSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(githubPath, []byte(githubSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "srv-broker-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "api.openai.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"api.openai.test", "api.github.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	upstream.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}},
	}
	upstream.StartTLS()
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	brokerCfg := &egressbroker.Config{
		Routes: []egressbroker.CredentialRouteConfig{
			{
				Name: "openai", Origin: fmt.Sprintf("https://api.openai.test:%s", upURL.Port()),
				HeaderName: "Authorization", HeaderPrefix: "Bearer ", EnvVar: "OPENAI_API_KEY",
				SecretFile: openaiPath, CAFile: caPath, AllowPrivateUpstream: true,
				AllowedPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("10.42.130.21/32")},
			},
			{
				Name: "github", Origin: fmt.Sprintf("https://api.github.test:%s", upURL.Port()),
				HeaderName: "X-Api-Key", EnvVar: "GITHUB_TOKEN",
				SecretFile: githubPath, CAFile: caPath, AllowPrivateUpstream: true,
				AllowedPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("10.42.130.21/32")},
			},
		},
	}

	profile := worker.Config{Home: filepath.Join(dir, "home"), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 5}
	if err := os.MkdirAll(profile.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	storage := core.Storage{
		Endpoint:        "https://storage.example.test",
		Bucket:          "dataset-a",
		Region:          "us-east-1",
		Addresses:       []string{"192.0.2.1"},
		CredentialsFile: filepath.Join(dir, "storage-creds.json"),
		ReadinessSHA256: strings.Repeat("a", 64),
	}
	engine := &controllerStateEngine{
		version:           "0.11.7-fixture.node",
		cfg:               profile,
		storage:           map[string]core.Storage{"dataset-a": storage},
		live:              make(map[string]core.Instance),
		snapshots:         make(map[string]core.Instance),
		files:             make(map[string]string),
		suspensionFreeze:  make(map[string]string),
		suspensionRunning: make(map[string]worker.SuspensionIntent),
	}
	resources, err := worker.NewNodeResourcesWithObservationSource(
		worker.NodeResourceConfig{StateDir: filepath.Join(dir, "pool"), MemoryPoolBytes: 1 << 30},
		newControllerResourceObservations(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resources.Close() })
	service, err := nodeagent.NewLocal(nodeagent.Config{
		ManagementBodyTimeoutSeconds: 2,
		ID:                           "local-broker",
		StateDir:                     filepath.Join(dir, "journal"),
		ClusterID:                    "cluster-broker",
		TemplateID:                   "test",
		Worker:                       profile,
		StorageBindings:              []core.StorageBinding{{ID: "dataset-a", Storage: storage}},
		EgressBroker:                 brokerCfg,
		PortMin:                      33000,
		PortMax:                      33010,
		MaxInstances:                 4,
		MaxSnapshots:                 8,
	}, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	info, err := service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	const apiKey = "test-fixture-key"
	router := newExecutionRouter(time.Minute)
	node := &executionNode{
		config:             core.NodeConfig{ID: "local-broker", TemplateID: "test", MaxInstances: 4, PortMin: 33000, PortMax: 33010, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		info:               info,
		service:            service,
		heartbeat:          core.NodeHeartbeat{ID: "local-broker", Incarnation: info.Owner.Incarnation, Accepting: true},
		seen:               time.Now(),
		capabilityObserved: true,
	}
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	gw := &sandboxGateway{
		cfg: Config{
			ClusterID:                    "cluster-broker",
			TemplateID:                   "test",
			DefaultStorageBindingID:      "dataset-a",
			DefaultTimeoutSeconds:        60,
			MaxTimeoutSeconds:            300,
			ManagementBodyTimeoutSeconds: 2,
		},
		router:     router,
		bindings:   map[string]core.Storage{"dataset-a": storage},
		apiKeyHash: sha256.Sum256([]byte(apiKey)),
	}
	s := &Server{sandboxGateway: gw, diagnosticSlots: make(chan struct{}, 4)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/sandboxes", gw.api(gw.create))
	mux.HandleFunc("POST /v1/create-intents", gw.api(gw.postCreateIntent))
	mux.HandleFunc("GET /sandboxes/{id}", gw.api(gw.info))
	mux.HandleFunc("DELETE /sandboxes/{id}", gw.api(gw.kill))
	mux.HandleFunc("POST /v1/sandboxes/{id}/snapshots", gw.api(gw.capture))
	mux.HandleFunc("DELETE /v1/snapshots/{id}", gw.api(gw.deleteSnapshot))
	mux.HandleFunc("POST /v1/snapshots/{id}/restore", gw.api(gw.restore))
	mux.HandleFunc("POST /v1/checkpoints/{id}/restore", gw.api(gw.restoreCheckpoint))
	mux.HandleFunc("GET /v1/diagnostics/sandboxes/{sandboxID}/egress", s.api(s.egressAuditHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	f := &controllerHTTPFixture{t: t, server: srv, public: srv.Client(), key: apiKey}

	created := f.request(f.public, "POST", "/v2/sandboxes",
		`{"templateID":"test","envVars":{"PRIVATE":"retained"},"egress":{"mode":"deny","credentialRoutes":["openai"]}}`,
		nil, 201)
	createdJSON, _ := json.Marshal(created)
	for _, forbidden := range []string{openaiSecret, githubSecret, openaiPath, githubPath, "api.openai.test", "Authorization", "cg_ph_"} {
		if strings.Contains(string(createdJSON), forbidden) {
			t.Fatalf("create response leaked %q: %s", forbidden, createdJSON)
		}
	}
	if !strings.Contains(string(createdJSON), `"credentialRoutes":["openai"]`) {
		t.Fatalf("create response omitted credentialRoutes: %s", createdJSON)
	}
	parentID := created["sandboxID"].(string)

	// GET details shows credentialRoutes and allowInternetAccess=false!
	details := f.request(f.public, "GET", "/sandboxes/"+parentID, "", nil, 200)
	if details["allowInternetAccess"] != false {
		t.Fatalf("broker-only deny sandbox set allowInternetAccess=true: %+v", details)
	}

	// GET /v1/diagnostics/sandboxes/{id}/egress succeeds cleanly for broker sandbox.
	egressDiag := f.request(f.public, "GET", "/v1/diagnostics/sandboxes/"+parentID+"/egress", "", nil, 200)
	if page, ok := egressDiag["page"].(map[string]any); !ok || page["version"] != float64(1) {
		t.Fatalf("unexpected egress diagnostics response: %+v", egressDiag)
	}

	// Create-intent also supports spec.egress.credentialRoutes cleanly!
	intentBody := `{"version":1,"clusterId":"cluster-broker","owner":{"nodeId":"local-broker","incarnation":"` + info.Owner.Incarnation + `","generation":1},"key":"broker-intent-1","spec":{"templateID":"test","storageBindingID":"dataset-a","timeout":60,"envVars":{"PRIVATE":"retained"},"egress":{"mode":"deny","credentialRoutes":["github"]}}}`
	intentResp := f.request(f.public, "POST", "/v1/create-intents", intentBody, nil, 201)
	intentJSON, _ := json.Marshal(intentResp)
	if !strings.Contains(string(intentJSON), `"credentialRoutes":["github"]`) {
		t.Fatalf("create-intent response missing credentialRoutes: %s", intentJSON)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+intentResp["sandboxID"].(string), "", nil, 204)

	// Capture snapshot -> snapshot response has ZERO secrets or credentialRoutes.
	snap := f.request(f.public, "POST", "/v1/sandboxes/"+parentID+"/snapshots", "", nil, 201)
	snapJSON, _ := json.Marshal(snap)
	for _, forbidden := range []string{openaiSecret, openaiPath, "credentialRoutes"} {
		if strings.Contains(string(snapJSON), forbidden) {
			t.Fatalf("snapshot response leaked %q: %s", forbidden, snapJSON)
		}
	}
	snapID := snap["id"].(string)

	// Default restore MUST NOT inherit parent "openai"!
	forkDefault := f.request(f.public, "POST", "/v1/snapshots/"+snapID+"/restore", `{}`, nil, 201)
	forkDefaultJSON, _ := json.Marshal(forkDefault)
	if strings.Contains(string(forkDefaultJSON), "credentialRoutes") {
		t.Fatalf("default snapshot restore inherited parent credentialRoutes: %s", forkDefaultJSON)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+forkDefault["sandboxID"].(string), "", nil, 204)

	// Explicit new grant restore grants ONLY "github"!
	forkRegrant := f.request(f.public, "POST", "/v1/snapshots/"+snapID+"/restore", `{"credentialRoutes":["github"]}`, nil, 201)
	forkRegrantJSON, _ := json.Marshal(forkRegrant)
	if !strings.Contains(string(forkRegrantJSON), `"credentialRoutes":["github"]`) || strings.Contains(string(forkRegrantJSON), `"openai"`) {
		t.Fatalf("explicit snapshot restore grant mismatch: %s", forkRegrantJSON)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+forkRegrant["sandboxID"].(string), "", nil, 204)

	// Unauthorized or malformed create / restore credentialRoutes returns 400!
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","egress":{"mode":"deny","credentialRoutes":["forbidden"]}}`, nil, 400)
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","egress":{"mode":"deny","credentialRoutes":["../bad"]}}`, nil, 400)
	f.request(f.public, "POST", "/v1/snapshots/"+snapID+"/restore", `{"credentialRoutes":["forbidden"]}`, nil, 400)
	f.request(f.public, "POST", "/v1/snapshots/"+snapID+"/restore", `{"credentialRoutes":["../bad"]}`, nil, 400)
	f.request(f.public, "POST", "/v1/checkpoints/chk-1/restore", `{"manifestSHA256":"`+strings.Repeat("b", 64)+`","credentialRoutes":["../bad"]}`, nil, 400)

	f.request(f.public, "DELETE", "/sandboxes/"+parentID, "", nil, 204)
	f.request(f.public, "DELETE", "/v1/snapshots/"+snapID, "", nil, 204)
}
