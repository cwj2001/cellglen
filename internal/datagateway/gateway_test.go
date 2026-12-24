package datagateway

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests exercise real HTTPS sockets and production data transports. The
// relay is a protocol observer, not a native runtime qualification substitute.
type certificateAuthority struct {
	t      *testing.T
	dir    string
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	roots  *x509.CertPool
	caPath string
	next   int64
}

func newCA(t *testing.T) *certificateAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(t, err)
	cert, err = x509.ParseCertificate(der)
	must(t, err)
	ca := &certificateAuthority{t: t, dir: t.TempDir(), cert: cert, key: key, roots: x509.NewCertPool(), next: 1}
	ca.roots.AddCert(cert)
	ca.caPath = filepath.Join(ca.dir, "ca.pem")
	must(t, os.WriteFile(ca.caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	return ca
}

func (ca *certificateAuthority) identity(cn string) nodeagent.TLSFiles {
	ca.t.Helper()
	ca.next++
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(ca.t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(ca.next), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	cert.DNSNames = []string{cn}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
	must(ca.t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	must(ca.t, err)
	files := nodeagent.TLSFiles{CertFile: filepath.Join(ca.dir, cn+".pem"), KeyFile: filepath.Join(ca.dir, cn+".key"), CAFile: ca.caPath}
	must(ca.t, os.WriteFile(files.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	must(ca.t, os.WriteFile(files.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600))
	return files
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal("test setup or transport failed")
	}
}

func gatewayConfig(t *testing.T) (Config, *certificateAuthority, nodeagent.TLSFiles) {
	t.Helper()
	ca := newCA(t)
	gateway := ca.identity("data-gateway")
	public := ca.identity("public-data")
	node := ca.identity("node-cert")
	return Config{Listen: "127.0.0.1:0", PublicTLS: PublicTLS{CertFile: public.CertFile, KeyFile: public.KeyFile}, ClusterID: "cluster", GatewayIdentity: "data-gateway", TLS: gateway, Nodes: []Node{{ID: "node-a", Incarnation: "persisted-incarnation", Identity: "node-cert", URL: "https://127.0.0.1:1"}}}, ca, node
}

func startGateway(t *testing.T, cfg Config, ca *certificateAuthority) (*http.Client, string) {
	t.Helper()
	gateway, err := New(cfg)
	must(t, err)
	return serveGateway(t, gateway, ca)
}

func serveGateway(t *testing.T, gateway *Gateway, ca *certificateAuthority) (*http.Client, string) {
	t.Helper()
	listener, err := net.Listen("tcp", gateway.listen)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gateway.ServeListener(ctx, listener) }()
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.roots}, Proxy: nil}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		cancel()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(5 * time.Second):
			t.Error("gateway shutdown did not finish")
		}
	})
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}, "https://" + listener.Addr().String()
}

func dataRequest(t *testing.T, ctx context.Context, method, rawURL, id string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	must(t, err)
	r.Header.Set("E2b-Sandbox-Id", id)
	r.Header.Set("E2b-Sandbox-Port", "49983")
	r.Header.Set("X-Access-Token", strings.Repeat("t", 48))
	return r
}

func TestStandaloneHTTPSStreamingCancellationAndIsolation(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	id, err := core.NewExecutionID(core.ExecutionRouteTag(cfg.Nodes[0].ID, cfg.Nodes[0].Incarnation, cfg.ClusterID), false)
	must(t, err)
	canceled := make(chan struct{}, 1)
	var calls atomic.Int32
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		user, pass, basic := r.BasicAuth()
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != cfg.GatewayIdentity || r.URL.Path != "/v1/executions/"+id+"/files" || r.URL.RawQuery != "path=%2Ftmp%2Fprobe" || r.Header.Get(nodeagent.HeaderNodeID) != cfg.Nodes[0].ID || r.Header.Get(nodeagent.HeaderIncarnation) != cfg.Nodes[0].Incarnation || r.Header.Get(nodeagent.HeaderGeneration) != "1" || r.Header.Get(nodeagent.HeaderClusterID) != cfg.ClusterID || r.Header.Get("X-API-KEY") != "" || r.Header.Get("X-Access-Token") != strings.Repeat("t", 48) || !basic || user != "user" || pass != "" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "https://client.example")
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		canceled <- struct{}{}
	}))
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	client, base := startGateway(t, cfg, ca)
	ctx, cancel := context.WithCancel(context.Background())
	r := dataRequest(t, ctx, "GET", base+"/files?path=%2Ftmp%2Fprobe", id)
	r.SetBasicAuth("user", "")
	r.Header.Set("X-API-KEY", "not-data-authorization")
	for _, h := range []string{nodeagent.HeaderNodeID, nodeagent.HeaderIncarnation, nodeagent.HeaderClusterID, nodeagent.HeaderGeneration} {
		r.Header.Set(h, "caller-must-not-control")
	}
	response, err := client.Do(r)
	must(t, err)
	if response.StatusCode != 200 || response.Header.Get("Access-Control-Allow-Origin") != "https://client.example" {
		t.Fatal("headers or pinned request lost")
	}
	line, err := bufio.NewReader(response.Body).ReadString('\n')
	must(t, err)
	if line != "first\n" {
		t.Fatal("first stream chunk was buffered")
	}
	cancel()
	response.Body.Close()
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("public cancellation did not reach relay")
	}
	for _, path := range []string{"/v1/commands", "/v2/sandboxes", "/internal/nodes", "/freeze", "/files/%252e%252e/freeze"} {
		r := dataRequest(t, context.Background(), "POST", base+path, id)
		response, err := client.Do(r)
		must(t, err)
		response.Body.Close()
		if response.StatusCode != 403 {
			t.Fatal("non-data route exposed")
		}
	}
	unknown, err := core.NewExecutionID("aaaaaaa", false)
	must(t, err)
	for _, tc := range []struct {
		id, port string
		status   int
	}{{unknown, "49983", 401}, {id, "080", 403}} {
		r := dataRequest(t, context.Background(), "GET", base+"/files", tc.id)
		r.Header.Set("E2b-Sandbox-Port", tc.port)
		response, err := client.Do(r)
		must(t, err)
		response.Body.Close()
		if response.StatusCode != tc.status {
			t.Fatal("unknown owner or guest port accepted")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("rejected request contacted relay")
	}
	response, err = client.Get(base + "/healthz")
	must(t, err)
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("standalone health unavailable")
	}
}

func TestImmutableDirectoryStartupGuards(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	// Cold startup has no dependency on this deliberately unavailable origin.
	gateway, err := New(cfg)
	must(t, err)
	must(t, gateway.Close())
	for _, change := range []func(*Config){
		func(c *Config) { c.Nodes = nil },
		func(c *Config) { c.Nodes[0].Incarnation = "" },
		func(c *Config) { c.Nodes = append(c.Nodes, c.Nodes[0]) },
		func(c *Config) { c.Nodes[0].Identity = c.GatewayIdentity },
		func(c *Config) { c.Nodes[0].URL = "http://127.0.0.1" },
		func(c *Config) { c.Nodes[0].URL = "https://127.0.0.1/private" },
		func(c *Config) { c.Nodes[0].URL = "https://user:pass@127.0.0.1" },
		func(c *Config) { c.GatewayIdentity = "other-role" },
	} {
		bad := cfg
		bad.Nodes = append([]Node(nil), cfg.Nodes...)
		change(&bad)
		if app, err := New(bad); err == nil {
			app.Close()
			t.Fatal("invalid trusted owner configuration accepted")
		}
	}
}

func TestPrivateConfigurationFiles(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	name := filepath.Join(t.TempDir(), "gateway.json")
	content, err := json.Marshal(cfg)
	must(t, err)
	must(t, os.WriteFile(name, content, 0600))
	_, err = Load(name)
	must(t, err)
	must(t, os.Chmod(name, 0644))
	if _, err := Load(name); err == nil {
		t.Fatal("public configuration accepted")
	}
	must(t, os.Chmod(name, 0600))
	link := name + ".link"
	must(t, os.Symlink(name, link))
	if _, err := Load(link); err == nil {
		t.Fatal("symlink configuration accepted")
	}
	must(t, os.Remove(link))
	must(t, os.Link(name, link))
	if _, err := Load(name); err == nil {
		t.Fatal("hardlinked configuration accepted")
	}
	must(t, os.Remove(link))
	for _, invalid := range []string{string(content) + " {}", `{"postgresURL":"forbidden"}`, strings.Repeat(" ", (2<<20)+1)} {
		must(t, os.WriteFile(name, []byte(invalid), 0600))
		if _, err := Load(name); err == nil {
			t.Fatal("invalid or overlarge config accepted")
		}
	}
}

func TestManagementAllowanceConfigDefaultsAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.json")
	for _, tc := range []struct {
		input string
		want  int
	}{
		{`{}`, 10},
		{`{"managementBodyTimeoutSeconds":0}`, 10},
		{`{"managementBodyTimeoutSeconds":7}`, 7},
		{`{"managementBodyTimeoutSeconds":-1}`, 0},
		{`{"managementBodyTimeoutSeconds":9223372037}`, 0},
	} {
		must(t, os.WriteFile(path, []byte(tc.input), 0600))
		cfg, err := Load(path)
		if tc.want == 0 {
			if err == nil {
				t.Fatalf("invalid allowance loaded: %s", tc.input)
			}
		} else if err != nil || cfg.ManagementBodyTimeoutSeconds != tc.want {
			t.Fatalf("%s: allowance %d, %v; want %d", tc.input, cfg.ManagementBodyTimeoutSeconds, err, tc.want)
		}
	}
	if _, err := New(Config{ManagementBodyTimeoutSeconds: -1}); err == nil || !strings.Contains(err.Error(), "managementBodyTimeoutSeconds") {
		t.Fatal("gateway constructor did not reject invalid allowance before effects")
	}
}

func TestNodeCertificateRoleIsPinned(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	var calls atomic.Int32
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(204)
	}))
	var err error
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	cfg.Nodes[0].Identity = "another-node-cert"
	client, base := startGateway(t, cfg, ca)
	id, err := core.NewExecutionID(core.ExecutionRouteTag(cfg.Nodes[0].ID, cfg.Nodes[0].Incarnation, cfg.ClusterID), false)
	must(t, err)
	response, err := client.Do(dataRequest(t, context.Background(), "GET", base+"/health", id))
	must(t, err)
	response.Body.Close()
	if response.StatusCode != http.StatusBadGateway || calls.Load() != 0 {
		t.Fatal("CA-valid but wrong-role node certificate accepted")
	}
}

func TestStandaloneApplicationPathsAuthorizationAndHealthDispatch(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	id, err := core.NewExecutionID(core.ExecutionRouteTag(cfg.Nodes[0].ID, cfg.Nodes[0].Incarnation, cfg.ClusterID), false)
	must(t, err)
	const query = "filter=a%2Fb&odd=x;y&raw=%252f"
	var calls atomic.Int32
	// This observer checks the authenticated private HTTP protocol. Actual
	// current-binding selection/final-hop stripping is covered by node data tests.
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		const prefix = "/v1/executions/"
		suffix := strings.TrimPrefix(r.URL.EscapedPath(), prefix+id)
		validPath := suffix == "/healthz" || suffix == "/v2/sandboxes" || suffix == "/api/a%2Fb/%252e%252e//items"
		authorization := r.Header.Get("Authorization")
		basicUser, basicPassword, basic := r.BasicAuth()
		validAuthorization := authorization == "Bearer application-only" || basic && basicUser == "app-user" && basicPassword == "app-password"
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != cfg.GatewayIdentity || !validPath || r.URL.RawQuery != query || r.Header.Get("E2b-Sandbox-Port") != "8080" || r.Header.Get("E2b-Sandbox-Id") != id || r.Header.Get(nodeagent.HeaderNodeID) != cfg.Nodes[0].ID || r.Header.Get(nodeagent.HeaderIncarnation) != cfg.Nodes[0].Incarnation || r.Header.Get(nodeagent.HeaderGeneration) != "1" || r.Header.Get(nodeagent.HeaderClusterID) != cfg.ClusterID || r.Header.Get("X-API-KEY") != "" || !validAuthorization {
			http.Error(w, "application relay protocol changed", 400)
			return
		}
		if r.Method == http.MethodGet && suffix == "/healthz" {
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, "application-health")
			return
		}
		var operation struct {
			Left  int `json:"left"`
			Right int `json:"right"`
		}
		if r.Method != http.MethodPatch || json.NewDecoder(r.Body).Decode(&operation) != nil {
			http.Error(w, "application body changed", 400)
			return
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]int{"sum": operation.Left + operation.Right})
	}))
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	client, base := startGateway(t, cfg, ca)
	for index, pathname := range []string{"/healthz", "/v2/sandboxes", "/api/a%2Fb/%252e%252e//items"} {
		request := dataRequest(t, context.Background(), http.MethodPatch, base+pathname+"?"+query, id)
		if index == 0 {
			request.Method = http.MethodGet
		}
		request.Header.Set("E2b-Sandbox-Port", "8080")
		request.Header.Set("X-API-KEY", "must-not-reach-relay")
		request.Header.Set("Authorization", "Bearer application-only")
		if index == 1 {
			request.SetBasicAuth("app-user", "app-password")
		}
		if index != 0 {
			request.Body = io.NopCloser(strings.NewReader(`{"left":17,"right":25}`))
		}
		response, err := client.Do(request)
		must(t, err)
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		must(t, err)
		status, expected := http.StatusCreated, "{\"sum\":42}\n"
		if index == 0 {
			status, expected = http.StatusAccepted, "application-health"
		}
		if response.StatusCode != status || string(body) != expected {
			t.Fatal("standalone gateway did not forward application path/body/authorization")
		}
	}
	// Any guest header, even empty/partial, must take authenticated dispatch
	// rather than falling through to the standalone process health handler.
	for _, key := range []string{"E2b-Sandbox-Id", "E2b-Sandbox-Port", "X-Access-Token"} {
		request, err := http.NewRequest(http.MethodGet, base+"/healthz", nil)
		must(t, err)
		request.Header.Set(key, "")
		response, err := client.Do(request)
		must(t, err)
		response.Body.Close()
		if response.StatusCode < 400 {
			t.Fatal("invalid guest selection escaped through standalone health")
		}
	}
	for _, method := range []string{http.MethodConnect, http.MethodGet} {
		request := dataRequest(t, context.Background(), method, base+"/healthz", id)
		request.Header.Set("E2b-Sandbox-Port", "8080")
		if method == http.MethodGet {
			request.Header.Set("Connection", "keep-alive, Upgrade")
			request.Header.Set("Upgrade", "websocket")
		}
		response, err := client.Do(request)
		must(t, err)
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatal("standalone gateway accepted application tunnel or upgrade")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("denied guest request reached private transport")
	}
}
