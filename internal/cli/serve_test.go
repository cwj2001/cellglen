package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/buildinfo"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type controllerTestListener struct {
	incoming chan net.Conn
	closed   chan struct{}
}

func (l controllerTestListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.incoming:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l controllerTestListener) Close() error { close(l.closed); return nil }
func (controllerTestListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestControllerFatalTCPShutdown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		drain   bool
		timeout bool
	}{
		{name: "serving"},
		{name: "during_drain", drain: true},
		{name: "force_close", timeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				l := controllerTestListener{incoming: make(chan net.Conn, 1), closed: make(chan struct{})}
				client, conn := net.Pipe()
				defer client.Close()
				defer conn.Close()
				l.incoming <- conn

				active, respond, interrupted := make(chan struct{}), make(chan struct{}), make(chan struct{})
				releaseHandler := sync.OnceFunc(func() { close(respond) })
				defer releaseHandler()
				httpServer := controllerHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(active)
					select {
					case <-respond:
						w.WriteHeader(http.StatusNoContent)
					case <-r.Context().Done():
						close(interrupted)
					}
				}), nil)
				defer httpServer.Close()
				done := make(chan error, 1)
				notifyServeDone := make(chan struct{})
				finishServe := sync.OnceFunc(func() { close(notifyServeDone) })
				defer finishServe()
				go func() {
					err := httpServer.Serve(l)
					<-notifyServeDone
					done <- err
				}()
				if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				<-active

				draining := make(chan struct{})
				beginShutdown := sync.OnceFunc(func() { close(draining) })
				fatal := make(chan error, 1)
				result := make(chan error, 1)
				go func() { result <- waitForController(ctx, httpServer, done, fatal, beginShutdown, 10*time.Second) }()
				if tc.drain {
					cancel()
					synctest.Wait()
					select {
					case <-draining:
					default:
						t.Fatal("controller did not withdraw readiness before the drain delay")
					}
					select {
					case <-l.closed:
						t.Fatal("HTTP listener closed before the drain delay")
					default:
					}
				}
				failure := errors.New("gateway TCP TLS listener stopped")
				fatal <- failure
				synctest.Wait()
				select {
				case <-draining:
				default:
					t.Fatal("fatal listener error did not withdraw readiness")
				}
				select {
				case <-l.closed:
				default:
					t.Fatal("fatal listener error did not immediately stop HTTP accepts")
				}
				select {
				case <-interrupted:
					t.Fatal("fatal listener error interrupted an active HTTP request before the grace period")
				default:
				}

				if tc.timeout {
					time.Sleep(30 * time.Second)
					synctest.Wait()
					select {
					case <-interrupted:
					default:
						t.Fatal("active HTTP request survived the shutdown deadline")
					}
				} else {
					releaseHandler()
					res, err := http.ReadResponse(bufio.NewReader(client), nil)
					if err != nil {
						t.Fatal(err)
					}
					res.Body.Close()
					if res.StatusCode != http.StatusNoContent {
						t.Fatalf("active request did not complete gracefully: %s", res.Status)
					}
					// Let the HTTP server's shutdown poll observe the completed request.
					time.Sleep(time.Second)
					synctest.Wait()
				}
				select {
				case err := <-result:
					t.Fatalf("shutdown returned before joining HTTP serve: %v", err)
				default:
				}
				finishServe()
				err := <-result
				if !errors.Is(err, failure) || errors.Is(err, context.DeadlineExceeded) != tc.timeout {
					t.Fatalf("shutdown did not preserve the expected error causes: %v", err)
				}
			})
		})
	}
}

type controllerCloseFunc func() error

func (f controllerCloseFunc) Close() error { return f() }

func TestControllerShutdownReportsSafeCloseFailure(t *testing.T) {
	prior := errors.New("HTTP shutdown interrupted")
	private := errors.New("failed retiring standby with sensitive native details")
	var result error = prior
	closeController(controllerCloseFunc(func() error { return private }), &result)
	if !errors.Is(result, prior) || !errors.Is(result, errControllerShutdown) ||
		errors.Is(result, private) || strings.Contains(result.Error(), private.Error()) {
		t.Fatalf("wrong controller shutdown error: %v", result)
	}
}

func TestControllerLogsSafeStandbyReloadReason(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, nil))
	private := errors.New("sensitive reload details")
	logHostConfigReloadError(log, errors.Join(server.ErrStandbyPoolRestart, private))
	var event struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Reason != server.ErrStandbyPoolRestart.Error() || strings.Contains(out.String(), private.Error()) {
		t.Fatalf("wrong controller reload log: %s", out.String())
	}
}

func writePrivateNodeServeConfig(t *testing.T, dir, name string, cfg nodeagent.Config) string {
	t.Helper()
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadNodeReloadConfigStandbyPoolRequiresRestart(t *testing.T) {
	enabled := &nodeagent.StandbyPoolConfig{
		Enabled: true, MaxTotalStandbys: 2, MaxMemoryBytes: 1 << 30, IdleTTLSeconds: 30,
		Templates: []nodeagent.StandbyTemplateConfig{{TemplateID: "base", TargetCount: 1}},
	}
	disabled := &nodeagent.StandbyPoolConfig{MaxTotalStandbys: 5}
	changedLimit, changedTargets := *enabled, *enabled
	changedLimit.MaxMemoryBytes /= 2
	changedTargets.Templates = []nodeagent.StandbyTemplateConfig{{TemplateID: "base", TargetCount: 2}}
	for _, tc := range []struct {
		name          string
		startup, next *nodeagent.StandbyPoolConfig
		wantRestart   bool
	}{
		{"enabled unchanged", enabled, enabled, false},
		{"omitted remains off", nil, disabled, false},
		{"disabled remains off", disabled, nil, false},
		{"enable", nil, enabled, true},
		{"disable", enabled, disabled, true},
		{"change limit", enabled, &changedLimit, true},
		{"change target", enabled, &changedTargets, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startup := nodeagent.Config{ID: "node", ClusterID: "cluster", ControllerIdentity: "controller", StandbyPool: tc.startup}
			next := startup
			next.StandbyPool = tc.next
			pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
			key := base64.StdEncoding.EncodeToString(pub)
			next.StreamVerifyKeys = map[string]string{"next": key}
			path := writePrivateNodeServeConfig(t, t.TempDir(), "node.json", next)
			_, err := loadNodeReloadConfig(path, startup, true)
			if tc.wantRestart && !errors.Is(err, errNodeStandbyPoolRestart) || !tc.wantRestart && err != nil {
				t.Fatalf("host-policy reload error = %v; want restart required = %t", err, tc.wantRestart)
			}
			got, err := loadNodeReloadConfig(path, startup, false)
			if err != nil || got.StreamVerifyKeys["next"] != key {
				t.Fatalf("periodic reload did not load new stream key: %v", err)
			}
		})
	}
}

func TestServeNodeAgentPreservesWrappedStartupCauses(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	resDir := filepath.Join(dir, "resources")
	homeDir := filepath.Join(dir, "home")
	stateDir := filepath.Join(dir, "state")
	tplDir := filepath.Join(dir, "tpl")
	for _, d := range []string{resDir, homeDir, stateDir, tplDir} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	const sentinelMarker = "cellglen-test-marker"
	keyPath := filepath.Join(dir, "node.key")
	if err := os.WriteFile(keyPath, []byte(sentinelMarker), 0600); err != nil {
		t.Fatal(err)
	}

	baseCfg := func() nodeagent.Config {
		return nodeagent.Config{
			ID:                           "worker-1",
			StateDir:                     stateDir,
			Listen:                       "127.0.0.1:9443",
			ControlPlaneURL:              "https://127.0.0.1:8443",
			ControllerIdentity:           "controller-management",
			ClusterID:                    "test-cluster",
			TemplateID:                   "base",
			ManagementBodyTimeoutSeconds: 10,
			HeartbeatIntervalSeconds:     5,
			PortMin:                      24000,
			PortMax:                      24199,
			MaxInstances:                 4,
			MaxSnapshots:                 8,
			TLS: nodeagent.TLSFiles{
				CertFile: filepath.Join(dir, "node.crt"),
				KeyFile:  keyPath,
				CAFile:   filepath.Join(dir, "ca.crt"),
			},
			Worker: worker.Config{
				Firecracker:             "/opt/cellglen/firecracker",
				Kernel:                  "/opt/cellglen/vmlinux",
				Helper:                  "/usr/local/bin/vmm-helper",
				Home:                    homeDir,
				TemplateDir:             tplDir,
				CPUCount:                1,
				MemoryMB:                512,
				DiskSizeMB:              1024,
				OperationTimeoutSeconds: 60,
			},
			NodeResources: worker.NodeResourceConfig{
				StateDir:               resDir,
				MemoryPolicy:           worker.Guaranteed,
				MemoryPoolBytes:        512 << 20,
				StartupCPUMilliPerVCPU: 1000,
				StartupMemoryPercent:   100,
			},
		}
	}

	// 1. Node resource authority initialization error preserves wrapped underlying cause.
	badResCfg := baseCfg()
	badResCfg.NodeResources.RuntimeCPU = &worker.RuntimeCPUConfig{
		Root:     "/sys/fs/cgroup/cellglen-nonexistent-issue156-test",
		QuotaUS:  100000,
		PeriodUS: 100000,
		Weight:   100,
	}
	err := serveNodeAgentConfig(context.Background(), writePrivateNodeServeConfig(t, dir, "bad-res.json", badResCfg))
	if err == nil {
		t.Fatal("expected node resource initialization error, got nil")
	}
	if !strings.HasPrefix(err.Error(), "cannot initialize node resource authority: ") {
		t.Fatalf("unexpected error prefix: %q", err.Error())
	}
	cause := errors.Unwrap(err)
	if cause == nil || strings.TrimSpace(cause.Error()) == "" {
		t.Fatalf("resource error did not wrap underlying cause: %v", err)
	}
	if strings.Contains(err.Error(), sentinelMarker) {
		t.Fatalf("error leaked private file content: %v", err)
	}

	// 2. Native execution engine initialization error preserves wrapped underlying cause.
	engineCfg := baseCfg()
	err = serveNodeAgentConfig(context.Background(), writePrivateNodeServeConfig(t, dir, "bad-engine.json", engineCfg))
	if err == nil {
		t.Fatal("expected native execution engine initialization error, got nil")
	}
	if !strings.HasPrefix(err.Error(), "cannot initialize native execution engine: ") {
		t.Fatalf("unexpected engine error prefix: %q", err.Error())
	}
	engineCause := errors.Unwrap(err)
	if engineCause == nil || strings.TrimSpace(engineCause.Error()) == "" {
		t.Fatalf("engine error did not wrap underlying cause: %v", err)
	}
	if strings.Contains(err.Error(), sentinelMarker) {
		t.Fatalf("engine error leaked private file content: %v", err)
	}

	// 3. Node config with egressBroker section loads cleanly via serve node-agent (before engine init).
	brokerSecret := filepath.Join(dir, "openai.secret")
	if err := os.WriteFile(brokerSecret, []byte("example-broker-secret-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	brokerCfg := baseCfg()
	brokerCfg.EgressBroker = &egressbroker.Config{
		Routes: []egressbroker.CredentialRouteConfig{{
			Name:         "openai",
			Origin:       "https://api.openai.test",
			HeaderName:   "Authorization",
			HeaderPrefix: "Bearer ",
			SecretFile:   brokerSecret,
			EnvVar:       "OPENAI_API_KEY",
		}},
	}
	err = serveNodeAgentConfig(context.Background(), writePrivateNodeServeConfig(t, dir, "broker-node.json", brokerCfg))
	if err == nil || !strings.HasPrefix(err.Error(), "cannot initialize native execution engine: ") {
		t.Fatalf("expected broker node config to pass nodeagent.Load and reach engine init, got: %v", err)
	}
}

func gatewayServeFixture(t *testing.T) (datagateway.Config, *x509.CertPool, func(string, x509.ExtKeyUsage) nodeagent.TLSFiles) {
	t.Helper()
	dir := t.TempDir()
	ca, key, caPEM, _, err := generateCA("gateway-test-ca", "cellglen", 1)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	issue := func(id string, usage x509.ExtKeyUsage) nodeagent.TLSFiles {
		t.Helper()
		certPEM, keyPEM, err := issueCert(ca, key, id, "cellglen", []x509.ExtKeyUsage{usage}, nil, []net.IP{net.IPv4(127, 0, 0, 1)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		f := nodeagent.TLSFiles{CAFile: caPath, CertFile: filepath.Join(dir, id+".crt"), KeyFile: filepath.Join(dir, id+".key")}
		if err := os.WriteFile(f.CertFile, certPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.KeyFile, keyPEM, 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	public := issue("public", x509.ExtKeyUsageServerAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return datagateway.Config{
		Listen: "127.0.0.1:0", ClusterID: "cluster", GatewayIdentity: "gateway",
		TLS:          issue("gateway", x509.ExtKeyUsageClientAuth),
		PublicTLS:    datagateway.PublicTLS{CertFile: public.CertFile, KeyFile: public.KeyFile},
		NodeRegistry: &datagateway.NodeRegistryConfig{Enabled: true, PollIntervalSeconds: 1},
	}, roots, issue
}

func writeGatewayServeConfig(t *testing.T, dir string, cfg datagateway.Config) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

type gatewayLogWriter func([]byte) (int, error)

func (f gatewayLogWriter) Write(p []byte) (int, error) { return f(p) }

func TestServeGatewaySanitizesErrors(t *testing.T) {
	const privateMarker = "private-gateway-detail"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ := gatewayServeFixture(t)
	cfg.PostgresDSNFile = filepath.Join(dir, privateMarker+".dsn")
	if err := os.WriteFile(cfg.PostgresDSNFile, []byte("postgres://gateway:"+privateMarker+"@127.0.0.1:1/cluster?sslmode=invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	registryConfig := writeGatewayServeConfig(t, t.TempDir(), cfg)

	cfg.PostgresDSNFile, cfg.NodeRegistry = "", nil
	cfg.Nodes = []datagateway.Node{{ID: "node", Identity: "node", Incarnation: "boot", URL: "https://127.0.0.1:1"}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg.Listen = listener.Addr().String()
	bindConfig := writeGatewayServeConfig(t, t.TempDir(), cfg)

	for _, tc := range []struct {
		name, reason string
		args         []string
	}{
		{"config", "config_invalid", []string{"--" + privateMarker}},
		{"postgres", "postgres_registry_unavailable", []string{"--config", registryConfig}},
		{"bind", "listener_bind_failed", []string{"--config", bindConfig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diag bytes.Buffer
			if exit := runServe(t.Context(), append([]string{"gateway"}, tc.args...), io.Discard, &diag); exit != 1 {
				t.Fatalf("exit=%d, log=%s", exit, &diag)
			}
			var event struct {
				Message string `json:"msg"`
				Reason  string `json:"reason"`
			}
			logged := diag.String()
			if err := json.Unmarshal(diag.Bytes(), &event); err != nil || event.Message != "data gateway stopped" || event.Reason != tc.reason ||
				strings.Contains(logged, privateMarker) || strings.Contains(logged, registryConfig) || strings.Contains(logged, bindConfig) || strings.Contains(logged, listener.Addr().String()) {
				t.Fatalf("expected sanitized %q failure, got %s", tc.reason, logged)
			}
		})
	}
}

func TestServeGatewayPostgresRegistryHotRefresh(t *testing.T) {
	pg := testpg.New(t)
	cfg, roots, issue := gatewayServeFixture(t)
	// Controllers initialize and write the directory, but gateway connections
	// must work even when PostgreSQL rejects writes and migrations.
	raw, err := os.ReadFile(pg.DSNFile)
	if err != nil {
		t.Fatal("cannot read test PostgreSQL DSN")
	}
	base, query, _ := strings.Cut(strings.TrimSpace(string(raw)), "?")
	opts, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal("invalid test PostgreSQL DSN options")
	}
	opts.Set("default_transaction_read_only", "on")
	cfg.PostgresDSNFile, cfg.PostgresSchema = filepath.Join(pg.DataDir, "readonly.dsn"), pg.Schema
	if err := os.WriteFile(cfg.PostgresDSNFile, []byte(base+"?"+opts.Encode()), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	registry, err := server.OpenPostgresNodeRegistry(ctx, pg.DSNFile, pg.Schema, store.PostgresTLSStrict, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	registry.ClusterID = cfg.ClusterID
	gatewayIdentity := cfg.GatewayIdentity
	makeNode := func(id, incarnation string) (server.RegisteredNode, string) {
		t.Helper()
		row := server.RegisteredNode{NodeID: id, Identity: id, Incarnation: incarnation}
		sandboxID, err := core.ExecutionIDForOperation(core.ExecutionRouteTag(id, incarnation, cfg.ClusterID), false, "gateway-test")
		if err != nil {
			t.Fatal(err)
		}
		relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != gatewayIdentity ||
				r.URL.Path != "/v1/executions/"+sandboxID+"/health" || r.Header.Get(nodeagent.HeaderNodeID) != id ||
				r.Header.Get(nodeagent.HeaderIncarnation) != incarnation {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		relay.TLS, err = nodeagent.ServerTLS(issue(row.Identity, x509.ExtKeyUsageServerAuth))
		if err != nil {
			t.Fatal(err)
		}
		relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		relay.StartTLS()
		t.Cleanup(relay.Close)
		row.Address = relay.URL
		return row, sandboxID
	}

	static, staticID := makeNode("static", "persisted-incarnation")
	dynamic, dynamicID := makeNode("dynamic", "persisted-incarnation")
	registered, err := registry.RegisterNode(ctx, dynamic)
	if err != nil {
		t.Fatal(err)
	}
	conflicting := cfg
	conflicting.Nodes = []datagateway.Node{dynamic.GatewayNode()}
	conflictingPath := writeGatewayServeConfig(t, t.TempDir(), conflicting)
	if err := serveGateway(ctx, []string{"--config", conflictingPath}, io.Discard, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "initial node directory") {
		t.Fatalf("startup did not reject a static/registry collision: %v", err)
	}
	cfg.Nodes = []datagateway.Node{static.GatewayNode()}
	path := writeGatewayServeConfig(t, t.TempDir(), cfg)
	ready := make(chan string, 1)
	logger := slog.New(slog.NewJSONHandler(gatewayLogWriter(func(p []byte) (int, error) {
		var event struct {
			Msg     string `json:"msg"`
			Address string `json:"address"`
		}
		if err := json.Unmarshal(p, &event); err == nil && event.Msg == "gateway listening" {
			ready <- event.Address
		}
		return len(p), nil
	}), nil))
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = serveGateway(ctx, []string{"--config", path}, io.Discard, logger)
	}()
	// Join before registered t.Cleanup calls close the relays or drop the schema.
	defer func() {
		cancel()
		select {
		case <-done:
			if serveErr != nil {
				t.Errorf("gateway shutdown: %v", serveErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not stop")
		}
	}()
	var address string
	select {
	case address = <-ready:
	case <-done:
		t.Fatalf("gateway stopped before listening: %v", serveErr)
	case <-ctx.Done():
		t.Fatal("gateway did not start")
	}

	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	get := func(id string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address+"/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("E2b-Sandbox-Id", id)
		req.Header.Set("E2b-Sandbox-Port", "49983")
		req.Header.Set("X-Access-Token", strings.Repeat("t", 48))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, id := range []string{staticID, dynamicID} {
		if got := get(id); got != http.StatusNoContent {
			t.Fatalf("initial route %s was unavailable: status %d", id, got)
		}
	}
	waitForRoute := func(id string, want int) {
		t.Helper()
		deadline := time.NewTimer(4 * time.Second)
		defer deadline.Stop()
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			if got := get(id); got == want {
				return
			}
			select {
			case <-deadline.C:
				t.Fatalf("route %s did not reach HTTP %d after registry update", id, want)
			case <-ticker.C:
			}
		}
	}
	if err := registry.RemoveNode(ctx, registered.NodeID, registered.Revision); err != nil {
		t.Fatal(err)
	}
	waitForRoute(dynamicID, http.StatusUnauthorized)
	if got := get(staticID); got != http.StatusNoContent {
		t.Fatalf("empty registry displaced the static route: status %d", got)
	}
	replacement, replacementID := makeNode("dynamic", "replacement-incarnation")
	if _, err := registry.RegisterNode(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	waitForRoute(replacementID, http.StatusNoContent)
	if got := get(dynamicID); got != http.StatusUnauthorized {
		t.Fatalf("replacement restored retired route: status %d", got)
	}
}

func TestGatewayDoctorRegistryOnlyChecksDSNOffline(t *testing.T) {
	cfg, _, _ := gatewayServeFixture(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg.PostgresDSNFile = filepath.Join(dir, "pg.dsn")
	for _, tc := range []struct {
		mode   string
		status string
	}{{"disable", "pass"}, {"require", "fail"}} {
		if tc.mode == "require" {
			cfg.DirectoryMode = "postgres"
			cfg.NodeRegistry = nil
		}
		path := writeGatewayServeConfig(t, dir, cfg)
		t.Run(tc.mode, func(t *testing.T) {
			if err := os.WriteFile(cfg.PostgresDSNFile, []byte("postgres://gateway:private-value@127.0.0.1:1/cluster?sslmode="+tc.mode), 0600); err != nil {
				t.Fatal(err)
			}
			env := defaultDoctorEnv()
			stat := env.lstat
			env.lstat = func(path string) (fileMeta, error) {
				if path == "/usr/local/bin/cellglen" {
					return fileMeta{}, os.ErrNotExist
				}
				return stat(path)
			}
			env.lookTool = func(string) (string, error) { return "", os.ErrNotExist }
			result := executeGatewayDoctor(dir, path, "cellglen-data-gateway.service", env)
			if result.OK != (tc.status == "pass") {
				t.Fatalf("offline registry-only gateway validation: %+v", result)
			}
			for _, check := range result.Checks {
				if check.Name == "postgres_dsn_file" && check.Status == tc.status && !strings.Contains(check.Detail, "private-value") {
					return
				}
			}
			t.Fatalf("missing redacted DSN check: %+v", result.Checks)
		})
	}
}

func TestServeSIGHUPReload(t *testing.T) {
	cfg, _, issue := gatewayServeFixture(t)
	cert, err := nodeagent.NewReloaderTLS(&cfg.TLS, cfg.GatewayIdentity, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	client, err := nodeagent.ClientTLS(cfg.TLS, cfg.GatewayIdentity)
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.GetClientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan error, 1)
	stop := watchCredentials(t.Context(), slog.New(slog.DiscardHandler), func(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
		core.WatchReload(ctx, interval, hup, func() error {
			err := cert.Reload()
			ready <- err
			return err
		}, onError)
	})
	defer stop()
	issue(cfg.GatewayIdentity, x509.ExtKeyUsageClientAuth)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SIGHUP did not trigger reload")
	}
	next, err := client.GetClientCertificate(nil)
	if err != nil || first.Leaf.Equal(next.Leaf) {
		t.Fatalf("mTLS client did not present renewed leaf: %v", err)
	}
}

// A fresh journal needs only an empty native inventory. Exercise the real
// agent, pinned manager and stream, without requiring KVM to run the CLI test.
type serveExportEngine struct {
	worker.Engine
	cfg     worker.Config
	manager *sharedfs.Manager
}

func (e serveExportEngine) Config() worker.Config { return e.cfg }
func (e serveExportEngine) RunningIDs(context.Context) (map[string]bool, error) {
	return map[string]bool{}, nil
}
func (e serveExportEngine) ReloadSharedFS(cfg sharedfs.Config) error { return e.manager.Reload(cfg) }

func TestServeNodeCredentialReloadKeepsHostPolicySignalOnly(t *testing.T) {
	dir := t.TempDir()
	oldPublic, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	initial := nodeagent.Config{
		ID: "node-a", ClusterID: "cluster", ControllerIdentity: "controller", TemplateID: "base",
		StateDir: filepath.Join(dir, "state"), PortMin: 24000, PortMax: 24003,
		Worker:           worker.Config{Home: filepath.Join(dir, "home"), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 5},
		StreamVerifyKeys: map[string]string{"primary": base64.StdEncoding.EncodeToString(oldPublic)},
	}
	if err := os.Mkdir(initial.Worker.Home, 0700); err != nil {
		t.Fatal(err)
	}
	path := writePrivateNodeServeConfig(t, dir, "node.json", initial)
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(dir, "resources"), MemoryPoolBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()
	manager, err := sharedfs.NewManager(sharedfs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	service, err := nodeagent.NewLocal(initial, serveExportEngine{cfg: initial.Worker, manager: manager}, resources)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	agent := service.(*nodeagent.Agent)
	done := make(chan error, 1)
	stop := watchHostConfig(t.Context(), slog.New(slog.DiscardHandler), func() error {
		return errors.New("unexpected periodic reload")
	}, func() error {
		err := reloadNodeSharedFS(path, initial, agent)
		done <- err
		return err
	})
	defer stop()
	reload := func(wantErr bool, wantName string) {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if (err != nil) != wantErr {
				t.Fatalf("reload error = %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SIGHUP did not reload exports")
		}
		info, err := service.Info(t.Context())
		if err != nil || info.Heartbeat.CPUCount != initial.Worker.CPUCount ||
			(wantName == "" && len(info.SharedFSExports) != 0) ||
			(wantName != "" && (len(info.SharedFSExports) != 1 || !info.SharedFSExports[wantName])) {
			t.Fatalf("wrong post-reload profile or grants: %v %v", info.SharedFSExports, err)
		}
	}
	root := t.TempDir()
	if err := os.WriteFile(root+"/file", []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	next := initial
	next.Worker.CPUCount = 3
	next.Worker.SharedFS = &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", root)}}
	next.StreamVerifyKeys = nil
	writePrivateNodeServeConfig(t, dir, "node.json", next)
	if err := reloadNodeStreamVerifyKeys(path, initial, agent); err == nil {
		t.Fatal("periodic refresh accepted empty trust for an enabled stream")
	}
	next.StreamVerifyKeys = map[string]string{
		"primary": initial.StreamVerifyKeys["primary"],
		"next":    base64.StdEncoding.EncodeToString(newPublic),
	}
	writePrivateNodeServeConfig(t, dir, "node.json", next)
	if err := reloadNodeStreamVerifyKeys(path, initial, agent); err != nil {
		t.Fatal(err)
	}
	info, err := service.Info(t.Context())
	if err != nil || len(info.SharedFSExports) != 0 {
		t.Fatalf("periodic credential refresh reloaded host exports: %v %v", info.SharedFSExports, err)
	}
	reload(false, "docs")
	s, err := manager.NewServer("live", []firecracker.SharedDirMountSpec{{Name: "docs", GuestPath: "/mnt/docs", ReadOnly: true}})
	if err != nil {
		t.Fatal(err)
	}
	host, guest := net.Pipe()
	go s.ServeConn(host)
	client := sharedfs.NewClient(guest)
	defer client.Close()
	if _, err := client.Hello("docs"); err != nil {
		t.Fatal(err)
	}
	handle, err := client.Open("file", sharedfs.OpenFlagRdOnly)
	if err != nil {
		t.Fatal(err)
	}
	next.Worker.SharedFS.Exports[0] = sharedfs.DefaultExportConfig("other", root+"/missing")
	writePrivateNodeServeConfig(t, dir, "node.json", next)
	reload(true, "docs")
	next.Worker.SharedFS.Exports[0].HostPath = t.TempDir()
	writePrivateNodeServeConfig(t, dir, "node.json", next)
	reload(false, "other")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := reloadNodeStreamVerifyKeys(path, initial, agent); err == nil {
		t.Fatal("periodic credential refresh accepted an unsafe config file")
	}
	reload(true, "other")
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	writePrivateNodeServeConfig(t, dir, "node.json", initial)
	reload(false, "")
	if b, err := client.Read(handle, 0, 32); err != nil || string(b) != "retained" {
		t.Fatalf("lost active sharedFS stream: %q, %v", b, err)
	}
}

func TestServeCLIHelpVersionAndGuards(t *testing.T) {
	// 1. Help on serve and role subcommands returns exit 0 with Usage + Examples.
	for _, args := range [][]string{
		{"serve"},
		{"serve", "--help"},
		{"serve", "controller", "--help"},
		{"serve", "node-agent", "--help"},
		{"serve", "gateway", "--help"},
	} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), args, bytes.NewReader(nil), &out, &diag); code != 0 {
			t.Fatalf("%v failed: code=%d diag=%s", args, code, diag.String())
		}
		if !strings.Contains(out.String(), "Usage: cellglen serve") || !strings.Contains(out.String(), "Examples:") {
			t.Fatalf("%v missing usage/examples:\n%s", args, out.String())
		}
	}

	// 2. Exclusive --version works on all 3 serve roles, and mixed --version + -config is refused.
	for _, role := range []string{"controller", "node-agent", "gateway"} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), []string{"serve", role, "--version"}, bytes.NewReader(nil), &out, &diag); code != 0 {
			t.Fatalf("serve %s --version failed: code=%d diag=%s", role, code, diag.String())
		}
		var id buildinfo.Identity
		if err := json.Unmarshal(out.Bytes(), &id); err != nil || id.SchemaVersion != 1 || id.Command != "cellglen" {
			t.Fatalf("serve %s --version bad identity: %s (%v)", role, out.String(), err)
		}

		out.Reset()
		diag.Reset()
		if code := Run(context.Background(), []string{"serve", role, "--version", "-config", "/tmp/secret-path.json"}, bytes.NewReader(nil), &out, &diag); code != 1 {
			t.Fatalf("serve %s mixed --version should exit 1, got %d", role, code)
		}
		if out.Len() != 0 {
			t.Fatalf("serve %s mixed --version emitted stdout: %s", role, out.String())
		}
	}

	// 3. Unknown serve role exits 7; missing -config exits 1 without stealing -config into global flags.
	{
		var out, diag bytes.Buffer
		if code := Run(context.Background(), []string{"serve", "unknown"}, bytes.NewReader(nil), &out, &diag); code != 7 {
			t.Fatalf("serve unknown got exit %d want 7", code)
		}
	}
	for _, role := range []string{"controller", "node-agent", "gateway"} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), []string{"serve", role}, bytes.NewReader(nil), &out, &diag); code != 1 {
			t.Fatalf("serve %s missing -config got exit %d want 1", role, code)
		}
	}

	// 4. Gateway never leaks raw config path on load failure.
	{
		var out, diag bytes.Buffer
		secretPath := "/tmp/nonexistent-secret-gateway-config-99999.json"
		if code := Run(context.Background(), []string{"serve", "gateway", "-config", secretPath}, bytes.NewReader(nil), &out, &diag); code != 1 {
			t.Fatalf("serve gateway missing file got exit %d want 1", code)
		}
		if strings.Contains(diag.String(), secretPath) {
			t.Fatalf("serve gateway leaked config path in stderr: %s", diag.String())
		}
	}

	// 5. Controller --publish-config requires --expected-revision together.
	{
		var out, diag bytes.Buffer
		if code := Run(context.Background(), []string{"serve", "controller", "-config", "/tmp/unused.json", "--publish-config"}, bytes.NewReader(nil), &out, &diag); code != 1 {
			t.Fatalf("serve controller --publish-config without --expected-revision got %d want 1", code)
		}
		if !strings.Contains(diag.String(), "--publish-config and --expected-revision") {
			t.Fatalf("unexpected controller error: %s", diag.String())
		}
	}

	// 6. Help texts for sandbox, snapshot, and checkpoint document --credential.
	for _, args := range [][]string{
		{"sandbox", "--help"},
		{"sandbox", "--help-advanced"},
		{"snapshot", "--help"},
		{"snapshot", "--help-advanced"},
		{"checkpoint", "--help"},
		{"checkpoint", "--help-advanced"},
	} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), args, bytes.NewReader(nil), &out, &diag); code != 0 {
			t.Fatalf("%v exited %d", args, code)
		}
		if !strings.Contains(out.String(), "--credential") {
			t.Fatalf("%v missing --credential:\n%s", args, out.String())
		}
	}
}
