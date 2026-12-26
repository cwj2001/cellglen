package datagateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func controllerGatewayConfig(t *testing.T) (Config, *certificateAuthority, ed25519.PrivateKey) {
	t.Helper()
	cfg, ca, _ := gatewayConfig(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	cfg.Nodes = nil
	cfg.DirectoryMode = "controller"
	cfg.ControlPlaneURLs = []string{"https://controller.example"}
	cfg.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "controller"}}
	cfg.StreamVerifyKeys = map[string]string{"primary": base64.StdEncoding.EncodeToString(pub)}
	cfg.LKGDir = filepath.Join(t.TempDir(), "lkg")
	return cfg, ca, priv
}

func TestControllerDirectoryModeValidation(t *testing.T) {
	controller, _, _ := controllerGatewayConfig(t)
	controller.LKGDir = "" // Ephemeral controller mode remains zero-PG.
	static := Config{
		Listen: controller.Listen, ClusterID: controller.ClusterID, GatewayIdentity: controller.GatewayIdentity,
		Nodes: []Node{{ID: "worker", Identity: "worker", Incarnation: "inc", URL: "https://worker.example"}},
	}
	postgres := static
	postgres.DirectoryMode = "postgres"
	postgres.Nodes = nil
	postgres.PostgresDSNFile = filepath.Join(t.TempDir(), "absent.dsn")
	for want, cfg := range map[string]Config{"controller": controller, "static": static, "postgres": postgres} {
		got, err := NormalizeConfigFields(cfg)
		if err != nil || got.DirectoryMode != want {
			t.Errorf("mode %q: got %q, %v", want, got.DirectoryMode, err)
		}
	}
	for name, change := range map[string]func(*Config){
		"DSN file":      func(c *Config) { c.PostgresDSNFile = postgres.PostgresDSNFile },
		"schema":        func(c *Config) { c.PostgresSchema = "cellglen" },
		"TLS policy":    func(c *Config) { c.PostgresTLSPolicy = "strict" },
		"registry":      func(c *Config) { c.NodeRegistry = &NodeRegistryConfig{Enabled: true} },
		"static nodes":  func(c *Config) { c.Nodes = static.Nodes },
		"missing roles": func(c *Config) { c.ControllerIdentities = nil },
		"overlapping roles": func(c *Config) {
			c.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: c.GatewayIdentity}}
		},
		"missing keys":       func(c *Config) { c.StreamVerifyKeys = nil },
		"HTTP controller":    func(c *Config) { c.ControlPlaneURLs = []string{"http://controller.example"} },
		"invalid HTTPS port": func(c *Config) { c.ControlPlaneURLs = []string{"https://controller.example:65536"} },
		"relative cache":     func(c *Config) { c.LKGDir = "relative" },
		"unknown mode":       func(c *Config) { c.DirectoryMode = "Database" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := controller
			change(&cfg)
			if _, err := NormalizeConfigFields(cfg); err == nil {
				t.Fatal("invalid controller gateway configuration accepted")
			}
		})
	}
}

func signedGatewayTopology(t *testing.T, cfg Config, rev uint64, id string, signer ed25519.PrivateKey) controlstreams.IdentityTopologySnapshot {
	t.Helper()
	s := controlstreams.IdentityTopologySnapshot{
		SchemaVersion: 1, ClusterID: cfg.ClusterID, Revision: rev, IssuedAt: time.Now(), SignerKeyID: id,
		ControlPlaneURLs: cfg.ControlPlaneURLs, ControllerIdentities: cfg.ControllerIdentities,
	}
	must(t, s.Sign(signer))
	return s
}

func TestGatewayStreamVerifyKeysReloadFromPrivateFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, _, oldKey := controllerGatewayConfig(t)
		newPublic, newKey, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		oldValue, newValue := cfg.StreamVerifyKeys["primary"], base64.StdEncoding.EncodeToString(newPublic)
		cfg.SandboxDomain = "apps.example"
		g, err := New(cfg)
		must(t, err)
		defer g.Close()
		clear(cfg.StreamVerifyKeys)

		path := filepath.Join(t.TempDir(), "gateway.json")
		write := func(next Config) {
			t.Helper()
			raw, err := json.Marshal(next)
			must(t, err)
			must(t, os.WriteFile(path, raw, 0600))
		}
		snapshot := func(rev uint64, id string, signer ed25519.PrivateKey) controlstreams.IdentityTopologySnapshot {
			t.Helper()
			return signedGatewayTopology(t, cfg, rev, id, signer)
		}
		must(t, g.installIdentity(snapshot(1, "primary", oldKey), true))
		if g.installIdentity(snapshot(2, "next", newKey), true) == nil {
			t.Fatal("trusted an unconfigured signer")
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hup := make(chan os.Signal, 1)
		failures := 0
		go g.WatchCredentials(ctx, path, time.Minute, hup, func(error) { failures++ })
		synctest.Wait()
		signal := func() {
			hup <- syscall.SIGHUP
			synctest.Wait()
		}
		dual := cfg
		dual.SandboxDomain = "not-reloaded.example"
		dual.StreamVerifyKeys = map[string]string{"primary": oldValue, "next": newValue}
		write(dual)
		signal()
		must(t, g.installIdentity(snapshot(2, "primary", oldKey), true))
		must(t, g.installIdentity(snapshot(3, "next", newKey), true))
		if got := g.policy.Load().data.policy.SandboxDomain; got != cfg.SandboxDomain || failures != 0 {
			t.Fatalf("unexpected policy or reload failures: domain %q, failures %d", got, failures)
		}

		onlyNew := cfg
		onlyNew.StreamVerifyKeys = map[string]string{"next": newValue}
		for _, change := range []func(*Config){
			func(c *Config) { c.StreamVerifyKeys = nil },
			func(c *Config) { c.StreamVerifyKeys = map[string]string{"next": "invalid"} },
			func(c *Config) { c.ClusterID = "wrong-cluster" },
			func(c *Config) { c.GatewayIdentity = "wrong-gateway" },
			func(c *Config) { c.DirectoryMode = "static" },
		} {
			bad := onlyNew
			change(&bad)
			write(bad)
			signal()
		}
		write(onlyNew)
		must(t, os.Chmod(path, 0644))
		signal()
		if failures != 6 {
			t.Fatalf("got %d failures, want all invalid reloads rejected", failures)
		}
		must(t, g.installIdentity(snapshot(4, "primary", oldKey), true))
		must(t, g.installIdentity(snapshot(5, "next", newKey), true))

		must(t, os.Chmod(path, 0600))
		time.Sleep(time.Minute)
		synctest.Wait()
		if g.installIdentity(snapshot(6, "primary", oldKey), true) == nil {
			t.Fatal("timer did not retire the old verification key")
		}
		must(t, g.installIdentity(snapshot(7, "next", newKey), true))
		if failures != 6 {
			t.Fatalf("valid periodic reload failed: %d failures", failures)
		}
	})
}

func TestGatewayStreamVerifyKeysConcurrentInstall(t *testing.T) {
	cfg, _, oldKey := controllerGatewayConfig(t)
	newPublic, newKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	snapshot := func(rev uint64, id string, signer ed25519.PrivateKey) controlstreams.IdentityTopologySnapshot {
		t.Helper()
		return signedGatewayTopology(t, cfg, rev, id, signer)
	}
	dual := cfg
	dual.StreamVerifyKeys = map[string]string{"primary": cfg.StreamVerifyKeys["primary"], "next": base64.StdEncoding.EncodeToString(newPublic)}
	must(t, g.ReloadStreamVerifyKeys(dual))
	onlyNew := cfg
	onlyNew.StreamVerifyKeys = map[string]string{"next": dual.StreamVerifyKeys["next"]}
	delete(dual.StreamVerifyKeys, "next")
	must(t, g.installIdentity(snapshot(1, "next", newKey), false))
	dual.StreamVerifyKeys["next"] = onlyNew.StreamVerifyKeys["next"]

	pending := make([]controlstreams.IdentityTopologySnapshot, 24)
	for i := range pending {
		pending[i] = snapshot(uint64(i)+2, "primary", oldKey)
	}
	var concurrent sync.WaitGroup
	start := make(chan struct{})
	concurrent.Go(func() {
		<-start
		for _, s := range pending {
			_ = g.installIdentity(s, false)
		}
	})
	close(start)
	defer concurrent.Wait()
	for range pending {
		must(t, g.ReloadStreamVerifyKeys(onlyNew))
		must(t, g.ReloadStreamVerifyKeys(dual))
	}
	must(t, g.ReloadStreamVerifyKeys(onlyNew))
	concurrent.Wait()
	if g.installIdentity(snapshot(26, "primary", oldKey), false) == nil {
		t.Fatal("accepted retired signer after replacement")
	}
	must(t, g.installIdentity(snapshot(27, "next", newKey), false))

	static, _, _ := gatewayConfig(t)
	inactive, err := New(static)
	must(t, err)
	defer inactive.Close()
	static.DirectoryMode, static.StreamVerifyKeys = "controller", onlyNew.StreamVerifyKeys
	if inactive.ReloadStreamVerifyKeys(static) == nil {
		t.Fatal("enabled the signed stream without a restart")
	}
}

type controllerPoll struct {
	since string
	reply chan any
}

type streamTestController struct {
	origin   string
	identity chan controllerPoll
	policy   chan controllerPoll
	stop     func()
}

func startStreamTestController(t *testing.T, ca *certificateAuthority, cfg Config, role string) streamTestController {
	t.Helper()
	c := streamTestController{identity: make(chan controllerPoll), policy: make(chan controllerPoll)}
	ctx, stop := context.WithCancel(t.Context())
	s := startStreamTestPeer(t, ca.identity(role), c.handler(t, ctx, cfg))
	c.origin = s.URL
	c.stop = sync.OnceFunc(func() {
		stop()
		s.CloseClientConnections()
		s.Close()
	})
	t.Cleanup(c.stop)
	return c
}

func (c streamTestController) handler(t *testing.T, ctx context.Context, cfg Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("watch") != "1" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != cfg.GatewayIdentity {
			t.Error("stream poll did not use the gateway mTLS role and watch protocol")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var polls chan controllerPoll
		switch r.URL.Path {
		case "/internal/streams/identity/watch":
			polls = c.identity
		case "/internal/streams/policy":
			if r.URL.Query().Get("nodeId") != cfg.GatewayIdentity {
				t.Error("policy poll did not address the gateway identity")
			}
			polls = c.policy
		default:
			t.Errorf("unexpected stream endpoint %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		p := controllerPoll{since: r.URL.Query().Get("since"), reply: make(chan any, 1)}
		select {
		case polls <- p:
		case <-ctx.Done():
			return
		case <-r.Context().Done():
			return
		}
		select {
		case v := <-p.reply:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		case <-ctx.Done():
		case <-r.Context().Done():
		}
	})
}

func startStreamTestPeer(t *testing.T, files nodeagent.TLSFiles, handler http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	var err error
	s.TLS, err = nodeagent.ServerTLS(files)
	must(t, err)
	s.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	s.StartTLS()
	return s
}

func awaitControllerPoll(t *testing.T, polls <-chan controllerPoll, since string) controllerPoll {
	t.Helper()
	select {
	case p := <-polls:
		if p.since != since {
			t.Fatalf("poll cursor = %q, want %q", p.since, since)
		}
		return p
	case <-time.After(5 * time.Second):
		t.Fatalf("no poll with cursor %q", since)
		return controllerPoll{}
	}
}

func directoryRevision(t *testing.T, cfg Config, key ed25519.PrivateKey, revision uint64, node Node) controlstreams.IdentityTopologySnapshot {
	t.Helper()
	s := controlstreams.IdentityTopologySnapshot{
		SchemaVersion: 1, ClusterID: cfg.ClusterID, Revision: revision, IssuedAt: time.Now(), SignerKeyID: "primary",
		ControlPlaneURLs: cfg.ControlPlaneURLs, ControllerIdentities: cfg.ControllerIdentities,
		DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: cfg.GatewayIdentity}},
		NodeDirectory:         []controlstreams.NodeDirectoryRow{{NodeID: node.ID, Identity: node.Identity, Incarnation: node.Incarnation, URL: node.URL}},
	}
	must(t, s.Sign(key))
	return s
}

func streamResponse(t *testing.T, client *http.Client, r *http.Request, want int) {
	t.Helper()
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("got HTTP %d, want %d (%s)", res.StatusCode, want, body)
	}
}

func TestGatewayControllerStreamsStayLiveDuringDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, ca, key := controllerGatewayConfig(t)
		cfg.ControlPlaneURLs = []string{"https://controller"}
		cfg.LKGDir = ""
		g, err := New(cfg)
		must(t, err)
		const delay = 3 * time.Second
		g.SetShutdownDrainDelay(delay)

		controller := streamTestController{identity: make(chan controllerPoll), policy: make(chan controllerPoll)}
		controllerListener := &drainTestListener{incoming: make(chan net.Conn), closed: make(chan struct{})}
		controllerTLS, err := nodeagent.ServerTLS(ca.identity("controller"))
		must(t, err)
		controllerTLS.ClientAuth = tls.RequireAndVerifyClientCert
		controllerServer := &http.Server{Handler: controller.handler(t, t.Context(), cfg), TLSConfig: controllerTLS}
		defer controllerServer.Close()
		go controllerServer.ServeTLS(controllerListener, "", "")
		g.control.transport.DialContext = controllerListener.dial

		listener := &drainTestListener{incoming: make(chan net.Conn), closed: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- g.ServeListener(ctx, listener) }()
		transport := &http.Transport{
			DialContext: listener.dial, TLSClientConfig: &tls.Config{RootCAs: ca.roots}, DisableKeepAlives: true,
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport}
		checkReady := func(wantStatus int, wantNodes, wantAccepting bool) {
			t.Helper()
			res, err := client.Get("https://127.0.0.1/readyz?verbose")
			must(t, err)
			defer res.Body.Close()
			var probe struct {
				Checks map[string]bool `json:"checks"`
			}
			must(t, json.NewDecoder(res.Body).Decode(&probe))
			if res.StatusCode != wantStatus || probe.Checks["nodes"] != wantNodes || probe.Checks["accepting"] != wantAccepting {
				t.Fatalf("readiness got %d %v, want %d (nodes=%v, accepting=%v)", res.StatusCode, probe.Checks, wantStatus, wantNodes, wantAccepting)
			}
		}

		node := Node{ID: "worker", Identity: "worker", Incarnation: "inc", URL: "https://worker.example"}
		initial := directoryRevision(t, cfg, key, 1, node)
		awaitControllerPoll(t, controller.identity, "0").reply <- initial
		nextIdentity := awaitControllerPoll(t, controller.identity, "1")
		nextPolicy := awaitControllerPoll(t, controller.policy, "0")
		checkReady(http.StatusOK, true, true)

		cancel()
		synctest.Wait()
		checkReady(http.StatusServiceUnavailable, true, false)

		fenced := initial
		fenced.Revision = 2
		fenced.NodeDirectory = nil
		fenced.FencedIncarnations = map[string]string{node.ID: node.Incarnation}
		must(t, fenced.Sign(key))
		nextIdentity.reply <- fenced
		nextPolicy.reply <- controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: cfg.ClusterID, Revision: 1,
			Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: cfg.GatewayIdentity},
		}
		awaitControllerPoll(t, controller.identity, "2")
		awaitControllerPoll(t, controller.policy, "1")
		checkReady(http.StatusServiceUnavailable, false, false)

		time.Sleep(delay)
		must(t, <-done)
		select {
		case <-listener.closed:
		default:
			t.Fatal("gateway returned without closing its listener")
		}
	})
}

func TestGatewayControllerDirectoryRotatesAndRetainsRevocation(t *testing.T) {
	cfg, ca, key := controllerGatewayConfig(t)
	worker := ca.identity("worker")
	serial := strconv.FormatInt(ca.next, 10)
	var forwarded atomic.Int32
	orig := startStreamTestPeer(t, worker, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(orig.Close)
	node := Node{ID: "worker", Identity: "worker", Incarnation: "inc", URL: orig.URL}
	id := nodeSandboxID(t, cfg.ClusterID, node)

	wrongRole := startStreamTestPeer(t, ca.identity("metrics"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("wrong-role certificate was allowed to serve a controller stream")
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(wrongRole.Close)
	bootstrap := startStreamTestController(t, ca, cfg, "controller")
	rotated := startStreamTestController(t, ca, cfg, "new-controller")
	cfg.ControlPlaneURLs = []string{wrongRole.URL, bootstrap.origin}
	g, err := New(cfg)
	must(t, err)
	if err := g.SetNodes([]Node{node}); err == nil {
		t.Fatal("unsigned directory could shadow controller revocations")
	}
	client, base := serveGateway(t, g, ca)
	request := func(base string) *http.Request {
		return dataRequest(t, t.Context(), http.MethodGet, base+"/health", id)
	}
	initial := awaitControllerPoll(t, bootstrap.identity, "0")
	oldPolicy := awaitControllerPoll(t, bootstrap.policy, "0")
	streamResponse(t, client, request(base), http.StatusUnauthorized)

	next := cfg
	next.ControlPlaneURLs = []string{rotated.origin}
	next.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "new-controller"}}
	topology := directoryRevision(t, next, key, 10, node)
	untrustedPub, untrustedKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	initial.reply <- struct {
		controlstreams.IdentityTopologySnapshot
		StreamVerifyKeys map[string]string `json:"streamVerifyKeys"`
	}{topology, map[string]string{"untrusted": base64.StdEncoding.EncodeToString(untrustedPub)}}
	poll := awaitControllerPoll(t, rotated.identity, "10")
	streamResponse(t, client, request(base), http.StatusAccepted)

	// The original policy poll was authenticated before rotation. Its response
	// must be rejected even though the socket handshake had already completed.
	oldPolicy.reply <- controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: cfg.ClusterID, Revision: 50, Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster}}
	awaitControllerPoll(t, rotated.policy, "0")

	forged := topology
	forged.Revision, forged.SignerKeyID = 20, "untrusted"
	forged.NodeDirectory = nil
	must(t, forged.Sign(untrustedKey))
	poll.reply <- forged
	poll = awaitControllerPoll(t, rotated.identity, "10")
	streamResponse(t, client, request(base), http.StatusAccepted)

	revoked := topology
	revoked.Revision = 11
	revoked.RevokedSerials = []string{serial}
	must(t, revoked.Sign(key))
	poll.reply <- revoked
	awaitControllerPoll(t, rotated.identity, "11").reply <- topology // Valid signature, old revocations.
	awaitControllerPoll(t, rotated.identity, "11")
	streamResponse(t, client, request(base), http.StatusBadGateway)
	bootstrap.stop()
	rotated.stop()
	streamResponse(t, client, request(base), http.StatusBadGateway)

	restarted, restartedBase := startGateway(t, cfg, ca)
	streamResponse(t, restarted, request(restartedBase), http.StatusBadGateway)
	if forwarded.Load() != 2 {
		t.Fatalf("revoked worker received traffic; total relay requests = %d, want 2", forwarded.Load())
	}
}

func TestGatewayControllerPolicyUpdatesLiveAndRestoresLKG(t *testing.T) {
	cfg, ca, key := controllerGatewayConfig(t)
	cfg.SandboxDomain, cfg.TCPDomain = "apps.old.example", "tcp.old.example"
	cfg.TCPTLSListen = "127.0.0.1:0"
	cfg.PublicAppPorts, cfg.AllowedWebSocketOrigins = []int{8080}, []string{"https://old.example"}
	origin := startStreamTestPeer(t, ca.identity("worker"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(origin.Close)
	node := Node{ID: "worker", Identity: "worker", Incarnation: "inc", URL: origin.URL}
	id := nodeSandboxID(t, cfg.ClusterID, node)
	controller := startStreamTestController(t, ca, cfg, "controller")
	cfg.ControlPlaneURLs = []string{controller.origin}
	g, err := New(cfg)
	must(t, err)
	client, base := serveGateway(t, g, ca)
	awaitControllerPoll(t, controller.identity, "0").reply <- directoryRevision(t, cfg, key, 1, node)
	awaitControllerPoll(t, controller.identity, "1")

	listen, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	tcpCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- g.ServeTCPTLSListener(tcpCtx, listen) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(5 * time.Second):
			t.Error("TCP listener did not stop")
		}
	})
	checkTCP := func(domain string, want bool) {
		t.Helper()
		host, err := guestproxy.MintTCPSNIHost("owner-token", id, 6379, domain, time.Now().Add(time.Minute))
		must(t, err)
		// Verify the fixed public identity independent of the synthetic SNI;
		// the same certificate must survive a live change to the route suffix.
		tc := &tls.Config{ServerName: host, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: ca.roots, DNSName: "public-data"})
			return err
		}}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", listen.Addr().String(), tc)
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != want {
			t.Fatalf("TLS handshake for %s: got %v, want success=%v", domain, err, want)
		}
	}
	app := func(base, domain string, port int) *http.Request {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/app", nil)
		must(t, err)
		r.Host = strconv.Itoa(port) + "-" + id + "." + domain
		return r
	}
	ws := func(base, origin string) *http.Request {
		r := dataRequest(t, t.Context(), http.MethodGet, base+"/app", id)
		r.Header.Set("E2b-Sandbox-Port", "8080")
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
		r.Header.Set("Origin", origin)
		return r
	}
	streamResponse(t, client, app(base, cfg.SandboxDomain, 8080), http.StatusAccepted)
	streamResponse(t, client, ws(base, "https://old.example"), http.StatusAccepted)
	checkTCP(cfg.TCPDomain, true)

	sandbox, tcp := "apps.new.example", "tcp.new.example"
	p := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: cfg.ClusterID, Revision: 10, Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster},
		DataPlane: &controlstreams.DataPlanePolicy{
			SandboxDomain: &sandbox, TCPDomain: &tcp, PublicAppPorts: []int{8081}, AllowedWebSocketOrigins: []string{"https://new.example"},
		},
	}
	awaitControllerPoll(t, controller.policy, "0").reply <- p
	poll := awaitControllerPoll(t, controller.policy, "10")
	streamResponse(t, client, app(base, sandbox, 8081), http.StatusAccepted)
	streamResponse(t, client, app(base, cfg.SandboxDomain, 8081), http.StatusUnauthorized)
	streamResponse(t, client, app(base, sandbox, 8080), http.StatusUnauthorized)
	streamResponse(t, client, ws(base, "https://new.example"), http.StatusAccepted)
	streamResponse(t, client, ws(base, "https://old.example"), http.StatusForbidden)
	checkTCP(cfg.TCPDomain, false)
	checkTCP(tcp, true)

	foreign := p
	foreign.Revision, foreign.Scope = 99, controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "another-gateway"}
	poll.reply <- foreign
	poll = awaitControllerPoll(t, controller.policy, "10")
	streamResponse(t, client, app(base, sandbox, 8081), http.StatusAccepted)
	streamResponse(t, client, ws(base, "https://new.example"), http.StatusAccepted)

	p.Revision, p.Scope = 11, controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: cfg.GatewayIdentity}
	p.DataPlane.PublicAppPorts, p.DataPlane.AllowedWebSocketOrigins = []int{}, []string{}
	poll.reply <- p
	awaitControllerPoll(t, controller.policy, "11")
	controller.stop()
	for _, r := range []*http.Request{app(base, sandbox, 8081), app(base, sandbox, 8080)} {
		streamResponse(t, client, r, http.StatusUnauthorized)
	}
	streamResponse(t, client, ws(base, "https://new.example"), http.StatusForbidden)
	checkTCP(tcp, true)

	restarted, restartedBase := startGateway(t, cfg, ca)
	streamResponse(t, restarted, dataRequest(t, t.Context(), http.MethodGet, restartedBase+"/health", id), http.StatusAccepted)
	streamResponse(t, restarted, app(restartedBase, sandbox, 8080), http.StatusUnauthorized)
	streamResponse(t, restarted, app(restartedBase, sandbox, 8081), http.StatusUnauthorized)
	streamResponse(t, restarted, ws(restartedBase, "https://old.example"), http.StatusForbidden)
}
