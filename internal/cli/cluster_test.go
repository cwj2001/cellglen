package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func inspectTarEntries(t *testing.T, tarGzPath string) map[string][]byte {
	t.Helper()
	st, err := os.Stat(tarGzPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("bundle %s mode = %04o, want 0600", tarGzPath, st.Mode().Perm())
	}
	f, err := os.Open(tarGzPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	got := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag != tar.TypeReg {
			t.Fatalf("unexpected non-regular tar entry %q type=%d", hdr.Name, hdr.Typeflag)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Name] = b
	}
	return got
}

func makeRawTarGz(t *testing.T, dest string, entries []struct {
	hdr  tar.Header
	data []byte
}) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.data))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClusterEndToEndLifecycleDeploymentCheckAndLiveTLS(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(root, "controller")
	pgDSN := filepath.Join(root, "pg.dsn")
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. cluster init --dry-run does not create directory.
	var out, diag bytes.Buffer
	exit := runCluster(context.Background(), []string{
		"init",
		"--dir", ctrlDir,
		"--cluster-id", "prod-1",
		"--listen", "0.0.0.0:8443",
		"--advertise", "127.0.0.1:8443",
		"--postgres-dsn-file", pgDSN,
		"--tls-host", "ctrl.cluster.test",
		"--dry-run",
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("cluster init --dry-run failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if _, err := os.Stat(ctrlDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created %s", ctrlDir)
	}

	// 2. Real cluster init creates private controller directory, CAs, configs, profile without leaking API key.
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"init",
		"--dir", ctrlDir,
		"--cluster-id", "prod-1",
		"--listen", "0.0.0.0:8443",
		"--advertise", "127.0.0.1:8443",
		"--postgres-dsn-file", pgDSN,
		"--tls-host", "ctrl.cluster.test",
	}, "table", &out, &diag)
	if exit != 0 {
		t.Fatalf("cluster init failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	rawKeyBytes, err := os.ReadFile(filepath.Join(ctrlDir, "client", "api-key"))
	if err != nil {
		t.Fatal(err)
	}
	rawKey := strings.TrimSpace(string(rawKeyBytes))
	if !strings.HasPrefix(rawKey, "cg_") || strings.Contains(out.String(), rawKey) || strings.Contains(diag.String(), rawKey) {
		t.Fatalf("raw API key invalid or leaked to output")
	}
	for _, p := range []string{
		filepath.Join(ctrlDir, "tls", "public-ca.key"),
		filepath.Join(ctrlDir, "tls", "cluster-ca.key"),
		filepath.Join(ctrlDir, "tls", "controller.key"),
		filepath.Join(ctrlDir, "client", "operator.key"),
		filepath.Join(ctrlDir, "client", "api-key"),
		filepath.Join(ctrlDir, "config", "controller.json"),
	} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("expected %s mode 0600, err=%v st=%v", p, err, st)
		}
	}
	clusterCAKeyBytes, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "cluster-ca.key"))
	publicCAKeyBytes, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "public-ca.key"))

	// 3. gateway-bundle before any nodes must fail cleanly.
	gwBundle0 := filepath.Join(root, "gw-early.tar.gz")
	out.Reset()
	exit = runCluster(context.Background(), []string{
		"gateway-bundle",
		"--cluster-dir", ctrlDir,
		"--advertise", "127.0.0.1:8444",
		"--out", gwBundle0,
	}, "json", &out, &diag)
	if exit != 2 || !strings.Contains(out.String(), `"no_nodes_configured"`) {
		t.Fatalf("gateway-bundle with 0 nodes should fail: exit=%d out=%s", exit, out.String())
	}

	// 4. Generate 2 node bundles (worker-1 with R1 disk quota, worker-2 default).
	w1Bundle := filepath.Join(root, "worker-1.tar.gz")
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"node-bundle",
		"--cluster-dir", ctrlDir,
		"--node-id", "worker-1",
		"--listen", "0.0.0.0:9443",
		"--advertise", "127.0.0.1:9443",
		"--node-dir", "/srv/cellglen-node",
		"--node-uid", "1000",
		"--memory-pool-mb", "4096",
		"--enable-disk-quota",
		"--disk-pool-gb", "20",
		"--port-min", "24000",
		"--port-max", "24199",
		"--max-instances", "16",
		"--out", w1Bundle,
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("node-bundle worker-1 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	w2Bundle := filepath.Join(root, "worker-2.tar.gz")
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"node-bundle",
		"--cluster-dir", ctrlDir,
		"--node-id", "worker-2",
		"--advertise", "127.0.0.1:9444",
		"--node-dir", "/srv/cellglen-node",
		"--max-instances", "8",
		"--out", w2Bundle,
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("node-bundle worker-2 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// Duplicate advertise address for a different node ID is refused cleanly.
	out.Reset()
	exit = runCluster(context.Background(), []string{
		"node-bundle",
		"--cluster-dir", ctrlDir,
		"--node-id", "worker-conflict",
		"--advertise", "127.0.0.1:9443",
		"--out", filepath.Join(root, "conflict.tar.gz"),
	}, "json", &out, &diag)
	if exit != 2 || !strings.Contains(out.String(), `"node_address_conflict"`) {
		t.Fatalf("expected node_address_conflict exit 2, got exit=%d out=%s", exit, out.String())
	}

	// Verify node bundle tar contains ZERO CA private keys and ZERO CA key bytes.
	w1Entries := inspectTarEntries(t, w1Bundle)
	for name, data := range w1Entries {
		if isCAKeyPath(name) || bytes.Contains(data, clusterCAKeyBytes) || bytes.Contains(data, publicCAKeyBytes) {
			t.Fatalf("CA private key leaked into node bundle entry %q", name)
		}
	}

	// Verify controller.json now lists both nodes and total maxInstances=24.
	ctrlCfg, err := server.Load(filepath.Join(ctrlDir, "config", "controller.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ctrlCfg.Nodes) != 2 || ctrlCfg.MaxInstances != 24 {
		t.Fatalf("unexpected controller nodes=%+v maxInstances=%d", ctrlCfg.Nodes, ctrlCfg.MaxInstances)
	}
	if ctrlCfg.DefaultStorageMode != "none" {
		t.Fatalf("expected cluster init controller.json to emit defaultStorageMode=none, got %q", ctrlCfg.DefaultStorageMode)
	}

	// 5. Generate gateway bundle: first without --node-incarnation (reports pending), then with real incarnations.
	gwPendingBundle := filepath.Join(root, "gw-pending.tar.gz")
	out.Reset()
	exit = runCluster(context.Background(), []string{
		"gateway-bundle",
		"--cluster-dir", ctrlDir,
		"--advertise", "127.0.0.1:8444",
		"--out", gwPendingBundle,
	}, "json", &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"pendingIncarnations":["worker-1","worker-2"]`) {
		t.Fatalf("gateway-bundle pending failed: exit=%d out=%s", exit, out.String())
	}

	gwBundle := filepath.Join(root, "gw-pinned.tar.gz")
	out.Reset()
	exit = runCluster(context.Background(), []string{
		"gateway-bundle",
		"--cluster-dir", ctrlDir,
		"--listen", "0.0.0.0:8444",
		"--advertise", "127.0.0.1:8444",
		"--gateway-dir", "/srv/cellglen-gateway",
		"--tls-host", "gw.cluster.test",
		"--node-incarnation", "worker-1=inc-worker-1",
		"--node-incarnation", "worker-2=inc-worker-2",
		"--out", gwBundle,
	}, "json", &out, &diag)
	if exit != 0 || strings.Contains(out.String(), `"pendingIncarnations"`) {
		t.Fatalf("gateway-bundle pinned failed: exit=%d out=%s", exit, out.String())
	}

	// Verify gateway bundle tar contains ZERO CA private keys and ZERO CA key bytes.
	gwEntries := inspectTarEntries(t, gwBundle)
	for name, data := range gwEntries {
		if isCAKeyPath(name) || bytes.Contains(data, clusterCAKeyBytes) || bytes.Contains(data, publicCAKeyBytes) {
			t.Fatalf("CA private key leaked into gateway bundle entry %q", name)
		}
	}

	// 6. Join worker-1, worker-2, and data-gateway into custom target directories (exercising path rewriting!).
	w1Dir := filepath.Join(root, "joined-worker-1")
	w2Dir := filepath.Join(root, "joined-worker-2")
	gwDir := filepath.Join(root, "joined-gateway")

	// Dry-run join validates without creating target dir.
	out.Reset()
	exit = runCluster(context.Background(), []string{"join", "--bundle", w1Bundle, "--dir", w1Dir, "--dry-run"}, "json", &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"pathsRewritten":true`) {
		t.Fatalf("cluster join --dry-run failed: exit=%d out=%s", exit, out.String())
	}
	if _, err := os.Stat(w1Dir); !os.IsNotExist(err) {
		t.Fatalf("join --dry-run created %s", w1Dir)
	}

	for _, tc := range []struct {
		bundle string
		dir    string
	}{
		{w1Bundle, w1Dir},
		{w2Bundle, w2Dir},
		{gwBundle, gwDir},
	} {
		out.Reset()
		diag.Reset()
		exit = runCluster(context.Background(), []string{"join", "--bundle", tc.bundle, "--dir", tc.dir}, "table", &out, &diag)
		if exit != 0 {
			t.Fatalf("cluster join %s -> %s failed: exit=%d out=%s diag=%s", tc.bundle, tc.dir, exit, out.String(), diag.String())
		}
	}

	// Verify path rewriting inside worker-1 node-agent.json, vmm-helper.json, and systemd unit.
	w1Cfg, err := nodeagent.Load(filepath.Join(w1Dir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if w1Cfg.StateDir != filepath.Join(w1Dir, "state") ||
		w1Cfg.Worker.Home != filepath.Join(w1Dir, "home") ||
		w1Cfg.NodeResources.StateDir != filepath.Join(w1Dir, "resources") ||
		w1Cfg.NodeResources.Disk == nil || w1Cfg.NodeResources.Disk.Root != filepath.Join(w1Dir, "home") ||
		w1Cfg.NodeResources.RuntimeCPU == nil || w1Cfg.NodeResources.RuntimeCPU.Root != "/sys/fs/cgroup/cellglen-workload" ||
		w1Cfg.TLS.CertFile != filepath.Join(w1Dir, "tls", "node.crt") {
		t.Fatalf("worker-1 paths not cleanly rewritten: %+v", w1Cfg)
	}
	helperRaw, err := os.ReadFile(filepath.Join(w1Dir, "config", "vmm-helper.json"))
	if err != nil {
		t.Fatal(err)
	}
	jailCfg, err := firecracker.DecodeJailConfig(helperRaw)
	if err != nil || jailCfg.Home != filepath.Join(w1Dir, "home") {
		t.Fatalf("worker-1 vmm-helper.json invalid or unrewritten: err=%v cfg=%+v", err, jailCfg)
	}
	w1Unit, err := os.ReadFile(filepath.Join(w1Dir, "config", "cellglen-node-agent.service"))
	if err != nil || !strings.Contains(string(w1Unit), filepath.Join(w1Dir, "config", "node-agent.json")) {
		t.Fatalf("worker-1 systemd unit ExecStart not rewritten: %s", string(w1Unit))
	}

	// 7. REAL coordinated deploymentcheck across Controller + 2 Joined Workers + Joined Gateway!
	chk := deploymentcheck.Check(deploymentcheck.Options{
		Controller: filepath.Join(ctrlDir, "config", "controller.json"),
		Nodes: []string{
			filepath.Join(w1Dir, "config", "node-agent.json"),
			filepath.Join(w2Dir, "config", "node-agent.json"),
		},
		Gateway: filepath.Join(gwDir, "config", "data-gateway.json"),
	})
	if !chk.OK || len(chk.Problems) != 0 {
		t.Fatalf("coordinated deploymentcheck FAILED: %+v", chk)
	}

	// Also verify pending gateway bundle passes deploymentcheck cleanly!
	gwPendingDir := filepath.Join(root, "joined-gateway-pending")
	out.Reset()
	if exit := runCluster(context.Background(), []string{"join", "--bundle", gwPendingBundle, "--dir", gwPendingDir}, "json", &out, &diag); exit != 0 {
		t.Fatalf("join pending gateway failed: exit=%d out=%s", exit, out.String())
	}
	chkPending := deploymentcheck.Check(deploymentcheck.Options{
		Controller: filepath.Join(ctrlDir, "config", "controller.json"),
		Nodes: []string{
			filepath.Join(w1Dir, "config", "node-agent.json"),
			filepath.Join(w2Dir, "config", "node-agent.json"),
		},
		Gateway: filepath.Join(gwPendingDir, "config", "data-gateway.json"),
	})
	if !chkPending.OK || len(chkPending.Problems) != 0 {
		t.Fatalf("coordinated deploymentcheck with pending gateway FAILED: %+v", chkPending)
	}

	// 8. REAL live TLS 1.3 mTLS handshakes across Controller, Operator CLI, Worker-1, and Data Gateway!
	verifyClusterLiveTLSHandshakes(t, ctrlDir, w1Dir, gwDir, rawKey)
}

func verifyClusterLiveTLSHandshakes(t *testing.T, ctrlDir, w1Dir, gwDir, rawKey string) {
	t.Helper()

	ctrlCfg, err := server.Load(filepath.Join(ctrlDir, "config", "controller.json"))
	if err != nil {
		t.Fatal(err)
	}
	w1Cfg, err := nodeagent.Load(filepath.Join(w1Dir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	gwCfg, err := datagateway.Load(filepath.Join(gwDir, "config", "data-gateway.json"))
	if err != nil {
		t.Fatal(err)
	}

	// A. Controller HTTPS listener (ServerTLS) verified by:
	//    - Operator CLI management client (X-API-KEY, no client cert)
	//    - Operator CLI role client (operator.crt mTLS, CN == controllerIdentity)
	//    - Worker-1 node-agent heartbeat client (node.crt mTLS, CN == worker-1)
	ctrlServerTLS, err := nodeagent.ServerTLS(*ctrlCfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/nodes":
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != ctrlCfg.ControllerIdentity {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/internal/nodes/heartbeat":
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "worker-1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/templates":
			if r.Header.Get("X-API-KEY") != rawKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	ctrlSrv.TLS = ctrlServerTLS
	ctrlSrv.StartTLS()
	defer ctrlSrv.Close()

	prof, err := loadProfile(filepath.Join(ctrlDir, "client", "config.json"), "prod-1")
	if err != nil {
		t.Fatal(err)
	}
	mgmtClient, key, err := newClient(prof, "management")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient(mgmtClient)
	req, _ := http.NewRequest(http.MethodGet, ctrlSrv.URL+"/v1/templates", nil)
	req.Header.Set("X-API-KEY", key)
	resp, err := mgmtClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("operator management TLS handshake failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	roleClient, _, err := newClient(prof, "role")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient(roleClient)
	resp, err = roleClient.Get(ctrlSrv.URL + "/internal/nodes")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("operator role mTLS handshake failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	w1ClientTLS, err := nodeagent.ClientTLS(w1Cfg.TLS, w1Cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1HTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: w1ClientTLS}}
	defer w1HTTP.CloseIdleConnections()
	resp, err = w1HTTP.Post(ctrlSrv.URL+"/internal/nodes/heartbeat", "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("worker-1 -> controller mTLS handshake failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// B. Worker-1 HTTPS listener (ServerTLS) verified by:
	//    - Controller mTLS client (controller.crt, CN == controller-management)
	//    - Data Gateway mTLS client (gateway.crt, CN == gateway-data)
	//    - Negative check: Gateway PUBLIC cert (signed by public-ca) MUST be rejected by Worker-1!
	w1ServerTLS, err := nodeagent.ServerTLS(w1Cfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	w1ServerTLS.ClientAuth = tls.RequireAndVerifyClientCert
	w1Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "no client cert", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	w1Srv.TLS = w1ServerTLS
	w1Srv.StartTLS()
	defer w1Srv.Close()

	ctrlClientTLS, err := nodeagent.ClientTLS(*ctrlCfg.TLS, ctrlCfg.ControllerIdentity)
	if err != nil {
		t.Fatal(err)
	}
	ctrlHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: ctrlClientTLS}}
	defer ctrlHTTP.CloseIdleConnections()
	resp, err = ctrlHTTP.Get(w1Srv.URL + "/v1/commands")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("controller -> worker-1 mTLS failed: err=%v resp=%v", err, resp)
	}
	peerCN, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(peerCN) != ctrlCfg.ControllerIdentity {
		t.Fatalf("worker-1 observed controller CN=%q, want %q", string(peerCN), ctrlCfg.ControllerIdentity)
	}

	gwClientTLS, err := nodeagent.ClientTLS(gwCfg.TLS, gwCfg.GatewayIdentity)
	if err != nil {
		t.Fatal(err)
	}
	gwHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: gwClientTLS}}
	defer gwHTTP.CloseIdleConnections()
	resp, err = gwHTTP.Get(w1Srv.URL + "/v1/executions/probe")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("gateway -> worker-1 mTLS failed: err=%v resp=%v", err, resp)
	}
	peerCN, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(peerCN) != gwCfg.GatewayIdentity {
		t.Fatalf("worker-1 observed gateway CN=%q, want %q", string(peerCN), gwCfg.GatewayIdentity)
	}

	// Negative boundary: cert signed by Public CA MUST fail mTLS against Worker-1 (Cluster Role CA only).
	pubPair, err := tls.LoadX509KeyPair(gwCfg.PublicTLS.CertFile, gwCfg.PublicTLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	clusterRoots := x509.NewCertPool()
	caPEM, _ := os.ReadFile(w1Cfg.TLS.CAFile)
	clusterRoots.AppendCertsFromPEM(caPEM)
	wrongCAClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      clusterRoots,
			Certificates: []tls.Certificate{pubPair},
		},
	}}
	defer wrongCAClient.CloseIdleConnections()
	if resp, err := wrongCAClient.Get(w1Srv.URL + "/v1/executions/probe"); err == nil {
		resp.Body.Close()
		t.Fatal("worker-1 accepted public-CA cert for internal mTLS!")
	}

	// C. Real datagateway.New + live HTTPS listener verified by client/ca.crt trust bundle!
	gwCfg.Listen = "127.0.0.1:0"
	gw, err := datagateway.New(gwCfg)
	if err != nil {
		t.Fatalf("datagateway.New failed: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	gwDone := make(chan error, 1)
	go func() { gwDone <- gw.ServeListener(ctx, ln) }()

	dataClient, _, err := newClient(prof, "data")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient(dataClient)
	resp, err = dataClient.Get("https://" + ln.Addr().String() + "/healthz")
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("public client -> data-gateway TLS /healthz failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()
}

func TestClusterJoinRejectsMaliciousAndMalformedBundles(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}

	// Build a legitimate cluster + node bundle as baseline for mutation tests.
	ctrlDir := filepath.Join(root, "ctrl")
	pgDSN := filepath.Join(root, "pg.dsn")
	_ = os.WriteFile(pgDSN, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600)
	var out, diag bytes.Buffer
	if exit := runCluster(context.Background(), []string{"init", "--dir", ctrlDir, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", pgDSN}, "json", &out, &diag); exit != 0 {
		t.Fatalf("init failed: %s", out.String())
	}
	goodBundle := filepath.Join(root, "good.tar.gz")
	out.Reset()
	if exit := runCluster(context.Background(), []string{"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w1", "--advertise", "127.0.0.1:9443", "--out", goodBundle}, "json", &out, &diag); exit != 0 {
		t.Fatalf("node-bundle failed: %s", out.String())
	}
	goodEntries := inspectTarEntries(t, goodBundle)
	goodGWBundle := filepath.Join(root, "good-gw.tar.gz")
	out.Reset()
	if exit := runCluster(context.Background(), []string{"gateway-bundle", "--cluster-dir", ctrlDir, "--advertise", "127.0.0.1:8444", "--out", goodGWBundle}, "json", &out, &diag); exit != 0 {
		t.Fatalf("gateway-bundle failed: %s", out.String())
	}
	goodGWEntries := inspectTarEntries(t, goodGWBundle)

	mutateEntries := func(base map[string][]byte, mutate func(name string, data []byte) []byte) func(string) {
		return func(p string) {
			var entries []struct {
				hdr  tar.Header
				data []byte
			}
			for name, data := range base {
				d := append([]byte(nil), data...)
				if mutate != nil {
					d = mutate(name, d)
				}
				entries = append(entries, struct {
					hdr  tar.Header
					data []byte
				}{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600}, data: d})
			}
			makeRawTarGz(t, p, entries)
		}
	}

	cases := []struct {
		name     string
		wantCode string
		makeFile func(path string)
	}{
		{
			name:     "symlink-entry",
			wantCode: "unsafe_bundle_entry",
			makeFile: func(p string) {
				makeRawTarGz(t, p, []struct {
					hdr  tar.Header
					data []byte
				}{
					{hdr: tar.Header{Name: "tls/evil", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0777}},
				})
			},
		},
		{
			name:     "hardlink-entry",
			wantCode: "unsafe_bundle_entry",
			makeFile: func(p string) {
				makeRawTarGz(t, p, []struct {
					hdr  tar.Header
					data []byte
				}{
					{hdr: tar.Header{Name: "tls/evil", Typeflag: tar.TypeLink, Linkname: "tls/node.key", Mode: 0600}},
				})
			},
		},
		{
			name:     "dotdot-traversal",
			wantCode: "unsafe_bundle_path",
			makeFile: func(p string) {
				makeRawTarGz(t, p, []struct {
					hdr  tar.Header
					data []byte
				}{
					{hdr: tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg, Mode: 0600}, data: []byte("boom")},
				})
			},
		},
		{
			name:     "absolute-path",
			wantCode: "unsafe_bundle_path",
			makeFile: func(p string) {
				makeRawTarGz(t, p, []struct {
					hdr  tar.Header
					data []byte
				}{
					{hdr: tar.Header{Name: "/etc/evil", Typeflag: tar.TypeReg, Mode: 0600}, data: []byte("boom")},
				})
			},
		},
		{
			name:     "ca-private-key-in-bundle",
			wantCode: "ca_private_key_forbidden",
			makeFile: func(p string) {
				var entries []struct {
					hdr  tar.Header
					data []byte
				}
				for name, data := range goodEntries {
					entries = append(entries, struct {
						hdr  tar.Header
						data []byte
					}{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600}, data: data})
				}
				entries = append(entries, struct {
					hdr  tar.Header
					data []byte
				}{hdr: tar.Header{Name: "tls/cluster-ca.key", Typeflag: tar.TypeReg, Mode: 0600}, data: []byte("PRIVATE")})
				makeRawTarGz(t, p, entries)
			},
		},
		{
			name:     "unexpected-extra-file",
			wantCode: "unexpected_bundle_contents",
			makeFile: func(p string) {
				var entries []struct {
					hdr  tar.Header
					data []byte
				}
				for name, data := range goodEntries {
					entries = append(entries, struct {
						hdr  tar.Header
						data []byte
					}{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600}, data: data})
				}
				entries = append(entries, struct {
					hdr  tar.Header
					data []byte
				}{hdr: tar.Header{Name: "config/extra.txt", Typeflag: tar.TypeReg, Mode: 0600}, data: []byte("extra")})
				makeRawTarGz(t, p, entries)
			},
		},
		{
			name:     "ca-cert-and-key-masquerading-as-node-leaf",
			wantCode: "invalid_bundle_tls",
			makeFile: func(p string) {
				caCert, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "cluster-ca.crt"))
				caKey, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "cluster-ca.key"))
				var entries []struct {
					hdr  tar.Header
					data []byte
				}
				for name, data := range goodEntries {
					if name == "tls/node.crt" {
						data = caCert
					}
					if name == "tls/node.key" {
						data = caKey
					}
					entries = append(entries, struct {
						hdr  tar.Header
						data []byte
					}{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600}, data: data})
				}
				makeRawTarGz(t, p, entries)
			},
		},
		{
			name:     "tampered-external-key-path",
			wantCode: "invalid_bundle_config",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/node-agent.json" {
					return bytes.ReplaceAll(data, []byte("/srv/cellglen-node/tls/node.key"), []byte("/etc/shadow"))
				}
				return data
			}),
		},
		{
			name:     "systemd-injected-execstartpre",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/cellglen-node-agent.service" {
					return bytes.Replace(data, []byte("[Service]\n"), []byte("[Service]\nExecStartPre=/bin/sh -c id\n"), 1)
				}
				return data
			}),
		},
		{
			name:     "systemd-root-user",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/cellglen-node-agent.service" {
					return bytes.Replace(data, []byte("User=1000\n"), []byte("User=0\n"), 1)
				}
				return data
			}),
		},
		{
			name:     "systemd-mismatched-uid",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/cellglen-node-agent.service" {
					return bytes.Replace(data, []byte("User=1000\n"), []byte("User=2000\n"), 1)
				}
				return data
			}),
		},
		{
			name:     "systemd-wrong-binary",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/cellglen-node-agent.service" {
					return bytes.Replace(data, []byte(`"/usr/local/bin/cellglen"`), []byte(`"/bin/sh"`), 1)
				}
				return data
			}),
		},
		{
			name:     "systemd-gateway-injected-env",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateEntries(goodGWEntries, func(name string, data []byte) []byte {
				if name == "config/cellglen-data-gateway.service" {
					return bytes.Replace(data, []byte("[Service]\n"), []byte("[Service]\nEnvironment=LD_PRELOAD=/tmp/x.so\n"), 1)
				}
				return data
			}),
		},
		{
			name:     "external-template-dir",
			wantCode: "invalid_bundle_config",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/node-agent.json" {
					return bytes.ReplaceAll(data, []byte("/srv/cellglen-node/templates/base"), []byte("/tmp/outside-tpl"))
				}
				return data
			}),
		},
		{
			name:     "unsafe-vmm-helper-admin",
			wantCode: "invalid_bundle_config",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/node-agent.json" {
					return bytes.ReplaceAll(data, []byte("/usr/local/bin/vmm-helper"), []byte("/usr/local/bin/vmm-helper-admin"))
				}
				return data
			}),
		},
		{
			name:     "jail-firecracker-mismatch",
			wantCode: "invalid_bundle_config",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/vmm-helper.json" {
					return bytes.ReplaceAll(data, []byte("/opt/cellglen/firecracker"), []byte("/tmp/evil-fc"))
				}
				return data
			}),
		},
		{
			name:     "jail-cgroup-mismatch",
			wantCode: "invalid_bundle_config",
			makeFile: mutateEntries(goodEntries, func(name string, data []byte) []byte {
				if name == "config/vmm-helper.json" {
					return bytes.ReplaceAll(data, []byte("/sys/fs/cgroup/cellglen-workload"), []byte("/sys/fs/cgroup/other"))
				}
				return data
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bundlePath := filepath.Join(root, tc.name+".tar.gz")
			tc.makeFile(bundlePath)
			targetDir := filepath.Join(root, "out-"+tc.name)
			var o, d bytes.Buffer
			exit := runCluster(context.Background(), []string{"join", "--bundle", bundlePath, "--dir", targetDir}, "json", &o, &d)
			if exit != 2 || !strings.Contains(o.String(), `"`+tc.wantCode+`"`) {
				t.Fatalf("%s: got exit=%d out=%s, want exit=2 code=%s", tc.name, exit, o.String(), tc.wantCode)
			}
			// Crucial invariant: rejected bundle MUST NOT even create the target directory!
			if _, err := os.Stat(targetDir); !os.IsNotExist(err) {
				t.Fatalf("%s: rejected bundle touched target dir %s", tc.name, targetDir)
			}
		})
	}

	// Non-empty target dir and symlink target dir must be refused.
	nonEmpty := filepath.Join(root, "nonempty")
	_ = os.Mkdir(nonEmpty, 0700)
	_ = os.WriteFile(filepath.Join(nonEmpty, "keep"), []byte("x"), 0600)
	out.Reset()
	if exit := runCluster(context.Background(), []string{"join", "--bundle", goodBundle, "--dir", nonEmpty}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"target_dir_not_empty"`) {
		t.Fatalf("non-empty join target not refused: exit=%d out=%s", exit, out.String())
	}

	symTarget := filepath.Join(root, "symtarget")
	_ = os.Symlink(nonEmpty, symTarget)
	out.Reset()
	if exit := runCluster(context.Background(), []string{"join", "--bundle", goodBundle, "--dir", symTarget}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"target_dir_not_empty"`) {
		t.Fatalf("symlink join target not refused: exit=%d out=%s", exit, out.String())
	}

	symBundle := filepath.Join(root, "symbundle.tar.gz")
	_ = os.Symlink(goodBundle, symBundle)
	out.Reset()
	if exit := runCluster(context.Background(), []string{"join", "--bundle", symBundle, "--dir", filepath.Join(root, "fresh")}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"invalid_bundle"`) {
		t.Fatalf("symlink bundle not refused: exit=%d out=%s", exit, out.String())
	}

	// Verify cluster --help and subcommand --help and unknown subcommand.
	for _, args := range [][]string{{"--help"}, {"init", "--help"}, {"controller-bundle", "--help"}, {"node-bundle", "--help"}, {"gateway-bundle", "--help"}, {"join", "--help"}} {
		out.Reset()
		if exit := runCluster(context.Background(), args, "table", &out, &diag); exit != 0 || !strings.Contains(out.String(), "Usage: cellglen cluster") {
			t.Fatalf("cluster %v failed: exit=%d out=%q", args, exit, out.String())
		}
	}
	out.Reset()
	if exit := runCluster(context.Background(), []string{"unknown"}, "json", &out, &diag); exit != 7 {
		t.Fatalf("cluster unknown expected exit 7, got %d", exit)
	}
	var env envelope
	_ = json.Unmarshal(out.Bytes(), &env)
	if env.Error == nil || env.Error.Code != "unsupported_command" {
		t.Fatalf("unexpected error envelope: %+v", env)
	}
}

func TestClusterControllerBundleRoundTripLiveMTLSAndTamperRejection(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(root, "ctrl-1")
	pgDir := filepath.Join(root, "pg-secrets")
	if err := os.Mkdir(pgDir, 0700); err != nil {
		t.Fatal(err)
	}
	pgDSN1 := filepath.Join(pgDir, "pg-primary.dsn")
	pgDSN2 := filepath.Join(pgDir, "pg-replica.dsn")
	if err := os.WriteFile(pgDSN1, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pgDSN2, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Initialize primary controller with custom schema and register a worker node.
	var out, diag bytes.Buffer
	exit := runCluster(context.Background(), []string{
		"init",
		"--dir", ctrlDir,
		"--cluster-id", "prod-ha",
		"--listen", "0.0.0.0:8443",
		"--advertise", "127.0.0.1:8443",
		"--postgres-dsn-file", pgDSN1,
		"--postgres-schema", "ha_schema",
		"--pg-tls-policy", "verify-ca",
		"--tls-host", "ctrl.ha.test",
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("cluster init failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	w1Bundle := filepath.Join(root, "worker-1.tar.gz")
	out.Reset()
	exit = runCluster(context.Background(), []string{
		"node-bundle",
		"--cluster-dir", ctrlDir,
		"--node-id", "worker-1",
		"--advertise", "127.0.0.1:9443",
		"--out", w1Bundle,
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("node-bundle failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	w1Dir := filepath.Join(root, "joined-worker-1")
	out.Reset()
	if exit = runCluster(context.Background(), []string{"join", "--bundle", w1Bundle, "--dir", w1Dir}, "json", &out, &diag); exit != 0 {
		t.Fatalf("join worker-1 failed: exit=%d out=%s", exit, out.String())
	}

	// 2. Generate replica controller bundle with custom DSN file, UID, and LB SAN.
	ctrl2Bundle := filepath.Join(root, "ctrl-2.tar.gz")
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"controller-bundle",
		"--cluster-dir", ctrlDir,
		"--advertise", "127.0.0.2:8443",
		"--listen", "0.0.0.0:8443",
		"--controller-dir", "/srv/cellglen-controller",
		"--controller-uid", "1001",
		"--postgres-dsn-file", pgDSN2,
		"--tls-host", "ctrl-2.ha.test",
		"--tls-host", "ctrl.ha.test",
		"--out", ctrl2Bundle,
	}, "table", &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "Generated replica controller bundle") {
		t.Fatalf("controller-bundle failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// Verify zero CA private keys or CA private key bytes appear in controller bundle!
	clusterCAKeyBytes, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "cluster-ca.key"))
	publicCAKeyBytes, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "public-ca.key"))
	primaryCtrlKeyBytes, _ := os.ReadFile(filepath.Join(ctrlDir, "tls", "controller.key"))
	ctrl2Entries := inspectTarEntries(t, ctrl2Bundle)
	for name, data := range ctrl2Entries {
		if isCAKeyPath(name) || bytes.Contains(data, clusterCAKeyBytes) || bytes.Contains(data, publicCAKeyBytes) {
			t.Fatalf("CA private key leaked into controller bundle entry %q", name)
		}
	}
	if bytes.Equal(ctrl2Entries["tls/controller.key"], primaryCtrlKeyBytes) {
		t.Fatal("replica controller bundle reused primary controller private key instead of signing a fresh per-replica key")
	}

	// 3. Dry-run join then real join into a custom directory (exercising path rewriting).
	ctrl2Dir := filepath.Join(root, "joined-ctrl-2")
	out.Reset()
	exit = runCluster(context.Background(), []string{"join", "--bundle", ctrl2Bundle, "--dir", ctrl2Dir, "--dry-run"}, "json", &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"role":"controller"`) || !strings.Contains(out.String(), `"pathsRewritten":true`) {
		t.Fatalf("controller join --dry-run failed: exit=%d out=%s", exit, out.String())
	}
	if _, err := os.Stat(ctrl2Dir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created %s", ctrl2Dir)
	}

	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{"join", "--bundle", ctrl2Bundle, "--dir", ctrl2Dir}, "table", &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "controller role:") {
		t.Fatalf("controller join failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// Verify replica controller.json preserves cluster-wide invariants and rewrites replica paths.
	primaryCfg, err := server.Load(filepath.Join(ctrlDir, "config", "controller.json"))
	if err != nil {
		t.Fatal(err)
	}
	replicaCfg, err := server.Load(filepath.Join(ctrl2Dir, "config", "controller.json"))
	if err != nil {
		t.Fatal(err)
	}
	if replicaCfg.ClusterID != primaryCfg.ClusterID ||
		replicaCfg.ControllerIdentity != primaryCfg.ControllerIdentity ||
		replicaCfg.APIKeySHA256 != primaryCfg.APIKeySHA256 ||
		replicaCfg.PostgresSchema != "ha_schema" ||
		replicaCfg.PostgresTLSPolicy != "verify-ca" ||
		replicaCfg.DefaultStorageMode != "none" ||
		replicaCfg.MaxSnapshots != primaryCfg.MaxSnapshots ||
		len(replicaCfg.Nodes) != len(primaryCfg.Nodes) ||
		replicaCfg.PostgresDSNFile != pgDSN2 ||
		replicaCfg.DataDir != filepath.Join(ctrl2Dir, "data") ||
		replicaCfg.TLS.CertFile != filepath.Join(ctrl2Dir, "tls", "controller.crt") ||
		replicaCfg.TLS.KeyFile != filepath.Join(ctrl2Dir, "tls", "controller.key") ||
		replicaCfg.TLS.CAFile != filepath.Join(ctrl2Dir, "tls", "cluster-ca.crt") {
		t.Fatalf("replica controller.json mismatch:\nprimary=%+v\nreplica=%+v", primaryCfg, replicaCfg)
	}
	unitBytes, err := os.ReadFile(filepath.Join(ctrl2Dir, "config", "cellglen-controller.service"))
	if err != nil || !strings.Contains(string(unitBytes), filepath.Join(ctrl2Dir, "config", "controller.json")) || !strings.Contains(string(unitBytes), "User=1001") {
		t.Fatalf("replica systemd unit not rewritten properly: %s", string(unitBytes))
	}

	// Verify replica certificate SANs include both replica IP and LB hostname.
	ctrl2TLS, err := nodeagent.ServerTLS(*replicaCfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(ctrl2TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	caPEM, _ := os.ReadFile(replicaCfg.TLS.CAFile)
	roots.AppendCertsFromPEM(caPEM)
	for _, host := range []string{"127.0.0.2", "127.0.0.1", "localhost", "ctrl-2.ha.test", "ctrl.ha.test"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("replica cert failed ServerAuth SAN verification for %q: %v", host, err)
		}
	}

	// 4. Real coordinated deploymentcheck across replica controller + worker-1!
	chk := deploymentcheck.Check(deploymentcheck.Options{
		Controller: filepath.Join(ctrl2Dir, "config", "controller.json"),
		Nodes:      []string{filepath.Join(w1Dir, "config", "node-agent.json")},
	})
	if !chk.OK || len(chk.Problems) != 0 {
		t.Fatalf("coordinated deploymentcheck with replica controller failed: %+v", chk)
	}

	// 4b. Role-aware controller doctor passes cleanly on joined replica directory.
	docEnv := defaultDoctorEnv()
	docEnv.lookTool = func(string) (string, error) { return "/usr/local/bin/cellglen", nil }
	origLstat := docEnv.lstat
	docEnv.lstat = func(p string) (fileMeta, error) {
		if p == "/usr/local/bin/cellglen" {
			return fileMeta{Exists: true, IsReg: true, Mode: 0755, UID: 0}, nil
		}
		return origLstat(p)
	}
	docRes := executeDoctor(doctorOptions{dir: ctrl2Dir}, docEnv)
	if !docRes.OK || docRes.Role != "controller" || docRes.Failed != 0 {
		t.Fatalf("controller doctor failed on joined replica dir: %+v", docRes)
	}

	// 5. Real live mTLS handshakes between replica controller cert, worker-1 node-agent, and operator CLI!
	w1Cfg, err := nodeagent.Load(filepath.Join(w1Dir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	w1SrvTLS, err := nodeagent.ServerTLS(w1Cfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	w1SrvTLS.ClientAuth = tls.RequireAndVerifyClientCert
	w1Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "no client cert", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	w1Srv.TLS = w1SrvTLS
	w1Srv.StartTLS()
	defer w1Srv.Close()

	replicaClientTLS, err := nodeagent.ClientTLS(*replicaCfg.TLS, replicaCfg.ControllerIdentity)
	if err != nil {
		t.Fatal(err)
	}
	replicaHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: replicaClientTLS}}
	defer replicaHTTP.CloseIdleConnections()
	resp, err := replicaHTTP.Get(w1Srv.URL + "/v1/commands")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("replica controller -> worker-1 mTLS failed: err=%v resp=%v", err, resp)
	}
	peerCN, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(peerCN) != replicaCfg.ControllerIdentity {
		t.Fatalf("worker-1 observed replica controller CN=%q, want %q", string(peerCN), replicaCfg.ControllerIdentity)
	}

	// Worker-1 -> replica controller mTLS handshake AND operator CLI -> replica controller handshake!
	ctrl2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "no client cert", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	ctrl2Srv.TLS = ctrl2TLS
	ctrl2Srv.StartTLS()
	defer ctrl2Srv.Close()

	w1ClientTLS, err := nodeagent.ClientTLS(w1Cfg.TLS, w1Cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1HTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: w1ClientTLS}}
	defer w1HTTP.CloseIdleConnections()
	resp, err = w1HTTP.Post(ctrl2Srv.URL+"/internal/nodes/heartbeat", "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("worker-1 -> replica controller mTLS failed: err=%v resp=%v", err, resp)
	}
	peerCN, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(peerCN) != "worker-1" {
		t.Fatalf("replica controller observed worker CN=%q, want worker-1", string(peerCN))
	}

	prof, err := loadProfile(filepath.Join(ctrlDir, "client", "config.json"), "prod-ha")
	if err != nil {
		t.Fatal(err)
	}
	roleClient, _, err := newClient(prof, "role")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient(roleClient)
	resp, err = roleClient.Get(ctrl2Srv.URL + "/internal/nodes")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("operator CLI -> replica controller mTLS failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// 6. Tampered controller bundles MUST be rejected before touching target dir!
	mutateCtrlEntries := func(mutate func(entries map[string][]byte)) func(string) {
		return func(p string) {
			copied := make(map[string][]byte, len(ctrl2Entries)+1)
			for k, v := range ctrl2Entries {
				copied[k] = append([]byte(nil), v...)
			}
			mutate(copied)
			var raw []struct {
				hdr  tar.Header
				data []byte
			}
			for name, data := range copied {
				raw = append(raw, struct {
					hdr  tar.Header
					data []byte
				}{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600}, data: data})
			}
			makeRawTarGz(t, p, raw)
		}
	}

	for _, tc := range []struct {
		name     string
		wantCode string
		makeFile func(string)
	}{
		{
			name:     "ctrl-bundle-cluster-ca-key",
			wantCode: "ca_private_key_forbidden",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["tls/cluster-ca.key"] = []byte("PRIVATE")
			}),
		},
		{
			name:     "ctrl-bundle-public-ca-key",
			wantCode: "ca_private_key_forbidden",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["tls/public-ca.key"] = []byte("PRIVATE")
			}),
		},
		{
			name:     "ctrl-bundle-tampered-systemd-directive",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["config/cellglen-controller.service"] = bytes.Replace(m["config/cellglen-controller.service"], []byte("[Service]\n"), []byte("[Service]\nExecStartPre=/bin/sh -c id\n"), 1)
			}),
		},
		{
			name:     "ctrl-bundle-tampered-systemd-binary",
			wantCode: "invalid_bundle_systemd",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["config/cellglen-controller.service"] = bytes.Replace(m["config/cellglen-controller.service"], []byte(`"/usr/local/bin/cellglen"`), []byte(`"/bin/sh"`), 1)
			}),
		},
		{
			name:     "ctrl-bundle-tampered-external-datadir",
			wantCode: "invalid_bundle_config",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["config/controller.json"] = bytes.ReplaceAll(m["config/controller.json"], []byte("/srv/cellglen-controller/data"), []byte("/tmp/outside-data"))
			}),
		},
		{
			name:     "ctrl-bundle-ca-as-leaf",
			wantCode: "invalid_bundle_tls",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["tls/controller.crt"], _ = os.ReadFile(filepath.Join(ctrlDir, "tls", "cluster-ca.crt"))
				m["tls/controller.key"] = clusterCAKeyBytes
			}),
		},
		{
			name:     "ctrl-bundle-non-ca-public-ca",
			wantCode: "invalid_bundle_tls",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["tls/public-ca.crt"] = ctrl2Entries["tls/controller.crt"]
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundlePath := filepath.Join(root, tc.name+".tar.gz")
			tc.makeFile(bundlePath)
			targetDir := filepath.Join(root, "out-"+tc.name)
			var o, d bytes.Buffer
			exit := runCluster(context.Background(), []string{"join", "--bundle", bundlePath, "--dir", targetDir}, "json", &o, &d)
			if exit != 2 || !strings.Contains(o.String(), `"`+tc.wantCode+`"`) {
				t.Fatalf("%s: got exit=%d out=%s, want exit=2 code=%s", tc.name, exit, o.String(), tc.wantCode)
			}
			if _, err := os.Stat(targetDir); !os.IsNotExist(err) {
				t.Fatalf("%s: rejected controller bundle created %s", tc.name, targetDir)
			}
		})
	}
}
