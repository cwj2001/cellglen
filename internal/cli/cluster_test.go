package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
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

func TestClusterNodeBundleRuntimeCPUWeightFlags(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t)
	bundle := filepath.Join(t.TempDir(), "node.tar.gz")
	args := []string{"--cluster-dir", ctrlDir, "--node-id", "worker", "--advertise", "127.0.0.1:9443", "--out", bundle}
	for _, weight := range []string{"0", "10001"} {
		if _, _, err := parseClusterNodeBundleArgs(append(args, "--cpu-weight", weight)); err == nil {
			t.Fatalf("accepted --cpu-weight %s", weight)
		}
	}
	for _, tc := range runtimeCPUWeightCases {
		t.Run(tc.name, func(t *testing.T) {
			opts, _, err := parseClusterNodeBundleArgs(append(args, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			if _, code, exit := executeClusterNodeBundle(opts); exit != 0 {
				t.Fatalf("node-bundle: exit=%d code=%s", exit, code)
			}
			var cfg nodeagent.Config
			if err := json.Unmarshal(inspectTarEntries(t, bundle)["config/node-agent.json"], &cfg); err != nil {
				t.Fatal(err)
			}
			if p := cfg.NodeResources.RuntimeCPU; p == nil || p.Weight != tc.weight || p.StartupWeight != tc.startupWeight {
				t.Fatalf("runtimeCPU = %+v, want weight %d and startupWeight %d", p, tc.weight, tc.startupWeight)
			}
		})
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
		"--sandbox-domain", "Apps.Cluster.Test",
		"--dry-run",
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("cluster init --dry-run failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if _, err := os.Stat(ctrlDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created %s", ctrlDir)
	}
	if !strings.Contains(out.String(), `"sandboxDomain":"apps.cluster.test"`) {
		t.Fatalf("dry-run did not report the normalized domain: %s", out.String())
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
		"--sandbox-domain", "Apps.Cluster.Test",
		"--vcpus", "4",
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
	vaultKey, err := server.ReadPrivateSecretsKey(filepath.Join(ctrlDir, "data", "secrets.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(vaultKey)
	vaultHex := make([]byte, hex.EncodedLen(len(vaultKey)))
	hex.Encode(vaultHex, vaultKey)
	defer clear(vaultHex)
	if bytes.Contains(out.Bytes(), vaultHex) || bytes.Contains(diag.Bytes(), vaultHex) {
		t.Fatal("cluster init exposed the vault key")
	}
	checkNoVaultKey := func(entries map[string][]byte) {
		t.Helper()
		for name, data := range entries {
			if name == "data/secrets.key" || bytes.Contains(data, vaultHex) || bytes.Contains(data, vaultKey) {
				t.Fatalf("vault key leaked into bundle entry %q", name)
			}
		}
	}

	// 3. For a legacy unsigned cluster, a static gateway requires nodes.
	makeClusterUnsigned(t, ctrlDir)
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

	// 4. Generate two node bundles with scaled and explicitly flat CPU quotas.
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
		"--memory-pool-mb", "2048",
		"--enable-disk-quota",
		"--disk-pool-gb", "20",
		"--port-min", "24000",
		"--port-max", "24000",
		"--max-instances", "16",
		"--out", w1Bundle,
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("node-bundle worker-1 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if !strings.Contains(out.String(), `"memoryPoolMB":2048`) {
		t.Fatalf("node-bundle summary did not report the explicit pool: %s", out.String())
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
		"--cpu-quota-us", "175000",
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
	checkNoVaultKey(w1Entries)
	checkNoVaultKey(inspectTarEntries(t, w2Bundle))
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
	if ctrlCfg.SandboxDomain != "apps.cluster.test" {
		t.Fatalf("unexpected controller sandbox domain %q", ctrlCfg.SandboxDomain)
	}
	verifySandboxCertHosts(t, ctrlCfg.TLS.CertFile, "8080-sbx.apps.cluster.test", "ctrl.cluster.test")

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
		"--sandbox-domain", "Gw-Apps.Cluster.Test",
		"--node-incarnation", "worker-1=inc-worker-1",
		"--node-incarnation", "worker-2=inc-worker-2",
		"--out", gwBundle,
	}, "json", &out, &diag)
	if exit != 0 || strings.Contains(out.String(), `"pendingIncarnations"`) {
		t.Fatalf("gateway-bundle pinned failed: exit=%d out=%s", exit, out.String())
	}

	// Verify gateway bundle tar contains ZERO CA private keys and ZERO CA key bytes.
	gwEntries := inspectTarEntries(t, gwBundle)
	checkNoVaultKey(gwEntries)
	checkNoVaultKey(inspectTarEntries(t, gwPendingBundle))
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

	gatewayCfg, err := datagateway.Load(filepath.Join(gwDir, "config", "data-gateway.json"))
	if err != nil || gatewayCfg.SandboxDomain != "gw-apps.cluster.test" {
		t.Fatalf("gateway did not configure its explicit sandbox domain: domain=%q err=%v", gatewayCfg.SandboxDomain, err)
	}
	verifySandboxCertHosts(t, gatewayCfg.PublicTLS.CertFile, "8080-sbx.gw-apps.cluster.test", "gw.cluster.test")

	// Verify path rewriting inside worker-1 node-agent.json, vmm-helper.json, and systemd unit.
	w1Cfg, err := nodeagent.Load(filepath.Join(w1Dir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if w1Cfg.PortMin != 24000 || w1Cfg.PortMax != 24000 || w1Cfg.MaxInstances != 16 {
		t.Fatalf("worker-1 lost its configured port range or capacity: %d..%d, %d instances", w1Cfg.PortMin, w1Cfg.PortMax, w1Cfg.MaxInstances)
	}
	if w1Cfg.NodeResources.MemoryPoolBytes != 2048<<20 {
		t.Fatalf("worker-1 lost its explicit RAM pool: %d", w1Cfg.NodeResources.MemoryPoolBytes)
	}
	if w1Cfg.StateDir != filepath.Join(w1Dir, "state") ||
		w1Cfg.Worker.Home != filepath.Join(w1Dir, "home") ||
		w1Cfg.NodeResources.StateDir != filepath.Join(w1Dir, "resources") ||
		w1Cfg.NodeResources.Disk == nil || w1Cfg.NodeResources.Disk.Root != filepath.Join(w1Dir, "home") ||
		w1Cfg.NodeResources.RuntimeCPU == nil || w1Cfg.NodeResources.RuntimeCPU.Root != "/sys/fs/cgroup/cellglen-workload" ||
		w1Cfg.TLS.CertFile != filepath.Join(w1Dir, "tls", "node.crt") {
		t.Fatalf("worker-1 paths not cleanly rewritten: %+v", w1Cfg)
	}
	if p := w1Cfg.NodeResources.RuntimeCPU; w1Cfg.Worker.CPUCount != 4 || !p.ScaleByVCPU || p.QuotaUS != 100000 || p.PeriodUS != 100000 {
		t.Fatalf("worker-1 did not get a per-vCPU base quota: %+v", p)
	}
	w2Cfg, err := nodeagent.Load(filepath.Join(w2Dir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if p := w2Cfg.NodeResources.RuntimeCPU; p == nil || p.ScaleByVCPU || p.QuotaUS != 175000 {
		t.Fatalf("worker-2 lost its explicit flat quota: %+v", p)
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
	gatewayPendingCfg, err := datagateway.Load(filepath.Join(gwPendingDir, "config", "data-gateway.json"))
	if err != nil || gatewayPendingCfg.SandboxDomain != "apps.cluster.test" {
		t.Fatalf("gateway did not inherit the controller sandbox domain: domain=%q err=%v", gatewayPendingCfg.SandboxDomain, err)
	}
	verifySandboxCertHosts(t, gatewayPendingCfg.PublicTLS.CertFile, "8080-sbx.apps.cluster.test")

	// 8. REAL live TLS 1.3 mTLS handshakes across Controller, Operator CLI, Worker-1, and Data Gateway!
	verifyClusterLiveTLSHandshakes(t, ctrlDir, w1Dir, gwDir, rawKey)
}

func verifySandboxCertHosts(t *testing.T, path string, hosts ...string) {
	t.Helper()
	cert, err := readSingleLeafCert(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		if err := cert.VerifyHostname(host); err != nil {
			t.Fatalf("certificate %s does not cover %s: %v", path, host, err)
		}
	}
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
		if args[0] == "init" && !strings.Contains(out.String(), bundledStreamSigningKey) {
			t.Fatal("cluster init help omitted the controller signing key location")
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

func TestClusterControllerVaultKeyProvisioning(t *testing.T) {
	const entry = "data/secrets.key"
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(root, "primary")
	replica := filepath.Join(root, "replica")
	dsn := filepath.Join(root, "pg.dsn")
	write := func(t *testing.T, path string, data []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}

	write(t, dsn, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600)
	t.Setenv("CELLGLEN_SECRETS_KEY_FILE", filepath.Join(root, "unavailable-override"))
	ctx := context.Background()
	cluster := func(t *testing.T, wantExit int, wantCode string, args ...string) json.RawMessage {
		t.Helper()
		var out, diag bytes.Buffer
		exit := runCluster(ctx, args, "json", &out, &diag)
		if exit != wantExit || (wantCode != "" && !strings.Contains(out.String(), `"`+wantCode+`"`)) {
			t.Fatalf("cluster %s: exit=%d output=%s, want exit=%d code=%s", args[0], exit, &out, wantExit, wantCode)
		}
		var r struct{ Data json.RawMessage }
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r.Data
	}
	doctor := func(t *testing.T, dir, checkName string, wantExit int, wantStatus string, forbidden []byte) doctorCheck {
		t.Helper()
		var out, diag bytes.Buffer
		exit := runDoctor(ctx, []string{"--dir", dir}, "json", &out, &diag)
		if len(forbidden) > 0 && (bytes.Contains(out.Bytes(), forbidden) || bytes.Contains(diag.Bytes(), forbidden)) {
			t.Fatal("doctor exposed the vault key file contents")
		}
		var response struct{ Data doctorResult }
		if err := json.Unmarshal(out.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if exit != wantExit || response.Data.Role != "controller" {
			t.Fatalf("doctor exit=%d, want %d; result=%+v", exit, wantExit, response.Data)
		}
		for _, c := range response.Data.Checks {
			if c.Name != checkName {
				continue
			}
			if c.Status != wantStatus || c.Required != (wantStatus != "warn") {
				t.Fatalf("vault key check = %+v, want %s", c, wantStatus)
			}
			if c.Status == "warn" && (!strings.Contains(c.Detail, "CELLGLEN_SECRETS_KEY_FILE") || !strings.Contains(c.Fix, "controller-bundle")) {
				t.Fatal("missing-key warning did not describe how HA replicas can share a vault key")
			}
			return c
		}
		t.Fatalf("doctor did not report %s", checkName)
		return doctorCheck{}
	}
	readKeyFile := func(t *testing.T, dir string) []byte {
		t.Helper()
		path := filepath.Join(dir, entry)
		k, err := server.ReadPrivateSecretsKey(path)
		defer clear(k)
		if err != nil {
			t.Fatal(err)
		}
		data := read(t, path)
		if len(data) != 65 || data[64] != '\n' || string(data[:64]) != hex.EncodeToString(k) {
			t.Fatal("expected canonical hexadecimal vault key on disk")
		}
		return data
	}

	cluster(t, 0, "", "init", "--dir", primary, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", dsn)
	bundle := filepath.Join(root, "replica.tar.gz")
	makeBundle := func(t *testing.T, wantExit int, code, dest string) {
		t.Helper()
		cluster(t, wantExit, code, "controller-bundle", "--cluster-dir", primary, "--advertise", "127.0.0.2:8443", "--out", dest)
	}
	makeBundle(t, 0, "", bundle)
	primaryKey := readKeyFile(t, primary)
	defer clear(primaryKey)
	entries := inspectTarEntries(t, bundle)
	defer clearBundleKeys(entries)
	if !bytes.Equal(entries[entry], primaryKey) {
		t.Fatal("controller bundle does not contain the primary vault key")
	}

	assertAction := func(t *testing.T, data json.RawMessage, want string) {
		t.Helper()
		var r clusterJoinResult
		if err := json.Unmarshal(data, &r); err != nil || r.SecretsKeyAction != want {
			t.Fatalf("join action=%q, want %q (err=%v)", r.SecretsKeyAction, want, err)
		}
	}
	cluster(t, 2, "invalid_arguments", "join", "--bundle", bundle, "--dir", replica, "--replace-secrets-key")
	cluster(t, 2, "invalid_arguments", "join", "--bundle", bundle, "--dir", replica, "--allow-ca-rotation")
	assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica), "installed")
	checkReplicaKey := func(t *testing.T) {
		t.Helper()
		got := readKeyFile(t, replica)
		defer clear(got)
		if !bytes.Equal(got, primaryKey) {
			t.Fatal("replica vault key does not match the primary")
		}
	}
	checkReplicaKey(t)
	t.Setenv("CELLGLEN_SECRETS_KEY_FILE", "")
	doctor(t, replica, "secrets_vault_key", 0, "pass", bytes.TrimSpace(primaryKey))
	assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica, "--update"), "unchanged")

	t.Run("update migrates legacy replica", func(t *testing.T) {
		keyPath := filepath.Join(replica, entry)
		dataDir := filepath.Dir(keyPath)
		runtimePath := filepath.Join(dataDir, "runtime")
		runtime := []byte("runtime data is not managed by bundles")
		write(t, runtimePath, runtime, 0600)
		defer remove(t, runtimePath)
		write(t, keyPath, bytes.Repeat([]byte{'R'}, 32), 0600)

		tampered := make([]tarEntry, 0, len(entries))
		for name, data := range entries {
			if name == entry {
				data = []byte("invalid key data")
			}
			tampered = append(tampered, tarEntry{name: name, data: data, mode: int64(controllerBundleAllowedFiles[name])})
		}
		corrupt, err := buildDeterministicTarGz(tampered)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(corrupt)
		corruptBundle := filepath.Join(root, "corrupt.tar.gz")
		write(t, corruptBundle, corrupt, 0600)

		type snapshot struct {
			info os.FileInfo
			data []byte
		}
		before := make(map[string]snapshot, len(entries))
		for name := range entries {
			path := filepath.Join(replica, name)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			data := read(t, path)
			defer clear(data)
			before[path] = snapshot{info, data}
		}
		cluster(t, 2, "invalid_bundle_secrets_key", "join", "--bundle", corruptBundle, "--dir", replica, "--update")
		cluster(t, 2, "secrets_key_mismatch", "join", "--bundle", bundle, "--dir", replica, "--update")
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica, "--update", "--dry-run"), "replaced")
		var plan, diag bytes.Buffer
		exit := runCluster(ctx, []string{"join", "--bundle", bundle, "--dir", replica, "--update", "--dry-run"}, "table", &plan, &diag)
		if exit != 0 || !strings.Contains(plan.String(), "--replace-secrets-key") || !strings.Contains(plan.String(), "not re-encrypted") {
			t.Fatalf("dry-run did not explain key replacement: %s %s", &plan, &diag)
		}
		for path, previous := range before {
			info, err := os.Stat(path)
			data := read(t, path)
			same := bytes.Equal(data, previous.data)
			clear(data)
			if err != nil || !same || !os.SameFile(info, previous.info) || info.Mode() != previous.info.Mode() {
				t.Fatalf("rejected bundle touched %s (err=%v)", path, err)
			}
		}

		if err := os.Chmod(dataDir, 0750); err != nil {
			t.Fatal(err)
		}
		cluster(t, 2, "untrusted_target_parent", "join", "--bundle", bundle, "--dir", replica, "--update")
		if err := os.Chmod(dataDir, 0700); err != nil {
			t.Fatal(err)
		}
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica, "--update", "--replace-secrets-key"), "replaced")
		checkReplicaKey(t)
		if !bytes.Equal(read(t, runtimePath), runtime) {
			t.Fatal("controller update modified unrelated runtime data")
		}
	})

	t.Run("update creates missing data directory", func(t *testing.T) {
		remove(t, filepath.Join(replica, entry))
		remove(t, filepath.Join(replica, "data"))
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica, "--update"), "installed")
		checkReplicaKey(t)
		info, err := os.Stat(filepath.Join(replica, "data"))
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("update did not recreate a private data dir: info=%v err=%v", info, err)
		}
	})

	t.Run("invalid and linked keys", func(t *testing.T) {
		path := filepath.Join(replica, entry)
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		doctor(t, replica, "secrets_vault_key", 1, "fail", bytes.TrimSpace(primaryKey))
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		hardlink := filepath.Join(root, "hardlinked-key")
		if err := os.Link(path, hardlink); err != nil {
			t.Fatal(err)
		}
		doctor(t, replica, "secrets_vault_key", 1, "fail", bytes.TrimSpace(primaryKey))
		cluster(t, 2, "untrusted_target_parent", "join", "--bundle", bundle, "--dir", replica, "--update", "--replace-secrets-key")
		remove(t, hardlink)
		dataDir := filepath.Dir(path)
		if err := os.Chmod(dataDir, 0500); err != nil {
			t.Fatal(err)
		}
		doctor(t, replica, "controller_data_dir", 1, "fail", bytes.TrimSpace(primaryKey))
		if err := os.Chmod(dataDir, 0700); err != nil {
			t.Fatal(err)
		}

		malformed := []byte("invalid private vault key")
		write(t, path, malformed, 0600)
		doctor(t, replica, "secrets_vault_key", 1, "fail", malformed)
		cluster(t, 2, "invalid_existing_secrets_key", "join", "--bundle", bundle, "--dir", replica, "--update")
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica, "--update", "--replace-secrets-key"), "replaced")

		remove(t, path)
		doctor(t, replica, "secrets_vault_key", 1, "fail", nil)
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("doctor provisioned a missing key: %v", err)
		}
		if err := os.Symlink(filepath.Join(primary, entry), path); err != nil {
			t.Fatal(err)
		}
		cluster(t, 2, "untrusted_target_parent", "join", "--bundle", bundle, "--dir", replica, "--update", "--replace-secrets-key")
		remove(t, path)
	})

	t.Run("doctor validates the effective override", func(t *testing.T) {
		path := filepath.Join(replica, entry)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		t.Setenv("CELLGLEN_SECRETS_KEY_FILE", " "+filepath.Join(primary, entry)+" ")
		c := doctor(t, replica, "secrets_vault_key", 0, "pass", bytes.TrimSpace(primaryKey))
		if !strings.Contains(c.Detail, "CELLGLEN_SECRETS_KEY_FILE") || !strings.Contains(c.Detail, "systemd") {
			t.Fatalf("doctor did not identify the effective override: %+v", c)
		}
		write(t, path, []byte("bad fallback"), 0600)
		doctor(t, replica, "secrets_vault_key", 0, "pass", bytes.TrimSpace(primaryKey))
		write(t, path, primaryKey, 0600)
		t.Setenv("CELLGLEN_SECRETS_KEY_FILE", filepath.Join(root, "missing-override"))
		doctor(t, replica, "secrets_vault_key", 1, "fail", bytes.TrimSpace(primaryKey))
	})

	t.Run("doctor never prints a key mistaken for a path", func(t *testing.T) {
		for _, tc := range []struct{ key, detail string }{
			{strings.Repeat("ad", 32), "must use a canonical absolute path"},
			{"/" + strings.Repeat("ad", 15) + "a", "missing"},
		} {
			t.Setenv("CELLGLEN_SECRETS_KEY_FILE", tc.key)
			for _, mode := range []string{"json", "table"} {
				var out, diag bytes.Buffer
				exit := runDoctor(ctx, []string{"--dir", replica}, mode, &out, &diag)
				if strings.Contains(out.String(), tc.key) || strings.Contains(diag.String(), tc.key) {
					t.Fatalf("doctor %s output disclosed the override value", mode)
				}
				if exit != 1 || !strings.Contains(out.String(), "CELLGLEN_SECRETS_KEY_FILE") || !strings.Contains(out.String(), tc.detail) {
					t.Fatalf("doctor %s did not diagnose the invalid override safely (exit=%d)", mode, exit)
				}
			}
		}
	})

	t.Run("update preserves controller custody", func(t *testing.T) {
		path := filepath.Join(replica, "config", "controller.json")
		original := read(t, path)
		defer write(t, path, original, 0600)
		for _, change := range []func(*server.Config){
			func(c *server.Config) { c.ClusterID = "different-cluster" },
			func(c *server.Config) { c.ControllerIdentity = "different-controller" },
			func(c *server.Config) { c.DataDir = filepath.Join(root, "different-data") },
			func(c *server.Config) { c.PostgresSchema = "different_schema" },
		} {
			var cfg server.Config
			if err := json.Unmarshal(original, &cfg); err != nil {
				t.Fatal(err)
			}
			change(&cfg)
			changed, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			write(t, path, changed, 0600)
			cluster(t, 2, "bundle_custody_mismatch", "join", "--bundle", bundle, "--dir", replica, "--update")
			if !bytes.Equal(changed, read(t, path)) {
				t.Fatal("refused update rewrote the controller configuration")
			}
		}
	})

	t.Run("update refuses malformed controller configuration", func(t *testing.T) {
		path := filepath.Join(replica, "config", "controller.json")
		defer write(t, path, read(t, path), 0600)
		malformed := []byte(`{"dataDir":`)
		write(t, path, malformed, 0600)
		cluster(t, 2, "update_target_uninitialized", "join", "--bundle", bundle, "--dir", replica, "--update")
		if !bytes.Equal(read(t, path), malformed) {
			t.Fatal("refused update rewrote the malformed controller configuration")
		}
	})

	t.Run("update rejects read-only data and oversized key", func(t *testing.T) {
		keyPath := filepath.Join(replica, entry)
		dir := filepath.Dir(keyPath)
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
		cluster(t, 2, "untrusted_target_parent", "join", "--bundle", bundle, "--dir", replica, "--update")
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}

		oversized := bytes.Repeat([]byte{'a'}, store.SecretsKeyFileLimit+1)
		defer clear(oversized)
		write(t, keyPath, oversized, 0600)
		defer write(t, keyPath, primaryKey, 0600)
		args := []string{"join", "--bundle", bundle, "--dir", replica, "--update", "--replace-secrets-key"}
		cluster(t, 2, "oversized_existing_secrets_key", args...)
		var out, diag bytes.Buffer
		exit := runCluster(ctx, args, "table", &out, &diag)
		if exit != 2 || !strings.Contains(diag.String(), "move it to a secure location manually") || strings.Contains(diag.String(), "--replace-secrets-key") {
			t.Fatal("oversized key diagnostic did not explain manual recovery")
		}
		got := read(t, keyPath)
		defer clear(got)
		if !bytes.Equal(got, oversized) {
			t.Fatal("refused update changed the oversized key")
		}
	})

	t.Run("update requires shared CA trust", func(t *testing.T) {
		foreign := filepath.Join(root, "foreign-same-name")
		foreignBundle := filepath.Join(root, "foreign.tar.gz")
		// The cluster and role names match, but this primary has a distinct CA.
		cluster(t, 0, "", "init", "--dir", foreign, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", dsn)
		foreignCA := read(t, filepath.Join(foreign, "tls", "cluster-ca.crt"))
		cluster(t, 0, "", "controller-bundle", "--cluster-dir", foreign, "--advertise", "127.0.0.2:8443", "--out", foreignBundle)
		cluster(t, 2, "bundle_ca_mismatch", "join", "--bundle", foreignBundle, "--dir", replica, "--update", "--replace-secrets-key")
		cluster(t, 2, "bundle_ca_mismatch", "join", "--bundle", foreignBundle, "--dir", replica, "--update", "--allow-ca-rotation")

		// Check the trust guard independently of the incoming leaf or archive.
		const caEntry = "tls/cluster-ca.crt"
		trust := append(bytes.Clone(entries[caEntry]), foreignCA...)
		var manifest bundleManifest
		if err := json.Unmarshal(entries["bundle-manifest.json"], &manifest); err != nil {
			t.Fatal(err)
		}
		plain := entries[caEntry]
		block, _ := pem.Decode(plain)
		if block == nil {
			t.Fatal("missing fixture Cluster Role CA")
		}
		block.Headers = map[string]string{"Comment": "not a plain certificate block"}
		withHeaders := pem.EncodeToMemory(block)
		if joinCASubset(withHeaders, plain) || joinCASubset(plain, withHeaders) {
			t.Fatal("trust guard counted a PEM block with headers as a CA")
		}
		incoming := map[string][]byte{caEntry: trust}
		if code, exit := verifyExistingJoinDir(replica, manifest, privateJoinSubdirs("controller", false), nil, nil, []string{caEntry}, incoming, nil); code != "bundle_ca_mismatch" || exit != 2 {
			t.Fatalf("trust guard accepted an additional CA: code=%s exit=%d", code, exit)
		}

		caPath := filepath.Join(replica, "tls", "cluster-ca.crt")
		remove(t, caPath)
		defer write(t, caPath, entries["tls/cluster-ca.crt"], 0644)
		cluster(t, 2, "bundle_ca_mismatch", "join", "--bundle", bundle, "--dir", replica, "--update")
		if _, err := os.Lstat(caPath); !os.IsNotExist(err) {
			t.Fatalf("refused update installed a previously missing trust root: %v", err)
		}
		write(t, caPath, trust, 0644)
		if err := os.Chmod(caPath, 0666); err != nil {
			t.Fatal(err)
		}
		cluster(t, 2, "bundle_ca_mismatch", "join", "--bundle", bundle, "--dir", replica, "--update")
		if err := os.Chmod(caPath, 0644); err != nil {
			t.Fatal(err)
		}
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", replica, "--update"), "unchanged")

		// Ship a leaf signed by the new CA alongside both roots. Only explicit
		// authorization may add the new CA, even though the bundle self-validates.
		rotationEntries := inspectTarEntries(t, foreignBundle)
		defer clearBundleKeys(rotationEntries)
		bridgeEntries := make([]tarEntry, 0, len(rotationEntries))
		for name, raw := range rotationEntries {
			switch name {
			case caEntry:
				raw = trust
			case entry, bundledStreamSigningKey, "tls/public-ca.crt":
				raw = entries[name]
			}
			bridgeEntries = append(bridgeEntries, tarEntry{name: name, data: raw, mode: int64(controllerBundleAllowedFiles[name])})
		}
		raw, err := buildDeterministicTarGz(bridgeEntries)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		bridge := filepath.Join(root, "ca-bridge.tar.gz")
		write(t, bridge, raw, 0600)
		args := []string{"join", "--bundle", bridge, "--dir", replica, "--update"}
		cluster(t, 2, "bundle_ca_mismatch", args...)
		args = append(args, "--allow-ca-rotation")
		var plan clusterJoinResult
		if err := json.Unmarshal(cluster(t, 0, "", append(args, "--dry-run")...), &plan); err != nil || !plan.AllowCARotation || plan.CARotationAudit != "" {
			t.Fatalf("invalid rotation plan: %+v, %v", plan, err)
		}
		if files, err := filepath.Glob(filepath.Join(replica, "ca-rotation-audit-*.json")); err != nil || len(files) != 0 {
			t.Fatalf("dry-run or rejected update wrote a receipt: %v, %v", files, err)
		}
		if !bytes.Equal(read(t, caPath), plain) {
			t.Fatal("dry-run changed installed trust")
		}
		var applied clusterJoinResult
		if err := json.Unmarshal(cluster(t, 0, "", args...), &applied); err != nil || !applied.AllowCARotation || applied.CARotationAudit == "" {
			t.Fatalf("missing applied rotation receipt: %+v, %v", applied, err)
		}
		if !bytes.Equal(read(t, caPath), trust) {
			t.Fatal("applied rotation did not install the bridge")
		}
		var receipt caRotationReceipt
		mode, err := os.Lstat(applied.CARotationAudit)
		if err != nil || !mode.Mode().IsRegular() || mode.Mode().Perm() != 0600 {
			t.Fatalf("audit receipt is not private: %v, %v", mode, err)
		}
		if err := json.Unmarshal(read(t, applied.CARotationAudit), &receipt); err != nil || receipt.ClusterID != manifest.ClusterID ||
			receipt.Identity != manifest.ControllerIdentity || receipt.Role != "controller" || receipt.ActorUID != os.Geteuid() || receipt.AppliedAt.IsZero() ||
			!slices.Equal(receipt.Before, joinCAFingerprints(plain)) || !slices.Equal(receipt.After, joinCAFingerprints(trust)) {
			t.Fatalf("invalid audit receipt: %+v, %v", receipt, err)
		}
	})

	t.Run("bundle and doctor support a configured keyring", func(t *testing.T) {
		cfgPath := filepath.Join(primary, "config", "controller.json")
		original := read(t, cfgPath)
		defer write(t, cfgPath, original, 0600)
		keyringPath := filepath.Join(root, "primary-keyring.json")
		keyring := []byte(`{"activeKeyId":"k2","keys":{"k1":"` + strings.Repeat("ab", 32) + `","k2":"` + strings.Repeat("12", 32) + `"}}`)
		write(t, keyringPath, keyring, 0600)
		var cfg server.Config
		if err := json.Unmarshal(original, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.SecretsKeyFile = keyringPath
		encoded, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		write(t, cfgPath, encoded, 0600)
		doctor(t, primary, "secrets_vault_key", 0, "pass", []byte(strings.Repeat("ab", 32)))
		bundle := filepath.Join(root, "keyring-controller.tar.gz")
		makeBundle(t, 0, "", bundle)
		peer := filepath.Join(root, "replica-keyring")
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", peer), "installed")
		if !bytes.Equal(read(t, filepath.Join(peer, entry)), keyring) {
			t.Fatal("replica did not receive the entire configured keyring")
		}
		assertAction(t, cluster(t, 0, "", "join", "--bundle", bundle, "--dir", peer, "--update"), "unchanged")
		doctor(t, peer, "secrets_vault_key", 0, "pass", []byte(strings.Repeat("12", 32)))
	})

	t.Run("bundle provisions a missing primary key", func(t *testing.T) {
		remove(t, filepath.Join(primary, entry))
		doctor(t, primary, "secrets_vault_key", 0, "warn", nil)
		legacyBundle := filepath.Join(root, "legacy.tar.gz")
		makeBundle(t, 0, "", legacyBundle)
		k := readKeyFile(t, primary)
		defer clear(k)
		legacyEntries := inspectTarEntries(t, legacyBundle)
		defer clearBundleKeys(legacyEntries)
		if !bytes.Equal(legacyEntries[entry], k) {
			t.Fatal("legacy primary's newly generated key does not match the bundle")
		}
	})

	t.Run("missing initialized primary key is not replaced", func(t *testing.T) {
		remove(t, filepath.Join(primary, entry))
		marker := filepath.Join(primary, "data", "postgres-state.json")
		write(t, marker, []byte(`{}`), 0600)
		defer remove(t, marker)
		doctor(t, primary, "secrets_vault_key", 1, "fail", nil)
		dest := filepath.Join(root, "blocked.tar.gz")
		makeBundle(t, 2, "missing_secrets_key", dest)
		for _, path := range []string{dest, filepath.Join(primary, entry)} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("refused bundle unexpectedly wrote %s (err=%v)", path, err)
			}
		}
	})

	for _, tc := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"malformed", []byte("invalid key data"), 0600},
		{"public mode", primaryKey, 0644},
	} {
		t.Run("bundle rejects "+tc.name, func(t *testing.T) {
			path := filepath.Join(primary, entry)
			write(t, path, tc.data, 0600)
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "rejected.tar.gz")
			makeBundle(t, 2, "invalid_secrets_key", dest)
			after, err := os.Stat(path)
			got := read(t, path)
			defer clear(got)
			if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != tc.mode || !bytes.Equal(got, tc.data) {
				t.Fatalf("failed bundle changed the primary's invalid key: %v", err)
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("failed bundle left a bundle file: %v", err)
			}
		})
	}
}

func TestClusterJoinUpdatePreservesKeyPublishedAfterPlanning(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	incoming := bytes.Repeat([]byte{'i'}, 32)
	if action, code := planJoinSecretsKey(clusterJoinOptions{dir: dir, update: true}, incoming); action != "installed" || code != "" {
		t.Fatalf("missing key plan = %s, %s", action, code)
	}
	// Simulate a separate initializer publishing between planning and the write.
	winner, err := server.EnsureSecretsKeyInDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(winner)
	const other = "config/controller.json"
	files := map[string][]byte{other: []byte("{}"), bundledSecretsKey: incoming}
	modes := map[string]os.FileMode{other: 0600, bundledSecretsKey: 0600}
	code, exit := applyJoinUpdate(dir, privateJoinSubdirs("controller", false), "installed", "", []string{other, bundledSecretsKey}, files, modes, nil, func() error {
		t.Fatal("unexpected self-check after a concurrent key publish")
		return nil
	})
	got, err := server.ReadPrivateSecretsKeyInDir(dataDir)
	defer clear(got)
	if code != "secrets_key_mismatch" || exit != 2 || err != nil || !bytes.Equal(got, winner) {
		t.Fatalf("update failed to preserve the concurrent key: code=%s exit=%d read err=%v", code, exit, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, other)); !os.IsNotExist(err) {
		t.Fatalf("refused update did not roll back its config write: %v", err)
	}
}

func TestClusterJoinUpdateRollsBackWrittenVaultKey(t *testing.T) {
	for _, failRestore := range []bool{false, true} {
		name := "restore original key and mode"
		if failRestore {
			name = "report incomplete rollback"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
				t.Fatal(err)
			}
			old := []byte("invalid legacy bytes that the operator approved replacing")
			path := filepath.Join(dir, bundledSecretsKey)
			if err := os.WriteFile(path, old, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
			files := map[string][]byte{bundledSecretsKey: bytes.Repeat([]byte{'k'}, 32), "tls/controller.crt": []byte("new certificate")}
			modes := map[string]os.FileMode{bundledSecretsKey: 0600, "tls/controller.crt": 0644}
			code, exit := applyJoinUpdate(dir, privateJoinSubdirs("controller", false), "replaced", "", []string{bundledSecretsKey, "tls/controller.crt"}, files, modes, nil, func() error {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, files[bundledSecretsKey]) {
					t.Fatal("expected the replacement key to be on disk before rollback")
				}
				if failRestore {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
				return errors.New("fixture rejected post-write self-check")
			})
			want := "self_check_failed"
			if failRestore {
				want = "update_rollback_failed"
			}
			if exit != 1 || code != want {
				t.Fatalf("update exit=%d code=%s, want exit=1 code=%s", exit, code, want)
			}
			for _, sub := range []string{"config", "tls"} {
				if _, err := os.Lstat(filepath.Join(dir, sub)); !os.IsNotExist(err) {
					t.Fatalf("rollback left newly created directory %s (err=%v)", sub, err)
				}
			}
			if !failRestore {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0640 {
					t.Fatalf("rollback did not restore original mode (err=%v)", err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, old) {
					t.Fatal("rollback did not restore original key bytes")
				}
			}
		})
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
		"--sandbox-domain", "Apps.HA.Test",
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
	if exit != 0 || !strings.Contains(out.String(), "controller role:") || !strings.Contains(out.String(), bundledStreamSigningKey+": installed") {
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
		replicaCfg.SandboxDomain != "apps.ha.test" ||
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
	for _, host := range []string{"127.0.0.2", "127.0.0.1", "localhost", "ctrl-2.ha.test", "ctrl.ha.test", "8080-sbx.apps.ha.test"} {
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
		{
			name:     "legacy-controller-bundle",
			wantCode: "legacy_controller_bundle",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				delete(m, bundledSecretsKey)
			}),
		},
		{
			name:     "ctrl-bundle-invalid-vault-key",
			wantCode: "invalid_bundle_secrets_key",
			makeFile: mutateCtrlEntries(func(m map[string][]byte) {
				m["data/secrets.key"] = []byte("invalid vault key")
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
