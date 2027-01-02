package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestInitOnboardingConfiguration(t *testing.T) {
	t.Setenv("CELLGLEN_PROFILE", "")
	parent := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(parent, "xdg"))
	target := filepath.Join(parent, "appliance")
	args := []string{
		"init", "--dir", target, "--node-uid", "1001", "--template-id", "code-interpreter",
		"--sandbox-domain", "Apps.Example", "--set-default-profile",
		"--http-port", "49999", "--http-port=8080",
		"--template-alias", "base=code-interpreter", "--template-alias=python=code-interpreter",
	}

	run := func(args []string) (int, string) {
		t.Helper()
		var diag bytes.Buffer
		exit := Run(t.Context(), args, nil, io.Discard, &diag)
		return exit, diag.String()
	}
	for _, invalid := range []struct {
		flag  string
		value string
	}{
		{"--http-port", "49983"},
		{"--http-port", "65536"},
		{"--http-port", "8080"},
		{"--template-alias", "base=python"},
		{"--template-alias", "other=other"},
		{"--template-alias", "other=base"},
		{"--template-alias", "missing-separator"},
	} {
		t.Run(invalid.flag+"/"+invalid.value, func(t *testing.T) {
			if exit, diag := run(append(slices.Clone(args), invalid.flag, invalid.value)); exit != 2 || !strings.Contains(diag, invalid.flag) {
				t.Fatalf("invalid onboarding flag: exit=%d, diag=%s", exit, diag)
			}
			if _, err := os.Stat(target); !os.IsNotExist(err) {
				t.Fatalf("invalid flags wrote a deployment: %v", err)
			}
		})
	}
	if exit, diag := run(args); exit != 0 {
		t.Fatalf("init: exit=%d diag=%s", exit, diag)
	}
	cfg, err := server.Load(filepath.Join(target, "config", "sandboxd.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.TemplateAliases) != 2 || cfg.TemplateAliases["base"] != "code-interpreter" || cfg.TemplateAliases["python"] != "code-interpreter" {
		t.Fatalf("wrong template aliases: %v", cfg.TemplateAliases)
	}
	if !slices.Equal(cfg.HTTPPorts, []int{49999, 8080}) || len(cfg.PublicAppPorts) != 0 {
		t.Fatalf("wrong declaration: httpPorts=%v, publicAppPorts=%v", cfg.HTTPPorts, cfg.PublicAppPorts)
	}
	for _, path := range []string{
		filepath.Join(target, "client", "config.json"),
		filepath.Join(parent, "xdg", "cellglen", "config.json"),
	} {
		p, err := loadProfile(path, "")
		if err != nil || p.SandboxDomain != "apps.example" {
			t.Fatalf("profile %s sandboxDomain=%q, err=%v", path, p.SandboxDomain, err)
		}
	}
}

func TestInitGeneratesStrictSingleHostDeployment(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, "appliance")

	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{
		"-o", "json",
		"init",
		"--dir", target,
		"--listen", "127.0.0.1:8443",
		"--template-id", "agent-base",
		"--vcpus", "2",
		"--memory-mb", "1024",
		"--disk-mb", "2048",
		"--max-instances", "4",
		"--port-min", "6000",
		"--port-max", "6000",
		"--memory-pool-mb", "3072",
		"--sandbox-domain", "LOCALHOST",
		"--tls-host", "sandbox.local",
		"--tls-host", "2001:db8::1",
		"--enable-disk-quota",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("cellglen init failed: exit=%d stdout=%s stderr=%s", exit, out.String(), diag.String())
	}

	var env struct {
		Status string     `json:"status"`
		Data   initResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode init json: %v (%s)", err, out.String())
	}
	if env.Status != "succeeded" {
		t.Fatalf("unexpected init status: %+v", env)
	}
	res := env.Data

	// 1. Secret non-disclosure: raw API key must exist ONLY in 0600 api-key file and NEVER appear in stdout/stderr/sandboxd.json/config.json.
	rawKeyBytes, err := os.ReadFile(res.APIKeyFile)
	if err != nil {
		t.Fatalf("read api-key file: %v", err)
	}
	rawKey := strings.TrimSpace(string(rawKeyBytes))
	if !strings.HasPrefix(rawKey, "cg_") || len(rawKey) != 3+64 {
		t.Fatalf("unexpected API key format length=%d", len(rawKey))
	}
	sum := sha256.Sum256([]byte(rawKey))
	wantSHA := hex.EncodeToString(sum[:])
	if res.APIKeySHA256 != wantSHA {
		t.Fatalf("apiKeySha256 mismatch: got %q want %q", res.APIKeySHA256, wantSHA)
	}
	if strings.Contains(out.String(), rawKey) || strings.Contains(diag.String(), rawKey) {
		t.Fatal("raw API key leaked to stdout or stderr")
	}
	sandboxdRaw, err := os.ReadFile(res.SandboxdConfig)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sandboxdRaw), rawKey) {
		t.Fatal("raw API key written into sandboxd.json")
	}
	if strings.Contains(string(sandboxdRaw), "postgresDsnFile") {
		t.Fatal("single-host sandboxd.json unexpectedly references postgresDsnFile")
	}
	clientRaw, err := os.ReadFile(res.ClientProfile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(clientRaw), rawKey) {
		t.Fatal("raw API key embedded in client config.json instead of managementKeyFile")
	}

	// 2. Permissions check: private directories 0700, private keys & configs 0600.
	for _, dir := range []string{
		target,
		filepath.Join(target, "config"),
		filepath.Join(target, "tls"),
		filepath.Join(target, "client"),
		filepath.Join(target, "data"),
		filepath.Join(target, "resources"),
		filepath.Join(target, "home"),
	} {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			t.Fatalf("dir %s mode wrong: st=%v err=%v", dir, st, err)
		}
	}
	for _, priv := range []string{
		res.SandboxdConfig,
		res.VMMHelperCandidate,
		res.SystemdUnit,
		res.ClientProfile,
		res.APIKeyFile,
		filepath.Join(target, "tls", "ca.key"),
		filepath.Join(target, "tls", "server.key"),
		filepath.Join(target, "client", "operator.crt"),
		filepath.Join(target, "client", "operator.key"),
	} {
		st, err := os.Lstat(priv)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			t.Fatalf("private file %s mode wrong: st=%v err=%v", priv, st, err)
		}
	}

	// 3. Validate sandboxd.json via internal/server.Load, NormalizeConfigFields, and internal/deploymentcheck!
	cfg, err := server.Load(res.SandboxdConfig)
	if err != nil {
		t.Fatalf("server.Load(sandboxd.json): %v", err)
	}
	cfg, err = server.NormalizeConfigFields(cfg)
	if err != nil {
		t.Fatalf("server.NormalizeConfigFields: %v", err)
	}
	if cfg.PostgresDSNFile != "" || len(cfg.Nodes) != 0 || len(cfg.StorageBindings) != 0 {
		t.Fatalf("expected zero-PG zero-MinIO local config, got %+v", cfg)
	}
	if cfg.DefaultStorageMode != "none" {
		t.Fatalf("expected cellglen init to emit defaultStorageMode=none, got %q", cfg.DefaultStorageMode)
	}
	if cfg.SandboxDomain != "localhost" || res.SandboxDomain != "localhost" {
		t.Fatalf("expected normalized sandbox domain: config=%q summary=%q", cfg.SandboxDomain, res.SandboxDomain)
	}
	if cfg.NodeResources.MemoryPoolBytes != 3072<<20 || res.MemoryPoolMB != 3072 {
		t.Fatalf("explicit RAM pool was not retained: config=%d bytes summary=%d MiB", cfg.NodeResources.MemoryPoolBytes, res.MemoryPoolMB)
	}
	if cfg.APIKeySHA256 != wantSHA {
		t.Fatalf("loaded apiKeySha256 mismatch")
	}
	if len(cfg.Worker.Templates) != 1 || cfg.Worker.Templates[0].ID != "agent-base" || cfg.Worker.Templates[0].CPUCount != 2 || cfg.Worker.Templates[0].MemoryMB != 1024 || cfg.Worker.Templates[0].DiskSizeMB != 2048 {
		t.Fatalf("unexpected worker.templates: %+v", cfg.Worker.Templates)
	}
	if cfg.NodeResources.RuntimeCPU == nil || cfg.NodeResources.RuntimeCPU.Root != "/sys/fs/cgroup/cellglen-workload" || !cfg.NodeResources.RuntimeCPU.ScaleByVCPU || cfg.NodeResources.RuntimeCPU.QuotaUS != 100000 || cfg.NodeResources.RuntimeCPU.PeriodUS != 100000 || cfg.NodeResources.RuntimeCPU.Weight != 100 {
		t.Fatalf("runtimeCPU not enrolled with expected cgroup/quota defaults: %+v", cfg.NodeResources.RuntimeCPU)
	}
	if cfg.NodeResources.Disk == nil || cfg.NodeResources.Disk.Root != filepath.Join(target, "home") {
		t.Fatalf("R1 disk quota missing or wrong root: %+v", cfg.NodeResources.Disk)
	}
	chk := deploymentcheck.Check(deploymentcheck.Options{Controller: res.SandboxdConfig, Local: true})
	if !chk.OK {
		t.Fatalf("deploymentcheck local failed: %+v", chk)
	}

	// Verify CLI `config check --local` succeeds on generated sandboxd.json.
	var chkOut, chkDiag bytes.Buffer
	if code := Run(context.Background(), []string{"-o", "json", "config", "check", "--local", "--controller", res.SandboxdConfig}, bytes.NewReader(nil), &chkOut, &chkDiag); code != 0 {
		t.Fatalf("cellglen config check --local failed: code=%d out=%s err=%s", code, chkOut.String(), chkDiag.String())
	}

	// 4. Verify generated dataDir opens cleanly with zero-PG local policy store.
	localDB, err := store.OpenLocal(context.Background(), cfg.DataDir)
	if err != nil {
		t.Fatalf("store.OpenLocal on init dataDir: %v", err)
	}
	localDB.Close()

	// 5. Verify vmm-helper.json candidate passes firecracker.DecodeJailConfig with N1 deny + NFLOG audit!
	helperRaw, err := os.ReadFile(res.VMMHelperCandidate)
	if err != nil {
		t.Fatal(err)
	}
	jail, err := firecracker.DecodeJailConfig(helperRaw)
	if err != nil {
		t.Fatalf("firecracker.DecodeJailConfig: %v", err)
	}
	if jail.Egress.Mode != egress.Deny || jail.EgressAudit == nil || jail.EgressAudit.Group != 42 || jail.EgressAudit.DeniedEventsPerSecond != 100 {
		t.Fatalf("unexpected vmm-helper egress/audit policy: %+v", jail)
	}
	if jail.CgroupRoot != cfg.NodeResources.RuntimeCPU.Root {
		t.Fatalf("vmm-helper cgroupRoot %q != sandboxd runtimeCPU.root %q", jail.CgroupRoot, cfg.NodeResources.RuntimeCPU.Root)
	}
	joinedSteps := strings.Join(res.NextSteps, "\n")
	if res.CPUQuotaUS != 200000 || !strings.Contains(joinedSteps, "cpu.max=800000 100000") {
		t.Fatalf("wrong default template or delegated quota: %d, %s", res.CPUQuotaUS, joinedSteps)
	}
	for _, want := range []string{"artifacts fetch", "host setup", "doctor", "template build", "--storage-mode none", "cgroup.subtree_control", "cpu.max"} {
		if !strings.Contains(joinedSteps, want) {
			t.Fatalf("init nextSteps missing %q:\n%s", want, joinedSteps)
		}
	}
	if len(jail.ControlAddresses) == 0 || jail.ControlAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("unexpected controlAddresses: %+v", jail.ControlAddresses)
	}

	// 6. Verify systemd unit has hardened local Firecracker capabilities and exact sandboxd -config invocation.
	unitRaw, err := os.ReadFile(res.SystemdUnit)
	if err != nil {
		t.Fatal(err)
	}
	unitStr := string(unitRaw)
	for _, want := range []string{
		"Type=exec",
		"UMask=0077",
		"NoNewPrivileges=no",
		"CAP_NET_ADMIN",
		"CAP_SYS_ADMIN",
		"AmbientCapabilities=",
		"ExecReload=/bin/kill -HUP $MAINPID\n",
		res.SandboxdConfig,
	} {
		if !strings.Contains(unitStr, want) {
			t.Fatalf("systemd unit missing %q:\n%s", want, unitStr)
		}
	}

	// 7. Verify TLS PKI chain: CA SKI, leaf AKI/KU/EKU/SANs, nodeagent ServerTLS/ClientTLS, and real HTTPS handshakes with CLI profile!
	parseCert := func(path string) *x509.Certificate {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(b)
		if block == nil {
			t.Fatalf("no PEM in %s", path)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	caCert := parseCert(res.CAFile)
	srvCert := parseCert(res.ServerCertFile)
	opCert := parseCert(filepath.Join(target, "client", "operator.crt"))

	if !caCert.IsCA || len(caCert.SubjectKeyId) == 0 {
		t.Fatalf("invalid CA cert constraints/SKI")
	}
	if !bytes.Equal(srvCert.AuthorityKeyId, caCert.SubjectKeyId) || !bytes.Equal(opCert.AuthorityKeyId, caCert.SubjectKeyId) {
		t.Fatalf("leaf cert AuthorityKeyId does not match CA SubjectKeyId")
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, dns := range []string{"localhost", "8080-sbx.localhost", "127.0.0.1", "::1", "sandbox.local", "2001:db8::1"} {
		if _, err := srvCert.Verify(x509.VerifyOptions{Roots: roots, DNSName: dns, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("server cert failed Verify(%q): %v", dns, err)
		}
	}
	if _, err := opCert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("operator cert failed ClientAuth Verify: %v", err)
	}

	srvTLS, err := nodeagent.ServerTLS(*cfg.TLS)
	if err != nil {
		t.Fatalf("nodeagent.ServerTLS: %v", err)
	}
	if _, err := nodeagent.ClientTLS(*cfg.TLS, cfg.ControllerIdentity); err != nil {
		t.Fatalf("nodeagent.ClientTLS: %v", err)
	}

	// Live TLS handshake with both management API key and operator mTLS role credentials via generated CLI profile!
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/role" {
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != cfg.ControllerIdentity {
				w.WriteHeader(403)
				return
			}
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		if r.Header.Get("X-API-KEY") != rawKey {
			w.WriteHeader(401)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	prof, err := loadProfile(res.ClientProfile, "local")
	if err != nil {
		t.Fatalf("loadProfile: %v", err)
	}
	mgmtClient, key, err := newClient(prof, "management")
	if err != nil || key != rawKey {
		t.Fatalf("newClient(management): err=%v keyMatch=%t", err, key == rawKey)
	}
	defer closeClient(mgmtClient)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/mgmt", nil)
	req.Header.Set("X-API-KEY", key)
	resp, err := mgmtClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("management TLS request failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	roleClient, _, err := newClient(prof, "role")
	if err != nil {
		t.Fatalf("newClient(role): %v", err)
	}
	defer closeClient(roleClient)
	resp2, err := roleClient.Get(ts.URL + "/role")
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("role mTLS request failed: err=%v resp=%v", err, resp2)
	}
	resp2.Body.Close()
}

func TestControlInventoryFlagsInGeneratedPolicies(t *testing.T) {
	var addressFlags, cidrFlags []string
	var addresses []netip.Addr
	var prefixes []netip.Prefix
	for i := range 256 {
		addr := netip.AddrFrom4([4]byte{198, 51, byte(i), 1})
		addresses = append(addresses, addr)
		addressFlags = append(addressFlags, "--control-address", addr.String())
	}
	for i := range 64 {
		prefix := netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", i))
		prefixes = append(prefixes, prefix)
		cidrFlags = append(cidrFlags, "--control-cidr", prefix.String())
	}
	both := slices.Concat(addressFlags, cidrFlags)
	for _, role := range []string{"local", "node-bundle"} {
		t.Run(role, func(t *testing.T) {
			root := t.TempDir()
			deploy := filepath.Join(root, "local")
			bundle := filepath.Join(root, "node.tar.gz")
			controller := filepath.Join(root, "controller")
			base := []string{"-o", "json", "init", "--dir", deploy, "--node-uid", "1000"}
			run := func(args []string, wantExit int) {
				t.Helper()
				var out, diag bytes.Buffer
				exit := Run(context.Background(), args, bytes.NewReader(nil), &out, &diag)
				if exit != wantExit || (wantExit != 0 && !strings.Contains(out.String(), `"invalid_arguments"`)) {
					t.Fatalf("exit=%d, want %d: %s %s", exit, wantExit, out.String(), diag.String())
				}
			}
			if role == "node-bundle" {
				dsnDir := filepath.Join(root, "private")
				if err := os.Mkdir(dsnDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dsnDir, 0700); err != nil {
					t.Fatal(err)
				}
				dsn := filepath.Join(dsnDir, "pg.dsn")
				if err := os.WriteFile(dsn, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
					t.Fatal(err)
				}
				run([]string{"cluster", "init", "--dir", controller, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", dsn}, 0)
				base = []string{"-o", "json", "cluster", "node-bundle", "--cluster-dir", controller, "--node-id", "worker-1", "--advertise", "127.0.0.1:9443", "--out", bundle}
			}
			for _, invalid := range [][]string{
				slices.Concat(both, []string{"--control-address", addresses[0].String()}),
				slices.Concat(both, []string{"--control-cidr", prefixes[0].String()}),
				{"--control-cidr", "192.0.2.5/24"},        // host bits
				{"--control-cidr", "::ffff:c000:200/120"}, // mapped IPv4
				{"--control-cidr", "0.0.0.0/0"},
				{"--control-address", "fe80::1%eth0"},
			} {
				run(slices.Concat(base, invalid), 2)
			}
			run(slices.Concat(base, both), 0)
			var raw []byte
			if role == "node-bundle" {
				raw = inspectTarEntries(t, bundle)["config/vmm-helper.json"]
			} else {
				var err error
				raw, err = os.ReadFile(filepath.Join(deploy, "config", "vmm-helper.json"))
				if err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := firecracker.DecodeJailConfig(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(cfg.ControlAddresses, addresses) || !slices.Equal(cfg.ControlCIDRs, prefixes) {
				t.Fatalf("generated policy lost controls: %d addresses, %d CIDRs", len(cfg.ControlAddresses), len(cfg.ControlCIDRs))
			}
		})
	}
}

func TestCIDROnlyControlInventoryFlags(t *testing.T) {
	root := t.TempDir()
	flags := []string{"--control-cidr", "2001:db8::/32", "--control-cidr", "192.0.2.0/24"}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	local, _, err := parseInitArgs(slices.Concat([]string{"--dir", root, "--node-uid", "1000"}, flags))
	if err != nil || len(local.controlAddresses) != 0 || !slices.Equal(local.controlCIDRs, want) {
		t.Fatalf("local CIDR-only inventory = %v %v, err=%v", local.controlAddresses, local.controlCIDRs, err)
	}
	node, _, err := parseClusterNodeBundleArgs(slices.Concat([]string{"--cluster-dir", root, "--node-id", "worker", "--advertise", "127.0.0.1:9443", "--out", filepath.Join(root, "node.tar.gz")}, flags))
	if err != nil || len(node.controlAddrs) != 0 || !slices.Equal(node.controlCIDRs, want) {
		t.Fatalf("node CIDR-only inventory = %v %v, err=%v", node.controlAddrs, node.controlCIDRs, err)
	}
}

var runtimeCPUWeightCases = []struct {
	name                  string
	args                  []string
	weight, startupWeight uint64
}{
	{"default", nil, 100, 1000},
	{"floor", []string{"--cpu-weight", "1"}, 1, 1000},
	{"scaled", []string{"--cpu-weight", "500"}, 500, 5000},
	{"capped", []string{"--cpu-weight", "5000"}, 5000, 10000},
}

func TestInitRuntimeCPUWeightFlags(t *testing.T) {
	for _, tc := range runtimeCPUWeightCases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dir", t.TempDir(), "--node-uid", "1000"}, tc.args...)
			opts, _, err := parseInitArgs(args)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := buildInitNodeResources(opts, filepath.Join(opts.dir, "resources"), filepath.Join(opts.dir, "home"))
			if err != nil {
				t.Fatal(err)
			}
			if p := cfg.RuntimeCPU; p == nil || p.Weight != tc.weight || p.StartupWeight != tc.startupWeight {
				t.Fatalf("runtimeCPU = %+v, want weight %d and startupWeight %d", p, tc.weight, tc.startupWeight)
			}
		})
	}
}

func TestInitRuntimeCPUQuotaFlags(t *testing.T) {
	for _, tc := range []struct {
		name         string
		args         []string
		scale        bool
		base, parent uint64
	}{
		{"default", nil, true, 100000, 800000},
		{"custom period", []string{"--vcpus", "4", "--cpu-period-us", "75000"}, true, 75000, 2400000},
		{"explicit", []string{"--vcpus", "8", "--cpu-quota-us", "125000"}, false, 125000, 1000000},
		{"explicit zero", []string{"--vcpus", "2", "--cpu-quota-us=0"}, false, 200000, 1600000},
		{"saturated parent", []string{"--vcpus", "8", "--cpu-quota-us", "9223372036854775807"}, false, math.MaxInt64, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dir", t.TempDir(), "--node-uid", "1000"}, tc.args...)
			opts, _, err := parseInitArgs(args)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := buildInitNodeResources(opts, filepath.Join(opts.dir, "resources"), filepath.Join(opts.dir, "home"))
			if err != nil {
				t.Fatal(err)
			}
			p := cfg.RuntimeCPU
			encoded, err := json.Marshal(p)
			if err != nil || p == nil || p.QuotaUS != tc.base || p.ScaleByVCPU != tc.scale || bytes.Contains(encoded, []byte(`"scaleByVcpu"`)) != tc.scale {
				t.Fatalf("generated runtimeCPU: %s, %v", encoded, err)
			}
			if quota, period := computeNodeParentCPUMax(p, opts.maxInstances, opts.vcpus); quota != tc.parent || period != p.PeriodUS {
				t.Fatalf("delegated cpu.max = %d %d, want %d %d", quota, period, tc.parent, p.PeriodUS)
			}
		})
	}
}

func TestInitRefusesOverwriteAndUnsafeTargets(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, "existing")

	// First run succeeds.
	var out, diag bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--dir", target}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("first init failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	beforeConfig, err := os.ReadFile(filepath.Join(target, "config", "sandboxd.json"))
	if err != nil {
		t.Fatal(err)
	}
	beforeKey, err := os.ReadFile(filepath.Join(target, "client", "api-key"))
	if err != nil {
		t.Fatal(err)
	}

	// Second run on same dir MUST refuse without modifying any existing file!
	out.Reset()
	diag.Reset()
	if code := Run(context.Background(), []string{"-o", "json", "init", "--dir", target}, bytes.NewReader(nil), &out, &diag); code != 2 {
		t.Fatalf("second init did not refuse with exit 2: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	if !strings.Contains(out.String(), `"target_dir_not_empty"`) {
		t.Fatalf("unexpected error envelope: %s", out.String())
	}
	afterConfig, _ := os.ReadFile(filepath.Join(target, "config", "sandboxd.json"))
	afterKey, _ := os.ReadFile(filepath.Join(target, "client", "api-key"))
	if !bytes.Equal(beforeConfig, afterConfig) || !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("refused init modified existing files")
	}

	// Pre-existing empty directory succeeds cleanly.
	emptyDir := filepath.Join(parent, "empty")
	if err := os.Mkdir(emptyDir, 0700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if code := Run(context.Background(), []string{"init", "--dir", emptyDir}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("init on empty dir failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}

	// Symlink target refused.
	linkDir := filepath.Join(parent, "link")
	if err := os.Symlink(emptyDir, linkDir); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if code := Run(context.Background(), []string{"init", "--dir", linkDir}, bytes.NewReader(nil), &out, &diag); code != 2 {
		t.Fatalf("init accepted symlink target: code=%d", code)
	}

	// Invalid arguments refused without creating target.
	badTarget := filepath.Join(parent, "never-created")
	for _, args := range [][]string{
		{"init", "--dir", "relative/path"},
		{"init", "--dir", badTarget, "--node-uid", "0"},
		{"init", "--dir", badTarget, "--node-uid", "65535"},
		{"init", "--dir", badTarget, "--node-uid", "2000001", "--uid-base", "2000000", "--slots", "64"},
		{"init", "--dir", badTarget, "--listen", "not-a-host-port"},
		{"init", "--dir", badTarget, "--max-instances", "100", "--slots", "10"},
		{"init", "--dir", badTarget, "--port-min", "1023"},
		{"init", "--dir", badTarget, "--port-max", "65536"},
		{"init", "--dir", badTarget, "--port-min", "6001", "--port-max", "6000"},
		{"init", "--dir", badTarget, "--template-id", "../escape"},
		{"init", "--dir", badTarget, "--systemd-stop-timeout", "10"},
		{"init", "--dir", badTarget, "--control-address", "0.0.0.0"},
		{"init", "--dir", badTarget, "--tls-host", "0.0.0.0"},
		{"init", "--dir", badTarget, "--tls-host", "::"},
		{"init", "--dir", badTarget, "--tls-host", "224.0.0.1"},
		{"init", "--dir", badTarget, "--tls-host", "2001:db8::zzzz"},
		{"init", "--dir", badTarget, "--enable-disk-quota", "--disk-pool-gb", "9000000000000"},
		{"init", "--dir", badTarget, "--enable-disk-quota", "--disk-headroom-gb", "9000000000000"},
		{"init", "--dir", badTarget, "--enable-disk-quota", "--disk-inode-pool", "9000000000000000000"},
		{"init", "--dir", badTarget, "--cgroup-root", "/tmp/not-a-cgroup"},
		{"init", "--dir", badTarget, "--cgroup-root", "/sys/fs/cgroup"},
		{"init", "--dir", badTarget, "--cpu-quota-us", "500"},
		{"init", "--dir", badTarget, "--cpu-period-us", "500"},
		{"init", "--dir", badTarget, "--cpu-period-us", "2000000"},
		{"init", "--dir", badTarget, "--cpu-weight", "0"},
		{"init", "--dir", badTarget, "--cpu-weight", "10001"},
		{"-o", "raw", "init", "--dir", badTarget},
	} {
		out.Reset()
		diag.Reset()
		if code := Run(context.Background(), args, bytes.NewReader(nil), &out, &diag); code != 2 {
			t.Fatalf("args %v accepted: code=%d out=%s diag=%s", args, code, out.String(), diag.String())
		}
		if _, err := os.Lstat(badTarget); !os.IsNotExist(err) {
			t.Fatalf("invalid init args %v created target directory", args)
		}
	}

	// Help exits 0 without touching filesystem.
	out.Reset()
	diag.Reset()
	if code := Run(context.Background(), []string{"init", "--help"}, bytes.NewReader(nil), &out, &diag); code != 0 || !strings.Contains(out.String(), "Usage: cellglen init") {
		t.Fatalf("init --help failed: code=%d out=%s", code, out.String())
	}
}
