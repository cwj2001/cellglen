package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/buildinfo"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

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
