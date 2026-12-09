package deploymentcheck_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/worker"
)

func localFixture() server.Config {
	return server.Config{
		Listen:                       "127.0.0.1:8443",
		DataDir:                      "/var/lib/cellglen/local/data",
		TemplateID:                   "base",
		ManagementBodyTimeoutSeconds: 10,
		DefaultTimeoutSeconds:        300,
		MaxTimeoutSeconds:            3600,
		MaxInstances:                 8,
		MaxSnapshots:                 32,
		PortMin:                      40000,
		PortMax:                      40199,
		ClusterID:                    "local",
		ControllerIdentity:           "controller",
		APIKeySHA256:                 strings.Repeat("a", 64),
		TLS: &nodeagent.TLSFiles{
			CertFile: "/var/lib/cellglen/local/tls/server.crt",
			KeyFile:  "/var/lib/cellglen/local/tls/server.key",
			CAFile:   "/var/lib/cellglen/local/tls/ca.crt",
		},
		Worker: worker.Config{
			Firecracker:             "/opt/cellglen/firecracker",
			Kernel:                  "/opt/cellglen/vmlinux",
			Helper:                  "/usr/local/bin/vmm-helper",
			Home:                    "/var/lib/cellglen/local/home",
			CPUCount:                1,
			MemoryMB:                512,
			DiskSizeMB:              1024,
			OperationTimeoutSeconds: 60,
			Templates: []worker.TemplateConfig{{
				ID:         "base",
				Dir:        "/var/lib/cellglen/local/templates/base",
				CPUCount:   1,
				MemoryMB:   512,
				DiskSizeMB: 1024,
			}},
		},
		NodeResources: worker.NodeResourceConfig{
			StateDir:               "/var/lib/cellglen/local/resources",
			MemoryPolicy:           worker.Guaranteed,
			MemoryPoolBytes:        4 << 30,
			StartupCPUMilliPerVCPU: 1000,
			StartupMemoryPercent:   100,
		},
	}
}

func runLocalCheck(t *testing.T, cfg server.Config, mutateOpts ...func(*deploymentcheck.Options)) deploymentcheck.Result {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sandboxd.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	opts := deploymentcheck.Options{
		Local:      true,
		Controller: path,
	}
	for _, fn := range mutateOpts {
		fn(&opts)
	}
	return deploymentcheck.Check(opts)
}

func TestLocalSingleHostProfileAccepted(t *testing.T) {
	t.Run("zero postgres multi-template local", func(t *testing.T) {
		res := runLocalCheck(t, localFixture())
		if !res.OK || res.Mode != "deployment" {
			t.Fatalf("valid local profile rejected: %+v", res)
		}
		if !contains(res.Checked, "local_single_host_profile") {
			t.Fatalf("missing local_single_host_profile in checked: %+v", res.Checked)
		}
		if !contains(res.NotChecked, "local_policy_store") {
			t.Fatalf("missing local_policy_store in notChecked: %+v", res.NotChecked)
		}
	})

	t.Run("zero postgres multi-template local with defaultStorageMode none", func(t *testing.T) {
		cfg := localFixture()
		cfg.DefaultStorageMode = "none"
		res := runLocalCheck(t, cfg)
		if !res.OK {
			t.Fatalf("valid local profile with defaultStorageMode none rejected: %+v", res)
		}
	})

	t.Run("local with runtimeCPU enrolled", func(t *testing.T) {
		cfg := localFixture()
		cfg.NodeResources.RuntimeCPU = &worker.RuntimeCPUConfig{
			Root:     "/sys/fs/cgroup/cellglen-workload",
			QuotaUS:  100000,
			PeriodUS: 100000,
			Weight:   100,
		}
		res := runLocalCheck(t, cfg)
		if !res.OK {
			t.Fatalf("local profile with runtimeCPU rejected: %+v", res)
		}
	})

	t.Run("local with R1 disk quota enabled", func(t *testing.T) {
		cfg := localFixture()
		cfg.NodeResources.Disk = &worker.DiskQuotaConfig{
			Root:                  "/var/lib/cellglen/local/home",
			PoolBytes:             20 << 30,
			HeadroomBytes:         4 << 30,
			RecoveryReserveBytes:  2 << 30,
			InodePool:             200000,
			HeadroomInodes:        10000,
			RecoveryReserveInodes: 5000,
			MaxSandboxDiskBytes:   4 << 30,
			MaxSandboxInodes:      65536,
			PerSandboxHostInodes:  32,
			CacheBudgetBytes:      8 << 30,
			CacheBudgetInodes:     20000,
		}
		res := runLocalCheck(t, cfg)
		if !res.OK {
			t.Fatalf("local profile with R1 disk quota rejected: %+v", res)
		}
	})
}

func TestLocalSingleHostProfileRejections(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*server.Config)
	}{
		{"remote nodes configured", func(c *server.Config) {
			c.Nodes = []core.NodeConfig{{ID: "node-a", Address: "https://127.0.0.1:9443", TemplateID: "base", MaxInstances: 4, PortMin: 40000, PortMax: 40099, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024}}
			c.Worker.Templates = nil
			c.Worker.TemplateDir = "/var/lib/cellglen/local/templates/base"
		}},
		{"postgres schema without dsn", func(c *server.Config) {
			c.PostgresSchema = "custom"
		}},
		{"relative postgres dsn", func(c *server.Config) {
			c.PostgresDSNFile = "relative.dsn"
		}},
		{"overlapping home and dataDir", func(c *server.Config) {
			c.Worker.Home = c.DataDir
		}},
		{"overlapping resources and execution dir", func(c *server.Config) {
			c.NodeResources.StateDir = filepath.Join(c.DataDir, "execution")
		}},
		{"overlapping template and home", func(c *server.Config) {
			c.Worker.Templates[0].Dir = c.Worker.Home
		}},
		{"missing worker binary path", func(c *server.Config) {
			c.Worker.Firecracker = ""
		}},
		{"invalid disk quota", func(c *server.Config) {
			c.NodeResources.Disk = &worker.DiskQuotaConfig{Root: "/"}
		}},
		{"invalid runtimeCPU", func(c *server.Config) {
			c.NodeResources.RuntimeCPU = &worker.RuntimeCPUConfig{Root: "relative", QuotaUS: 100, PeriodUS: 100000, Weight: 100}
		}},
		{"placeholder key digest", func(c *server.Config) {
			c.APIKeySHA256 = "REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES"
		}},
		{"invalid defaultStorageMode", func(c *server.Config) {
			c.DefaultStorageMode = "invalid"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := localFixture()
			tc.mutate(&cfg)
			res := runLocalCheck(t, cfg)
			if res.OK || len(res.Problems) == 0 {
				t.Fatalf("invalid local config accepted (%s): %+v", tc.name, res)
			}
		})
	}

	t.Run("local combined with node option rejected", func(t *testing.T) {
		res := runLocalCheck(t, localFixture(), func(opts *deploymentcheck.Options) {
			opts.Nodes = []string{opts.Controller}
		})
		if res.OK || len(res.Problems) != 1 || res.Problems[0].Code != "invalid_inputs" {
			t.Fatalf("accepted Local with Nodes: %+v", res)
		}
	})

	t.Run("local combined with gateway option rejected", func(t *testing.T) {
		res := runLocalCheck(t, localFixture(), func(opts *deploymentcheck.Options) {
			opts.Gateway = opts.Controller
		})
		if res.OK || len(res.Problems) != 1 || res.Problems[0].Code != "invalid_inputs" {
			t.Fatalf("accepted Local with Gateway: %+v", res)
		}
	})
}
