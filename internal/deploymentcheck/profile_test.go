package deploymentcheck_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type deploymentFixture struct {
	controller server.Config
	nodes      []nodeagent.Config
	gateway    *datagateway.Config
}

func fixture(t *testing.T) deploymentFixture {
	t.Helper()
	var f deploymentFixture
	read := func(name string, target any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", name+".example.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatal(err)
		}
	}
	read("controller", &f.controller)
	f.nodes = make([]nodeagent.Config, 1)
	read("node", &f.nodes[0])
	f.gateway = new(datagateway.Config)
	read("gateway", f.gateway)
	f.controller.ClusterID = "check-cluster"
	f.controller.ManagementBodyTimeoutSeconds = 2
	f.controller.APIKeySHA256 = strings.Repeat("a", 64)
	f.controller.Worker.Firecracker = "/opt/cellglen/firecracker"
	f.controller.Worker.Kernel = "/opt/cellglen/vmlinux"
	f.controller.Worker.Helper = "/opt/cellglen/vmm-helper"
	f.controller.Worker.Home = "/tmp/dc-runtime"
	f.controller.Worker.TemplateDir = "/opt/cellglen/template"
	f.controller.Nodes[0].Address = "https://127.0.0.1:9443"
	f.nodes[0].ClusterID = f.controller.ClusterID
	f.nodes[0].ManagementBodyTimeoutSeconds = 2
	f.nodes[0].Worker = f.controller.Worker
	f.nodes[0].ControlPlaneURL = "https://127.0.0.1:8443"
	f.gateway.ClusterID = f.controller.ClusterID
	f.gateway.Nodes[0].URL = f.controller.Nodes[0].Address
	f.gateway.Nodes[0].Incarnation = "saved-incarnation-not-verified"
	return f
}

func fixtureOptions(t *testing.T, f deploymentFixture) deploymentcheck.Options {
	t.Helper()
	root := t.TempDir()
	write := func(name string, value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	opts := deploymentcheck.Options{
		Controller: write("controller.json", f.controller),
	}
	for i, node := range f.nodes {
		opts.Nodes = append(opts.Nodes, write("node-"+string(rune('a'+i))+".json", node))
	}
	if f.gateway != nil {
		opts.Gateway = write("gateway.json", f.gateway)
	}
	return opts
}

func checkFixture(t *testing.T, f deploymentFixture) deploymentcheck.Result {
	t.Helper()
	return deploymentcheck.Check(fixtureOptions(t, f))
}

func TestCoordinatedDeploymentProfiles(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*deploymentFixture)
	}{
		{"optional gateway absent", func(f *deploymentFixture) { f.gateway = nil }},
		{"effective node defaults", func(f *deploymentFixture) {
			f.nodes[0].MaxInstances, f.nodes[0].MaxSnapshots, f.nodes[0].HeartbeatIntervalSeconds = 0, 0, 0
			f.nodes[0].NodeResources.MemoryPolicy = ""
		}},
		{"canonical origin equivalence", func(f *deploymentFixture) {
			f.controller.Nodes[0].Address = "https://NODE.internal"
			f.nodes[0].Listen = "0.0.0.0:443"
			f.gateway.Nodes[0].URL = "https://node.internal:443/"
		}},
		{"complete multiple node directory", func(f *deploymentFixture) {
			n := f.nodes[0]
			n.ID = "node-b"
			f.nodes = append(f.nodes, n)
			entry := f.controller.Nodes[0]
			entry.ID, entry.Address = n.ID, "https://127.0.0.2:9443"
			f.controller.Nodes = append(f.controller.Nodes, entry)
			g := f.gateway.Nodes[0]
			g.ID, g.Identity, g.URL = n.ID, n.ID, entry.Address
			f.gateway.Nodes = append(f.gateway.Nodes, g)
		}},
		{"declared port set default capacity", func(f *deploymentFixture) {
			f.nodes[0].HTTPPorts = []int{9090, 8080}
			f.nodes[0].PortMax = f.nodes[0].PortMin + 2
			f.nodes[0].MaxInstances = 0
			f.controller.Nodes[0].PortMax = f.nodes[0].PortMax
		}},
		{"defaultStorageMode none with zero bindings", func(f *deploymentFixture) {
			f.controller.StorageBindings = nil
			f.controller.DefaultStorageBindingID = ""
			f.controller.DefaultStorageMode = "none"
			f.nodes[0].StorageBindings = nil
		}},
		{"checkpointStore explicit allowInsecureHttp without CAFile", func(f *deploymentFixture) {
			cfg := &checkpointstore.Config{
				Endpoint:          "http://127.0.0.1:19000",
				Bucket:            "checkpoints",
				Region:            "us-east-1",
				CredentialsFile:   "/etc/cellglen/minio.json",
				MaxArchiveBytes:   1 << 30,
				AllowInsecureHTTP: true,
			}
			f.controller.CheckpointStore = cfg
			f.nodes[0].CheckpointStore = cfg
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := fixture(t)
			test.change(&f)
			result := checkFixture(t, f)
			if !result.OK || result.Mode != "deployment" {
				t.Fatalf("coordinated profile rejected: %+v", result)
			}
			if !contains(result.NotChecked, "saved_owner_incarnation") {
				t.Fatal("syntactically valid incarnation was presented as saved-owner proof")
			}
		})
	}
}

func TestDeploymentCheckRejectsInvalidOCIRegistryConfig(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*templatebuild.Config)
	}{
		{"ambiguous placement", func(c *templatebuild.Config) { c.Firecracker.OCI = &templatebuild.OCIRegistryConfig{} }},
		{"relative CA file", func(c *templatebuild.Config) { c.OCI.CAFile = "ca.pem" }},
		{"noncanonical credentials file", func(c *templatebuild.Config) { c.OCI.CredentialsFile = "/operator/../credentials.json" }},
		{"unmasked registry network", func(c *templatebuild.Config) { c.OCI.AllowedCIDRs = []string{"198.51.100.1/24"} }},
		{"negative registry limit", func(c *templatebuild.Config) { c.OCI.MaxFiles = -1 }},
		{"legacy source required", func(c *templatebuild.Config) { c.Firecracker.ContainerRuntime = "docker" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := fixture(t)
			f.controller.TemplateBuild = &templatebuild.Config{
				Enabled: true, Backend: "firecracker", WorkDir: "/operator/template-builds",
				Store: templatebuild.StoreConfig{LocalDir: "/operator/templates"},
				Firecracker: &templatebuild.FirecrackerBuildConfig{
					Helper: "/opt/cellglen/vmm-helper", Envd: "/opt/cellglen/cellglen-envd", ContainerRuntime: "oci",
				},
				OCI: &templatebuild.OCIRegistryConfig{},
			}
			test.change(f.controller.TemplateBuild)
			result := checkFixture(t, f)
			want := deploymentcheck.Problem{Role: "controller", Code: "invalid_fields"}
			if result.OK || len(result.Problems) != 1 || result.Problems[0] != want {
				t.Fatalf("invalid OCI configuration not rejected: %+v", result)
			}
		})
	}
}

func TestCoordinatedDeploymentRejectsMismatches(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*deploymentFixture)
	}{
		{"cluster", func(f *deploymentFixture) { f.nodes[0].ClusterID = "foreign" }},
		{"controller role", func(f *deploymentFixture) { f.nodes[0].ControllerIdentity = "foreign" }},
		{"gateway role", func(f *deploymentFixture) { f.gateway.GatewayIdentity = f.nodes[0].ID }},
		{"gateway allowlist", func(f *deploymentFixture) { f.nodes[0].DataGatewayIdentities = nil }},
		{"duplicate gateway allowlist role", func(f *deploymentFixture) { f.nodes[0].DataGatewayIdentities = []string{"relay", "relay"} }},
		{"node directory missing", func(f *deploymentFixture) { f.controller.Nodes = nil }},
		{"duplicate supplied node", func(f *deploymentFixture) { f.nodes = append(f.nodes, f.nodes[0]) }},
		{"duplicate controller node", func(f *deploymentFixture) { f.controller.Nodes = append(f.controller.Nodes, f.controller.Nodes[0]) }},
		{"gateway origin", func(f *deploymentFixture) { f.gateway.Nodes[0].URL = "https://127.0.0.3:9443" }},
		{"controller origin", func(f *deploymentFixture) { f.nodes[0].ControlPlaneURL = "https://127.0.0.1:8445" }},
		{"node listener", func(f *deploymentFixture) { f.nodes[0].Listen = "127.0.0.1:9444" }},
		{"named listener port", func(f *deploymentFixture) { f.nodes[0].Listen = "127.0.0.1:https" }},
		{"bare query origin", func(f *deploymentFixture) { f.nodes[0].ControlPlaneURL += "?" }},
		{"origin credentials", func(f *deploymentFixture) { f.controller.Nodes[0].Address = "https://secret:password@127.0.0.1:9443" }},
		{"template", func(f *deploymentFixture) { f.nodes[0].TemplateID = "other-template" }},
		{"cpu", func(f *deploymentFixture) { f.nodes[0].Worker.CPUCount = 2 }},
		{"memory", func(f *deploymentFixture) { f.nodes[0].Worker.MemoryMB = 256 }},
		{"disk", func(f *deploymentFixture) { f.nodes[0].Worker.DiskSizeMB = 2048 }},
		{"worker timeout", func(f *deploymentFixture) { f.nodes[0].Worker.OperationTimeoutSeconds++ }},
		{"port inventory", func(f *deploymentFixture) { f.nodes[0].PortMax++ }},
		{"complete set exceeds ports", func(f *deploymentFixture) {
			f.nodes[0].MaxInstances = 0
			f.nodes[0].HTTPPorts = []int{8080}
		}},
		{"duplicate application port", func(f *deploymentFixture) { f.nodes[0].HTTPPorts = []int{8080, 8080} }},
		{"envd application port", func(f *deploymentFixture) { f.nodes[0].HTTPPorts = []int{49983} }},
		{"negative memory pool", func(f *deploymentFixture) { f.nodes[0].NodeResources.MemoryPoolBytes = -1 }},
		{"resource policy", func(f *deploymentFixture) { f.nodes[0].NodeResources.MemoryPolicy = "invented" }},
		{"resource path aliases journal", func(f *deploymentFixture) { f.nodes[0].NodeResources.StateDir = f.nodes[0].StateDir }},
		{"unknown default binding", func(f *deploymentFixture) { f.controller.DefaultStorageBindingID = "absent" }},
		{"invalid defaultStorageMode", func(f *deploymentFixture) { f.controller.DefaultStorageMode = "binding" }},
		{"conflicting defaultStorageMode and default binding", func(f *deploymentFixture) {
			f.controller.StorageBindings = []core.StorageBinding{{
				ID: "dataset-a",
				Storage: core.Storage{
					Endpoint:        "https://storage.internal",
					Bucket:          "bucket",
					Region:          "us-east-1",
					Addresses:       []string{"127.0.0.1"},
					CredentialsFile: "/etc/cellglen/creds.json",
					CAFile:          "/etc/cellglen/ca.pem",
					ReadinessSHA256: strings.Repeat("a", 64),
				},
			}}
			f.nodes[0].StorageBindings = f.controller.StorageBindings
			f.controller.DefaultStorageBindingID = "dataset-a"
			f.controller.DefaultStorageMode = "none"
		}},
		{"invalid optional binding", func(f *deploymentFixture) { f.controller.StorageBindings = []core.StorageBinding{{ID: "dataset"}} }},
		{"invalid checkpoint store", func(f *deploymentFixture) {
			f.nodes[0].CheckpointStore = &checkpointstore.Config{Endpoint: "http://127.0.0.1:19000"}
		}},
		{"checkpoint store http rejected by default even with valid fields", func(f *deploymentFixture) {
			f.nodes[0].CheckpointStore = &checkpointstore.Config{
				Endpoint:        "http://127.0.0.1:19000",
				Bucket:          "checkpoints",
				Region:          "us-east-1",
				CredentialsFile: "/etc/cellglen/minio.json",
				MaxArchiveBytes: 1 << 30,
			}
		}},
		{"checkpoint store allowInsecureHttp forbids CAFile", func(f *deploymentFixture) {
			f.nodes[0].CheckpointStore = &checkpointstore.Config{
				Endpoint:          "http://127.0.0.1:19000",
				Bucket:            "checkpoints",
				Region:            "us-east-1",
				CredentialsFile:   "/etc/cellglen/minio.json",
				CAFile:            "/etc/ssl/certs/ca.pem",
				MaxArchiveBytes:   1 << 30,
				AllowInsecureHTTP: true,
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := fixture(t)
			test.change(&f)
			result := checkFixture(t, f)
			if result.OK || len(result.Problems) == 0 {
				t.Fatalf("mismatch was accepted: %+v", result)
			}
		})
	}
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
