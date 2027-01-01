package deploymentcheck_test

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/cli"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/testuserns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"gopkg.in/yaml.v3"
)

func helmTemplate(t *testing.T, profile string, extra ...string) ([]byte, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("Helm 3 not installed")
	}
	args := []string{"template", "cellglen", "../../deploy/helm/cellglen", "--kube-version", "1.29.0"}
	if profile != "default" {
		args = append(args, "-f", filepath.Join("testdata", "helm", profile+".yaml"))
	}
	return exec.CommandContext(t.Context(), helm, append(args, extra...)...).CombinedOutput()
}

// Use the same private-file loaders and field checks as the serving roles. In
// particular, decoding to map[string]any wouldn't catch a misplaced nested key.
func helmConfigs(t *testing.T, profile string, extra ...string) map[string]string {
	t.Helper()
	out, err := helmTemplate(t, profile, extra...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	files := map[string]string{}
	dir := t.TempDir()
	for {
		var doc struct {
			Kind string
			Data map[string]string
		}
		if err := dec.Decode(&doc); err == io.EOF {
			return files
		} else if err != nil {
			t.Fatal(err)
		}
		if doc.Kind != "ConfigMap" {
			continue
		}
		for key, raw := range doc.Data {
			if !slices.Contains([]string{"controller.json", "node.json", "gateway.json", "vmm-helper.json"}, key) || files[key] != "" {
				t.Fatalf("unexpected or duplicate config %q", key)
			}
			files[key] = filepath.Join(dir, key)
			if err := os.WriteFile(files[key], []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestHelmProfiles(t *testing.T) {
	for _, profile := range []string{"default", "ha-pg-registry", "sidecar", "host-systemd", "volumes-sharedfs", "servicemonitor"} {
		t.Run(profile, func(t *testing.T) {
			files := helmConfigs(t, profile)
			c, err := server.Load(files["controller.json"])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := server.NormalizeConfigFields(c); err != nil {
				t.Fatalf("controller startup: %v", err)
			}
			n, err := nodeagent.Load(files["node.json"])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := nodeagent.NormalizeConfigFields(n, false); err != nil {
				t.Fatalf("node startup: %v", err)
			}
			if err := worker.ValidateConfigFields(n.Worker); err != nil {
				t.Fatal(err)
			}
			if _, err := worker.NormalizeResourceConfigFields(n.NodeResources); err != nil {
				t.Fatal(err)
			}
			for _, store := range []*checkpointstore.Config{c.CheckpointStore, n.CheckpointStore} {
				if store != nil {
					if err := checkpointstore.ValidateConfigFields(*store); err != nil {
						t.Fatal(err)
					}
				}
			}
			var g datagateway.Config
			if path := files["gateway.json"]; path != "" {
				g, err = datagateway.Load(path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := datagateway.NormalizeConfigFields(g); err != nil {
					t.Fatalf("gateway startup: %v", err)
				}
			}
			// Registry-only profiles have no static inventory to coordinate.
			if profile != "ha-pg-registry" {
				check := deploymentcheck.Check(deploymentcheck.Options{
					Controller: files["controller.json"], Nodes: []string{files["node.json"]},
					Gateway: files["gateway.json"], AllowExamplePlaceholders: true,
				})
				if !check.OK {
					t.Fatalf("coordinated configuration: %+v", check.Problems)
				}
			}
			switch profile {
			case "default":
				if n.StandbyPool != nil {
					t.Fatal("default chart renders a standby pool")
				}
				if n.PhaseTrace != nil {
					t.Fatal("default node phase tracing overrides authenticated request opt-in")
				}
				if n.Worker.MemBackend != "auto" || n.NodeResources.MemoryPoolBytes != 0 || c.PostgresDSNFile == "" {
					t.Fatal("default worker sizing, memory backend or controller storage changed")
				}
			case "ha-pg-registry":
				if len(c.Nodes)+len(g.Nodes) != 0 || c.NodeRegistry == nil || !c.NodeRegistry.Enabled || c.NodeRegistry.PollIntervalSeconds != 7 ||
					g.NodeRegistry == nil || !g.NodeRegistry.Enabled || g.NodeRegistry.PollIntervalSeconds != 9 || g.PostgresSchema != "fleet" || g.PostgresDSNFile == "" {
					t.Fatal("registry-only routing lost its PG or polling configuration")
				}
				if !c.PlacementP2C || !c.PhaseTrace || c.MaxAsyncQueued != 100 || c.MaxConcurrentCreates != 24 || c.ManagementBodyTimeoutSeconds != 45 ||
					c.WriteGuard == nil || c.BurstPressure == nil || c.EventSink == nil || c.NodeFailover == nil || c.NodeFailover.MaxConcurrentRelocations != 2 ||
					c.TemplateBuild == nil || c.TemplateBuild.Store.S3 == nil || n.TemplateStore == nil || n.TemplateStore.S3 == nil ||
					c.TemplateBuild.Store.S3.Bucket != n.TemplateStore.S3.Bucket || c.CheckpointStore == nil || c.CheckpointStore.ParallelZstdWorkers != 4 {
					t.Fatal("HA admission, failover, build or store settings lost")
				}
				if c.TCPTLSListen != "0.0.0.0:9444" || g.TCPTLSListen != c.TCPTLSListen || c.TCPDomain != "tcp.example.test" || g.TCPDomain != c.TCPDomain ||
					c.TCPTLS == nil || g.TCPTLS == nil || g.MaxConcurrentTCPTunnels != 32 || c.MaxConcurrentTCPTunnels != 64 ||
					!slices.Equal(c.AllowedWebSocketOrigins, []string{"https://ui.example.test"}) || !slices.Equal(g.AllowedWebSocketOrigins, c.AllowedWebSocketOrigins) {
					t.Fatal("public routes and TLS SNI listener are not coordinated")
				}
			case "sidecar":
				raw, err := os.ReadFile(files["vmm-helper.json"])
				if err != nil {
					t.Fatal(err)
				}
				jail, err := firecracker.DecodeJailConfig(raw)
				if err != nil {
					t.Fatal(err)
				}
				cpu, diskIO := n.NodeResources.RuntimeCPU, n.NodeResources.DiskIO
				if cpu == nil || !cpu.ScaleByVCPU || diskIO == nil || diskIO.WriteIOPS != 250 || n.Worker.MemBackend != "uffd" ||
					jail.CgroupRoot != cpu.Root || jail.NodeUID != 12001 || jail.Home != n.Worker.Home || jail.Firecracker != n.Worker.Firecracker ||
					jail.Kernel != n.Worker.Kernel || len(jail.ControlCIDRs) != 2 || len(jail.ControlAddresses) != 0 {
					t.Fatal("worker and helper policy disagree")
				}
			case "host-systemd":
				if n.Worker.MemBackend != "file" || n.TLS.KeyFile != "/mnt/node-tls/tls.key" || files["vmm-helper.json"] != "" {
					t.Fatal("host credential or helper authority was overridden")
				}
			case "volumes-sharedfs":
				if c.Volumes == nil || !c.Volumes.Enabled || c.Volumes.Backend != "object" || n.Volumes == nil || n.Volumes.PostgresDSNFile != "" ||
					n.Volumes.CatalogMode != nodeagent.VolumeCatalogController ||
					n.Volumes.MaxTotalBytes != 0 || n.Worker.SharedFS == nil || !n.Worker.SharedFS.Enabled || len(n.Worker.SharedFS.Exports) != 2 ||
					!n.Worker.SharedFS.Exports[0].ReadOnly || n.Worker.SharedFS.Exports[1].ReadOnly || len(c.NodeTaints[n.ID]) != 1 {
					t.Fatal("volume catalog, export permissions or taints lost")
				}
				gc := c.CheckpointGC
				if gc == nil || !gc.Enabled || gc.Interval != 15*time.Minute || gc.GracePeriod != 48*time.Hour ||
					gc.LeaseDuration != 6*time.Minute || gc.Concurrency != 8 {
					t.Fatalf("scheduled GC configuration did not reach controller: %+v", gc)
				}
				if n.MaxAsyncQueued != 96 || n.MaxConcurrentGuestRequests != 48 || n.SharedChunkCacheBytes != 128<<20 || !n.EnableRangeUFFDRestore ||
					n.AutoPauseRetentionSeconds != 900 || n.PSI == nil || !n.PSI.Enabled || n.TieredDemotion == nil || n.BalloonReclaim == nil ||
					n.Worker.Balloon == nil || n.Conditions == nil || n.EventSink == nil || n.EventSink.QueueSize != 512 || g.SandboxDomain != "apps.example.test" ||
					!slices.Equal(n.PublicAppPorts, []int{8080}) || !slices.Equal(c.PublicAppPorts, n.PublicAppPorts) || !slices.Equal(g.PublicAppPorts, n.PublicAppPorts) {
					t.Fatal("worker pressure, queue, event or public port policy lost")
				}
			case "servicemonitor":
				if g.MetricsTokenFile == "" || c.NodeFailover == nil {
					t.Fatal("configured scrape endpoints would not be registered")
				}
			}
		})
	}
}

func TestHelmOCIRegistryConfig(t *testing.T) {
	for _, placement := range []string{"controller.templateBuild", "controller.templateBuild.firecracker"} {
		t.Run(placement, func(t *testing.T) {
			oci := placement + ".oci."
			files := helmConfigs(t, "default",
				"--set", "controller.persistence.enabled=true,controller.templateBuild.enabled=true,controller.templateBuild.store.localDir=/srv/templates,controller.templateBuild.firecracker.containerRuntime=oci",
				"--set-string", "controller.templateBuild.firecracker.source=,"+oci+"caFile.existingSecret=registry-ca,"+oci+"caFile.key=roots.pem,"+oci+"credentialsFile.existingSecret=registry-custody,"+oci+"credentialsFile.key=login.json",
			)
			cfg, err := server.Load(files["controller.json"])
			if err != nil {
				t.Fatal(err)
			}
			build := cfg.TemplateBuild
			if build == nil || build.Firecracker == nil || build.Firecracker.ContainerRuntime != "oci" || build.Firecracker.Source != "" {
				t.Fatalf("OCI build runtime or source did not reach the controller: %+v", build)
			}
			policy := build.OCI
			if placement == "controller.templateBuild.firecracker" {
				if policy != nil {
					t.Fatal("nested OCI policy also rendered at the top level")
				}
				policy = build.Firecracker.OCI
			} else if build.Firecracker.OCI != nil {
				t.Fatal("top-level OCI policy also rendered at the nested level")
			}
			if policy == nil || policy.CAFile != "/run/cellglen-runtime/private/oci-registry-ca.pem" ||
				policy.CredentialsFile != "/run/cellglen-runtime/private/oci-registry-credentials.json" {
				t.Fatalf("Helm Secret references did not become private file paths: %+v", policy)
			}

			result := deploymentcheck.Check(deploymentcheck.Options{
				Controller: files["controller.json"], Nodes: []string{files["node.json"]}, AllowExamplePlaceholders: true,
			})
			if !result.OK {
				t.Fatalf("rendered OCI configuration rejected before Secrets are materialized: %+v", result.Problems)
			}
		})
	}
}

func TestHelmNodePolicyOverrides(t *testing.T) {
	files := helmConfigs(t, "default",
		"--set", "nodeAgent.config.phaseTrace=false,nodeAgent.vmmHelper.mode=sidecar",
		"--set-json", `nodeAgent.vmmHelper.controlAddresses=["127.0.0.1","198.51.100.19"]`,
		"--set-json", `nodeAgent.vmmHelper.egress={
			"version":1, "mode":"allowlist", "ipv6":{"enabled":true},
			"rules":[
				{"cidr":"198.51.100.0/24","protocol":"tcp","ports":[[443,443]]},
				{"cidr":"2001:db8::/32","protocol":"tcp","ports":[[443,443]]}
			]
		}`,
		"--set-json", `nodeAgent.vmmHelper.networkIPv6={"guestPrefix":"2001:db8:100::/48","uplinkPrefix":"2001:db8:200::/112"}`,
		"--set-json", `nodeAgent.vmmHelper.egressAudit={"group":61,"deniedEventsPerSecond":75}`,
	)
	node, err := nodeagent.Load(files["node.json"])
	if err != nil {
		t.Fatal(err)
	}
	if node.PhaseTrace == nil || *node.PhaseTrace {
		t.Fatal("explicit false must disable node phase tracing, not inherit request opt-in")
	}

	raw, err := os.ReadFile(files["vmm-helper.json"])
	if err != nil {
		t.Fatal(err)
	}
	jail, err := firecracker.DecodeJailConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	topology, err := jail.NetworkTopology(1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if topology.LogGroup != 61 || topology.DenyEventsPerSecond != 75 {
		t.Fatal("runtime topology ignored the configured audit group or budget")
	}
	if !netip.MustParsePrefix("2001:db8:100::/48").Contains(topology.Guest6) ||
		!netip.MustParsePrefix("2001:db8:200::/112").Contains(topology.UplinkHost6) {
		t.Fatal("runtime topology did not derive IPv6 interfaces from the configured prefixes")
	}
	policy, err := egress.Resolve(jail.BoundCeiling(topology), egress.Request{
		Native: &egress.Selection{Mode: egress.Allow},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		address netip.Addr
		port    uint16
		allowed bool
	}{
		{netip.MustParseAddr("198.51.100.18"), 443, true},
		{netip.MustParseAddr("198.51.100.18"), 8443, false},
		{netip.MustParseAddr("198.51.100.19"), 443, false}, // protected control-plane address
		{netip.MustParseAddr("203.0.113.18"), 443, false},  // outside the ceiling
		{netip.MustParseAddr("2001:db8:300::20"), 443, true},
		{topology.Guest6, 443, false}, // reserved slot range, even inside the permitted CIDR
		{topology.UplinkHost6, 443, false},
	} {
		if got := egress.EffectiveAllowsIP(policy.Effective, tc.address, egress.TCP, tc.port); got != tc.allowed {
			t.Errorf("egress to %s: TCP port %d allowed = %t, want %t", tc.address, tc.port, got, tc.allowed)
		}
	}
}

func TestHelmStandbyPoolConfig(t *testing.T) {
	const pool = `"maxTotalStandbys":3,"maxMemoryBytes":8589934592,"idleTTLSeconds":30,"templates":[{"templateId":"base.v1","targetCount":2},{"templateId":"base","targetCount":1}]`
	for _, tc := range []struct {
		name, enabled string
		want          bool
	}{
		{"disabled", "false", false},
		{"enabled", "true", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := helmConfigs(t, "default", "--set-json", `nodeAgent.config.standbyPool={"enabled":`+tc.enabled+`,`+pool+`}`)
			cfg, err := nodeagent.Load(files["node.json"])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := nodeagent.NormalizeConfigFields(cfg, false); err != nil {
				t.Fatal(err)
			}
			got := cfg.StandbyPool
			if !tc.want {
				if got != nil {
					t.Fatalf("disabled pool was rendered: %+v", got)
				}
				return
			}
			wantTemplates := []nodeagent.StandbyTemplateConfig{
				{TemplateID: "base.v1", TargetCount: 2}, {TemplateID: "base", TargetCount: 1},
			}
			if got == nil || !got.Enabled || got.MaxTotalStandbys != 3 || got.MaxMemoryBytes != 8589934592 ||
				got.IdleTTLSeconds != 30 || !slices.Equal(got.Templates, wantTemplates) {
				t.Fatalf("rendered wrong standby pool: %+v", got)
			}
		})
	}
}

func TestHelmHostSurvivalLimits(t *testing.T) {
	// Default sidecar profile omits optional host-survival fields so runtime defaults apply.
	defFiles := helmConfigs(t, "sidecar")
	defNode, err := nodeagent.Load(defFiles["node.json"])
	if err != nil {
		t.Fatal(err)
	}
	defNorm, err := nodeagent.NormalizeConfigFields(defNode, false)
	if err != nil {
		t.Fatalf("default sidecar normalize: %v", err)
	}
	if defNode.UnexpectedExitSweepSeconds != 0 || defNorm.UnexpectedExitSweepSeconds != 5 {
		t.Fatalf("default unexpectedExitSweepSeconds: raw=%d normalized=%d", defNode.UnexpectedExitSweepSeconds, defNorm.UnexpectedExitSweepSeconds)
	}
	if defNode.NodeResources.RuntimeCPU == nil || defNode.NodeResources.RuntimeCPU.StartupWeight != 0 {
		t.Fatalf("default runtimeCPU.startupWeight should be omitted: %+v", defNode.NodeResources.RuntimeCPU)
	}
	defJailRaw, err := os.ReadFile(defFiles["vmm-helper.json"])
	if err != nil {
		t.Fatal(err)
	}
	defJail, err := firecracker.DecodeJailConfig(defJailRaw)
	if err != nil {
		t.Fatal(err)
	}
	if defJail.VMMOOMScoreAdj != nil || defJail.EffectiveVMMOOMScoreAdj() != 500 ||
		defJail.NetworkRateLimit != nil || defJail.NetworkConnLimit != nil || defJail.DriveRateLimit != nil {
		t.Fatalf("default helper policy unexpectedly populated host-survival limits: %+v", defJail)
	}

	// Explicit overrides decode cleanly through Go node-agent, worker, and vmm-helper loaders.
	files := helmConfigs(t, "sidecar",
		"--set", "nodeAgent.vmmHelper.vmmOOMScoreAdj=0,nodeAgent.nodeResources.runtimeCPU.startupWeight=400,nodeAgent.config.unexpectedExitSweepSeconds=-1",
		"--set-json", `nodeAgent.vmmHelper.networkRateLimit={"rx":{"bytesPerSec":104857600,"burstBytes":1048576},"tx":{"bytesPerSec":52428800,"opsPerSec":5000,"opsBurst":500}}`,
		"--set-json", `nodeAgent.vmmHelper.networkConnLimit={"maxConcurrentConns":512,"newConnsPerSecond":100,"newConnsBurst":200}`,
		"--set-json", `nodeAgent.vmmHelper.driveRateLimit={"bytesPerSec":52428800,"opsPerSec":2000}`,
	)
	node, err := nodeagent.Load(files["node.json"])
	if err != nil {
		t.Fatal(err)
	}
	normNode, err := nodeagent.NormalizeConfigFields(node, false)
	if err != nil {
		t.Fatalf("node normalize: %v", err)
	}
	if normNode.UnexpectedExitSweepSeconds != -1 {
		t.Fatalf("unexpectedExitSweepSeconds = %d, want -1", normNode.UnexpectedExitSweepSeconds)
	}
	normRes, err := worker.NormalizeResourceConfigFields(node.NodeResources)
	if err != nil {
		t.Fatalf("resource normalize: %v", err)
	}
	if normRes.RuntimeCPU == nil || normRes.RuntimeCPU.StartupWeight != 400 {
		t.Fatalf("runtimeCPU.startupWeight = %+v, want 400", normRes.RuntimeCPU)
	}
	jailRaw, err := os.ReadFile(files["vmm-helper.json"])
	if err != nil {
		t.Fatal(err)
	}
	jail, err := firecracker.DecodeJailConfig(jailRaw)
	if err != nil {
		t.Fatalf("helper DecodeJailConfig: %v", err)
	}
	if jail.VMMOOMScoreAdj == nil || *jail.VMMOOMScoreAdj != 0 || jail.EffectiveVMMOOMScoreAdj() != 0 {
		t.Fatalf("explicit vmmOOMScoreAdj=0 not preserved: %+v", jail.VMMOOMScoreAdj)
	}
	if jail.NetworkRateLimit == nil || jail.NetworkRateLimit.RX == nil || jail.NetworkRateLimit.RX.BytesPerSec != 104857600 ||
		jail.NetworkRateLimit.RX.BurstBytes != 1048576 || jail.NetworkRateLimit.TX == nil || jail.NetworkRateLimit.TX.BytesPerSec != 52428800 ||
		jail.NetworkRateLimit.TX.OpsPerSec != 5000 || jail.NetworkRateLimit.TX.OpsBurst != 500 {
		t.Fatalf("networkRateLimit mismatch: %+v", jail.NetworkRateLimit)
	}
	if jail.NetworkConnLimit == nil || jail.NetworkConnLimit.MaxConcurrentConns != 512 ||
		jail.NetworkConnLimit.NewConnsPerSecond != 100 || jail.NetworkConnLimit.NewConnsBurst != 200 {
		t.Fatalf("networkConnLimit mismatch: %+v", jail.NetworkConnLimit)
	}
	if jail.DriveRateLimit == nil || jail.DriveRateLimit.BytesPerSec != 52428800 || jail.DriveRateLimit.OpsPerSec != 2000 {
		t.Fatalf("driveRateLimit mismatch: %+v", jail.DriveRateLimit)
	}
	check := deploymentcheck.Check(deploymentcheck.Options{
		Controller: files["controller.json"], Nodes: []string{files["node.json"]},
		Gateway: files["gateway.json"], AllowExamplePlaceholders: true,
	})
	if !check.OK {
		t.Fatalf("rendered host-survival configuration failed deploymentcheck: %+v", check.Problems)
	}
	if out, err := helmTemplate(t, "sidecar", "--set", "nodeAgent.nodeResources.runtimeCPU.startupWeight=50"); err == nil || !bytes.Contains(out, []byte("startupWeight")) {
		t.Fatalf("expected Helm rejection for startupWeight < weight, got %v: %.300s", err, out)
	}
}

func TestHelmSidecarLivenessProbe(t *testing.T) {
	type probe struct {
		Exec             struct{ Command []string }
		PeriodSeconds    int `yaml:"periodSeconds"`
		TimeoutSeconds   int `yaml:"timeoutSeconds"`
		FailureThreshold int `yaml:"failureThreshold"`
	}
	type initContainer struct {
		Name          string
		StartupProbe  *probe `yaml:"startupProbe"`
		LivenessProbe *probe `yaml:"livenessProbe"`
	}
	const helperPath = "/opt/cellglen/vmm-helper"
	const socketPath = "/run/cellglen/vmm-helper.sock"
	const liveness = "nodeAgent.vmmHelper.sidecar.livenessProbe"
	for _, tc := range []struct {
		name, profile  string
		set            []string
		helper, socket string
		livenessTiming [3]int
	}{
		{name: "default", profile: "sidecar", helper: helperPath, socket: socketPath, livenessTiming: [3]int{10, 2, 3}},
		// Helm removes defaults overridden with null, reproducing the missing
		// keys seen when reusing values from a chart without probe defaults.
		{
			name: "omitted", profile: "sidecar", helper: helperPath, socket: socketPath,
			set: []string{"--set", liveness + "=null"}, livenessTiming: [3]int{10, 2, 3},
		},
		{
			name: "partial", profile: "sidecar", helper: helperPath, socket: socketPath,
			set: []string{"--set", liveness + ".enabled=null," + liveness + ".periodSeconds=7," +
				liveness + ".timeoutSeconds=null," + liveness + ".failureThreshold=null"},
			livenessTiming: [3]int{7, 2, 3},
		},
		{
			name: "overrides", profile: "sidecar",
			set: []string{
				"--set", "nodeAgent.worker.helper=/opt/cellglen/custom-helper,nodeAgent.vmmHelper.socketPath=/run/custom-helper/helper.sock",
				"--set", liveness + ".periodSeconds=7," + liveness + ".timeoutSeconds=3," + liveness + ".failureThreshold=1",
			},
			helper: "/opt/cellglen/custom-helper", socket: "/run/custom-helper/helper.sock", livenessTiming: [3]int{7, 3, 1},
		},
		{
			name: "disabled", profile: "sidecar", helper: helperPath, socket: socketPath,
			set: []string{"--set", liveness + ".enabled=false," + liveness + ".periodSeconds=null," +
				liveness + ".timeoutSeconds=null," + liveness + ".failureThreshold=null"},
		},
		{name: "host-systemd", profile: "host-systemd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := helmTemplate(t, tc.profile, tc.set...)
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, out)
			}
			dec := yaml.NewDecoder(bytes.NewReader(out))
			for {
				var doc struct {
					Kind     string
					Metadata struct{ Name string }
					Spec     struct {
						Template struct {
							Spec struct {
								InitContainers []initContainer `yaml:"initContainers"`
							}
						}
					}
				}
				if err := dec.Decode(&doc); err == io.EOF {
					t.Fatal("node-agent DaemonSet not rendered")
				} else if err != nil {
					t.Fatal(err)
				}
				if doc.Kind != "DaemonSet" || doc.Metadata.Name != "cellglen-node-agent" {
					continue
				}
				init := doc.Spec.Template.Spec.InitContainers
				i := slices.IndexFunc(init, func(c initContainer) bool { return c.Name == "vmm-helper" })
				if tc.helper == "" {
					if i != -1 {
						t.Fatal("vmm-helper sidecar rendered in host-systemd mode")
					}
					return
				}
				if i == -1 {
					t.Fatal("vmm-helper native sidecar not rendered")
				}
				assertProbe := func(name string, p *probe, command []string, timing [3]int) {
					t.Helper()
					if p == nil || !slices.Equal(p.Exec.Command, command) ||
						[3]int{p.PeriodSeconds, p.TimeoutSeconds, p.FailureThreshold} != timing {
						t.Fatalf("%s = %+v, want command %q and period/timeout/failure threshold %v", name, p, command, timing)
					}
				}
				startup := []string{tc.helper, "socket-check", "--socket=" + tc.socket}
				assertProbe("startupProbe", init[i].StartupProbe, startup, [3]int{1, 2, 30})
				if tc.livenessTiming == [3]int{} {
					if init[i].LivenessProbe != nil {
						t.Fatal("livenessProbe rendered when disabled")
					}
				} else {
					timeout := "--timeout=" + strconv.Itoa(tc.livenessTiming[1]) + "s"
					assertProbe("livenessProbe", init[i].LivenessProbe, append(startup, "--ping", timeout), tc.livenessTiming)
				}
				return
			}
		})
	}
}

func TestHelmRejectsInvalidProfiles(t *testing.T) {
	const helperLiveness = "nodeAgent.vmmHelper.sidecar.livenessProbe"
	for _, tc := range []struct{ value, message string }{
		{helperLiveness + ".initialDelaySeconds=1", "initialDelaySeconds"},
		{helperLiveness + ".enabled=1", "enabled"},
		{helperLiveness + ".enabled=yes", "enabled"},
		{helperLiveness + ".periodSeconds=0", "periodSeconds"},
		{helperLiveness + ".timeoutSeconds=0", "timeoutSeconds"},
		{helperLiveness + ".failureThreshold=0", "failureThreshold"},
		{"nodeAgent.resources.limits.memory=4Gi", "4Gi system reserve"},
		{"nodeAgent.resources.limits.memory=4096Mi", "4Gi system reserve"},
		{"nodeAgent.resources.limits.memory=3.5Gi", "4Gi system reserve"},
		{"nodeAgent.resources.limits.memory=4G", "4Gi system reserve"},
		{"nodeAgent.resources.limits.memory=4294967296", "4Gi system reserve"},
		{"nodeAgent.resources.limits.memory=8Gi,nodeAgent.nodeResources.memoryPoolBytes=4294967297", "memoryPoolBytes"},
		{"controller.persistence.enabled=true,controller.persistence.existingClaim=shared", "cannot be shared"},
		{"controller.templateBuild.enabled=true", "requires controller.persistence.enabled"},
		{"controller.templateBuild.enabled=true,controller.persistence.enabled=true,controller.templateBuild.store.localDir=/srv/templates,nodeAgent.vmmHelper.mode=sidecar", "requires nodeAgent.vmmHelper.mode=host-systemd"},
		{"networkPolicy.enabled=true,nodeAgent.vmmHelper.mode=sidecar", "networkPolicy.nodeCIDRs"},
		{"networkPolicy.enabled=true,nodeAgent.enabled=false", "networkPolicy.nodeCIDRs"},
		{"controller.config.placementP2C=true", "capacity-v1"},
		{"controller.config.checkpointGC.enabled=true", "checkpointStore"},
		{"controller.config.checkpointGC.concurrency=65", "concurrency"},
		{"controller.postgres.enabled=false", "replicas"},
		{"nodeAgent.nodeResources.diskIO.readIOPS=20", "runtimeCPU"},
		{"nodeAgent.config.publicAppPorts[0]=8080", "httpPorts"},
		{"gateway.enabled=true,gateway.config.tcpDomain=tcp.example.test", "tcpListenAddr"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			out, err := helmTemplate(t, "default", "--set", tc.value)
			if err == nil || !bytes.Contains(out, []byte(tc.message)) {
				t.Fatalf("expected rejection for %s, got %v: %.500s", tc.message, err, out)
			}
		})
	}
	files := helmConfigs(t, "default", "--set", "nodeAgent.resources.limits.memory=8Gi,nodeAgent.nodeResources.memoryPoolBytes=4294967296")
	node, err := nodeagent.Load(files["node.json"])
	if err != nil || node.NodeResources.MemoryPoolBytes != 4<<30 {
		t.Fatalf("assigned pool at total minus reserve: %v", err)
	}
}

func TestHelmEmbeddedSQLite(t *testing.T) {
	files := helmConfigs(t, "default", "--set", "controller.postgres.enabled=false,controller.replicas=1,nodeAgent.enabled=false,controller.persistence.enabled=true", "--set-json", "controller.nodes=[]")
	result := deploymentcheck.Check(deploymentcheck.Options{Local: true, Controller: files["controller.json"]})
	if !result.OK || files["node.json"] != "" || !slices.Contains(result.NotChecked, "local_policy_store") {
		t.Fatalf("expected embedded controller with local policy store: %+v", result)
	}
}

func TestHelmHelperStagingAndLock(t *testing.T) {
	if os.Geteuid() != 0 {
		testuserns.Require(t, "-Ur")
		if out, err := exec.Command("unshare", "-Ur", os.Args[0], "-test.run=^"+t.Name()+"$").CombinedOutput(); err != nil {
			t.Fatalf("root helper initialization: %v\n%s", err, out)
		}
		return
	}
	files := helmConfigs(t, "sidecar")
	source, dest, socket := t.TempDir(), t.TempDir(), t.TempDir()
	rev := filepath.Join(source, "..revision")
	if err := os.Mkdir(rev, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(files["vmm-helper.json"], filepath.Join(rev, "vmm-helper.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(rev), filepath.Join(source, "..data")); err != nil {
		t.Fatal(err)
	}
	var diag strings.Builder
	args := []string{"secret-sync", "--once", "--source=" + source, "--destination=" + dest, "--socket-dir=" + socket}
	if cli.Run(t.Context(), args, nil, io.Discard, &diag) != 0 {
		t.Fatal(diag.String())
	}
	path := filepath.Join(dest, "vmm-helper.json")
	lock, err := helperpolicy.Lock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	jail, err := firecracker.LoadJailConfig(path)
	if err != nil || jail.NodeUID != 12001 {
		t.Fatalf("helper failed to load the installed root policy: %v", err)
	}
}
