package server_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/worker"
)

func telemetryConfigFixtures() (server.Config, nodeagent.Config) {
	profile := worker.Config{CPUCount: 1, MemoryMB: 256, DiskSizeMB: 256, OperationTimeoutSeconds: 30}
	resources := worker.NodeResourceConfig{RuntimeCPU: &worker.RuntimeCPUConfig{
		Root: "/sys/fs/cgroup/cellglen", QuotaUS: 100000, PeriodUS: 100000, Weight: 100,
	}}
	return server.Config{
		Listen: "127.0.0.1:8443", TemplateID: "base", Worker: profile, NodeResources: resources,
		APIKeySHA256: strings.Repeat("a7", 32), ManagementBodyTimeoutSeconds: 10,
		DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 3600, MaxInstances: 1, PortMin: 6000, PortMax: 6010,
	}, nodeagent.Config{
		ID: "node", ClusterID: "cluster", ControllerIdentity: "controller", TemplateID: "base",
		Listen: "127.0.0.1:9443", ControlPlaneURL: "https://127.0.0.1:8443",
		Worker: profile, NodeResources: resources, ManagementBodyTimeoutSeconds: 10, PortMin: 6000, PortMax: 6010,
		DynamicRulesKeyFile: "/etc/cellglen/node-test-rules-key",
	}
}

func persistTelemetryConfig(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTemplateAliasesConfig(t *testing.T) {
	cfg, _ := telemetryConfigFixtures()
	cfg.TemplateAliases = make(map[string]string)
	for i := range 64 {
		cfg.TemplateAliases[fmt.Sprintf("alias-%d", i)] = "python"
	}
	if _, err := server.NormalizeConfigFields(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.TemplateAliases["overflow"] = "python"
	for _, aliases := range []map[string]string{
		cfg.TemplateAliases, {"": "python"}, {"base": ""}, {"a/b": "python"},
		{"base": "bad target"}, {"base": "base"}, {"a": "b", "b": "c"}, {"a": "b", "b": "a"},
	} {
		cfg.TemplateAliases = aliases
		if _, err := server.NormalizeConfigFields(cfg); err == nil {
			t.Errorf("accepted invalid template aliases: %v", aliases)
		}
	}
}

func TestDecodeTemplateAliasesRejectsDuplicates(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"repeated key", `{"templateAliases":{"base":"one","base":"two"}}`},
		{"escaped key", `{"templateAliases":{"base":"one","b\u0061se":"two"}}`},
		{"repeated field", `{"templateAliases":{"base":"one"},"templateAliases":{"other":"two"}}`},
		{"escaped field", `{"templateAliases":null,"templateAlias\u0065s":{"base":"one"}}`},
		{"folded field", `{"TemplateAliases":{"base":"one"},"templateAliases":null}`},
		{"repeated null", `{"templateAliases":null,"templateAliases":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(tc.data)
			if _, err := server.DecodeConfig(data); err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("DecodeConfig did not reject duplicate aliases: %v", err)
			}
			if _, err := server.Load(persistTelemetryConfig(t, data)); err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("Load did not reject duplicate aliases: %v", err)
			}
		})
	}
	cfg, err := server.DecodeConfig([]byte(`{"templateAliases":{"b\u0061se":"one","other":"two"},"templateID":"test"}`))
	if err != nil || len(cfg.TemplateAliases) != 2 || cfg.TemplateAliases["base"] != "one" ||
		cfg.TemplateAliases["other"] != "two" || cfg.TemplateID != "test" {
		t.Fatalf("valid aliases not decoded: %v, %v", cfg.TemplateAliases, err)
	}
}

func TestUnexpectedExitSweepConfig(t *testing.T) {
	for _, tc := range []struct{ input, want int }{{-2, 0}, {-1, -1}, {0, 5}, {1, 1}, {300, 300}, {301, 0}} {
		controller, node := telemetryConfigFixtures()
		controller.UnexpectedExitSweepSeconds, node.UnexpectedExitSweepSeconds = tc.input, tc.input
		c, controllerErr := server.NormalizeConfigFields(controller)
		n, nodeErr := nodeagent.NormalizeConfigFields(node, false)
		local, localErr := nodeagent.NormalizeConfigFields(node, true)
		if tc.want == 0 {
			if controllerErr == nil || nodeErr == nil || localErr == nil {
				t.Errorf("accepted invalid interval %d: %v %v %v", tc.input, controllerErr, nodeErr, localErr)
			}
		} else if controllerErr != nil || nodeErr != nil || localErr != nil ||
			c.UnexpectedExitSweepSeconds != tc.want || n.UnexpectedExitSweepSeconds != tc.want || local.UnexpectedExitSweepSeconds != tc.want {
			t.Errorf("interval %d: controller=%d (%v), node=%d (%v), local=%d (%v)", tc.input,
				c.UnexpectedExitSweepSeconds, controllerErr, n.UnexpectedExitSweepSeconds, nodeErr, local.UnexpectedExitSweepSeconds, localErr)
		}
	}
}

func TestUnexpectedExitSweepConfigRemoteController(t *testing.T) {
	cfg, _ := telemetryConfigFixtures()
	cfg.ClusterID, cfg.ControllerIdentity = "cluster", "controller"
	cfg.TLS = &nodeagent.TLSFiles{CertFile: "/srv/controller.crt", KeyFile: "/srv/controller.key", CAFile: "/srv/ca.crt"}
	cfg.Nodes = []core.NodeConfig{{
		ID: "node", Address: "https://127.0.0.1:9443", TemplateID: cfg.TemplateID,
		CPUCount: cfg.Worker.CPUCount, MemoryMB: cfg.Worker.MemoryMB, DiskSizeMB: cfg.Worker.DiskSizeMB,
		MaxInstances: cfg.MaxInstances, PortMin: cfg.PortMin, PortMax: cfg.PortMax,
	}}
	if _, err := server.NormalizeConfigFields(cfg); err != nil {
		t.Fatalf("invalid remote controller baseline: %v", err)
	}
	for _, interval := range []int{1, -1} {
		cfg.UnexpectedExitSweepSeconds = interval
		const want = "configure unexpectedExitSweepSeconds on each remote execution node"
		if _, err := server.NormalizeConfigFields(cfg); err == nil || err.Error() != want {
			t.Errorf("remote interval %d: error = %v, want %q", interval, err, want)
		}
	}
}

func TestTelemetryConfigRoundTripAndRedaction(t *testing.T) {
	controller, node := telemetryConfigFixtures()
	const headerName = "X-Test-Collector-Credential"
	const headerValue = "Bearer inline-collector-test-secret"
	otlp := &observability.OTLPConfig{
		Enabled: true, Endpoint: "https://collector.invalid/otlp", ServiceName: "test", BatchSize: 7,
		Headers: observability.OTLPHeaders{headerName: headerValue},
	}
	controller.OTLP, node.OTLP = otlp, otlp
	for _, tc := range []struct {
		name       string
		otherField string
		value      fmt.Stringer
		pointer    fmt.Stringer
		load       func(*testing.T, string) *observability.OTLPConfig
	}{
		{"controller", controller.APIKeySHA256, controller, &controller, func(t *testing.T, path string) *observability.OTLPConfig {
			cfg, err := server.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err = server.NormalizeConfigFields(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.APIKeySHA256 != controller.APIKeySHA256 {
				t.Fatal("controller API key digest changed on disk")
			}
			return cfg.OTLP
		}},
		{"node", node.DynamicRulesKeyFile, node, &node, func(t *testing.T, path string) *observability.OTLPConfig {
			cfg, err := nodeagent.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err = nodeagent.NormalizeConfigFields(cfg, false)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DynamicRulesKeyFile != node.DynamicRulesKeyFile {
				t.Fatal("node dynamic rules key path changed on disk")
			}
			return cfg.OTLP
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			indented, err := json.MarshalIndent(tc.pointer, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			for _, data := range [][]byte{compact, indented} {
				if got := tc.load(t, persistTelemetryConfig(t, data)); !reflect.DeepEqual(got, otlp) {
					t.Fatal("the serialized OTLP configuration did not survive load and normalization")
				}
			}

			assertRedacted := func(source, text string) {
				t.Helper()
				for _, secret := range []string{headerName, headerValue, tc.otherField} {
					if strings.Contains(text, secret) || strings.Contains(text, hex.EncodeToString([]byte(secret))) {
						t.Errorf("%s exposed a private configuration field", source)
					}
				}
			}
			for _, cfg := range []fmt.Stringer{tc.value, tc.pointer} {
				assertRedacted("String", cfg.String())
				for _, format := range []string{"%s", "%v", "%+v", "%#v", "%q", "%x"} {
					assertRedacted(format, fmt.Sprintf(format, cfg))
				}
			}
			var logs bytes.Buffer
			for _, h := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
				slog.New(h).With("pointer", tc.pointer).Info("runtime configuration", "value", tc.value)
				assertRedacted("slog", logs.String())
				logs.Reset()
			}
		})
	}
}

func TestTelemetryConfigJSONLSinkDirectories(t *testing.T) {
	for _, tc := range []struct {
		name, metricsPath, eventPath, outboxDir string
		enabled, conflict                       bool
	}{
		{"same-directory", "/var/log/cellglen/sandbox.jsonl", "/var/log/cellglen/events.jsonl", "", true, true},
		{"cleaned-directory", "/var/log/cellglen/sandbox.jsonl", "/var/log/cellglen/nested/../events.jsonl", "", true, true},
		{"separate-directories", "/var/log/cellglen/metrics/sandbox.jsonl", "/var/log/cellglen/events/events.jsonl", "", true, false},
		{"disabled-metrics", "/var/log/cellglen/sandbox.jsonl", "/var/log/cellglen/events.jsonl", "", false, false},
		{"aggregate-only-metrics", "", "/var/log/cellglen/events.jsonl", "", true, false},
		{"outbox-same-directory", "/var/log/cellglen/sandbox.jsonl", "", "/var/log/cellglen", true, true},
		{"outbox-cleaned-directory", "/var/log/cellglen/sandbox.jsonl", "", "/var/log/cellglen/nested/..", true, true},
		{"outbox-separate-directory", "/var/log/cellglen/metrics/sandbox.jsonl", "", "/var/log/cellglen/events", true, false},
		{"outbox-aggregate-only", "", "", "/var/log/cellglen/events", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller, node := telemetryConfigFixtures()
			metrics := &observability.SandboxMetricsConfig{Enabled: tc.enabled, JSONLPath: tc.metricsPath}
			controller.SandboxMetrics, node.SandboxMetrics = metrics, metrics
			var endpoint string
			if tc.outboxDir != "" {
				endpoint = "https://events.example.test"
			}
			controller.EventSink = &server.EventSinkConfig{JSONLPath: tc.eventPath, HTTPEndpoint: endpoint, OutboxDir: tc.outboxDir}
			node.EventSink = &nodeagent.EventSinkConfig{JSONLPath: tc.eventPath, HTTPEndpoint: endpoint, OutboxDir: tc.outboxDir}
			for _, cfg := range []struct {
				name      string
				value     any
				load      func(string) error
				normalize func() error
			}{
				{"controller", controller,
					func(p string) error { _, err := server.Load(p); return err },
					func() error { _, err := server.NormalizeConfigFields(controller); return err }},
				{"node", node,
					func(p string) error { _, err := nodeagent.Load(p); return err },
					func() error { _, err := nodeagent.NormalizeConfigFields(node, false); return err }},
			} {
				data, err := json.Marshal(cfg.value)
				if err != nil {
					t.Fatal(err)
				}
				for _, err := range []error{cfg.load(persistTelemetryConfig(t, data)), cfg.normalize()} {
					if tc.conflict {
						if err == nil || !strings.Contains(err.Error(), "separate directories") {
							t.Errorf("%s: expected shared JSONL parent rejection, got %v", cfg.name, err)
						}
					} else if err != nil {
						t.Errorf("%s: unexpected config validation error: %v", cfg.name, err)
					}
				}
			}
		})
	}
}
