package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
)

const clusterTelemetryToken = "Bearer cluster-config-test-token"

func writeClusterTelemetryConfig(t *testing.T, path string, cfg server.Config) []byte {
	t.Helper()
	// Start with an operator-authored inline header, independent of how the
	// application marshals OTLP headers when rewriting the configuration.
	raw, err := json.Marshal(struct {
		server.Config
		OTLP json.RawMessage `json:"otlp"`
	}{cfg, json.RawMessage(`{"enabled":true,"endpoint":"https://collector.invalid","headers":{"Authorization":"` + clusterTelemetryToken + `"}}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func loadClusterTelemetryConfig(t *testing.T, path string) server.Config {
	t.Helper()
	cfg, err := server.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func assertClusterTelemetryHeader(t *testing.T, cfg server.Config) {
	t.Helper()
	if cfg.OTLP == nil || !cfg.OTLP.Enabled || cfg.OTLP.Headers["Authorization"] != clusterTelemetryToken {
		t.Fatal("controller config lost its inline OTLP authorization header")
	}
}

func runClusterTelemetryCommand(t *testing.T, env clusterOpsEnv, wantExit int, args ...string) {
	t.Helper()
	var out, diag bytes.Buffer
	exit := runClusterWithEnv(t.Context(), args, "json", &out, &diag, env)
	if strings.Contains(out.String(), clusterTelemetryToken) || strings.Contains(diag.String(), clusterTelemetryToken) {
		t.Fatalf("%s output exposed the inline OTLP header", args[0])
	}
	if exit != wantExit || wantExit != 0 && !strings.Contains(out.String(), `"self_check_failed"`) {
		t.Fatalf("%s: exit=%d want %d; stdout=%s stderr=%s", args[0], exit, wantExit, &out, &diag)
	}
}

func TestClusterTelemetryConfigRewrites(t *testing.T) {
	t.Setenv("CELLGLEN_SECRETS_KEY_FILE", "")
	ctrlDir, _ := setupClusterOpsFixture(t)
	ctrlPath := filepath.Join(ctrlDir, "config", "controller.json")
	bootstrap := loadClusterTelemetryConfig(t, ctrlPath)
	writeClusterTelemetryConfig(t, ctrlPath, bootstrap)

	// Hooks guarantee none of these commands can use a real database.
	var published bool
	env := clusterOpsEnv{
		readPGStatus: func(context.Context, server.Config) (clusterPGSnapshot, error) {
			t.Fatal("unexpected PostgreSQL status read")
			return clusterPGSnapshot{}, nil
		},
		publishConfigWithOptions: func(_ context.Context, cfg server.Config, revision uint64, _ server.PublishOptions) (store.ConfigurationPublication, error) {
			assertClusterTelemetryHeader(t, cfg)
			if revision != 5 || len(cfg.Nodes) != 1 || cfg.Nodes[0].ID != "w1" {
				t.Fatal("published the wrong node removal")
			}
			published = true
			return store.ConfigurationPublication{Revision: 6, ID: "test-publication"}, nil
		},
	}
	run := func(args ...string) { t.Helper(); runClusterTelemetryCommand(t, env, 0, args...) }

	checkRotation := func(dir, path string) {
		t.Helper()
		original := loadClusterTelemetryConfig(t, path)
		run("rotate-api-key", "--dir", dir)
		rotated := loadClusterTelemetryConfig(t, path)
		assertClusterTelemetryHeader(t, rotated)
		if rotated.PreviousAPIKeySHA256 != original.APIKeySHA256 || rotated.APIKeySHA256 == original.APIKeySHA256 {
			t.Fatal("rotation did not replace the active digest and retain the previous one")
		}
		run("rotate-api-key", "--dir", dir, "--revoke-previous")
		revoked := loadClusterTelemetryConfig(t, path)
		assertClusterTelemetryHeader(t, revoked)
		if revoked.PreviousAPIKeySHA256 != "" || revoked.APIKeySHA256 != rotated.APIKeySHA256 {
			t.Fatal("revocation did not remove just the previous digest")
		}
	}
	checkRotation(ctrlDir, ctrlPath)

	// Bootstrap configurations have no nodes until the first node-bundle.
	root := t.TempDir()
	bundle := filepath.Join(root, "controller.tar.gz")
	replica := filepath.Join(root, "replica")
	run("controller-bundle", "--cluster-dir", ctrlDir, "--advertise", "127.0.0.2:8443", "--out", bundle)
	run("join", "--bundle", bundle, "--dir", replica)
	assertClusterTelemetryHeader(t, loadClusterTelemetryConfig(t, filepath.Join(replica, "config", "controller.json")))
	for i, node := range []string{"w1", "w2"} {
		run("node-bundle", "--cluster-dir", ctrlDir, "--node-id", node, "--advertise", fmt.Sprintf("127.0.0.1:%d", 9443+i), "--out", filepath.Join(root, node+".tar.gz"))
		assertClusterTelemetryHeader(t, loadClusterTelemetryConfig(t, ctrlPath))
	}
	run("node-remove", "--cluster-dir", ctrlDir, "--node-id", "w2", "--publish", "--expected-revision", "5")
	cfg := loadClusterTelemetryConfig(t, ctrlPath)
	assertClusterTelemetryHeader(t, cfg)
	if !published || len(cfg.Nodes) != 1 || cfg.Nodes[0].ID != "w1" {
		t.Fatal("the published node removal was not written to disk")
	}

	local := filepath.Join(root, "local")
	localPath := filepath.Join(local, "config", "sandboxd.json")
	if err := os.MkdirAll(filepath.Dir(localPath), 0700); err != nil {
		t.Fatal(err)
	}
	bootstrap.Listen, bootstrap.DataDir = "127.0.0.1:8443", filepath.Join(local, "data")
	bootstrap.TLS, bootstrap.ControllerIdentity, bootstrap.ClusterID = nil, "", ""
	bootstrap.StreamSigningKeyFile, bootstrap.StreamSigningKeyID = "", ""
	bootstrap.ControlPlaneURLs, bootstrap.DataGatewayIdentities = nil, nil
	bootstrap.PostgresDSNFile, bootstrap.PostgresSchema, bootstrap.PostgresTLSPolicy = "", "", ""
	writeClusterTelemetryConfig(t, localPath, bootstrap)
	checkRotation(local, localPath)
}

func TestClusterTelemetryConfigRejectsOversizeRewritesBeforeSideEffects(t *testing.T) {
	t.Setenv("CELLGLEN_SECRETS_KEY_FILE", "")
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2")
	cfgPath := filepath.Join(ctrlDir, "config", "controller.json")
	keyPath := filepath.Join(ctrlDir, "client", "api-key")
	cfg := loadClusterTelemetryConfig(t, cfgPath)
	cfg.PreviousAPIKeySHA256 = strings.Repeat("72", 32)

	// The compact source is valid; pretty-printing many valid labels takes
	// the exact replacement bytes past the controller loader's 1 MiB limit.
	labels := make(map[string]string, 32)
	for i := range 32 {
		labels[fmt.Sprintf("%s/label-%02d", strings.Repeat("p", 138), i)] = strings.Repeat("v", 55)
	}
	cfg.NodeLabels = make(map[string]map[string]string, 154)
	for i := range 154 {
		cfg.NodeLabels[fmt.Sprintf("planned-%03d", i)] = labels
	}
	before := writeClusterTelemetryConfig(t, cfgPath, cfg)
	loaded := loadClusterTelemetryConfig(t, cfgPath)
	assertClusterTelemetryHeader(t, loaded)
	if _, err := server.NormalizeConfigFields(loaded); err != nil {
		t.Fatal(err)
	}

	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	previousKey := read(keyPath)
	original, err := os.Open(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	originalInfo, err := original.Stat()
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(outPath, []byte("prior bundle"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"node-bundle", []string{"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w3", "--advertise", "127.0.0.1:9460", "--out", outPath}},
		{"controller-bundle", []string{"controller-bundle", "--cluster-dir", ctrlDir, "--advertise", "127.0.0.2:8443", "--out", outPath}},
		{"node-remove-publish", []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w2", "--publish"}},
		{"rotate-api-key", []string{"rotate-api-key", "--dir", ctrlDir}},
		{"revoke-previous", []string{"rotate-api-key", "--dir", ctrlDir, "--revoke-previous"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := clusterOpsEnv{
				readPGStatus: func(context.Context, server.Config) (clusterPGSnapshot, error) {
					t.Fatal("the CLI read PostgreSQL before validating the exact output")
					return clusterPGSnapshot{}, nil
				},
				publishConfigWithOptions: func(context.Context, server.Config, uint64, server.PublishOptions) (store.ConfigurationPublication, error) {
					t.Fatal("the CLI published an unusable controller config")
					return store.ConfigurationPublication{}, nil
				},
			}
			runClusterTelemetryCommand(t, env, 1, tc.args...)
			stat, err := os.Stat(cfgPath)
			if err != nil || !os.SameFile(originalInfo, stat) || !bytes.Equal(before, read(cfgPath)) {
				t.Fatal("the CLI replaced or modified controller.json on validation failure")
			}
			if string(read(outPath)) != "prior bundle" || !bytes.Equal(previousKey, read(keyPath)) {
				t.Fatal("the CLI replaced an output bundle or client key on validation failure")
			}
		})
	}
}
