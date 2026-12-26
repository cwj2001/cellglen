package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
)

func writeStreamTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeStreamTestConfig(t *testing.T, path string, cfg server.Config) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeStreamTestFile(t, path, data)
}

func loadStreamTestController(t *testing.T, path string) server.Config {
	t.Helper()
	cfg, err := server.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func makeClusterUnsigned(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, "config", "controller.json")
	cfg := loadStreamTestController(t, path)
	if err := os.Remove(cfg.StreamSigningKeyFile); err != nil {
		t.Fatal(err)
	}
	cfg.StreamSigningKeyFile, cfg.StreamSigningKeyID = "", ""
	cfg.ControlPlaneURLs, cfg.DataGatewayIdentities, cfg.PreviousStreamVerifyKeys = nil, nil, nil
	writeStreamTestConfig(t, path, cfg)
}

func runClusterStreamCommand(t *testing.T, env clusterOpsEnv, wantCode string, args ...string) json.RawMessage {
	t.Helper()
	var out, diag bytes.Buffer
	exit := runClusterWithEnv(t.Context(), args, "json", &out, &diag, env)
	var result struct {
		Data  json.RawMessage `json:"data"`
		Error *safeError      `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("cluster %s did not report a result: exit=%d, err=%v", args[0], exit, err)
	}
	var gotCode string
	if result.Error != nil {
		gotCode = result.Error.Code
	}
	if gotCode != wantCode || (exit == 0) != (wantCode == "") {
		t.Fatalf("cluster %s: exit=%d code=%q, want %q", args[0], exit, gotCode, wantCode)
	}
	return result.Data
}

func assertStreamFileMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Fatalf("%s mode=%04o, want %04o", path, got, mode)
	}
}

func TestClusterSignedStreamBundlesAndUpdates(t *testing.T) {
	root := t.TempDir()
	primary := filepath.Join(root, "primary")
	controllerConfig := filepath.Join(primary, "config", "controller.json")
	noPG := clusterOpsEnv{readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
		t.Fatal("signed gateway bundle consulted PostgreSQL")
		return clusterPGSnapshot{}, nil
	}}
	init := []string{"init", "--dir", primary, "--advertise", "primary.example:8443", "--postgres-dsn-file", filepath.Join(root, "postgres.dsn")}
	var plan clusterInitResult
	if err := json.Unmarshal(runClusterStreamCommand(t, noPG, "", append(init, "--dry-run")...), &plan); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(primary, "tls", "stream-signing.key")
	if plan.StreamSigningKeyFile != seedPath {
		t.Fatal("init dry run did not plan the private seed")
	}
	if _, err := os.Lstat(primary); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("init dry run created the deployment directory")
	}
	runClusterStreamCommand(t, noPG, "", init...)
	assertStreamFileMode(t, filepath.Dir(seedPath), 0700)
	assertStreamFileMode(t, seedPath, 0600)
	seed, err := os.ReadFile(seedPath)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("expected a raw Ed25519 seed, err=%v", err)
	}
	defer clear(seed)
	primaryCfg := loadStreamTestController(t, controllerConfig)
	if primaryCfg.StreamSigningKeyFile != seedPath || primaryCfg.StreamSigningKeyID != "default" ||
		!slices.Equal(primaryCfg.ControlPlaneURLs, []string{"https://primary.example:8443"}) ||
		!controlstreams.AllowsName(primaryCfg.DataGatewayIdentities, "gateway-data") {
		t.Fatal("init did not configure the default stream signer, controller URL and gateway role")
	}
	// Stream mode has no inventory prerequisite and never runs the PG fallback.
	early := filepath.Join(root, "early-gateway.tar.gz")
	var gatewayPlan clusterGatewayBundleResult
	if err := json.Unmarshal(runClusterStreamCommand(t, noPG, "", "gateway-bundle", "--cluster-dir", primary, "--advertise", "gateway.example:8444", "--out", early), &gatewayPlan); err != nil {
		t.Fatal(err)
	}
	if gatewayPlan.DirectoryMode != "controller" || gatewayPlan.NodeCount != 0 || len(gatewayPlan.PendingIncarnations) != 0 || len(gatewayPlan.AutoFilledIncarnations) != 0 {
		t.Fatal("stream gateway still depends on static or persisted incarnations")
	}

	newPublic, newKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(newKey)
	oldKey := ed25519.NewKeyFromSeed(seed)
	defer clear(oldKey)
	oldPublic := oldKey.Public().(ed25519.PublicKey)
	wantKeys := map[string]string{"default": base64.StdEncoding.EncodeToString(oldPublic), "next": base64.StdEncoding.EncodeToString(newPublic)}
	primaryCfg.StreamSigningKeyID = "" // Controller configs may omit the default ID.
	primaryCfg.ControlPlaneURLs = append(primaryCfg.ControlPlaneURLs, "https://backup.example:8443")
	primaryCfg.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: primaryCfg.ControllerIdentity}, {CommonName: "controller-next"}}
	primaryCfg.DataGatewayIdentities = append(primaryCfg.DataGatewayIdentities, controlstreams.RoleIdentity{CommonName: "gateway-next"})
	primaryCfg.MetricsIdentity = &controlstreams.RoleIdentity{CommonName: "metrics-reader"}
	primaryCfg.PreviousStreamVerifyKeys = map[string]string{"next": wantKeys["next"]}
	writeStreamTestConfig(t, controllerConfig, primaryCfg)

	roles := []struct{ command, advertise, config, target string }{
		{"node-bundle", "worker.example:9443", "node-agent.json", "worker"},
		{"controller-bundle", "backup.example:8443", "controller.json", "replica"},
		{"gateway-bundle", "gateway.example:8444", "data-gateway.json", "gateway"},
	}
	bundleFor := func(index int, label string, extra ...string) string {
		t.Helper()
		role := roles[index]
		out := filepath.Join(root, role.target+"-"+label+".tar.gz")
		args := []string{role.command, "--cluster-dir", primary, "--advertise", role.advertise, "--out", out}
		if index == 0 {
			args = append(args, "--node-id", "worker")
		}
		runClusterStreamCommand(t, noPG, "", append(args, extra...)...)
		return out
	}
	var installed [3]string
	var initial [3]string
	for i, role := range roles {
		initial[i] = bundleFor(i, "initial")
		entries := inspectTarEntries(t, initial[i])
		if i == 1 {
			if !bytes.Equal(entries["tls/stream-signing.key"], seed) {
				t.Fatal("replica did not receive the primary's seed")
			}
		} else {
			for name, raw := range entries {
				if name == "tls/stream-signing.key" || bytes.Contains(raw, seed) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(seed))) {
					t.Fatalf("%s exposed the controller signing seed in %s", role.command, name)
				}
			}
		}
		clearBundleKeys(entries)
		dir := filepath.Join(root, role.target)
		join := []string{"join", "--bundle", initial[i], "--dir", dir}
		runClusterStreamCommand(t, noPG, "", append(join, "--dry-run")...)
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("join dry run created the deployment directory")
		}
		runClusterStreamCommand(t, noPG, "", join...)
		installed[i] = filepath.Join(dir, "config", role.config)
		if i != 1 {
			assertStreamFileMode(t, filepath.Join(dir, "state"), 0700)
			assertStreamFileMode(t, filepath.Join(dir, "state", "lkg"), 0700)
			writeStreamTestFile(t, filepath.Join(dir, "state", "lkg", "sentinel"), []byte("keep"))
		}
	}
	readConsumers := func() (nodeagent.Config, datagateway.Config) {
		t.Helper()
		node, err := nodeagent.Load(installed[0])
		if err != nil {
			t.Fatal(err)
		}
		gateway, err := datagateway.Load(installed[2])
		if err != nil {
			t.Fatal(err)
		}
		return node, gateway
	}
	node, gateway := readConsumers()
	if node.LKGDir != filepath.Join(root, "worker", "state", "lkg") || gateway.LKGDir != filepath.Join(root, "gateway", "state", "lkg") ||
		!slices.Equal(node.ControlPlaneURLs, primaryCfg.ControlPlaneURLs) || !slices.Equal(gateway.ControlPlaneURLs, primaryCfg.ControlPlaneURLs) ||
		!slices.Equal(node.ControllerIdentities, primaryCfg.ControllerIdentities) || !slices.Equal(gateway.ControllerIdentities, primaryCfg.ControllerIdentities) ||
		!slices.Equal(node.DataGatewayIdentities, []string{"gateway-data", "gateway-next"}) || node.MetricsIdentity != "metrics-reader" ||
		!maps.Equal(node.StreamVerifyKeys, wantKeys) || !maps.Equal(gateway.StreamVerifyKeys, wantKeys) ||
		gateway.DirectoryMode != "controller" || len(gateway.Nodes) != 0 || gateway.NodeRegistry != nil ||
		gateway.PostgresDSNFile != "" || gateway.PostgresSchema != "" || gateway.PostgresTLSPolicy != "" {
		t.Fatal("consumer configs lost signed stream bootstrap or kept static/PG authority")
	}
	replicaPath := filepath.Join(root, "replica", "tls", "stream-signing.key")
	replicaCfg := loadStreamTestController(t, installed[1])
	if replicaCfg.StreamSigningKeyFile != replicaPath || replicaCfg.StreamSigningKeyID != "default" ||
		!maps.Equal(replicaCfg.PreviousStreamVerifyKeys, primaryCfg.PreviousStreamVerifyKeys) || !slices.Equal(replicaCfg.ControlPlaneURLs, primaryCfg.ControlPlaneURLs) {
		t.Fatal("replica did not relocate the signer and preserve the controller's stream settings")
	}
	assertStreamFileMode(t, replicaPath, 0600)
	assertReplicaSeed := func(want []byte) {
		t.Helper()
		got, err := server.ReadStreamSigningSeed(replicaPath)
		defer clear(got)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("replica stream seed did not match the expected signer: %v", err)
		}
	}
	assertReplicaSeed(seed)
	for _, controller := range []string{controllerConfig, installed[1]} {
		if check := deploymentcheck.Check(deploymentcheck.Options{Controller: controller, Nodes: installed[:1], Gateway: installed[2]}); !check.OK {
			t.Fatalf("generated signed cluster failed coordinated deployment check: %+v", check.Problems)
		}
	}
	pinned := bundleFor(2, "explicit-static", "--node-incarnation", "worker=inc-explicit")
	pinnedDir := filepath.Join(root, "pinned")
	runClusterStreamCommand(t, noPG, "", "join", "--bundle", pinned, "--dir", pinnedDir)
	pinnedCfg, err := datagateway.Load(filepath.Join(pinnedDir, "config", "data-gateway.json"))
	if err != nil || pinnedCfg.DirectoryMode != "static" || len(pinnedCfg.Nodes) != 1 || pinnedCfg.Nodes[0].Incarnation != "inc-explicit" || len(pinnedCfg.StreamVerifyKeys) != 0 {
		t.Fatal("explicit --node-incarnation did not opt into the static directory")
	}
	runClusterStreamCommand(t, noPG, "bundle_custody_mismatch", "join", "--bundle", pinned, "--dir", filepath.Join(root, "gateway"), "--update", "--dry-run")

	// A malformed state directory cannot be followed even on a dry run.
	gatewayDir := filepath.Join(root, "gateway")
	moved := filepath.Join(root, "held-lkg")
	if err := os.Rename(gateway.LKGDir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, gateway.LKGDir); err != nil {
		t.Fatal(err)
	}
	runClusterStreamCommand(t, noPG, "untrusted_target_parent", "join", "--bundle", initial[2], "--dir", gatewayDir, "--update", "--dry-run")
	if err := os.Remove(gateway.LKGDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, gateway.LKGDir); err != nil {
		t.Fatal(err)
	}

	// Rotate using a base64 source seed; archives and installations are raw.
	newSeed := newKey.Seed()
	defer clear(newSeed)
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(newSeed)))
	defer clear(encoded)
	base64.StdEncoding.Encode(encoded, newSeed)
	primaryCfg = loadStreamTestController(t, controllerConfig) // keep the newly registered node
	primaryCfg.StreamSigningKeyFile = filepath.Join(primary, "tls", "next.seed")
	primaryCfg.StreamSigningKeyID = "next"
	writeStreamTestFile(t, primaryCfg.StreamSigningKeyFile, encoded)
	primaryCfg.PreviousStreamVerifyKeys = nil
	writeStreamTestConfig(t, controllerConfig, primaryCfg)
	unbridged := bundleFor(1, "unbridged")
	runClusterStreamCommand(t, noPG, "stream_signing_key_mismatch", "join", "--bundle", unbridged, "--dir", filepath.Join(root, "replica"), "--update", "--dry-run")
	assertReplicaSeed(seed)
	primaryCfg.PreviousStreamVerifyKeys = map[string]string{"default": wantKeys["default"]}
	writeStreamTestConfig(t, controllerConfig, primaryCfg)

	// A valid cached snapshot signed by the old key survives both consumer updates.
	cached := controlstreams.IdentityTopologySnapshot{SchemaVersion: 1, ClusterID: primaryCfg.ClusterID,
		Revision: 1, IssuedAt: time.Now().UTC(), ControlPlaneURLs: primaryCfg.ControlPlaneURLs,
		ControllerIdentities: primaryCfg.ControllerIdentities, DataGatewayIdentities: primaryCfg.DataGatewayIdentities,
		SignerKeyID: "default"}
	if err := cached.Sign(oldKey); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{node.LKGDir, gateway.LKGDir} {
		if err := controlstreams.SaveLKG(dir, "identity-lkg.json", cached); err != nil {
			t.Fatal(err)
		}
	}
	for i, role := range roles {
		rotated := bundleFor(i, "rotated")
		dir := filepath.Join(root, role.target)
		args := []string{"join", "--bundle", rotated, "--dir", dir, "--update"}
		var update clusterJoinResult
		if err := json.Unmarshal(runClusterStreamCommand(t, noPG, "", append(args, "--dry-run")...), &update); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if update.StreamSigningKeyAction != "replaced" || update.SecretsKeyAction != "unchanged" {
				t.Fatal("incorrect controller signer rotation plan")
			}
			assertReplicaSeed(seed)
		}
		runClusterStreamCommand(t, noPG, "", args...)
		if i != 1 {
			if got, err := os.ReadFile(filepath.Join(dir, "state", "lkg", "sentinel")); err != nil || string(got) != "keep" {
				t.Fatal("join --update did not preserve stream runtime state")
			}
		}
	}
	assertReplicaSeed(newSeed)
	node, gateway = readConsumers()
	for _, keys := range []map[string]string{node.StreamVerifyKeys, gateway.StreamVerifyKeys} {
		if err := cached.Verify(keys, primaryCfg.ClusterID); err != nil {
			t.Fatal("rotation no longer trusts the cached snapshot")
		}
	}

	// Pruning the old key too early fails both self-checks and restores the configs.
	primaryCfg = loadStreamTestController(t, controllerConfig)
	primaryCfg.PreviousStreamVerifyKeys = nil
	writeStreamTestConfig(t, controllerConfig, primaryCfg)
	for _, i := range []int{0, 2} {
		pruned := bundleFor(i, "pruned")
		runClusterStreamCommand(t, noPG, "self_check_failed", "join", "--bundle", pruned, "--dir", filepath.Join(root, roles[i].target), "--update")
	}
	restoredNode, restoredGateway := readConsumers()
	if !maps.Equal(restoredNode.StreamVerifyKeys, wantKeys) || !maps.Equal(restoredGateway.StreamVerifyKeys, wantKeys) {
		t.Fatal("failed updates pruned keys from the installed configs")
	}
}

func TestClusterStreamSigningCustodyRejectsUnsafePathsAndBundles(t *testing.T) {
	primary, _ := setupClusterOpsFixture(t, "w1")
	root := filepath.Dir(primary)
	configPath := filepath.Join(primary, "config", "controller.json")
	original := loadStreamTestController(t, configPath)
	env := clusterOpsEnv{}
	seed, err := server.ReadStreamSigningSeed(original.StreamSigningKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)

	malformed := filepath.Join(root, "not-a-seed")
	writeStreamTestFile(t, malformed, []byte("not an Ed25519 seed"))
	world := filepath.Join(root, "world")
	writeStreamTestFile(t, world, seed)
	if err := os.Chmod(world, 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(original.StreamSigningKeyFile, link); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(root, "data-link")
	if err := os.Symlink(filepath.Dir(original.StreamSigningKeyFile), parentLink); err != nil {
		t.Fatal(err)
	}
	hardSource := filepath.Join(root, "hard-source")
	writeStreamTestFile(t, hardSource, seed)
	hardLink := filepath.Join(root, "hard-link")
	if err := os.Link(hardSource, hardLink); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, path string }{
		{"malformed", malformed},
		{"missing", filepath.Join(root, "missing")},
		{"world-readable", world},
		{"symlink", link},
		{"symlink-parent", filepath.Join(parentLink, "stream-signing.key")},
		{"hardlink", hardLink},
		{"unclean", original.DataDir + "/../tls/stream-signing.key"},
		{"vault-key", filepath.Join(original.DataDir, "secrets.key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := original
			cfg.StreamSigningKeyFile = tc.path
			writeStreamTestConfig(t, configPath, cfg)
			for _, command := range []struct{ name, advertise string }{
				{"node-bundle", "worker.example:9443"},
				{"gateway-bundle", "gateway.example:8444"},
				{"controller-bundle", "replica.example:8443"},
			} {
				out := filepath.Join(root, command.name+"-bad.tar.gz")
				args := []string{command.name, "--cluster-dir", primary, "--advertise", command.advertise, "--out", out}
				if command.name == "node-bundle" {
					args = append(args, "--node-id", "w1")
				}
				runClusterStreamCommand(t, env, "invalid_stream_signing_key", args...)
				if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid seed generated a bundle")
				}
			}
		})
	}
	writeStreamTestConfig(t, configPath, original)
	replicaBundle := filepath.Join(root, "replica.tar.gz")
	runClusterStreamCommand(t, env, "", "controller-bundle", "--cluster-dir", primary, "--advertise", "replica.example:8443", "--out", replicaBundle)
	workerEntries := inspectTarEntries(t, filepath.Join(root, "w1.tar.gz"))
	defer clearBundleKeys(workerEntries)
	controllerEntries := inspectTarEntries(t, replicaBundle)
	defer clearBundleKeys(controllerEntries)
	writeBundle := func(t *testing.T, entries map[string][]byte, modes map[string]os.FileMode, keyMode os.FileMode) string {
		t.Helper()
		bundle := filepath.Join(t.TempDir(), "tampered.tar.gz")
		var tarEntries []tarEntry
		for name, data := range entries {
			mode := modes[name]
			if name == "tls/stream-signing.key" {
				mode = keyMode
			}
			tarEntries = append(tarEntries, tarEntry{name: name, data: data, mode: int64(mode)})
		}
		raw, err := buildDeterministicTarGz(tarEntries)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		writeStreamTestFile(t, bundle, raw)
		return bundle
	}
	for _, tc := range []struct {
		name, code string
		edit       func(map[string][]byte)
		mode       os.FileMode
	}{
		{"missing", "invalid_bundle_stream_signing_key", func(e map[string][]byte) { delete(e, "tls/stream-signing.key") }, 0600},
		{"bad-length", "invalid_bundle_stream_signing_key", func(e map[string][]byte) { e["tls/stream-signing.key"] = []byte("not an Ed25519 seed") }, 0600},
		{"world-readable", "invalid_bundle_stream_signing_key", nil, 0644},
		{"external-path", "invalid_bundle_stream_signing_key", func(e map[string][]byte) {
			var cfg server.Config
			if err := json.Unmarshal(e["config/controller.json"], &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.StreamSigningKeyFile = original.StreamSigningKeyFile
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			e["config/controller.json"] = raw
		}, 0600},
		{"node-carriage", "unexpected_bundle_contents", nil, 0600},
	} {
		t.Run("archive-"+tc.name, func(t *testing.T) {
			entries, modes := maps.Clone(controllerEntries), controllerBundleAllowedFiles
			if tc.name == "node-carriage" {
				entries, modes = maps.Clone(workerEntries), nodeBundleAllowedFiles
				entries["tls/stream-signing.key"] = seed
			}
			if tc.edit != nil {
				tc.edit(entries)
			}
			bundle := writeBundle(t, entries, modes, tc.mode)
			target := filepath.Join(root, "rejected")
			runClusterStreamCommand(t, env, tc.code, "join", "--bundle", bundle, "--dir", target)
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("bundle validation touched the target directory")
			}
		})
	}

	// Older unsigned controller bundles remain installable. A signed update
	// can provision the previously absent seed but cannot remove it again.
	makeClusterUnsigned(t, primary)
	unsigned := filepath.Join(root, "unsigned.tar.gz")
	runClusterStreamCommand(t, env, "", "controller-bundle", "--cluster-dir", primary, "--advertise", "replica.example:8443", "--out", unsigned)
	dir := filepath.Join(root, "replica")
	runClusterStreamCommand(t, env, "", "join", "--bundle", unsigned, "--dir", dir)
	replicaKey := filepath.Join(dir, "tls", "stream-signing.key")
	if _, err := os.Lstat(replicaKey); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unsigned bundle installed a signing key")
	}
	args := []string{"join", "--bundle", replicaBundle, "--dir", dir, "--update"}
	runClusterStreamCommand(t, env, "", append(args, "--dry-run")...)
	if _, err := os.Lstat(replicaKey); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("update dry-run wrote a signing key")
	}
	runClusterStreamCommand(t, env, "", args...)
	assertStreamFileMode(t, replicaKey, 0600)
	runClusterStreamCommand(t, env, "bundle_custody_mismatch", "join", "--bundle", unsigned, "--dir", dir, "--update")
	if err := os.Remove(replicaKey); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hardSource, replicaKey); err != nil {
		t.Fatal(err)
	}
	runClusterStreamCommand(t, env, "untrusted_target_parent", append(args, "--dry-run")...)
}
