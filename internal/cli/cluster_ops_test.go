package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestClusterPostgresHAParticipatingControllersShareVaultKey(t *testing.T) {
	pg := testpg.New(t)
	t.Setenv("CELLGLEN_SECRETS_KEY_FILE", "")
	ctx := context.Background()
	primaryDir := filepath.Join(pg.DataDir, "primary")
	nodeDir := filepath.Join(pg.DataDir, "node")
	nodeBundle := filepath.Join(pg.DataDir, "node.tar.gz")
	bundle := filepath.Join(pg.DataDir, "controller.tar.gz")
	run := func(args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		if exit := runCluster(ctx, args, "table", &out, &diag); exit != 0 {
			t.Fatalf("cluster %s failed: exit=%d %s", args[0], exit, &diag)
		}
	}
	load := func(dir string) server.Config {
		t.Helper()
		cfg, err := server.Load(filepath.Join(dir, "config", "controller.json"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	run("init", "--dir", primaryDir, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", pg.DSNFile, "--postgres-schema", pg.Schema)

	// The worker is a minimal mTLS protocol peer; both controllers and the policy
	// and encrypted vault tables are real. No native guest is needed to observe
	// the decrypted credential crossing the node command boundary.
	peer := httptest.NewUnstartedServer(nil)
	t.Cleanup(peer.Close)
	const nodeID = "ha-worker"
	run("node-bundle", "--cluster-dir", primaryDir, "--node-id", nodeID, "--advertise", peer.Listener.Addr().String(), "--out", nodeBundle)
	run("join", "--bundle", nodeBundle, "--dir", nodeDir)
	nodeCfg, err := nodeagent.Load(filepath.Join(nodeDir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if peer.TLS, err = nodeagent.ServerTLS(nodeCfg.TLS); err != nil {
		t.Fatal(err)
	}
	peer.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	owner := core.ExecutionOwner{NodeID: nodeID, Incarnation: "ha-worker-incarnation", Generation: 1}
	info := nodeagent.NodeInfo{
		Owner: owner, RouteTag: core.ExecutionRouteTag(nodeID, owner.Incarnation, nodeCfg.ClusterID),
		PoolIdentity: "ha-physical-pool", NativeHomeIdentity: "ha-native-home",
		PortMin: nodeCfg.PortMin, PortMax: nodeCfg.PortMax, MaxInstances: nodeCfg.MaxInstances, MaxSnapshots: nodeCfg.MaxSnapshots,
		Heartbeat: core.NodeHeartbeat{
			ID: nodeID, Incarnation: owner.Incarnation, TemplateID: nodeCfg.TemplateID, Accepting: true,
			CPUCount: nodeCfg.Worker.CPUCount, MemoryMB: nodeCfg.Worker.MemoryMB, DiskSizeMB: nodeCfg.Worker.DiskSizeMB,
		},
	}
	observed := make(chan string, 4)
	peer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Operation string
			Create    *nodeagent.CreateRequest
		}
		if r.URL.Path != "/v1/commands" || json.NewDecoder(r.Body).Decode(&q) != nil {
			http.Error(w, "invalid command", http.StatusBadRequest)
			return
		}
		reply := struct {
			Format  int                 `json:"format"`
			Owner   core.ExecutionOwner `json:"owner"`
			Info    *nodeagent.NodeInfo `json:"info,omitempty"`
			Code    string              `json:"code,omitempty"`
			Cleaned bool                `json:"cleanupComplete,omitempty"`
		}{Format: 3, Owner: owner}
		switch q.Operation {
		case "info":
			reply.Owner.Generation = 0
			reply.Info = &info
		case "policy":
		case "create":
			reply.Code, reply.Cleaned = "node_capacity", true
			if q.Create != nil {
				defer egressbroker.ClearDynamicRoutes(q.Create.DynamicCredentials)
				for _, route := range q.Create.DynamicCredentials {
					if route.Host == "provider.example.test" {
						select {
						case observed <- string(route.Headers["Authorization"]):
						default:
							t.Error("unexpected extra credential deliveries")
						}
					}
				}
			}
		default:
			reply.Code, reply.Cleaned = "not_found", true
		}
		_ = json.NewEncoder(w).Encode(reply)
	})
	peer.StartTLS()

	primaryCfg := load(primaryDir)
	if receipt, err := server.PublishConfiguration(ctx, primaryCfg, 0); err != nil || receipt.Revision != 1 {
		t.Fatalf("initial PostgreSQL publication revision=%d: %v", receipt.Revision, err)
	}
	open := func(cfg server.Config) (*httptest.Server, func()) {
		t.Helper()
		app, err := server.New(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := httptest.NewServer(app)
		closeController := func() {
			endpoint.Close()
			if err := app.Close(); err != nil {
				t.Errorf("closing controller: %v", err)
			}
		}
		t.Cleanup(closeController)
		return endpoint, closeController
	}
	primary, _ := open(primaryCfg)
	apiKey, err := os.ReadFile(filepath.Join(primaryDir, "client", "api-key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(apiKey)
	request := func(app *httptest.Server, path, body string) (int, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, app.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-API-KEY", string(bytes.TrimSpace(apiKey)))
		resp, err := app.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, raw
	}
	const initial, rotated = "fixture-initial", "fixture-rotated"
	status, raw := request(primary, "/secrets", `{"name":"provider","value":"`+initial+`"}`)
	var secret server.SecretInfo
	if err := json.Unmarshal(raw, &secret); status != http.StatusCreated || err != nil || secret.SecretID == "" {
		t.Fatalf("primary secret create failed: HTTP %d, decode error=%v", status, err)
	}

	run("controller-bundle", "--cluster-dir", primaryDir, "--advertise", "127.0.0.2:8443", "--out", bundle)
	join := func(name string) server.Config {
		dir := filepath.Join(pg.DataDir, name)
		run("join", "--bundle", bundle, "--dir", dir)
		return load(dir)
	}
	replicaCfg := join("replica")
	replica, closeReplica := open(replicaCfg)
	const create = `{"templateID":"base","network":{"allowOut":["provider.example.test"],"rules":{"provider.example.test":[{"transform":{"headers":{"Authorization":"Bearer ${e2b.secrets.provider}"}}}]}}}`
	assertResolved := func(want string) {
		t.Helper()
		status, _ := request(replica, "/v2/sandboxes", create)
		select {
		case got := <-observed:
			if got != "Bearer "+want {
				t.Fatal("execution peer received the wrong vault value")
			}
		default:
			t.Fatalf("replica did not send the resolved credential to its node: HTTP %d", status)
		}
	}
	assertResolved(initial)
	if status, _ := request(primary, "/secrets/"+secret.SecretID, `{"value":"`+rotated+`"}`); status != http.StatusOK {
		t.Fatalf("primary secret rotation failed: HTTP %d", status)
	}
	assertResolved(rotated)

	replicaDir := filepath.Dir(replicaCfg.DataDir)
	bindingPath := filepath.Join(replicaCfg.DataDir, "postgres-state.json")
	binding, err := os.ReadFile(bindingPath)
	if err != nil {
		t.Fatal(err)
	}
	closeReplica()
	replica, closeReplica = open(load(replicaDir))
	assertResolved(rotated)

	closeReplica()
	run("join", "--bundle", bundle, "--dir", replicaDir, "--update")
	if after, err := os.ReadFile(bindingPath); err != nil || !bytes.Equal(after, binding) {
		t.Fatalf("controller update did not preserve PostgreSQL binding: %v", err)
	}
	replica, _ = open(load(replicaDir))
	assertResolved(rotated)

	unsharedCfg := join("unshared")
	if err := os.Remove(filepath.Join(unsharedCfg.DataDir, "secrets.key")); err != nil {
		t.Fatal(err)
	}
	key, err := server.EnsureSecretsKeyInDir(unsharedCfg.DataDir)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	unshared, _ := open(unsharedCfg)
	status, raw = request(unshared, "/v2/sandboxes", create)
	if status != http.StatusBadRequest || !bytes.Contains(raw, []byte("secret resolution failed")) || len(observed) != 0 {
		t.Fatalf("controller with an independent key did not fail closed: HTTP %d", status)
	}
}

func setupClusterOpsFixture(t *testing.T, nodeIDs ...string) (string, string) {
	t.Helper()
	root := t.TempDir()
	ctrlDir := filepath.Join(root, "controller")
	pgDir := filepath.Join(root, "pg")
	if err := os.MkdirAll(pgDir, 0700); err != nil {
		t.Fatal(err)
	}
	pgDSN := filepath.Join(pgDir, "pg.dsn")
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen:super-secret-pg-pass@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if exit := runCluster(context.Background(), []string{
		"init", "--dir", ctrlDir, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", pgDSN, "--cluster-id", "ops-cluster",
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("cluster init failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	for i, nid := range nodeIDs {
		out.Reset()
		diag.Reset()
		bundle := filepath.Join(root, nid+".tar.gz")
		adv := "127.0.0.1:" + string(rune('0'+9)) + string(rune('0'+4)) + string(rune('0'+4)) + string(rune('0'+i+1))
		if exit := runCluster(context.Background(), []string{
			"node-bundle", "--cluster-dir", ctrlDir, "--node-id", nid, "--advertise", adv, "--out", bundle,
		}, "json", &out, &diag); exit != 0 {
			t.Fatalf("node-bundle %s failed: exit=%d out=%s diag=%s", nid, exit, out.String(), diag.String())
		}
	}
	return ctrlDir, pgDSN
}

func TestClusterStatusTableJSONAndDrift(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2")

	// 1. Unpublished cluster (PG revision 0, empty PG nodes) reports drift in JSON & aligned table.
	unpublishedEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{Revision: 0}, nil
		},
	}
	var out, diag bytes.Buffer
	exit := runClusterWithEnv(context.Background(), []string{"status", "--dir", ctrlDir}, "json", &out, &diag, unpublishedEnv)
	if exit != 0 {
		t.Fatalf("cluster status json failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	var env struct {
		Status string              `json:"status"`
		Data   clusterStatusResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Status != "succeeded" || env.Data.PublishedRevision != 0 || !env.Data.Drift || env.Data.ConfigNodeCount != 2 || env.Data.StoreNodeCount != 0 {
		t.Fatalf("unexpected unpublished status: %+v", env.Data)
	}

	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"status", "--dir", ctrlDir}, "table", &out, &diag, unpublishedEnv)
	if exit != 0 {
		t.Fatalf("cluster status table failed: exit=%d diag=%s", exit, diag.String())
	}
	tbl := out.String()
	for _, want := range []string{"0 (unpublished)", "drift detected", "ID", "ADDRESS", "STATE", "MAX_INSTANCES", "POLICY_REV", "INCARNATION", "w1", "w2", "unpublished"} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("cluster status table missing %q:\n%s", want, tbl)
		}
	}

	// 2. Published synced cluster reports in-sync and displays policy versions & incarnations.
	cfg, err := server.Load(filepath.Join(ctrlDir, "config", "controller.json"))
	if err != nil {
		t.Fatal(err)
	}
	pgNodes := make([]clusterPGNode, 0, len(cfg.Nodes))
	for i, n := range cfg.Nodes {
		pgNodes = append(pgNodes, clusterPGNode{
			ID:            n.ID,
			Address:       n.Address,
			TemplateID:    n.TemplateID,
			MaxInstances:  n.MaxInstances,
			PortMin:       n.PortMin,
			PortMax:       n.PortMax,
			CPUCount:      n.CPUCount,
			MemoryMB:      n.MemoryMB,
			DiskSizeMB:    n.DiskSizeMB,
			Incarnation:   "inc-" + n.ID,
			State:         "ready",
			PolicyVersion: uint64(i + 2),
		})
	}
	syncedEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{Revision: 3, PublicationID: "pub-3", Nodes: pgNodes}, nil
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"status", "--dir", ctrlDir}, "json", &out, &diag, syncedEnv)
	if exit != 0 {
		t.Fatalf("synced status failed: exit=%d out=%s", exit, out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.PublishedRevision != 3 || env.Data.Drift || env.Data.StoreNodeCount != 2 || env.Data.Nodes[0].PolicyVersion != 2 || env.Data.Nodes[0].Incarnation != "inc-w1" {
		t.Fatalf("unexpected synced status: %+v", env.Data)
	}

	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"status", "--dir", ctrlDir}, "table", &out, &diag, syncedEnv)
	if exit != 0 || !strings.Contains(out.String(), "3 (published)") || !strings.Contains(out.String(), "in-sync") || !strings.Contains(out.String(), "inc-w1") {
		t.Fatalf("unexpected synced table: exit=%d out=%s", exit, out.String())
	}

	// 3. PG error redaction: never leak embedded DSN passwords.
	errEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{}, errors.New("dial tcp: postgres://cellglen:super-secret-pg-pass@db:5432 failed")
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"status", "--dir", ctrlDir}, "table", &out, &diag, errEnv)
	if exit != 8 || strings.Contains(diag.String(), "super-secret-pg-pass") || !strings.Contains(diag.String(), "postgres_unavailable") {
		t.Fatalf("expected secret-free postgres_unavailable (exit 8), got exit=%d diag=%s", exit, diag.String())
	}
	if got := sanitizeClusterPGError(&pgconn.PgError{Code: "42P01", Message: "secret-detail"}).Error(); got != "postgres query failed (SQLSTATE 42P01)" {
		t.Fatalf("unexpected PgError sanitization: %q", got)
	}
}

func TestClusterPublishAutoRevisionDryRunAndErrors(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2")

	// 1. Dry-run reads PG status, reports diff, and NEVER calls publishConfig.
	calledPublish := false
	dryEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{
				Revision: 4,
				Nodes: []clusterPGNode{
					{ID: "w1", Address: "https://127.0.0.1:9441", MaxInstances: 16},
					{ID: "w-old", Address: "https://127.0.0.1:9449", MaxInstances: 16},
				},
			}, nil
		},
		publishConfig: func(_ context.Context, _ server.Config, _ uint64) (store.ConfigurationPublication, error) {
			calledPublish = true
			return store.ConfigurationPublication{}, nil
		},
	}
	var out, diag bytes.Buffer
	exit := runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir, "--dry-run"}, "json", &out, &diag, dryEnv)
	if exit != 0 || calledPublish {
		t.Fatalf("dry-run failed or invoked publish: exit=%d called=%v out=%s", exit, calledPublish, out.String())
	}
	var pubEnv struct {
		Status string               `json:"status"`
		Data   clusterPublishResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &pubEnv); err != nil {
		t.Fatal(err)
	}
	if !pubEnv.Data.DryRun || pubEnv.Data.CurrentRevision != 4 || pubEnv.Data.ExpectedRevision != 4 ||
		strings.Join(pubEnv.Data.AddedNodes, ",") != "w2" || strings.Join(pubEnv.Data.RemovedNodes, ",") != "w-old" {
		t.Fatalf("unexpected dry-run diff: %+v", pubEnv.Data)
	}

	// 2. Auto-revision publish passes current PG revision (4) when --expected-revision omitted.
	var gotExpected uint64
	okEnv := clusterOpsEnv{
		readPGStatus: dryEnv.readPGStatus,
		publishConfig: func(_ context.Context, _ server.Config, exp uint64) (store.ConfigurationPublication, error) {
			gotExpected = exp
			return store.ConfigurationPublication{ID: "pub-5", Revision: 5}, nil
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir}, "table", &out, &diag, okEnv)
	if exit != 0 || gotExpected != 4 || !strings.Contains(out.String(), "published revision:   5") || !strings.Contains(out.String(), "sudo cellglen service restart --name controller") {
		t.Fatalf("auto-rev publish failed: exit=%d exp=%d out=%s diag=%s", exit, gotExpected, out.String(), diag.String())
	}

	// 3. Explicit --expected-revision overrides PG revision.
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir, "--expected-revision", "9"}, "json", &out, &diag, okEnv)
	if exit != 0 || gotExpected != 9 {
		t.Fatalf("explicit expected-revision failed: exit=%d gotExpected=%d out=%s", exit, gotExpected, out.String())
	}

	// 4. Error classifications & partial committed receipt preservation.
	for _, tc := range []struct {
		name     string
		err      error
		wantCode string
		wantHint string
		wantExit int
	}{
		{"controller_running", store.ErrInUse, "controller_running", "service stop --name controller", 5},
		{"revision_conflict", store.ErrConfigurationConflict, "revision_conflict", "cluster status", 5},
		{"quiescence", store.ErrOwnerMismatch, "node_not_quiescent", "cellglen node drain", 5},
		{"secret_redacted", errors.New("failed postgres://user:topsecret@host/db"), "publish_failed", "configuration publication failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eEnv := clusterOpsEnv{
				readPGStatus: dryEnv.readPGStatus,
				publishConfig: func(_ context.Context, _ server.Config, _ uint64) (store.ConfigurationPublication, error) {
					return store.ConfigurationPublication{}, tc.err
				},
			}
			var o, d bytes.Buffer
			got := runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir}, "table", &o, &d, eEnv)
			if got != tc.wantExit || !strings.Contains(d.String(), tc.wantCode) || !strings.Contains(d.String(), tc.wantHint) || strings.Contains(d.String(), "topsecret") {
				t.Fatalf("case %s: exit=%d diag=%q", tc.name, got, d.String())
			}
		})
	}

	// Partial committed receipt preserved in BOTH JSON and table stderr even if publish returned post-commit error.
	partialEnv := clusterOpsEnv{
		readPGStatus: dryEnv.readPGStatus,
		publishConfig: func(_ context.Context, _ server.Config, _ uint64) (store.ConfigurationPublication, error) {
			return store.ConfigurationPublication{ID: "pub-5", Revision: 5}, errors.New("post-commit close failed")
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir}, "json", &out, &diag, partialEnv)
	if exit != 1 || !strings.Contains(out.String(), `"publishedRevision":5`) || !strings.Contains(out.String(), `"pub-5"`) {
		t.Fatalf("expected committed revision preserved in JSON on post-commit error: exit=%d out=%s", exit, out.String())
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir}, "table", &out, &diag, partialEnv)
	if exit != 1 || !strings.Contains(diag.String(), "revision 5") || !strings.Contains(diag.String(), "pub-5") || !strings.Contains(diag.String(), "cellglen cluster status --dir "+ctrlDir) {
		t.Fatalf("expected committed revision and status guidance in table stderr on post-commit error: exit=%d diag=%q", exit, diag.String())
	}
}

func TestClusterNodeRemoveSafetyAndPublishOrdering(t *testing.T) {
	// 1. Single-node cluster refuses removing the last remaining node.
	singleDir, _ := setupClusterOpsFixture(t, "w1")
	singleCfgPath := filepath.Join(singleDir, "config", "controller.json")
	beforeSingle, err := os.ReadFile(singleCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	exit := runCluster(context.Background(), []string{"node-remove", "--cluster-dir", singleDir, "--node-id", "w1"}, "json", &out, &diag)
	if exit != 2 || !strings.Contains(out.String(), `"cannot_remove_last_node"`) {
		t.Fatalf("expected cannot_remove_last_node (exit 2), got exit=%d out=%s", exit, out.String())
	}
	afterSingle, _ := os.ReadFile(singleCfgPath)
	if !bytes.Equal(beforeSingle, afterSingle) {
		t.Fatal("controller.json modified on cannot_remove_last_node")
	}

	// 2. Two-node cluster tests: missing node, --expected-revision without --publish, --dry-run,
	//    --publish ErrOwnerMismatch leaves controller.json untouched, then --publish success, then local-only remove.
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2", "w3")
	cfgPath := filepath.Join(ctrlDir, "config", "controller.json")
	beforeBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "missing-node"}, "json", &out, &diag)
	if exit != 4 || !strings.Contains(out.String(), `"node_not_found"`) {
		t.Fatalf("expected node_not_found exit 4, got exit=%d out=%s", exit, out.String())
	}

	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--expected-revision", "2"}, "json", &out, &diag)
	if exit != 2 {
		t.Fatalf("expected exit 2 when --expected-revision used without --publish, got %d", exit)
	}

	// --dry-run does not mutate controller.json or call publishConfig.
	pubCalled := false
	dryEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{Revision: 7}, nil
		},
		publishConfig: func(_ context.Context, _ server.Config, _ uint64) (store.ConfigurationPublication, error) {
			pubCalled = true
			return store.ConfigurationPublication{}, nil
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--publish", "--dry-run"}, "table", &out, &diag, dryEnv)
	if exit != 0 || pubCalled || !strings.Contains(out.String(), "expected revision 7") {
		t.Fatalf("node-remove dry-run failed: exit=%d pubCalled=%v out=%s", exit, pubCalled, out.String())
	}
	if cur, _ := os.ReadFile(cfgPath); !bytes.Equal(beforeBytes, cur) {
		t.Fatal("dry-run mutated controller.json")
	}

	// --publish with ErrOwnerMismatch (active sandboxes) MUST leave controller.json untouched and give drain hint!
	var seenCandidateNodes []string
	quiescentFailEnv := clusterOpsEnv{
		readPGStatus: dryEnv.readPGStatus,
		publishConfig: func(_ context.Context, candidate server.Config, exp uint64) (store.ConfigurationPublication, error) {
			if exp != 7 {
				t.Fatalf("expected auto-read revision 7, got %d", exp)
			}
			for _, n := range candidate.Nodes {
				seenCandidateNodes = append(seenCandidateNodes, n.ID)
			}
			return store.ConfigurationPublication{}, store.ErrOwnerMismatch
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--publish"}, "table", &out, &diag, quiescentFailEnv)
	if exit != 5 || !strings.Contains(diag.String(), "node_not_quiescent") || !strings.Contains(diag.String(), "cellglen node drain w3") {
		t.Fatalf("expected node_not_quiescent with drain hint, got exit=%d diag=%q", exit, diag.String())
	}
	if strings.Join(seenCandidateNodes, ",") != "w1,w2" {
		t.Fatalf("candidate config passed to PublishConfiguration wrong: %v", seenCandidateNodes)
	}
	if cur, _ := os.ReadFile(cfgPath); !bytes.Equal(beforeBytes, cur) {
		t.Fatal("controller.json was modified even though PublishConfiguration failed quiescence proof!")
	}

	// --publish success publishes first, then atomically updates controller.json.
	publishOKEnv := clusterOpsEnv{
		readPGStatus: dryEnv.readPGStatus,
		publishConfig: func(_ context.Context, candidate server.Config, exp uint64) (store.ConfigurationPublication, error) {
			if exp != 7 || len(candidate.Nodes) != 2 {
				t.Fatalf("unexpected publish args: exp=%d nodes=%d", exp, len(candidate.Nodes))
			}
			return store.ConfigurationPublication{ID: "pub-8", Revision: 8}, nil
		},
	}
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--publish"}, "table", &out, &diag, publishOKEnv)
	if exit != 0 || !strings.Contains(out.String(), "published revision:   8") || !strings.Contains(out.String(), "service restart --name controller") || !strings.Contains(out.String(), "gateway-bundle") {
		t.Fatalf("node-remove --publish failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	reloaded, err := server.Load(cfgPath)
	if err != nil || len(reloaded.Nodes) != 2 {
		t.Fatalf("controller.json reload after --publish remove failed: err=%v nodes=%d", err, len(reloaded.Nodes))
	}

	// Without --publish removes w2 locally and instructs operator to run cluster publish.
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w2"}, "table", &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "cellglen cluster publish --dir "+ctrlDir) {
		t.Fatalf("local-only node-remove failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	reloaded, err = server.Load(cfgPath)
	if err != nil || len(reloaded.Nodes) != 1 || reloaded.Nodes[0].ID != "w1" {
		t.Fatalf("expected only w1 remaining, got err=%v nodes=%+v", err, reloaded.Nodes)
	}
}

func TestClusterForceOfflineEvictionCLI(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2", "w3")
	cfgPath := filepath.Join(ctrlDir, "config", "controller.json")
	beforeBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	readPG := func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
		return clusterPGSnapshot{Revision: 3}, nil
	}

	// 1. --force-offline requires --publish.
	var out, diag bytes.Buffer
	exit := runCluster(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--force-offline"}, "table", &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "--force-offline requires --publish") {
		t.Fatalf("expected exit 2 requiring --publish, got exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// 2. ErrForceOfflineNotDraining leaves controller.json untouched with drain hint.
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--publish", "--force-offline"}, "table", &out, &diag, clusterOpsEnv{
		readPGStatus: readPG,
		publishConfigWithOptions: func(_ context.Context, _ server.Config, _ uint64, opts server.PublishOptions) (store.ConfigurationPublication, error) {
			if strings.Join(opts.ForceOfflineNodes, ",") != "w3" {
				t.Fatalf("unexpected forceOfflineNodes: %v", opts.ForceOfflineNodes)
			}
			return store.ConfigurationPublication{}, server.ErrForceOfflineNotDraining
		},
	})
	if exit != 5 || !strings.Contains(diag.String(), "node_not_draining") || !strings.Contains(diag.String(), "cellglen node drain w3") {
		t.Fatalf("expected node_not_draining exit 5, got exit=%d diag=%q", exit, diag.String())
	}
	if cur, _ := os.ReadFile(cfgPath); !bytes.Equal(beforeBytes, cur) {
		t.Fatal("controller.json modified on ErrForceOfflineNotDraining")
	}

	// 3. ErrForceOfflineNodeReachable leaves controller.json untouched.
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--publish", "--force-offline"}, "table", &out, &diag, clusterOpsEnv{
		readPGStatus: readPG,
		publishConfigWithOptions: func(_ context.Context, _ server.Config, _ uint64, _ server.PublishOptions) (store.ConfigurationPublication, error) {
			return store.ConfigurationPublication{}, server.ErrForceOfflineNodeReachable
		},
	})
	if exit != 5 || !strings.Contains(diag.String(), "node_reachable_not_quiescent") ||
		!strings.Contains(diag.String(), "reachable but did not prove quiescence") {
		t.Fatalf("expected node_reachable_not_quiescent exit 5 with a quiescence hint, got exit=%d diag=%q", exit, diag.String())
	}
	if cur, _ := os.ReadFile(cfgPath); !bytes.Equal(beforeBytes, cur) {
		t.Fatal("controller.json modified on ErrForceOfflineNodeReachable")
	}

	// 4. --publish --force-offline success forwards ForceOfflineNodes and writes controller.json.
	var gotForce []string
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"node-remove", "--cluster-dir", ctrlDir, "--node-id", "w3", "--publish", "--force-offline"}, "table", &out, &diag, clusterOpsEnv{
		readPGStatus: readPG,
		publishConfigWithOptions: func(_ context.Context, _ server.Config, exp uint64, opts server.PublishOptions) (store.ConfigurationPublication, error) {
			if exp != 3 {
				t.Fatalf("expected rev 3, got %d", exp)
			}
			gotForce = opts.ForceOfflineNodes
			return store.ConfigurationPublication{ID: "pub-4", Revision: 4}, nil
		},
	})
	if exit != 0 || strings.Join(gotForce, ",") != "w3" || !strings.Contains(out.String(), "force-offline") {
		t.Fatalf("node-remove --publish --force-offline failed: exit=%d gotForce=%v out=%s diag=%s", exit, gotForce, out.String(), diag.String())
	}

	// 5. cluster publish --force-offline-node forwards node IDs cleanly.
	gotForce = nil
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{"publish", "--dir", ctrlDir, "--force-offline-node", "w3"}, "json", &out, &diag, clusterOpsEnv{
		readPGStatus: readPG,
		publishConfigWithOptions: func(_ context.Context, _ server.Config, _ uint64, opts server.PublishOptions) (store.ConfigurationPublication, error) {
			gotForce = opts.ForceOfflineNodes
			return store.ConfigurationPublication{ID: "pub-5", Revision: 5}, nil
		},
	})
	if exit != 0 || strings.Join(gotForce, ",") != "w3" {
		t.Fatalf("cluster publish --force-offline-node failed: exit=%d gotForce=%v out=%s diag=%s", exit, gotForce, out.String(), diag.String())
	}
}

func TestClusterGatewayBundleAutoIncarnation(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2")
	root := filepath.Dir(ctrlDir)
	makeClusterUnsigned(t, ctrlDir)

	// 1. Both incarnations returned by PG -> auto-filled with zero pending warnings!
	fullPGEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{
				Revision: 2,
				Nodes: []clusterPGNode{
					{ID: "w1", Incarnation: "inc-live-1"},
					{ID: "w2", Incarnation: "inc-live-2"},
				},
			}, nil
		},
	}
	b1 := filepath.Join(root, "gw-auto.tar.gz")
	var out, diag bytes.Buffer
	exit := runClusterWithEnv(context.Background(), []string{
		"gateway-bundle", "--cluster-dir", ctrlDir, "--advertise", "127.0.0.1:8444", "--out", b1,
	}, "json", &out, &diag, fullPGEnv)
	if exit != 0 {
		t.Fatalf("gateway-bundle auto-incarnation failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	var env struct {
		Data clusterGatewayBundleResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Data.PendingIncarnations) != 0 || len(env.Data.AutoFilledIncarnations) != 2 {
		t.Fatalf("expected 2 auto-filled incarnations and 0 pending when PG filled all incarnations, got %+v", env.Data)
	}
	entries := inspectTarEntries(t, b1)
	var gwCfg datagateway.Config
	if err := json.Unmarshal(entries["config/data-gateway.json"], &gwCfg); err != nil {
		t.Fatal(err)
	}
	gotInc := map[string]string{}
	for _, n := range gwCfg.Nodes {
		gotInc[n.ID] = n.Incarnation
	}
	if gotInc["w1"] != "inc-live-1" || gotInc["w2"] != "inc-live-2" {
		t.Fatalf("expected auto-filled incarnations, got %+v", gotInc)
	}

	// 2. Partial PG + explicit override: explicit --node-incarnation overrides PG, missing falls back to pending-w2.
	partialPGEnv := clusterOpsEnv{
		readPGStatus: func(_ context.Context, _ server.Config) (clusterPGSnapshot, error) {
			return clusterPGSnapshot{
				Revision: 2,
				Nodes: []clusterPGNode{
					{ID: "w1", Incarnation: "inc-from-pg"},
				},
			}, nil
		},
	}
	b2 := filepath.Join(root, "gw-partial.tar.gz")
	out.Reset()
	diag.Reset()
	exit = runClusterWithEnv(context.Background(), []string{
		"gateway-bundle", "--cluster-dir", ctrlDir, "--advertise", "127.0.0.1:8444",
		"--node-incarnation", "w1=inc-explicit", "--out", b2,
	}, "json", &out, &diag, partialPGEnv)
	if exit != 0 {
		t.Fatalf("gateway-bundle partial/override failed: exit=%d out=%s", exit, out.String())
	}
	entries2 := inspectTarEntries(t, b2)
	var gwCfg2 datagateway.Config
	if err := json.Unmarshal(entries2["config/data-gateway.json"], &gwCfg2); err != nil {
		t.Fatal(err)
	}
	gotInc2 := map[string]string{}
	for _, n := range gwCfg2.Nodes {
		gotInc2[n.ID] = n.Incarnation
	}
	if gotInc2["w1"] != "inc-explicit" || gotInc2["w2"] != "pending-w2" {
		t.Fatalf("expected explicit override + pending fallback, got %+v", gotInc2)
	}
}

func TestClusterInitAndDoctorPostgresTLSPolicy(t *testing.T) {
	root := t.TempDir()
	mkDSN := func(name, uri string) string {
		t.Helper()
		dir := filepath.Join(root, "pg-"+name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "pg.dsn")
		if err := os.WriteFile(p, []byte(uri+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Default strict rejects remote sslmode=disable without leaking password.
	weakDSN := mkDSN("weak", "postgres://cellglen:secret-weak-pass@10.0.0.5:5432/cellglen?sslmode=disable")
	var out, diag bytes.Buffer
	exit := runCluster(context.Background(), []string{
		"init", "--dir", filepath.Join(root, "ctrl-strict-fail"), "--advertise", "10.0.0.10:8443", "--postgres-dsn-file", weakDSN,
	}, "table", &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "invalid_postgres_dsn") || strings.Contains(diag.String(), "secret-weak-pass") {
		t.Fatalf("strict should reject remote sslmode=disable without leaking secret: exit=%d diag=%q", exit, diag.String())
	}

	// 2. Invalid --pg-tls-policy fails with exit 2.
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"init", "--dir", filepath.Join(root, "ctrl-bad-policy"), "--advertise", "10.0.0.10:8443", "--postgres-dsn-file", weakDSN, "--pg-tls-policy", "bogus",
	}, "table", &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "--pg-tls-policy") {
		t.Fatalf("expected invalid --pg-tls-policy exit 2, got exit=%d diag=%q", exit, diag.String())
	}

	// 3. --pg-tls-policy verify-ca accepts remote sslmode=verify-ca, stores postgresTlsPolicy, passes deploymentcheck & doctor cleanly.
	verifyCADSN := mkDSN("vca", "postgres://cellglen:secret-vca@10.0.0.5:5432/cellglen?sslmode=verify-ca")
	ctrlVCA := filepath.Join(root, "ctrl-vca")
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"init", "--dir", ctrlVCA, "--advertise", "10.0.0.10:8443", "--postgres-dsn-file", verifyCADSN, "--pg-tls-policy", "verify-ca",
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("verify-ca cluster init failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	vcaCfgPath := filepath.Join(ctrlVCA, "config", "controller.json")
	vcaCfg, err := server.Load(vcaCfgPath)
	if err != nil || vcaCfg.PostgresTLSPolicy != store.PostgresTLSVerifyCA {
		t.Fatalf("expected postgresTlsPolicy=verify-ca, got err=%v policy=%q", err, vcaCfg.PostgresTLSPolicy)
	}
	// Add and join a node so deploymentcheck validates cluster mode with verify-ca cleanly.
	w1VCABundle := filepath.Join(root, "w1-vca.tar.gz")
	w1VCADir := filepath.Join(root, "w1-vca-dir")
	out.Reset()
	if exit := runCluster(context.Background(), []string{
		"node-bundle", "--cluster-dir", ctrlVCA, "--node-id", "w1", "--advertise", "10.0.0.11:9443", "--out", w1VCABundle,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("node-bundle vca failed: %s", out.String())
	}
	out.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w1VCABundle, "--dir", w1VCADir,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("join vca failed: %s", out.String())
	}
	dc := deploymentcheck.Check(deploymentcheck.Options{
		Controller: vcaCfgPath,
		Nodes:      []string{filepath.Join(w1VCADir, "config", "node-agent.json")},
	})
	if !dc.OK {
		t.Fatalf("deploymentcheck failed on verify-ca controller: %+v", dc.Problems)
	}
	vcaDoc := executeDoctor(doctorOptions{dir: ctrlVCA}, defaultDoctorEnv())
	if vcaDoc.Failed != 0 {
		t.Fatalf("expected verify-ca controller doctor 0 failed, got failed=%d checks=%+v", vcaDoc.Failed, vcaDoc.Checks)
	}
	foundVCAPass := false
	for _, c := range vcaDoc.Checks {
		if c.Name == "postgres_dsn_file" && c.Status == "pass" && strings.Contains(c.Detail, "policy=verify-ca") {
			foundVCAPass = true
		}
		if c.Name == "postgres_tls_policy" {
			t.Fatalf("verify-ca should not emit postgres_tls_policy warning: %+v", c)
		}
	}
	if !foundVCAPass {
		t.Fatalf("expected postgres_dsn_file pass with policy=verify-ca, got %+v", vcaDoc.Checks)
	}

	// 4. --pg-tls-policy insecure accepts remote sslmode=disable, stores postgresTlsPolicy, and doctor emits non-fatal warn!
	ctrlIns := filepath.Join(root, "ctrl-insecure")
	out.Reset()
	diag.Reset()
	exit = runCluster(context.Background(), []string{
		"init", "--dir", ctrlIns, "--advertise", "10.0.0.10:8443", "--postgres-dsn-file", weakDSN, "--pg-tls-policy", "insecure",
	}, "json", &out, &diag)
	if exit != 0 {
		t.Fatalf("insecure cluster init failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	insCfg, err := server.Load(filepath.Join(ctrlIns, "config", "controller.json"))
	if err != nil || insCfg.PostgresTLSPolicy != store.PostgresTLSInsecure {
		t.Fatalf("expected postgresTlsPolicy=insecure, got err=%v policy=%q", err, insCfg.PostgresTLSPolicy)
	}
	insDoc := executeDoctor(doctorOptions{dir: ctrlIns}, defaultDoctorEnv())
	if insDoc.Failed != 0 {
		t.Fatalf("expected insecure controller doctor 0 failed, got failed=%d checks=%+v", insDoc.Failed, insDoc.Checks)
	}
	foundWarn := false
	for _, c := range insDoc.Checks {
		if c.Name == "postgres_tls_policy" && c.Status == "warn" {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected postgres_tls_policy warn check, got %+v", insDoc.Checks)
	}
}

func TestClusterJoinUpdatePreservesRuntimeStateAndRejectsMismatch(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2")
	root := filepath.Dir(ctrlDir)
	w1Bundle1 := filepath.Join(root, "w1-v1.tar.gz")
	w1Bundle2 := filepath.Join(root, "w1-v2.tar.gz")
	w2Bundle := filepath.Join(root, "w2.tar.gz")

	var out, diag bytes.Buffer
	if exit := runCluster(context.Background(), []string{
		"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w1", "--advertise", "10.0.0.11:9443", "--max-instances", "16", "--out", w1Bundle1,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("node-bundle w1 v1 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w2", "--advertise", "10.0.0.12:9443", "--out", w2Bundle,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("node-bundle w2 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	nodeDir := filepath.Join(root, "joined-w1")
	// 1. --update on uninitialized directory fails cleanly.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w1Bundle1, "--dir", nodeDir, "--update",
	}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"update_target_uninitialized"`) {
		t.Fatalf("expected update_target_uninitialized exit 2, got exit=%d out=%s", exit, out.String())
	}

	// 2. Initial join succeeds.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w1Bundle1, "--dir", nodeDir,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("initial join failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// Drop sentinel runtime data inside state/ and templates/ that MUST survive --update.
	sentinelState := filepath.Join(nodeDir, "state", "agent.sqlite.sentinel")
	sentinelTpl := filepath.Join(nodeDir, "templates", "base.sentinel")
	if err := os.WriteFile(sentinelState, []byte("keep-state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinelTpl, []byte("keep-tpl"), 0644); err != nil {
		t.Fatal(err)
	}
	oldCert, err := os.ReadFile(filepath.Join(nodeDir, "tls", "node.crt"))
	if err != nil {
		t.Fatal(err)
	}

	// 3. Re-sign w1 bundle with fresh cert + updated max-instances=32.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w1", "--advertise", "10.0.0.11:9443", "--max-instances", "32", "--out", w1Bundle2,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("node-bundle w1 v2 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// 4. Plain join without --update still rejects non-empty dir.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w1Bundle2, "--dir", nodeDir,
	}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"target_dir_not_empty"`) {
		t.Fatalf("expected target_dir_not_empty without --update, got exit=%d out=%s", exit, out.String())
	}

	// 5. --update with mismatched node bundle (w2 into w1 dir) MUST fail with bundle_identity_mismatch.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w2Bundle, "--dir", nodeDir, "--update",
	}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"bundle_identity_mismatch"`) {
		t.Fatalf("expected bundle_identity_mismatch, got exit=%d out=%s", exit, out.String())
	}

	// 6. --update --dry-run succeeds without modifying cert.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w1Bundle2, "--dir", nodeDir, "--update", "--dry-run",
	}, "table", &out, &diag); exit != 0 || !strings.Contains(out.String(), "Dry-run cluster join --update") {
		t.Fatalf("join --update --dry-run failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if curCert, _ := os.ReadFile(filepath.Join(nodeDir, "tls", "node.crt")); !bytes.Equal(oldCert, curCert) {
		t.Fatal("dry-run modified node.crt")
	}

	// 7. Live --update refreshes config + cert and preserves state/ and templates/.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", w1Bundle2, "--dir", nodeDir, "--update",
	}, "table", &out, &diag); exit != 0 || !strings.Contains(out.String(), "runtime state preserved") {
		t.Fatalf("join --update failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	newCert, err := os.ReadFile(filepath.Join(nodeDir, "tls", "node.crt"))
	if err != nil || bytes.Equal(oldCert, newCert) {
		t.Fatalf("expected refreshed node.crt after --update: err=%v same=%v", err, bytes.Equal(oldCert, newCert))
	}
	cfgBytes, err := os.ReadFile(filepath.Join(nodeDir, "config", "node-agent.json"))
	if err != nil || !strings.Contains(string(cfgBytes), `"maxInstances": 32`) {
		t.Fatalf("expected updated maxInstances=32 in node-agent.json: err=%v", err)
	}
	if got, err := os.ReadFile(sentinelState); err != nil || string(got) != "keep-state" {
		t.Fatalf("state sentinel lost during --update: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(sentinelTpl); err != nil || string(got) != "keep-tpl" {
		t.Fatalf("template sentinel lost during --update: err=%v got=%q", err, string(got))
	}

	// 8. World-readable bundle (0644) is refused with unsafe_bundle_permissions.
	badPermBundle := filepath.Join(root, "w1-world.tar.gz")
	if rawB, err := os.ReadFile(w1Bundle2); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(badPermBundle, rawB, 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badPermBundle, 0644)
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", badPermBundle, "--dir", nodeDir, "--update",
	}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"unsafe_bundle_permissions"`) {
		t.Fatalf("expected unsafe_bundle_permissions for 0644 bundle, got exit=%d out=%s", exit, out.String())
	}

	// 9. An operator's previous HTTP declaration and range are not slot custody.
	configPath := filepath.Join(nodeDir, "config", "node-agent.json")
	cfg, err := nodeagent.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.HTTPPorts = []int{8080}
	raw, err := json.Marshal(cfg)
	if err != nil || os.WriteFile(configPath, raw, 0600) != nil {
		t.Fatal("could not install previous HTTP declaration")
	}
	for _, slots := range []string{"65", "64"} {
		bundle := filepath.Join(root, "w1-"+slots+".tar.gz")
		out.Reset()
		if exit := runCluster(t.Context(), []string{
			"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w1", "--advertise", "10.0.0.11:9443", "--port-min", "25000", "--port-max", "25199", "--slots", slots, "--out", bundle,
		}, "json", &out, &diag); exit != 0 {
			t.Fatalf("node-bundle: exit=%d out=%s", exit, &out)
		}
		out.Reset()
		exit := runCluster(t.Context(), []string{"join", "--bundle", bundle, "--dir", nodeDir, "--update"}, "json", &out, &diag)
		if slots == "65" {
			if exit != 2 || !strings.Contains(out.String(), `"bundle_custody_mismatch"`) {
				t.Fatalf("changed slot authority: exit=%d out=%s", exit, &out)
			}
			continue
		}
		got, err := nodeagent.Load(configPath)
		if exit != 0 || err != nil || got.PortMin != 25000 || got.PortMax != 25199 || len(got.HTTPPorts) != 0 {
			t.Fatalf("port update: exit=%d err=%v out=%s", exit, err, &out)
		}
		if got, err := os.ReadFile(sentinelState); err != nil || string(got) != "keep-state" {
			t.Fatal("port update lost runtime state")
		}
	}
}

func TestDoctorCertExpiryChecks(t *testing.T) {
	// 1. Short-lived cert (10 days) triggers doctor warn with renewal guidance.
	root := t.TempDir()
	pgDir := filepath.Join(root, "pg")
	if err := os.MkdirAll(pgDir, 0700); err != nil {
		t.Fatal(err)
	}
	pgDSN := filepath.Join(pgDir, "pg.dsn")
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen:pw@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(root, "ctrl-short")
	var out, diag bytes.Buffer
	if exit := runCluster(context.Background(), []string{
		"init", "--dir", ctrlDir, "--advertise", "10.0.0.10:8443", "--postgres-dsn-file", pgDSN, "--cert-days", "10",
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("cluster init --cert-days 10 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	doc := executeDoctor(doctorOptions{dir: ctrlDir}, defaultDoctorEnv())
	foundWarn := false
	for _, c := range doc.Checks {
		if c.Name == "tls_material" && c.Status == "warn" && strings.Contains(c.Detail, "expires in") && strings.Contains(c.Fix, "join --update") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected tls_material warn for 10-day cert, got checks=%+v", doc.Checks)
	}

	// 2. Direct expiry check: valid now, warn within 30d, fail past NotAfter.
	certPath := filepath.Join(ctrlDir, "tls", "controller.crt")
	caPath := filepath.Join(ctrlDir, "tls", "cluster-ca.crt")
	env := defaultDoctorEnv()
	st, detail := checkDoctorCertExpiry([]string{certPath, caPath}, env, time.Now())
	if st != "warn" || !strings.Contains(detail, "expires in") {
		t.Fatalf("expected warn for 10d cert: st=%s detail=%q", st, detail)
	}
	st, detail = checkDoctorCertExpiry([]string{certPath, caPath}, env, time.Now().Add(15*24*time.Hour))
	if st != "fail" || !strings.Contains(detail, "expired at") {
		t.Fatalf("expected fail past expiry: st=%s detail=%q", st, detail)
	}
	st, detail = checkDoctorCertExpiry([]string{certPath, caPath}, env, time.Now().Add(-30*24*time.Hour))
	if st != "fail" || !strings.Contains(detail, "not valid until") {
		t.Fatalf("expected fail before NotBefore: st=%s detail=%q", st, detail)
	}
}

func TestDoctorIPForwardAndPortRangeOverlap(t *testing.T) {
	fakeEnv := func(ipFwd, portRange, reserved string) doctorEnv {
		return doctorEnv{
			readFile: func(p string) ([]byte, error) {
				switch p {
				case "/proc/sys/net/ipv4/ip_forward":
					return []byte(ipFwd), nil
				case "/proc/sys/net/ipv4/ip_local_port_range":
					return []byte(portRange), nil
				case "/proc/sys/net/ipv4/ip_local_reserved_ports":
					if reserved == "" {
						return nil, os.ErrNotExist
					}
					return []byte(reserved), nil
				default:
					return nil, os.ErrNotExist
				}
			},
		}
	}

	if c := checkDoctorIPForward(fakeEnv("1\n", "", "")); c.Status != "pass" {
		t.Fatalf("expected ip_forward=1 pass, got %+v", c)
	}
	if c := checkDoctorIPForward(fakeEnv("0\n", "", "")); c.Status != "warn" || !strings.Contains(c.Fix, "ip_forward=1") {
		t.Fatalf("expected ip_forward=0 warn, got %+v", c)
	}
	if c := checkDoctorPortRange(6000, 6999, fakeEnv("", "32768\t60999\n", "")); c.Status != "pass" {
		t.Fatalf("expected disjoint 6000..6999 against 32768..60999 pass, got %+v", c)
	}
	if c := checkDoctorPortRange(6000, 6999, fakeEnv("", "10000\t65000\n", "")); c.Status != "warn" || !strings.Contains(c.Fix, "ip_local_reserved_ports=15353,18080") {
		t.Fatalf("expected unreserved slot ports warn on 10000..65000, got %+v", c)
	}
	if c := checkDoctorPortRange(6000, 6999, fakeEnv("", "10000\t65000\n", "12000\n")); c.Status != "warn" || !strings.Contains(c.Fix, "ip_local_reserved_ports=12000,15353,18080") {
		t.Fatalf("expected warn preserving existing reserved ports, got %+v", c)
	}
	if c := checkDoctorPortRange(6000, 6999, fakeEnv("", "10000\t65000\n", "15353,18080\n")); c.Status != "pass" {
		t.Fatalf("expected pass when 15353,18080 reserved, got %+v", c)
	}
	if c := checkDoctorPortRange(6000, 6999, fakeEnv("", "10000\t65000\n", "15000-19000\n")); c.Status != "pass" {
		t.Fatalf("expected pass when 15000-19000 range reserved, got %+v", c)
	}
	if c := checkDoctorPortRange(40000, 40199, fakeEnv("", "32768\t60999\n", "")); c.Status != "warn" || !strings.Contains(c.Detail, "overlaps") {
		t.Fatalf("expected overlapping 40000..40199 warn, got %+v", c)
	}
	if c := checkDoctorPortRange(24000, 24199, fakeEnv("", "10000\t65000\n", "")); c.Status != "warn" || !strings.Contains(c.Detail, "overlaps") {
		t.Fatalf("expected overlapping 24000..24199 warn, got %+v", c)
	}

	// Neighbor table gc_thresh3 check: 1024 passes for 200 VMs, warns for 400 VMs with sysctl fix, 8192 passes for 400 VMs.
	neighEnv := func(v string) doctorEnv {
		return doctorEnv{
			readFile: func(p string) ([]byte, error) {
				if p == "/proc/sys/net/ipv4/neigh/default/gc_thresh3" {
					return []byte(v), nil
				}
				return nil, os.ErrNotExist
			},
		}
	}
	if c := checkDoctorNeighborTable(200, neighEnv("1024\n")); c.Status != "pass" {
		t.Fatalf("expected gc_thresh3=1024 pass for 200 VMs, got %+v", c)
	}
	if c := checkDoctorNeighborTable(400, neighEnv("1024\n")); c.Status != "warn" || !strings.Contains(c.Fix, "gc_thresh3=") {
		t.Fatalf("expected gc_thresh3=1024 warn for 400 VMs, got %+v", c)
	}
	if c := checkDoctorNeighborTable(400, neighEnv("8192\n")); c.Status != "pass" {
		t.Fatalf("expected gc_thresh3=8192 pass for 400 VMs, got %+v", c)
	}
}

func TestClusterCALifetimeRenewCertsRotateAPIKeyAndSystemdLimits(t *testing.T) {
	root := t.TempDir()
	pgDir := filepath.Join(root, "pg")
	if err := os.MkdirAll(pgDir, 0700); err != nil {
		t.Fatal(err)
	}
	pgDSN := filepath.Join(pgDir, "pg.dsn")
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen:pw@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(root, "ctrl")
	var out, diag bytes.Buffer
	if exit := runCluster(context.Background(), []string{
		"init", "--dir", ctrlDir, "--advertise", "10.0.0.10:8443", "--tls-host", "ctrl.internal", "--postgres-dsn-file", pgDSN, "--cert-days", "10",
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("cluster init failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// 1. Systemd unit has LimitNOFILE=1048576 and TasksMax=infinity.
	unitRaw, err := os.ReadFile(filepath.Join(ctrlDir, "config", "cellglen-controller.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unitRaw), "LimitNOFILE=1048576\n") || !strings.Contains(string(unitRaw), "TasksMax=infinity\n") {
		t.Fatalf("controller systemd unit missing LimitNOFILE/TasksMax:\n%s", string(unitRaw))
	}

	// 2. CA lives >= 10 years while leaf lives 10 days.
	caCert, err := readSingleLeafCert(filepath.Join(ctrlDir, "tls", "cluster-ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	leafBefore, err := readSingleLeafCert(filepath.Join(ctrlDir, "tls", "controller.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(caCert.NotAfter) < 3600*24*time.Hour {
		t.Fatalf("expected >=10-year CA, got NotAfter=%s", caCert.NotAfter)
	}
	if time.Until(leafBefore.NotAfter) > 12*24*time.Hour {
		t.Fatalf("expected 10-day leaf, got NotAfter=%s", leafBefore.NotAfter)
	}

	// 3. renew-certs renews leaf + operator cert for 365 days, preserves SANs, and turns doctor green!
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"renew-certs", "--dir", ctrlDir, "--cert-days", "365",
	}, "table", &out, &diag); exit != 0 || !strings.Contains(out.String(), "ctrl.internal") {
		t.Fatalf("renew-certs failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	leafAfter, err := readSingleLeafCert(filepath.Join(ctrlDir, "tls", "controller.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(leafAfter.NotAfter) < 360*24*time.Hour {
		t.Fatalf("renewed leaf did not extend to ~365d: %s", leafAfter.NotAfter)
	}
	doc := executeDoctor(doctorOptions{dir: ctrlDir}, defaultDoctorEnv())
	for _, c := range doc.Checks {
		if c.Name == "tls_material" && c.Status != "pass" {
			t.Fatalf("expected tls_material pass after renew-certs, got %+v", c)
		}
	}

	// 4. rotate-api-key dry-run does not mutate, then live rotate shifts apiKeySha256 -> previousApiKeySha256.
	cfgPath := filepath.Join(ctrlDir, "config", "controller.json")
	origCfg, err := server.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{"rotate-api-key", "--dir", ctrlDir, "--dry-run"}, "table", &out, &diag); exit != 0 {
		t.Fatalf("rotate-api-key dry-run failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if afterDry, _ := server.Load(cfgPath); afterDry.APIKeySHA256 != origCfg.APIKeySHA256 || afterDry.PreviousAPIKeySHA256 != "" {
		t.Fatal("rotate-api-key --dry-run modified controller.json")
	}

	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{"rotate-api-key", "--dir", ctrlDir}, "table", &out, &diag); exit != 0 {
		t.Fatalf("rotate-api-key failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	rotCfg, err := server.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if rotCfg.PreviousAPIKeySHA256 != origCfg.APIKeySHA256 || rotCfg.APIKeySHA256 == origCfg.APIKeySHA256 {
		t.Fatalf("unexpected rotated hashes: orig=%s new=%s prev=%s", origCfg.APIKeySHA256, rotCfg.APIKeySHA256, rotCfg.PreviousAPIKeySHA256)
	}
	rawKeyBytes, err := os.ReadFile(filepath.Join(ctrlDir, "client", "api-key"))
	if err != nil {
		t.Fatal(err)
	}
	rawKey := strings.TrimSpace(string(rawKeyBytes))
	sum := sha256.Sum256([]byte(rawKey))
	if hex.EncodeToString(sum[:]) != rotCfg.APIKeySHA256 {
		t.Fatal("client/api-key does not match rotated apiKeySha256")
	}
	// Raw key MUST NEVER be echoed to stdout/stderr.
	if strings.Contains(out.String(), rawKey) || strings.Contains(diag.String(), rawKey) {
		t.Fatal("rotate-api-key printed raw API key to stdout/stderr")
	}

	// 5. Replica controller-bundle inherits BOTH apiKeySha256 and previousApiKeySha256, and replica rejects renew-certs!
	repBundle := filepath.Join(root, "replica.tar.gz")
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"controller-bundle", "--cluster-dir", ctrlDir, "--advertise", "10.0.0.12:8443", "--out", repBundle,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("controller-bundle failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	repDir := filepath.Join(root, "replica")
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"join", "--bundle", repBundle, "--dir", repDir,
	}, "json", &out, &diag); exit != 0 {
		t.Fatalf("replica join failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	repCfg, err := server.Load(filepath.Join(repDir, "config", "controller.json"))
	if err != nil || repCfg.APIKeySHA256 != rotCfg.APIKeySHA256 || repCfg.PreviousAPIKeySHA256 != origCfg.APIKeySHA256 {
		t.Fatalf("replica did not inherit dual API key hashes: err=%v rep=%+v", err, repCfg)
	}
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{"renew-certs", "--dir", repDir}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"ca_private_key_not_present"`) {
		t.Fatalf("expected ca_private_key_not_present on replica dir, got exit=%d out=%s", exit, out.String())
	}

	// 6. --revoke-previous clears previousApiKeySha256 cleanly.
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{"rotate-api-key", "--dir", ctrlDir, "--revoke-previous"}, "table", &out, &diag); exit != 0 {
		t.Fatalf("rotate-api-key --revoke-previous failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	finalCfg, err := server.Load(cfgPath)
	if err != nil || finalCfg.PreviousAPIKeySHA256 != "" || finalCfg.APIKeySHA256 != rotCfg.APIKeySHA256 {
		t.Fatalf("revoke-previous failed: err=%v cfg=%+v", err, finalCfg)
	}

	// 7. renew-certs refuses --cert-days exceeding CA lifetime AND refuses corrupt operator.crt!
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"renew-certs", "--dir", ctrlDir, "--cert-days", "3650",
	}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"cert_days_exceeds_ca_lifetime"`) {
		t.Fatalf("expected cert_days_exceeds_ca_lifetime for 3650d past CA expiry, got exit=%d out=%s", exit, out.String())
	}
	opCertPath := filepath.Join(ctrlDir, "client", "operator.crt")
	origOpCert, err := os.ReadFile(opCertPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opCertPath, []byte("not-a-cert"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if exit := runCluster(context.Background(), []string{
		"renew-certs", "--dir", ctrlDir, "--cert-days", "30",
	}, "json", &out, &diag); exit != 2 || !strings.Contains(out.String(), `"invalid_operator_cert"`) {
		t.Fatalf("expected invalid_operator_cert on corrupt operator.crt, got exit=%d out=%s", exit, out.String())
	}
	_ = os.WriteFile(opCertPath, origOpCert, 0600)
}
