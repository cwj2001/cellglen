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

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
)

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

func TestClusterGatewayBundleAutoIncarnation(t *testing.T) {
	ctrlDir, _ := setupClusterOpsFixture(t, "w1", "w2")
	root := filepath.Dir(ctrlDir)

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
