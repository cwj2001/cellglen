package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

// This test uses real controllers and agents. There are no VM operations, so
// only the engine's profile and empty process inventory are needed.
type templateQoSStreamEngine struct {
	worker.Engine
	cfg worker.Config
}

func (e templateQoSStreamEngine) Config() worker.Config { return e.cfg }
func (templateQoSStreamEngine) RunningIDs(context.Context) (map[string]bool, error) {
	return nil, nil
}

func TestTemplateQoSCLIPostgresReplayAndNodeLKG(t *testing.T) {
	pg := testpg.New(t)
	t.Setenv("CELLGLEN_SECRETS_KEY_FILE", "")
	ctx := t.Context()
	primaryDir, nodeDir := filepath.Join(pg.DataDir, "primary"), filepath.Join(pg.DataDir, "node")
	bundle := filepath.Join(pg.DataDir, "node.tar.gz")
	const nodeID = "qos-worker"
	var agent atomic.Pointer[nodeagent.Agent]
	var nodeOnline atomic.Bool
	nodeOnline.Store(true)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !nodeOnline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		agent.Load().Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(peer.Close)
	clusterEnv := defaultClusterOpsEnv()
	runClusterStreamCommand(t, clusterEnv, "", "init", "--dir", primaryDir, "--advertise", "127.0.0.1:8443",
		"--postgres-dsn-file", pg.DSNFile, "--postgres-schema", pg.Schema)
	runClusterStreamCommand(t, clusterEnv, "", "node-bundle", "--cluster-dir", primaryDir, "--node-id", nodeID,
		"--advertise", peer.Listener.Addr().String(), "--out", bundle)
	runClusterStreamCommand(t, clusterEnv, "", "join", "--bundle", bundle, "--dir", nodeDir)
	cfg := loadStreamTestController(t, filepath.Join(primaryDir, "config", "controller.json"))
	cfg.NodeLabels = map[string]map[string]string{nodeID: {"track": "beta"}}
	nodeCfg, err := nodeagent.Load(filepath.Join(nodeDir, "config", "node-agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	nodeCfg.Worker.Templates = nil // No native template artifacts are needed for a policy-only test.
	nodeCfg.Worker.Home = t.TempDir()
	if err := os.Chmod(nodeCfg.Worker.Home, 0700); err != nil {
		t.Fatal(err)
	}
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	startNode := func() *nodeagent.Agent {
		t.Helper()
		a, err := nodeagent.New(nodeCfg, templateQoSStreamEngine{cfg: nodeCfg.Worker}, resources)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		agent.Store(a)
		return a
	}
	firstNode := startNode()
	peer.TLS, err = nodeagent.ServerTLS(nodeCfg.TLS)
	if err != nil {
		t.Fatal(err)
	}
	peer.StartTLS()
	if _, err := server.PublishConfiguration(ctx, cfg, 0); err != nil {
		t.Fatal(err)
	}

	var app atomic.Pointer[server.Server]
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) { app.Load().ServeHTTP(w, r) })
	profileBytes, err := os.ReadFile(h.config)
	if err != nil {
		t.Fatal(err)
	}
	var profiles profileFile
	if err := json.Unmarshal(profileBytes, &profiles); err != nil {
		t.Fatal(err)
	}
	p := profiles.Profiles[profiles.Current]
	p.ClusterID, p.ManagementKeyFile = cfg.ClusterID, filepath.Join(primaryDir, "client", "api-key")
	profiles.Profiles[profiles.Current] = p
	profileBytes, err = json.Marshal(profiles)
	if err != nil {
		t.Fatal(err)
	}
	writeStreamTestFile(t, h.config, profileBytes)
	startController := func() *server.Server {
		t.Helper()
		s, err := server.New(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		app.Store(s)
		return s
	}
	firstController := startController()

	run := func(revision uint64, input string, args ...string) {
		t.Helper()
		code, out, diag := runAdminCLI(t, h.config, profiles.Current, "json", input, args...)
		var reply struct {
			Data struct{ Revision uint64 } `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &reply); code != 0 || err != nil || reply.Data.Revision != revision {
			t.Fatalf("%v: exit=%d, expected revision %d, stdout=%q stderr=%q", args, code, revision, out, diag)
		}
	}
	const ceilings = `[{"templateId":"foo-dir","qos":{"driveRateLimit":{"opsPerSec":50}}},{"templateId":"bar.v1","qos":{"driveRateLimit":{"opsPerSec":100}}}]`
	publish := func(revision uint64, list string, target ...string) {
		t.Helper()
		raw := fmt.Sprintf(`{"schemaVersion":1,"clusterId":%q,"governance":{"templateQoS":%s}}`, cfg.ClusterID, list)
		run(revision, raw, append([]string{"policy", "publish", "--file", "-"}, target...)...)
	}
	checkList := func(p controlstreams.PolicyBundle, want string) {
		t.Helper()
		if p.Governance == nil {
			t.Fatalf("missing governance at revision %d", p.Revision)
		}
		raw, err := json.Marshal(p.Governance.TemplateQoS)
		if err != nil || string(raw) != want {
			t.Fatalf("revision %d: got %s (%v), want %s", p.Revision, raw, err, want)
		}
	}
	waitLKG := func(revision uint64, want string) controlstreams.PolicyBundle {
		t.Helper()
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var p controlstreams.PolicyBundle
			err := controlstreams.LoadLKG(nodeCfg.LKGDir, "policy-lkg.json", &p)
			if err == nil && p.Revision == revision {
				checkList(p, want)
				return p
			}
			select {
			case <-tick.C:
			case <-deadline.C:
				t.Fatalf("LKG did not reach revision %d: revision=%d, error=%v", revision, p.Revision, err)
			}
		}
	}
	// Force the first delivered bundle to come from replay, not from the
	// controller that accepted the CLI declaration.
	nodeOnline.Store(false)
	publish(1, ceilings, "--scope", "cluster")
	if err := firstController.Close(); err != nil {
		t.Fatal(err)
	}
	nodeOnline.Store(true)
	startController()
	initial := waitLKG(1, ceilings)

	publish(2, "[]", "--scope", "cluster")
	waitLKG(2, "[]")
	nodeOnline.Store(false)
	if err := firstNode.Close(); err != nil {
		t.Fatal(err)
	}
	restartedNode := startNode()
	var refused *nodeagent.Error
	if err := restartedNode.ApplyStreamPolicy(ctx, initial); !errors.As(err, &refused) || refused.Code != "stream_policy_rejected" {
		t.Fatalf("offline restart accepted a revision older than LKG: %v", err)
	}
	waitLKG(2, "[]")
	nodeOnline.Store(true)
	run(3, "", "policy", "rollback", "--revision", "1")
	waitLKG(3, ceilings)
	publish(4, "[]", "--scope", "canary", "--selector", "track=stable")
	waitLKG(4, ceilings)
	publish(5, "[]", "--scope", "canary", "--selector", "track=beta")
	waitLKG(5, "[]")

	readDir := t.TempDir()
	if err := os.Chmod(readDir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, store.Config{DataDir: readDir, DSNFile: pg.DSNFile, Schema: pg.Schema, TLSPolicy: cfg.PostgresTLSPolicy})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var head uint64
	if err := db.VisitPolicies(ctx, cfg.ClusterID, 0, func(entry controlstreams.PolicyLogEntry) error {
		head = entry.Revision
		switch head {
		case 1:
			checkList(entry.PolicyBundle, ceilings)
		case 2, 4, 5:
			checkList(entry.PolicyBundle, "[]")
		case 3:
			if entry.RollbackToRevision != 1 || entry.Governance != nil {
				t.Fatalf("rollback did not reference the original declaration: %+v", entry)
			}
		}
		return nil
	}); err != nil || head != 5 {
		t.Fatalf("unexpected PostgreSQL history head: %d (%v)", head, err)
	}
}
