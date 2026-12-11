package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5"
)

func privatePublicationConfig(t *testing.T, cfg Config) Config {
	t.Helper()
	cfg.DataDir = t.TempDir()
	if err := os.Chmod(cfg.DataDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg.Nodes = append([]core.NodeConfig(nil), cfg.Nodes...)
	return cfg
}

func TestPublishedConfigurationJoinsTwoPrivateControllersAndSurvivesClose(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	ctx := context.Background()
	before, err := f.app.policy.db.ReadNodePolicy(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	cfg := privatePublicationConfig(t, f.app.cfg)
	other, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	if other.cfg.DataDir == f.app.cfg.DataDir {
		t.Fatal("controllers did not use independent private directories")
	}
	after, err := other.policy.db.ReadNodePolicy(ctx, "node-a")
	if err != nil || after != before {
		t.Fatalf("joining changed durable policy: before=%+v after=%+v err=%v", before, after, err)
	}
	created := f.create(http.StatusCreated)
	id := created["sandboxID"].(string)
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/sandboxes/"+id, nil)
	request.Header.Set("X-API-KEY", f.key)
	response := httptest.NewRecorder()
	other.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("closing one controller broke an existing SID on the other: status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/sandboxes/"+id, nil)
	request.Header.Set("X-API-KEY", f.key)
	response = httptest.NewRecorder()
	other.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("existing SID cleanup failed: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPublishedConfigurationStaleJoinRefusesBeforeApplyingPolicy(t *testing.T) {
	var armed atomic.Bool
	var applications atomic.Int32
	f := newControllerHTTPFixtureWithCapacity(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			if armed.Load() {
				applications.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 2)
	ctx := context.Background()
	before, err := f.app.policy.db.ReadNodePolicy(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	cfg := privatePublicationConfig(t, f.app.cfg)
	cfg.MaxSnapshots++
	armed.Store(true)
	app, err := New(ctx, cfg)
	if app != nil {
		app.Close()
	}
	if !errors.Is(err, store.ErrConfigurationConflict) {
		t.Fatalf("stale static configuration joined: %v", err)
	}
	after, err := f.app.policy.db.ReadNodePolicy(ctx, "node-a")
	if err != nil || after != before || applications.Load() != 0 {
		t.Fatalf("refused join altered desired/applied policy: before=%+v after=%+v applications=%d err=%v", before, after, applications.Load(), err)
	}
}

func TestPublishedConfigurationJoinDoesNotReplaceRegisteredIncarnation(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	ctx := context.Background()
	client := observerNodeClient(t, f)
	info, err := client.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// This stopped fixture has no native execution. Use the existing store
	// replacement seam to make the registered owner differ from real node Info.
	proof := configurationNodeProof(info)
	proof.Owner.Incarnation = "maintenance-replacement"
	proof.Heartbeat.Incarnation = proof.Owner.Incarnation
	proof.Quiescent = true
	receipt, err := f.app.policy.db.Configuration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.app.policy.db.RegisterPublishedNode(ctx, receipt.Revision, proof); err != nil {
		t.Fatal(err)
	}
	cfg := privatePublicationConfig(t, f.app.cfg)
	app, err := New(ctx, cfg)
	if app != nil {
		app.Close()
	}
	if err == nil {
		t.Fatal("normal join replaced the registered incarnation from observed Info")
	}
	node, err := f.app.policy.db.Node(ctx, "node-a")
	if err != nil || node.Incarnation != proof.Owner.Incarnation {
		t.Fatalf("normal join changed the registered owner: node=%+v err=%v", node, err)
	}
}

func TestPublicationRetainsReceiptAfterRegistrationFailureAndRecovers(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	ctx := context.Background()
	pg := testpg.New(t)
	cfg := f.app.cfg
	cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
	// Initialize only the real policy schema, then fail the distinct bootstrap
	// registration transaction without rolling back the publication decision.
	db, err := store.Open(ctx, store.Config{DataDir: cfg.DataDir, DSNFile: cfg.PostgresDSNFile, Schema: cfg.PostgresSchema})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	dsn, err := os.ReadFile(cfg.PostgresDSNFile)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ParseConfig(strings.TrimSpace(string(dsn)))
	if err != nil {
		t.Fatal("cannot parse fixture PostgreSQL connection")
	}
	connection.RuntimeParams["search_path"] = cfg.PostgresSchema
	sql, err := pgx.ConnectConfig(ctx, connection)
	if err != nil {
		t.Fatal("cannot connect to fixture PostgreSQL")
	}
	defer sql.Close(ctx)
	_, err = sql.Exec(ctx, `CREATE FUNCTION refuse_fixture_registration() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.incarnation = '' AND NEW.incarnation <> '' THEN RAISE EXCEPTION 'fixture registration refusal'; END IF; RETURN NEW; END $$;
CREATE TRIGGER refuse_fixture_registration BEFORE UPDATE ON cluster_nodes FOR EACH ROW EXECUTE FUNCTION refuse_fixture_registration()`)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := PublishConfiguration(ctx, cfg, 0)
	if err == nil || receipt.Revision != 1 || receipt.ID == "" || receipt.PreviousRevision != 0 {
		t.Fatalf("registration failure lost the committed receipt: receipt=%+v err=%v", receipt, err)
	}
	_, err = sql.Exec(ctx, `DROP TRIGGER refuse_fixture_registration ON cluster_nodes; DROP FUNCTION refuse_fixture_registration()`)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := PublishConfiguration(ctx, cfg, 0)
	if err != nil || recovered.Revision != receipt.Revision || recovered.ID != receipt.ID || recovered.PreviousRevision != receipt.PreviousRevision {
		t.Fatalf("retry did not recover the original decision: original=%+v retry=%+v err=%v", receipt, recovered, err)
	}
	app, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("recovered registration could not join: %v", err)
	}
	app.Close()
}

func TestPublicationHistoricalRetryDoesNotContactOwnersOrRestoreOldPolicy(t *testing.T) {
	var unavailable atomic.Bool
	var calls atomic.Int32
	f := newControllerHTTPFixtureWithCapacity(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverInfo(next, func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				calls.Add(1)
				http.Error(w, "owner retired", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 2)
	ctx := context.Background()
	cfg := privatePublicationConfig(t, f.app.cfg)
	cfg.MaxSnapshots++
	original, err := PublishConfiguration(ctx, cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	newer := cfg
	newer.MaxSnapshots++
	latest, err := PublishConfiguration(ctx, newer, original.Revision)
	if err != nil {
		t.Fatal(err)
	}
	// Stop the controller observer so only the retry can contact the owner.
	if err = f.app.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable.Store(true)
	recovered, err := PublishConfiguration(ctx, cfg, 1)
	if err != nil || recovered.Revision != original.Revision || recovered.ID != original.ID || calls.Load() != 0 {
		t.Fatalf("historical retry revalidated retired owners or lost receipt: recovered=%+v calls=%d err=%v", recovered, calls.Load(), err)
	}
	policy, err := openClusterPolicy(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()
	current, err := policy.db.Configuration(ctx)
	if err != nil || current.Revision != latest.Revision || current.ID != latest.ID {
		t.Fatalf("historical retry restored stale configuration: current=%+v err=%v", current, err)
	}
	view, err := policy.db.ReadNodePolicy(ctx, "node-a")
	if err != nil || view.Policy.MaxSnapshots != newer.MaxSnapshots {
		t.Fatalf("historical retry restored stale policy: view=%+v err=%v", view, err)
	}
}

func TestForceOfflineNodeEvictionRequiresDrainingAndUnreachable(t *testing.T) {
	var nodeBOffline atomic.Bool
	f := newControllerHTTPFixtureWithCapacity(t, func(index int, next http.Handler) http.Handler {
		if index != 1 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if nodeBOffline.Load() {
				http.Error(w, "node offline", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 2, 2)
	ctx := context.Background()

	// Create 2 sandboxes so both node-a and node-b have active work.
	_ = f.create(http.StatusCreated)
	_ = f.create(http.StatusCreated)

	removedCfg := privatePublicationConfig(t, f.app.cfg)
	removedCfg.Nodes = []core.NodeConfig{removedCfg.Nodes[0]}

	// 1. While node-b is reachable with active sandboxes, --force-offline MUST refuse.
	if _, err := PublishConfigurationWithOptions(ctx, removedCfg, 1, PublishOptions{ForceOfflineNodes: []string{"node-b"}}); !errors.Is(err, ErrForceOfflineNodeReachable) {
		t.Fatalf("expected ErrForceOfflineNodeReachable for live busy node, got %v", err)
	}

	// 2. Make node-b unreachable.
	nodeBOffline.Store(true)

	// 2a. Without --force-offline, removal fails waiting for ownership proof.
	if _, err := PublishConfiguration(ctx, removedCfg, 1); err == nil || !strings.Contains(err.Error(), "ownership proof unavailable") {
		t.Fatalf("expected ownership proof unavailable without force-offline, got %v", err)
	}

	// 2b. With --force-offline BEFORE draining, removal fails with ErrForceOfflineNotDraining.
	if _, err := PublishConfigurationWithOptions(ctx, removedCfg, 1, PublishOptions{ForceOfflineNodes: []string{"node-b"}}); !errors.Is(err, ErrForceOfflineNotDraining) {
		t.Fatalf("expected ErrForceOfflineNotDraining before drain, got %v", err)
	}

	// 3. Drain node-b via controller admin API while node-b is ALREADY offline.
	policyView, err := f.app.policy.db.ReadNodePolicy(ctx, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	drainBody := identifiedNodePolicyBody(t, "drain-offline-b", desiredPolicy{
		ID:           policyView.NodeID,
		Incarnation:  policyView.Incarnation,
		Revision:     int64(policyView.Policy.Version),
		MaxInstances: policyView.Policy.MaxInstances,
		MaxSnapshots: policyView.Policy.MaxSnapshots,
	})
	f.request(f.admin, http.MethodPost, "/internal/nodes/node-b/drain", drainBody, nil, http.StatusNoContent)

	// 4. Now --force-offline succeeds and removes node-b from PG.
	receipt, err := PublishConfigurationWithOptions(ctx, removedCfg, 1, PublishOptions{ForceOfflineNodes: []string{"node-b"}})
	if err != nil || receipt.Revision != 2 {
		t.Fatalf("force-offline eviction of drained dead node failed: receipt=%+v err=%v", receipt, err)
	}
	policy, err := openClusterPolicy(ctx, removedCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()
	if _, err := policy.db.Node(ctx, "node-b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("evicted node-b still in PG: %v", err)
	}
	if _, err := policy.db.Node(ctx, "node-a"); err != nil {
		t.Fatalf("healthy node-a missing after node-b eviction: %v", err)
	}
}
