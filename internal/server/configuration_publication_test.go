package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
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
	for _, test := range []struct{ name, disposition string }{
		{"busy", ""},
		{"authenticated-error", "operation_pending"},
		{"json-fence", "response_fence"},
		{"stale-incarnation", "response_fence"},
		{"tls-peer-role", "response_fence"},
		{"http-503", "response_uncertain"},
		{"closed-listener", "transport_uncertain"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var disruptNodeB atomic.Bool
			var nodeBIncarnation string
			f := newControllerHTTPFixtureWithCapacity(t, func(index int, next http.Handler) http.Handler {
				if index != 1 {
					return next
				}
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !disruptNodeB.Load() {
						next.ServeHTTP(w, r)
						return
					}
					switch test.name {
					case "authenticated-error":
						_, _ = fmt.Fprintf(w, `{"format":3,"owner":{"nodeId":"node-b","incarnation":%q,"generation":0},"code":"operation_pending","pending":true,"nativeStarted":true}`, nodeBIncarnation)
					case "json-fence":
						_, _ = w.Write([]byte(`{"format":3,"owner":{"nodeId":"node-b","incarnation":"wrong-incarnation","generation":0}}`))
					case "http-503":
						http.Error(w, "node offline", http.StatusServiceUnavailable)
					}
				})
			}, 2, 2)
			nodeBIncarnation = f.heartbeats[1].Incarnation
			ctx := context.Background()

			// Both nodes have active work before any failure is introduced.
			f.create(http.StatusCreated)
			f.create(http.StatusCreated)
			removedCfg := privatePublicationConfig(t, f.app.cfg)
			removedCfg.Nodes = removedCfg.Nodes[:1]
			opts := PublishOptions{ForceOfflineNodes: []string{"node-b"}}

			if test.name == "busy" {
				sandboxes := f.request(f.admin, http.MethodGet, "/internal/nodes/node-b/sandboxes", "", nil, http.StatusOK)
				if items, ok := sandboxes["items"].([]any); !ok || len(items) == 0 {
					t.Fatal("node-b must have an active sandbox to test busy removal")
				}
				if _, err := PublishConfigurationWithOptions(ctx, removedCfg, 1, opts); !errors.Is(err, ErrForceOfflineNodeReachable) {
					t.Fatalf("expected reachable refusal before drain, got %v", err)
				}
			}

			offline := test.name == "http-503" || test.name == "closed-listener"
			if offline {
				if test.name == "closed-listener" {
					f.nodes[1].Close()
				} else {
					disruptNodeB.Store(true)
				}
				node := f.app.cfg.Nodes[1]
				client, err := remoteOwnerClient(removedCfg, node, core.ExecutionOwner{NodeID: node.ID, Incarnation: nodeBIncarnation, Generation: 1})
				if err != nil {
					t.Fatal(err)
				}
				_, err = nodeagent.ProveQuiescent(ctx, client)
				client.Close()
				var disposition *nodeagent.Error
				if !errors.As(err, &disposition) || disposition.Code != test.disposition || disposition.AuthenticatedDisposition() {
					t.Fatalf("expected an uncertain offline probe (%s), got %v", test.disposition, err)
				}
				if _, err := PublishConfiguration(ctx, removedCfg, 1); err == nil || !strings.Contains(err.Error(), "ownership proof unavailable") {
					t.Fatalf("expected ownership proof unavailable without force-offline, got %v", err)
				}
				if _, err := PublishConfigurationWithOptions(ctx, removedCfg, 1, opts); !errors.Is(err, ErrForceOfflineNotDraining) {
					t.Fatalf("expected ErrForceOfflineNotDraining before drain, got %v", err)
				}
			}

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
			drained, err := f.app.policy.db.Node(ctx, "node-b")
			if err != nil || drained.State != core.NodeDraining {
				t.Fatalf("expected durable drain before testing removal, got state=%q err=%v", drained.State, err)
			}

			switch test.name {
			case "authenticated-error", "json-fence":
				disruptNodeB.Store(true)
			case "stale-incarnation", "tls-peer-role":
				// Change only the isolated fixture's registered route. The proof
				// uses the real worker's authorization and TLS handshake.
				address, incarnation := drained.Address, drained.Incarnation
				if test.name == "stale-incarnation" {
					incarnation = "stale-incarnation"
				} else {
					address = f.nodes[0].URL
				}
				conn, err := store.ReadPostgresConfig(removedCfg.PostgresDSNFile)
				if err != nil {
					t.Fatal("cannot read fixture PostgreSQL config")
				}
				conn.RuntimeParams["search_path"] = removedCfg.PostgresSchema
				db, err := pgx.ConnectConfig(ctx, conn)
				if err != nil {
					t.Fatal("cannot connect to fixture PostgreSQL")
				}
				defer db.Close(ctx)
				tag, err := db.Exec(ctx, `UPDATE cluster_nodes SET address=$1, incarnation=$2 WHERE id=$3`, address, incarnation, drained.ID)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("could not change fixture owner route: %v", err)
				}
			}

			receipt, err := PublishConfigurationWithOptions(ctx, removedCfg, 1, opts)
			if offline {
				if err != nil || receipt.Revision != 2 {
					t.Fatalf("force-offline eviction of drained offline node failed: receipt=%+v err=%v", receipt, err)
				}
			} else {
				reachable := test.name == "busy" || test.name == "authenticated-error"
				if err == nil || receipt.Revision != 0 || errors.Is(err, ErrForceOfflineNodeReachable) != reachable {
					t.Fatalf("expected eviction refusal (reachable error=%t): receipt=%+v err=%v", reachable, receipt, err)
				}
				if test.disposition != "" {
					var disposition *nodeagent.Error
					if !errors.As(err, &disposition) || disposition.Code != test.disposition || disposition.AuthenticatedDisposition() != reachable {
						t.Fatalf("expected disposition %s (authenticated=%t), got %v", test.disposition, reachable, err)
					}
				}
			}

			node, err := f.app.policy.db.Node(ctx, "node-b")
			if offline {
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("evicted node-b still in PG: %v", err)
				}
			} else if err != nil || node.State != core.NodeDraining {
				t.Fatalf("refused eviction changed node-b: state=%q err=%v", node.State, err)
			}
			if _, err := f.app.policy.db.Node(ctx, "node-a"); err != nil {
				t.Fatalf("healthy node-a missing after attempted node-b eviction: %v", err)
			}
		})
	}
}
