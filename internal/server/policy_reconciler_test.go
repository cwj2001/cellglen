package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/jackc/pgx/v5"
)

// These regressions use published PG authority, authenticated node HTTP, and the
// existing controllerStateEngine. They do not qualify Native VM execution.
func policyReconcilerPeer(t *testing.T, original *controllerHTTPFixture, lease int) *controllerHTTPFixture {
	t.Helper()
	cfg := privatePublicationConfig(t, original.app.cfg)
	cfg.NodeLeaseSeconds = lease
	app, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	tlsConfig, err := app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(app)
	endpoint.TLS = tlsConfig
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	peer := *original
	peer.app, peer.server = app, endpoint
	if peer.app.cfg.DataDir == original.app.cfg.DataDir {
		t.Fatal("published controllers share their private data directory")
	}
	return &peer
}

func TestTieredDemotionReconcilesMissedDelivery(t *testing.T) {
	var unavailable atomic.Bool
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 1, func(c *Config) { c.NodeLeaseSeconds = 300 })
	peer := policyReconcilerPeer(t, f, 300)
	client := observerNodeClient(t, f)
	for _, tc := range []struct{ body, before, after string }{
		{`{"tieredDemotion":{"tier1MaxIdleDuration":"2m"}}`, "config_file", "persisted_policy"},
		{`{"tieredDemotion":null}`, "persisted_policy", "config_file"},
	} {
		unavailable.Store(true)
		f.request(f.admin, "POST", "/internal/nodes/node-a/policy", tc.body, nil, http.StatusServiceUnavailable)
		info, err := client.Info(t.Context())
		if err != nil || info.TieredDemotionSource != tc.before {
			t.Fatalf("failed delivery changed the observed source: %q, %v", info.TieredDemotionSource, err)
		}
		unavailable.Store(false)
		if err := peer.app.reconcilePoliciesOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		info, err = client.Info(t.Context())
		if err != nil || info.TieredDemotionSource != tc.after || observerAdminNode(t, peer).TieredDemotionSource != tc.after {
			t.Fatalf("peer failed to redeliver %s: %q, %v", tc.body, info.TieredDemotionSource, err)
		}
	}
}

func policyReconcilerSQL(t *testing.T, f *controllerHTTPFixture) *pgx.Conn {
	t.Helper()
	dsn, err := os.ReadFile(f.app.cfg.PostgresDSNFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(strings.TrimSpace(string(dsn)))
	if err != nil {
		t.Fatal("cannot parse fixture PostgreSQL connection")
	}
	cfg.RuntimeParams["search_path"] = f.app.cfg.PostgresSchema
	connection, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal("cannot connect to fixture PostgreSQL")
	}
	t.Cleanup(func() { connection.Close(context.Background()) })
	return connection
}

func policyReconcilerExec(t *testing.T, connection *pgx.Conn, query string, args ...any) {
	t.Helper()
	if _, err := connection.Exec(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func policyReconcilerActionCount(t *testing.T, connection *pgx.Conn) int {
	t.Helper()
	var count int
	if err := connection.QueryRow(context.Background(), "SELECT count(*) FROM node_policy_actions").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func policyReconcilerDesired(t *testing.T, f *controllerHTTPFixture, index int) desiredPolicy {
	t.Helper()
	view := *f
	view.heartbeats = f.heartbeats[index : index+1]
	return readDesiredNodePolicy(t, &view)
}

func policyReconcilerNodeClient(t *testing.T, f *controllerHTTPFixture, index int) *nodeagent.Client {
	t.Helper()
	client, err := remoteOwnerClient(f.app.cfg, f.app.cfg.Nodes[index], core.ExecutionOwner{
		NodeID: f.heartbeats[index].ID, Incarnation: f.heartbeats[index].Incarnation, Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func policyReconcilerSnapshot(t *testing.T, f *controllerHTTPFixture) ([]nodePolicyTarget, []store.NodePolicySnapshot, store.ConfigurationPublication) {
	t.Helper()
	nodes := f.app.router.nodes()
	targets := make([]nodePolicyTarget, len(nodes))
	f.app.router.mu.RLock()
	for index, n := range nodes {
		targets[index] = captureNodePolicyTarget(n)
	}
	f.app.router.mu.RUnlock()
	publication, err := f.app.policy.db.Configuration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := f.app.policy.db.ReadConfigurationPolicies(context.Background(), publication)
	if err != nil {
		t.Fatal(err)
	}
	return targets, rows, publication
}

func policyReconcilerSweep(t *testing.T, f *controllerHTTPFixture) {
	t.Helper()
	if err := f.app.reconcilePoliciesOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func policyReconcilerAwaitState(t *testing.T, f *controllerHTTPFixture, id, state string) core.Node {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for {
		for _, node := range observerAdminNodes(t, f) {
			if node.ID == id && string(node.State) == state {
				return node
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("published owner %s never became %s", id, state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func policyReconcilerRequireRealPolicy(t *testing.T, client *nodeagent.Client, desired desiredPolicy) nodeagent.NodeInfo {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for {
		info, err := client.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.PolicyVersion == uint64(desired.Revision) && info.MaxInstances == desired.MaxInstances &&
			info.MaxSnapshots == desired.MaxSnapshots && info.Heartbeat.Accepting == (desired.State == "ready") {
			return info
		}
		if time.Now().After(deadline) {
			t.Fatalf("real node did not retain complete desired policy: info=%+v desired=%+v", info, desired)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func policyReconcilerRequireHistoryUnknown(t *testing.T, f *controllerHTTPFixture, actionID string) {
	t.Helper()
	history := f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/"+actionID, "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "unknown" || history["relevance"] != "current" {
		t.Fatalf("generic convergence invented original action application evidence: %+v", history)
	}
}

func policyReconcilerRefuseActionStorage(t *testing.T, connection *pgx.Conn) {
	t.Helper()
	policyReconcilerExec(t, connection, `CREATE FUNCTION refuse_reconciler_action() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture action storage unavailable'; END $$;
CREATE TRIGGER refuse_reconciler_action BEFORE INSERT ON node_policy_actions FOR EACH ROW EXECUTE FUNCTION refuse_reconciler_action()`)
}

func policyReconcilerRestoreActionStorage(t *testing.T, connection *pgx.Conn) {
	t.Helper()
	policyReconcilerExec(t, connection, `DROP TRIGGER refuse_reconciler_action ON node_policy_actions; DROP FUNCTION refuse_reconciler_action()`)
}

func TestPolicyReconcilerDiscoversCommittedDrainAfterControllerCloses(t *testing.T) {
	for _, periodic := range []bool{false, true} {
		name := "single-sweep"
		if periodic {
			name = "background"
		}
		t.Run(name, func(t *testing.T) {
			var unavailable atomic.Bool
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				policy := interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
					if unavailable.Load() {
						http.Error(w, "policy delivery unavailable", http.StatusServiceUnavailable)
						return
					}
					next.ServeHTTP(w, r)
				})
				return interceptObserverInfo(policy, func(w http.ResponseWriter, r *http.Request) {
					if unavailable.Load() {
						http.Error(w, "owner temporarily unavailable", http.StatusServiceUnavailable)
						return
					}
					next.ServeHTTP(w, r)
				})
			}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds, cfg.MaxSnapshots = 300, 7 })
			original := f.create(http.StatusCreated)["sandboxID"].(string)
			before, err := f.app.owned(context.Background(), original)
			if err != nil {
				t.Fatal(err)
			}
			lease := 300
			if periodic {
				lease = 3
			}
			peer := policyReconcilerPeer(t, f, lease)
			connection := policyReconcilerSQL(t, peer)
			initial := readDesiredNodePolicy(t, f)
			unavailable.Store(true)
			f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain",
				identifiedNodePolicyBody(t, "departed-controller-drain", initial), nil, http.StatusNoContent)
			committed := readDesiredNodePolicy(t, f)
			want := initial
			want.Revision++
			want.State = "draining"
			if committed != want || policyReconcilerActionCount(t, connection) != 1 {
				t.Fatal("original controller did not commit exactly one complete drain decision")
			}
			if err := f.app.Close(); err != nil {
				t.Fatal(err)
			}
			if !periodic {
				policyReconcilerSweep(t, peer)
			}
			policyReconcilerAwaitState(t, peer, initial.ID, "draining")
			peer.create(http.StatusServiceUnavailable)
			peer.request(peer.public, http.MethodGet, "/sandboxes/"+original, "", nil, http.StatusOK)
			policyReconcilerRequireHistoryUnknown(t, peer, "departed-controller-drain")
			unavailable.Store(false)
			if !periodic {
				policyReconcilerSweep(t, peer)
			}
			client := policyReconcilerNodeClient(t, peer, 0)
			info := policyReconcilerRequireRealPolicy(t, client, committed)
			if info.Owner != before.Owner {
				t.Fatal("policy discovery replaced the execution owner")
			}
			requireControllerResourceReady(t, peer.resources, peer.app.cfg.Worker)
			instance, err := client.Create(context.Background(), nodeagent.CreateRequest{
				TemplateID: peer.app.cfg.TemplateID, StorageBindingID: peer.app.cfg.DefaultStorageBindingID,
				TimeoutSeconds: peer.app.cfg.DefaultTimeoutSeconds,
			})
			if err == nil {
				peer.request(peer.public, http.MethodDelete, "/sandboxes/"+instance.ID, "", nil, http.StatusNoContent)
				t.Fatal("real node admitted execution after discovering the committed drain")
			}
			if !nodeagent.NotAccepted(err) {
				t.Fatalf("real node did not give a definite admission refusal: %v", err)
			}
			peer.create(http.StatusServiceUnavailable)
			peer.request(peer.public, http.MethodGet, "/sandboxes/"+original, "", nil, http.StatusOK)
			after, err := peer.app.owned(context.Background(), original)
			if err != nil || after.ID != before.ID || after.Owner != before.Owner || after.AccessToken != before.AccessToken || !after.CreatedAt.Equal(before.CreatedAt) {
				t.Fatal("convergence recreated or replaced the original SID")
			}
			if readDesiredNodePolicy(t, peer) != committed || policyReconcilerActionCount(t, connection) != 1 {
				t.Fatal("convergence created a policy revision or administrative action")
			}
			policyReconcilerRequireHistoryUnknown(t, peer, "departed-controller-drain")
			peer.request(peer.public, http.MethodDelete, "/sandboxes/"+original, "", nil, http.StatusNoContent)
		})
	}
}

func TestPolicyReconcilerReadyNeedsExactACKAndIgnoresDelayedLowerSnapshot(t *testing.T) {
	var unavailable, hold, held atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "policy delivery unavailable", http.StatusServiceUnavailable)
				return
			}
			response := httptest.NewRecorder()
			next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
			if hold.Load() && held.CompareAndSwap(false, true) {
				close(entered)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			writeObserverResponse(w, response)
		})
	}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds, cfg.MaxSnapshots = 300, 7 })
	t.Cleanup(unblock)
	peer := policyReconcilerPeer(t, f, 300)
	readyTargets, readyRows, publication := policyReconcilerSnapshot(t, peer)
	f.state(0, "drain")
	policyReconcilerSweep(t, peer)
	drained := readDesiredNodePolicy(t, peer)
	drainTargets, drainRows, _ := policyReconcilerSnapshot(t, peer)
	// Replay a real older ready observation only after the newer drain applied.
	peer.app.router.reconcilePolicyViews(readyTargets, readyRows, publication)
	if observerAdminNode(t, peer).State != core.NodeDraining {
		t.Fatal("delayed lower ready snapshot undid newer desired drain")
	}
	peer.create(http.StatusServiceUnavailable)
	unavailable.Store(true)
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+drained.ID+"/ready",
		identifiedNodePolicyBody(t, "later-legitimate-ready", drained), nil, http.StatusServiceUnavailable)
	ready := readDesiredNodePolicy(t, f)
	want := drained
	want.Revision++
	want.State = "ready"
	if ready != want {
		t.Fatal("legitimate ready did not retain its complete newer desired policy")
	}
	unavailable.Store(false)
	hold.Store(true)
	done := make(chan error, 1)
	go func() { done <- peer.app.reconcilePoliciesOnce(context.Background()) }()
	awaitObserverEvent(t, entered)
	// The actual node is ready, but its exact ACK has not reached B. A mere
	// desired ready projection must not let B select this owner yet.
	client := policyReconcilerNodeClient(t, peer, 0)
	policyReconcilerRequireRealPolicy(t, client, ready)
	peer.create(http.StatusServiceUnavailable)
	unblock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("ready convergence did not join its acknowledged delivery")
	}
	peer.app.router.reconcilePolicyViews(drainTargets, drainRows, publication)
	requireControllerResourceReady(t, peer.resources, peer.app.cfg.Worker)
	id := peer.create(http.StatusCreated)["sandboxID"].(string)
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	peer.request(peer.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
	if readDesiredNodePolicy(t, peer) != ready {
		t.Fatal("delayed drain snapshot rewrote newer ready PG policy")
	}
	policyReconcilerRequireHistoryUnknown(t, peer, "later-legitimate-ready")
}

func TestPolicyReconcilerPreservesOriginalUnknownAcrossMatchingReadySnapshot(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	initial := readDesiredNodePolicy(t, f)
	connection := policyReconcilerSQL(t, f)
	policyReconcilerRefuseActionStorage(t, connection)
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain",
		identifiedNodePolicyBody(t, "uncertain-original-drain", initial), nil, http.StatusServiceUnavailable)
	policyReconcilerRestoreActionStorage(t, connection)
	if readDesiredNodePolicy(t, f) != initial {
		t.Fatal("storage-failure prerequisite unexpectedly committed a different desired policy")
	}
	policyReconcilerSweep(t, f)
	client := policyReconcilerNodeClient(t, f, 0)
	policyReconcilerRequireRealPolicy(t, client, initial)
	if observerAdminNode(t, f).State != core.NodeDraining {
		t.Fatal("matching ready snapshot guessed away original local policy uncertainty")
	}
	f.create(http.StatusServiceUnavailable)
	f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	f.request(f.admin, http.MethodGet, "/internal/node-policy-actions/uncertain-original-drain", "", nil, http.StatusNotFound)
	if policyReconcilerActionCount(t, connection) != 0 {
		t.Fatal("snapshot reconciliation fabricated an administrative decision")
	}
	// Only the original identified action reentry may resolve its local guard.
	f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain",
		identifiedNodePolicyBody(t, "uncertain-original-drain", initial), nil, http.StatusNoContent)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestPolicyReconcilerIsolatesInvalidOwnerSnapshot(t *testing.T) {
	for _, mismatch := range []string{"missing-node", "incarnation", "pool", "missing-pool", "home", "missing-home", "missing-policy", "profile", "snapshot-limit", "equal-revision-conflict"} {
		t.Run(mismatch, func(t *testing.T) {
			f := newControllerHTTPFixtureConfigured(t, nil, 2, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
			id := f.create(http.StatusCreated)["sandboxID"].(string)
			original, err := f.app.owned(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			affected, healthy := f.ownerAndOtherNode(original.Owner)
			initial := policyReconcilerDesired(t, f, affected)
			originalReady := identifiedNodePolicyBody(t, "before-directory-conflict", initial)
			f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/ready", originalReady, nil, http.StatusNoContent)
			peer := policyReconcilerPeer(t, f, 300)
			connection := policyReconcilerSQL(t, peer)
			nodeID := f.heartbeats[affected].ID
			switch mismatch {
			case "missing-node":
				policyReconcilerExec(t, connection, "DELETE FROM node_policy WHERE node_id=$1", nodeID)
				policyReconcilerExec(t, connection, "DELETE FROM cluster_nodes WHERE id=$1", nodeID)
			case "incarnation":
				policyReconcilerExec(t, connection, "UPDATE cluster_nodes SET incarnation='replacement-owner' WHERE id=$1", nodeID)
			case "pool":
				policyReconcilerExec(t, connection, "UPDATE node_policy SET pool_identity='replacement-pool' WHERE node_id=$1", nodeID)
			case "missing-pool":
				policyReconcilerExec(t, connection, "UPDATE node_policy SET pool_identity='' WHERE node_id=$1", nodeID)
			case "home":
				policyReconcilerExec(t, connection, "UPDATE node_policy SET native_home_identity='replacement-home' WHERE node_id=$1", nodeID)
			case "missing-home":
				policyReconcilerExec(t, connection, "UPDATE node_policy SET native_home_identity='' WHERE node_id=$1", nodeID)
			case "missing-policy":
				policyReconcilerExec(t, connection, "DELETE FROM node_policy WHERE node_id=$1", nodeID)
			case "profile":
				policyReconcilerExec(t, connection, "UPDATE cluster_nodes SET memory=memory+1 WHERE id=$1", nodeID)
			case "snapshot-limit":
				policyReconcilerExec(t, connection, "UPDATE node_policy SET max_snapshots=max_snapshots+1 WHERE node_id=$1", nodeID)
			case "equal-revision-conflict":
				policyReconcilerExec(t, connection, "UPDATE cluster_nodes SET state='draining' WHERE id=$1", nodeID)
			}
			policyReconcilerSweep(t, peer)
			// Historical success is not authority to adopt a changed owner or
			// clear a definite directory inconsistency without maintenance.
			peer.request(peer.admin, http.MethodPost, "/internal/nodes/"+nodeID+"/ready", originalReady, nil, http.StatusNoContent)
			for _, node := range observerAdminNodes(t, peer) {
				if node.ID == nodeID && node.State != core.NodeDraining || node.ID == f.heartbeats[healthy].ID && node.State != core.NodeReady {
					t.Fatalf("snapshot inconsistency was not isolated to its installed owner: %+v", node)
				}
			}
			peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
			var createdIDs []string
			for range 2 {
				requireControllerResourceReady(t, peer.resources, peer.app.cfg.Worker)
				created := peer.create(http.StatusCreated)["sandboxID"].(string)
				createdIDs = append(createdIDs, created)
				instance, err := peer.app.owned(context.Background(), created)
				if err != nil || instance.Owner.NodeID != f.heartbeats[healthy].ID {
					t.Fatal("invalid owner was selected or healthy owner lost admission")
				}
			}
			// The healthy node is full; the affected node still has a free slot.
			// A success here would expose accidental readmission of that owner.
			peer.create(http.StatusServiceUnavailable)
			client := policyReconcilerNodeClient(t, peer, affected)
			// Routine Info is advisory cached placement evidence, not a custody
			// proof. The authenticated proof reads current admission and policy
			// under the authority lock without changing either.
			// The original live instance must still prevent a quiescence proof.
			info, err := nodeagent.ProveQuiescent(context.Background(), client)
			if err != nil || info.Owner != original.Owner || !info.Heartbeat.Accepting || info.Quiescent {
				placement, placementErr := json.Marshal(info.Placement)
				t.Fatalf("snapshot inconsistency changed the real owner instead of cordoning its controller projection: err=%v owner=%+v wantOwner=%+v heartbeat=%+v quiescent=%t policyVersion=%d maxInstances=%d maxSnapshots=%d placement=%s placementErr=%v",
					err, info.Owner, original.Owner, info.Heartbeat, info.Quiescent, info.PolicyVersion, info.MaxInstances, info.MaxSnapshots, placement, placementErr)
			}
			if policyReconcilerActionCount(t, connection) != 1 {
				t.Fatal("inconsistent snapshot or historical replay created another administrative action")
			}
			for _, created := range createdIDs {
				peer.request(peer.public, http.MethodDelete, "/sandboxes/"+created, "", nil, http.StatusNoContent)
			}
			peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
			peer.request(peer.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
		})
	}
}

func TestPolicyReconcilerDelayedACKCannotUndoNewerOrUnknownPolicy(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		name := "newer-drain"
		if unknown {
			name = "original-policy-unknown"
		}
		t.Run(name, func(t *testing.T) {
			var unavailable, hold, held atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
				return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
					if unavailable.Load() {
						http.Error(w, "policy delivery unavailable", http.StatusServiceUnavailable)
						return
					}
					response := httptest.NewRecorder()
					next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: response, writer: w}, r)
					if hold.Load() && held.CompareAndSwap(false, true) {
						close(entered)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
					}
					writeObserverResponse(w, response)
				})
			}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
			t.Cleanup(unblock)
			id := f.create(http.StatusCreated)["sandboxID"].(string)
			peer := policyReconcilerPeer(t, f, 300)
			initial := readDesiredNodePolicy(t, f)
			unavailable.Store(true)
			f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/ready",
				identifiedNodePolicyBody(t, "delayed-convergence-ready", initial), nil, http.StatusServiceUnavailable)
			ready := readDesiredNodePolicy(t, f)
			unavailable.Store(false)
			hold.Store(true)
			done := make(chan error, 1)
			go func() { done <- peer.app.reconcilePoliciesOnce(context.Background()) }()
			awaitObserverEvent(t, entered)
			var connection *pgx.Conn
			if unknown {
				connection = policyReconcilerSQL(t, peer)
				policyReconcilerRefuseActionStorage(t, connection)
			}
			wantStatus := http.StatusNoContent
			if unknown {
				wantStatus = http.StatusServiceUnavailable
			}
			peer.request(peer.admin, http.MethodPost, "/internal/nodes/"+initial.ID+"/drain",
				identifiedNodePolicyBody(t, "intervening-local-drain", ready), nil, wantStatus)
			if unknown {
				policyReconcilerRestoreActionStorage(t, connection)
				// A second real PG read cannot resolve the original uncertainty,
				// even while an older successful ready ACK is still in flight.
				policyReconcilerSweep(t, peer)
			}
			newest := readDesiredNodePolicy(t, peer)
			before := observerAdminNode(t, peer)
			unblock()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("delayed policy delivery did not join after release")
			}
			after := observerAdminNode(t, peer)
			if after.State != core.NodeDraining || !after.LastHeartbeat.Equal(before.LastHeartbeat) {
				t.Fatal("old ready ACK cleared a newer drain/unknown guard or renewed freshness")
			}
			peer.create(http.StatusServiceUnavailable)
			peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
			if readDesiredNodePolicy(t, peer) != newest {
				t.Fatal("old ready ACK changed newer durable desired policy")
			}
			client := policyReconcilerNodeClient(t, peer, 0)
			policyReconcilerRequireRealPolicy(t, client, newest)
			history := peer.request(peer.admin, http.MethodGet, "/internal/node-policy-actions/delayed-convergence-ready", "", nil, http.StatusOK)
			if history["application"] != "unknown" {
				t.Fatal("generic late ACK was assigned to the original administrative action")
			}
			peer.request(peer.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
		})
	}
}

func TestPolicyReconcilerSweepCancellationJoinsBoundedActiveDeliveries(t *testing.T) {
	var unavailable, hold atomic.Bool
	entered, cancelled := make(chan int, 6), make(chan int, 6)
	f := newControllerHTTPFixtureConfigured(t, func(index int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "policy delivery unavailable", http.StatusServiceUnavailable)
				return
			}
			if hold.Load() {
				entered <- index
				<-r.Context().Done()
				cancelled <- index
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 6, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	// Both automatic loops remain dormant. This test isolates the actual
	// policy worker pool, without suppressing the fresh authenticated Info
	// that must precede every policy delivery.
	peer := policyReconcilerPeer(t, f, 300)
	initial := make([]desiredPolicy, len(f.heartbeats))
	bodies := make([]string, len(initial))
	unavailable.Store(true)
	for index := range initial {
		initial[index] = policyReconcilerDesired(t, f, index)
		bodies[index] = identifiedNodePolicyBody(t, "cancel-pending-"+initial[index].ID, initial[index])
		f.request(f.admin, http.MethodPost, "/internal/nodes/"+initial[index].ID+"/ready", bodies[index], nil, http.StatusServiceUnavailable)
	}
	hold.Store(true)
	unavailable.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	sweep := newPolicySweep(ctx, peer.app)
	result := make(chan error, 1)
	joined := make(chan struct{})
	go func() {
		err := sweep.once(ctx)
		sweep.close()
		result <- err
		close(joined)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-joined:
		case <-time.After(3 * time.Second):
			t.Error("cancelled policy sweep did not join its worker pool")
		}
	})
	active := make(map[int]bool)
	for range 4 {
		select {
		case index := <-entered:
			if active[index] {
				t.Fatal("one owner received overlapping reconciliation RPCs")
			}
			active[index] = true
		case <-time.After(6 * time.Second):
			t.Fatal("policy sweep did not enter its bounded real-node deliveries")
		}
	}
	select {
	case <-entered:
		t.Fatal("isolated policy pool exceeded four simultaneous real-node deliveries")
	case <-time.After(100 * time.Millisecond):
	}
	peer.create(http.StatusServiceUnavailable)
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("active sweep did not report cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("policy sweep waited for RPC timeout instead of cancelling and joining")
	}
	for range 4 {
		select {
		case index := <-cancelled:
			if !active[index] {
				t.Fatal("cancellation did not belong to a captured active owner")
			}
			delete(active, index)
		case <-time.After(time.Second):
			t.Fatal("joined policy pool left an authenticated policy RPC active")
		}
	}
	select {
	case <-entered:
		t.Fatal("policy work began after cancellation joined the isolated pool")
	default:
	}
	hold.Store(false)
	// The held requests never reached the agents. Cancelling this pool must
	// neither apply them accidentally nor shut down shared node authorities.
	for index, desired := range initial {
		client := policyReconcilerNodeClient(t, f, index)
		policyReconcilerRequireRealPolicy(t, client, desired)
	}
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	for index, desired := range initial {
		f.request(f.admin, http.MethodPost, "/internal/nodes/"+desired.ID+"/ready", bodies[index], nil, http.StatusNoContent)
		current := policyReconcilerDesired(t, f, index)
		if current.Revision != desired.Revision+1 {
			t.Fatal("pool cancellation or exact original recovery created another revision")
		}
	}
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	second := f.create(http.StatusCreated)["sandboxID"].(string)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+second, "", nil, http.StatusNoContent)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestPolicyReconcilerCloseCancelsAndJoinsActiveDelivery(t *testing.T) {
	var unavailable, hold atomic.Bool
	entered, cancelled := make(chan struct{}, 2), make(chan struct{}, 2)
	f := newControllerHTTPFixtureConfigured(t, func(_ int, next http.Handler) http.Handler {
		return interceptObserverOperation(next, "policy", func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, "policy delivery unavailable", http.StatusServiceUnavailable)
				return
			}
			if hold.Load() {
				entered <- struct{}{}
				<-r.Context().Done()
				cancelled <- struct{}{}
				return
			}
			next.ServeHTTP(w, r)
		})
	}, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	peer := policyReconcilerPeer(t, f, 3)
	initial := readDesiredNodePolicy(t, f)
	body := identifiedNodePolicyBody(t, "close-periodic-pending", initial)
	path := "/internal/nodes/" + initial.ID + "/ready"
	unavailable.Store(true)
	f.request(f.admin, http.MethodPost, path, body, nil, http.StatusServiceUnavailable)
	committed := readDesiredNodePolicy(t, f)
	hold.Store(true)
	unavailable.Store(false)
	// Info remains available. Either normal module may own the exact pending
	// delivery after reconciliation learns it; Close must join both modules.
	awaitObserverEvent(t, entered)
	closed := make(chan error, 1)
	go func() { closed <- peer.app.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited for policy RPC timeout instead of cancelling and joining active work")
	}
	awaitObserverEvent(t, cancelled)
	select {
	case <-entered:
		t.Fatal("policy work began after Close joined the normal background loops")
	case <-time.After(1200 * time.Millisecond):
	}
	hold.Store(false)
	client := policyReconcilerNodeClient(t, f, 0)
	policyReconcilerRequireRealPolicy(t, client, initial)
	f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	policyReconcilerRequireHistoryUnknown(t, f, "close-periodic-pending")
	f.request(f.admin, http.MethodPost, path, body, nil, http.StatusNoContent)
	if readDesiredNodePolicy(t, f) != committed {
		t.Fatal("closing the replica or original-action recovery created a policy revision")
	}
	policyReconcilerRequireRealPolicy(t, client, committed)
	requireControllerResourceReady(t, f.resources, f.app.cfg.Worker)
	second := f.create(http.StatusCreated)["sandboxID"].(string)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+second, "", nil, http.StatusNoContent)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestPolicyReconcilerReadUnavailablePreservesReadyWithoutRequestGate(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	peer := policyReconcilerPeer(t, f, 300)
	ready := readDesiredNodePolicy(t, peer)
	policyReconcilerSweep(t, peer)
	connection := policyReconcilerSQL(t, peer)
	policyReconcilerExec(t, connection, "ALTER TABLE configuration_publications RENAME TO reconciler_unavailable_publications")
	t.Cleanup(func() {
		policyReconcilerExec(t, connection, "ALTER TABLE reconciler_unavailable_publications RENAME TO configuration_publications")
	})
	err := peer.app.reconcilePoliciesOnce(context.Background())
	if err == nil || errors.Is(err, store.ErrConfigurationConflict) {
		t.Fatalf("unavailable metadata read was not an ordinary SQL error: %v", err)
	}
	if observerAdminNode(t, peer).State != core.NodeReady {
		t.Fatal("ordinary metadata read failure discarded last-known ready policy")
	}
	// The publication table stays unavailable through these public requests.
	// Neither existing SID routing nor fresh admission may acquire a PG gate.
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	requireControllerResourceReady(t, peer.resources, peer.app.cfg.Worker)
	second := peer.create(http.StatusCreated)["sandboxID"].(string)
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+second, "", nil, http.StatusOK)
	peer.request(peer.public, http.MethodDelete, "/sandboxes/"+second, "", nil, http.StatusNoContent)
	client := policyReconcilerNodeClient(t, peer, 0)
	policyReconcilerRequireRealPolicy(t, client, ready)
	if readDesiredNodePolicy(t, peer) != ready || policyReconcilerActionCount(t, connection) != 0 {
		t.Fatal("ordinary read failure changed policy or created an administrative action")
	}
	peer.request(peer.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}

func TestPolicyReconcilerChangedPublicationFencesHistoricalReadyReplay(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 2, func(cfg *Config) { cfg.NodeLeaseSeconds = 300 })
	initial := readDesiredNodePolicy(t, f)
	body := identifiedNodePolicyBody(t, "ready-before-republication", initial)
	path := "/internal/nodes/" + initial.ID + "/ready"
	f.request(f.admin, http.MethodPost, path, body, nil, http.StatusNoContent)
	ready := readDesiredNodePolicy(t, f)
	id := f.create(http.StatusCreated)["sandboxID"].(string)
	peer := policyReconcilerPeer(t, f, 300)
	connection := policyReconcilerSQL(t, peer)
	publication, err := peer.app.policy.db.Configuration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Simulate unsupported concurrent maintenance, not hot publication adoption.
	// Even the same complete configuration has a different approved revision.
	newer, err := f.app.policy.db.PublishConfiguration(context.Background(), publication.Revision, publication.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	if newer.Revision != publication.Revision+1 || newer.PreviousRevision != publication.Revision || newer.ID != publication.ID {
		t.Fatal("same-configuration publication did not advance only its receipt revision")
	}
	if readDesiredNodePolicy(t, peer) != ready {
		t.Fatal("same-configuration publication changed the complete desired node policy")
	}
	historyPath := "/internal/node-policy-actions/ready-before-republication"
	history := peer.request(peer.admin, http.MethodGet, historyPath, "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "applied" || history["relevance"] != "current" {
		t.Fatal("publication-revision prerequisite invalidated the original ready action")
	}
	err = peer.app.reconcilePoliciesOnce(context.Background())
	if !errors.Is(err, store.ErrConfigurationConflict) {
		t.Fatalf("old replica did not reject a definitely changed publication revision: %v", err)
	}
	peer.create(http.StatusServiceUnavailable)
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	// Historical success remains true, but cannot clear policyDirectoryInvalid
	// or adopt the new publication in this already-installed replica.
	peer.request(peer.admin, http.MethodPost, path, body, nil, http.StatusNoContent)
	if observerAdminNode(t, peer).State != core.NodeDraining {
		t.Fatal("historically applied ready replay cleared the publication inconsistency guard")
	}
	peer.create(http.StatusServiceUnavailable)
	peer.request(peer.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	client := policyReconcilerNodeClient(t, peer, 0)
	policyReconcilerRequireRealPolicy(t, client, ready)
	history = peer.request(peer.admin, http.MethodGet, historyPath, "", nil, http.StatusOK)
	if history["decision"] != "committed" || history["application"] != "applied" || history["relevance"] != "current" {
		t.Fatal("directory refusal rewrote the original action's historical result")
	}
	if readDesiredNodePolicy(t, peer) != ready || policyReconcilerActionCount(t, connection) != 1 {
		t.Fatal("publication refusal or historical replay changed policy/action authority")
	}
	peer.request(peer.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
}
