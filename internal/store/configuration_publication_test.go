package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func publicationConfig(nodes ...core.NodeConfig) ClusterConfiguration {
	return ClusterConfiguration{ClusterID: "publication-cluster", ControllerIdentity: "controller", Nodes: nodes, MaxSnapshots: 8}
}

func TestConfigurationPublicationCanonicalCASAndHistoricalReplay(t *testing.T) {
	s, _ := privateStore(t)
	ctx := context.Background()
	cfg := publicationConfig(nodeConfig("b", 4), nodeConfig("a", 4))
	first, err := s.PublishConfiguration(ctx, 0, cfg)
	if err != nil || first.Revision != 1 || first.PreviousRevision != 0 || first.Configuration.Nodes[0].ID != "a" || cfg.Nodes[0].ID != "b" {
		t.Fatalf("canonical publication mutated caller or wrong receipt: %+v, %v", first, err)
	}
	body, err := json.Marshal(first.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	if first.ID != hex.EncodeToString(digest[:]) {
		t.Fatal("publication ID does not identify complete canonical content")
	}
	reordered := cfg
	reordered.Nodes = []core.NodeConfig{cfg.Nodes[1], cfg.Nodes[0]}
	if replay, err := s.PublishConfiguration(ctx, 0, reordered); err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatalf("canonical retry: %+v, %v", replay, err)
	}
	next := reordered
	next.MaxSnapshots = 3
	second, err := s.PublishConfiguration(ctx, 1, next)
	if err != nil || second.Revision != 2 || second.PreviousRevision != 1 || second.ID == first.ID {
		t.Fatalf("second publication: %+v, %v", second, err)
	}
	if _, err := s.PublishConfiguration(ctx, 0, next); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("stale competing body was accepted: %v", err)
	}
	if replay, err := s.PublishConfiguration(ctx, 0, cfg); err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatalf("superseded exact receipt was not recovered: %+v, %v", replay, err)
	}
	latest, err := s.Configuration(ctx)
	if err != nil || !reflect.DeepEqual(latest, second) {
		t.Fatalf("historical replay republished old policy: %+v, %v", latest, err)
	}
	if _, err := s.JoinConfiguration(ctx, cfg); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("superseded join accepted: %v", err)
	}
	if _, err := s.JoinConfiguration(ctx, next); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func() error{
		func() error { return s.ConfigureNodes(ctx, next.Nodes) },
		func() error { return s.ConfigureSnapshotLimit(ctx, next.MaxSnapshots) },
		func() error { return s.ConfigureClusterID(ctx, next.ClusterID) },
	} {
		if err := mutate(); !errors.Is(err, ErrConfigurationConflict) {
			t.Fatalf("legacy same-input writer bypassed publication: %v", err)
		}
	}
}

func TestConfigurationPublicationRollsBackAllPolicyAndHistory(t *testing.T) {
	for _, failure := range []string{"snapshot", "history"} {
		t.Run(failure, func(t *testing.T) {
			s, _ := privateStore(t)
			ctx := context.Background()
			n := nodeConfig("a", 4)
			if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
				t.Fatal(err)
			}
			before, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil {
				t.Fatal(err)
			}
			constraint := "ALTER TABLE node_policy ADD CONSTRAINT injected_failure CHECK(max_snapshots<>3)"
			if failure == "history" {
				constraint = "ALTER TABLE configuration_publications ADD CONSTRAINT injected_failure CHECK(revision<>1)"
			}
			if _, err := s.db.ExecContext(ctx, constraint); err != nil {
				t.Fatal(err)
			}
			n.MaxInstances = 2
			cfg := publicationConfig(n)
			cfg.MaxSnapshots = 3
			if _, err := s.PublishConfiguration(ctx, 0, cfg); err == nil {
				t.Fatal("injected database constraint did not fail publication")
			}
			after, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("partial catalog/policy committed: %+v, %v", after, err)
			}
			if _, err := s.ClusterID(ctx); !errors.Is(err, ErrNotFound) {
				t.Fatalf("failed publication committed cluster identity: %v", err)
			}
			if _, err := s.Configuration(ctx); !errors.Is(err, ErrNotFound) {
				t.Fatalf("failed publication retained success receipt: %v", err)
			}
			var limit string
			if err := s.db.QueryRowContext(ctx, "SELECT value FROM cluster_policy_metadata WHERE key='max_snapshots'").Scan(&limit); err != nil || limit != "8" {
				t.Fatalf("global snapshot policy partially committed: %q, %v", limit, err)
			}
		})
	}
}

func TestConfigurationPublicationConcurrentCASAndExactRetry(t *testing.T) {
	for _, same := range []bool{false, true} {
		name := "competing"
		if same {
			name = "identical"
		}
		t.Run(name, func(t *testing.T) {
			s, _ := privateStore(t)
			ctx := context.Background()
			first := publicationConfig(nodeConfig("a", 4))
			second := first
			if !same {
				second.MaxSnapshots = 3
			}
			type result struct {
				publication ConfigurationPublication
				err         error
			}
			start := make(chan struct{})
			results := make(chan result, 2)
			for _, cfg := range []ClusterConfiguration{first, second} {
				go func(cfg ClusterConfiguration) {
					<-start
					p, err := s.PublishConfiguration(ctx, 0, cfg)
					results <- result{p, err}
				}(cfg)
			}
			close(start)
			a, b := <-results, <-results
			if same {
				if a.err != nil || b.err != nil || !reflect.DeepEqual(a.publication, b.publication) {
					t.Fatalf("same original request did not recover one decision: %+v, %+v", a, b)
				}
			} else if !((a.err == nil && errors.Is(b.err, ErrConfigurationConflict)) || (b.err == nil && errors.Is(a.err, ErrConfigurationConflict))) {
				t.Fatalf("expected one winner and one conflict: %+v, %+v", a, b)
			}
			var count int
			if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM configuration_publications").Scan(&count); err != nil || count != 1 {
				t.Fatalf("CAS produced multiple decisions: %d, %v", count, err)
			}
			latest, err := s.Configuration(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.JoinConfiguration(ctx, latest.Configuration); err != nil {
				t.Fatalf("winner policy is not coherent: %v", err)
			}
		})
	}
}

func TestConfigurationPublicationPreservesCustodyDrainAndActionHistory(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	action, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || action.Decision != "committed" {
		t.Fatalf("action: %+v, %v", action, err)
	}
	cfg := publicationConfig(n)
	cfg.ClusterID = request.ClusterID
	if _, err := s.PublishConfiguration(ctx, 0, cfg); err != nil {
		t.Fatal(err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	changed := n
	changed.Address = "https://replacement.example"
	next := cfg
	next.Nodes = []core.NodeConfig{changed}
	valid := proof(n, request.Incarnation, true)
	for _, kind := range []string{"missing", "not-quiescent", "incarnation", "generation", "pool", "home"} {
		t.Run(kind, func(t *testing.T) {
			p := valid
			proofs := []NodeProof{p}
			switch kind {
			case "missing":
				proofs = nil
			case "not-quiescent":
				proofs[0].Quiescent = false
			case "incarnation":
				proofs[0].Owner.Incarnation = "foreign"
			case "generation":
				proofs[0].Owner.Generation = 2
			case "pool":
				proofs[0].PoolIdentity = "foreign"
			case "home":
				proofs[0].NativeHomeIdentity = "foreign"
			}
			if _, err := s.PublishConfiguration(ctx, 1, next, proofs...); !errors.Is(err, ErrOwnerMismatch) {
				t.Fatalf("physical proof %s accepted: %v", kind, err)
			}
		})
	}
	if _, err := s.PublishConfiguration(ctx, 1, next, valid); err != nil {
		t.Fatal(err)
	}
	after, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || after.Incarnation != "" || !after.Policy.Draining || after.Policy.Version <= before.Policy.Version || after.PoolIdentity != before.PoolIdentity || after.NativeHomeIdentity != before.NativeHomeIdentity {
		t.Fatalf("geometry change weakened custody/drain/version: %+v, %v", after, err)
	}
	if replay, err := s.DecideNodePolicyAction(ctx, request, ""); err != nil || replay.Decision != action.Decision || replay.Policy != action.Policy || replay.PoolIdentity != action.PoolIdentity || replay.NativeHomeIdentity != action.NativeHomeIdentity {
		t.Fatalf("publication changed original action decision: %+v, %v", replay, err)
	}
	if _, err := s.RegisterPublishedNode(ctx, 2, proof(changed, "replacement-owner", true)); err != nil {
		t.Fatal(err)
	}
	remove := cfg
	remove.Nodes = []core.NodeConfig{nodeConfig("b", 4)}
	if _, err := s.PublishConfiguration(ctx, 2, remove); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("registered-node removal bypassed proof: %v", err)
	}
	if _, err := s.PublishConfiguration(ctx, 2, remove, proof(changed, "replacement-owner", true)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Node(ctx, n.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed node remains: %v", err)
	}
	if replay, err := s.ReadNodePolicyAction(ctx, request.ActionID); err != nil || replay.Policy != action.Policy || replay.Decision != action.Decision {
		t.Fatalf("catalog removal deleted action history: %+v, %v", replay, err)
	}
	// Historical recovery does not require the now-expired original owner proof.
	if replay, err := s.PublishConfiguration(ctx, 1, next); err != nil || replay.Revision != 2 {
		t.Fatalf("historical proof-bound receipt was not recovered: %+v, %v", replay, err)
	}
}

func TestPublishConfigurationForceOfflineGuard(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	cfg := publicationConfig(n, nodeConfig("b", 4))
	cfg.ClusterID = request.ClusterID
	if _, err := s.PublishConfiguration(ctx, 0, cfg); err != nil {
		t.Fatal(err)
	}
	forceProof := NodeProof{
		Owner:        core.ExecutionOwner{NodeID: n.ID, Incarnation: request.Incarnation, Generation: 1},
		ForceOffline: true,
	}
	remove := cfg
	remove.Nodes = []core.NodeConfig{nodeConfig("b", 4)}

	// 1. ForceOffline on a non-draining node MUST be rejected.
	if _, err := s.PublishConfiguration(ctx, 1, remove, forceProof); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("force-offline accepted on ready node: %v", err)
	}

	// 2. Drain the node in PG.
	if action, err := s.DecideNodePolicyAction(ctx, request, ""); err != nil || action.Decision != "committed" {
		t.Fatalf("drain action: %+v, %v", action, err)
	}

	// 3. ForceOffline MUST still be rejected for geometry changes (node kept in cluster).
	changed := n
	changed.Address = "https://127.0.0.1:9999"
	geom := cfg
	geom.Nodes = []core.NodeConfig{changed, nodeConfig("b", 4)}
	if _, err := s.PublishConfiguration(ctx, 1, geom, forceProof); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("force-offline accepted for geometry change: %v", err)
	}

	// 4. ForceOffline with wrong incarnation MUST be rejected.
	wrongInc := forceProof
	wrongInc.Owner.Incarnation = "foreign-incarnation"
	if _, err := s.PublishConfiguration(ctx, 1, remove, wrongInc); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("force-offline accepted with wrong incarnation: %v", err)
	}

	// 5. ForceOffline on a drained removed node with matching incarnation succeeds.
	if _, err := s.PublishConfiguration(ctx, 1, remove, forceProof); err != nil {
		t.Fatalf("force-offline removal of drained node failed: %v", err)
	}
	if _, err := s.Node(ctx, n.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("force-evicted node still present: %v", err)
	}
}

func TestJoinConfigurationReadOnlyAfterRuntimePolicyChanges(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	cfg := publicationConfig(n)
	cfg.ClusterID = request.ClusterID
	p, err := s.PublishConfiguration(ctx, 0, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if action, err := s.DecideNodePolicyAction(ctx, request, ""); err != nil || action.Decision != "committed" {
		t.Fatalf("drain action: %+v, %v", action, err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Pin one connection and force all implicit transactions read-only too:
	// even an attempted same-input UPDATE from Join would fail here.
	s.db.SetMaxOpenConns(1)
	if _, err := s.db.ExecContext(ctx, "SET default_transaction_read_only=on"); err != nil {
		t.Fatal(err)
	}
	defer s.db.ExecContext(ctx, "SET default_transaction_read_only=off")
	for range 2 {
		joined, err := s.JoinConfiguration(ctx, cfg)
		if err != nil || !reflect.DeepEqual(joined, p) {
			t.Fatalf("read-only join rejected registered/draining node: %+v, %v", joined, err)
		}
	}
	after, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("passive join mutated runtime policy/custody: %+v, %v", after, err)
	}
}

func TestJoinConfigurationRejectsMissingPublicationAndDivergentActualPolicy(t *testing.T) {
	for _, mismatch := range []string{"missing", "catalog", "global-limit", "node-limit", "cluster", "missing-policy", "extra-node", "controller"} {
		t.Run(mismatch, func(t *testing.T) {
			s, _ := privateStore(t)
			ctx := context.Background()
			cfg := publicationConfig(nodeConfig("a", 4))
			if mismatch != "missing" {
				if _, err := s.PublishConfiguration(ctx, 0, cfg); err != nil {
					t.Fatal(err)
				}
			}
			query := ""
			switch mismatch {
			case "catalog":
				query = "UPDATE cluster_nodes SET max_instances=2"
			case "global-limit":
				query = "UPDATE cluster_policy_metadata SET value='3' WHERE key='max_snapshots'"
			case "node-limit":
				query = "UPDATE node_policy SET max_snapshots=3"
			case "cluster":
				query = "UPDATE cluster_policy_metadata SET value='foreign' WHERE key='cluster_id'"
			case "missing-policy":
				query = "DELETE FROM node_policy"
			case "extra-node":
				query = "INSERT INTO cluster_nodes(id,address,template_id,max_instances,port_min,port_max,cpu,memory,disk) SELECT 'extra',address,template_id,max_instances,port_min,port_max,cpu,memory,disk FROM cluster_nodes LIMIT 1"
			case "controller":
				cfg.ControllerIdentity = "foreign"
			}
			if query != "" {
				if _, err := s.db.ExecContext(ctx, query); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.JoinConfiguration(ctx, cfg); !errors.Is(err, ErrConfigurationConflict) {
				t.Fatalf("join accepted %s: %v", mismatch, err)
			}
		})
	}
}

func TestConfigurationPublicationValidatesRemoteGeometryAndBounds(t *testing.T) {
	s, _ := privateStore(t)
	ctx := context.Background()
	for _, invalid := range []string{"empty", "local", "duplicate", "http", "geometry", "instances-overflow", "snapshots-overflow", "cluster", "controller"} {
		t.Run(invalid, func(t *testing.T) {
			cfg := publicationConfig(nodeConfig("a", 4))
			switch invalid {
			case "empty":
				cfg.Nodes = nil
			case "local":
				cfg.Nodes = []core.NodeConfig{nodeConfig("local", 4)}
			case "duplicate":
				cfg.Nodes = append(cfg.Nodes, cfg.Nodes[0])
			case "http":
				cfg.Nodes[0].Address = "http://a.example"
			case "geometry":
				cfg.Nodes[0].CPUCount = 0
			case "instances-overflow":
				cfg.Nodes[0].MaxInstances = math.MaxInt32 + 1
			case "snapshots-overflow":
				cfg.MaxSnapshots = math.MaxInt32 + 1
			case "cluster":
				cfg.ClusterID = " "
			case "controller":
				cfg.ControllerIdentity = ""
			}
			if _, err := s.PublishConfiguration(ctx, 0, cfg); err == nil {
				t.Fatal("invalid configuration was published")
			}
		})
	}
	if _, err := s.PublishConfiguration(ctx, uint64(math.MaxInt64)+1, publicationConfig(nodeConfig("a", 4))); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("out-of-range revision accepted: %v", err)
	}
	if _, err := s.Configuration(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("invalid input left a publication: %v", err)
	}
}

func TestConfigurationPublicationSchemaThreeUpgradeRetainsActionsAndCustody(t *testing.T) {
	s, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	action, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || action.Decision != "committed" {
		t.Fatalf("action: %+v, %v", action, err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	var identity string
	if err := s.db.QueryRowContext(ctx, "SELECT identity_token FROM schema_version WHERE singleton=1").Scan(&identity); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DROP TABLE managed_oci_refs, managed_template_names, managed_templates, configuration_publications; UPDATE schema_version SET version=3 WHERE singleton=1"); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, s.db, cfg.Schema, s.defaultStatementTimeoutInjected); err != nil {
		t.Fatal(err)
	}
	var version int
	var upgradedIdentity string
	if err := s.db.QueryRowContext(ctx, "SELECT version,identity_token FROM schema_version WHERE singleton=1").Scan(&version, &upgradedIdentity); err != nil || version != 7 || upgradedIdentity != identity {
		t.Fatalf("upgrade changed schema identity/version: %d, %v", version, err)
	}
	after, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("upgrade changed custody/policy: %+v, %v", after, err)
	}
	if replay, err := s.ReadNodePolicyAction(ctx, request.ActionID); err != nil || !reflect.DeepEqual(replay, action) {
		t.Fatalf("upgrade changed action history: %+v, %v", replay, err)
	}
	if _, err := s.Configuration(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("upgrade fabricated a publication: %v", err)
	}
	publication := publicationConfig(n)
	publication.ClusterID = request.ClusterID
	if _, err := s.PublishConfiguration(ctx, 0, publication); err != nil {
		t.Fatalf("upgraded schema could not publish retained policy: %v", err)
	}
}

func TestConfigurationPublicationRejectsExhaustedRevisions(t *testing.T) {
	for _, exhausted := range []string{"publication", "catalog-policy", "snapshot-policy"} {
		t.Run(exhausted, func(t *testing.T) {
			s, _ := privateStore(t)
			ctx := context.Background()
			cfg := publicationConfig(nodeConfig("a", 4))
			original, err := s.PublishConfiguration(ctx, 0, cfg)
			if err != nil {
				t.Fatal(err)
			}
			next := cfg
			next.Nodes = append([]core.NodeConfig(nil), cfg.Nodes...)
			expected := uint64(1)
			conflict := ErrConflict
			if exhausted == "publication" {
				if _, err := s.db.ExecContext(ctx, "UPDATE configuration_publications SET revision=$1,previous_revision=$2", int64(math.MaxInt64), int64(math.MaxInt64-1)); err != nil {
					t.Fatal(err)
				}
				expected, conflict = math.MaxInt64, ErrConfigurationConflict
			} else {
				if _, err := s.db.ExecContext(ctx, "UPDATE node_policy SET version=$1", int64(math.MaxInt64)); err != nil {
					t.Fatal(err)
				}
				if exhausted == "catalog-policy" {
					next.Nodes[0].MaxInstances = 2
				} else {
					next.MaxSnapshots = 3
				}
			}
			before, err := s.ReadNodePolicy(ctx, "a")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.PublishConfiguration(ctx, expected, next); !errors.Is(err, conflict) {
				t.Fatalf("exhausted revision was not refused: %v", err)
			}
			after, err := s.ReadNodePolicy(ctx, "a")
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("revision exhaustion partially committed: %+v, %v", after, err)
			}
			latest, err := s.Configuration(ctx)
			if err != nil || latest.ID != original.ID || latest.Revision != expected {
				t.Fatalf("revision exhaustion changed publication: %+v, %v", latest, err)
			}
			if exhausted == "publication" {
				replay, err := s.PublishConfiguration(ctx, math.MaxInt64-1, cfg)
				if err != nil || replay.Revision != math.MaxInt64 {
					t.Fatalf("last representable historical receipt could not be recovered: %+v, %v", replay, err)
				}
			}
		})
	}
}

func TestRegisterPublishedNodeFencesSupersededPublicationAndLegacyBypass(t *testing.T) {
	s, _ := privateStore(t)
	ctx := context.Background()
	cfg := publicationConfig(nodeConfig("a", 4))
	owner := proof(cfg.Nodes[0], "first-owner", false)
	if _, err := s.RegisterPublishedNode(ctx, 1, owner); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("registration without publication accepted: %v", err)
	}
	first, err := s.PublishConfiguration(ctx, 0, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode(ctx, owner); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("legacy registration bypassed publication: %v", err)
	}
	registered, err := s.RegisterPublishedNode(ctx, first.Revision, owner)
	if err != nil || registered.Incarnation != owner.Owner.Incarnation {
		t.Fatalf("current publication could not register its node: %+v, %v", registered, err)
	}
	next := cfg
	next.MaxSnapshots = 3
	second, err := s.PublishConfiguration(ctx, first.Revision, next)
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.ReadNodePolicy(ctx, owner.Owner.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	for _, incarnation := range []string{owner.Owner.Incarnation, "replacement-owner"} {
		stale := proof(cfg.Nodes[0], incarnation, true)
		if _, err := s.RegisterPublishedNode(ctx, first.Revision, stale); !errors.Is(err, ErrConfigurationConflict) {
			t.Fatalf("superseded publication registered %q: %v", incarnation, err)
		}
	}
	if _, err := s.RegisterNode(ctx, owner); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("same registered owner bypassed publication through legacy API: %v", err)
	}
	after, err := s.ReadNodePolicy(ctx, owner.Owner.NodeID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("stale registration changed identity or policy: %+v, %v", after, err)
	}
	if _, err := s.RegisterPublishedNode(ctx, second.Revision, owner); err != nil {
		t.Fatalf("current publication could not retain its registered identity: %v", err)
	}
	for _, revision := range []uint64{0, uint64(math.MaxInt64) + 1} {
		if _, err := s.RegisterPublishedNode(ctx, revision, owner); !errors.Is(err, ErrConfigurationConflict) {
			t.Fatalf("invalid publication revision accepted: %d, %v", revision, err)
		}
	}
}
