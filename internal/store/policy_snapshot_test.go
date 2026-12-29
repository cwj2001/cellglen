package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestReadConfigurationPoliciesObservesCommittedPolicyAcrossStoresReadOnly(t *testing.T) {
	writer, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	configuration := publicationConfig(n)
	configuration.ClusterID = request.ClusterID
	publication, err := writer.PublishConfiguration(ctx, 0, configuration)
	if err != nil {
		t.Fatal(err)
	}
	db, _, _, err := connectPostgres(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reader := &Store{db: db}
	// A separate handle observes the same committed authority without adopting a
	// directory. Even accidental writes outside the explicit transaction fail.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "SET default_transaction_read_only=on"); err != nil {
		t.Fatal(err)
	}
	defer db.ExecContext(ctx, "SET default_transaction_read_only=off")
	want := []NodePolicySnapshot{{
		Config: n,
		Desired: NodePolicyView{
			NodeID: n.ID, Incarnation: "action-owner", State: core.NodeReady,
			Policy:       Policy{Version: 1, MaxInstances: 4, MaxSnapshots: 8},
			PoolIdentity: "physical-pool-action-node", NativeHomeIdentity: "native-home-action-node",
		},
	}}
	if rows, err := reader.ReadConfigurationPolicies(ctx, publication); err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("initial remote snapshot: got %+v want %+v, %v", rows, want, err)
	}
	action, err := writer.DecideNodePolicyAction(ctx, request, "")
	if err != nil || action.Decision != "committed" {
		t.Fatalf("committed drain: %+v, %v", action, err)
	}
	want[0].Desired.State = core.NodeDraining
	want[0].Desired.Policy = Policy{Version: 2, Draining: true, MaxInstances: 4, MaxSnapshots: 8}
	for range 2 {
		if rows, err := reader.ReadConfigurationPolicies(ctx, publication); err != nil || !reflect.DeepEqual(rows, want) {
			t.Fatalf("committed remote drain: got %+v want %+v, %v", rows, want, err)
		}
	}
	if current, err := writer.ReadNodePolicy(ctx, n.ID); err != nil || current != want[0].Desired {
		t.Fatalf("snapshot changed desired policy or custody: %+v, %v", current, err)
	}
	if retained, err := writer.ReadNodePolicyAction(ctx, request.ActionID); err != nil || retained != action {
		t.Fatalf("snapshot changed original administrative history: %+v, %v", retained, err)
	}
	if current, err := writer.Configuration(ctx); err != nil || !reflect.DeepEqual(current, publication) {
		t.Fatalf("snapshot changed publication: %+v, %v", current, err)
	}
}

func policySnapshotFixture(t *testing.T) (*Store, Config, ConfigurationPublication, []NodePolicySnapshot) {
	t.Helper()
	s, cfg := privateStore(t)
	ctx := context.Background()
	a, b := nodeConfig("a", 4), nodeConfig("b", 3)
	b.TemplateID, b.PortMin, b.PortMax = "second-template", 56000, 56005
	b.CPUCount, b.MemoryMB, b.DiskSizeMB = 2, 1024, 2048
	publication, err := s.PublishConfiguration(ctx, 0, publicationConfig(a, b))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []core.NodeConfig{a, b} {
		if _, err := s.RegisterPublishedNode(ctx, publication.Revision, proof(n, "owner-"+n.ID, false)); err != nil {
			t.Fatal(err)
		}
	}
	want := []NodePolicySnapshot{
		{Config: a, Desired: NodePolicyView{
			NodeID: "a", Incarnation: "owner-a", State: core.NodeReady,
			Policy:       Policy{Version: 1, MaxInstances: 4, MaxSnapshots: 8},
			PoolIdentity: "physical-pool-a", NativeHomeIdentity: "native-home-a",
		}},
		{Config: b, Desired: NodePolicyView{
			NodeID: "b", Incarnation: "owner-b", State: core.NodeReady,
			Policy:       Policy{Version: 1, MaxInstances: 3, MaxSnapshots: 8},
			PoolIdentity: "physical-pool-b", NativeHomeIdentity: "native-home-b",
		}},
	}
	return s, cfg, publication, want
}

func TestReadConfigurationPoliciesUsesReceiptIdentityAndAuthenticStoredConfiguration(t *testing.T) {
	s, _, publication, want := policySnapshotFixture(t)
	// Expected revision/ID are the saved join fence. Neither caller-supplied
	// static content nor its previous-CAS field authenticates the database.
	expected := ConfigurationPublication{Revision: publication.Revision, ID: publication.ID, PreviousRevision: 99}
	expected.Configuration = ClusterConfiguration{ClusterID: "untrusted", MaxSnapshots: 1}
	rows, err := s.ReadConfigurationPolicies(context.Background(), expected)
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("caller configuration replaced authentic publication: got %+v want %+v, %v", rows, want, err)
	}
}

func TestReadConfigurationPoliciesRefusesChangedMissingOrUnauthenticPublication(t *testing.T) {
	for _, mismatch := range []string{"missing", "revision-same-id", "different-content", "expected-id", "expected-revision", "stored-id", "stored-body", "stored-cas"} {
		t.Run(mismatch, func(t *testing.T) {
			s, _, publication, _ := policySnapshotFixture(t)
			ctx := context.Background()
			expected := publication
			query := ""
			switch mismatch {
			case "missing":
				query = "DELETE FROM configuration_publications"
			case "revision-same-id":
				if _, err := s.PublishConfiguration(ctx, publication.Revision, publication.Configuration); err != nil {
					t.Fatal(err)
				}
			case "different-content":
				next := publication.Configuration
				next.MaxSnapshots = 3
				if _, err := s.PublishConfiguration(ctx, publication.Revision, next); err != nil {
					t.Fatal(err)
				}
			case "expected-id":
				expected.ID = strings.Repeat("b", 64)
			case "expected-revision":
				expected.Revision++
			case "stored-id":
				query = "UPDATE configuration_publications SET id='" + strings.Repeat("b", 64) + "'"
				// Matching the supplied ID is not proof that the source receipt
				// identifies its own canonical saved configuration.
				expected.ID = strings.Repeat("b", 64)
			case "stored-body":
				query = `UPDATE configuration_publications SET configuration=jsonb_set(configuration::jsonb,'{ClusterID}','"foreign"')::text`
				expected.Configuration.ClusterID = "foreign"
			case "stored-cas":
				constraints, err := s.db.QueryContext(ctx, `SELECT c.conname
FROM pg_catalog.pg_constraint c
JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
WHERE c.conrelid='configuration_publications'::regclass AND c.contype='c' AND a.attname='previous_revision'
ORDER BY c.conname`)
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for constraints.Next() {
					var name string
					if err := constraints.Scan(&name); err != nil {
						constraints.Close()
						t.Fatal(err)
					}
					names = append(names, name)
				}
				err = constraints.Err()
				closeErr := constraints.Close()
				if err != nil || closeErr != nil {
					t.Fatal(errors.Join(err, closeErr))
				}
				if len(names) == 0 {
					t.Fatal("publication has no previous-revision CHECK to remove for corruption fixture")
				}
				for _, name := range names {
					identifier := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
					if _, err := s.db.ExecContext(ctx, "ALTER TABLE configuration_publications DROP CONSTRAINT "+identifier); err != nil {
						t.Fatal(err)
					}
				}
				query = "UPDATE configuration_publications SET previous_revision=revision"
			}
			if query != "" {
				if _, err := s.db.ExecContext(ctx, query); err != nil {
					t.Fatal(err)
				}
			}
			if rows, err := s.ReadConfigurationPolicies(ctx, expected); !errors.Is(err, ErrConfigurationConflict) || rows != nil {
				t.Fatalf("accepted %s publication: %+v, %v", mismatch, rows, err)
			}
		})
	}
}

func TestReadConfigurationPoliciesRefusesGlobalMismatchAgainstSavedPublication(t *testing.T) {
	for _, mismatch := range []string{"cluster", "snapshot-limit", "missing-cluster", "missing-limit"} {
		t.Run(mismatch, func(t *testing.T) {
			s, _, publication, _ := policySnapshotFixture(t)
			ctx := context.Background()
			var query string
			switch mismatch {
			case "cluster":
				query = "UPDATE cluster_policy_metadata SET value='foreign' WHERE key='cluster_id'"
				publication.Configuration.ClusterID = "foreign"
			case "snapshot-limit":
				query = "UPDATE cluster_policy_metadata SET value='3' WHERE key='max_snapshots'"
				publication.Configuration.MaxSnapshots = 3
			case "missing-cluster":
				query = "DELETE FROM cluster_policy_metadata WHERE key='cluster_id'"
			case "missing-limit":
				query = "DELETE FROM cluster_policy_metadata WHERE key='max_snapshots'"
			}
			if _, err := s.db.ExecContext(ctx, query); err != nil {
				t.Fatal(err)
			}
			if rows, err := s.ReadConfigurationPolicies(ctx, publication); !errors.Is(err, ErrConfigurationConflict) || rows != nil {
				t.Fatalf("accepted %s mismatch against durable static content: %+v, %v", mismatch, rows, err)
			}
		})
	}
}

func TestReadConfigurationPoliciesRetainsUnrelatedOwnersAndReturnsActualRows(t *testing.T) {
	for _, mismatch := range []string{"missing-policy", "invalid-limit", "missing-custody", "foreign-custody", "foreign-owner", "invalid-state", "invalid-revision", "static-config", "missing-node", "extra-node"} {
		t.Run(mismatch, func(t *testing.T) {
			s, _, publication, want := policySnapshotFixture(t)
			ctx := context.Background()
			var query string
			switch mismatch {
			case "missing-policy":
				query = "DELETE FROM node_policy WHERE node_id='a'"
				want[0].Desired = NodePolicyView{}
			case "invalid-limit":
				query = "UPDATE node_policy SET max_snapshots=0 WHERE node_id='a'"
				want[0].Desired.Policy.MaxSnapshots = 0
			case "missing-custody":
				query = "UPDATE node_policy SET pool_identity='',native_home_identity='' WHERE node_id='a'"
				want[0].Desired.PoolIdentity, want[0].Desired.NativeHomeIdentity = "", ""
			case "foreign-custody":
				query = "UPDATE node_policy SET pool_identity='foreign-pool',native_home_identity='foreign-home' WHERE node_id='a'"
				want[0].Desired.PoolIdentity, want[0].Desired.NativeHomeIdentity = "foreign-pool", "foreign-home"
			case "foreign-owner":
				query = "UPDATE cluster_nodes SET incarnation='foreign-owner' WHERE id='a'"
				want[0].Desired.Incarnation = "foreign-owner"
			case "invalid-state":
				query = "UPDATE cluster_nodes SET state='unknown' WHERE id='a'"
				want[0].Desired.State = "unknown"
			case "invalid-revision":
				query = "ALTER TABLE node_policy DROP CONSTRAINT node_policy_version_check; UPDATE node_policy SET version=-1 WHERE node_id='a'"
				want[0].Desired.Policy.Version = 0
			case "static-config":
				query = "UPDATE cluster_nodes SET address='https://changed.example',template_id='changed',max_instances=2,port_min=57000,port_max=57006,cpu=3,memory=2048,disk=4096 WHERE id='a'"
				want[0].Config = core.NodeConfig{ID: "a", Address: "https://changed.example", TemplateID: "changed", MaxInstances: 2, PortMin: 57000, PortMax: 57006, CPUCount: 3, MemoryMB: 2048, DiskSizeMB: 4096}
				want[0].Desired.Policy.MaxInstances = 2
			case "missing-node":
				query = "DELETE FROM node_policy WHERE node_id='a'; DELETE FROM cluster_nodes WHERE id='a'"
				want = want[1:]
			case "extra-node":
				query = "INSERT INTO cluster_nodes(id,address,template_id,max_instances,port_min,port_max,cpu,memory,disk) VALUES('c','https://c.example','base',2,55000,55007,1,512,1024)"
				want = append(want, NodePolicySnapshot{Config: nodeConfig("c", 2)})
			}
			if _, err := s.db.ExecContext(ctx, query); err != nil {
				t.Fatal(err)
			}
			rows, err := s.ReadConfigurationPolicies(ctx, publication)
			if err != nil || !reflect.DeepEqual(rows, want) {
				t.Fatalf("%s suppressed unrelated owner or fabricated policy: got %+v want %+v, %v", mismatch, rows, want, err)
			}
		})
	}
}

func TestReadConfigurationPoliciesKeepsDatabaseFailuresDistinctFromConfigurationConflict(t *testing.T) {
	for _, failure := range []string{"publication-query", "global-query", "policy-query", "closed", "canceled"} {
		t.Run(failure, func(t *testing.T) {
			s, _, publication, _ := policySnapshotFixture(t)
			ctx := context.Background()
			query := ""
			switch failure {
			case "publication-query":
				query = "ALTER TABLE configuration_publications RENAME TO unavailable_publications"
			case "global-query":
				query = "ALTER TABLE cluster_policy_metadata RENAME TO unavailable_metadata"
			case "policy-query":
				query = "ALTER TABLE node_policy RENAME TO unavailable_policy"
			case "closed":
				if err := s.db.Close(); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			}
			if query != "" {
				if _, err := s.db.ExecContext(ctx, query); err != nil {
					t.Fatal(err)
				}
			}
			rows, err := s.ReadConfigurationPolicies(ctx, publication)
			if err == nil || errors.Is(err, ErrConfigurationConflict) || rows != nil {
				t.Fatalf("%s became authoritative configuration refusal or partial rows: %+v, %v", failure, rows, err)
			}
			if failure == "canceled" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation lost: %v", err)
				}
			} else if !strings.HasPrefix(err.Error(), "postgres operation failed") {
				t.Fatalf("%s bypassed database error sanitization: %v", failure, err)
			}
		})
	}
}

// The boundary forwards every operation and row to real PostgreSQL. After its
// first result is consumed it permits an overlapping administrative transaction
// to commit; no query text, isolation option or returned policy is fabricated.
type policySnapshotBoundaryConnector struct {
	driver.Connector
	once      *sync.Once
	afterRead func() error
}

func (c policySnapshotBoundaryConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &policySnapshotBoundaryConn{Conn: conn, once: c.once, afterRead: c.afterRead}, nil
}

type policySnapshotBoundaryConn struct {
	driver.Conn
	once      *sync.Once
	afterRead func() error
}

func (c *policySnapshotBoundaryConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c *policySnapshotBoundaryConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *policySnapshotBoundaryConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return &policySnapshotBoundaryRows{Rows: rows, once: c.once, afterRead: c.afterRead}, nil
}

type policySnapshotBoundaryRows struct {
	driver.Rows
	once      *sync.Once
	afterRead func() error
}

func (r *policySnapshotBoundaryRows) Close() error {
	if err := r.Rows.Close(); err != nil {
		return err
	}
	var err error
	r.once.Do(func() { err = r.afterRead() })
	return err
}

func TestReadConfigurationPoliciesKeepsRowsRepeatableAcrossAdministrativeSupersession(t *testing.T) {
	writer, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	configuration := publicationConfig(n)
	configuration.ClusterID = request.ClusterID
	publication, err := writer.PublishConfiguration(ctx, 0, configuration)
	if err != nil {
		t.Fatal(err)
	}
	drain, err := writer.DecideNodePolicyAction(ctx, request, "")
	if err != nil || drain.Decision != "committed" {
		t.Fatalf("initial drain: %+v, %v", drain, err)
	}
	pg, err := ReadPostgresConfig(cfg.DSNFile)
	if err != nil {
		t.Fatal(err)
	}
	pg.RuntimeParams["search_path"] = cfg.Schema
	var boundary sync.Once
	var ready NodePolicyAction
	afterRead := func() error {
		next := request
		next.ActionID, next.ExpectedRevision, next.State = "concurrent-ready", 2, core.NodeReady
		var err error
		ready, err = writer.DecideNodePolicyAction(ctx, next, "")
		if err != nil {
			return err
		}
		if ready.Decision != "committed" {
			return errors.New("overlapping administrative ready was not committed")
		}
		return nil
	}
	db := sql.OpenDB(policySnapshotBoundaryConnector{Connector: stdlib.GetConnector(*pg), once: &boundary, afterRead: afterRead})
	defer db.Close()
	reader := &Store{db: db}
	want := []NodePolicySnapshot{{Config: n, Desired: NodePolicyView{
		NodeID: n.ID, Incarnation: "action-owner", State: core.NodeDraining,
		Policy:       Policy{Version: 2, Draining: true, MaxInstances: 4, MaxSnapshots: 8},
		PoolIdentity: "physical-pool-action-node", NativeHomeIdentity: "native-home-action-node",
	}}}
	rows, err := reader.ReadConfigurationPolicies(ctx, publication)
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("overlapping commit fractured in-flight snapshot: got %+v want %+v, %v", rows, want, err)
	}
	if ready.Decision != "committed" || ready.Policy != (Policy{Version: 3, MaxInstances: 4, MaxSnapshots: 8}) {
		t.Fatalf("administrative supersession did not overlap snapshot: %+v", ready)
	}
	want[0].Desired.State = core.NodeReady
	want[0].Desired.Policy = Policy{Version: 3, MaxInstances: 4, MaxSnapshots: 8}
	if rows, err := reader.ReadConfigurationPolicies(ctx, publication); err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("next sweep did not observe committed supersession: got %+v want %+v, %v", rows, want, err)
	}
}

func TestReadConfigurationPoliciesKeepsPublicationAndRowsCoherentDuringSupersession(t *testing.T) {
	writer, cfg, publication, want := policySnapshotFixture(t)
	ctx := context.Background()
	pg, err := ReadPostgresConfig(cfg.DSNFile)
	if err != nil {
		t.Fatal(err)
	}
	pg.RuntimeParams["search_path"] = cfg.Schema
	next := publication.Configuration
	next.Nodes = append([]core.NodeConfig(nil), next.Nodes...)
	next.Nodes[0].MaxInstances, next.MaxSnapshots = 2, 3
	var replacement ConfigurationPublication
	var boundary sync.Once
	afterRead := func() error {
		var err error
		replacement, err = writer.PublishConfiguration(ctx, publication.Revision, next)
		return err
	}
	db := sql.OpenDB(policySnapshotBoundaryConnector{Connector: stdlib.GetConnector(*pg), once: &boundary, afterRead: afterRead})
	defer db.Close()
	reader := &Store{db: db}
	if rows, err := reader.ReadConfigurationPolicies(ctx, publication); err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("publication supersession fractured in-flight snapshot: got %+v want %+v, %v", rows, want, err)
	}
	if replacement.Revision != 2 {
		t.Fatalf("replacement did not commit during snapshot: %+v", replacement)
	}
	if rows, err := reader.ReadConfigurationPolicies(ctx, publication); !errors.Is(err, ErrConfigurationConflict) || rows != nil {
		t.Fatalf("next sweep silently adopted replacement publication: %+v, %v", rows, err)
	}
	want[0].Config.MaxInstances = 2
	want[0].Desired.Policy = Policy{Version: 3, MaxInstances: 2, MaxSnapshots: 3}
	want[1].Desired.Policy = Policy{Version: 2, MaxInstances: 3, MaxSnapshots: 3}
	if rows, err := reader.ReadConfigurationPolicies(ctx, replacement); err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("replacement receipt did not identify coherent new policy: got %+v want %+v, %v", rows, want, err)
	}
}

func TestReadConfigurationPoliciesOrdersActualMixedCaseNodesBytewise(t *testing.T) {
	s, _ := privateStore(t)
	ctx := context.Background()
	upper, lower := nodeConfig("B", 4), nodeConfig("a", 3)
	publication, err := s.PublishConfiguration(ctx, 0, publicationConfig(upper))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterPublishedNode(ctx, publication.Revision, proof(upper, "owner-B", false)); err != nil {
		t.Fatal(err)
	}
	// The installed published owner sorts before an extra uninstalled node in
	// Go byte order, even when the database's locale sorts lowercase first.
	if _, err := s.db.ExecContext(ctx, "INSERT INTO cluster_nodes(id,address,template_id,max_instances,port_min,port_max,cpu,memory,disk) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", lower.ID, lower.Address, lower.TemplateID, lower.MaxInstances, lower.PortMin, lower.PortMax, lower.CPUCount, lower.MemoryMB, lower.DiskSizeMB); err != nil {
		t.Fatal(err)
	}
	want := []NodePolicySnapshot{
		{Config: upper, Desired: NodePolicyView{
			NodeID: "B", Incarnation: "owner-B", State: core.NodeReady,
			Policy:       Policy{Version: 1, MaxInstances: 4, MaxSnapshots: 8},
			PoolIdentity: "physical-pool-B", NativeHomeIdentity: "native-home-B",
		}},
		{Config: lower},
	}
	rows, err := s.ReadConfigurationPolicies(ctx, publication)
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("actual mixed-case rows were not in installed-owner byte order: got %+v want %+v, %v", rows, want, err)
	}
}

func TestJoinConfigurationOrdersMixedCaseNodesCanonically(t *testing.T) {
	s, _ := privateStore(t)
	ctx := context.Background()
	upper, lower := nodeConfig("B", 4), nodeConfig("a", 3)
	configuration := publicationConfig(lower, upper)
	publication, err := s.PublishConfiguration(ctx, 0, configuration)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := s.JoinConfiguration(ctx, configuration)
	if err != nil || !reflect.DeepEqual(joined, publication) {
		t.Fatalf("mixed-case canonical publication could not be joined: got %+v want %+v, %v", joined, publication, err)
	}
	if !reflect.DeepEqual(joined.Configuration.Nodes, []core.NodeConfig{upper, lower}) {
		t.Fatalf("joined publication lost canonical Go byte order: %+v", joined.Configuration.Nodes)
	}
}
