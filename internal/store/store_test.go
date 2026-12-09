package store

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/testpg"
	"testing"
)

func privateStore(t *testing.T) (*Store, Config) {
	t.Helper()
	cfg := importConfig(t)
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureSnapshotLimit(context.Background(), 8); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, cfg
}
func importConfig(t *testing.T) Config {
	t.Helper()
	pg := testpg.New(t)
	return Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
}
func nodeConfig(id string, limit int) core.NodeConfig {
	address := "https://" + id + ".example"
	if id == "local" {
		address = ""
	}
	return core.NodeConfig{ID: id, Address: address, TemplateID: "base", MaxInstances: limit, PortMin: 55000, PortMax: 55007, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024}
}
func proof(n core.NodeConfig, inc string, quiet bool) NodeProof {
	return NodeProof{Owner: core.ExecutionOwner{NodeID: n.ID, Incarnation: inc, Generation: 1}, PoolIdentity: "physical-pool-" + n.ID, NativeHomeIdentity: "native-home-" + n.ID, Quiescent: quiet, Heartbeat: core.NodeHeartbeat{ID: n.ID, Incarnation: inc, TemplateID: n.TemplateID, CPUCount: n.CPUCount, MemoryMB: n.MemoryMB, DiskSizeMB: n.DiskSizeMB}}
}
func TestPolicyDrainVersionAndOwnerProof(t *testing.T) {
	s, cfg := privateStore(t)
	ctx := context.Background()
	n := nodeConfig("a", 4)
	if err := s.ConfigureClusterID(ctx, "cluster-policy"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	p := proof(n, "first", false)
	if _, err := s.RegisterNode(ctx, p); err != nil {
		t.Fatal(err)
	}
	initial, err := s.NodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	action, err := s.DecideNodePolicyAction(ctx, NodePolicyActionRequest{ActionID: "drain-first", ClusterID: "cluster-policy", NodeID: n.ID, Incarnation: "first", ExpectedRevision: initial.Version, State: core.NodeDraining, MaxInstances: initial.MaxInstances, MaxSnapshots: initial.MaxSnapshots}, "")
	draining := action.Policy
	if err != nil || action.Decision != "committed" || !draining.Draining || draining.Version <= initial.Version {
		t.Fatal("drain was not durably versioned")
	}
	if refused, err := s.DecideNodePolicyAction(ctx, NodePolicyActionRequest{ActionID: "foreign-ready", ClusterID: "cluster-policy", NodeID: n.ID, Incarnation: "foreign", ExpectedRevision: draining.Version, State: core.NodeReady, MaxInstances: draining.MaxInstances, MaxSnapshots: draining.MaxSnapshots}, ""); err != nil || refused.Decision != "refused" || refused.Reason != "owner_conflict" {
		t.Fatal("foreign owner changed policy")
	}
	next := proof(n, "second", false)
	if _, err = s.RegisterNode(ctx, next); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatal("incarnation replacement trusted stale PG counters")
	}
	next.Quiescent = true
	if _, err = s.RegisterNode(ctx, next); err != nil {
		t.Fatal(err)
	}
	got, err := s.NodePolicy(ctx, n.ID)
	if err != nil || !got.Draining || got.Version != draining.Version {
		t.Fatal("registration reopened drain or changed desired policy")
	}
	// Shrink is desired policy, never destroys existing node-owned resources.
	n.MaxInstances = 1
	if err = s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	got, err = s.NodePolicy(ctx, n.ID)
	if err != nil || got.MaxInstances != 1 || !got.Draining || got.Version <= draining.Version {
		t.Fatal("shrink did not preserve/version drain")
	}
	s.Close()
	s, err = Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err = s.NodePolicy(ctx, n.ID)
	if err != nil || !got.Draining || got.MaxInstances != 1 {
		t.Fatal("restart lost desired policy")
	}
	bad := proof(n, "third", true)
	bad.PoolIdentity = "foreign-pool"
	if _, err = s.RegisterNode(ctx, bad); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatal("foreign native pool replaced registered ownership")
	}
}
func TestConfigureUsesActualQuiescenceNotLegacyRows(t *testing.T) {
	s, _ := privateStore(t)
	ctx := context.Background()
	n := nodeConfig("a", 4)
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	p := proof(n, "owner", false)
	if _, err := s.RegisterNode(ctx, p); err != nil {
		t.Fatal(err)
	}
	changed := n
	changed.Address = "https://replacement.example"
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{changed}); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatal("empty legacy tables were treated as native quiescence")
	}
	p.Quiescent = true
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{changed}, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureNodes(ctx, nil); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatal("node removal lacked native proof")
	}
	if err := s.ConfigureNodes(ctx, nil, p); err != nil {
		t.Fatal(err)
	}
}
func TestCatalogNodePolicyPersistsWithoutInventingDefaultOrWeakeningCustody(t *testing.T) {
	s, cfg := privateStore(t)
	ctx := context.Background()
	if err := s.ConfigureClusterID(ctx, "catalog-cluster"); err != nil {
		t.Fatal(err)
	}
	n := nodeConfig("catalog-node", 2)
	n.TemplateID = ""
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	owner := proof(n, "catalog-owner", false)
	if _, err := s.RegisterNode(ctx, owner); err != nil {
		t.Fatal(err)
	}
	initial, err := s.NodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if action, err := s.DecideNodePolicyAction(ctx, NodePolicyActionRequest{ActionID: "catalog-drain", ClusterID: "catalog-cluster", NodeID: n.ID, Incarnation: owner.Owner.Incarnation, ExpectedRevision: initial.Version, State: core.NodeDraining, MaxInstances: initial.MaxInstances, MaxSnapshots: initial.MaxSnapshots}, ""); err != nil || action.Decision != "committed" {
		t.Fatalf("catalog drain: %+v, %v", action, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	current, err := reopened.Node(ctx, n.ID)
	if err != nil || current.TemplateID != "" || current.Incarnation != owner.Owner.Incarnation || current.State != core.NodeDraining {
		t.Fatalf("catalog-only policy or ownership changed across reopen: %v", err)
	}
	changed := n
	changed.TemplateID = "unproven-default"
	if err := reopened.ConfigureNodes(ctx, []core.NodeConfig{changed}); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatal("omitting a static default bypassed native custody for a later profile change")
	}
}

func TestSnapshotPolicyVersionChangesOnlyWithDesiredLimit(t *testing.T) {
	s, cfg := privateStore(t)
	ctx := context.Background()
	n := nodeConfig("a", 4)
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	before, err := s.NodePolicy(ctx, n.ID)
	if err != nil || before.MaxSnapshots != 8 {
		t.Fatal("new node lost persisted global snapshot limit")
	}
	if err = s.ConfigureSnapshotLimit(ctx, 8); err != nil {
		t.Fatal(err)
	}
	same, err := s.NodePolicy(ctx, n.ID)
	if err != nil || same.Version != before.Version {
		t.Fatal("unchanged snapshot policy advanced version")
	}
	if err = s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	same, err = s.NodePolicy(ctx, n.ID)
	if err != nil || same.Version != before.Version {
		t.Fatal("unchanged node config advanced version")
	}
	if err = s.ConfigureSnapshotLimit(ctx, 2); err != nil {
		t.Fatal(err)
	}
	after, err := s.NodePolicy(ctx, n.ID)
	if err != nil || after.MaxSnapshots != 2 || after.Version <= before.Version {
		t.Fatal("snapshot limit shrink was not durably versioned")
	}
	s.Close()
	s, err = Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	after, err = s.NodePolicy(ctx, n.ID)
	if err != nil || after.MaxSnapshots != 2 {
		t.Fatal("snapshot desired policy lost on restart")
	}
}
