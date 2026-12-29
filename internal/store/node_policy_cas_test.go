package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestReadNodePolicyRetainsOwnerStateAndLimitsAcrossReopen(t *testing.T) {
	s, cfg := privateStore(t)
	ctx := context.Background()
	if err := s.ConfigureClusterID(ctx, "view-cluster"); err != nil {
		t.Fatal(err)
	}
	n := nodeConfig("policy-view", 4)
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	joining, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if joining.NodeID != n.ID || joining.Incarnation != "" || joining.State != core.NodeJoining || joining.Policy.Version == 0 || joining.Policy.Draining || joining.Policy.MaxInstances != 4 || joining.Policy.MaxSnapshots != 8 {
		t.Fatalf("joining node was not read faithfully: %+v", joining)
	}
	bootstrap, err := s.NodePolicy(ctx, n.ID)
	if err != nil || bootstrap != joining.Policy {
		t.Fatalf("bootstrap policy changed: %+v, %v", bootstrap, err)
	}
	if _, err := s.ReadNodePolicy(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing policy: %v", err)
	}
	if _, err := s.RegisterNode(ctx, proof(n, "view-owner", false)); err != nil {
		t.Fatal(err)
	}
	ready, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || ready.NodeID != n.ID || ready.Incarnation != "view-owner" || ready.State != core.NodeReady || ready.Policy != joining.Policy {
		t.Fatalf("registered owner: %+v, %v", ready, err)
	}
	request := NodePolicyActionRequest{ActionID: "drain", ClusterID: "view-cluster", NodeID: n.ID, Incarnation: ready.Incarnation, ExpectedRevision: ready.Policy.Version, State: core.NodeDraining, MaxInstances: 4, MaxSnapshots: 8}
	draining, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || draining.Decision != "committed" || !draining.Policy.Draining || draining.Policy.Version != joining.Policy.Version+1 {
		t.Fatalf("drain: %+v, %v", draining, err)
	}
	request.ActionID, request.ExpectedRevision = "same-state-new-action", draining.Policy.Version
	same, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || same.Decision != "committed" || !same.Policy.Draining || same.Policy.Version != draining.Policy.Version+1 {
		t.Fatalf("new same-state action: %+v, %v", same, err)
	}
	n.MaxInstances = 2
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureSnapshotLimit(ctx, 3); err != nil {
		t.Fatal(err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || before.NodeID != n.ID || before.Incarnation != "view-owner" || before.State != core.NodeDraining || before.Policy != (Policy{Version: same.Policy.Version + 2, Draining: true, MaxInstances: 2, MaxSnapshots: 3}) {
		t.Fatalf("full desired view: %+v, %v", before, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, err := reopened.ReadNodePolicy(ctx, n.ID)
	if err != nil || after != before {
		t.Fatalf("reopen changed desired view: %+v want %+v, %v", after, before, err)
	}
}

func TestNodePolicyActionCASRefusalsNeverChangeDesiredPolicy(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	accepted, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || accepted.Decision != "committed" {
		t.Fatalf("initial drain: %+v, %v", accepted, err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name                     string
		revision                 uint64
		node, incarnation, state string
		instances, snapshots     int
		reason                   string
		malformed                bool
	}{
		{"stale", request.ExpectedRevision, n.ID, request.Incarnation, core.NodeReady, 4, 8, "revision_conflict", false},
		{"future", before.Policy.Version + 1, n.ID, request.Incarnation, core.NodeReady, 4, 8, "revision_conflict", false},
		{"signed-max", math.MaxInt64, n.ID, request.Incarnation, core.NodeReady, 4, 8, "revision_conflict", false},
		{"zero", 0, n.ID, request.Incarnation, core.NodeReady, 4, 8, "", true},
		{"unsigned", uint64(math.MaxInt64) + 1, n.ID, request.Incarnation, core.NodeReady, 4, 8, "", true},
		{"unsigned-max", math.MaxUint64, n.ID, request.Incarnation, core.NodeReady, 4, 8, "", true},
		{"invalid-state", before.Policy.Version, n.ID, request.Incarnation, "offline", 4, 8, "", true},
		{"missing-node", before.Policy.Version, "missing", request.Incarnation, core.NodeReady, 4, 8, "node_not_found", false},
		{"wrong-owner", before.Policy.Version, n.ID, "foreign", core.NodeReady, 4, 8, "owner_conflict", false},
		{"empty-owner", before.Policy.Version, n.ID, "", core.NodeReady, 4, 8, "", true},
		{"instance-limits", before.Policy.Version, n.ID, request.Incarnation, core.NodeReady, 5, 8, "limits_conflict", false},
		{"snapshot-limits", before.Policy.Version, n.ID, request.Incarnation, core.NodeReady, 4, 9, "limits_conflict", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NodePolicyActionRequest{ActionID: tt.name, ClusterID: request.ClusterID, NodeID: tt.node, Incarnation: tt.incarnation, ExpectedRevision: tt.revision, State: tt.state, MaxInstances: tt.instances, MaxSnapshots: tt.snapshots}
			a, err := s.DecideNodePolicyAction(ctx, r, "")
			if tt.malformed {
				if !errors.Is(err, ErrConflict) {
					t.Fatalf("malformed input: %+v, %v", a, err)
				}
				if _, err := s.ReadNodePolicyAction(ctx, r.ActionID); !errors.Is(err, ErrNotFound) {
					t.Fatalf("malformed input retained: %v", err)
				}
			} else if err != nil || a.Decision != "refused" || a.Reason != tt.reason || a.Policy != (Policy{}) || a.Current || a.Applied {
				t.Fatalf("conditional refusal: %+v, %v", a, err)
			}
			after, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil || after != before {
				t.Fatalf("refusal changed desired policy: %+v want %+v, %v", after, before, err)
			}
			node, err := s.Node(ctx, n.ID)
			if err != nil || node.Incarnation != before.Incarnation || node.State != before.State || node.MaxInstances != before.Policy.MaxInstances {
				t.Fatalf("refusal changed node: %+v, %v", node, err)
			}
		})
	}
}

func TestNodePolicyActionConcurrentDifferentIDsSameRevisionCommitOnce(t *testing.T) {
	s, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	db, _, _, err := connectPostgres(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other := &Store{db: db}
	type result struct {
		action NodePolicyAction
		err    error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for i, handle := range []*Store{s, other} {
		go func(i int, handle *Store) {
			<-start
			r := request
			r.ActionID = fmt.Sprintf("concurrent-%d", i)
			if i == 1 {
				r.State = core.NodeReady
			}
			a, err := handle.DecideNodePolicyAction(ctx, r, "")
			results <- result{a, err}
		}(i, handle)
	}
	close(start)
	commits, conflicts := 0, 0
	var winner NodePolicyAction
	for range 2 {
		got := <-results
		if got.err != nil {
			t.Fatal(got.err)
		}
		switch {
		case got.action.Decision == "committed":
			commits++
			winner = got.action
		case got.action.Decision == "refused" && got.action.Reason == "revision_conflict":
			conflicts++
		default:
			t.Fatalf("unexpected decision: %+v", got.action)
		}
	}
	if commits != 1 || conflicts != 1 {
		t.Fatalf("commits=%d conflicts=%d", commits, conflicts)
	}
	after, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || after.Policy != winner.Policy || after.State != winner.Request.State || after.Policy.Version != request.ExpectedRevision+1 {
		t.Fatalf("sole commit not retained: %+v winner %+v, %v", after, winner, err)
	}
}

func TestNodePolicyActionRejectsReplacedOwnerAtUnchangedRevision(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	if _, err := s.RegisterNode(ctx, proof(n, "new-owner", true)); err != nil {
		t.Fatal(err)
	}
	current, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || current.Policy.Version != request.ExpectedRevision {
		t.Fatalf("registration revised policy: %+v, %v", current, err)
	}
	old, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || old.Decision != "refused" || old.Reason != "owner_conflict" || old.PoolIdentity != "" || old.NativeHomeIdentity != "" {
		t.Fatalf("old owner granted custody: %+v, %v", old, err)
	}
	request.ActionID, request.Incarnation = "new-owner-action", current.Incarnation
	accepted, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || accepted.Decision != "committed" || accepted.Policy.Version != current.Policy.Version+1 {
		t.Fatalf("new owner: %+v, %v", accepted, err)
	}
}

func TestNodePolicyActionRejectsRevisionInvalidatedByCapacityConfiguration(t *testing.T) {
	for _, change := range []string{"instances", "snapshots"} {
		t.Run(change, func(t *testing.T) {
			s, _, n, request := policyActionFixture(t)
			ctx := context.Background()
			if change == "instances" {
				n.MaxInstances = 2
				if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
					t.Fatal(err)
				}
			} else if err := s.ConfigureSnapshotLimit(ctx, 3); err != nil {
				t.Fatal(err)
			}
			before, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil {
				t.Fatal(err)
			}
			a, err := s.DecideNodePolicyAction(ctx, request, "")
			if err != nil || a.Decision != "refused" || a.Reason != "revision_conflict" {
				t.Fatalf("old limits/revision: %+v, %v", a, err)
			}
			after, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil || after != before {
				t.Fatalf("stale request changed configured policy: %+v, %v", after, err)
			}
			// Even today's revision grants no permission to replace configured limits.
			request.ActionID, request.ExpectedRevision = "wrong-limits-current-revision", before.Policy.Version
			a, err = s.DecideNodePolicyAction(ctx, request, "")
			if err != nil || a.Decision != "refused" || a.Reason != "limits_conflict" {
				t.Fatalf("limits became authority: %+v, %v", a, err)
			}
		})
	}
}

func TestNodePolicyActionRefusesInvalidPolicyWithoutAdvancingRevision(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Corruption injection is not an alternate assertion seam: public reads below
	// establish that deciding an action cannot repair or mutate invalid policy.
	if _, err := s.db.ExecContext(ctx, "UPDATE node_policy SET max_snapshots=0 WHERE node_id=$1", n.ID); err != nil {
		t.Fatal(err)
	}
	a, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || a.Decision != "refused" || a.Reason != "invalid_policy" {
		t.Fatalf("invalid policy: %+v, %v", a, err)
	}
	if _, err := s.ReadNodePolicy(ctx, n.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("invalid policy repaired: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE node_policy SET max_snapshots=$1 WHERE node_id=$2", before.Policy.MaxSnapshots, n.ID); err != nil {
		t.Fatal(err)
	}
	after, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || after != before {
		t.Fatalf("refused action changed policy: %+v want %+v, %v", after, before, err)
	}
	saved, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || saved != a {
		t.Fatalf("repair changed original refusal: %+v, %v", saved, err)
	}
}
