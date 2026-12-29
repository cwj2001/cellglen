package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"math"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"

	"github.com/cwj2001/cellglen/internal/core"
)

func policyActionFixture(t *testing.T) (*Store, Config, core.NodeConfig, NodePolicyActionRequest) {
	t.Helper()
	s, cfg := privateStore(t)
	ctx := context.Background()
	n := nodeConfig("action-node", 4)
	if err := s.ConfigureClusterID(ctx, "action-cluster"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode(ctx, proof(n, "action-owner", false)); err != nil {
		t.Fatal(err)
	}
	p, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s, cfg, n, NodePolicyActionRequest{ActionID: "original", ClusterID: "action-cluster", NodeID: n.ID, Incarnation: p.Incarnation, ExpectedRevision: p.Policy.Version, State: core.NodeDraining, MaxInstances: 4, MaxSnapshots: 8}
}

func TestNodePolicyActionRetainsOriginalDecisionAfterSupersession(t *testing.T) {
	s, cfg, _, request := policyActionFixture(t)
	ctx := context.Background()
	original, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || original.Decision != "committed" || !original.Current || original.Applied || original.Policy != (Policy{Version: request.ExpectedRevision + 1, Draining: true, MaxInstances: 4, MaxSnapshots: 8}) {
		t.Fatalf("original decision: %+v, %v", original, err)
	}
	next := request
	next.ActionID, next.ExpectedRevision, next.State = "next", original.Policy.Version, core.NodeReady
	if got, err := s.DecideNodePolicyAction(ctx, next, ""); err != nil || got.Decision != "committed" {
		t.Fatalf("supersession: %+v, %v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.DecideNodePolicyAction(ctx, request, "owner_conflict")
	original.Current = false
	if err != nil || got != original {
		t.Fatalf("same identity changed historical decision: got %+v want %+v, %v", got, original, err)
	}
	read, err := reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || read != original {
		t.Fatalf("lookup changed historical decision: %+v, %v", read, err)
	}
}

func TestNodePolicyActionSameIDConcurrentAcrossHandles(t *testing.T) {
	for _, conflicting := range []bool{false, true} {
		t.Run(map[bool]string{false: "equal", true: "conflicting"}[conflicting], func(t *testing.T) {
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
					if conflicting && i == 1 {
						r.State = core.NodeReady
					}
					a, err := handle.DecideNodePolicyAction(ctx, r, "")
					results <- result{a, err}
				}(i, handle)
			}
			close(start)
			first, second := <-results, <-results
			if conflicting {
				if first.err != nil {
					first, second = second, first
				}
				if first.err != nil || first.action.Decision != "committed" || !errors.Is(second.err, ErrPolicyActionConflict) {
					t.Fatalf("conflicting identity: %+v / %+v", first, second)
				}
			} else if first.err != nil || second.err != nil || first.action != second.action || first.action.Decision != "committed" {
				t.Fatalf("equal identity: %+v / %+v", first, second)
			}
			current, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil || current.Policy.Version != request.ExpectedRevision+1 || current.Policy != first.action.Policy {
				t.Fatalf("identity advanced policy more than once: %+v, %v", current, err)
			}
		})
	}
}

func TestNodePolicyActionConflictingReuseHasNoEffects(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	original, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*NodePolicyActionRequest){
		func(r *NodePolicyActionRequest) { r.ClusterID = "foreign-cluster" },
		func(r *NodePolicyActionRequest) { r.NodeID = "foreign-node" },
		func(r *NodePolicyActionRequest) { r.Incarnation = "foreign-owner" },
		func(r *NodePolicyActionRequest) { r.ExpectedRevision++ },
		func(r *NodePolicyActionRequest) { r.State = core.NodeReady },
		func(r *NodePolicyActionRequest) { r.MaxInstances++ },
		func(r *NodePolicyActionRequest) { r.MaxSnapshots++ },
		func(r *NodePolicyActionRequest) { r.TieredDemotion = "null" },
	}
	for i, mutate := range mutations {
		conflict := request
		mutate(&conflict)
		if _, err := s.DecideNodePolicyAction(ctx, conflict, "lease_not_fresh"); !errors.Is(err, ErrPolicyActionConflict) {
			t.Fatalf("field %d conflicting reuse: %v", i, err)
		}
		got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
		if err != nil || got != original {
			t.Fatalf("field %d changed original: %+v, %v", i, got, err)
		}
		p, err := s.ReadNodePolicy(ctx, n.ID)
		if err != nil || p.Policy != original.Policy {
			t.Fatalf("field %d mutated policy: %+v, %v", i, p, err)
		}
	}
	foreign := request
	foreign.ActionID, foreign.ClusterID = "foreign-new", "foreign-cluster"
	if _, err := s.DecideNodePolicyAction(ctx, foreign, ""); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("configured cluster replaced: %v", err)
	}
	if _, err := s.ReadNodePolicyAction(ctx, foreign.ActionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign cluster retained: %v", err)
	}
}

func TestNodePolicyActionRefusalRemainsOriginalAfterPreconditionsRecover(t *testing.T) {
	for _, reason := range []string{"node_not_found", "owner_unavailable", "owner_conflict", "lease_not_fresh"} {
		t.Run(reason, func(t *testing.T) {
			s, cfg, n, request := policyActionFixture(t)
			ctx := context.Background()
			before, err := s.ReadNodePolicy(ctx, n.ID)
			if err != nil {
				t.Fatal(err)
			}
			original, err := s.DecideNodePolicyAction(ctx, request, reason)
			owner := proof(n, request.Incarnation, false)
			if err != nil || original.Decision != "refused" || original.Reason != reason || original.Owner != owner.Owner || original.PoolIdentity != owner.PoolIdentity || original.NativeHomeIdentity != owner.NativeHomeIdentity || original.Policy != (Policy{}) || original.Applied || original.Current {
				t.Fatalf("original refusal lost binding: %+v, %v", original, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got, err := reopened.DecideNodePolicyAction(ctx, request, "")
			if err != nil || got != original {
				t.Fatalf("recovery changed refusal: %+v, %v", got, err)
			}
			after, err := reopened.ReadNodePolicy(ctx, n.ID)
			if err != nil || after != before {
				t.Fatalf("refusal mutated policy: %+v, %v", after, err)
			}
			request.ActionID = "new-authorized-action"
			got, err = reopened.DecideNodePolicyAction(ctx, request, "")
			if err != nil || got.Decision != "committed" {
				t.Fatalf("new identity could not decide independently: %+v, %v", got, err)
			}
		})
	}
}

func TestNodePolicyActionHistorySurvivesOwnerReplacementRemovalAndReincarnation(t *testing.T) {
	s, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	original, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode(ctx, proof(n, "replacement-owner", true)); err != nil {
		t.Fatal(err)
	}
	original.Current = false
	got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != original {
		t.Fatalf("replacement made old owner current: %+v, %v", got, err)
	}
	if err := s.ConfigureNodes(ctx, nil, proof(n, "replacement-owner", true)); err != nil {
		t.Fatal(err)
	}
	got, err = s.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != original {
		t.Fatalf("removal erased receipt: %+v, %v", got, err)
	}
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode(ctx, proof(n, "third-owner", false)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err = reopened.DecideNodePolicyAction(ctx, request, "owner_conflict")
	if err != nil || got != original {
		t.Fatalf("reincarnation rewrote history: %+v, %v", got, err)
	}
}

func TestNodePolicyActionAppliedEvidenceIsExactMonotonicAndHistorical(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	original, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*NodePolicyAction){
		func(a *NodePolicyAction) { a.Request.ActionID = "missing" },
		func(a *NodePolicyAction) { a.Request.ClusterID = "foreign" },
		func(a *NodePolicyAction) { a.Request.NodeID = "foreign" },
		func(a *NodePolicyAction) { a.Request.Incarnation = "foreign" },
		func(a *NodePolicyAction) { a.Request.ExpectedRevision++ },
		func(a *NodePolicyAction) { a.Request.State = core.NodeReady },
		func(a *NodePolicyAction) { a.Request.MaxInstances++ },
		func(a *NodePolicyAction) { a.Request.MaxSnapshots++ },
		func(a *NodePolicyAction) { a.Request.TieredDemotion = "{}" },
		func(a *NodePolicyAction) { a.Owner.NodeID = "foreign" },
		func(a *NodePolicyAction) { a.Owner.Incarnation = "foreign" },
		func(a *NodePolicyAction) { a.Owner.Generation++ },
		func(a *NodePolicyAction) { a.PoolIdentity = "foreign" },
		func(a *NodePolicyAction) { a.NativeHomeIdentity = "foreign" },
		func(a *NodePolicyAction) { a.Decision = "refused" },
		func(a *NodePolicyAction) { a.Reason = "revision_conflict" },
		func(a *NodePolicyAction) { a.Policy.Version++ },
		func(a *NodePolicyAction) { a.Policy.Draining = false },
		func(a *NodePolicyAction) { a.Policy.MaxInstances++ },
		func(a *NodePolicyAction) { a.Policy.MaxSnapshots++ },
		func(a *NodePolicyAction) { a.Policy.TieredDemotion = "null" },
	}
	for i, mutate := range mutations {
		bad := original
		mutate(&bad)
		if err := s.MarkNodePolicyActionApplied(ctx, bad); !errors.Is(err, ErrPolicyActionConflict) {
			t.Fatalf("field %d accepted false ACK: %v", i, err)
		}
		got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
		if err != nil || got != original {
			t.Fatalf("failed ACK changed decision: %+v, %v", got, err)
		}
	}
	next := request
	next.ActionID, next.ExpectedRevision, next.State = "next", original.Policy.Version, core.NodeReady
	if a, err := s.DecideNodePolicyAction(ctx, next, ""); err != nil || a.Decision != "committed" {
		t.Fatalf("superseding policy: %+v, %v", a, err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The ACK belongs to the pinned original payload even after supersession.
	for range 2 {
		if err := s.MarkNodePolicyActionApplied(ctx, original); err != nil {
			t.Fatal(err)
		}
	}
	original.Applied, original.Current = true, false
	got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != original {
		t.Fatalf("historical ACK not retained: %+v, %v", got, err)
	}
	after, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil || after != before {
		t.Fatalf("historical ACK changed current policy: %+v, %v", after, err)
	}
	// Even a failed subsequent evidence write cannot clear the saved ACK.
	bad := original
	bad.NativeHomeIdentity = "wrong-home"
	if err := s.MarkNodePolicyActionApplied(ctx, bad); !errors.Is(err, ErrPolicyActionConflict) {
		t.Fatal(err)
	}
	got, err = s.DecideNodePolicyAction(ctx, request, "lease_not_fresh")
	if err != nil || got != original {
		t.Fatalf("failed later evidence changed original: %+v, %v", got, err)
	}
}

func TestNodePolicyActionCurrentComparesCompletePolicyAndCustody(t *testing.T) {
	for _, change := range []string{"instances", "snapshots", "owner", "pool", "home", "draining", "demotion"} {
		t.Run(change, func(t *testing.T) {
			s, _, n, request := policyActionFixture(t)
			ctx := context.Background()
			original, err := s.DecideNodePolicyAction(ctx, request, "")
			if err != nil {
				t.Fatal(err)
			}
			// Leave revision unchanged to catch a revision-only relevance comparison.
			var query string
			switch change {
			case "instances":
				query = "UPDATE cluster_nodes SET max_instances=3 WHERE id=$1"
			case "snapshots":
				query = "UPDATE node_policy SET max_snapshots=7 WHERE node_id=$1"
			case "owner":
				query = "UPDATE cluster_nodes SET incarnation='different' WHERE id=$1"
			case "pool":
				query = "UPDATE node_policy SET pool_identity='different' WHERE node_id=$1"
			case "home":
				query = "UPDATE node_policy SET native_home_identity='different' WHERE node_id=$1"
			case "draining":
				query = "UPDATE cluster_nodes SET state='ready' WHERE id=$1"
			case "demotion":
				query = "UPDATE node_policy SET tiered_demotion='{}' WHERE node_id=$1"
			}
			if _, err := s.db.ExecContext(ctx, query, n.ID); err != nil {
				t.Fatal(err)
			}
			original.Current = false
			got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
			if err != nil || got != original {
				t.Fatalf("incomplete relevance comparison: %+v, %v", got, err)
			}
		})
	}
}

func TestNodePolicyActionValidationBounds(t *testing.T) {
	base := NodePolicyActionRequest{ActionID: "a", ClusterID: "cluster", NodeID: "node", Incarnation: "owner", ExpectedRevision: 1, State: core.NodeReady, MaxInstances: 1, MaxSnapshots: 1}
	if !ValidNodePolicyActionRequest(base) {
		t.Fatal("valid binding rejected")
	}
	for _, id := range []string{"a", "A_0-z", strings.Repeat("a", 128)} {
		if !ValidNodePolicyActionID(id) {
			t.Fatalf("valid ID rejected: %q", id)
		}
	}
	for _, id := range []string{"", "-a", "_a", "a.b", "a/b", "a b", "é", strings.Repeat("a", 129)} {
		if ValidNodePolicyActionID(id) {
			t.Fatalf("invalid ID accepted: %q", id)
		}
	}
	for _, mutate := range []func(*NodePolicyActionRequest){
		func(r *NodePolicyActionRequest) { r.ClusterID = "" },
		func(r *NodePolicyActionRequest) { r.ClusterID = " \t" },
		func(r *NodePolicyActionRequest) { r.ClusterID = "a\x00b" },
		func(r *NodePolicyActionRequest) { r.ClusterID = "\xff" },
		func(r *NodePolicyActionRequest) { r.NodeID = "" },
		func(r *NodePolicyActionRequest) { r.NodeID = "a\x00b" },
		func(r *NodePolicyActionRequest) { r.NodeID = "\xff" },
		func(r *NodePolicyActionRequest) { r.Incarnation = "" },
		func(r *NodePolicyActionRequest) { r.Incarnation = "a\x00b" },
		func(r *NodePolicyActionRequest) { r.Incarnation = "\xff" },
		func(r *NodePolicyActionRequest) { r.ExpectedRevision = 0 },
		func(r *NodePolicyActionRequest) { r.ExpectedRevision = uint64(math.MaxInt64) + 1 },
		func(r *NodePolicyActionRequest) { r.State = core.NodeJoining },
		func(r *NodePolicyActionRequest) { r.MaxInstances = 0 },
		func(r *NodePolicyActionRequest) { r.MaxSnapshots = 0 },
	} {
		r := base
		mutate(&r)
		if ValidNodePolicyActionRequest(r) {
			t.Fatalf("invalid request accepted: %+v", r)
		}
	}
	base.ExpectedRevision, base.MaxInstances, base.MaxSnapshots = math.MaxInt64, math.MaxInt32, math.MaxInt32
	if !ValidNodePolicyActionRequest(base) {
		t.Fatal("signed SQL bounds rejected")
	}
}

// This connector forwards every operation to the real pgx driver. Only a
// successful COMMIT's returned acknowledgement is lost; no SQL result is faked.
type policyActionACKConnector struct {
	driver.Connector
	lose *atomic.Bool
}

func (c policyActionACKConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &policyActionACKConn{Conn: conn, lose: c.lose}, nil
}

type policyActionACKConn struct {
	driver.Conn
	lose *atomic.Bool
}

func (c *policyActionACKConn) Begin() (driver.Tx, error) {
	tx, err := c.Conn.Begin()
	if err != nil {
		return nil, err
	}
	return policyActionACKTx{Tx: tx, lose: c.lose}, nil
}

func (c *policyActionACKConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return policyActionACKTx{Tx: tx, lose: c.lose}, nil
}

func (c *policyActionACKConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *policyActionACKConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

type policyActionACKTx struct {
	driver.Tx
	lose *atomic.Bool
}

func (tx policyActionACKTx) Commit() error {
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	if tx.lose.CompareAndSwap(true, false) {
		return errors.New("successful PostgreSQL commit acknowledgement lost")
	}
	return nil
}

func TestNodePolicyActionLostCommitACKReopenSupersedeAndLookupOriginal(t *testing.T) {
	s, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	pg, err := ReadPostgresConfig(cfg.DSNFile)
	if err != nil {
		t.Fatal(err)
	}
	pg.RuntimeParams["search_path"] = cfg.Schema
	var lose atomic.Bool
	faultDB := sql.OpenDB(policyActionACKConnector{Connector: stdlib.GetConnector(*pg), lose: &lose})
	defer faultDB.Close()
	faultStore := &Store{db: faultDB}
	lose.Store(true)
	if _, err := faultStore.DecideNodePolicyAction(ctx, request, ""); err == nil {
		t.Fatal("lost commit acknowledgement reported success")
	}
	if lose.Load() {
		t.Fatal("fault did not follow a real successful commit")
	}
	if err := faultDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	wantPolicy := Policy{Version: request.ExpectedRevision + 1, Draining: true, MaxInstances: 4, MaxSnapshots: 8}
	current, err := reopened.ReadNodePolicy(ctx, n.ID)
	if err != nil || current.Incarnation != request.Incarnation || current.State != core.NodeDraining || current.Policy != wantPolicy {
		t.Fatalf("real commit missing after reopen: %+v, %v", current, err)
	}
	owner := proof(n, request.Incarnation, false)
	wantOriginal := NodePolicyAction{Request: request, Owner: owner.Owner, PoolIdentity: owner.PoolIdentity, NativeHomeIdentity: owner.NativeHomeIdentity, Decision: "committed", Policy: wantPolicy, Current: true}
	original, err := reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || original != wantOriginal {
		t.Fatalf("committed receipt missing after reopen: %+v, %v", original, err)
	}
	next := request
	next.ActionID, next.ExpectedRevision, next.State = "authorized-after-ack-loss", wantPolicy.Version, core.NodeReady
	changed, err := reopened.DecideNodePolicyAction(ctx, next, "")
	if err != nil || changed.Decision != "committed" || changed.Policy != (Policy{Version: request.ExpectedRevision + 2, MaxInstances: 4, MaxSnapshots: 8}) {
		t.Fatalf("subsequent authorized change: %+v, %v", changed, err)
	}
	wantOriginal.Current = false
	got, err := reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != wantOriginal {
		t.Fatalf("original lookup changed after authorized supersession: %+v, %v", got, err)
	}
	retry, err := reopened.DecideNodePolicyAction(ctx, request, "owner_conflict")
	if err != nil || retry != wantOriginal {
		t.Fatalf("original retry after uncertain commit: %+v, %v", retry, err)
	}
	current, err = reopened.ReadNodePolicy(ctx, n.ID)
	if err != nil || current.Policy != changed.Policy {
		t.Fatalf("original retry overwrote later policy: %+v, %v", current, err)
	}
}

func TestNodePolicyActionActualMissingNodeRefusalSurvivesRegistration(t *testing.T) {
	s, _, _, request := policyActionFixture(t)
	ctx := context.Background()
	request.NodeID, request.Incarnation = "initially-missing", "later-owner"
	a, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || a.Decision != "refused" || a.Reason != "node_not_found" || a.PoolIdentity != "" || a.NativeHomeIdentity != "" {
		t.Fatalf("missing owner refusal: %+v, %v", a, err)
	}
	n := nodeConfig(request.NodeID, 4)
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}, proof(nodeConfig("action-node", 4), "action-owner", true)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode(ctx, proof(n, request.Incarnation, false)); err != nil {
		t.Fatal(err)
	}
	got, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || got != a {
		t.Fatalf("registration changed original missing refusal: %+v, %v", got, err)
	}
}

func TestNodePolicyActionCurrentRequiresExactDesiredStateWithoutGrantingApplication(t *testing.T) {
	s, _, n, request := policyActionFixture(t)
	ctx := context.Background()
	request.State = core.NodeReady
	a, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || a.Decision != "committed" || !a.Current || a.Applied {
		t.Fatalf("ready desired decision: %+v, %v", a, err)
	}
	// Joining is a different desired state, despite also being non-draining.
	if _, err := s.db.ExecContext(ctx, "UPDATE cluster_nodes SET state='joining' WHERE id=$1", n.ID); err != nil {
		t.Fatal(err)
	}
	a.Current = false
	got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != a {
		t.Fatalf("different desired state remained current or changed application: %+v, %v", got, err)
	}
}

func TestNodePolicyActionEvidenceStorageFailurePreservesCommittedDecision(t *testing.T) {
	s, cfg, _, request := policyActionFixture(t)
	ctx := context.Background()
	a, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil {
		t.Fatal(err)
	}
	db, _, _, err := connectPostgres(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable := &Store{db: db}
	if err := unavailable.MarkNodePolicyActionApplied(ctx, a); err == nil {
		t.Fatal("unavailable evidence store reported success")
	}
	got, err := s.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != a {
		t.Fatalf("failed ACK write changed committed decision: %+v, %v", got, err)
	}
	if err := s.MarkNodePolicyActionApplied(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	a.Applied = true
	got, err = reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != a {
		t.Fatalf("reopen lost historical ACK: %+v, %v", got, err)
	}
	// Retrying a stale, Applied=false receipt is an idempotent ACK, not a reset.
	got.Applied = false
	if err := reopened.MarkNodePolicyActionApplied(ctx, got); err != nil {
		t.Fatal(err)
	}
	got, err = reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != a {
		t.Fatalf("stale receipt cleared ACK: %+v, %v", got, err)
	}
}

func TestNodePolicyActionSchemaTwoUpgradePreservesCurrentPolicyWithoutInventingActions(t *testing.T) {
	s, cfg, n, request := policyActionFixture(t)
	ctx := context.Background()
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DROP TABLE node_policy_actions; UPDATE schema_version SET version=2 WHERE singleton=1"); err != nil {
		t.Fatal(err)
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
		t.Fatalf("schema2 upgrade changed policy: %+v want %+v, %v", after, before, err)
	}
	if _, err := reopened.ReadNodePolicyAction(ctx, request.ActionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("upgrade invented an action: %v", err)
	}
	a, err := reopened.DecideNodePolicyAction(ctx, request, "")
	if err != nil || a.Decision != "committed" || !a.Current {
		t.Fatalf("upgraded policy could not decide action: %+v, %v", a, err)
	}
}

func TestNodePolicyActionPreservesRegisteredOpaqueIdentitiesAcrossReopen(t *testing.T) {
	s, cfg := privateStore(t)
	ctx := context.Background()
	cluster := "cluster/opaque:" + strings.Repeat("c", 300)
	incarnation := "incarnation opaque/with:punctuation." + strings.Repeat("i", 160)
	n := nodeConfig("registered.node."+strings.Repeat("n", 120), 4)
	// Store.ConfigureNodes owns the configured-ID domain; it has no identifier
	// regexp or character limit. Do not make the address encode this opaque ID.
	n.Address = "https://registered.example"
	if err := s.ConfigureClusterID(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{n}); err != nil {
		t.Fatalf("existing configured ID was rejected: %v", err)
	}
	owner := proof(n, incarnation, false)
	if _, err := s.RegisterNode(ctx, owner); err != nil {
		t.Fatalf("existing opaque incarnation was rejected: %v", err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	request := NodePolicyActionRequest{ActionID: "opaque-identity-drain", ClusterID: cluster, NodeID: n.ID, Incarnation: incarnation, ExpectedRevision: before.Policy.Version, State: core.NodeDraining, MaxInstances: 4, MaxSnapshots: 8}
	want := NodePolicyAction{Request: request, Owner: owner.Owner, PoolIdentity: owner.PoolIdentity, NativeHomeIdentity: owner.NativeHomeIdentity, Decision: "committed", Policy: Policy{Version: before.Policy.Version + 1, Draining: true, MaxInstances: 4, MaxSnapshots: 8}, Current: true}
	got, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || got != want {
		t.Fatalf("identified action narrowed existing registered identities: got %+v want %+v, %v", got, want, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err = reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != want {
		t.Fatalf("reopen/lookup changed opaque original identities: %+v, %v", got, err)
	}
	got, err = reopened.DecideNodePolicyAction(ctx, request, "owner_conflict")
	if err != nil || got != want {
		t.Fatalf("same-ID reentry rejected saved opaque binding: %+v, %v", got, err)
	}
	next := request
	next.ActionID, next.ExpectedRevision, next.State = "opaque-identity-ready", want.Policy.Version, core.NodeReady
	if changed, err := reopened.DecideNodePolicyAction(ctx, next, ""); err != nil || changed.Decision != "committed" {
		t.Fatalf("subsequent opaque-owner action: %+v, %v", changed, err)
	}
	want.Current = false
	got, err = reopened.ReadNodePolicyAction(ctx, request.ActionID)
	if err != nil || got != want {
		t.Fatalf("supersession changed opaque original receipt: %+v, %v", got, err)
	}
}
