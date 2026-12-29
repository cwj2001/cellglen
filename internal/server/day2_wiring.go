package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"math"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
)

func (s *Server) newDay2Ops(ctx context.Context) (*Day2OpsHandler, error) {
	evictor, err := NewNodeDrainEvictor(NodeDrainEvictorConfig{
		Backend: NodeAgentDrainBackend{ResolveNode: s.router.drainingOwner},
		IsNodeDraining: func(ctx context.Context, id string) (bool, error) {
			state, err := s.readDrainSnapshot(ctx, id)
			if err != nil || !state.Draining || state.version != nodeagent.RequiredDrainPolicyVersion(ctx) {
				return false, err
			}
			_, _, err = s.router.drainingOwner(id)
			return err == nil, err
		},
	})
	if err != nil {
		return nil, err
	}
	var events observability.ClusterEventStore
	if db := s.policy.db.PostgresDB(); db != nil {
		events, err = NewPostgresClusterEventStore(ctx, db, s.cfg.PostgresSchema, s.policy.db.DefaultStatementTimeoutInjected())
		if err != nil {
			return nil, fmt.Errorf("initialize cluster events: %w", err)
		}
	} else {
		events = &observability.ClusterEventLog{}
	}
	return NewDay2OpsHandler(Day2OpsConfig{
		Events: events, Evictor: evictor,
		LookupNode: s.lookupDrain, BeginDrain: s.beginDrain, ListSandboxes: s.drainSandboxes,
		ReadyNode: func(ctx context.Context, id string, expected uint64) (uint64, error) {
			return s.readyNode(ctx, store.NodePolicyActionRequest{NodeID: id, State: core.NodeReady, ExpectedRevision: expected})
		},
	})
}

type drainSnapshot struct {
	Day2DrainState
	target       nodePolicyTarget
	registration RegisteredNode
	version      uint64
	maxSnapshots int
	fresh        bool
}

// Join durable cordons to the installed, authenticated owners. A stale
// directory must never contribute a healthy node to the disruption budget.
func (s *Server) inspectDrain(ctx context.Context, id string, static []core.Node) (drainSnapshot, error) {
	var snap drainSnapshot
	var registered []RegisteredNode
	if s.registryAPI != nil {
		var err error
		registered, _, err = s.registryAPI.cfg.Store.ListNodes(ctx)
		if err != nil {
			return snap, err
		}
	}
	d := s.router
	d.mu.RLock()
	defer d.mu.RUnlock()
	target := d.byID[id]
	if target == nil {
		return snap, nodeagent.ErrNotFound
	}
	now := time.Now()
	count := func(n *executionNode, draining, fenced bool) {
		unavailable := draining || fenced || !d.schedulingReady(n) || n.seen.IsZero() || now.Sub(n.seen) >= d.lease
		snap.TotalNodes++
		if unavailable {
			snap.UnavailableNodes++
		}
		if n == target {
			snap.Draining, snap.NodeUnavailable = draining, unavailable
		}
	}
	for _, row := range static {
		n := d.byID[row.ID]
		if n == nil || n.registered || n.config != row.NodeConfig || n.info.Owner.Incarnation != row.Incarnation {
			return snap, store.ErrConfigurationConflict
		}
		count(n, row.State == core.NodeDraining, row.State != core.NodeReady)
	}
	for _, row := range registered {
		n := d.byID[row.NodeID]
		if n != nil && !n.registered {
			continue // Static registrations take precedence, as in applyNodeDirectory.
		}
		if n == nil || n.config.Address != row.Address || n.info.Owner.Incarnation != row.Incarnation {
			return snap, ErrNodeRegistryConflict
		}
		count(n, row.draining, row.FencedIncarnation != "")
		if n == target {
			snap.registration = row
		}
	}
	if snap.TotalNodes != len(d.byID) || target.policyUnknown || target.policyDirectoryInvalid || !target.policyCustodyMatches(&target.info) {
		return snap, store.ErrOwnerMismatch
	}
	snap.target = captureNodePolicyTarget(target)
	snap.version, snap.maxSnapshots = target.policyVersion, target.maxSnapshots
	snap.fresh = !target.seen.IsZero() && now.Sub(target.seen) < d.lease
	if version := snap.registration.policyVersion; version != 0 {
		if version < snap.version {
			return snap, ErrNodeRegistryConflict
		}
		snap.version = version
	}
	return snap, nil
}

func (s *Server) readDrainSnapshot(ctx context.Context, id string) (drainSnapshot, error) {
	nodes, err := s.policy.db.Nodes(ctx)
	if err != nil {
		return drainSnapshot{}, err
	}
	return s.inspectDrain(ctx, id, nodes)
}

func (s *Server) lookupDrain(ctx context.Context, id string) (Day2DrainState, error) {
	snap, err := s.readDrainSnapshot(ctx, id)
	return snap.Day2DrainState, err
}

func (s *Server) beginDrain(ctx context.Context, id string, admit func(Day2DrainState) error) (bool, uint64, error) {
	return s.transitionNode(ctx, store.NodePolicyActionRequest{NodeID: id, State: core.NodeDraining}, admit)
}

func (s *Server) readyNode(ctx context.Context, req store.NodePolicyActionRequest) (uint64, error) {
	changed, version, err := s.transitionNode(ctx, req, nil)
	if err == nil && changed {
		s.day2.recordUncordon(req.NodeID)
	}
	return version, err
}

const errPolicyPending drainError = "node policy not yet applied"

func (s *Server) transitionNode(ctx context.Context, req store.NodePolicyActionRequest, admit func(Day2DrainState) error) (bool, uint64, error) {
	id, draining := req.NodeID, req.State == core.NodeDraining
	s.policy.mu.Lock()
	var snap drainSnapshot
	action, err := s.policy.db.DecideNodeDrain(ctx, func(nodes []core.Node) (store.NodePolicyActionRequest, error) {
		var err error
		snap, err = s.inspectDrain(ctx, id, nodes)
		if err == nil && admit != nil {
			err = admit(snap.Day2DrainState)
		}
		if err != nil {
			return store.NodePolicyActionRequest{}, err
		}
		if !draining && !snap.fresh || req.ExpectedRevision != 0 && req.ExpectedRevision != snap.version {
			return store.NodePolicyActionRequest{}, store.ErrConflict
		}
		// Internal actions also pin the exact observed owner and limits.
		if req.ActionID != "" && (snap.registration.NodeID == "" || req.Incarnation != snap.target.owner.Incarnation ||
			req.MaxInstances != snap.target.config.MaxInstances || req.MaxSnapshots != snap.maxSnapshots) {
			return store.NodePolicyActionRequest{}, ErrNodeRegistryConflict
		}
		if snap.Draining == draining {
			return store.NodePolicyActionRequest{}, nil
		}
		if row := &snap.registration; row.NodeID != "" {
			// RegisterNode CASes the directory revision as well as preserving
			// the selected incarnation, labels, taints and independent fence.
			if snap.version >= math.MaxInt64 || snap.maxSnapshots == 0 {
				return store.NodePolicyActionRequest{}, ErrNodeRegistryConflict
			}
			row.policyVersion, row.draining = snap.version+1, draining
			_, err = s.registryAPI.cfg.Store.RegisterNode(ctx, *row)
			return store.NodePolicyActionRequest{}, err
		}
		return store.NodePolicyActionRequest{
			ActionID: req.State + "-" + rand.Text(), ClusterID: s.cfg.ClusterID, NodeID: id,
			Incarnation: snap.target.owner.Incarnation, State: req.State, ExpectedRevision: snap.version,
			MaxInstances: snap.target.config.MaxInstances, MaxSnapshots: snap.maxSnapshots,
		}, nil
	})
	if err != nil {
		s.policy.mu.Unlock()
		return false, 0, err
	}
	if action.Decision != "" {
		if action.Decision != "committed" {
			s.policy.mu.Unlock()
			return false, 0, store.ErrConflict
		}
		if !s.applyCommittedPolicy(ctx, snap.target, action) && !draining {
			return false, 0, errPolicyPending
		}
		return true, action.Policy.Version, nil
	}
	if snap.registration.policyVersion != 0 {
		s.router.mu.Lock()
		if snap.target.matches(s.router) {
			s.router.projectRegistryPolicy(snap.target.node, snap.registration)
		}
		s.router.mu.Unlock()
		snap.version = snap.registration.policyVersion
	}
	s.policy.mu.Unlock()
	s.applyPendingPolicy(ctx, id)
	if !draining {
		s.router.mu.RLock()
		n := snap.target.node
		applied := snap.target.matches(s.router) && !n.draining && n.info.PolicyVersion == snap.version && n.policyVersion == snap.version
		s.router.mu.RUnlock()
		if !applied {
			return false, 0, errPolicyPending
		}
	}
	return snap.Draining != draining, snap.version, nil
}

// Desired state alone is not permission to evict. Require the exact policy
// ACK, including on a resumed drain and before each individual operation.
func (d *executionRouter) drainingOwner(id string) (nodeagent.Service, core.ExecutionOwner, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := d.byID[id]
	if n == nil || !n.draining || n.policyVersion == 0 || n.policyUnknown || n.policyDirectoryInvalid || n.info.PolicyVersion != n.policyVersion || !n.policyCustodyMatches(&n.info) {
		return nil, core.ExecutionOwner{}, ErrNodeNotDraining
	}
	return n.service, n.info.Owner, nil
}

func (s *Server) drainSandboxes(ctx context.Context, id string) ([]DrainSandbox, error) {
	s.router.mu.RLock()
	n := s.router.byID[id]
	if n == nil {
		s.router.mu.RUnlock()
		return nil, nodeagent.ErrNotFound
	}
	owner, portable := n.info.Owner, n.info.RemoteHibernate
	s.router.mu.RUnlock()
	instances, err := n.instanceCatalog(ctx, nodeagent.CatalogRequest{Limit: 1000, Drain: true})
	if err != nil {
		return nil, err
	}
	sandboxes := make([]DrainSandbox, 0, len(instances))
	for _, i := range instances {
		if i.Owner != owner {
			return nil, store.ErrOwnerMismatch
		}
		sandboxes = append(sandboxes, DrainSandbox{SandboxID: i.ID, State: i.State, Pausable: portable,
			Skip: i.State != "running" && !isSuspendedState(i.State)})
	}
	return sandboxes, nil
}
