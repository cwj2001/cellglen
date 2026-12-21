package server

import (
	"context"
	"crypto/rand"
	"math"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
)

func (s *Server) newDay2Ops() (*Day2OpsHandler, error) {
	evictor, err := NewNodeDrainEvictor(NodeDrainEvictorConfig{
		Backend: NodeAgentDrainBackend{ResolveNode: s.router.drainingOwner},
		IsNodeDraining: func(ctx context.Context, id string) (bool, error) {
			state, err := s.lookupDrain(ctx, id)
			if err != nil || !state.Draining {
				return false, err
			}
			_, _, err = s.router.drainingOwner(id)
			return err == nil, err
		},
	})
	if err != nil {
		return nil, err
	}
	return NewDay2OpsHandler(Day2OpsConfig{
		Events: &observability.ClusterEventLog{}, Evictor: evictor,
		LookupNode: s.lookupDrain, BeginDrain: s.beginDrain, ListSandboxes: s.drainSandboxes,
	})
}

type drainSnapshot struct {
	Day2DrainState
	target       nodePolicyTarget
	registration RegisteredNode
	version      uint64
	maxSnapshots int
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
		unavailable := draining || fenced || !n.schedulingReady() || n.seen.IsZero() || now.Sub(n.seen) >= d.lease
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
		count(n, row.drainVersion != 0, row.FencedIncarnation != "")
		if n == target {
			snap.registration = row
		}
	}
	if snap.TotalNodes != len(d.byID) || target.policyUnknown || target.policyDirectoryInvalid || !target.policyCustodyMatches(&target.info) {
		return snap, store.ErrOwnerMismatch
	}
	snap.target = captureNodePolicyTarget(target)
	snap.version, snap.maxSnapshots = target.policyVersion, target.maxSnapshots
	return snap, nil
}

func (s *Server) lookupDrain(ctx context.Context, id string) (Day2DrainState, error) {
	nodes, err := s.policy.db.Nodes(ctx)
	if err != nil {
		return Day2DrainState{}, err
	}
	snap, err := s.inspectDrain(ctx, id, nodes)
	return snap.Day2DrainState, err
}

func (s *Server) beginDrain(ctx context.Context, id string, admit func(Day2DrainState) error) (bool, error) {
	s.policy.mu.Lock()
	var snap drainSnapshot
	action, err := s.policy.db.DecideNodeDrain(ctx, func(nodes []core.Node) (store.NodePolicyActionRequest, error) {
		var err error
		snap, err = s.inspectDrain(ctx, id, nodes)
		if err == nil {
			err = admit(snap.Day2DrainState)
		}
		if err != nil || snap.Draining {
			return store.NodePolicyActionRequest{}, err
		}
		if row := &snap.registration; row.NodeID != "" {
			// Registry-only owners have no static policy row. CAS the exact
			// incarnation and retain the revision for peers and restart.
			if snap.version >= math.MaxInt64 || snap.maxSnapshots == 0 {
				return store.NodePolicyActionRequest{}, ErrNodeRegistryConflict
			}
			row.drainVersion = snap.version + 1
			_, err = s.registryAPI.cfg.Store.RegisterNode(ctx, *row)
			return store.NodePolicyActionRequest{}, err
		}
		return store.NodePolicyActionRequest{
			ActionID: "drain-" + rand.Text(), ClusterID: s.cfg.ClusterID, NodeID: id,
			Incarnation: snap.target.owner.Incarnation, State: core.NodeDraining, ExpectedRevision: snap.version,
			MaxInstances: snap.target.config.MaxInstances, MaxSnapshots: snap.maxSnapshots,
		}, nil
	})
	if err != nil {
		s.policy.mu.Unlock()
		return false, err
	}
	if action.Decision != "" {
		if action.Decision != "committed" {
			s.policy.mu.Unlock()
			return false, store.ErrConflict
		}
		s.applyCommittedPolicy(ctx, snap.target, action)
		return true, nil
	}
	if version := snap.registration.drainVersion; version != 0 {
		s.router.mu.Lock()
		if snap.target.matches(s.router) {
			s.router.projectRegistryDrain(snap.target.node, version)
		}
		s.router.mu.Unlock()
	}
	s.policy.mu.Unlock()
	s.applyPendingPolicy(ctx, id)
	return !snap.Draining, nil
}

// Desired state alone is not permission to evict. Require the exact policy
// ACK, including on a resumed drain and before each individual operation.
func (d *executionRouter) drainingOwner(id string) (nodeagent.Service, core.ExecutionOwner, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := d.byID[id]
	if n == nil || !n.draining || n.policyUnknown || n.policyDirectoryInvalid || n.info.PolicyVersion != n.policyVersion || !n.policyCustodyMatches(&n.info) {
		return nil, core.ExecutionOwner{}, ErrNodeNotDraining
	}
	return n.service, n.info.Owner, nil
}

func (s *Server) drainSandboxes(ctx context.Context, id string) ([]DrainSandbox, error) {
	instances, err := s.router.nodeCatalog(ctx, id)
	if err != nil {
		return nil, err
	}
	s.router.mu.RLock()
	n := s.router.byID[id]
	if n == nil {
		s.router.mu.RUnlock()
		return nil, nodeagent.ErrNotFound
	}
	owner, portable := n.info.Owner, n.info.RemoteHibernate
	s.router.mu.RUnlock()
	sandboxes := make([]DrainSandbox, 0, len(instances))
	for _, i := range instances {
		if i.Owner != owner {
			return nil, store.ErrOwnerMismatch
		}
		sandboxes = append(sandboxes, DrainSandbox{SandboxID: i.ID, State: i.State, Pausable: portable,
			Skip: i.State != "running" && !(portable && isSuspendedState(i.State))})
	}
	return sandboxes, nil
}
