package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// NodeRegistryConfig enables operator-managed endpoints alongside static nodes.
type NodeRegistryConfig struct {
	Enabled             bool `json:"enabled,omitempty"`
	PollIntervalSeconds int  `json:"pollIntervalSeconds,omitempty"`
}

func (c *NodeRegistryConfig) enabled() bool { return c != nil && c.Enabled }

func (c *NodeRegistryConfig) validate(cfg *Config) error {
	if c == nil {
		return nil
	}
	if c.PollIntervalSeconds < 0 || uint64(c.PollIntervalSeconds) > uint64((1<<63-1)/time.Second) {
		return errors.New("nodeRegistry.pollIntervalSeconds must be non-negative and representable as a duration")
	}
	// Explicit roles are validated by NormalizeConfigFields, including a
	// SPIFFE-only primary identity. Legacy single-role IDs retain the CN rule.
	if c.Enabled && (cfg.TLS == nil || cfg.ControllerIdentity == "" ||
		len(cfg.ControllerIdentities) == 0 && !validNodeRegistryID(cfg.ControllerIdentity) || strings.TrimSpace(cfg.ClusterID) == "") {
		return errors.New("nodeRegistry requires TLS, a valid controllerIdentity and clusterId")
	}
	return nil
}

// GatewayNodeSetter replaces the entire gateway directory, including on removal.
type GatewayNodeSetter interface {
	SetNodes([]datagateway.Node) error
}

// GatewayDirectoryUpdater adapts a gateway to NodeDirectoryWatcherConfig.OnUpdate.
func GatewayDirectoryUpdater(g GatewayNodeSetter) func(context.Context, NodeDirectorySnapshot) error {
	return func(_ context.Context, snapshot NodeDirectorySnapshot) error {
		return g.SetNodes(snapshot.GatewayNodes)
	}
}

func (s *Server) configureNodeRegistry(ctx context.Context) error {
	cfg := s.cfg.NodeRegistry
	if !cfg.enabled() {
		return nil
	}
	var store NodeRegistryStore
	if s.cfg.PostgresDSNFile != "" {
		// Borrow the same schema-scoped, TLS-policy-checked pool as idempotency.
		pg, err := NewPostgresNodeRegistry(ctx, s.policy.db.PostgresDB(), s.cfg.PostgresSchema, nil)
		if err != nil {
			return fmt.Errorf("nodeRegistry: %w", err)
		}
		pg.ClusterID = s.cfg.ClusterID
		store = pg
	} else {
		store = &InMemoryNodeRegistry{ClusterID: s.cfg.ClusterID}
	}
	var err error
	s.registryAPI, err = NewNodeRegistryAPI(NodeRegistryAPIConfig{
		Store: store, ControllerIdentity: s.cfg.ControllerIdentity,
		Authorize: s.controllerPeer, ReservedIdentity: s.reservedStreamIdentity,
		CheckRemoveAllowed: s.checkNodeRemoveAllowed,
		OnMutation: func(ctx context.Context) {
			_, _ = s.directory.PollOnce(ctx)
		},
	})
	if err != nil {
		return err
	}
	s.directory, err = NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{
		Store: store, PollInterval: time.Duration(cfg.PollIntervalSeconds) * time.Second,
		OnUpdate: s.applyNodeDirectory,
		OnError: func(err error) {
			if !errors.Is(err, context.Canceled) {
				slog.Warn("execution node directory refresh failed", "error", err)
			}
		},
	})
	if err != nil {
		return err
	}
	_, err = s.directory.PollOnce(ctx)
	return err
}

func (s *Server) checkNodeRemoveAllowed(_ context.Context, reg RegisteredNode) error {
	if reg.FencedIncarnation != "" && reg.FencedIncarnation == reg.Incarnation {
		return nil
	}
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	n := s.router.byID[reg.NodeID]
	if n == nil || n.seen.IsZero() || time.Since(n.seen) >= s.router.lease {
		return nil
	}
	// Do not use a projected fence from an earlier registry row, even if an
	// operator removed the owner and then reused the incarnation string.
	if s.directory != nil && n.info.Owner.Incarnation == reg.Incarnation && !n.registryFencedAt.IsZero() {
		if snap := s.directory.current.Load(); snap != nil && snap.ByID[reg.NodeID].Revision == reg.Revision {
			return nil
		}
	}
	return ErrNodeRemoveRequiresFenceOrForce
}

// PollOnce serializes directory writers. Publish labels, taints and fences
// under the same lock used by placement and failover.
func (s *Server) applyNodeDirectory(ctx context.Context, snapshot NodeDirectorySnapshot) error {
	d := s.router
	var retired []*executionNode
	var conflicts []string
	d.mu.Lock()
	for id, n := range d.byID {
		row, present := snapshot.ByID[id]
		if !n.registered {
			if present {
				conflicts = append(conflicts, id)
				delete(snapshot.ByID, id)
				delete(snapshot.NodeLabels, id)
				delete(snapshot.NodeTaints, id)
			}
			if labels, ok := s.cfg.NodeLabels[id]; ok {
				snapshot.NodeLabels[id] = labels
			}
			if taints, ok := s.cfg.NodeTaints[id]; ok {
				snapshot.NodeTaints[id] = taints
			}
			continue
		}
		if !present || row.Address != n.config.Address || row.Identity != id || row.Incarnation != n.info.Owner.Incarnation {
			d.removeRegisteredNode(n)
			retired = append(retired, n)
			continue
		}
		delete(snapshot.ByID, id)
		d.projectRegistryPolicy(n, row)
		fenced := snapshot.FencedIncarnations[id] == n.info.Owner.Incarnation
		wasFenced := !n.registryFencedAt.IsZero()
		if fenced != wasFenced {
			n.registryFencedAt = time.Time{}
			if fenced {
				n.registryFencedAt = row.UpdatedAt
			} else {
				d.queueManagedTemplates(n)
			}
			d.updateEligible(n)
		}
	}
	s.cfg.NodeLabels = snapshot.NodeLabels
	d.setNodeTaints(snapshot.NodeTaints)
	d.mu.Unlock()
	for _, n := range retired {
		_ = n.service.Close()
	}
	for _, id := range conflicts {
		s.directory.cfg.OnError(fmt.Errorf("%w: node %s is statically configured", ErrNodeRegistryConflict, id))
	}

	// The remaining rows are new or changed owners. Revoke old routes before
	// attempting replacement, even when the new endpoint cannot authenticate.
	var failures []error
	for _, row := range snapshot.Nodes {
		if _, add := snapshot.ByID[row.NodeID]; !add {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// The management client and agent both require the certificate role
		// to equal the node ID. Never ignore a different registry identity.
		if row.Identity != row.NodeID {
			s.directory.cfg.OnError(fmt.Errorf("node %s: execution certificate identity must match node ID", row.NodeID))
			continue
		}
		cfg := core.NodeConfig{ID: row.NodeID, Address: row.Address}
		client, err := s.remoteClient(cfg, row.Incarnation)
		if err != nil {
			failures = append(failures, fmt.Errorf("node %s: %w", row.NodeID, err))
			continue
		}
		owner := core.ExecutionOwner{NodeID: row.NodeID, Incarnation: row.Incarnation, Generation: 1}
		n := &executionNode{config: cfg, service: client, registered: true, info: nodeagent.NodeInfo{
			Owner: owner, RouteTag: core.ExecutionRouteTag(row.NodeID, row.Incarnation, s.cfg.ClusterID),
		}}
		n.draining, n.policyVersion, n.overrides = row.draining, row.policyVersion, nodePolicyOverrides{row.httpPortPolicy, row.tieredDemotion}
		if snapshot.FencedIncarnations[row.NodeID] == row.Incarnation {
			n.registryFencedAt = row.UpdatedAt
		}
		if err := d.install(n); err != nil {
			_ = client.Close()
			failures = append(failures, fmt.Errorf("node %s: %w", row.NodeID, err))
			continue
		}
	}
	return errors.Join(failures...)
}

// Caller holds d.mu. Info may have observed the new revision before the
// directory poll, but only an exact ApplyPolicy ACK proves the desired state.
func (d *executionRouter) projectRegistryPolicy(n *executionNode, row RegisteredNode) {
	overrides := nodePolicyOverrides{row.httpPortPolicy, row.tieredDemotion}
	if row.policyVersion != 0 && (row.policyVersion > n.policyVersion || row.policyVersion == n.policyVersion && (row.draining != n.draining || overrides != n.overrides)) {
		n.draining, n.policyVersion, n.info.PolicyVersion, n.overrides = row.draining, row.policyVersion, 0, overrides
		n.placement.info = nil
		d.updateEligible(n)
	}
}

// Caller holds d.mu. Late observations and selection completions retain the old
// pointer, never the replacement's slot or route context.
func (d *executionRouter) removeRegisteredNode(n *executionNode) {
	delete(d.byID, n.config.ID)
	delete(d.byTag, n.info.RouteTag)
	n.revokeRoute()
	n.draining = true // A late selection probe must not reinsert this owner.
	d.updateEligible(n)
	if d.placementProfile == "capacity-v1" {
		last := len(d.placementOwners) - 1
		d.placementOwners[n.placementOrdinal] = d.placementOwners[last]
		d.placementOwners[n.placementOrdinal].placementOrdinal = n.placementOrdinal
		d.placementOwners[last] = nil
		d.placementOwners = d.placementOwners[:last]
	}
	if d.burst != nil {
		d.burst.Remove(n.config.ID)
	}
}

// The registry pins identity and address, not a resource profile. Only the
// first fully authenticated Info may supply missing geometry and custody. ID,
// address and owner are immutable even for readers outside the directory lock.
func (d *executionRouter) acceptObservedProfile(n *executionNode, info nodeagent.NodeInfo, cluster string) bool {
	if !n.registered || n.capabilityObserved {
		return validateNodeInfo(n.config, info, cluster) == nil
	}
	h := info.Heartbeat
	cfg := core.NodeConfig{ID: n.config.ID, Address: n.config.Address, TemplateID: h.TemplateID,
		CPUCount: h.CPUCount, MemoryMB: h.MemoryMB, DiskSizeMB: h.DiskSizeMB,
		PortMin: info.PortMin, PortMax: info.PortMax, MaxInstances: info.DurableMaxInstances()}
	if info.MaxSnapshots < 1 || !validRemoteProfile(cfg, d.defaultTemplate, d.defaultProfile) || validateNodeInfo(cfg, info, cluster) != nil {
		return false
	}
	n.config.TemplateID, n.config.MaxInstances = cfg.TemplateID, cfg.MaxInstances
	n.config.CPUCount, n.config.MemoryMB, n.config.DiskSizeMB = cfg.CPUCount, cfg.MemoryMB, cfg.DiskSizeMB
	n.config.PortMin, n.config.PortMax = cfg.PortMin, cfg.PortMax
	n.policyPoolIdentity, n.policyNativeHomeIdentity = info.PoolIdentity, info.NativeHomeIdentity
	n.maxSnapshots = info.MaxSnapshots
	n.info.MaxInstances, n.info.MaxSnapshots = info.DurableMaxInstances(), info.MaxSnapshots
	if n.policyVersion == 0 {
		n.policyVersion, n.info.PolicyVersion = info.PolicyVersion, info.PolicyVersion
	}
	return true
}
