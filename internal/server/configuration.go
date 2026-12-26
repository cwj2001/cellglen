package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
)

func configurationRouter(cfg Config) *executionRouter {
	d := newExecutionRouter(time.Duration(cfg.NodeLeaseSeconds) * time.Second)
	d.placementProfile = cfg.PlacementProfile
	d.nodeFailover = cfg.NodeFailover
	d.setNodeTaints(cfg.NodeTaints)
	if cfg.BurstPressure != nil {
		d.burst = NewBurstPressureTracker(*cfg.BurstPressure)
	}
	d.cluster = cfg.ClusterID
	d.defaultTemplate = cfg.TemplateID
	d.defaultProfile = imagespec.Profile{CPUCount: cfg.Worker.CPUCount, MemoryMB: cfg.Worker.MemoryMB, DiskSizeMB: cfg.Worker.DiskSizeMB}
	return d
}

func clusterConfiguration(cfg Config) store.ClusterConfiguration {
	return store.ClusterConfiguration{ClusterID: cfg.ClusterID, ControllerIdentity: cfg.ControllerIdentity, Nodes: cfg.Nodes, MaxSnapshots: cfg.MaxSnapshots}
}

func (s *Server) joinDirectory(ctx context.Context) error {
	nodes, err := s.policy.db.Nodes(ctx)
	if err != nil {
		return err
	}
	owners := make(map[string]core.ExecutionOwner, len(nodes))
	for _, n := range nodes {
		if n.Incarnation != "" {
			owners[n.ID] = core.ExecutionOwner{NodeID: n.ID, Incarnation: n.Incarnation, Generation: 1}
		}
	}
	for _, n := range s.cfg.Nodes {
		if owners[n.ID].Incarnation == "" {
			return fmt.Errorf("node %s has no published registration: %w", n.ID, store.ErrConfigurationConflict)
		}
	}
	joining := clusterConfiguration(s.cfg)
	if roles := s.cfg.ControllerIdentities; len(roles) != 0 {
		saved, err := s.policy.db.Configuration(ctx)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if controlstreams.AllowsName(roles, joining.ControllerIdentity) && controlstreams.AllowsName(roles, saved.Configuration.ControllerIdentity) {
			// The explicit ring authorizes certificate rotation, not a
			// change to any other field in the persisted configuration.
			joining.ControllerIdentity = saved.Configuration.ControllerIdentity
		}
	}
	publication, err := s.policy.db.JoinConfiguration(ctx, joining)
	if err != nil {
		return err
	}
	s.router = configurationRouter(s.cfg)
	s.policyPublication = &publication
	return nil
}

func (s *Server) configureLocalDirectory(ctx context.Context) error {
	cluster := s.cfg.ClusterID
	if cluster == "" {
		var err error
		cluster, err = s.policy.db.ClusterID(ctx)
		if errors.Is(err, store.ErrNotFound) {
			cluster, err = newSecret("cluster-", 16)
		}
		if err != nil {
			return err
		}
	}
	if err := s.policy.db.ConfigureClusterID(ctx, cluster); err != nil {
		return err
	}
	s.cfg.ClusterID = cluster
	s.router = configurationRouter(s.cfg)
	configs := []core.NodeConfig{{ID: "local", TemplateID: s.cfg.TemplateID, MaxInstances: s.cfg.MaxInstances, PortMin: s.cfg.PortMin, PortMax: s.cfg.PortMax, CPUCount: s.cfg.Worker.CPUCount, MemoryMB: s.cfg.Worker.MemoryMB, DiskSizeMB: s.cfg.Worker.DiskSizeMB}}
	previous, err := s.policy.db.Nodes(ctx)
	if err != nil {
		return err
	}
	var proofs []store.NodeProof
	for _, old := range previous {
		if old.Incarnation == "" {
			continue
		}
		if old.CanRetainRegistration(configs[0]) {
			continue
		}
		if old.Address == "" {
			return errors.New("local node profile change requires stopped migration")
		}
		client, e := s.remoteClient(old.NodeConfig, old.Incarnation)
		if e != nil {
			return e
		}
		info, e := nodeagent.ProveQuiescent(ctx, client)
		client.Close()
		if e != nil {
			return errors.New("old node ownership proof unavailable")
		}
		if err = validateNodeInfo(old.NodeConfig, info, cluster); err != nil {
			return err
		}
		proofs = append(proofs, configurationNodeProof(info))
	}
	if err = s.policy.db.ConfigureNodes(ctx, configs, proofs...); err != nil {
		return err
	}
	return s.policy.db.ConfigureSnapshotLimit(ctx, s.cfg.MaxSnapshots)
}

func configurationNodeProof(info nodeagent.NodeInfo) store.NodeProof {
	return store.NodeProof{Owner: info.Owner, PoolIdentity: info.PoolIdentity, NativeHomeIdentity: info.NativeHomeIdentity, Quiescent: info.Quiescent, Heartbeat: info.Heartbeat}
}

// publicationInfo learns identity through authenticated Info, then observes it
// again with the complete owner pinned. A failed observation is never readiness.
func publicationInfo(ctx context.Context, cfg Config, node core.NodeConfig, incarnation string) (nodeagent.NodeInfo, error) {
	observe := func(pin string) (nodeagent.NodeInfo, error) {
		client, err := remoteOwnerClient(cfg, node, core.ExecutionOwner{NodeID: node.ID, Incarnation: pin, Generation: 1})
		if err != nil {
			return nodeagent.NodeInfo{}, err
		}
		probe, cancel := context.WithTimeout(ctx, observationTimeout)
		info, err := client.Info(probe)
		cancel()
		client.Close()
		if err == nil {
			err = validateNodeInfo(node, info, cfg.ClusterID)
		}
		return info, err
	}
	if incarnation != "" {
		info, err := observe(incarnation)
		if err == nil || info.Owner.Incarnation != "" {
			return info, err
		}
	}
	info, err := observe("")
	if err != nil {
		return info, err
	}
	return observe(info.Owner.Incarnation)
}

// ErrForceOfflineNotDraining is returned when --force-offline removal is requested
// for an unreachable node that has not first been drained in PostgreSQL.
var ErrForceOfflineNotDraining = errors.New("force-offline removal requires node to be drained first")

// ErrForceOfflineNodeReachable is returned when a reachable node reports it is
// not quiescent or returns an authenticated error instead of a proof.
var ErrForceOfflineNodeReachable = errors.New("force-offline node is reachable but not proven quiescent")

// PublishOptions configures administrative overrides for explicit configuration publication.
type PublishOptions struct {
	// ForceOfflineNodes names nodes being removed that may bypass live quiescence
	// proof only when unreachable and already in draining state in PostgreSQL.
	ForceOfflineNodes []string
}

// PublishConfiguration performs explicit stopped-coordinated maintenance. It
// opens only the policy store and authenticated node clients, never a controller
// runtime. A nonzero receipt remains authoritative even if registration fails.
func PublishConfiguration(ctx context.Context, cfg Config, expectedRevision uint64) (store.ConfigurationPublication, error) {
	return PublishConfigurationWithOptions(ctx, cfg, expectedRevision, PublishOptions{})
}

// PublishConfigurationWithOptions publishes cluster configuration with optional
// explicit administrative overrides such as --force-offline eviction of dead drained nodes.
func PublishConfigurationWithOptions(ctx context.Context, cfg Config, expectedRevision uint64, opts PublishOptions) (store.ConfigurationPublication, error) {
	var receipt store.ConfigurationPublication
	var err error
	cfg, err = NormalizeConfigFields(cfg)
	if err != nil {
		return receipt, err
	}
	if len(cfg.Nodes) == 0 {
		return receipt, errors.New("configuration publication requires remote execution nodes")
	}
	if err := cfg.BindControllerTLS(); err != nil {
		return receipt, err
	}
	if _, err = nodeagent.ClientTLS(*cfg.TLS, cfg.ControllerIdentity); err != nil {
		return receipt, err
	}
	if _, err = nodeagent.ServerTLS(*cfg.TLS); err != nil {
		return receipt, err
	}
	policy, err := openClusterPolicy(ctx, cfg)
	if err != nil {
		return receipt, err
	}
	defer policy.Close()
	latest, err := policy.db.Configuration(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return receipt, err
	}
	recovery := latest.Revision > expectedRevision
	if recovery {
		// Resolve the immutable decision before contacting owners that may have
		// been retired by a later publication. This call cannot publish a new
		// decision at the already superseded expected revision.
		receipt, err = policy.db.PublishConfiguration(ctx, expectedRevision, clusterConfiguration(cfg))
		if err != nil {
			return receipt, err
		}
		latest, err = policy.db.Configuration(ctx)
		if err != nil {
			return receipt, err
		}
		if latest.Revision != receipt.Revision || latest.ID != receipt.ID {
			return receipt, nil
		}
	}
	previous, err := policy.db.Nodes(ctx)
	if err != nil {
		return receipt, err
	}
	oldByID := make(map[string]core.Node, len(previous))
	wanted := make(map[string]core.NodeConfig, len(cfg.Nodes))
	for _, n := range previous {
		oldByID[n.ID] = n
	}
	for _, n := range cfg.Nodes {
		wanted[n.ID] = n
	}
	forceOffline := make(map[string]struct{}, len(opts.ForceOfflineNodes))
	if !recovery {
		for _, id := range opts.ForceOfflineNodes {
			if id == "" {
				continue
			}
			if _, stillWanted := wanted[id]; stillWanted {
				return receipt, fmt.Errorf("force-offline node %s is still present in target configuration", id)
			}
			forceOffline[id] = struct{}{}
		}
	}
	var proofs []store.NodeProof
	if !recovery {
		for _, old := range previous {
			next, exists := wanted[old.ID]
			if old.Incarnation == "" || (exists && old.CanRetainRegistration(next)) {
				continue
			}
			if old.Address == "" {
				return receipt, errors.New("local node profile change requires stopped migration")
			}
			_, allowForceOffline := forceOffline[old.ID]
			client, e := remoteOwnerClient(cfg, old.NodeConfig, core.ExecutionOwner{NodeID: old.ID, Incarnation: old.Incarnation, Generation: 1})
			if e != nil {
				return receipt, e
			}
			probe, cancel := context.WithTimeout(ctx, observationTimeout)
			info, e := nodeagent.ProveQuiescent(probe, client)
			cancel()
			client.Close()
			if e != nil {
				if !exists && allowForceOffline {
					// If the node actually replied with an authenticated
					// nodeagent error over mTLS, it is reachable, not offline.
					var nodeErr *nodeagent.Error
					if errors.As(e, &nodeErr) && nodeErr.AuthenticatedDisposition() {
						return receipt, fmt.Errorf("%w: node %s returned %w", ErrForceOfflineNodeReachable, old.ID, nodeErr)
					}
					// A fence mismatch or missing proof payload is not an offline observation.
					if nodeErr == nil || (nodeErr.Code != "transport_uncertain" && nodeErr.Code != "response_uncertain") {
						return receipt, fmt.Errorf("old node ownership proof unavailable: %w", e)
					}
					if old.State != core.NodeDraining {
						return receipt, fmt.Errorf("%w: node %s is in state %q", ErrForceOfflineNotDraining, old.ID, old.State)
					}
					proofs = append(proofs, store.NodeProof{
						Owner:        core.ExecutionOwner{NodeID: old.ID, Incarnation: old.Incarnation, Generation: 1},
						ForceOffline: true,
					})
					continue
				}
				return receipt, errors.New("old node ownership proof unavailable")
			}
			profile := old.NodeConfig
			if exists && info.DynamicHTTPPorts && old.Address == next.Address {
				// The pinned old owner has already restarted and settled its
				// journal. Validate the target ports, never two disjoint ranges.
				// The store still requires its quiescence, pool and home proof.
				profile.PortMin, profile.PortMax = next.PortMin, next.PortMax
			}
			if e = validateNodeInfo(profile, info, cfg.ClusterID); e != nil {
				return receipt, e
			}
			if !exists && allowForceOffline && !info.Quiescent {
				return receipt, fmt.Errorf("%w: node %s still has active sandboxes", ErrForceOfflineNodeReachable, old.ID)
			}
			proofs = append(proofs, configurationNodeProof(info))
		}
	}
	observed := make(map[string]nodeagent.NodeInfo, len(cfg.Nodes))
	var observationErr error
	for _, n := range cfg.Nodes {
		old := oldByID[n.ID]
		info, e := publicationInfo(ctx, cfg, n, old.Incarnation)
		if e != nil {
			if info.Owner.Incarnation != "" || old.Incarnation == "" || old.NodeConfig != n {
				observationErr = fmt.Errorf("node %s identity unavailable: %w", n.ID, e)
			}
			continue
		}
		if old.Incarnation != "" {
			view, e := policy.db.ReadNodePolicy(ctx, n.ID)
			if e != nil {
				return receipt, e
			}
			if info.PoolIdentity != view.PoolIdentity || info.NativeHomeIdentity != view.NativeHomeIdentity {
				observationErr = store.ErrOwnerMismatch
				continue
			}
			if old.Incarnation != info.Owner.Incarnation {
				client, e := remoteOwnerClient(cfg, n, info.Owner)
				if e != nil {
					return receipt, e
				}
				probe, cancel := context.WithTimeout(ctx, observationTimeout)
				info, e = nodeagent.ProveQuiescent(probe, client)
				cancel()
				client.Close()
				if e != nil || !info.Quiescent || validateNodeInfo(n, info, cfg.ClusterID) != nil || info.PoolIdentity != view.PoolIdentity || info.NativeHomeIdentity != view.NativeHomeIdentity {
					observationErr = store.ErrOwnerMismatch
					continue
				}
			}
		}
		observed[n.ID] = info
	}
	if observationErr != nil {
		return receipt, observationErr
	}
	if !recovery {
		receipt, err = policy.db.PublishConfiguration(ctx, expectedRevision, clusterConfiguration(cfg), proofs...)
		if err != nil {
			return receipt, err
		}
	}
	latest, err = policy.db.Configuration(ctx)
	if err != nil {
		return receipt, err
	}
	if latest.Revision != receipt.Revision || latest.ID != receipt.ID {
		return receipt, nil
	}
	for _, n := range cfg.Nodes {
		info, ok := observed[n.ID]
		if !ok {
			continue // An unchanged unavailable registration remains unchanged.
		}
		current, e := policy.db.Node(ctx, n.ID)
		if e != nil {
			return receipt, e
		}
		if current.Incarnation == info.Owner.Incarnation {
			continue
		}
		// Check again before each registration; historical receipts must never
		// bootstrap a configuration superseded by another maintenance operation.
		latest, e = policy.db.Configuration(ctx)
		if e != nil {
			return receipt, e
		}
		if latest.Revision != receipt.Revision || latest.ID != receipt.ID {
			return receipt, nil
		}
		if _, e = policy.db.RegisterPublishedNode(ctx, receipt.Revision, configurationNodeProof(info)); e != nil {
			return receipt, e
		}
	}
	return receipt, nil
}
