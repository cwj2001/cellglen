package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/worker"
)

// clusterPolicy is deliberately separate from executionRouter. The optional
// template manager shares the store through its metadata interface only.
type clusterPolicy struct {
	db *store.Store
	mu sync.Mutex
}

func openClusterPolicy(ctx context.Context, cfg Config) (*clusterPolicy, error) {
	if len(cfg.Nodes) == 0 && cfg.PostgresDSNFile == "" {
		if cfg.PostgresSchema != "" {
			return nil, errors.New("postgresSchema requires postgresDsnFile")
		}
		if cfg.PostgresTLSPolicy != "" {
			return nil, errors.New("postgresTlsPolicy requires postgresDsnFile")
		}
		db, err := store.OpenLocal(ctx, cfg.DataDir)
		if err != nil {
			return nil, err
		}
		return &clusterPolicy{db: db}, nil
	}
	open, idle := cfg.postgresPool()
	db, err := store.Open(ctx, store.Config{
		DataDir: cfg.DataDir, DSNFile: cfg.PostgresDSNFile, Schema: cfg.PostgresSchema, TLSPolicy: cfg.PostgresTLSPolicy,
		MaxOpenConns: open, MaxIdleConns: idle,
	})
	if err != nil {
		return nil, err
	}
	return &clusterPolicy{db: db}, nil
}
func (p *clusterPolicy) Close() error { return p.db.Close() }
func (s *Server) TLSConfig() (*tls.Config, error) {
	if s.cfg.TLS == nil {
		return nil, nil
	}
	return nodeagent.ServerTLS(*s.cfg.TLS)
}

func (s *Server) wireEmbeddedEvents(service nodeagent.Service) {
	if s.eventSink != nil {
		service.(*nodeagent.Agent).SetEventSink(s.eventSink)
	}
}

func (s *Server) localNodeConfig(cfg core.NodeConfig) nodeagent.Config {
	nodeResources := s.cfg.NodeResources
	nodeResources.AllowCrashRebootRebind = true
	local := nodeagent.Config{
		ID:                         cfg.ID,
		StateDir:                   filepath.Join(s.cfg.DataDir, "execution"),
		ClusterID:                  s.cfg.ClusterID,
		ControllerIdentity:         s.cfg.ControllerIdentity,
		TemplateID:                 cfg.TemplateID,
		Worker:                     s.cfg.Worker,
		NodeResources:              nodeResources,
		Conditions:                 s.cfg.Conditions,
		SandboxMetrics:             s.cfg.SandboxMetrics,
		CheckpointStore:            s.cfg.CheckpointStore,
		EnableRangeUFFDRestore:     s.cfg.EnableRangeUFFDRestore,
		TieredDemotion:             s.cfg.TieredDemotion,
		BalloonReclaim:             s.cfg.BalloonReclaim,
		StandbyPool:                s.cfg.StandbyPool,
		EgressBroker:               s.cfg.EgressBroker,
		StreamCredentialProvider:   embeddedBrokerCredentials{s},
		StorageBindings:            s.cfg.StorageBindings,
		PortMin:                    cfg.PortMin,
		PortMax:                    cfg.PortMax,
		HTTPPorts:                  s.cfg.HTTPPorts,
		PublicAppPorts:             s.cfg.PublicAppPorts,
		MaxInstances:               cfg.MaxInstances,
		MaxAsyncQueued:             s.cfg.MaxAsyncQueued,
		MaxSnapshots:               s.cfg.MaxSnapshots,
		MaxConcurrentGuestRequests: s.cfg.MaxConcurrentGuestRequests,
		AutoPauseRetentionSeconds:  s.cfg.AutoPauseRetentionSeconds,
		UnexpectedExitSweepSeconds: s.cfg.UnexpectedExitSweepSeconds,
	}
	if s.volumes != nil {
		local.Volumes = &nodeagent.VolumeNodeConfig{Manager: s.volumes.manager}
	}
	if build := s.cfg.TemplateBuild; build != nil && build.Enabled {
		local.TemplateStore = &build.Store
	}
	return local
}

func (s *Server) configureExecution(ctx context.Context) error {
	if len(s.cfg.Nodes) != 0 {
		if err := s.joinDirectory(ctx); err != nil {
			return err
		}
	} else if s.cfg.NodeRegistry.enabled() {
		// A registry-only controller has no implicit local execution owner.
		s.router = configurationRouter(s.cfg)
		return s.policy.db.ConfigureClusterID(ctx, s.cfg.ClusterID)
	} else if err := s.configureLocalDirectory(ctx); err != nil {
		return err
	}
	configs := s.cfg.Nodes
	if len(configs) == 0 {
		configs = []core.NodeConfig{{ID: "local", TemplateID: s.cfg.TemplateID, MaxInstances: s.cfg.MaxInstances, PortMin: s.cfg.PortMin, PortMax: s.cfg.PortMax, CPUCount: s.cfg.Worker.CPUCount, MemoryMB: s.cfg.Worker.MemoryMB, DiskSizeMB: s.cfg.Worker.DiskSizeMB}}
	}
	for _, cfg := range configs {
		persisted, err := s.policy.db.Node(ctx, cfg.ID)
		if err != nil {
			return err
		}
		var service nodeagent.Service
		if cfg.Address == "" {
			local := s.localNodeConfig(cfg)
			resources, err := worker.NewNodeResources(local.NodeResources)
			if err != nil {
				return err
			}
			engine, err := worker.NewFirecracker(s.cfg.Worker, resources)
			if err != nil {
				return joinStartupRollback(err, resources.Close())
			}
			if build := s.cfg.TemplateBuild; build != nil && build.Enabled {
				if fc := build.Firecracker; build.Backend == "firecracker" && build.Builder == nil && fc != nil {
					if err := engine.ReserveBuildSlots(fc.SlotMin, fc.SlotMax); err != nil {
						return joinStartupRollback(err, errors.Join(engine.CloseSharedFS(), resources.Close()))
					}
				}
			}
			service, err = nodeagent.NewLocal(local, engine, resources)
			if err != nil {
				return joinStartupRollback(err, resources.Close())
			}
			s.wireEmbeddedEvents(service)
			s.localResources = resources
		} else {
			service, err = s.remoteClient(cfg, "")
			if err != nil {
				return err
			}
		}
		if err := s.installStartupExecution(ctx, cfg, persisted.Incarnation, service); err != nil {
			return err
		}
	}
	return nil
}

// The installer owns service until the router accepts it. On failure the
// caller rolls back the router separately, closing only installed services.
func (s *Server) installStartupExecution(ctx context.Context, cfg core.NodeConfig, incarnation string, service nodeagent.Service) (err error) {
	defer func() {
		if service != nil {
			err = joinStartupRollback(err, service.Close())
		}
	}()
	cluster := s.cfg.ClusterID
	n := &executionNode{config: cfg, service: service}
	observationStart, ok := s.router.beginObservation(n)
	if !ok {
		return errors.New("node observation generation unavailable")
	}
	probeCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	info, err := service.Info(observability.WithUnsampledTrace(probeCtx))
	cancel()
	observationFinished := time.Now()
	available := err == nil
	if !available {
		if incarnation == "" {
			return errors.New("uninitialized node identity unavailable")
		}
		if cfg.Address == "" {
			return errors.New("local node authority unavailable")
		}
		info = nodeagent.NodeInfo{Owner: core.ExecutionOwner{NodeID: cfg.ID, Incarnation: incarnation, Generation: 1}, RouteTag: core.ExecutionRouteTag(cfg.ID, incarnation, cluster)}
	} else {
		if err := validateNodeInfo(cfg, info, cluster); err != nil {
			return err
		}
		if incarnation != info.Owner.Incarnation {
			if cfg.Address != "" {
				return errors.New("remote owner differs from published registration; explicit maintenance required")
			}
			if incarnation != "" {
				info, err = nodeagent.ProveQuiescent(ctx, service)
				if err != nil {
					return errors.New("node replacement proof unavailable")
				}
				if err := validateNodeInfo(cfg, info, cluster); err != nil {
					return err
				}
			}
			if _, err := s.policy.db.RegisterNode(ctx, store.NodeProof{Owner: info.Owner, PoolIdentity: info.PoolIdentity, NativeHomeIdentity: info.NativeHomeIdentity, Quiescent: info.Quiescent, Heartbeat: info.Heartbeat}); err != nil {
				return err
			}
		}
	}
	// A describe-only client can learn birth identity, but mutations always use
	// a freshly constructed, fully pinned transport.
	if cfg.Address != "" {
		pinned, err := s.remoteClient(cfg, info.Owner.Incarnation)
		if err != nil {
			return err
		}
		closeErr := service.Close()
		service = pinned
		if closeErr != nil {
			return joinStartupRollback(errors.New("replace node discovery transport"), closeErr)
		}
	}
	view, err := s.policy.db.ReadNodePolicy(ctx, cfg.ID)
	if err != nil {
		return err
	}
	if view.NodeID != cfg.ID || view.Incarnation != info.Owner.Incarnation ||
		view.PoolIdentity == "" || view.NativeHomeIdentity == "" || view.Policy.MaxInstances != cfg.MaxInstances ||
		(available && (info.PoolIdentity != view.PoolIdentity || info.NativeHomeIdentity != view.NativeHomeIdentity)) {
		return errors.New("registered node owner or policy custody mismatch")
	}
	policy, err := deliveryPolicy(view.Policy)
	if err != nil {
		return err
	}
	applied := false
	if available {
		applyCtx, cancel := context.WithTimeout(ctx, observationTimeout)
		err := service.ApplyPolicy(applyCtx, policy)
		cancel()
		applied = err == nil
	}
	*n = executionNode{config: cfg, info: info, service: service, draining: policy.Draining, policyVersion: policy.Version, maxSnapshots: policy.MaxSnapshots, overrides: policyOverrides(view.Policy), policyPoolIdentity: view.PoolIdentity, policyNativeHomeIdentity: view.NativeHomeIdentity, slot: -1, capabilityObserved: available, observationGeneration: observationStart.generation}
	if available {
		n.info.Heartbeat = observedHeartbeat(info.Heartbeat)
		n.heartbeat = n.info.Heartbeat
		n.seen = time.Now()
	}
	if applied {
		n.recordAppliedPolicy(policy)
	} else {
		n.info.PolicyVersion = 0
	}
	if err := s.router.install(n); err != nil {
		return err
	}
	service = nil // Ownership transferred to the router.
	if available {
		s.router.mu.Lock()
		s.router.acceptPlacement(n, info, observationStart, observationFinished)
		s.router.mu.Unlock()
	}
	return nil
}

// Carry the planner's observed state through the bounded eviction workers.
// A later Instance read cannot tell whether a running guest was already
// running when the drain planned a termination.
type drainStartupsKey struct{}

type startupDrainBackend struct{ NodeAgentDrainBackend }

func (b startupDrainBackend) Terminate(ctx context.Context, nodeID, id string) error {
	startups, _ := ctx.Value(drainStartupsKey{}).(map[string]bool)
	if !startups[id] {
		return b.NodeAgentDrainBackend.Terminate(ctx, nodeID, id)
	}
	service, _, err := b.resolve(ctx, nodeID)
	if err != nil {
		return err
	}
	canceller, ok := service.(interface {
		CancelStartup(context.Context, string) error
	})
	if !ok {
		return nodeagent.ErrConflict
	}
	return canceller.CancelStartup(ctx, id)
}

func (s *Server) listDrainTargets(ctx context.Context, id string) ([]DrainSandbox, error) {
	items, err := s.drainSandboxes(ctx, id)
	startups, _ := ctx.Value(drainStartupsKey{}).(map[string]bool)
	if startups != nil {
		for n := range items {
			item := &items[n]
			if item.State == "queued" || item.State == nodeagent.DrainAsyncStarting {
				startups[item.SandboxID] = true
				item.Skip, item.Pausable = false, false
			}
		}
	}
	return items, err
}

func (s *Server) drainWriteAPI(next http.HandlerFunc) http.HandlerFunc {
	return s.writeAPI(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), drainStartupsKey{}, make(map[string]bool))
		next(w, r.WithContext(ctx))
	})
}

func validateNodeInfo(cfg core.NodeConfig, info nodeagent.NodeInfo, cluster string) error {
	if err := nodeagent.ValidatePlacementInfo(info); err != nil {
		return err
	}
	if err := nodeagent.ValidateTemplateCatalog(info); err != nil {
		return err
	}
	h := info.Heartbeat
	if info.NativeHomeIdentity == "" {
		return errors.New("node native home identity unavailable")
	}
	if cfg.TemplateID == "" && len(info.TemplateCatalog) == 0 {
		return errors.New("node template catalog is required when no default template is configured")
	}
	if info.Owner.NodeID != cfg.ID || info.Owner.Incarnation == "" || info.Owner.Generation != 1 || h.ID != cfg.ID || h.Incarnation != info.Owner.Incarnation || h.TemplateID != cfg.TemplateID || h.CPUCount != cfg.CPUCount || h.MemoryMB != cfg.MemoryMB || h.DiskSizeMB != cfg.DiskSizeMB || h.ActiveInstances < 0 || info.PortMin != cfg.PortMin || info.PortMax != cfg.PortMax || info.PoolIdentity == "" || info.RouteTag != core.ExecutionRouteTag(cfg.ID, info.Owner.Incarnation, cluster) {
		return errors.New("node ownership or execution profile mismatch")
	}
	return nil
}
func remoteOwnerClient(cfg Config, node core.NodeConfig, owner core.ExecutionOwner) (*nodeagent.Client, error) {
	if cfg.TLS == nil {
		return nil, errors.New("node TLS required")
	}
	return nodeagent.NewClient(nodeagent.ClientConfig{Address: node.Address, NodeID: node.ID, Incarnation: owner.Incarnation, Generation: owner.Generation, ControllerIdentity: cfg.ControllerIdentity, ClusterID: cfg.ClusterID, TLS: *cfg.TLS, Worker: cfg.Worker})
}
func (s *Server) remoteClient(node core.NodeConfig, incarnation string) (*nodeagent.Client, error) {
	return remoteOwnerClient(s.cfg, node, core.ExecutionOwner{NodeID: node.ID, Incarnation: incarnation, Generation: 1})
}
func (s *Server) closeExecution() error {
	var err error
	if s.router != nil {
		err = s.router.close()
	}
	if s.localResources != nil {
		err = errors.Join(err, s.localResources.Close())
	}
	return err
}
func (s *Server) applyPendingPolicy(ctx context.Context, id string) {
	n, policy, ok := s.router.pendingPolicy(id)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	err := n.service.ApplyPolicy(ctx, policy)
	s.router.finishPolicy(n, policy, err)
}
func verifiedRole(r *http.Request, identity string) bool {
	return identity != "" && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 && r.TLS.PeerCertificates[0].Subject.CommonName == identity
}

func (s *Server) nodePeer(r *http.Request, id string) bool {
	if !verifiedRole(r, id) || id == s.cfg.ControllerIdentity || s.reservedStreamIdentity(id) {
		return false
	}
	// A node CN does not override another role carried in the leaf's URI SAN.
	cert := r.TLS.PeerCertificates[0]
	m := s.membership()
	return !m.Revoked(cert) && !controlstreams.Matches(m.ControllerIdentities, cert) &&
		!controlstreams.Matches(m.DataGatewayIdentities, cert) &&
		(m.MetricsIdentity == nil || !m.MetricsIdentity.Matches(cert))
}

func (s *Server) controllerAuthorized(r *http.Request) bool {
	if !s.controllerPeer(r) {
		return false
	}
	observability.MarkTraceAuthorized(r.Context())
	return true
}

func (c *NodeFailoverConfig) fencesIncarnation(nodeID, incarnation string) bool {
	return c != nil && incarnation != "" && c.FencedIncarnations[nodeID] == incarnation
}

// The caller holds s.router.mu and n is the current router entry for nodeID.
func (s *Server) isIncarnationFencedLocked(nodeID, incarnation string, n *executionNode) bool {
	if nodeID == "" || incarnation == "" {
		return false
	}
	if s.cfg.NodeFailover.fencesIncarnation(nodeID, incarnation) {
		return true
	}
	if n != nil && n.info.Owner.Incarnation == incarnation {
		// An ignored registry collision cannot fence a statically pinned owner.
		return !n.registryFencedAt.IsZero()
	}
	if s.directory != nil {
		// The watcher's published snapshot is immutable. Read just this key.
		if snap := s.directory.current.Load(); snap != nil && snap.FencedIncarnations[nodeID] == incarnation {
			return true
		}
	}
	return false
}

func (s *Server) heartbeatTarget(h *core.NodeHeartbeat) (n *executionNode, matches, needsCapability, fenced bool) {
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	n = s.router.byID[h.ID]
	matches = n != nil && h.Incarnation == n.info.Owner.Incarnation
	fenced = s.isIncarnationFencedLocked(h.ID, h.Incarnation, n)
	return n, matches, !fenced && matches && (!n.capabilityObserved || n.readyTemplatesChanged(h.ReadyTemplates)), fenced
}

func rejectFencedHeartbeat(w http.ResponseWriter, nodeID, incarnation string) {
	writeJSON(w, http.StatusConflict, nodeagent.HeartbeatFenceResponse{
		Code:              http.StatusConflict,
		ErrorCode:         nodeagent.ErrorCodeNodeIncarnationFenced,
		Message:           "node incarnation is fenced",
		NodeID:            nodeID,
		FencedIncarnation: incarnation,
	})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	var h struct {
		core.NodeHeartbeat
		Conditions   []NodeCondition           `json:"conditions,omitempty"`
		StreamPolicy *controlstreams.PolicyACK `json:"streamPolicy,omitempty"`
	}
	if managementjson.Decode(w, r, &h, nodeagent.MaxHeartbeatBytes) != nil || len(h.Conditions) > 0 && ValidateNodeConditions(h.Conditions) != nil {
		reject(w, 400, "invalid node heartbeat")
		return
	}
	if (len(s.cfg.Nodes) == 0 && s.directory == nil) || !s.nodePeer(r, h.ID) {
		reject(w, 403, "node certificate required")
		return
	}
	for key, value := range map[string]string{nodeagent.HeaderClusterID: s.cfg.ClusterID, nodeagent.HeaderNodeID: h.ID, nodeagent.HeaderIncarnation: h.Incarnation, nodeagent.HeaderGeneration: "0"} {
		if values := r.Header.Values(key); len(values) != 1 || values[0] != value {
			reject(w, 403, "node identity mismatch")
			return
		}
	}
	observability.MarkTraceAuthorized(r.Context())
	// A heartbeat may announce a newly pulled template, but only Info on the
	// pinned transport can establish its manifest identity and geometry.
	node, matches, needsCapability, fenced := s.heartbeatTarget(&h.NodeHeartbeat)
	checkedRetirement := false
	checkRetirement := func() bool {
		if checkedRetirement || s.directory == nil {
			return false
		}
		checkedRetirement = true
		ctx := r.Context()
		if _, err := s.directory.PollOnce(ctx); err != nil {
			reject(w, http.StatusServiceUnavailable, "node directory unavailable")
			return true
		}
		retired, err := s.directory.cfg.Store.IsIncarnationTombstoned(ctx, h.ID, h.Incarnation)
		if err != nil {
			reject(w, http.StatusServiceUnavailable, "node registry unavailable")
			return true
		}
		if retired {
			rejectFencedHeartbeat(w, h.ID, h.Incarnation)
		}
		return retired
	}
	// A matching local owner can lag a fence or removal on another replica.
	// Only a current registry read can reopen admission after a reboot.
	if !fenced && (!matches || r.Header.Get(nodeagent.HeaderBootVerify) == "1") {
		if checkRetirement() {
			return
		}
		node, _, needsCapability, fenced = s.heartbeatTarget(&h.NodeHeartbeat)
	}
	if fenced {
		rejectFencedHeartbeat(w, h.ID, h.Incarnation)
		return
	}
	rejectFence := func() bool {
		_, matches, _, fenced := s.heartbeatTarget(&h.NodeHeartbeat)
		if fenced {
			rejectFencedHeartbeat(w, h.ID, h.Incarnation)
			return true
		}
		return !matches && checkRetirement()
	}
	if needsCapability {
		if err := s.refreshNodeCatalog(r.Context(), node, nil); err != nil {
			if rejectFence() {
				return
			}
			if errors.Is(err, nodeagent.ErrConflict) {
				reject(w, 409, "node capability ownership changed")
			} else {
				reject(w, 503, "node capabilities unavailable")
			}
			return
		}
	}
	if err := s.router.observe(h.NodeHeartbeat, h.Conditions...); err != nil {
		if errors.Is(err, errNodeFenced) {
			rejectFencedHeartbeat(w, h.ID, h.Incarnation)
		} else if !rejectFence() {
			reject(w, 409, "node heartbeat rejected")
		}
		return
	}
	s.applyPendingPolicy(r.Context(), h.ID)
	// The wire response contains only node policy/observation, never native or
	// storage configuration. Stable heartbeats have no PostgreSQL dependency.
	s.router.mu.RLock()
	n := s.router.byID[h.ID]
	// The fence may have landed while applying pending policy.
	if s.isIncarnationFencedLocked(h.ID, h.Incarnation, n) {
		s.router.mu.RUnlock()
		rejectFencedHeartbeat(w, h.ID, h.Incarnation)
		return
	}
	if n == nil || n != node {
		s.router.mu.RUnlock()
		if !rejectFence() {
			reject(w, 409, "node ownership changed")
		}
		return
	}
	out := s.nodeView(n)
	s.recordStreamAck(h.ID, h.StreamPolicy)
	s.router.mu.RUnlock()
	writeJSON(w, 200, out)
}
func (s *Server) nodeView(n *executionNode) core.Node {
	state := core.NodeReady
	if n.draining {
		state = core.NodeDraining
	}
	view := core.Node{NodeConfig: n.config, Incarnation: n.info.Owner.Incarnation, State: state, LastHeartbeat: n.seen, LeaseUntil: n.seen.Add(s.router.lease), LeaseFresh: !n.seen.IsZero() && time.Since(n.seen) < s.router.lease, Accepting: n.heartbeat.Accepting, CPUCapacityMilli: n.heartbeat.CPUCapacityMilli, MemoryPoolBytes: n.heartbeat.MemoryPoolBytes, ActiveInstances: n.heartbeat.ActiveInstances, ReadyTemplates: n.readyTemplateIDs()}
	view.TieredDemotionSource = n.info.TieredDemotionSource
	if hw := n.heartbeat.Hardware; hw != nil {
		view.Hardware = new(*hw)
	}
	return view
}

// NodeConditionSignal is the safe subset of a reported condition. Reason is a
// known probe code, not an arbitrary string from the reporting node.
type NodeConditionSignal struct {
	Type               NodeConditionType `json:"type"`
	Status             ConditionStatus   `json:"status"`
	Reason             string            `json:"reason,omitempty"`
	LastTransitionTime time.Time         `json:"lastTransitionTime,omitzero"`
}

// SummarizeNodeConditions drops free-form reasons and unknown condition codes.
func SummarizeNodeConditions(conditions []NodeConditionSignal) []NodeConditionSignal {
	result := make([]NodeConditionSignal, 0, len(conditions))
	for _, c := range conditions {
		switch c.Status {
		case ConditionTrue, ConditionFalse, ConditionUnknown:
		default:
			continue
		}
		switch c.Type {
		case NodeConditionKVMUnavailable, NodeConditionHelperDegraded, NodeConditionStorageUnreachable,
			NodeConditionMemoryPressure, NodeConditionDiskPressure, NodeConditionTemplateDegraded:
		default:
			continue
		}
		switch c.Reason {
		case "KVMDeviceUnavailable", "MemoryLimitShrank", "PSIMemoryHigh", "HighMemoryUtilization", "HighPhysicalMemoryUtilization",
			"DiskLimitShrank", "HighDiskUtilization", "EgressHelperFenced", "HelperProbeFailed", "HelperBinaryUnavailable",
			nodeagent.TemplateArtifactsInvalid:
		default:
			c.Reason = ""
		}
		result = append(result, c)
	}
	return result
}

type nodeAppliedPolicy struct {
	Revision     uint64 `json:"revision"`
	MaxInstances int    `json:"maxInstances"`
	MaxSnapshots int    `json:"maxSnapshots"`
}

type adminNodeObservation struct {
	core.Node
	Fenced            bool                  `json:"fenced"`
	FencedIncarnation string                `json:"fencedIncarnation,omitempty"`
	PendingPolicy     bool                  `json:"pendingPolicy,omitempty"`
	PolicyApplied     bool                  `json:"policyApplied"`
	AppliedPolicy     *nodeAppliedPolicy    `json:"appliedPolicy,omitempty"`
	Conditions        []NodeConditionSignal `json:"conditions"`
}

func (s *Server) adminNodes(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) {
		reject(w, 403, "controller certificate required")
		return
	}
	s.router.mu.RLock()
	nodes := make([]adminNodeObservation, 0, len(s.router.byID))
	for _, n := range s.router.byID {
		view := adminNodeObservation{
			Node:          s.nodeView(n),
			Fenced:        s.isNodeFencedLocked(n),
			PendingPolicy: n.applyingPolicy || n.policyUnknown || n.policyDirectoryInvalid || n.info.PolicyVersion != n.policyVersion,
		}
		if view.Fenced {
			view.FencedIncarnation = view.Incarnation
			view.Accepting = false
		}
		// Preflight needs recorded blockers even when no fresh heartbeat is
		// available. Never forward free-form condition messages or reasons.
		if !n.seen.IsZero() || len(n.conditions) != 0 {
			var signals [len(nodeConditionOrder)]NodeConditionSignal
			for i, c := range n.conditions {
				signals[i] = NodeConditionSignal{c.Type, c.Status, c.Reason, c.LastTransitionTime}
			}
			view.Conditions = SummarizeNodeConditions(signals[:len(n.conditions)])
		}
		if n.policyCustodyMatches(&n.info) && n.info.PolicyVersion != 0 {
			view.AppliedPolicy = &nodeAppliedPolicy{
				Revision: n.info.PolicyVersion, MaxInstances: n.info.MaxInstances, MaxSnapshots: n.info.MaxSnapshots,
			}
			view.PolicyApplied = !view.PendingPolicy
		}
		nodes = append(nodes, view)
	}
	s.router.mu.RUnlock()
	writeJSON(w, 200, nodes)
}
func (s *Server) adminNodeSandboxes(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) {
		reject(w, 403, "controller certificate required")
		return
	}
	id := r.PathValue("id")
	instances, err := s.router.nodeCatalog(r.Context(), id)
	if errors.Is(err, nodeagent.ErrNotFound) {
		reject(w, 404, "node not found")
		return
	}
	if err != nil {
		reject(w, 503, "node sandboxes unavailable")
		return
	}
	items := make([]map[string]any, 0, len(instances))
	for _, inst := range instances {
		if inst.State != "running" && inst.State != "paused" && inst.State != "hibernated" && inst.State != "remote-hibernated" {
			continue
		}
		row := map[string]any{
			"sandboxID":  inst.ID,
			"templateID": inst.TemplateID,
			"state":      inst.State,
			"startedAt":  inst.CreatedAt.UTC().Format(time.RFC3339Nano),
			"endAt":      inst.ExpiresAt.UTC().Format(time.RFC3339Nano),
			"cpuCount":   inst.CPUCount,
			"memoryMB":   inst.MemoryMB,
			"diskSizeMB": inst.DiskSizeMB,
		}
		if len(inst.Metadata) > 0 {
			row["metadata"] = publicMetadata(inst.Metadata)
		}
		items = append(items, row)
	}
	writeJSON(w, 200, map[string]any{"nodeId": id, "items": items})
}
func (s *Server) adminNodePolicy(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) {
		reject(w, 403, "controller certificate required")
		return
	}
	id := r.PathValue("id")
	s.router.mu.RLock()
	n := s.router.byID[id]
	if n == nil {
		s.router.mu.RUnlock()
		reject(w, 404, "node not found")
		return
	}
	owner, registered := n.info.Owner, n.registered
	s.router.mu.RUnlock()
	if owner.NodeID != id || owner.Incarnation == "" {
		reject(w, 409, "node owner unavailable")
		return
	}
	var view store.NodePolicyView
	var err error
	if registered {
		var snap drainSnapshot
		snap, err = s.readDrainSnapshot(r.Context(), id)
		if err == nil && snap.target.node != n {
			err = store.ErrOwnerMismatch
		}
		view.NodeID, view.Incarnation, view.State = id, owner.Incarnation, core.NodeReady
		if snap.Draining {
			view.State = core.NodeDraining
		}
		view.Policy = store.Policy{Version: snap.version, MaxInstances: snap.target.config.MaxInstances, MaxSnapshots: snap.maxSnapshots, HTTPPortPolicy: snap.registration.httpPortPolicy, TieredDemotion: snap.registration.tieredDemotion}
	} else {
		view, err = s.policy.db.ReadNodePolicy(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		reject(w, 404, "node not found")
		return
	}
	if errors.Is(err, store.ErrOwnerMismatch) {
		reject(w, 409, "node owner changed")
		return
	}
	if err != nil {
		reject(w, 503, "node policy unavailable")
		return
	}
	if view.NodeID != id || view.Incarnation == "" || view.Incarnation != owner.Incarnation {
		reject(w, 409, "node owner changed")
		return
	}
	// The joined store view is durable desired policy, not node application proof.
	writeJSON(w, 200, struct {
		ID             string          `json:"id"`
		Incarnation    string          `json:"incarnation"`
		Revision       uint64          `json:"revision"`
		State          string          `json:"state"`
		MaxInstances   int             `json:"maxInstances"`
		MaxSnapshots   int             `json:"maxSnapshots"`
		HTTPPortPolicy json.RawMessage `json:"httpPortPolicy,omitempty"`
		TieredDemotion json.RawMessage `json:"tieredDemotion,omitempty"`
	}{view.NodeID, view.Incarnation, view.Policy.Version, view.State, view.Policy.MaxInstances, view.Policy.MaxSnapshots, json.RawMessage(view.Policy.HTTPPortPolicy), json.RawMessage(view.Policy.TieredDemotion)})
}
func (s *Server) adminNodeState(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) {
		reject(w, http.StatusForbidden, "controller certificate required")
		return
	}
	var raw json.RawMessage
	if decode(w, r, &raw) != nil {
		reject(w, http.StatusBadRequest, "invalid node policy action")
		return
	}
	request, err := decodeNodePolicyAction(raw)
	request.NodeID, request.ClusterID = r.PathValue("id"), s.cfg.ClusterID
	request.State = string(core.NodeDraining)
	if r.URL.Path == "/internal/nodes/"+request.NodeID+"/ready" {
		request.State = string(core.NodeReady)
	}
	if err != nil || !store.ValidNodePolicyActionRequest(request) {
		reject(w, http.StatusBadRequest, "actionId, incarnation, positive signed-BIGINT expectedRevision and positive signed-INT limits required")
		return
	}
	if request.State == core.NodeReady {
		s.router.mu.RLock()
		n := s.router.byID[request.NodeID]
		registered := n != nil && n.registered
		uncordon := n != nil && n.draining && n.policyVersion == request.ExpectedRevision
		s.router.mu.RUnlock()
		if registered {
			if _, err := s.readyNode(r.Context(), request); err != nil {
				rejectNodeReady(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if uncordon && s.day2 != nil {
			out := operationWriter{ResponseWriter: w}
			s.decideAndApplyNodePolicy(&out, r, request)
			if out.ok {
				s.day2.recordUncordon(request.NodeID)
			}
			return
		}
	}
	s.decideAndApplyNodePolicy(w, r, request)
}
