package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/store"
)

const onlinePublicationMaxNodes = 1024

// OnlineConfigurationRequest carries desired policy only. It never carries a
// dial target, a certificate, any host configuration, or node custody claims.
type OnlineConfigurationRequest struct {
	ClusterID        string                `json:"clusterId"`
	Controller       string                `json:"controllerIdentity"`
	ExpectedRevision uint64                `json:"expectedRevision"`
	StaticPolicy     *staticOnlinePolicy   `json:"staticPolicy,omitempty"`
	RegistryPolicy   *registryOnlinePolicy `json:"registryPolicy,omitempty"`
}

type staticOnlinePolicy struct {
	TopologyDigest string         `json:"topologyDigest"`
	MaxInstances   map[string]int `json:"maxInstances"`
	MaxSnapshots   int            `json:"maxSnapshots"`
}

type registryOnlinePolicy struct {
	NodeID string             `json:"nodeId"`
	Labels *map[string]string `json:"labels,omitempty"`
	Taints *[]NodeTaint       `json:"taints,omitempty"`
}

// NewOnlineConfigurationRequest projects the supported online policy from
// normalized controller config. Registry configuration uses a single row CAS;
// explicit empty labels/taints clear that field, while omission leaves it alone.
func NewOnlineConfigurationRequest(cfg Config, expectedRevision uint64) (OnlineConfigurationRequest, error) {
	request := OnlineConfigurationRequest{ClusterID: cfg.ClusterID, Controller: cfg.ControllerIdentity, ExpectedRevision: expectedRevision}
	registry := registryOnlinePolicy{}
	selectNode := func(id string) error {
		if registry.NodeID != "" && registry.NodeID != id {
			return errors.New("online registry publication requires exactly one node per expected revision")
		}
		registry.NodeID = id
		return nil
	}
	if cfg.NodeRegistry.enabled() {
		for id, labels := range cfg.NodeLabels {
			if slices.ContainsFunc(cfg.Nodes, func(n core.NodeConfig) bool { return n.ID == id }) {
				continue
			}
			if err := selectNode(id); err != nil {
				return request, err
			}
			if labels == nil {
				labels = map[string]string{}
			}
			registry.Labels = &labels
		}
		for id, taints := range cfg.NodeTaints {
			if slices.ContainsFunc(cfg.Nodes, func(n core.NodeConfig) bool { return n.ID == id }) {
				continue
			}
			if err := selectNode(id); err != nil {
				return request, err
			}
			if taints == nil {
				taints = []NodeTaint{}
			}
			registry.Taints = &taints
		}
	}
	if registry.NodeID != "" {
		request.RegistryPolicy = &registry
	} else if len(cfg.Nodes) != 0 {
		request.StaticPolicy = &staticOnlinePolicy{
			TopologyDigest: onlineTopologyDigest(cfg.Nodes), MaxSnapshots: cfg.MaxSnapshots,
			MaxInstances: make(map[string]int, len(cfg.Nodes)),
		}
		for _, node := range cfg.Nodes {
			request.StaticPolicy.MaxInstances[node.ID] = node.MaxInstances
		}
		if len(request.StaticPolicy.MaxInstances) != len(cfg.Nodes) {
			return request, errors.New("duplicate configured node ID")
		}
	} else {
		return request, errors.New("online publication requires static node limits or one registered node's labels or taints")
	}
	if !request.valid() {
		return request, errOnlinePublicationShape
	}
	return request, nil
}

func onlineTopologyDigest(nodes []core.NodeConfig) string {
	shape := slices.Clone(nodes)
	for i := range shape {
		shape[i].MaxInstances = 0
	}
	slices.SortFunc(shape, func(a, b core.NodeConfig) int { return strings.Compare(a.ID, b.ID) })
	encoded, _ := json.Marshal(shape)
	return onlinePublicationDigest(encoded)
}

func onlinePublicationDigest(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func (r OnlineConfigurationRequest) valid() bool {
	if r.ClusterID == "" || r.Controller == "" || r.ExpectedRevision > math.MaxInt64 || (r.StaticPolicy == nil) == (r.RegistryPolicy == nil) {
		return false
	}
	if p := r.StaticPolicy; p != nil {
		digest, err := hex.DecodeString(p.TopologyDigest)
		if err != nil || len(digest) != sha256.Size || p.MaxSnapshots < 1 || p.MaxSnapshots > math.MaxInt32 || len(p.MaxInstances) == 0 || len(p.MaxInstances) > onlinePublicationMaxNodes {
			return false
		}
		for id, limit := range p.MaxInstances {
			if !identifier.MatchString(id) || limit < 1 || limit > math.MaxInt32 {
				return false
			}
		}
		return true
	}
	p := r.RegistryPolicy
	return r.ExpectedRevision != 0 && validNodeRegistryID(p.NodeID) && (p.Labels != nil || p.Taints != nil) &&
		(p.Labels == nil || ValidateNodeLabels(*p.Labels) == nil) && (p.Taints == nil || ValidateNodeTaints(*p.Taints) == nil)
}

var errOnlinePublicationShape = errors.New("invalid online publication request")
var errOnlinePublicationStopped = errors.New("immutable topology changes require stopped configuration publication")

// Reject duplicate keys (including in label and limit maps), wrong field names,
// null declarations, and unknown fields at every level of this bounded input.
func (r *OnlineConfigurationRequest) UnmarshalJSON(raw []byte) error {
	fields, err := createIntentObject(raw, "clusterId", "controllerIdentity", "expectedRevision", "staticPolicy", "registryPolicy")
	if err != nil || len(fields) != 4 || !createIntentRequired(fields, "clusterId", &r.ClusterID) ||
		!createIntentRequired(fields, "controllerIdentity", &r.Controller) || !createIntentRequired(fields, "expectedRevision", &r.ExpectedRevision) {
		return errOnlinePublicationShape
	}
	if data, found := fields["staticPolicy"]; found {
		p := new(staticOnlinePolicy)
		fields, err := createIntentObject(data, "topologyDigest", "maxInstances", "maxSnapshots")
		if err != nil || !createIntentRequired(fields, "topologyDigest", &p.TopologyDigest) || !createIntentRequired(fields, "maxSnapshots", &p.MaxSnapshots) {
			return errOnlinePublicationShape
		}
		p.MaxInstances, err = onlinePolicyMap[int](fields["maxInstances"], onlinePublicationMaxNodes)
		if err != nil {
			return err
		}
		r.StaticPolicy = p
	} else if data, found := fields["registryPolicy"]; found {
		p := new(registryOnlinePolicy)
		fields, err := createIntentObject(data, "nodeId", "labels", "taints")
		if err != nil || !createIntentRequired(fields, "nodeId", &p.NodeID) {
			return errOnlinePublicationShape
		}
		if data, present := fields["labels"]; present {
			labels, err := onlinePolicyMap[string](data, MaxNodeLabels)
			if err != nil {
				return err
			}
			p.Labels = &labels
		}
		if _, present := fields["taints"]; present {
			var rawTaints []json.RawMessage
			if !createIntentRequired(fields, "taints", &rawTaints) || len(rawTaints) > MaxNodeTaints {
				return errOnlinePublicationShape
			}
			taints := make([]NodeTaint, len(rawTaints))
			for i, raw := range rawTaints {
				fields, err := createIntentObject(raw, "key", "value", "effect")
				if err != nil || !createIntentRequired(fields, "key", &taints[i].Key) || !createIntentRequired(fields, "effect", &taints[i].Effect) {
					return errOnlinePublicationShape
				}
				if _, present := fields["value"]; present && !createIntentRequired(fields, "value", &taints[i].Value) {
					return errOnlinePublicationShape
				}
			}
			p.Taints = &taints
		}
		r.RegistryPolicy = p
	}
	if !r.valid() {
		return errOnlinePublicationShape
	}
	return nil
}

func onlinePolicyMap[T int | string](raw json.RawMessage, limit int) (map[string]T, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, errOnlinePublicationShape
	}
	out := make(map[string]T)
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || len(out) == limit {
			return nil, errOnlinePublicationShape
		}
		var value *T
		if _, duplicate := out[name]; duplicate || d.Decode(&value) != nil || value == nil {
			return nil, errOnlinePublicationShape
		}
		out[name] = *value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return nil, errOnlinePublicationShape
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errOnlinePublicationShape
	}
	return out, nil
}

func (s *Server) publishConfig(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) || r.TLS.PeerCertificates[0].IsCA {
		reject(w, http.StatusForbidden, "controller certificate required")
		return
	}
	var request OnlineConfigurationRequest
	if r.URL.RawQuery != "" || managementjson.Decode(w, r, &request, 256<<10) != nil {
		reject(w, http.StatusBadRequest, "invalid online publication request")
		return
	}
	if request.ClusterID != s.cfg.ClusterID || !controlstreams.AllowsName(s.membership().ControllerIdentities, request.Controller) {
		reject(w, http.StatusConflict, "publication cluster or controller identity mismatch")
		return
	}
	var receipt store.ConfigurationPublication
	var err error
	if request.StaticPolicy != nil {
		receipt, err = s.publishStaticPolicy(r.Context(), request)
	} else {
		receipt, err = s.publishRegistryPolicy(r.Context(), request)
	}
	switch {
	case receipt.Revision != 0:
		writeJSON(w, http.StatusOK, receipt)
	case errors.Is(err, errOnlinePublicationStopped):
		reject(w, http.StatusConflict, errOnlinePublicationStopped.Error())
	case errors.Is(err, store.ErrConfigurationConflict), errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrOwnerMismatch), errors.Is(err, ErrNodeRegistryConflict):
		reject(w, http.StatusConflict, "configuration revision or node custody conflict")
	case errors.Is(err, ErrRegisteredNodeNotFound):
		reject(w, http.StatusNotFound, "registered node not found")
	default:
		reject(w, http.StatusServiceUnavailable, "configuration publication unavailable")
	}
}

func (s *Server) publishStaticPolicy(ctx context.Context, req OnlineConfigurationRequest) (store.ConfigurationPublication, error) {
	s.publicationMu.Lock()
	defer s.publicationMu.Unlock()
	if s.policyPublication == nil {
		return store.ConfigurationPublication{}, errOnlinePublicationStopped
	}
	db, installed := s.policy.db, *s.policyPublication
	current, err := db.Configuration(ctx)
	if err != nil {
		return store.ConfigurationPublication{}, err
	}
	adopting := current.Revision != installed.Revision || current.ID != installed.ID
	if adopting && (req.ExpectedRevision != installed.Revision || current.PreviousRevision != installed.Revision) {
		return store.ConfigurationPublication{}, store.ErrConfigurationConflict
	}
	p := req.StaticPolicy
	next := current.Configuration
	if next.ClusterID != req.ClusterID || next.ControllerIdentity != installed.Configuration.ControllerIdentity ||
		p.TopologyDigest != onlineTopologyDigest(next.Nodes) || len(p.MaxInstances) != len(next.Nodes) ||
		(adopting && p.TopologyDigest != onlineTopologyDigest(installed.Configuration.Nodes)) {
		return store.ConfigurationPublication{}, errOnlinePublicationStopped
	}
	next.Nodes = slices.Clone(next.Nodes)
	next.MaxSnapshots = p.MaxSnapshots
	for i := range next.Nodes {
		limit, exists := p.MaxInstances[next.Nodes[i].ID]
		if !exists {
			return store.ConfigurationPublication{}, errOnlinePublicationStopped
		}
		next.Nodes[i].MaxInstances = limit
	}
	if req.ExpectedRevision < current.Revision {
		// Only the store can return an exact historical decision at a stale
		// expected revision; this case cannot write new policy.
		receipt, err := db.PublishConfiguration(ctx, req.ExpectedRevision, next)
		if err != nil || !adopting {
			return receipt, err
		}
		if receipt.Revision != current.Revision || receipt.ID != current.ID {
			return store.ConfigurationPublication{}, store.ErrConfigurationConflict
		}
		// A different live replica may explicitly adopt this exact adjacent
		// decision, but only before its fail-closed guard latches, and only
		// after authenticating all its existing pinned owners again.
		if err := s.proveStaticPolicy(ctx, current, installed.Configuration, next, true); err != nil {
			return store.ConfigurationPublication{}, err
		}
		nodes := s.router.snapshotNodes(true)
		if err := s.readPublicationPolicies(ctx, nodes, make([]nodePolicyTarget, len(nodes)), receipt); err != nil {
			return store.ConfigurationPublication{}, err
		}
		s.policyPublication = &receipt
		return receipt, nil
	}
	if req.ExpectedRevision != current.Revision {
		return store.ConfigurationPublication{}, store.ErrConfigurationConflict
	}
	if err := s.proveStaticPolicy(ctx, current, installed.Configuration, next, false); err != nil {
		return store.ConfigurationPublication{}, err
	}
	receipt, err := db.PublishConfiguration(ctx, req.ExpectedRevision, next)
	if err != nil {
		return receipt, err
	}
	// Never resubmit a decision after it commits. Reconciliation retries any
	// DB read or node application that couldn't complete in the request.
	s.policyPublication = &receipt
	nodes := s.router.snapshotNodes(true)
	_ = s.readPublicationPolicies(ctx, nodes, make([]nodePolicyTarget, len(nodes)), receipt)
	return receipt, nil
}

func (s *Server) proveStaticPolicy(ctx context.Context, current store.ConfigurationPublication, installed, next store.ClusterConfiguration, adopting bool) error {
	rows, err := s.policy.db.ReadConfigurationPolicies(ctx, current)
	if err != nil {
		return err
	}
	if len(rows) != len(next.Nodes) || len(rows) != len(installed.Nodes) {
		return store.ErrConfigurationConflict
	}
	targets := make([]nodePolicyTarget, 0, len(rows))
	d := s.router
	d.mu.RLock()
	for i, row := range rows {
		prior, view := installed.Nodes[i], row.Desired
		n := d.byID[prior.ID]
		if n == nil || n.registered || n.config != prior || row.Config != current.Configuration.Nodes[i] || !prior.CanRetainRegistration(row.Config) || n.policyUnknown || n.policyDirectoryInvalid ||
			view.NodeID != prior.ID || view.Incarnation != n.info.Owner.Incarnation || view.PoolIdentity == "" || view.NativeHomeIdentity == "" ||
			view.PoolIdentity != n.policyPoolIdentity || view.NativeHomeIdentity != n.policyNativeHomeIdentity ||
			view.Policy.MaxSnapshots != current.Configuration.MaxSnapshots || view.Policy.Version == 0 || n.info.Owner.Generation != 1 {
			d.mu.RUnlock()
			return store.ErrOwnerMismatch
		}
		if adopting || row.Config != next.Nodes[i] || current.Configuration.MaxSnapshots != next.MaxSnapshots {
			targets = append(targets, captureNodePolicyTarget(n))
		}
	}
	d.mu.RUnlock()
	failures := make([]error, len(targets))
	startup.For(len(targets), policyReconciliationWorkers, func(i int) { failures[i] = proveOnlinePolicyOwner(ctx, targets[i], s.cfg.ClusterID) })
	if err := errors.Join(failures...); err != nil {
		return err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, target := range targets {
		if !target.matchesOwner(d) || target.node.policyUnknown || target.node.policyDirectoryInvalid || target.node.policyPoolIdentity != target.policyPool ||
			target.node.policyNativeHomeIdentity != target.policyHome {
			return store.ErrOwnerMismatch
		}
	}
	return nil
}

func proveOnlinePolicyOwner(ctx context.Context, target nodePolicyTarget, cluster string) error {
	probeCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	info, err := target.service.Info(probeCtx)
	if err != nil {
		return err
	}
	if validateNodeInfo(target.config, info, cluster) != nil || info.Owner != target.owner ||
		info.PoolIdentity != target.policyPool || info.NativeHomeIdentity != target.policyHome {
		return store.ErrOwnerMismatch
	}
	return nil
}

func (s *Server) publishRegistryPolicy(ctx context.Context, req OnlineConfigurationRequest) (store.ConfigurationPublication, error) {
	if s.registryAPI == nil {
		return store.ConfigurationPublication{}, errOnlinePublicationStopped
	}
	p := req.RegistryPolicy
	backend := s.registryAPI.cfg.Store
	rows, _, err := backend.ListNodes(ctx)
	if err != nil {
		return store.ConfigurationPublication{}, err
	}
	i := slices.IndexFunc(rows, func(row RegisteredNode) bool { return row.NodeID == p.NodeID })
	if i == -1 {
		return store.ConfigurationPublication{}, ErrRegisteredNodeNotFound
	}
	row := rows[i]
	if row.Revision != req.ExpectedRevision || row.fenced() || s.cfg.NodeFailover.fencesIncarnation(row.NodeID, row.Incarnation) || s.reservedStreamIdentity(row.Identity) {
		return store.ConfigurationPublication{}, ErrNodeRegistryConflict
	}
	d := s.router
	d.mu.RLock()
	n := d.byID[row.NodeID]
	if n == nil || !n.registered || !n.capabilityObserved || n.config.Address != row.Address || n.info.Owner.Incarnation != row.Incarnation ||
		n.info.Owner.Generation != 1 || s.isNodeFencedLocked(n) || !n.policyCustodyMatches(&n.info) || n.policyUnknown || n.policyDirectoryInvalid {
		d.mu.RUnlock()
		return store.ConfigurationPublication{}, store.ErrOwnerMismatch
	}
	target := captureNodePolicyTarget(n)
	d.mu.RUnlock()
	if err := proveOnlinePolicyOwner(ctx, target, s.cfg.ClusterID); err != nil {
		return store.ConfigurationPublication{}, err
	}
	d.mu.RLock()
	stillCurrent := target.matches(d) && !s.isNodeFencedLocked(n) && !n.policyUnknown && !n.policyDirectoryInvalid
	d.mu.RUnlock()
	if !stillCurrent {
		return store.ConfigurationPublication{}, store.ErrOwnerMismatch
	}
	if p.Labels != nil {
		row.Labels = maps.Clone(*p.Labels)
	}
	if p.Taints != nil {
		row.Taints = slices.Clone(*p.Taints)
	}
	// Re-register the exact same owner and custody. The row CAS atomically
	// changes both scheduling fields and preserves drain/policy/fence state.
	row, err = backend.RegisterNode(ctx, row)
	if err != nil {
		return store.ConfigurationPublication{}, err
	}
	encoded, _ := json.Marshal(req)
	receipt := store.ConfigurationPublication{Revision: row.Revision, PreviousRevision: req.ExpectedRevision,
		ID:            "registry-" + onlinePublicationDigest(encoded),
		Configuration: store.ClusterConfiguration{ClusterID: s.cfg.ClusterID, ControllerIdentity: s.cfg.ControllerIdentity}}
	// The watcher retries independently even if the requesting client leaves.
	_, _ = s.directory.PollOnce(ctx)
	return receipt, nil
}
