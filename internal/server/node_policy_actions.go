package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
)

var errNodePolicyActionShape = errors.New("invalid node policy action")

// Policy actions own their exact JSON boundary. Keep the shared decoder's body
// size and EOF checks, without inheriting encoding/json's permissive field names.
func decodeNodePolicyAction(raw json.RawMessage) (store.NodePolicyActionRequest, error) {
	var request store.NodePolicyActionRequest
	invalid := errNodePolicyActionShape
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return request, invalid
	}
	var seen uint8
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return request, invalid
		}
		var bit uint8
		var target any
		switch name {
		case "actionId":
			bit, target = 1, &request.ActionID
		case "incarnation":
			bit, target = 2, &request.Incarnation
		case "expectedRevision":
			bit, target = 4, &request.ExpectedRevision
		case "maxInstances":
			bit, target = 8, &request.MaxInstances
		case "maxSnapshots":
			bit, target = 16, &request.MaxSnapshots
		default:
			return request, invalid
		}
		if seen&bit != 0 {
			return request, invalid
		}
		seen |= bit
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, target) != nil {
			return request, invalid
		}
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') || seen != 31 {
		return request, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return request, invalid
	}
	return request, nil
}

type nodePolicyActionPolicy struct {
	Revision       uint64          `json:"revision"`
	Draining       bool            `json:"draining"`
	MaxInstances   int             `json:"maxInstances"`
	MaxSnapshots   int             `json:"maxSnapshots"`
	HTTPPortPolicy json.RawMessage `json:"httpPortPolicy,omitempty"`
	TieredDemotion json.RawMessage `json:"tieredDemotion,omitempty"`
}

type nodePolicyActionView struct {
	ActionID           string                  `json:"actionId"`
	ClusterID          string                  `json:"clusterId"`
	NodeID             string                  `json:"nodeId"`
	Incarnation        string                  `json:"incarnation"`
	Generation         uint64                  `json:"generation"`
	PoolIdentity       string                  `json:"poolIdentity"`
	NativeHomeIdentity string                  `json:"nativeHomeIdentity"`
	Request            nodePolicyActionInput   `json:"request"`
	Decision           string                  `json:"decision"`
	Reason             string                  `json:"reason,omitempty"`
	Policy             *nodePolicyActionPolicy `json:"policy,omitempty"`
	Application        string                  `json:"application"`
	Relevance          string                  `json:"relevance"`
}

type nodePolicyActionInput struct {
	ExpectedRevision uint64          `json:"expectedRevision"`
	State            string          `json:"state"`
	MaxInstances     int             `json:"maxInstances"`
	MaxSnapshots     int             `json:"maxSnapshots"`
	HTTPPortPolicy   json.RawMessage `json:"httpPortPolicy,omitempty"`
	TieredDemotion   json.RawMessage `json:"tieredDemotion,omitempty"`
}

func policyActionView(action store.NodePolicyAction) nodePolicyActionView {
	request := action.Request
	view := nodePolicyActionView{
		ActionID: request.ActionID, ClusterID: request.ClusterID, NodeID: request.NodeID,
		Incarnation: request.Incarnation, Generation: action.Owner.Generation,
		PoolIdentity: action.PoolIdentity, NativeHomeIdentity: action.NativeHomeIdentity,
		Request:  nodePolicyActionInput{request.ExpectedRevision, request.State, request.MaxInstances, request.MaxSnapshots, json.RawMessage(request.HTTPPortPolicy), json.RawMessage(request.TieredDemotion)},
		Decision: action.Decision, Reason: action.Reason, Application: "unknown", Relevance: "not_applicable",
	}
	if action.Decision == "committed" {
		view.Policy = &nodePolicyActionPolicy{action.Policy.Version, action.Policy.Draining, action.Policy.MaxInstances, action.Policy.MaxSnapshots, json.RawMessage(action.Policy.HTTPPortPolicy), json.RawMessage(action.Policy.TieredDemotion)}
		view.Relevance = "superseded"
		if action.Current {
			view.Relevance = "current"
		}
		if action.Applied {
			view.Application = "applied"
		}
	}
	return view
}

func (s *Server) adminNodePolicyAction(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) {
		reject(w, http.StatusForbidden, "controller certificate required")
		return
	}
	id := r.PathValue("actionID")
	if !store.ValidNodePolicyActionID(id) {
		reject(w, http.StatusBadRequest, "invalid node policy action ID")
		return
	}
	// Historical lookup has deliberately no dependency on the live directory,
	// its lease, or its node services. Only PG determines this snapshot.
	action, err := s.policy.db.ReadNodePolicyAction(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		reject(w, http.StatusNotFound, "node policy action not found; original decision may still be in flight")
		return
	}
	if err != nil {
		reject(w, http.StatusServiceUnavailable, "node policy action unavailable")
		return
	}
	writeJSON(w, http.StatusOK, policyActionView(action))
}

// Empty strings leave node-local choices untouched. A durable JSON null is
// distinct: redelivery must clear a stale override even after a lost ACK.
type nodePolicyOverrides struct {
	ports, demotion string
}

func policyOverrides(p store.Policy) nodePolicyOverrides {
	return nodePolicyOverrides{p.HTTPPortPolicy, p.TieredDemotion}
}

func (o nodePolicyOverrides) applyTo(p nodeagent.NodePolicy) (nodeagent.NodePolicy, error) {
	if o.ports != "" {
		dec := json.NewDecoder(strings.NewReader(o.ports))
		dec.DisallowUnknownFields()
		if dec.Decode(&p.HTTPPortPolicy) != nil || p.HTTPPortPolicy == nil || p.HTTPPortPolicy.Validate() != nil || dec.Decode(&struct{}{}) != io.EOF {
			return nodeagent.NodePolicy{}, errors.New("invalid HTTP port policy")
		}
	}
	switch o.demotion {
	case "":
	case "null":
		p.ClearTieredDemotion = true
	default:
		if json.Unmarshal([]byte(o.demotion), &p.TieredDemotion) != nil || p.TieredDemotion == nil || p.TieredDemotion.Validate() != nil {
			return nodeagent.NodePolicy{}, errors.New("invalid tiered demotion policy")
		}
	}
	return p, nil
}

func deliveryPolicy(p store.Policy) (nodeagent.NodePolicy, error) {
	return policyOverrides(p).applyTo(nodeagent.NodePolicy{
		Version: p.Version, Draining: p.Draining, MaxInstances: p.MaxInstances, MaxSnapshots: p.MaxSnapshots,
	})
}

func decodePolicyUpdate(w http.ResponseWriter, r *http.Request) (nodePolicyOverrides, error) {
	var raw json.RawMessage
	if err := decode(w, r, &raw); err != nil {
		return nodePolicyOverrides{}, err
	}
	fields, err := createIntentObject(raw, "httpPortPolicy", "tieredDemotion")
	if err != nil || len(fields) == 0 {
		return nodePolicyOverrides{}, errNodePolicyActionShape
	}
	patch := nodePolicyOverrides{string(fields["httpPortPolicy"]), string(fields["tieredDemotion"])}
	p, err := patch.applyTo(nodeagent.NodePolicy{})
	if err != nil {
		return nodePolicyOverrides{}, err
	}
	// Canonicalize validated declarations, not their runtime defaults.
	if p.HTTPPortPolicy != nil {
		b, err := json.Marshal(p.HTTPPortPolicy)
		if err != nil {
			return nodePolicyOverrides{}, err
		}
		patch.ports = string(b)
	}
	if p.TieredDemotion != nil {
		b, err := json.Marshal(p.TieredDemotion)
		if err != nil {
			return nodePolicyOverrides{}, err
		}
		patch.demotion = string(b)
	}
	return patch, nil
}

func (s *Server) adminNodePolicyUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.controllerAuthorized(r) {
		reject(w, http.StatusForbidden, "controller certificate required")
		return
	}
	patch, err := decodePolicyUpdate(w, r)
	if err != nil {
		reject(w, http.StatusBadRequest, "valid httpPortPolicy or tieredDemotion required")
		return
	}
	id := r.PathValue("id")
	d := s.router
	d.mu.RLock()
	n := d.byID[id]
	if n == nil {
		d.mu.RUnlock()
		reject(w, http.StatusNotFound, "node not found")
		return
	}
	if !n.capabilityObserved {
		d.mu.RUnlock()
		reject(w, http.StatusServiceUnavailable, "node capabilities unavailable")
		return
	}
	if patch.ports != "" && !n.info.DynamicHTTPPorts {
		d.mu.RUnlock()
		reject(w, http.StatusConflict, "node does not support dynamic ports")
		return
	}
	registered, incarnation := n.registered, n.info.Owner.Incarnation
	d.mu.RUnlock()
	if registered {
		if err := s.updateRegisteredPolicy(r.Context(), n, patch); err != nil {
			rejectNodeReady(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Build the partial update from durable desired state. A retry after a
	// lost storage acknowledgement must not require the previous cache revision.
	view, err := s.policy.db.ReadNodePolicy(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			err = nodeagent.ErrNotFound
		}
		rejectNodeReady(w, err)
		return
	}
	if view.Incarnation != incarnation || view.State != core.NodeReady && view.State != core.NodeDraining {
		rejectNodeReady(w, store.ErrOwnerMismatch)
		return
	}
	s.decideAndApplyNodePolicy(w, r, store.NodePolicyActionRequest{
		ActionID: "node-policy-" + rand.Text(), ClusterID: s.cfg.ClusterID, NodeID: id, Incarnation: incarnation,
		State: view.State, ExpectedRevision: view.Policy.Version, MaxInstances: view.Policy.MaxInstances, MaxSnapshots: view.Policy.MaxSnapshots,
		HTTPPortPolicy: patch.ports, TieredDemotion: patch.demotion,
	})
}

func (s *Server) updateRegisteredPolicy(ctx context.Context, n *executionNode, patch nodePolicyOverrides) error {
	s.policy.mu.Lock()
	snap, err := s.readDrainSnapshot(ctx, n.config.ID)
	if err != nil {
		s.policy.mu.Unlock()
		return err
	}
	if snap.target.node != n || snap.registration.NodeID == "" || snap.version >= math.MaxInt64 {
		s.policy.mu.Unlock()
		return ErrNodeRegistryConflict
	}
	row := snap.registration
	row.policyVersion = snap.version + 1
	if patch.ports != "" {
		row.httpPortPolicy = patch.ports
	}
	if patch.demotion != "" {
		row.tieredDemotion = patch.demotion
	}
	row, err = s.registryAPI.cfg.Store.RegisterNode(ctx, row)
	if err != nil {
		s.policy.mu.Unlock()
		return err
	}
	d := s.router
	d.mu.Lock()
	if snap.target.matches(d) {
		d.projectRegistryPolicy(n, row)
	}
	d.mu.Unlock()
	s.policy.mu.Unlock()
	s.applyPendingPolicy(ctx, row.NodeID)
	d.mu.RLock()
	applied := snap.target.matches(d) && n.info.PolicyVersion == row.policyVersion && n.policyVersion == row.policyVersion
	d.mu.RUnlock()
	if !applied {
		return errPolicyPending
	}
	return nil
}

func (s *Server) decideAndApplyNodePolicy(w http.ResponseWriter, r *http.Request, request store.NodePolicyActionRequest) {
	// Serialize only the low-frequency decision and its directory projection.
	// No global/controller/PG lock crosses the node RPC below.
	s.policy.mu.Lock()
	s.router.mu.RLock()
	n := s.router.byID[request.NodeID]
	var target nodePolicyTarget
	precondition := ""
	if n == nil {
		precondition = "node_not_found"
	} else {
		target = captureNodePolicyTarget(n)
		switch {
		case target.owner.NodeID != request.NodeID || target.owner.Incarnation == "" || target.owner.Generation != 1:
			precondition = "owner_unavailable"
		case n.policyDirectoryInvalid:
			precondition = "owner_unavailable"
		case target.owner.Incarnation != request.Incarnation:
			precondition = "owner_conflict"
		case request.State == string(core.NodeReady) && (n.seen.IsZero() || time.Since(n.seen) >= s.router.lease):
			// Drain affects Accepting; an accepting heartbeat is not required
			// to undo a drain, only an authenticated fresh owner observation.
			precondition = "lease_not_fresh"
		}
	}
	s.router.mu.RUnlock()
	// Same-ID recovery is resolved by PG before today's precondition, owner,
	// limits or revision. An original refusal is just as immutable as a commit.
	action, err := s.policy.db.DecideNodePolicyAction(r.Context(), request, precondition)
	if err != nil {
		if !errors.Is(err, store.ErrPolicyActionConflict) && target.node != nil &&
			target.owner.NodeID == request.NodeID && target.owner.Incarnation == request.Incarnation && target.owner.Generation == 1 {
			s.router.mu.Lock()
			if target.matchesOwner(s.router) {
				target.node.placement.info = nil
				target.node.policyUnknown = true
				target.node.draining = true
				s.router.updateEligible(target.node)
			}
			s.router.mu.Unlock()
		}
		s.policy.mu.Unlock()
		if errors.Is(err, store.ErrPolicyActionConflict) {
			reject(w, http.StatusConflict, "node policy action ID already binds a different request")
		} else {
			reject(w, http.StatusServiceUnavailable, "node policy unavailable")
		}
		return
	}
	if action.Decision != "committed" {
		s.policy.mu.Unlock()
		status := http.StatusConflict
		if action.Reason == "node_not_found" {
			status = http.StatusNotFound
		} else if action.Reason == "invalid_policy" {
			status = http.StatusBadRequest
		}
		reject(w, status, action.Reason)
		return
	}
	applied := s.applyCommittedPolicy(r.Context(), target, action)
	if (!action.Policy.Draining || request.HTTPPortPolicy != "" || request.TieredDemotion != "") && !applied {
		reject(w, http.StatusServiceUnavailable, "node policy not yet applied")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// applyCommittedPolicy releases policy.mu after projecting the decision and
// before contacting the pinned owner.
func (s *Server) applyCommittedPolicy(ctx context.Context, target nodePolicyTarget, action store.NodePolicyAction) bool {
	policy, err := deliveryPolicy(action.Policy)
	if err != nil {
		s.policy.mu.Unlock()
		return false
	}
	apply := false
	recordApplied := false
	s.router.mu.Lock()
	if action.Current && target.matchesOwner(s.router) && !target.node.policyDirectoryInvalid && target.owner == action.Owner &&
		target.config.MaxInstances == policy.MaxInstances && target.node.policyVersion <= policy.Version {
		n := target.node
		// Retaining a definite current PG decision does not require a live
		// observation. In particular, an offline-startup owner must not keep
		// its old ready payload for the first returning Info to reapply.
		observed := action.PoolIdentity != "" && action.NativeHomeIdentity != "" &&
			n.info.PoolIdentity == action.PoolIdentity && n.info.NativeHomeIdentity == action.NativeHomeIdentity &&
			validateNodeInfo(target.config, n.info, action.Request.ClusterID) == nil
		// Only this exact current payload's prior ACK can avoid redelivery.
		// Expected PG pins or newer NodeInfo are not application evidence.
		overrides := policyOverrides(action.Policy)
		if observed && !action.Applied && !n.policyUnknown && n.policyVersion == policy.Version && n.draining == policy.Draining && n.overrides == overrides &&
			n.maxSnapshots == policy.MaxSnapshots && n.info.PolicyVersion == policy.Version &&
			n.info.MaxInstances == policy.MaxInstances && n.info.MaxSnapshots == policy.MaxSnapshots {
			action.Applied, recordApplied = true, true
		}
		if n.policyUnknown || n.policyPoolIdentity != action.PoolIdentity || n.policyNativeHomeIdentity != action.NativeHomeIdentity ||
			n.policyVersion != policy.Version || n.draining != policy.Draining || n.maxSnapshots != policy.MaxSnapshots || n.overrides != overrides {
			n.placement.info = nil
		}
		n.policyPoolIdentity, n.policyNativeHomeIdentity = action.PoolIdentity, action.NativeHomeIdentity
		n.policyUnknown = false
		n.policyVersion, n.draining, n.maxSnapshots, n.overrides = policy.Version, policy.Draining, policy.MaxSnapshots, overrides
		s.router.updateEligible(n)
		// Delivery still requires actual observed owner/custody/profile proof.
		// Never populate observed NodeInfo from the expected PG pins.
		target = captureNodePolicyTarget(n)
		apply = observed && !action.Applied
		if apply && !n.applyingPolicy {
			n.applyingPolicy = true
			target.pending = true
		}
	}
	s.router.mu.Unlock()
	s.policy.mu.Unlock()
	if apply {
		ctx, cancel := context.WithTimeout(ctx, observationTimeout)
		err := target.service.ApplyPolicy(ctx, policy)
		cancel()
		if err == nil {
			// A fresh exact pinned ACK remains authoritative if superseded
			// during the RPC, even when derived receipt bookkeeping fails.
			action.Applied, recordApplied = true, true
		}
		s.router.finishPolicy(target, policy, err)
	}
	if recordApplied {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), observationTimeout)
		_ = s.policy.db.MarkNodePolicyActionApplied(ctx, action)
		cancel()
		// A failed write loses durable application evidence, not the commit
		// or the fresh ACK. After restart/supersession lookup may be unknown;
		// exact current-payload redelivery is safe, never a new decision.
	}
	return action.Applied
}
