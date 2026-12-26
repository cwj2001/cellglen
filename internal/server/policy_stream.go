package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/store"
)

type policySnapshot struct {
	canaries map[string][]uint64
	heads    controlstreams.Heads
	revision uint64
	changed  chan struct{}
}

type policyStream struct {
	writer  sync.Mutex
	current atomic.Pointer[policySnapshot]
	push    chan struct{}
	ackMu   sync.Mutex
	acks    map[string]controlstreams.PolicyACK
}

func (s *Server) initPolicyStream(ctx context.Context) error {
	p := &s.policyStream
	p.acks = make(map[string]controlstreams.PolicyACK)
	p.push = make(chan struct{}, 1)
	p.current.Store(&policySnapshot{heads: make(controlstreams.Heads), changed: make(chan struct{})})
	return s.syncPolicyStream(ctx)
}

func (s *Server) syncPolicyStream(ctx context.Context) error {
	p := &s.policyStream
	p.writer.Lock()
	defer p.writer.Unlock()
	old := p.current.Load()
	var heads controlstreams.Heads
	var rev uint64
	err := s.policy.db.VisitPolicies(ctx, s.cfg.ClusterID, old.revision, func(bundle controlstreams.PolicyBundle) error {
		if heads == nil {
			heads = maps.Clone(old.heads)
		}
		heads.Put(bundle)
		rev = bundle.Revision
		return nil
	})
	if err != nil || heads == nil {
		return err
	}
	cluster := heads.Effective("", nil)
	if err := validateStreamBundle(cluster); err != nil {
		return err
	}
	commit, _, err := s.prepareControllerPolicy(cluster, nil, heads)
	if err != nil {
		return err
	}
	commit()
	p.install(heads, rev, s.canaryAssignments(heads))
	return nil
}

func (p *policyStream) install(heads controlstreams.Heads, rev uint64, canaries map[string][]uint64) {
	old := p.current.Swap(&policySnapshot{heads: heads, revision: rev, changed: make(chan struct{}), canaries: canaries})
	close(old.changed)
	select {
	case p.push <- struct{}{}:
	default:
	}
}

func (s *Server) runPolicyStream(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if s.cfg.PostgresDSNFile != "" {
				if err := s.syncPolicyStream(ctx); err != nil && ctx.Err() == nil {
					slog.Warn("policy stream refresh failed; retaining current policy")
				}
			}
			if err := s.refreshCanaries(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("canary policy refresh failed")
			}
		case <-s.policyStream.push:
			s.pushPolicies(ctx)
		}
	}
}

func (s *Server) effectivePolicy(snap *policySnapshot, id string) controlstreams.PolicyBundle {
	s.router.mu.RLock()
	var labels map[string]string
	if n := s.router.byID[id]; n != nil {
		labels = s.router.effectiveNodeLabels(n, s.cfg.NodeLabels[id])
	}
	s.router.mu.RUnlock()
	return snap.heads.Effective(id, labels)
}

func (s *Server) pushPolicies(ctx context.Context) {
	snap := s.policyStream.current.Load()
	nodes := s.router.nodes()
	startup.For(len(nodes), 16, func(i int) {
		n := nodes[i]
		s.router.mu.RLock()
		id := n.config.ID
		active := s.router.byID[id] == n && !s.isNodeFencedLocked(n)
		s.router.mu.RUnlock()
		if !active || ctx.Err() != nil || s.policyStream.current.Load() != snap {
			return
		}
		client, ok := n.service.(interface {
			ApplyStreamPolicy(context.Context, controlstreams.PolicyBundle) error
		})
		if !ok {
			return
		}
		p := s.effectivePolicy(snap, id)
		timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := client.ApplyStreamPolicy(timeout, p); err == nil {
			s.recordStreamAck(id, &controlstreams.PolicyACK{Revision: p.Revision, AppliedRevision: p.Revision, Status: "applied"})
		} else {
			var reject *nodeagent.Error
			if errors.As(err, &reject) && reject.Code == "stream_policy_rejected" {
				s.recordStreamAck(id, &controlstreams.PolicyACK{Revision: p.Revision, Status: "rejected_lkg", Reason: "node_validation"})
			}
		}
	})
}

func (s *Server) recordStreamAck(id string, ack *controlstreams.PolicyACK) {
	if ack == nil {
		return
	}
	p := &s.policyStream
	current := p.current.Load()
	if current == nil || ack.Revision == 0 || ack.Revision > current.revision || ack.AppliedRevision > ack.Revision || len(ack.Reason) > 128 {
		return
	}
	switch ack.Status {
	case "applied", "rejected_lkg", "disconnected_lkg":
	default:
		return
	}
	p.ackMu.Lock()
	defer p.ackMu.Unlock()
	old := p.acks[id]
	if ack.Revision < old.Revision || ack.Revision == old.Revision && old.Status == "applied" && ack.Status == "rejected_lkg" {
		return
	}
	p.acks[id] = *ack
}

func validateStreamBundle(p controlstreams.PolicyBundle) error {
	if err := controlstreams.ValidatePolicy(p); err != nil {
		return err
	}
	if err := nodeagent.ValidateRuntimePolicy(p); err != nil {
		return err
	}
	if g := p.Governance; g != nil && g.WriteGuard != nil {
		var cfg *WriteGuardConfig
		if json.Unmarshal(g.WriteGuard, &cfg) != nil || cfg != nil && cfg.validate() != nil {
			return errors.New("invalid write guard")
		}
	}
	return nil
}

func (s *Server) registerStreamRoutes(mux *http.ServeMux) {
	for _, path := range []string{"identity", "identity/watch", "node-directory"} {
		mux.HandleFunc("GET /internal/streams/"+path, s.getIdentity)
	}
	mux.HandleFunc("GET /internal/streams/policy", s.getPolicy)
	mux.HandleFunc("POST /internal/admin/policy", s.streamAdmin(s.publishPolicy))
	mux.HandleFunc("POST /internal/admin/policy/rollback", s.streamAdmin(s.rollbackPolicy))
	mux.HandleFunc("GET /internal/admin/policy/revisions", s.streamAdmin(s.listPolicyRevisions))
}

func (s *Server) streamAdmin(next http.HandlerFunc) http.HandlerFunc {
	api := s.api(next)
	admin := s.managementInput(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if s.controllerAuthorized(r) {
			admin(w, r)
			return
		}
		api(w, r)
	}
}

func streamSince(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	if !q.Has("since") {
		return 0, true
	}
	since, err := strconv.ParseUint(q.Get("since"), 10, 64)
	if err != nil || len(q["since"]) != 1 {
		reject(w, 400, "invalid stream cursor")
		return 0, false
	}
	return since, true
}

func waitStream(r *http.Request, changed <-chan struct{}) {
	t := time.NewTimer(29*time.Second + rand.N(2*time.Second))
	defer t.Stop()
	select {
	case <-r.Context().Done():
	case <-t.C:
	case <-changed:
	}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := s.streamPeer(r, peerPolicyRead)
	if !ok || id == "" || r.URL.Query().Get("nodeId") != id {
		reject(w, 403, "own stream certificate required")
		return
	}
	since, ok := streamSince(w, r)
	if !ok {
		return
	}
	p := s.policyStream.current.Load()
	if p.revision <= since && r.URL.Query().Get("watch") == "1" {
		waitStream(r, p.changed)
		if peer, ok := s.streamPeer(r, peerPolicyRead); !ok || peer != id {
			reject(w, 403, "stream certificate required")
			return
		}
		p = s.policyStream.current.Load()
	}
	if p.revision <= since {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, 200, s.effectivePolicy(p, id))
}

func (s *Server) publishPolicy(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if managementjson.Decode(w, r, &raw, controlstreams.MaxBytes) != nil {
		reject(w, 400, "invalid policy request")
		return
	}
	p, err := controlstreams.DecodePolicy(raw, true)
	if err != nil || p.ClusterID != s.cfg.ClusterID || p.Revision != 0 || p.ParentRevision != 0 || !p.IssuedAt.IsZero() {
		reject(w, 400, "invalid policy declaration")
		return
	}
	s.appendPolicy(w, r, p)
}

func (s *Server) rollbackPolicy(w http.ResponseWriter, r *http.Request) {
	var q struct {
		TargetRevision uint64 `json:"targetRevision"`
	}
	if decode(w, r, &q) != nil || q.TargetRevision == 0 {
		reject(w, 400, "targetRevision required")
		return
	}
	p, err := s.policy.db.PolicyRevision(r.Context(), s.cfg.ClusterID, q.TargetRevision)
	if errors.Is(err, store.ErrNotFound) {
		reject(w, 404, "policy revision not found")
		return
	}
	if err != nil {
		reject(w, 503, "policy history unavailable")
		return
	}
	p.ParentRevision = q.TargetRevision
	s.appendPolicy(w, r, p)
}

func (s *Server) appendPolicy(w http.ResponseWriter, r *http.Request, bundle controlstreams.PolicyBundle) {
	revision, digest, err := s.commitPolicy(r.Context(), bundle)
	switch {
	case errors.Is(err, store.ErrConflict):
		reject(w, 409, "concurrent policy publication")
	case errors.Is(err, errInvalidBundle):
		reject(w, 400, "policy validation rejected")
	case err != nil:
		reject(w, 503, "policy unavailable")
	default:
		writeJSON(w, 201, map[string]any{"revision": revision, "effectiveDigest": digest})
	}
}

var errInvalidBundle = errors.New("invalid policy bundle")

func (s *Server) commitPolicy(ctx context.Context, bundle controlstreams.PolicyBundle) (uint64, string, error) {
	stream := &s.policyStream
	stream.writer.Lock()
	defer stream.writer.Unlock()
	return s.commitPolicyLocked(ctx, bundle)
}

func (s *Server) commitPolicyLocked(ctx context.Context, bundle controlstreams.PolicyBundle) (uint64, string, error) {
	stream := &s.policyStream
	old := stream.current.Load()
	bundle.Revision = old.revision + 1
	bundle.IssuedAt = time.Now().UTC()
	if bundle.ClusterID != s.cfg.ClusterID || validateStreamBundle(bundle) != nil {
		return 0, "", errInvalidBundle
	}
	heads := old.heads.With(bundle)
	snapshot := &policySnapshot{heads: heads, revision: bundle.Revision}
	// A valid fragment can still violate the inherited timeout or data-plane
	// constraints. Validate the resolved values before accepting the revision.
	cluster := heads.Effective("", nil)
	commit, abort, err := s.prepareControllerPolicy(cluster, nil, heads)
	if err != nil {
		return 0, "", errInvalidBundle
	}
	if err := s.policy.db.AppendPolicy(ctx, bundle); err != nil {
		abort()
		return 0, "", err
	}
	commit()
	stream.install(heads, bundle.Revision, s.canaryAssignments(heads))
	effective := cluster
	if bundle.Scope.Kind == controlstreams.ScopeNode {
		effective = s.effectivePolicy(snapshot, bundle.Scope.NodeID)
	} else if bundle.Scope.Kind == controlstreams.ScopeCanary {
		effective = heads.Effective("", bundle.Scope.Selector)
	}
	return bundle.Revision, bundleDigest(effective), nil
}

func bundleDigest(p controlstreams.PolicyBundle) string {
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Server) listPolicyRevisions(w http.ResponseWriter, r *http.Request) {
	revisions := make([]map[string]any, 0)
	err := s.policy.db.VisitPolicies(r.Context(), s.cfg.ClusterID, 0, func(p controlstreams.PolicyBundle) error {
		revisions = append(revisions, map[string]any{"revision": p.Revision, "parentRevision": p.ParentRevision, "issuedAt": p.IssuedAt, "scope": p.Scope, "digest": bundleDigest(p)})
		return nil
	})
	if err != nil {
		reject(w, 503, "policy history unavailable")
		return
	}
	stream := &s.policyStream
	stream.ackMu.Lock()
	acks := maps.Clone(stream.acks)
	stream.ackMu.Unlock()
	s.router.mu.RLock()
	for id, n := range s.router.byID {
		if ack, ok := acks[id]; ok && n.config.Address != "" && time.Since(n.seen) > s.router.lease {
			ack.Status = "disconnected_lkg"
			acks[id] = ack
		}
	}
	s.router.mu.RUnlock()
	writeJSON(w, 200, map[string]any{"revisions": revisions, "nodes": acks})
}
