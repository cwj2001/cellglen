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
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/store"
)

const controllerStreamRefreshTimeout = 10 * time.Second

type policySnapshot struct {
	canaries       map[string]canaryAssignment
	heads          controlstreams.Heads
	revision       uint64
	issuedAt       time.Time
	parentRevision uint64
	changed        chan struct{}
}

func (s *Server) newPolicySnapshot(heads controlstreams.Heads, publication controlstreams.PolicyBundle) *policySnapshot {
	return &policySnapshot{
		heads: heads, revision: publication.Revision, issuedAt: publication.IssuedAt, parentRevision: publication.ParentRevision,
		canaries: s.canaryAssignments(heads),
	}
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
	if err := ctx.Err(); err != nil {
		return err
	}
	old := p.current.Load()
	var heads controlstreams.Heads
	var publication controlstreams.PolicyBundle
	err := s.policy.db.VisitPolicies(ctx, s.cfg.ClusterID, old.revision, func(entry controlstreams.PolicyLogEntry) error {
		if entry.RollbackToRevision != 0 {
			return errPolicyFullReplay
		}
		if !entry.RefreshOnly {
			if heads == nil {
				heads = maps.Clone(old.heads)
			}
			heads.Put(entry.PolicyBundle)
		}
		publication = entry.PolicyBundle
		return nil
	})
	if errors.Is(err, errPolicyFullReplay) {
		// VisitPolicies has closed the suffix cursor. SQLite only has one connection.
		heads, publication, err = s.replayStoredPolicies(ctx, 0)
	}
	if err != nil || publication.Revision == 0 {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if heads == nil {
		heads = old.heads
	}
	next := s.newPolicySnapshot(heads, publication)
	if err := ctx.Err(); err != nil {
		return err
	}
	cluster, err := s.validatePolicySnapshot(next)
	if err != nil {
		return err
	}
	commit, abort, err := s.prepareControllerPolicy(cluster, nil, next)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		abort()
		return err
	}
	commit()
	p.install(next)
	return nil
}

func (p *policyStream) install(next *policySnapshot) {
	next.changed = make(chan struct{})
	old := p.current.Swap(next)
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
				refreshCtx, cancel := context.WithTimeout(ctx, controllerStreamRefreshTimeout)
				err := s.syncPolicyStream(refreshCtx)
				cancel()
				if err != nil && ctx.Err() == nil {
					slog.Warn("policy stream refresh failed; retaining current policy")
				}
			}
			refreshCtx, cancel := context.WithTimeout(ctx, controllerStreamRefreshTimeout)
			err := s.refreshCanaries(refreshCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("canary policy refresh failed")
			}
		case <-s.policyStream.push:
			s.pushPolicies(ctx)
		}
	}
}

func (s *Server) policyLabels(id string) map[string]string {
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	if n := s.router.byID[id]; n != nil {
		return s.router.effectiveNodeLabels(n, s.cfg.NodeLabels[id])
	}
	return nil
}

func (s *Server) effectivePolicy(snap *policySnapshot, id string) controlstreams.PolicyBundle {
	return s.policyEnvelope(snap, snap.heads.Effective(id, s.policyLabels(id)))
}

func (s *Server) policyView(snap *policySnapshot, id string, labels map[string]string) controlstreams.PolicyBundle {
	return s.policyEnvelope(snap, snap.heads.EffectiveView(id, labels))
}

func (s *Server) policyEnvelope(snap *policySnapshot, out controlstreams.PolicyBundle) controlstreams.PolicyBundle {
	out.SchemaVersion, out.ClusterID = 1, s.cfg.ClusterID
	out.Revision, out.IssuedAt, out.ParentRevision = snap.revision, snap.issuedAt, snap.parentRevision
	out.RollbackToRevision = 0
	return out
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
		if nodeagent.ValidateStreamPolicyRPCSize(p) != nil {
			return
		}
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
	effective := s.effectivePolicy(p, id)
	if nodeagent.ValidateStreamPolicyRPCSize(effective) != nil {
		reject(w, http.StatusServiceUnavailable, "policy unavailable")
		return
	}
	writeJSON(w, 200, effective)
}

func (s *Server) publishPolicy(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if managementjson.Decode(w, r, &raw, controlstreams.MaxBytes) != nil {
		reject(w, 400, "invalid policy request")
		return
	}
	p, err := controlstreams.DecodePolicy(raw, true)
	if err != nil || p.ClusterID != s.cfg.ClusterID || p.Revision != 0 || p.ParentRevision != 0 || p.RollbackToRevision != 0 || !p.IssuedAt.IsZero() {
		reject(w, 400, "invalid policy declaration")
		return
	}
	s.appendPolicy(w, r, p)
}

func (s *Server) rollbackPolicy(w http.ResponseWriter, r *http.Request) {
	var q struct {
		TargetRevision uint64 `json:"targetRevision"`
	}
	if decode(w, r, &q) != nil {
		reject(w, 400, "targetRevision required")
		return
	}
	if err := s.syncPolicyStream(r.Context()); err != nil {
		reject(w, 503, "policy history unavailable")
		return
	}
	if q.TargetRevision == 0 || q.TargetRevision > s.policyStream.current.Load().revision {
		reject(w, 400, "targetRevision outside policy history")
		return
	}
	s.appendPolicy(w, r, controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: s.cfg.ClusterID, Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster},
		ParentRevision: q.TargetRevision, RollbackToRevision: q.TargetRevision,
	})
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
	return s.commitPolicyLocked(ctx, controlstreams.PolicyLogEntry{PolicyBundle: bundle})
}

// Publication, rollback and replica replay must all pass the same checks
// before preparing admission (which intentionally ignores node-only lists).
func (s *Server) validatePolicySnapshot(snap *policySnapshot) (controlstreams.PolicyBundle, error) {
	cluster := s.policyView(snap, "", nil)
	if validateStreamBundle(cluster) != nil || s.validateEffectivePolicySizes(snap, cluster) != nil {
		return controlstreams.PolicyBundle{}, errInvalidBundle
	}
	return cluster, nil
}

func compatibleSelectors(a, b map[string]string) bool {
	for k, v := range a {
		if other, ok := b[k]; ok && other != v {
			return false
		}
	}
	return true
}

// Each list, raw JSON object or scalar is replaced as a unit in EffectiveView.
// Measure only the leaves, once per declaration, not once per selector pair.
type policyField struct {
	size   int
	source int // 1-based index into active candidate slice (0 for base/none)
}

type policySizeBound map[string][]policyField

type policySectionMeta struct {
	wrapperBytes int   // leading comma + key + colon + empty braces (or empty value for slice)
	fieldKeyLen  []int // len(`"` + jsonName + `":`) per struct field
}

var policySections = buildPolicySectionMeta()

func buildPolicySectionMeta() map[string]policySectionMeta {
	meta := map[string]policySectionMeta{
		"EgressBrokerRoutes": {wrapperBytes: len(`,"egressBrokerRoutes":`)},
	}
	for name, typ := range map[string]struct {
		key string
		t   reflect.Type
	}{
		"DataPlane":     {key: "dataPlane", t: reflect.TypeFor[controlstreams.DataPlanePolicy]()},
		"Governance":    {key: "governance", t: reflect.TypeFor[controlstreams.GovernancePolicy]()},
		"Observability": {key: "observability", t: reflect.TypeFor[controlstreams.ObservabilityPolicy]()},
	} {
		lens := make([]int, typ.t.NumField())
		for i := range lens {
			tag, _, _ := strings.Cut(typ.t.Field(i).Tag.Get("json"), ",")
			lens[i] = len(tag) + 3 // `"` + tag + `":`
		}
		meta[name] = policySectionMeta{
			wrapperBytes: len(typ.key) + 6, // `,"` + key + `":{}`
			fieldKeyLen:  lens,
		}
	}
	return meta
}

func (b policySizeBound) exactRPCBytes(baseBytes int) int {
	total := baseBytes
	for name, fields := range b {
		meta := policySections[name]
		if name == "EgressBrokerRoutes" {
			if len(fields) > 0 && fields[0].size > 0 {
				total += meta.wrapperBytes + fields[0].size
			}
			continue
		}
		total += meta.wrapperBytes
		nonEmpty := 0
		for i, f := range fields {
			if f.size > 0 {
				total += meta.fieldKeyLen[i] + f.size
				if nonEmpty > 0 {
					total++ // comma between sibling fields
				}
				nonEmpty++
			}
		}
	}
	return total
}

func (b policySizeBound) shapeKey() string {
	var buf strings.Builder
	for _, name := range []string{"DataPlane", "EgressBrokerRoutes", "Governance", "Observability"} {
		fields, ok := b[name]
		if !ok {
			continue
		}
		buf.WriteString(name)
		buf.WriteByte(':')
		for i, f := range fields {
			if f.size > 0 {
				if i > 0 {
					buf.WriteByte(',')
				}
				buf.WriteString(strconv.Itoa(i))
				buf.WriteByte('=')
				buf.WriteString(strconv.Itoa(f.size))
			}
		}
		buf.WriteByte(';')
	}
	return buf.String()
}

func (b policySizeBound) hasDisjointFieldFrom(other policySizeBound) bool {
	for name, fields := range other {
		mine, ok := b[name]
		if !ok {
			return true
		}
		for i, f := range fields {
			if f.size > 0 && (i >= len(mine) || mine[i].size == 0) {
				return true
			}
		}
	}
	return false
}

func measurePolicyFields(p controlstreams.PolicyBundle) (policySizeBound, error) {
	b := make(policySizeBound)
	for name, section := range map[string]any{
		"DataPlane": p.DataPlane, "Governance": p.Governance, "Observability": p.Observability,
	} {
		v := reflect.ValueOf(section).Elem()
		if !v.IsValid() {
			continue
		}
		b[name] = make([]policyField, v.NumField())
		for i := range b[name] {
			f := v.Field(i)
			if f.IsZero() {
				continue
			}
			raw, err := json.Marshal(f.Interface())
			if err != nil {
				return nil, err
			}
			b[name][i] = policyField{size: len(raw)}
		}
	}
	if p.EgressBrokerRoutes != nil {
		raw, err := json.Marshal(p.EgressBrokerRoutes)
		if err != nil {
			return nil, err
		}
		b["EgressBrokerRoutes"] = []policyField{{size: len(raw)}}
	}
	return b, nil
}

func (b policySizeBound) include(other policySizeBound) {
	b.includeFrom(other, 0)
}

func (b policySizeBound) includeFrom(other policySizeBound, source int) {
	for name, fields := range other {
		if b[name] == nil {
			b[name] = make([]policyField, len(fields))
			if source > 0 {
				// Track empty-section wrapper contributor in slot 0 when newly added.
				b[name][0].source = source
			}
		}
		for i, f := range fields {
			if f.size > b[name][i].size {
				f.source = source
				b[name][i] = f
			}
		}
	}
}

func (b policySizeBound) overlay(other policySizeBound) {
	for name, fields := range other {
		if b[name] == nil {
			b[name] = make([]policyField, len(fields))
		}
		for i, f := range fields {
			if f.size != 0 {
				b[name][i] = f
			}
		}
	}
}

func (b policySizeBound) clone() policySizeBound {
	out := make(policySizeBound, len(b))
	for name, fields := range b {
		out[name] = slices.Clone(fields)
	}
	return out
}

// unmasked returns the subset of b that is not already permanently masked by a
// higher-precedence matched head (node override or higher-rank matched canary),
// including newly introduced empty section wrappers (e.g. governance: {}).
func (b policySizeBound) unmasked(rank uint64, lockedSection map[string]bool, lockedField map[string][]uint64) (policySizeBound, int) {
	out := make(policySizeBound)
	total := 0
	for name, fields := range b {
		lf := lockedField[name]
		var kept []policyField
		for i, f := range fields {
			if f.size == 0 || i < len(lf) && lf[i] > rank {
				continue
			}
			if kept == nil {
				kept = make([]policyField, len(fields))
			}
			kept[i] = f
			total += f.size
		}
		if kept != nil {
			out[name] = kept
		} else if !lockedSection[name] {
			out[name] = make([]policyField, len(fields))
			total++ // preserve non-empty contribution for wrapper overhead
		}
	}
	return out, total
}

var largestPolicyScope = controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: strings.Repeat("x", 101)}

func (s *Server) validateCanaryBounds(snap *policySnapshot) error {
	type canary struct {
		rank   uint64
		scope  controlstreams.PolicyScope
		fields policySizeBound
		size   int
	}
	var canaries []canary
	ids := []string{""}
	var clusterFields policySizeBound
	nodeOverrides := map[string]policySizeBound{}
	all := make(policySizeBound)
	for _, p := range snap.heads {
		fields, err := measurePolicyFields(p)
		if err != nil {
			return err
		}
		all.include(fields)
		switch p.Scope.Kind {
		case controlstreams.ScopeCluster:
			clusterFields = fields
		case controlstreams.ScopeNode:
			ids = append(ids, p.Scope.NodeID)
			nodeOverrides[p.Scope.NodeID] = fields
		case controlstreams.ScopeCanary:
			size := len(fields)
			for _, section := range fields {
				for _, f := range section {
					size += f.size
				}
			}
			canaries = append(canaries, canary{rank: p.Revision, scope: p.Scope, fields: fields, size: size})
		}
	}
	globalBaseBytes, err := nodeagent.StreamPolicyRPCSize(s.policyEnvelope(snap, controlstreams.PolicyBundle{Scope: largestPolicyScope}))
	if err != nil {
		return err
	}
	if all.exactRPCBytes(globalBaseBytes) <= controlstreams.MaxBytes {
		return nil
	}

	// A bound can mix mutually exclusive selectors or fields permanently masked
	// by an explicit node policy or higher-revision matched canary. Deduplicate
	// equivalent node override shapes (keeping only the largest envelope per
	// shape) and explore with O(fields) additive size math plus hard budgets so
	// adversarial graphs can never stall the policy writer lock or replay.
	const (
		maxCanarySearchStatesPerShape = 4096
		maxCanarySearchStatesTotal    = 65536
	)
	canariesByRank := slices.Clone(canaries)
	slices.SortFunc(canariesByRank, func(a, b canary) int {
		if a.rank < b.rank {
			return -1
		}
		if a.rank > b.rank {
			return 1
		}
		return 0
	})
	slices.SortFunc(canaries, func(a, b canary) int {
		if a.rank > b.rank {
			return -1
		}
		if a.rank < b.rank {
			return 1
		}
		return b.size - a.size
	})
	lockFields := func(lockedSection map[string]bool, lockedField map[string][]uint64, rank uint64, fields policySizeBound) {
		for name, section := range fields {
			lockedSection[name] = true
			lf := lockedField[name]
			if len(lf) < len(section) {
				lf = make([]uint64, len(section))
				lockedField[name] = lf
			}
			for i, f := range section {
				if f.size != 0 && rank > lf[i] {
					lf[i] = rank
				}
			}
		}
	}
	const nodeOverrideRank = ^uint64(0)
	type nodeProblem struct {
		id        string
		baseBytes int
	}
	byShape := make(map[string]nodeProblem, len(ids))
	shapeOrder := make([]string, 0, len(ids))
	for _, id := range ids {
		baseBytes := globalBaseBytes
		if id != "" {
			scope := controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: id}
			baseBytes, err = nodeagent.StreamPolicyRPCSize(s.policyEnvelope(snap, controlstreams.PolicyBundle{Scope: scope}))
			if err != nil {
				return err
			}
		}
		key := nodeOverrides[id].shapeKey()
		prev, exists := byShape[key]
		if !exists {
			shapeOrder = append(shapeOrder, key)
			byShape[key] = nodeProblem{id: id, baseBytes: baseBytes}
		} else if baseBytes > prev.baseBytes {
			byShape[key] = nodeProblem{id: id, baseBytes: baseBytes}
		}
	}
	totalBudget := maxCanarySearchStatesTotal
	for _, key := range shapeOrder {
		prob := byShape[key]
		id, baseBytes := prob.id, prob.baseBytes
		shapeBudget := maxCanarySearchStatesPerShape
		nodeLockedSection := map[string]bool{}
		nodeLockedField := map[string][]uint64{}
		if ov := nodeOverrides[id]; len(ov) != 0 {
			lockFields(nodeLockedSection, nodeLockedField, nodeOverrideRank, ov)
		}

		var visit func(map[string]string, []canary) error
		visit = func(labels map[string]string, remaining []canary) error {
			current := make(policySizeBound)
			if len(clusterFields) != 0 {
				current.overlay(clusterFields)
			}
			lockedSection := maps.Clone(nodeLockedSection)
			lockedField := make(map[string][]uint64, len(nodeLockedField))
			for name, lf := range nodeLockedField {
				lockedField[name] = slices.Clone(lf)
			}
			for _, c := range canariesByRank {
				if c.scope.Matches(id, labels) {
					current.overlay(c.fields)
					lockFields(lockedSection, lockedField, c.rank, c.fields)
				}
			}
			if ov := nodeOverrides[id]; len(ov) != 0 {
				current.overlay(ov)
			}
			if current.exactRPCBytes(baseBytes) > controlstreams.MaxBytes {
				p := s.policyView(snap, id, labels)
				if id == "" {
					p.Scope = largestPolicyScope
				}
				return nodeagent.ValidateStreamPolicyRPCSize(p)
			}
			if len(remaining) == 0 {
				return nil
			}
			for name := range current {
				lockedSection[name] = true
			}

			upper := current.clone()
			for _, fields := range upper {
				for i := range fields {
					fields[i].source = 0
				}
			}
			type activeCandidate struct {
				c      canary
				masked policySizeBound
			}
			var compatible []activeCandidate
			for _, c := range remaining {
				if c.scope.Matches(id, labels) || !compatibleSelectors(c.scope.Selector, labels) {
					continue
				}
				masked, size := c.fields.unmasked(c.rank, lockedSection, lockedField)
				if size == 0 {
					continue
				}
				compatible = append(compatible, activeCandidate{c: c, masked: masked})
				upper.includeFrom(masked, len(compatible))
			}
			// Collect only the small set of candidates that actually contributed
			// a strictly larger field or new section wrapper to upper, ordered
			// by descending bytes contributed so the largest conflicts split first.
			wonBytes := make([]int, len(compatible))
			var winners []int
			for name, fields := range upper {
				_, hadSection := current[name]
				hasField := false
				for _, f := range fields {
					if f.size > 0 {
						hasField = true
						if f.source > 0 {
							idx := f.source - 1
							if wonBytes[idx] == 0 {
								winners = append(winners, idx)
							}
							wonBytes[idx] += f.size
						}
					}
				}
				if !hasField && !hadSection && len(fields) > 0 && fields[0].source > 0 {
					idx := fields[0].source - 1
					if wonBytes[idx] == 0 {
						winners = append(winners, idx)
					}
					wonBytes[idx]++
				}
			}
			if len(winners) == 0 || upper.exactRPCBytes(baseBytes) <= controlstreams.MaxBytes {
				return nil
			}
			if shapeBudget <= 0 || totalBudget <= 0 {
				return errInvalidBundle
			}
			shapeBudget--
			totalBudget--
			slices.SortFunc(winners, func(a, b int) int {
				if d := wonBytes[b] - wonBytes[a]; d != 0 {
					return d
				}
				if compatible[a].c.rank > compatible[b].c.rank {
					return -1
				}
				if compatible[a].c.rank < compatible[b].c.rank {
					return 1
				}
				return a - b
			})

			// Narrow pivot candidates to the smallest largest-first prefix of
			// winners that already overflows MaxBytes, so unrelated small-field
			// conflicts never force branching ahead of the actual overflow core.
			partial := upper
			core := winners
			if len(winners) > 1 {
				partial = current.clone()
				for _, fields := range partial {
					for i := range fields {
						fields[i].source = 0
					}
				}
				core = make([]int, 0, len(winners))
				for i, idx := range winners {
					core = append(core, idx)
					partial.includeFrom(compatible[idx].masked, idx+1)
					if i+1 == len(winners) || partial.exactRPCBytes(baseBytes) > controlstreams.MaxBytes {
						break
					}
				}
			}

			// Conflict-driven pivot selection on core:
			// 1) If any two core winners have mutually exclusive selectors, pick
			//    the conflicting core member that eliminates the most cross-field
			//    compatible candidates (e.g. a single selector excluding a whole
			//    group of alternative scalar values), tie-breaking by bytes/rank.
			// 2) Otherwise all core winners are pairwise compatible: test their
			//    union directly (immediate witness on real overflow), or split on
			//    the highest-rank core winner masking the largest unrealized field.
			pivot := -1
			inConflict := make([]bool, len(core))
			hasConflict := false
			for i := 0; i < len(core); i++ {
				for j := i + 1; j < len(core); j++ {
					a, b := core[i], core[j]
					if !compatibleSelectors(compatible[a].c.scope.Selector, compatible[b].c.scope.Selector) {
						inConflict[i], inConflict[j] = true, true
						hasConflict = true
					}
				}
			}
			if hasConflict {
				bestCross := -1
				for i, idx := range core {
					if !inConflict[i] {
						continue
					}
					cross := 0
					for j, other := range compatible {
						if j == idx || compatibleSelectors(compatible[idx].c.scope.Selector, other.c.scope.Selector) {
							continue
						}
						if compatible[idx].masked.hasDisjointFieldFrom(other.masked) {
							cross++
						}
					}
					if pivot < 0 || cross > bestCross || cross == bestCross && (wonBytes[idx] > wonBytes[pivot] ||
						wonBytes[idx] == wonBytes[pivot] && compatible[idx].c.rank > compatible[pivot].c.rank) {
						bestCross = cross
						pivot = idx
					}
				}
			}
			if pivot < 0 {
				union := maps.Clone(labels)
				if union == nil {
					union = make(map[string]string)
				}
				for _, idx := range core {
					maps.Copy(union, compatible[idx].c.scope.Selector)
				}
				unionBound := make(policySizeBound)
				if len(clusterFields) != 0 {
					unionBound.overlay(clusterFields)
				}
				for _, c := range canariesByRank {
					if c.scope.Matches(id, union) {
						unionBound.overlay(c.fields)
					}
				}
				if ov := nodeOverrides[id]; len(ov) != 0 {
					unionBound.overlay(ov)
				}
				if unionBound.exactRPCBytes(baseBytes) > controlstreams.MaxBytes {
					pUnion := s.policyView(snap, id, union)
					if id == "" {
						pUnion.Scope = largestPolicyScope
					}
					return nodeagent.ValidateStreamPolicyRPCSize(pUnion)
				}
				// The core union fit while partial overflowed, so at least one
				// core field was masked in union. Pivot on the highest-rank core
				// winner masking the largest unrealized field (or the unrealized
				// contributor itself if masked by an external canary).
				bestDelta := -1
				for name, fields := range partial {
					uf := unionBound[name]
					for i, f := range fields {
						uSize := 0
						if i < len(uf) {
							uSize = uf[i].size
						}
						if f.size <= uSize {
							continue
						}
						delta := f.size - uSize
						if delta <= bestDelta {
							continue
						}
						srcRank := uint64(0)
						if f.source > 0 {
							srcRank = compatible[f.source-1].c.rank
						}
						cand := -1
						for _, idx := range core {
							cf := compatible[idx].c.fields[name]
							if i < len(cf) && cf[i].size != 0 && compatible[idx].c.rank > srcRank {
								if cand < 0 || compatible[idx].c.rank > compatible[cand].c.rank {
									cand = idx
								}
							}
						}
						if cand < 0 && f.source > 0 {
							cand = f.source - 1
						}
						if cand >= 0 {
							bestDelta = delta
							pivot = cand
						}
					}
				}
				if pivot < 0 {
					pivot = core[0]
				}
			}

			next := make([]canary, 0, len(compatible)-1)
			for i, item := range compatible {
				if i != pivot {
					next = append(next, item.c)
				}
			}
			merged := maps.Clone(compatible[pivot].c.scope.Selector)
			maps.Copy(merged, labels)
			if err := visit(merged, next); err != nil {
				return err
			}
			return visit(labels, next)
		}
		if err := visit(nil, canaries); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) validateEffectivePolicySizes(snap *policySnapshot, cluster controlstreams.PolicyBundle) error {
	// Every registered or future node either has a specific head or is
	// covered by the longest valid unscoped node envelope (101 ASCII bytes).
	ids := []string{""}
	var selectors []map[string]string
	for _, p := range snap.heads {
		switch p.Scope.Kind {
		case controlstreams.ScopeNode:
			ids = append(ids, p.Scope.NodeID)
		case controlstreams.ScopeCanary:
			if len(selectors) == 6 {
				return s.validateCanaryBounds(snap)
			}
			selectors = append(selectors, p.Scope.Selector)
		}
	}

	// The union of matching selectors reproduces the exact overlay. Include
	// subsets too: a later canary can clear a large inherited list.
	views := []map[string]string{nil}
	for _, selector := range selectors {
		for _, labels := range views {
			if compatibleSelectors(selector, labels) {
				union := maps.Clone(selector)
				maps.Copy(union, labels)
				views = append(views, union)
			}
		}
	}
	for _, id := range ids {
		for _, labels := range views {
			p := cluster
			if id != "" || labels != nil {
				p = s.policyView(snap, id, labels)
			}
			if id == "" {
				// Change the envelope after matching, so even a real head
				// with this exact name cannot mask an inherited limit.
				p.Scope = largestPolicyScope
			}
			if err := nodeagent.ValidateStreamPolicyRPCSize(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) commitPolicyLocked(ctx context.Context, entry controlstreams.PolicyLogEntry) (uint64, string, error) {
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	stream := &s.policyStream
	old := stream.current.Load()
	bundle := &entry.PolicyBundle
	bundle.Revision = old.revision + 1
	bundle.IssuedAt = time.Now().UTC()
	if bundle.ClusterID != s.cfg.ClusterID || validateStreamBundle(*bundle) != nil {
		return 0, "", errInvalidBundle
	}
	heads := old.heads
	if target := bundle.RollbackToRevision; target != 0 {
		if target != old.revision {
			var err error
			heads, _, err = s.replayStoredPolicies(ctx, target)
			if err != nil {
				return 0, "", err
			}
		}
	} else if !entry.RefreshOnly {
		heads = heads.With(*bundle)
	}
	next := s.newPolicySnapshot(heads, *bundle)
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	// A valid fragment can still violate the inherited timeout, data-plane, or
	// effective RPC size constraints. Validate before accepting the revision.
	cluster, err := s.validatePolicySnapshot(next)
	if err != nil {
		return 0, "", err
	}
	commit, abort, err := s.prepareControllerPolicy(cluster, nil, next)
	if err != nil {
		return 0, "", errInvalidBundle
	}
	if err := ctx.Err(); err != nil {
		abort()
		return 0, "", err
	}
	if err := s.policy.db.AppendPolicy(ctx, entry); err != nil {
		abort()
		return 0, "", err
	}
	commit()
	stream.install(next)
	effective := cluster
	if bundle.Scope.Kind == controlstreams.ScopeNode {
		effective = s.effectivePolicy(next, bundle.Scope.NodeID)
	} else if bundle.Scope.Kind == controlstreams.ScopeCanary {
		effective = s.policyView(next, "", bundle.Scope.Selector)
	}
	return bundle.Revision, bundleDigest(effective), nil
}

func bundleDigest(p any) string {
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Server) listPolicyRevisions(w http.ResponseWriter, r *http.Request) {
	type revision struct {
		Revision           uint64                     `json:"revision"`
		ParentRevision     uint64                     `json:"parentRevision"`
		RollbackToRevision uint64                     `json:"rollbackToRevision,omitempty"`
		RefreshOnly        bool                       `json:"refreshOnly,omitempty"`
		IssuedAt           time.Time                  `json:"issuedAt"`
		Scope              controlstreams.PolicyScope `json:"scope"`
		Digest             string                     `json:"digest"`
	}
	revisions := make([]revision, 0)
	err := s.policy.db.VisitPolicies(r.Context(), s.cfg.ClusterID, 0, func(p controlstreams.PolicyLogEntry) error {
		revisions = append(revisions, revision{
			Revision: p.Revision, ParentRevision: p.ParentRevision, RollbackToRevision: p.RollbackToRevision,
			RefreshOnly: p.RefreshOnly, IssuedAt: p.IssuedAt, Scope: p.Scope, Digest: bundleDigest(p),
		})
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
