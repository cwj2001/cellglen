package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

// The controller has some admission decisions that cannot be delegated to
// the execution engine. Apply the owner-specific layer after placement, before
// binding a key or starting an RPC. Global limits still protect shared stores.
type scopedAdmission struct {
	defaultTimeout, maxTimeout *int
	concurrent                 *int
	guard                      controllerWriteGuard
	burst                      *BurstPressureTracker
	creating                   atomic.Int64
}

func (s *Server) scopedAdmissions(heads controlstreams.Heads, cluster controlstreams.PolicyBundle) (map[string]*scopedAdmission, error) {
	var targets map[string]*scopedAdmission
	hasOverrides := false
	for _, p := range heads {
		if p.Scope.Kind != controlstreams.ScopeCluster && p.Governance != nil {
			hasOverrides = true
			break
		}
	}
	if !hasOverrides {
		return nil, nil
	}
	var common controlstreams.GovernancePolicy
	if cluster.Governance != nil {
		common = *cluster.Governance
	}
	for _, n := range s.router.nodes() {
		id := n.config.ID
		effective := s.effectivePolicy(&policySnapshot{heads: heads}, id)
		// Routes are replaced as a unit and have already been compiled at
		// ingress. Never reparse a megabyte of PEM for each matching node.
		effective.EgressBrokerRoutes = nil
		if err := controlstreams.ValidatePolicy(effective); err != nil {
			return nil, err
		}
		g := effective.Governance
		if g == nil {
			continue
		}
		if g.MaxConcurrentCreates == common.MaxConcurrentCreates && g.DefaultTimeoutSeconds == common.DefaultTimeoutSeconds && g.MaxTimeoutSeconds == common.MaxTimeoutSeconds && bytes.Equal(g.WriteGuard, common.WriteGuard) && bytes.Equal(g.BurstPressure, common.BurstPressure) {
			continue
		}
		def, limit := s.cfg.DefaultTimeoutSeconds, s.cfg.MaxTimeoutSeconds
		assign(&def, g.DefaultTimeoutSeconds)
		assign(&limit, g.MaxTimeoutSeconds)
		if def > limit {
			return nil, errors.New("invalid scoped timeout")
		}
		a := &scopedAdmission{defaultTimeout: g.DefaultTimeoutSeconds, maxTimeout: g.MaxTimeoutSeconds}
		if g.MaxConcurrentCreates != common.MaxConcurrentCreates {
			a.concurrent = g.MaxConcurrentCreates
		}
		if !bytes.Equal(g.WriteGuard, common.WriteGuard) {
			var cfg *WriteGuardConfig
			if err := json.Unmarshal(g.WriteGuard, &cfg); err != nil {
				return nil, err
			}
			guard, _, err := guards(cfg)
			if err != nil {
				return nil, err
			}
			a.guard = guard
		}
		if !bytes.Equal(g.BurstPressure, common.BurstPressure) {
			var cfg *BurstPressureConfig
			if err := json.Unmarshal(g.BurstPressure, &cfg); err != nil {
				return nil, err
			}
			if cfg != nil {
				a.burst = NewBurstPressureTracker(*cfg)
			}
		}
		if targets == nil {
			targets = make(map[string]*scopedAdmission)
		}
		targets[id] = a
	}
	return targets, nil
}

func (d *executionRouter) scope(n *executionNode) *scopedAdmission {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.scoped[n.config.ID]
}

func (scope *scopedAdmission) timeout(value *int, seconds int) (int, bool) {
	if scope == nil {
		return seconds, true
	}
	if value == nil && scope.defaultTimeout != nil {
		seconds = *scope.defaultTimeout
	}
	return seconds, scope.maxTimeout == nil || seconds <= *scope.maxTimeout
}

func (s *sandboxGateway) admitScopedCreate(w http.ResponseWriter, ctx context.Context, n *executionNode, requested *int, seconds int) (int, func(), bool) {
	a := s.router.scope(n)
	if a == nil {
		return seconds, nil, true
	}
	seconds, ok := a.timeout(requested, seconds)
	if !ok {
		reject(w, 400, "timeout outside configured limits")
		return 0, nil, false
	}
	if a.concurrent != nil && *a.concurrent > 0 {
		if a.creating.Add(1) > int64(*a.concurrent) {
			a.creating.Add(-1)
			s.rejectCapacity(w, "too many in-flight creation requests")
			return 0, nil, false
		}
	}
	var done func(time.Duration, error)
	start := time.Now()
	if a.guard != nil {
		var err error
		done, err = a.guard.Acquire(ctx)
		if err != nil {
			if a.concurrent != nil && *a.concurrent > 0 {
				a.creating.Add(-1)
			}
			s.rejectCapacity(w, "scoped write capacity exceeded")
			return 0, nil, false
		}
	}
	return seconds, func() {
		if done != nil {
			done(time.Since(start), ctx.Err())
		}
		if a.concurrent != nil && *a.concurrent > 0 {
			a.creating.Add(-1)
		}
	}, true
}

// Assignments contain only selector revision numbers, never label values.
// A relabel must revoke old canary grants even if no operator publishes again.
func (s *Server) canaryAssignments(heads controlstreams.Heads) map[string][]uint64 {
	var out map[string][]uint64
	for _, p := range heads {
		if p.Scope.Kind != controlstreams.ScopeCanary {
			continue
		}
		if out == nil {
			out = make(map[string][]uint64)
		}
		s.router.mu.RLock()
		for id, n := range s.router.byID {
			if p.Scope.Matches(id, s.router.effectiveNodeLabels(n, s.cfg.NodeLabels[id])) {
				out[id] = append(out[id], p.Revision)
			}
		}
		s.router.mu.RUnlock()
	}
	for _, matches := range out {
		slices.Sort(matches)
	}
	return out
}

func (s *Server) refreshCanaries(ctx context.Context) error {
	p := &s.policyStream
	old := p.current.Load()
	if old.canaries == nil {
		return nil
	}
	current := s.canaryAssignments(old.heads)
	if len(current) == len(old.canaries) {
		changed := false
		for id, matches := range current {
			if !slices.Equal(old.canaries[id], matches) {
				changed = true
				break
			}
		}
		if !changed {
			return nil
		}
	}
	p.writer.Lock()
	defer p.writer.Unlock()
	if p.current.Load() != old {
		return nil
	}
	for _, bundle := range old.heads {
		if bundle.Revision == old.revision {
			bundle.ParentRevision = 0
			_, _, err := s.commitPolicyLocked(ctx, bundle)
			return err
		}
	}
	return errors.New("policy head unavailable")
}
