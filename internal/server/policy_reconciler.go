package server

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/store"
)

const policyReconciliationWorkers = 4

// policySweep owns reusable workers and request-start identity targets. Only its
// caller drives sweeps; the ordinary request gateway never receives a PG handle.
type policySweep struct {
	server  *Server
	nodes   []*executionNode
	targets []nodePolicyTarget
	jobs    chan *executionNode
	workers sync.WaitGroup
	pending sync.WaitGroup
}

func newPolicySweep(ctx context.Context, s *Server) *policySweep {
	// Only static owners belong to the joined configuration publication.
	nodes := s.router.snapshotNodes(true)
	p := &policySweep{server: s, nodes: nodes, targets: make([]nodePolicyTarget, len(nodes)), jobs: make(chan *executionNode)}
	for range min(policyReconciliationWorkers, len(nodes)) {
		p.workers.Add(1)
		go func() {
			defer p.workers.Done()
			for n := range p.jobs {
				s.router.mu.RLock()
				pending := s.router.byID[n.config.ID] == n && !n.policyUnknown && !n.applyingPolicy && n.info.PolicyVersion != n.policyVersion
				s.router.mu.RUnlock()
				if pending {
					// Cached custody is not a current application permit. Reuse
					// the observer's fresh pinned Info gate before exact delivery.
					s.observeNode(ctx, n)
				}
				p.pending.Done()
			}
		}()
	}
	return p
}

func (p *policySweep) close() {
	close(p.jobs)
	p.workers.Wait()
}

func (s *Server) startPolicyReconciliation(ctx context.Context) {
	s.publicationMu.Lock()
	published := s.policyPublication != nil
	s.publicationMu.Unlock()
	if !published {
		return // Embedded-local and registry-only execution have no static publication.
	}
	s.policyDone = make(chan struct{})
	go func() {
		defer close(s.policyDone)
		p := newPolicySweep(ctx, s)
		defer p.close()
		tick := time.NewTicker(time.Duration(s.cfg.NodeLeaseSeconds) * time.Second / 3)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if err := p.once(ctx); err != nil && ctx.Err() == nil {
					slog.Warn("controller policy reconciliation unavailable", "error", err)
				}
			}
		}
	}()
}

// reconcilePoliciesOnce is the same bounded sweep used by the persistent loop.
// Its result describes the metadata observation, not an all-node application ACK.
func (s *Server) reconcilePoliciesOnce(ctx context.Context) error {
	p := newPolicySweep(ctx, s)
	defer p.close()
	return p.once(ctx)
}

func (p *policySweep) once(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := p.server
	s.publicationMu.Lock()
	if s.policyPublication == nil {
		s.publicationMu.Unlock()
		return nil
	}
	err := s.readPublicationPolicies(ctx, p.nodes, p.targets, *s.policyPublication)
	s.publicationMu.Unlock()
	if err != nil {
		return err
	}
	for _, n := range p.nodes {
		p.pending.Add(1)
		select {
		case p.jobs <- n:
		case <-ctx.Done():
			p.pending.Done()
			p.pending.Wait()
			return ctx.Err()
		}
	}
	p.pending.Wait()
	return nil
}

// The caller holds publicationMu so a late snapshot for the previous
// publication cannot revoke or reproject policy after a live publication.
func (s *Server) readPublicationPolicies(ctx context.Context, nodes []*executionNode, targets []nodePolicyTarget, publication store.ConfigurationPublication) error {
	d := s.router
	d.mu.RLock()
	for i, n := range nodes {
		targets[i] = captureNodePolicyTarget(n)
	}
	d.mu.RUnlock()
	readCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	rows, err := s.policy.db.ReadConfigurationPolicies(readCtx, publication)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if errors.Is(err, store.ErrConfigurationConflict) {
			// Positive evidence of an unapproved cut blocks new admission.
			// Unavailable PG alone is not evidence of a configuration change.
			d.blockPolicyTargets(targets)
		}
		return err
	}
	d.reconcilePolicyViews(targets, rows, publication)
	return nil
}

func (d *executionRouter) blockPolicyTargets(targets []nodePolicyTarget) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, target := range targets {
		if target.matchesOwner(d) && target.node.policyPoolIdentity == target.policyPool && target.node.policyNativeHomeIdentity == target.policyHome {
			d.blockPolicyNode(target.node)
		}
	}
}

// The caller holds the directory lock. This preserves locators, accepted work
// and applied evidence; only new admission becomes unavailable.
func (d *executionRouter) blockPolicyNode(n *executionNode) {
	n.policyDirectoryInvalid = true
	n.policyUnknown = true
	n.draining = true
	d.updateEligible(n)
}

// Targets and rows are sorted by node ID by their authoritative producers.
// Request-start pins and monotonic policy revisions fence delayed snapshots;
// observed custody/freshness is never synthesized from desired PG records.
func (d *executionRouter) reconcilePolicyViews(targets []nodePolicyTarget, rows []store.NodePolicySnapshot, publication store.ConfigurationPublication) {
	d.mu.Lock()
	defer d.mu.Unlock()
	index, configured := 0, 0
	for _, target := range targets {
		if !target.matchesOwner(d) {
			continue
		}
		n := target.node
		if n.policyPoolIdentity != target.policyPool || n.policyNativeHomeIdentity != target.policyHome {
			continue
		}
		for index < len(rows) && rows[index].Config.ID < target.config.ID {
			index++
		}
		if index == len(rows) || rows[index].Config.ID != target.config.ID {
			d.blockPolicyNode(n)
			continue
		}
		row := rows[index]
		view := row.Desired
		for configured < len(publication.Configuration.Nodes) && publication.Configuration.Nodes[configured].ID < target.config.ID {
			configured++
		}
		if configured == len(publication.Configuration.Nodes) || row.Config != publication.Configuration.Nodes[configured] ||
			!target.config.CanRetainRegistration(row.Config) || view.NodeID != target.owner.NodeID || target.owner.Generation != 1 ||
			view.Incarnation != target.owner.Incarnation || view.PoolIdentity == "" || view.NativeHomeIdentity == "" ||
			view.PoolIdentity != target.policyPool || view.NativeHomeIdentity != target.policyHome ||
			view.Policy.MaxInstances != row.Config.MaxInstances || view.Policy.MaxSnapshots != publication.Configuration.MaxSnapshots ||
			view.Policy.Version == 0 || view.Policy.Version > math.MaxInt64 ||
			(view.State != core.NodeReady && view.State != core.NodeDraining) || view.Policy.Draining != (view.State == core.NodeDraining) {
			d.blockPolicyNode(n)
			continue
		}
		if n.policyUnknown {
			continue // Valid desired state cannot resolve an uncertain original action.
		}
		if view.Policy.Version < n.policyVersion {
			continue
		}
		if view.Policy.Version == n.policyVersion {
			if view.Policy.MaxInstances != n.config.MaxInstances || view.Policy.Draining != n.draining || view.Policy.MaxSnapshots != n.maxSnapshots || policyOverrides(view.Policy) != n.overrides {
				d.blockPolicyNode(n)
			}
			continue
		}
		n.policyVersion = view.Policy.Version
		n.config.MaxInstances = view.Policy.MaxInstances
		n.draining = view.Policy.Draining
		n.maxSnapshots = view.Policy.MaxSnapshots
		n.overrides = policyOverrides(view.Policy)
		// Keep any previous exact applied ACK. A newly learned desired tuple
		// does not prove application; pendingPolicy must obtain its own ACK.
		d.updateEligible(n)
	}
}
