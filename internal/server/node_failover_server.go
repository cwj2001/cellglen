package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type serverFailover struct {
	*Server
	leases HoldVerifier
}

func (s *Server) newNodeFailover(ctx context.Context, cfg NodeFailoverConfig) (*NodeFailoverController, error) {
	cfg.ControllerID = cmp.Or(cfg.ControllerID, s.cfg.ControllerIdentity, "local")
	if cfg.Leases == nil {
		if s.cfg.PostgresDSNFile != "" {
			pgLeases, err := OpenPostgresFailoverLeaseStore(ctx, s.cfg.PostgresDSNFile, s.cfg.PostgresSchema, s.cfg.PostgresTLSPolicy, cfg.Now)
			if err != nil {
				return nil, err
			}
			s.failoverLeases = pgLeases
			cfg.Leases = pgLeases
		} else {
			cfg.Leases = &InMemoryFailoverLeaseStore{Now: cfg.Now}
		}
	}
	a := &serverFailover{Server: s}
	if cfg.Observer == nil {
		cfg.Observer = a
	}
	if cfg.Relocator == nil {
		a.leases, _ = cfg.Leases.(HoldVerifier)
		if a.leases == nil {
			return nil, fmt.Errorf("%w: custom leases require HoldVerifier or a matching relocator", ErrInvalidFailoverConfig)
		}
		cfg.Relocator = a
		if cfg.Selector == nil {
			cfg.Selector = a
		}
	}
	if s.eventSink != nil {
		cfg.Relocator = eventRelocator{CheckpointRelocator: cfg.Relocator, sink: s.eventSink}
	}
	return NewNodeFailoverController(cfg)
}

func (s *Server) startNodeFailover(ctx context.Context) {
	if s.failover == nil {
		return
	}
	s.failoverDone = make(chan struct{})
	go func() {
		defer close(s.failoverDone)
		_ = s.failover.Run(ctx)
	}()
}

// The caller holds router.mu. Draining blocks new admissions; it does not
// fence an old execution. Require an operator-confirmed, exact incarnation.
func (a *serverFailover) fenced(n *executionNode) bool {
	return !n.policyUnknown && n.info.Owner.Incarnation != "" &&
		(!n.registryFencedAt.IsZero() || n.draining && a.cfg.NodeFailover.FencedIncarnations[n.config.ID] == n.info.Owner.Incarnation)
}

func (a *serverFailover) ObserveNodes(ctx context.Context) ([]ObservedNodeHealth, error) {
	a.router.mu.RLock()
	defer a.router.mu.RUnlock()
	nodes := make([]ObservedNodeHealth, 0, len(a.router.byID))
	for _, n := range a.router.byID {
		v := a.nodeView(n)
		h := ObservedNodeHealth{NodeID: v.ID, Incarnation: v.Incarnation, Healthy: v.LeaseFresh,
			Draining: n.draining, Fenced: a.fenced(n), FencedAt: n.registryFencedAt, Templates: v.ReadyTemplates, Labels: a.cfg.NodeLabels[v.ID]}
		if v.LeaseFresh && v.Accepting && a.router.allowsScheduling(n, nil) {
			h.AvailableSlots = max(0, v.MaxInstances-v.ActiveInstances)
		}
		nodes = append(nodes, h)
	}
	return nodes, ctx.Err()
}

// A replacement has its receiver's route tag, but its identity is stable
// across lease tokens, retries and restarts. Until the source pin is removed,
// the replacement pin reserves the receiver and is not itself a new source.
func replacementID(tag, source, digest string) (string, error) {
	return core.ExecutionIDForOperation(tag, false, "failover:"+source+":"+digest)
}

func (a *serverFailover) pendingReplacement(source checkpointstore.Pin, pins []checkpointstore.Pin) (string, bool) {
	tag, ok := core.ExecutionIDTag(source.SandboxID)
	if !ok || core.IsSnapshotID(source.SandboxID) {
		return "", false
	}
	var pending string
	for _, p := range pins {
		if p.SandboxID == source.SandboxID {
			continue
		}
		if id, _ := replacementID(tag, p.SandboxID, p.ManifestSHA256); id == source.SandboxID {
			return "", false
		}
		targetTag, _ := core.ExecutionIDTag(p.SandboxID)
		if id, _ := replacementID(targetTag, source.SandboxID, source.ManifestSHA256); id == p.SandboxID {
			n, err := a.router.resolve(id)
			if pending != "" || p.ManifestSHA256 != source.ManifestSHA256 || err != nil || n.config.ID != p.NodeID {
				return "", false
			}
			pending = id
		}
	}
	return pending, true
}

// A dead node cannot answer catalog RPCs. Discover only published, pinned
// remote checkpoints whose sandbox still routes to this exact source.
func (a *serverFailover) ListNodeSandboxes(ctx context.Context, nodeID string) ([]FailoverSandbox, error) {
	var result []FailoverSandbox
	opts := checkpointstore.ListOptions{Limit: 200}
	for {
		page, err := a.checkpoints.List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			if !item.Pinned {
				continue
			}
			pins, err := a.checkpoints.ListPins(ctx, item.ID)
			if err != nil {
				return nil, err
			}
			for _, p := range pins {
				if p.NodeID != nodeID || p.ManifestSHA256 != item.ManifestSHA256 {
					continue
				}
				n, err := a.router.resolve(p.SandboxID)
				if err != nil || n.config.ID != nodeID {
					continue
				}
				pending, active := a.pendingReplacement(p, pins)
				if !active {
					continue
				}
				sb := FailoverSandbox{SandboxID: p.SandboxID, SourceNodeID: nodeID, CheckpointPinned: true,
					PinnedCheckpointID: item.ID, PinnedManifestVersion: item.Version, PinnedManifestSHA256: p.ManifestSHA256, PendingReplacementID: pending}
				desc, err := a.checkpoints.Inspect(ctx, sb.receipt())
				if err != nil {
					return nil, err
				}
				sb.TemplateID = desc.TemplateID
				result = append(result, sb)
			}
		}
		if page.NextCursor == "" {
			return result, nil
		}
		opts.Cursor = page.NextCursor
	}
}

func (sb FailoverSandbox) receipt() checkpointstore.Receipt {
	return checkpointstore.Receipt{ID: sb.PinnedCheckpointID, Version: sb.PinnedManifestVersion, ManifestSHA256: sb.PinnedManifestSHA256}
}

func (a *serverFailover) checkSource(ctx context.Context, sb FailoverSandbox) error {
	pins, err := a.checkpoints.ListPins(ctx, sb.PinnedCheckpointID)
	if err != nil {
		return err
	}
	for _, p := range pins {
		if p.SandboxID == sb.SandboxID && p.NodeID == sb.SourceNodeID && p.ManifestSHA256 == sb.PinnedManifestSHA256 {
			pending, active := a.pendingReplacement(p, pins)
			if !active || pending != sb.PendingReplacementID {
				return ErrUnpinnedCheckpoint
			}
			a.router.mu.RLock()
			n := a.router.byID[p.NodeID]
			fenced := n != nil && a.fenced(n) && (n.seen.IsZero() || time.Since(n.seen) >= a.router.lease)
			a.router.mu.RUnlock()
			if fenced {
				return nil
			}
		}
	}
	return ErrUnpinnedCheckpoint
}

func (a *serverFailover) VerifyPinnedCheckpoint(ctx context.Context, sb FailoverSandbox) error {
	if err := a.checkSource(ctx, sb); err != nil {
		return err
	}
	desc, err := a.checkpoints.Inspect(ctx, sb.receipt())
	if errors.Is(err, checkpointstore.ErrNotFound) {
		return ErrCheckpointMissing
	}
	if err == nil && desc.TemplateID != sb.TemplateID {
		return checkpointstore.ErrConflict
	}
	return err
}

func (a *serverFailover) SelectTarget(ctx context.Context, sb FailoverSandbox, nodes []ObservedNodeHealth) (ObservedNodeHealth, error) {
	if sb.PendingReplacementID == "" {
		return DefaultRelocationTargetSelector{}.SelectTarget(ctx, sb, nodes)
	}
	// A successful but unacknowledged import can occupy the last free slot.
	// Replay only at the original receiver, never place a second copy.
	n, err := a.router.resolve(sb.PendingReplacementID)
	if err == nil {
		for _, h := range nodes {
			if h.NodeID == n.config.ID && h.Healthy && !h.Fenced {
				return h, nil
			}
		}
	}
	return ObservedNodeHealth{}, ErrNoHealthyTarget
}

func (a *serverFailover) RestoreSandbox(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
	sb := req.Sandbox
	n, err := a.router.checkpointReceiver(req.TargetNodeID)
	if err != nil {
		return RelocationResult{}, err
	}
	id, err := replacementID(n.info.RouteTag, sb.SandboxID, sb.PinnedManifestSHA256)
	if err != nil || sb.PendingReplacementID != "" && sb.PendingReplacementID != id {
		return RelocationResult{}, ErrNoHealthyTarget
	}
	template, manifest, err := a.resolveTemplate(ctx, sb.TemplateID)
	if err != nil {
		return RelocationResult{}, err
	}
	tpl, ok := a.router.nodeTemplate(n, template)
	if !ok || template != sb.TemplateID || !matchesPublication(tpl, manifest) {
		return RelocationResult{}, ErrNoHealthyTarget
	}
	command := nodeagent.CreateRequest{ID: id, OperationID: id, TemplateID: template, TemplateManifestSHA256: tpl.ManifestSHA256, TimeoutSeconds: a.cfg.DefaultTimeoutSeconds, AdoptCheckpointPin: true}
	if manifest == "" {
		command.CheckpointAdmission = nodeagent.CheckpointStaticOnly
	}
	held, err := a.leases.CheckLease(ctx, sb.SandboxID, sb.SourceNodeID, req.Lease.Token)
	if err != nil {
		return RelocationResult{}, err
	}
	if !held {
		return RelocationResult{}, ErrRelocationLeaseHeld
	}
	if !a.router.admits(n) {
		if sb.PendingReplacementID == "" {
			return RelocationResult{}, ErrNoHealthyTarget
		}
		command.CheckpointAdmission = nodeagent.CheckpointReplayOnly
	}
	if sb.PendingReplacementID == "" {
		pin := checkpointstore.Pin{Version: 1, CheckpointID: sb.PinnedCheckpointID, ManifestSHA256: sb.PinnedManifestSHA256, SandboxID: id, NodeID: req.TargetNodeID, PinnedAt: time.Now().UTC()}
		if err := a.checkpoints.PutPin(ctx, pin); err != nil {
			return RelocationResult{}, err
		}
	}
	instance, err := n.service.RestoreCheckpoint(ctx, sb.receipt(), command)
	if err != nil {
		if sb.PendingReplacementID == "" && nodeagent.NotAccepted(err) {
			err = errors.Join(err, a.checkpoints.DeletePin(ctx, sb.PinnedCheckpointID, id))
		}
		return RelocationResult{}, err
	}
	if instance.ID != id || instance.Owner != n.info.Owner || instance.State != "running" || instance.TemplateID != template {
		return RelocationResult{}, checkpointstore.ErrConflict
	}
	return RelocationResult{ReplacementSandboxID: id, TargetNodeID: req.TargetNodeID}, nil
}

func (a *serverFailover) UpdateActivePin(ctx context.Context, update PinUpdate) error {
	sb := FailoverSandbox{SandboxID: update.SandboxID, SourceNodeID: update.OldNodeID, PendingReplacementID: update.ReplacementSandboxID,
		PinnedCheckpointID: update.CheckpointID, PinnedManifestSHA256: update.ManifestSHA256}
	if err := a.checkSource(ctx, sb); err != nil {
		return err
	}
	held, err := a.leases.CheckLease(ctx, sb.SandboxID, sb.SourceNodeID, update.LeaseToken)
	if err != nil {
		return err
	}
	if !held {
		return ErrRelocationLeaseHeld
	}
	// Deleting the original is the commit point; the replacement already
	// protects the archive and remains discoverable if the reply is lost.
	return a.checkpoints.DeletePin(ctx, sb.PinnedCheckpointID, sb.SandboxID)
}
