package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type serverFailover struct {
	*Server
	leases HoldVerifier
}

func (s *Server) newNodeFailover(ctx context.Context, cfg NodeFailoverConfig) (*NodeFailoverController, error) {
	cfg.ControllerID = cmp.Or(cfg.ControllerID, s.cfg.ControllerIdentity, "local")
	if cfg.Leases == nil {
		if s.cfg.PostgresDSNFile != "" {
			pgLeases, err := NewPostgresFailoverLeaseStore(ctx, s.policy.db.PostgresDB(), s.cfg.PostgresSchema, cfg.Now)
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
	cfg.Relocator = eventRelocator{CheckpointRelocator: cfg.Relocator, sink: s.currentSink}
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
			Draining: n.draining, Fenced: a.fenced(n), FencedAt: n.registryFencedAt, Templates: v.ReadyTemplates,
			Labels: a.router.effectiveNodeLabels(n, a.cfg.NodeLabels[v.ID])}
		_, h.SupportsTemplateSync = n.service.(nodeagent.TemplateSyncService)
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
			if pending != "" || p.ManifestSHA256 != source.ManifestSHA256 || p.AdoptedFrom != "" && p.AdoptedFrom != source.SandboxID ||
				err != nil || n.config.ID != p.NodeID {
				return "", false
			}
			pending = id
		}
	}
	return pending, true
}

// Only immutable, non-secret evidence travels with a relocation. Do not put
// the private fork (including credentials and guest environment) in a listing.
type recoveryHead struct {
	receipt       checkpointstore.Receipt
	unsafeStorage bool
	superseded    []checkpointstore.Pin
}

type recoveryCandidate struct {
	pin          checkpointstore.Pin
	parent       string
	pending      string
	template     string
	placement    core.Placement
	manifest     int
	adopted      bool
	capturedHere bool
	unsafe       bool
}

// A timestamp alone is not proof of lineage. A previous import can also
// leave a retention pin unrelated to the new capture's incremental base.
// Recognize it only by the exact deterministic replacement identity.
func authoritativeHead(history []recoveryCandidate) (*recoveryCandidate, error) {
	parents := make(map[string]bool)
	var latestCapture time.Time
	for i := range history {
		c := &history[i]
		if c.pin.AdoptedFrom != "" && !c.adopted {
			return nil, ErrAmbiguousRecoveryHead
		}
		if c.parent != "" {
			parents[c.parent] = true
		}
		if c.capturedHere && c.pin.PinnedAt.After(latestCapture) {
			latestCapture = c.pin.PinnedAt
		}
	}
	var head *recoveryCandidate
	for i := range history {
		c := &history[i]
		if parents[c.pin.CheckpointID] || c.adopted && c.pin.PinnedAt.Before(latestCapture) {
			if c.pending != "" {
				return nil, ErrAmbiguousRecoveryHead
			}
			continue
		}
		if head != nil {
			return nil, ErrAmbiguousRecoveryHead
		}
		head = c
	}
	if head == nil {
		return nil, ErrAmbiguousRecoveryHead
	}
	return head, nil
}

// A dead node cannot answer catalog RPCs. Discover only published, pinned
// remote checkpoints whose sandbox still routes to this exact source.
func (a *serverFailover) ListNodeSandboxes(ctx context.Context, nodeID string) ([]FailoverSandbox, error) {
	pins, err := a.checkpoints.ListNodePins(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	histories := make(map[string][]recoveryCandidate)
	var order []string
	var lastID string
	var spec checkpointstore.ForkSpec
	for _, p := range pins {
		n, err := a.router.resolve(p.SandboxID)
		if err != nil || n.config.ID != nodeID {
			continue
		}
		history, seen := histories[p.SandboxID]
		if seen && history == nil {
			continue
		}
		pending, active := a.pendingReplacement(p.Pin, p.Peers)
		if !active {
			// A receiver with a pending source is not itself a source.
			// Never fall back to an older pin for that same sandbox.
			histories[p.SandboxID] = nil
			continue
		}
		if !seen {
			order = append(order, p.SandboxID)
		}
		if lastID != p.CheckpointID {
			r := checkpointstore.Receipt{ID: p.CheckpointID, Version: p.ManifestVersion, ManifestSHA256: p.ManifestSHA256}
			_, spec, err = a.checkpoints.InspectFork(ctx, r)
			if err != nil {
				return nil, err
			}
			lastID = p.CheckpointID
		}
		// The immutable fork still names A after A -> B -> C. Authenticate
		// the last hop against C's exact ID; old pins can prove only A -> B.
		adopted, _ := replacementID(n.info.RouteTag, cmp.Or(p.AdoptedFrom, spec.SourceID), p.ManifestSHA256)
		histories[p.SandboxID] = append(history, recoveryCandidate{
			pin: p.Pin, parent: p.ParentCheckpointID, pending: pending, manifest: p.ManifestVersion,
			template: spec.TemplateID, placement: spec.Placement(), unsafe: !a.relocatableStorage(spec), adopted: adopted == p.SandboxID,
			capturedHere: spec.SourceID == p.SandboxID && spec.Origin.NodeID == nodeID,
		})
	}
	result := make([]FailoverSandbox, 0, len(order))
	var failures []error
	for _, id := range order {
		history := histories[id]
		if history == nil {
			continue
		}
		head, err := authoritativeHead(history)
		if err != nil {
			failures = append(failures, fmt.Errorf("%w: %s", err, id))
			continue
		}
		sb := FailoverSandbox{SandboxID: id, SourceNodeID: nodeID, CheckpointPinned: true,
			RequiredLabels: head.placement.Labels, RequiredExpressions: head.placement.Expressions,
			PinnedCheckpointID: head.pin.CheckpointID, PinnedManifestVersion: head.manifest,
			PinnedManifestSHA256: head.pin.ManifestSHA256, PendingReplacementID: head.pending, TemplateID: head.template}
		sb.recovery = &recoveryHead{receipt: sb.receipt(), unsafeStorage: head.unsafe}
		for i := range history {
			if &history[i] != head {
				sb.recovery.superseded = append(sb.recovery.superseded, history[i].pin)
			}
		}
		result = append(result, sb)
	}
	return result, errors.Join(failures...)
}

// Neither user metadata nor an empty controller catalog can speak for a
// remote agent. Only pre-workspace, unversioned bases with no execution
// source are intrinsically lease-free; a sandbox capture needs evidence.
func (a *serverFailover) relocatableStorage(spec checkpointstore.ForkSpec) bool {
	if spec.WorkspaceLeases != checkpointstore.WorkspaceFree {
		if _, execution := core.ExecutionIDTag(spec.SourceID); execution || spec.Version != 0 {
			return false
		}
	}
	if strings.TrimSpace(spec.Metadata["volumes"]) != "" {
		return false
	}
	if spec.StorageMode == "none" {
		return true // InspectFork has verified no binding, endpoint or bucket.
	}
	binding, ok := a.bindings[spec.StorageBindingID]
	if spec.StorageMode != "binding" || !ok || binding.Endpoint != spec.Endpoint || binding.Bucket != spec.Bucket || worker.ValidateStorage(binding) != nil {
		return false
	}
	for _, address := range binding.Addresses {
		ip, err := netip.ParseAddr(address)
		if err != nil || !ip.IsGlobalUnicast() {
			return false
		}
	}
	return true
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
	return a.verifyRecoveryFork(ctx, sb)
}

func (a *serverFailover) verifyRecoveryFork(ctx context.Context, sb FailoverSandbox) error {
	desc, spec, err := a.checkpoints.InspectFork(ctx, sb.receipt())
	if errors.Is(err, checkpointstore.ErrNotFound) {
		return ErrCheckpointMissing
	}
	if err != nil {
		return err
	}
	selector := sb.requiredSelector()
	if desc.TemplateID != sb.TemplateID || ValidateLabelSelector(selector) != nil || !spec.Placement().Equal(selector.requiredPlacement()) {
		return checkpointstore.ErrConflict
	}
	if !a.relocatableStorage(spec) {
		return ErrNonRelocatableStorage
	}
	return nil
}

func (a *serverFailover) SelectTarget(ctx context.Context, sb FailoverSandbox, nodes []ObservedNodeHealth) (ObservedNodeHealth, error) {
	if sb.PendingReplacementID == "" {
		selector := DefaultRelocationTargetSelector{canLazySync: func(id string) bool {
			rec, err := a.lookupManagedTemplate(ctx, id)
			return err == nil && rec.Status == templatebuild.StatusReady && rec.Spec.TemplateID == id
		}}
		return selector.SelectTarget(ctx, sb, nodes)
	}
	// A successful but unacknowledged import can occupy the last free slot.
	// Replay only at the original receiver, never place a second copy.
	n, err := a.router.resolve(sb.PendingReplacementID)
	if err == nil {
		for _, h := range nodes {
			if h.NodeID == n.config.ID && h.Healthy && !h.Fenced && sb.requiredSelector().Matches(h.Labels) {
				return h, nil
			}
		}
	}
	return ObservedNodeHealth{}, ErrNoHealthyTarget
}

func (a *serverFailover) RestoreSandbox(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error) {
	sb := req.Sandbox
	held, err := a.leases.CheckLease(ctx, sb.SandboxID, sb.SourceNodeID, req.Lease.Token)
	if err != nil {
		return RelocationResult{}, err
	}
	if !held {
		return RelocationResult{}, ErrRelocationLeaseHeld
	}
	if strings.TrimSpace(sb.Metadata["volumes"]) != "" || sb.recovery != nil && sb.recovery.unsafeStorage {
		return RelocationResult{}, ErrNonRelocatableStorage
	}
	if sb.recovery == nil || sb.recovery.receipt != sb.receipt() {
		// A custom observer cannot attest to the immutable storage binding.
		if err := a.verifyRecoveryFork(ctx, sb); err != nil {
			return RelocationResult{}, err
		}
	}
	// Additional veto for live or suspended-bound leases known locally,
	// including attachments acquired after the immutable capture.
	if a.volumes != nil {
		attachments, err := a.volumes.manager.ListNodeAttachments(ctx, sb.SourceNodeID)
		if err != nil {
			return RelocationResult{}, fmt.Errorf("check source workspace leases: %w", err)
		}
		for _, attachment := range attachments {
			if attachment.SandboxID == sb.SandboxID {
				return RelocationResult{}, ErrNonRelocatableStorage
			}
		}
	} else if a.cfg.Volumes != nil && a.cfg.Volumes.Enabled {
		return RelocationResult{}, ErrNonRelocatableStorage
	}
	// A custom selector, or an outstanding handoff to a relabelled node,
	// must not bypass the captured constraints at the effect boundary.
	a.router.mu.RLock()
	n := a.router.byID[req.TargetNodeID]
	matches := sb.requiredSelector().Matches(a.router.effectiveNodeLabels(n, a.cfg.NodeLabels[req.TargetNodeID]))
	a.router.mu.RUnlock()
	if !matches {
		return RelocationResult{}, ErrNoHealthyTarget
	}
	if n == nil {
		return RelocationResult{}, nodeagent.ErrNotFound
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
	if template != sb.TemplateID || ok && !matchesPublication(tpl, manifest) {
		return RelocationResult{}, ErrNoHealthyTarget
	}
	command := nodeagent.CreateRequest{ID: id, OperationID: id, TemplateID: template, TemplateManifestSHA256: tpl.ManifestSHA256, TimeoutSeconds: a.liveConfig().DefaultTimeoutSeconds, AdoptCheckpointPin: true}
	var publication templatebuild.BuildRecord
	if !ok {
		if manifest == "" {
			return RelocationResult{}, ErrNoHealthyTarget
		}
		publication, err = a.readyPublication(ctx, template, manifest)
		if err != nil {
			return RelocationResult{}, err
		}
		command.TemplateManifestSHA256 = publication.ManifestSHA256
	} else if manifest == "" {
		command.CheckpointAdmission = nodeagent.CheckpointStaticOnly
	}
	if !a.router.admits(n) {
		if sb.PendingReplacementID == "" {
			return RelocationResult{}, ErrNoHealthyTarget
		}
		command.CheckpointAdmission = nodeagent.CheckpointReplayOnly
	}
	// Recheck after inspecting the source and looking up a cold publication.
	if held, err = a.leases.CheckLease(ctx, sb.SandboxID, sb.SourceNodeID, req.Lease.Token); err != nil {
		return RelocationResult{}, err
	} else if !held {
		return RelocationResult{}, ErrRelocationLeaseHeld
	}
	if !ok && command.CheckpointAdmission != nodeagent.CheckpointReplayOnly {
		if err := a.recordLazyInstall(ctx, n, publication); err != nil {
			return RelocationResult{}, err
		}
		command.LazyTemplateSync = syncRequest(publication)
	}
	if sb.PendingReplacementID == "" {
		pin := checkpointstore.Pin{Version: 1, CheckpointID: sb.PinnedCheckpointID, ManifestSHA256: sb.PinnedManifestSHA256,
			SandboxID: id, NodeID: req.TargetNodeID, PinnedAt: time.Now().UTC(), AdoptedFrom: sb.SandboxID}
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
	checkLease := func() error {
		held, err := a.leases.CheckLease(ctx, sb.SandboxID, sb.SourceNodeID, update.LeaseToken)
		if err != nil {
			return err
		}
		if !held {
			return ErrRelocationLeaseHeld
		}
		return nil
	}
	// Remove superseded source pins first, after the receiver's ACK. A
	// partial cleanup must leave the head and its pending handoff intact;
	// otherwise the next sweep could resurrect an ancestor as a new head.
	if update.recovery != nil {
		for _, old := range update.recovery.superseded {
			previous := FailoverSandbox{SandboxID: sb.SandboxID, SourceNodeID: sb.SourceNodeID,
				PinnedCheckpointID: old.CheckpointID, PinnedManifestSHA256: old.ManifestSHA256}
			if err := a.checkSource(ctx, previous); err != nil {
				return err
			}
			if err := checkLease(); err != nil {
				return err
			}
			if err := a.checkpoints.DeletePin(ctx, old.CheckpointID, sb.SandboxID); err != nil {
				return err
			}
		}
	}
	if err := checkLease(); err != nil {
		return err
	}
	// Deleting the original is the commit point; the replacement already
	// protects the archive and remains discoverable if the reply is lost.
	return a.checkpoints.DeletePin(ctx, sb.PinnedCheckpointID, sb.SandboxID)
}
