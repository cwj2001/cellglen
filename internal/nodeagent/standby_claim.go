package nodeagent

import (
	"context"
	"errors"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The manifest identity comes from the admission pin, not a caller's hint.
// Only runAdmitted's fresh-create branch uses this path. The worker checks
// boot mode, actual mounts and the pinned generation again before transfer.
func (p *standbyPool) eligible(ctx context.Context, i core.Instance, storage core.Storage, req *CreateRequest, identity string) bool {
	if identity == "" || req.Deterministic != nil || i.StorageMode != "none" || !storage.Empty() ||
		len(req.Volumes) != 0 || len(req.SharedDirs) != 0 || worker.VolumeMountModeFromContext(ctx) == worker.MountRequireExisting {
		return false
	}
	meta, ok := p.engine.StandbyTemplate(i.TemplateID, identity)
	m := meta.Manifest
	if !ok || meta.ManifestSHA256 != identity || i.CPUCount != m.VCPUs ||
		i.MemoryMB != m.MemMiB || i.DiskSizeMB != m.DiskSizeMB {
		return false
	}
	if m.Vsock {
		return worker.EffectiveQoS(ctx).NetworkConnLimit == nil && p.engine.AirGappedEligible(i)
	}
	return p.agent.directPeer != nil && worker.NetworkStandbyEligible(i)
}

// The miss guard is only a hint. Never carry a selected birth across the
// unlocked eligibility check: simultaneous requests may see the same head.
func (p *standbyPool) hasCandidate(templateID, identity string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.matchLocked(templateID, identity) != nil
}

// TryClaim consumes a birth only after reserving its transfer. Another
// identical standby cannot bypass a queued head or improve the startup fit.
func (p *standbyPool) TryClaim(ctx context.Context, templateID, identity, sandboxID string) (*standbyEntry, *worker.StandbyReservation) {
	// Serialize the networked reservation with changes to egress admission.
	p.agent.mu.Lock()
	defer p.agent.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.matchLocked(templateID, identity); e != nil && (!e.networked || p.networkStandbyAllowedLocked()) {
		if reservation, ok := p.resources.TryReserveStandby(ctx, e.vm, sandboxID); ok {
			e.state = standbyClaiming
			return e, reservation
		}
	}
	p.metrics.claims[claimMiss]++
	return nil, nil
}

func (p *standbyPool) matchLocked(templateID, identity string) *standbyEntry {
	if p.counts[templateID] == 0 || p.blockedLocked() {
		return nil
	}
	now := p.agent.wallTime()
	for _, e := range p.entries {
		if e.state != standbyReady || e.vm.TemplateID != templateID || e.vm.TemplateIdentity != identity || p.expired(e, now) {
			continue
		}
		return e
	}
	return nil
}

func (a *Agent) provision(ctx context.Context, i core.Instance, storage core.Storage, req *CreateRequest, identity string) (core.LifecycleResult, error) {
	ctx = a.withLaunchQoS(ctx, i)
	p := a.standbyPool
	var e *standbyEntry
	var reservation *worker.StandbyReservation
	if p != nil && p.hasCandidate(i.TemplateID, identity) && p.eligible(ctx, i, storage, req, identity) {
		e, reservation = p.TryClaim(ctx, i.TemplateID, identity, i.ID)
	}
	if e == nil {
		return a.engine.Provision(ctx, i, storage)
	}
	// A panic must not leave the pool waiting on a claiming entry. Release
	// the grant first; the worker may already have retired or fenced the run.
	returned := false
	defer func() {
		if !returned {
			p.mu.Lock()
			p.finishLocked(e, worker.ErrStandbyRetirementRetry)
			p.mu.Unlock()
		}
	}()
	defer reservation.Release()
	span := phasetrace.StartFromContext(ctx, phasetrace.CategoryCreate, "standby_claim")
	result, err := p.engine.ProvisionStandby(ctx, i, storage, e.vm, reservation)
	span.End()
	returned = true
	stage := claimSuccess
	switch {
	case worker.IsIndeterminateCustody(err):
		stage = claimFenced
	case errors.Is(err, worker.ErrStandbyNotTransferred):
		stage = claimTransfer
	case errors.Is(err, worker.ErrStandbyRejected):
		stage = claimRejected
	case err != nil:
		stage = claimFailed
	}
	// A failed transfer, including a proven rollback, is terminal after pop.
	// Only the exact helper rejection proof plus retirement permits replay.
	fallback := stage == claimRejected && ctx.Err() == nil && !a.selfFenced.Load()
	p.mu.Lock()
	p.metrics.claims[stage]++
	if fallback {
		p.metrics.fallbacks++
	}
	p.finishLocked(e, err)
	p.mu.Unlock()
	if fallback {
		return a.engine.Provision(ctx, i, storage)
	}
	return result, err
}
