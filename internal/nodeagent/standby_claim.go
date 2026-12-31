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
func (p *standbyPool) eligible(ctx context.Context, i core.Instance, req *CreateRequest, identity string) bool {
	if identity == "" || req.Deterministic != nil || i.StorageMode != "none" ||
		len(req.Volumes) != 0 || len(req.SharedDirs) != 0 || worker.EffectiveQoS(ctx).NetworkConnLimit != nil {
		return false
	}
	meta, ok := p.engine.StandbyTemplate(i.TemplateID, identity)
	m := meta.Manifest
	return ok && meta.ManifestSHA256 == identity && m.Vsock && i.CPUCount == m.VCPUs &&
		i.MemoryMB == m.MemMiB && i.DiskSizeMB == m.DiskSizeMB && p.engine.AirGappedEligible(i)
}

// Misses need neither a template filesystem probe nor a launch-plan copy.
func (p *standbyPool) candidate(templateID, identity string) *standbyEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts[templateID] == 0 || p.blockedLocked() {
		return nil
	}
	now := p.agent.wallTime()
	for _, e := range p.entries {
		if e.state == standbyReady && e.vm.TemplateID == templateID && e.vm.TemplateIdentity == identity && !p.expired(e, now) {
			return e
		}
	}
	p.metrics.claims[claimMiss]++
	return nil
}

// TryClaim is a one-way pop. Eligibility runs outside the mutex; a competing
// claimant, drain, expiry or newly queued head can still win before this cut.
func (p *standbyPool) TryClaim(e *standbyEntry) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.state != standbyReady || p.blockedLocked() || p.expired(e, p.agent.wallTime()) || !p.resources.TryPopStandby(e.vm.NativeID) {
		return false
	}
	e.state = standbyClaiming
	return true
}

func (a *Agent) provision(ctx context.Context, i core.Instance, storage core.Storage, req *CreateRequest, identity string) (core.LifecycleResult, error) {
	ctx = a.withLaunchQoS(ctx, i)
	p := a.standbyPool
	var e *standbyEntry
	if p != nil {
		e = p.candidate(i.TemplateID, identity)
	}
	if e == nil || !p.eligible(ctx, i, req, identity) || ctx.Err() != nil || !p.TryClaim(e) {
		return a.engine.Provision(ctx, i, storage)
	}
	span := phasetrace.StartFromContext(ctx, phasetrace.CategoryCreate, "standby_claim")
	result, err := p.engine.ProvisionStandby(ctx, i, storage, e.vm)
	span.End()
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
