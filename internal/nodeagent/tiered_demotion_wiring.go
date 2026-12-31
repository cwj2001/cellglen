package nodeagent

import (
	"context"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

var _ DemotionExecutor = (*Agent)(nil)

const (
	TieredDemotionPersisted = "persisted_policy"
	TieredDemotionFile      = "config_file"
)

// Validate checks the same defaults and thresholds used by a live demoter.
func (c TieredDemoterConfig) Validate() error { return c.normalize() }

func (p NodePolicy) tieredDemotionSource() string {
	if p.TieredDemotion != nil {
		return TieredDemotionPersisted
	}
	return TieredDemotionFile
}

func (a *Agent) effectiveTieredDemotion(p NodePolicy) *TieredDemoterConfig {
	if live := a.runtimePolicy.current.Load(); live != nil && live.demotionOverride {
		return live.limits.TieredDemotion
	}
	if p.TieredDemotion != nil {
		return p.TieredDemotion
	}
	return a.cfg.TieredDemotion
}

func (a *Agent) tieredDemotionSourceLocked() string {
	if p := a.runtimePolicy.current.Load(); p != nil && p.demotionOverride {
		// Older peers only support file and persisted legacy sources.
		return ""
	}
	return a.policy.tieredDemotionSource()
}

func (a *Agent) startRuntimeDemoter() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.runtimePolicy.balloonNotify = make(chan struct{}, 1)
	a.runtimePolicy.demoterStarted = true
	if d := a.tieredDemoter(); d != nil {
		_ = d.Start(a.lifeCtx)
	}
}

// Cancel immediately but join outside Agent.mu: a retiring transition may
// still need that mutex to settle. Multiple replacements share the same
// retirement chain so no two generations begin transitions together.
func (a *Agent) replaceRuntimeDemoterLocked(next *TieredDemoter) {
	old := a.demoter.Swap(next)
	if old == next {
		return
	}
	p := &a.runtimePolicy
	if old != nil {
		old.retire()
	}
	if !p.demoterStarted {
		return
	}
	tail := p.demoterRetired
	if tail == nil && old == nil {
		_ = next.Start(a.lifeCtx)
		return
	}
	done := make(chan struct{})
	p.demoterRetired = done
	a.wg.Go(func() {
		if tail != nil {
			<-tail
		}
		if old != nil {
			old.Stop()
		}
		a.mu.Lock()
		if !a.closed && next != nil && a.tieredDemoter() == next {
			_ = next.Start(a.lifeCtx)
		}
		if p.demoterRetired == done {
			p.demoterRetired = nil
		}
		close(done)
		a.mu.Unlock()
	})
}

func (a *Agent) tieredDemoter() *TieredDemoter { return a.demoter.Load() }
func (a *Agent) TieredDemoter() *TieredDemoter { return a.tieredDemoter() }

func (a *Agent) newDemoter(cfg *TieredDemoterConfig) (*TieredDemoter, error) {
	if cfg == nil {
		return nil, nil
	}
	c := *cfg
	if c.Now == nil {
		c.Now = a.wallTime
	}
	var reclaim func(context.Context) (bool, error)
	if a.standbyPool != nil {
		reclaim = func(ctx context.Context) (bool, error) { return a.standbyPool.EvictFor(ctx, evictDemotion) }
	}
	return newTieredDemoter(c, a, reclaim)
}

func utilization(used, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return 100 * float64(min(total, max(0, used))) / float64(total)
}

func (a *Agent) PressureSnapshot(ctx context.Context) (NodePressureSnapshot, error) {
	a.mu.Lock()
	limit := a.maxInstancesLocked()
	a.mu.Unlock()
	// Hibernated instances retain their identity and admission reservation,
	// but no longer consume a resident VM slot.
	var resident int64
	err := a.journal.reader().QueryRowContext(ctx, `SELECT count(*) FROM bindings WHERE kind='instance'
		AND phase NOT IN ('removed','cancelled','hibernated','remote-hibernated')`).Scan(&resident)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return NodePressureSnapshot{}, ctxErr
	}
	s := NodePressureSnapshot{
		RemoteStoreAvailable:      a.checkpoints != nil,
		ForegroundCreatesInFlight: int(a.foregroundCreates.Load()),
	}
	var psi PSISnapshot
	s.PSI, psi = a.samplePSI()
	if err != nil {
		return s, err
	}
	capacity := a.resources.ObserveCapacity(ctx)
	// A failed PSI read may return the previous decision. Keep its I/O
	// gate for dwell, but don't use it to trigger pressure demotion.
	s.pressureInvalid = capacity.Stale || capacity.Availability != "available" || s.PSI.Supported && !psi.Supported
	s.RAMUtilization = utilization(capacity.MemoryPoolBytes-capacity.AvailableMemoryBytes, capacity.MemoryPoolBytes)
	s.ActiveVMSlotsUtilization = utilization(resident, int64(limit))
	if disk := capacity.Disk; disk != nil {
		s.LocalCacheUtilization = utilization(disk.CacheBudgetBytes-disk.CacheAvailableBytes, disk.CacheBudgetBytes)
	}
	return s, ctx.Err()
}

func (a *Agent) ListCandidates(ctx context.Context) ([]DemotionCandidate, error) {
	var candidates []DemotionCandidate
	err := a.visitResourceCandidates(ctx, false, func(i instanceDTO, phase string, activity sandboxActivity) {
		candidates = append(candidates, DemotionCandidate{
			SandboxID: i.ID, Tier: DemotionTier(phase), LastActiveAt: activity.lastActiveAt,
			RSSMiB: int64(i.MemoryMB), LocalDiskMiB: int64(i.DiskSizeMB), ForegroundTargeted: activity.inflight != 0,
		})
	})
	if err != nil || len(candidates) == 0 {
		return candidates, err
	}
	// Release the WAL reader before any cgroup, disk, or suspension reads.
	// Replacing a complete sweep bounds the cache by the live candidate set.
	now := time.Now()
	cache := a.demotionUsage.Load()
	var next *demotionUsageCache
	if cache == nil || !now.Before(cache.expires) {
		cache = nil
		next = &demotionUsageCache{expires: now.Add(2 * time.Second), byID: make(map[string]demotionUsage, len(candidates))}
	}
	for idx := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := &candidates[idx]
		if cache != nil {
			if u, ok := cache.byID[c.SandboxID]; ok && u.tier == c.Tier {
				c.RSSMiB, c.LocalDiskMiB = u.rss, u.disk
				continue
			}
		}
		a.measureSandboxCgroupUsage(ctx, c)
		if next != nil {
			next.byID[c.SandboxID] = demotionUsage{c.Tier, c.RSSMiB, c.LocalDiskMiB}
		}
	}
	if next != nil {
		a.demotionUsage.Store(next)
	}
	return candidates, nil
}

type demotionUsageCache struct {
	expires time.Time
	byID    map[string]demotionUsage
}

type demotionUsage struct {
	tier      DemotionTier
	rss, disk int64
}

func (a *Agent) measureSandboxCgroupUsage(ctx context.Context, c *DemotionCandidate) {
	home := a.cfg.Worker.Home
	var snapshotID string
	if c.Tier == DemotionTierHibernated {
		// A hibernated guest has no resident cgroup or live overlay.
		record, err := a.suspensionContext(ctx, c.SandboxID)
		if err != nil || record.SnapshotID == "" {
			return
		}
		snapshotID = record.SnapshotID
	} else if bytes, ok := a.resources.SandboxMemoryBytes(ctx, c.SandboxID, home); ok {
		c.RSSMiB = int64(bytes >> 20)
	}
	// Engines with native aliases resolve the sandbox ID before measuring.
	var bytes int64
	var measured bool
	if engine, ok := a.engine.(interface {
		SandboxLocalBytes(sid, snapshotID string) (int64, bool)
	}); ok {
		bytes, measured = engine.SandboxLocalBytes(c.SandboxID, snapshotID)
	} else {
		bytes, measured = worker.SandboxLocalBytes(home, c.SandboxID, snapshotID)
	}
	if measured {
		c.LocalDiskMiB = bytes >> 20
	}
}

func (a *Agent) TryBeginTransition(id string) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.active[id] {
		return nil, false
	}
	// The demoter holds its flight guard. Only suspensionCommand may take
	// a.active, atomically with rechecking the candidate's current phase.
	return func() {}, true
}

func (a *Agent) DemoteToTier2(ctx context.Context, id string) error {
	return a.demote(ctx, id, "hibernate")
}

func (a *Agent) DemoteToTier3(ctx context.Context, id string) error {
	return a.demote(ctx, id, "remoteHibernate")
}

func (a *Agent) demote(ctx context.Context, id, operation string) error {
	op, err := a.newID(false)
	if err != nil {
		return err
	}
	out := a.execute(ctx, command{Operation: operation, ID: id, Key: operation + ":" + id + ":" + op, demotion: true})
	err = remoteError(out)
	if m := a.redMetrics.Load(); err == nil && m != nil {
		m.AddTieredDemotions(1)
	}
	return err
}
