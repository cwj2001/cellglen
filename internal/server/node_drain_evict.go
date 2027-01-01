package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type drainError string

func (e drainError) Error() string { return string(e) }

const (
	ErrClusterDisruptionBudgetExceeded drainError = "cluster disruption budget exceeded"
	ErrInvalidDrainConfig              drainError = "invalid node drain configuration"
	ErrNodeNotDraining                 drainError = "node is not cordoned or draining"
	ErrDrainSandboxGone                drainError = "sandbox already removed"
)

// CheckMaxUnavailable applies both configured limits and always reserves one
// healthy node. With neither limit configured, the disruption budget is zero.
func CheckMaxUnavailable(totalNodes, alreadyDraining, newlyDraining int, maxUnavailablePct int, maxUnavailableCount int) error {
	if totalNodes < 0 || alreadyDraining < 0 || newlyDraining < 0 || alreadyDraining > totalNodes ||
		maxUnavailablePct < 0 || maxUnavailablePct > 100 || maxUnavailableCount < 0 {
		return fmt.Errorf("%w: nodes=%d draining=%d new=%d percent=%d count=%d", ErrInvalidDrainConfig,
			totalNodes, alreadyDraining, newlyDraining, maxUnavailablePct, maxUnavailableCount)
	}
	// Compare before adding so even a request near MaxInt cannot wrap.
	if totalNodes == 0 || newlyDraining >= totalNodes-alreadyDraining {
		return fmt.Errorf("%w: at least one healthy node must remain", ErrClusterDisruptionBudgetExceeded)
	}
	totalUnavailable := int64(alreadyDraining) + int64(newlyDraining)
	allowed := maxUnavailableCount
	if maxUnavailablePct > 0 {
		// Split off whole hundreds to floor the percentage without overflowing int64.
		nodes, pct := int64(totalNodes), int64(maxUnavailablePct)
		pctAllowed := int(nodes/100*pct + nodes%100*pct/100)
		if allowed == 0 || pctAllowed < allowed {
			allowed = pctAllowed
		}
	}
	if totalUnavailable > int64(allowed) {
		return fmt.Errorf("%w: %d unavailable, limit %d", ErrClusterDisruptionBudgetExceeded, totalUnavailable, allowed)
	}
	return nil
}

const (
	DefaultDrainMaxConcurrent = 4
	DefaultDrainGracePeriod   = 30 * time.Second
)

type DrainAction string

const (
	DrainActionHibernateRemote DrainAction = "hibernate_remote"
	DrainActionTerminate       DrainAction = "terminate"
	DrainActionSkip            DrainAction = "skip"
)

type DrainSandbox struct {
	SandboxID string
	State     string
	Pausable  bool
	Skip      bool
}

type DrainEvictionReport struct {
	Hibernated int
	Terminated int
	Skipped    int
	Failed     int
	Remaining  int // Live sandboxes, including excluded, failed and queued work.
}

type DrainProgressEvent struct {
	NodeID    string
	SandboxID string
	Action    DrainAction
	Err       error
	Duration  time.Duration
	Report    DrainEvictionReport
}

// DrainBackend implementations must support concurrent calls for different
// sandboxes and honor the per-sandbox context.
type DrainBackend interface {
	HibernateRemote(ctx context.Context, nodeID, sandboxID string) error
	Terminate(ctx context.Context, nodeID, sandboxID string) error
}

type NodeAgentDrainBackend struct {
	ResolveNode    func(nodeID string) (nodeagent.Service, core.ExecutionOwner, error)
	NewOperationID func(nodeID, sandboxID string) string
}

func (b NodeAgentDrainBackend) resolve(ctx context.Context, nodeID string) (nodeagent.Service, core.ExecutionOwner, error) {
	if nodeagent.RequiredDrainPolicyVersion(ctx) == 0 {
		return nil, core.ExecutionOwner{}, ErrNodeNotDraining
	}
	if b.ResolveNode == nil {
		return nil, core.ExecutionOwner{}, fmt.Errorf("%w: node resolver is required", ErrInvalidDrainConfig)
	}
	return b.ResolveNode(nodeID)
}

func (b NodeAgentDrainBackend) HibernateRemote(ctx context.Context, nodeID, sandboxID string) error {
	svc, owner, err := b.resolve(ctx, nodeID)
	if err != nil {
		return err
	}
	susp, ok := svc.(nodeagent.SuspensionService)
	if !ok {
		return nodeagent.ErrConflict
	}
	var opID string
	if b.NewOperationID != nil {
		opID = b.NewOperationID(nodeID, sandboxID)
	} else {
		opID = "drain-" + strings.ToLower(rand.Text())
	}
	inst, err := susp.Suspend(ctx, sandboxID, "remote", opID)
	if errors.Is(err, nodeagent.ErrNotFound) {
		return ErrDrainSandboxGone
	}
	if err != nil {
		return err
	}
	if !completedSuspension(inst, sandboxID, "remote-hibernated", owner) {
		return fmt.Errorf("%w: remote suspension did not confirm the expected sandbox, state and owner", nodeagent.ErrConflict)
	}
	return nil
}

func (b NodeAgentDrainBackend) Terminate(ctx context.Context, nodeID, sandboxID string) error {
	svc, _, err := b.resolve(ctx, nodeID)
	if err != nil {
		return err
	}
	err = svc.Remove(nodeagent.WithInternalRemove(ctx), sandboxID)
	if errors.Is(err, nodeagent.ErrNotFound) {
		return ErrDrainSandboxGone
	}
	return err
}

type NodeDrainEvictorConfig struct {
	Backend         DrainBackend
	MaxConcurrent   int
	GracePeriod     time.Duration
	SkipNonPausable bool
	IsNodeDraining  func(ctx context.Context, nodeID string) (bool, error)
	OnProgress      func(DrainProgressEvent)
}

type NodeDrainEvictor struct {
	cfg NodeDrainEvictorConfig
}

func NewNodeDrainEvictor(cfg NodeDrainEvictorConfig) (*NodeDrainEvictor, error) {
	if cfg.Backend == nil {
		return nil, fmt.Errorf("%w: backend is required", ErrInvalidDrainConfig)
	}
	if cfg.GracePeriod < 0 {
		return nil, fmt.Errorf("%w: grace period cannot be negative", ErrInvalidDrainConfig)
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultDrainMaxConcurrent
	}
	cfg.GracePeriod = cmp.Or(cfg.GracePeriod, DefaultDrainGracePeriod)
	return &NodeDrainEvictor{cfg: cfg}, nil
}

// Plan the first observation of each ID before publishing any progress. A
// local hibernation still occupies the node; only remote hibernation frees it.
func (e *NodeDrainEvictor) plan(sandboxes []DrainSandbox) (map[string]DrainAction, int) {
	pending := make(map[string]DrainAction, len(sandboxes))
	var live int
	for _, sb := range sandboxes {
		id := sb.SandboxID
		if _, seen := pending[id]; seen || strings.TrimSpace(id) == "" {
			continue
		}
		switch sb.State {
		case "remote-hibernated", "terminated", "stopped", "deleted":
			pending[id] = DrainActionSkip
			continue
		}
		live++
		switch {
		case sb.Skip || (!sb.Pausable && e.cfg.SkipNonPausable):
			pending[id] = DrainActionSkip
		case sb.Pausable:
			pending[id] = DrainActionHibernateRemote
		default:
			pending[id] = DrainActionTerminate
		}
	}
	return pending, live
}

func (e *NodeDrainEvictor) Evict(ctx context.Context, nodeID string, sandboxes []DrainSandbox) (DrainEvictionReport, error) {
	return e.EvictWithProgress(ctx, nodeID, sandboxes, nil)
}

// EvictWithProgress serializes both callbacks in completion order for this
// drain. Only a confirmed eviction or disappearance reduces Remaining.
func (e *NodeDrainEvictor) EvictWithProgress(ctx context.Context, nodeID string, sandboxes []DrainSandbox, onProgress func(DrainProgressEvent)) (DrainEvictionReport, error) {
	if strings.TrimSpace(nodeID) == "" {
		return DrainEvictionReport{}, fmt.Errorf("%w: node ID is required", ErrInvalidDrainConfig)
	}
	pending, live := e.plan(sandboxes)
	report := DrainEvictionReport{Remaining: live}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if e.cfg.IsNodeDraining != nil {
		draining, err := e.cfg.IsNodeDraining(ctx, nodeID)
		if err != nil {
			return report, fmt.Errorf("check drain status of %s: %w", nodeID, err)
		}
		if !draining {
			return report, fmt.Errorf("%w: %s", ErrNodeNotDraining, nodeID)
		}
	}

	var mu sync.Mutex
	var failures []error
	record := func(id string, action DrainAction, err error, duration time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case errors.Is(err, ErrDrainSandboxGone), errors.Is(err, nodeagent.ErrNotFound):
			action, err = DrainActionSkip, nil
			report.Skipped++
			report.Remaining--
		case err != nil:
			report.Failed++
			failures = append(failures, fmt.Errorf("drain sandbox %q on %s: %w", id, nodeID, err))
		case action == DrainActionSkip:
			report.Skipped++
		case action == DrainActionHibernateRemote:
			report.Hibernated++
			report.Remaining--
		case action == DrainActionTerminate:
			report.Terminated++
			report.Remaining--
		}
		event := DrainProgressEvent{NodeID: nodeID, SandboxID: id, Action: action, Err: err, Duration: duration, Report: report}
		if e.cfg.OnProgress != nil {
			e.cfg.OnProgress(event)
		}
		if onProgress != nil {
			onProgress(event)
		}
	}

	var workers sync.WaitGroup
	var revoked atomic.Bool
	slots := make(chan struct{}, e.cfg.MaxConcurrent)
loop:
	for _, sb := range sandboxes {
		if ctx.Err() != nil || revoked.Load() {
			break
		}
		id := sb.SandboxID
		action, ok := pending[id]
		if !ok {
			if strings.TrimSpace(id) == "" {
				record(id, DrainActionSkip, fmt.Errorf("%w: sandbox ID is required", ErrInvalidDrainConfig), 0)
			}
			continue
		}
		delete(pending, id)
		if action == DrainActionSkip {
			record(id, action, nil, 0)
			continue
		}
		select {
		case <-ctx.Done():
			break loop
		case slots <- struct{}{}:
		}
		workers.Go(func() {
			defer func() { <-slots }()
			// Cancellation or revocation and a free slot can coincide.
			if ctx.Err() != nil || revoked.Load() {
				return
			}
			stepCtx, cancel := context.WithTimeout(ctx, e.cfg.GracePeriod)
			defer cancel()
			start := time.Now()
			var err error
			if action == DrainActionHibernateRemote {
				err = e.cfg.Backend.HibernateRemote(stepCtx, nodeID, id)
			} else {
				err = e.cfg.Backend.Terminate(stepCtx, nodeID, id)
			}
			if cause := ctx.Err(); cause != nil && errors.Is(err, cause) {
				return // Parent cancellation aborts the drain, not a sandbox failure.
			}
			var refusal *nodeagent.Error
			if errors.Is(err, ErrNodeNotDraining) || errors.As(err, &refusal) && refusal.Code == "policy_version_conflict" {
				revoked.Store(true)
			}
			record(id, action, err, time.Since(start))
		})
	}
	workers.Wait()
	if err := ctx.Err(); err != nil && !slices.ContainsFunc(failures, func(failure error) bool { return errors.Is(failure, err) }) {
		failures = append(failures, err)
	}
	return report, errors.Join(failures...)
}
