package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/configjson"
	"github.com/cwj2001/cellglen/internal/core"
)

type failoverError string

func (e failoverError) Error() string { return string(e) }

const (
	ErrInvalidFailoverConfig failoverError = "invalid node failover configuration"
	ErrUnpinnedCheckpoint    failoverError = "checkpoint is not pinned"
	ErrCheckpointMissing     failoverError = "pinned checkpoint is missing"
	ErrAmbiguousRecoveryHead failoverError = "ambiguous pinned recovery heads for sandbox"
	ErrNonRelocatableStorage failoverError = "checkpoint storage is incomplete, node-local or has attached workspace volumes; automatic relocation refused"
	ErrNoHealthyTarget       failoverError = "no healthy relocation target"
	ErrRelocationLeaseHeld   failoverError = "relocation lease already held"

	relocationLeaseOperationTimeout = 5 * time.Second
)

// ObservedNodeHealth separates loss of reachability from positive fencing
// evidence. UnhealthySince never starts the fence grace period.
type ObservedNodeHealth struct {
	NodeID                     string
	Incarnation                string
	Healthy                    bool
	Fenced                     bool
	FencedAt                   time.Time
	UnhealthySince             time.Time
	Draining                   bool
	Templates                  []string
	SupportsTemplateSync       bool
	SupportsRelocatableVolumes bool
	Labels                     map[string]string
	AvailableSlots             int // Positive capacity is required; zero is not unlimited.
}

type FailoverSandbox struct {
	SandboxID             string
	SourceNodeID          string
	TemplateID            string
	RequiredLabels        map[string]string
	RequiredExpressions   []core.LabelRequirement
	PinnedCheckpointID    string
	PinnedManifestVersion int
	PinnedManifestSHA256  string
	// The S3 replacement pin may exist even if the receiver has not run.
	PendingReplacementID string
	// A durable PostgreSQL intent can precede creation of the S3 pin.
	PendingHandoffNodeID    string
	PendingHandoffSandboxID string
	WorkspaceVolumes        []checkpointstore.WorkspaceVolumeRef
	CheckpointPinned        bool
	Metadata                map[string]string
	recovery                *recoveryHead
}

// NodeHealthObserver returns immutable snapshots, one entry per node or
// sandbox. A listing is discovery, not authority to move a sandbox.
type NodeHealthObserver interface {
	ObserveNodes(ctx context.Context) ([]ObservedNodeHealth, error)
	ListNodeSandboxes(ctx context.Context, nodeID string) ([]FailoverSandbox, error)
}

type RelocationLease struct {
	SandboxID    string
	SourceNodeID string
	ControllerID string
	Token        string
	AcquiredAt   time.Time
	ExpiresAt    time.Time
}

// FailoverLeaseStore must serialize acquisition by sandbox, even for repeated
// calls by the same controller. Only the acquiring token may release a lease.
type FailoverLeaseStore interface {
	TryAcquireRelocationLease(ctx context.Context, sandboxID, sourceNodeID, controllerID string, ttl time.Duration) (RelocationLease, bool, error)
	ReleaseRelocationLease(ctx context.Context, lease RelocationLease) error
}

// HoldVerifier lets the built-in relocator recheck ownership at each effect.
type HoldVerifier interface {
	CheckLease(ctx context.Context, sandboxID, sourceNodeID, token string) (bool, error)
}

// InMemoryFailoverLeaseStore coordinates controllers sharing this instance in
// one process. Its zero value is ready for use. Set Now before first use.
type InMemoryFailoverLeaseStore struct {
	Now func() time.Time

	mu     sync.Mutex
	leases map[string]RelocationLease
}

func (s *InMemoryFailoverLeaseStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *InMemoryFailoverLeaseStore) CheckLease(ctx context.Context, sandboxID, sourceNodeID, token string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	l, ok := s.leases[sandboxID]
	return ok && l.SourceNodeID == sourceNodeID && l.Token == token && s.now().Before(l.ExpiresAt), nil
}

func (s *InMemoryFailoverLeaseStore) TryAcquireRelocationLease(ctx context.Context, sandboxID, sourceNodeID, controllerID string, ttl time.Duration) (RelocationLease, bool, error) {
	if sandboxID == "" || sourceNodeID == "" || controllerID == "" || ttl <= 0 {
		return RelocationLease{}, false, fmt.Errorf("%w: invalid relocation lease parameters", ErrInvalidFailoverConfig)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RelocationLease{}, false, err
	}
	now := s.now()
	if current, ok := s.leases[sandboxID]; ok && now.Before(current.ExpiresAt) {
		return RelocationLease{}, false, nil
	}
	lease := RelocationLease{
		SandboxID: sandboxID, SourceNodeID: sourceNodeID, ControllerID: controllerID,
		Token: rand.Text(), AcquiredAt: now, ExpiresAt: now.Add(ttl),
	}
	if s.leases == nil {
		s.leases = make(map[string]RelocationLease)
	}
	s.leases[sandboxID] = lease
	return lease, true, nil
}

func (s *InMemoryFailoverLeaseStore) ReleaseRelocationLease(ctx context.Context, lease RelocationLease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current, ok := s.leases[lease.SandboxID]
	if !ok {
		return nil
	}
	if current.Token != lease.Token || current.ControllerID != lease.ControllerID || current.SourceNodeID != lease.SourceNodeID {
		return ErrRelocationLeaseHeld
	}
	delete(s.leases, lease.SandboxID)
	return nil
}

type RelocationTargetSelector interface {
	SelectTarget(ctx context.Context, sandbox FailoverSandbox, candidates []ObservedNodeHealth) (ObservedNodeHealth, error)
}

func (sb FailoverSandbox) requiredSelector() LabelSelector {
	return LabelSelector{MatchLabels: sb.RequiredLabels, MatchExpressions: sb.RequiredExpressions}
}

// DefaultRelocationTargetSelector ranks compatible nodes by advertised free
// slots, then node ID. The receiver still enforces capacity at restore time.
type DefaultRelocationTargetSelector struct {
	canLazySync func(templateID string) bool
	avoidNodeID string
}

func (s DefaultRelocationTargetSelector) SelectTarget(ctx context.Context, sandbox FailoverSandbox, candidates []ObservedNodeHealth) (ObservedNodeHealth, error) {
	if err := ctx.Err(); err != nil {
		return ObservedNodeHealth{}, err
	}
	var warm, cold *ObservedNodeHealth
	selector := sandbox.requiredSelector()
	for i := range candidates {
		n := &candidates[i]
		if n.NodeID == "" || n.NodeID == sandbox.SourceNodeID || n.NodeID == s.avoidNodeID || !n.Healthy || n.Fenced || n.Draining || n.AvailableSlots <= 0 ||
			!selector.Matches(n.Labels) || len(sandbox.WorkspaceVolumes) != 0 && !n.SupportsRelocatableVolumes {
			continue
		}
		target := &warm
		if !slices.Contains(n.Templates, sandbox.TemplateID) {
			if !n.SupportsTemplateSync {
				continue
			}
			target = &cold
		}
		if best := *target; best == nil || n.AvailableSlots > best.AvailableSlots || (n.AvailableSlots == best.AvailableSlots && n.NodeID < best.NodeID) {
			*target = n
		}
	}
	if warm != nil {
		return *warm, nil
	}
	if cold != nil && s.canLazySync != nil && s.canLazySync(sandbox.TemplateID) {
		return *cold, nil
	}
	return ObservedNodeHealth{}, ErrNoHealthyTarget
}

type RelocationRestoreRequest struct {
	Sandbox      FailoverSandbox
	TargetNodeID string
	Lease        RelocationLease
}

type RelocationResult struct {
	SandboxID            string
	ReplacementSandboxID string
	SourceNodeID         string
	TargetNodeID         string
	CheckpointID         string
	ManifestSHA256       string
	PreservedIdentity    bool
	Metadata             map[string]string
}

type PinUpdate struct {
	SandboxID            string
	ReplacementSandboxID string
	CheckpointID         string
	ManifestSHA256       string
	OldNodeID            string
	NewNodeID            string
	LeaseToken           string
	workspaceHandoff     bool
	recovery             *recoveryHead
}

// CheckpointRelocator operates under a sandbox lease. Implementations must be
// safe for concurrent calls on different sandboxes.
type CheckpointRelocator interface {
	// Verify the checkpoint and the current source pin, including its digest.
	// A competing controller may have moved the pin and released its lease
	// since discovery. A cached listing alone cannot authorize a restore.
	VerifyPinnedCheckpoint(ctx context.Context, sandbox FailoverSandbox) error
	// Restore must honor the lease and be idempotent across uncertain results,
	// including a successful restore followed by a failed pin update.
	RestoreSandbox(ctx context.Context, req RelocationRestoreRequest) (RelocationResult, error)
	// Atomically compare the old pin and live lease token and transfer ownership.
	UpdateActivePin(ctx context.Context, update PinUpdate) error
}

type FailoverMetrics struct {
	NodesDetectedDead               atomic.Uint64
	PartitionSuppressions           atomic.Uint64
	RelocationsAttempted            atomic.Uint64
	RelocationsSucceeded            atomic.Uint64
	RelocationsFailed               atomic.Uint64
	RelocationsSkippedAlreadyLeased atomic.Uint64
}

type FailoverMetricsSnapshot struct {
	NodesDetectedDead               uint64
	PartitionSuppressions           uint64
	RelocationsAttempted            uint64
	RelocationsSucceeded            uint64
	RelocationsFailed               uint64
	RelocationsSkippedAlreadyLeased uint64
}

func (m *FailoverMetrics) Snapshot() FailoverMetricsSnapshot {
	return FailoverMetricsSnapshot{
		NodesDetectedDead:               m.NodesDetectedDead.Load(),
		PartitionSuppressions:           m.PartitionSuppressions.Load(),
		RelocationsAttempted:            m.RelocationsAttempted.Load(),
		RelocationsSucceeded:            m.RelocationsSucceeded.Load(),
		RelocationsFailed:               m.RelocationsFailed.Load(),
		RelocationsSkippedAlreadyLeased: m.RelocationsSkippedAlreadyLeased.Load(),
	}
}

func (m *FailoverMetrics) WritePrometheus(w io.Writer) error {
	s := m.Snapshot()
	for _, metric := range [...]struct {
		name, help string
		value      uint64
	}{
		{"nodes_detected_dead", "Fenced nodes that reached the failover grace period.", s.NodesDetectedDead},
		{"partition_suppressions", "Failover sweeps in which the partition breaker suppressed relocation.", s.PartitionSuppressions},
		{"relocations_attempted", "Sandbox relocations started under a lease.", s.RelocationsAttempted},
		{"relocations_succeeded", "Sandbox relocations with a committed active pin.", s.RelocationsSucceeded},
		{"relocations_failed", "Sandbox relocation failures including lease acquisition errors.", s.RelocationsFailed},
		{"relocations_skipped_already_leased", "Sandbox relocations skipped because a lease was held.", s.RelocationsSkippedAlreadyLeased},
	} {
		name := "cellglen_failover_" + metric.name + "_total"
		if _, err := fmt.Fprintf(w, "# HELP %[1]s %[2]s\n# TYPE %[1]s counter\n%[1]s %[3]d\n", name, metric.help, metric.value); err != nil {
			return err
		}
	}
	return nil
}

type NodeFailoverConfig struct {
	ControllerID             string        `json:"controllerId,omitempty"`
	DeadNodeGracePeriod      time.Duration `json:"deadNodeGracePeriod,omitempty"`
	LeaseTTL                 time.Duration `json:"leaseTTL,omitempty"`
	MaxConcurrentRelocations int           `json:"maxConcurrentRelocations,omitempty"`
	PollInterval             time.Duration `json:"pollInterval,omitempty"`
	RetryBaseBackoff         time.Duration `json:"retryBaseBackoff,omitempty"`
	RetryMaxBackoff          time.Duration `json:"retryMaxBackoff,omitempty"`
	NodeListTimeout          time.Duration `json:"nodeListTimeout,omitempty"`
	LeaseReleaseTimeout      time.Duration `json:"leaseReleaseTimeout,omitempty"`
	// Operator confirmation of out-of-band fencing, keyed by node ID.
	// A missed heartbeat or a drain alone is never evidence of fencing.
	FencedIncarnations map[string]string        `json:"fencedIncarnations,omitempty"`
	Now                func() time.Time         `json:"-"`
	Observer           NodeHealthObserver       `json:"-"`
	Leases             FailoverLeaseStore       `json:"-"`
	Selector           RelocationTargetSelector `json:"-"`
	Relocator          CheckpointRelocator      `json:"-"`
}

// UnmarshalJSON accepts duration strings as well as legacy nanosecond integers.
func (cfg *NodeFailoverConfig) UnmarshalJSON(data []byte) error {
	next := *cfg
	var fences map[string]string
	if err := configjson.DecodeFields(data, map[string]any{
		"controllerId":             &next.ControllerID,
		"deadNodeGracePeriod":      &next.DeadNodeGracePeriod,
		"leaseTTL":                 &next.LeaseTTL,
		"maxConcurrentRelocations": &next.MaxConcurrentRelocations,
		"pollInterval":             &next.PollInterval,
		"retryBaseBackoff":         &next.RetryBaseBackoff,
		"retryMaxBackoff":          &next.RetryMaxBackoff,
		"nodeListTimeout":          &next.NodeListTimeout,
		"leaseReleaseTimeout":      &next.LeaseReleaseTimeout,
		"fencedIncarnations":       &fences,
	}); err != nil {
		return err
	}
	if next.FencedIncarnations == nil {
		next.FencedIncarnations = fences
	} else {
		maps.Copy(next.FencedIncarnations, fences)
	}
	*cfg = next
	return nil
}

type relocationBackoff struct {
	digest      string
	delay       time.Duration
	nextRetryAt time.Time
	refused     bool // Permanent for this receipt, not a subsequent hibernation.
}

// A complete pin scan can isolate invalid or unavailable recovery heads.
type partialFailoverListingError struct{ error }

func (e partialFailoverListingError) Unwrap() error { return e.error }

type failoverFence struct {
	incarnation string
	since       time.Time
	detected    bool

	// Retry state belongs to this outage, not a future incarnation.
	mu      sync.Mutex
	retries map[string]relocationBackoff
}

type NodeFailoverController struct {
	cfg     NodeFailoverConfig
	metrics FailoverMetrics
	// Serialize observations and join all workers before accepting another
	// sweep, including when Run and a manual reconcile overlap.
	sweep                chan struct{}
	fences               map[string]*failoverFence
	nextPartitionWarning time.Time
	targetMu             sync.Mutex // Serialize selection and reservation, never restore RPCs.
}

func NewNodeFailoverController(cfg NodeFailoverConfig) (*NodeFailoverController, error) {
	switch {
	case strings.TrimSpace(cfg.ControllerID) == "":
		return nil, fmt.Errorf("%w: controller ID is required", ErrInvalidFailoverConfig)
	case cfg.Observer == nil || cfg.Leases == nil || cfg.Relocator == nil:
		return nil, fmt.Errorf("%w: observer, lease store and relocator are required", ErrInvalidFailoverConfig)
	case cfg.DeadNodeGracePeriod < 0 || cfg.LeaseTTL < 0 || cfg.MaxConcurrentRelocations < 0 || cfg.PollInterval < 0 ||
		cfg.RetryBaseBackoff < 0 || cfg.RetryMaxBackoff < 0 || cfg.NodeListTimeout < 0 || cfg.LeaseReleaseTimeout < 0:
		return nil, fmt.Errorf("%w: durations and concurrency cannot be negative", ErrInvalidFailoverConfig)
	}
	cfg.DeadNodeGracePeriod = cmp.Or(cfg.DeadNodeGracePeriod, 30*time.Second)
	cfg.LeaseTTL = cmp.Or(cfg.LeaseTTL, 2*time.Minute)
	cfg.MaxConcurrentRelocations = cmp.Or(cfg.MaxConcurrentRelocations, 4)
	cfg.PollInterval = cmp.Or(cfg.PollInterval, 5*time.Second)
	cfg.RetryBaseBackoff = cmp.Or(cfg.RetryBaseBackoff, time.Second)
	cfg.RetryMaxBackoff = cmp.Or(cfg.RetryMaxBackoff, time.Minute)
	cfg.NodeListTimeout = cmp.Or(cfg.NodeListTimeout, 30*time.Second)
	cfg.LeaseReleaseTimeout = cmp.Or(cfg.LeaseReleaseTimeout, relocationLeaseOperationTimeout)
	if cfg.RetryBaseBackoff > cfg.RetryMaxBackoff {
		return nil, fmt.Errorf("%w: retry base exceeds maximum backoff", ErrInvalidFailoverConfig)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Selector == nil {
		cfg.Selector = DefaultRelocationTargetSelector{}
	}
	return &NodeFailoverController{
		cfg: cfg, sweep: make(chan struct{}, 1), fences: make(map[string]*failoverFence),
	}, nil
}

func (c *NodeFailoverController) Metrics() *FailoverMetrics { return &c.metrics }

func (c *NodeFailoverController) confirmedFence(n *ObservedNodeHealth, now time.Time) *failoverFence {
	if n.Healthy || !n.Fenced {
		delete(c.fences, n.NodeID)
		return nil
	}
	f := c.fences[n.NodeID]
	if f == nil || f.incarnation != n.Incarnation {
		f = &failoverFence{incarnation: n.Incarnation, since: now}
		c.fences[n.NodeID] = f
	}
	if !n.FencedAt.IsZero() {
		f.since = n.FencedAt
	}
	if now.Sub(f.since) < c.cfg.DeadNodeGracePeriod {
		return nil
	}
	if !f.detected {
		f.detected = true
		c.metrics.NodesDetectedDead.Add(1)
	}
	return f
}

// ReconcileOnce processes independent sandboxes even when one listing or
// relocation fails. The concurrency limit is shared by all failed nodes.
func (c *NodeFailoverController) ReconcileOnce(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.sweep <- struct{}{}:
		defer func() { <-c.sweep }()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	nodes, err := c.cfg.Observer.ObserveNodes(ctx)
	if err != nil {
		return fmt.Errorf("observe execution nodes: %w", err)
	}
	dead := 0
	for i := range nodes {
		// A registry fence counts immediately, even while a live lease or
		// unknown policy prevents authorizing relocation.
		if !nodes[i].Healthy || nodes[i].Fenced || !nodes[i].FencedAt.IsZero() {
			dead++
		}
	}
	partition := len(nodes) >= 3 && dead*100 >= len(nodes)*55
	now := c.cfg.Now()
	if partition {
		c.metrics.PartitionSuppressions.Add(1)
		if !now.Before(c.nextPartitionWarning) {
			c.nextPartitionWarning = now.Add(30 * time.Second)
			slog.WarnContext(ctx, "node failover suppressed by partition breaker", "deadNodes", dead, "totalNodes", len(nodes))
		}
	}
	var targets []ObservedNodeHealth
	var workers sync.WaitGroup
	var mu sync.Mutex
	var failures []error
	report := func(err error) {
		mu.Lock()
		failures = append(failures, err)
		mu.Unlock()
	}
	slots := make(chan struct{}, c.cfg.MaxConcurrentRelocations)
nodesLoop:
	for i := range nodes {
		n := &nodes[i]
		if ctx.Err() != nil {
			break
		}
		fence := c.confirmedFence(n, now)
		if fence == nil || partition {
			continue
		}
		listCtx, cancel := context.WithTimeout(ctx, c.cfg.NodeListTimeout)
		sandboxes, err := c.cfg.Observer.ListNodeSandboxes(listCtx, n.NodeID)
		if ctxErr := listCtx.Err(); ctxErr != nil {
			err = errors.Join(err, ctxErr)
		}
		cancel()
		if err != nil {
			report(fmt.Errorf("list sandboxes on %s: %w", n.NodeID, err))
			// A timed-out scan may have missed a newer recovery head even
			// if it returned candidates or classified the error as partial.
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				continue
			}
			// Independent sandboxes from a completed scan can still be
			// recovered when discovery isolated a failed history.
			if _, partial := errors.AsType[partialFailoverListingError](err); !partial && !errors.Is(err, ErrAmbiguousRecoveryHead) {
				continue
			}
		}
		if targets == nil && len(sandboxes) != 0 {
			targets = slices.Clone(nodes)
		}
		for _, sb := range sandboxes {
			if sb.SourceNodeID != n.NodeID || sb.SourceNodeID == "" || sb.SandboxID == "" {
				report(fmt.Errorf("invalid sandbox %q or unfenced source %q in listing for %q", sb.SandboxID, sb.SourceNodeID, n.NodeID))
				continue
			}
			select {
			case <-ctx.Done():
				break nodesLoop
			case slots <- struct{}{}:
			}
			workers.Go(func() {
				defer func() { <-slots }()
				if err := c.relocate(ctx, targets, fence, sb); err != nil {
					report(fmt.Errorf("relocate sandbox %s from %s: %w", sb.SandboxID, sb.SourceNodeID, err))
				}
			})
		}
	}
	workers.Wait()
	if err := ctx.Err(); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func (c *NodeFailoverController) relocate(ctx context.Context, nodes []ObservedNodeHealth, fence *failoverFence, sb FailoverSandbox) (err error) {
	fence.mu.Lock()
	retry := fence.retries[sb.SandboxID]
	fence.mu.Unlock()
	if retry.digest != sb.PinnedManifestSHA256 {
		retry = relocationBackoff{digest: sb.PinnedManifestSHA256}
	}
	started := c.cfg.Now()
	if retry.refused || started.Before(retry.nextRetryAt) || ctx.Err() != nil {
		return nil
	}
	acquireCtx, cancel := context.WithTimeout(ctx, relocationLeaseOperationTimeout)
	lease, acquired, err := c.cfg.Leases.TryAcquireRelocationLease(acquireCtx, sb.SandboxID, sb.SourceNodeID, c.cfg.ControllerID, c.cfg.LeaseTTL)
	acquireErr := acquireCtx.Err()
	cancel()
	if acquired {
		// A late acquisition still owns the token, but may not restore.
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.LeaseReleaseTimeout)
			defer cancel()
			if releaseErr := c.cfg.Leases.ReleaseRelocationLease(cleanup, lease); releaseErr != nil {
				// A cleanup failure cannot undo a committed pin transfer.
				err = errors.Join(err, fmt.Errorf("release relocation lease: %w", releaseErr))
			}
		}()
	}
	if acquireErr != nil {
		err = errors.Join(err, acquireErr)
	} else if errors.Is(err, ErrRelocationLeaseHeld) || (err == nil && !acquired) {
		c.metrics.RelocationsSkippedAlreadyLeased.Add(1)
		return nil
	}
	if err == nil {
		c.metrics.RelocationsAttempted.Add(1)
		err = c.restore(ctx, nodes, sb, lease, started)
	}
	if err == nil {
		fence.mu.Lock()
		delete(fence.retries, sb.SandboxID)
		fence.mu.Unlock()
		c.metrics.RelocationsSucceeded.Add(1)
		return nil
	}
	c.metrics.RelocationsFailed.Add(1)
	if errors.Is(err, ErrNonRelocatableStorage) || errors.Is(err, ErrVolumeHandoffDrift) {
		retry.refused = true
	} else {
		// Saturate before multiplying so even a large configured cap cannot wrap.
		switch {
		case retry.delay == 0:
			retry.delay = c.cfg.RetryBaseBackoff
		case retry.delay > c.cfg.RetryMaxBackoff/2:
			retry.delay = c.cfg.RetryMaxBackoff
		default:
			retry.delay *= 2
		}
		retry.nextRetryAt = c.cfg.Now().Add(retry.delay)
	}
	fence.mu.Lock()
	if fence.retries == nil {
		fence.retries = make(map[string]relocationBackoff)
	}
	fence.retries[sb.SandboxID] = retry
	fence.mu.Unlock()
	return err
}

func pendingHandoffTarget(sb FailoverSandbox, nodes []ObservedNodeHealth) (ObservedNodeHealth, error) {
	for _, n := range nodes {
		if n.NodeID == sb.PendingHandoffNodeID && n.NodeID != sb.SourceNodeID && n.Healthy && !n.Fenced && n.SupportsRelocatableVolumes &&
			sb.requiredSelector().Matches(n.Labels) && (sb.recovery == nil || sb.recovery.handoffIncarnation == "" || sb.recovery.handoffIncarnation == n.Incarnation) {
			return n, nil
		}
	}
	return ObservedNodeHealth{}, ErrNoHealthyTarget
}

// Debit the sweep's private snapshot until the next observation. Even an
// unacknowledged restore may already have consumed its receiver's last slot.
func (c *NodeFailoverController) reserveTarget(ctx context.Context, sb FailoverSandbox, nodes []ObservedNodeHealth) (ObservedNodeHealth, error) {
	c.targetMu.Lock()
	defer c.targetMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ObservedNodeHealth{}, err
	}
	var target ObservedNodeHealth
	var err error
	if sb.PendingHandoffNodeID != "" {
		target, err = pendingHandoffTarget(sb, nodes)
	} else {
		target, err = c.cfg.Selector.SelectTarget(ctx, sb, nodes)
	}
	if err != nil {
		return ObservedNodeHealth{}, err
	}
	for i := range nodes {
		n := &nodes[i]
		if n.NodeID != target.NodeID || n.NodeID == "" || n.NodeID == sb.SourceNodeID {
			continue
		}
		if len(sb.WorkspaceVolumes) != 0 && !n.SupportsRelocatableVolumes {
			return ObservedNodeHealth{}, ErrNoHealthyTarget
		}
		if n.AvailableSlots > 0 {
			n.AvailableSlots--
		} else if sb.PendingHandoffNodeID == "" && (len(sb.WorkspaceVolumes) != 0 || sb.PendingReplacementID == "") {
			return ObservedNodeHealth{}, ErrNoHealthyTarget
		}
		return target, nil
	}
	return ObservedNodeHealth{}, ErrNoHealthyTarget
}

func (c *NodeFailoverController) restore(ctx context.Context, nodes []ObservedNodeHealth, sb FailoverSandbox, lease RelocationLease, started time.Time) error {
	if !sb.CheckpointPinned || strings.TrimSpace(sb.PinnedCheckpointID) == "" || strings.TrimSpace(sb.PinnedManifestSHA256) == "" {
		return ErrUnpinnedCheckpoint
	}
	if lease.Token == "" {
		return errors.New("relocation lease has no token")
	}
	if strings.TrimSpace(sb.Metadata["volumes"]) != "" || sb.recovery != nil && sb.recovery.unsafeStorage {
		return ErrNonRelocatableStorage
	}
	remaining := c.cfg.LeaseTTL
	if !lease.ExpiresAt.IsZero() {
		// Compare durations, not a database timestamp against the pod's clock.
		// Count the acquisition round trip against the lease conservatively.
		if !lease.AcquiredAt.IsZero() {
			remaining = min(remaining, lease.ExpiresAt.Sub(lease.AcquiredAt)) - c.cfg.Now().Sub(started)
		} else {
			remaining = min(remaining, lease.ExpiresAt.Sub(c.cfg.Now()))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.cfg.Relocator.VerifyPinnedCheckpoint(ctx, sb); err != nil {
		return fmt.Errorf("verify pinned checkpoint: %w", err)
	}
	target, err := c.reserveTarget(ctx, sb, nodes)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	result, err := c.cfg.Relocator.RestoreSandbox(ctx, RelocationRestoreRequest{Sandbox: sb, TargetNodeID: target.NodeID, Lease: lease})
	if err != nil {
		return fmt.Errorf("restore checkpoint: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Never substitute a different receipt or receiver for the verified one.
	if (result.SandboxID != "" && result.SandboxID != sb.SandboxID) ||
		(result.SourceNodeID != "" && result.SourceNodeID != sb.SourceNodeID) ||
		(result.TargetNodeID != "" && result.TargetNodeID != target.NodeID) ||
		(result.CheckpointID != "" && result.CheckpointID != sb.PinnedCheckpointID) ||
		(result.ManifestSHA256 != "" && result.ManifestSHA256 != sb.PinnedManifestSHA256) ||
		(result.PreservedIdentity && result.ReplacementSandboxID != "" && result.ReplacementSandboxID != sb.SandboxID) {
		return errors.New("restore result conflicts with pinned relocation")
	}
	return c.cfg.Relocator.UpdateActivePin(ctx, PinUpdate{
		SandboxID: sb.SandboxID, ReplacementSandboxID: cmp.Or(result.ReplacementSandboxID, sb.SandboxID),
		CheckpointID: sb.PinnedCheckpointID, ManifestSHA256: sb.PinnedManifestSHA256,
		OldNodeID: sb.SourceNodeID, NewNodeID: target.NodeID, LeaseToken: lease.Token, recovery: sb.recovery,
		workspaceHandoff: len(sb.WorkspaceVolumes) != 0,
	})
}

// Run reconciles immediately and then on each tick. Individual failures are
// retried on later sweeps; cancellation joins in-flight work and lease cleanup.
func (c *NodeFailoverController) Run(ctx context.Context) error {
	tick := time.NewTicker(c.cfg.PollInterval)
	defer tick.Stop()
	for {
		if err := c.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("execution node failover reconciliation failed", "controllerID", c.cfg.ControllerID, "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
