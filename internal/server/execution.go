package server

import (
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const observationTimeout = 2 * time.Second
const offlineCatalogProbeTimeout = 200 * time.Millisecond
const placementCandidates = 4
const maxCreateAttempts = 2

// executionRouter has no policy-store dependency. Its pinned owner directory
// is a locator, never an authorization or lifecycle cache.
type executionRouter struct {
	mu                  sync.RWMutex
	byID                map[string]*executionNode
	byTag               map[string]*executionNode
	onInstall           func(*executionNode)
	eligible            []*executionNode
	next                uint64
	lease               time.Duration
	selections          []selectionHint
	selectionIndex      map[uint64]int
	nextSelection       uint64
	placementProfile    string
	p2cDraw             func(int) int
	lastP2CTrace        time.Time
	nodeTaints          map[string][]NodeTaint
	nodeFailover        *NodeFailoverConfig
	templateCatchupWake chan struct{}
	templateSyncWake    chan struct{}
	burst               *BurstPressureTracker
	scoped              map[string]*scopedAdmission
	defaultTemplate     string
	defaultProfile      imagespec.Profile
	placementOwners     []*executionNode
	placementNext       int
	cluster             string
	closeOnce           sync.Once
	closeErr            error
	closeCh             chan struct{}
	closed              bool
}
type nodeRefreshFlight struct {
	done      chan struct{}
	admission bool
	info      nodeagent.NodeInfo
	recorded  bool
	err       error
}
type executionNode struct {
	config           core.NodeConfig
	info             nodeagent.NodeInfo
	service          nodeagent.Service
	routeCtx         context.Context
	revokeRoute      context.CancelFunc
	heartbeat        core.NodeHeartbeat
	conditions       []NodeCondition
	labelHardware    *core.NodeHardwareFingerprint
	hardwareLabels   map[string]string
	seen             time.Time
	draining         bool
	registered       bool
	registryFencedAt time.Time
	policyVersion    uint64
	maxSnapshots     int
	overrides        nodePolicyOverrides
	// Expected PG custody is authorization, never a substitute for observed Info.
	policyPoolIdentity       string
	policyNativeHomeIdentity string
	slot                     int
	applyingPolicy           bool
	policyUnknown            bool
	// A proven directory/publication conflict requires rejoin, not action replay.
	policyDirectoryInvalid bool
	capabilityObserved     bool
	outstanding            int
	asyncOutstanding       int
	waitingBaseline        int64
	outstandingDemand      selectionDemandTotals // sync, including count-only selections
	asyncOutstandingDemand selectionDemandTotals
	observationGeneration  uint64
	catalogGeneration      uint64 // last catalog validated by recordObservation
	refreshFlight          *nodeRefreshFlight
	catalogRefresh         chan struct{}
	templateMutation       chan struct{}
	templateCatchup        templateCatchupState
	placement              placementObservation
	placementOrdinal       int
	cooldownUntil          time.Time
}

type nodeObservationState struct {
	seen               time.Time
	capabilityObserved bool
	generation         uint64
	started            time.Time
}

func newExecutionRouter(lease time.Duration) *executionRouter {
	return &executionRouter{
		byID:    make(map[string]*executionNode),
		byTag:   make(map[string]*executionNode),
		lease:   lease,
		closeCh: make(chan struct{}),
	}
}
func (d *executionRouter) install(n *executionNode) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.byTag[n.info.RouteTag]; old != nil && old.info.Owner != n.info.Owner {
		return errors.New("execution route collision")
	}
	old := d.byID[n.config.ID]
	if old != nil && old.info.Owner != n.info.Owner {
		return errors.New("execution owner changed; restart with trusted policy")
	}
	if d.placementProfile == "capacity-v1" {
		if old != nil {
			n.placementOrdinal = old.placementOrdinal
			d.placementOwners[n.placementOrdinal] = n
		} else {
			n.placementOrdinal = len(d.placementOwners)
			d.placementOwners = append(d.placementOwners, n)
		}
	}
	if old := d.byTag[n.info.RouteTag]; old != n {
		if old != nil && old.revokeRoute != nil {
			old.revokeRoute()
		}
		n.routeCtx, n.revokeRoute = context.WithCancel(context.Background())
	}
	n.slot = -1
	n.catalogRefresh = make(chan struct{}, 1)
	n.templateMutation = make(chan struct{}, 1)
	d.byID[n.config.ID], d.byTag[n.info.RouteTag] = n, n
	if source, ok := n.service.(interface {
		SetPlacementHintObserver(func(*nodeagent.PlacementCapacityHint, time.Duration))
	}); ok {
		source.SetPlacementHintObserver(func(h *nodeagent.PlacementCapacityHint, rtt time.Duration) {
			d.acceptPlacementHint(n, h, rtt)
		})
	}
	// This envelope changes with policy application; it is not an original wire
	// reply. Keep versioned placement only in its separately validated authority.
	n.info.Placement = nil
	n.recordPortCapabilities(n.info, true)
	if n.capabilityObserved {
		n.projectHardware(n.heartbeat.Hardware)
		n.setInfoConditions(n.info.Conditions)
		n.info.Conditions = nil
	}
	d.queueManagedTemplates(n)
	d.updateEligible(n)
	if old != n && d.onInstall != nil {
		d.onInstall(n)
	}
	return nil
}

// Pure-router adapters have no PG custody scope. Production startup always
// installs both expected pins; partial or mismatched scope cannot authorize an
// observation, policy delivery or admission.
func (n *executionNode) policyCustodyMatches(info *nodeagent.NodeInfo) bool {
	if n.policyPoolIdentity == "" && n.policyNativeHomeIdentity == "" {
		return true
	}
	return n.policyPoolIdentity != "" && n.policyNativeHomeIdentity != "" &&
		info.PoolIdentity == n.policyPoolIdentity && info.NativeHomeIdentity == n.policyNativeHomeIdentity
}

// The caller holds the router lock.
func (n *executionNode) fenced(static *NodeFailoverConfig) bool {
	return !n.registryFencedAt.IsZero() || static.fencesIncarnation(n.config.ID, n.info.Owner.Incarnation)
}

func (n *executionNode) hasAnyTemplate() bool {
	if n.config.TemplateID != "" && len(n.info.TemplateCatalog) == 0 {
		return true
	}
	for _, t := range n.info.TemplateCatalog {
		if t.Ready {
			return true
		}
	}
	return false
}

// The caller holds the router lock. A legacy node may advertise its configured
// default without an explicit catalog.
func (n *executionNode) readyTemplatesChanged(ids []string) bool {
	if len(ids) > nodeagent.PlacementMaxCatalogEntries {
		return false // observe will reject this without a capability RPC.
	}
	if len(n.info.TemplateCatalog) == 0 {
		return len(ids) > 1 || len(ids) == 1 && ids[0] != n.config.TemplateID
	}
	// Detect evictions as well as additions, including removal of the last ID.
	for _, t := range n.info.TemplateCatalog {
		if !t.Ready {
			continue
		}
		if len(ids) == 0 || ids[0] != t.TemplateID {
			return true
		}
		ids = ids[1:]
	}
	return len(ids) != 0
}

func (n *executionNode) templateFor(templateID string) (nodeagent.TemplateInfo, bool) {
	if templateID == "" {
		return nodeagent.TemplateInfo{}, false
	}
	if len(n.heartbeat.ReadyTemplates) > 0 {
		if _, ok := slices.BinarySearch(n.heartbeat.ReadyTemplates, templateID); !ok {
			return nodeagent.TemplateInfo{}, false
		}
	}
	if len(n.info.TemplateCatalog) > 0 {
		i, ok := slices.BinarySearchFunc(n.info.TemplateCatalog, templateID, func(t nodeagent.TemplateInfo, id string) int {
			return strings.Compare(t.TemplateID, id)
		})
		if !ok || !n.info.TemplateCatalog[i].Ready {
			return nodeagent.TemplateInfo{}, false
		}
		return n.info.TemplateCatalog[i], true
	}
	if n.config.TemplateID != "" && templateID == n.config.TemplateID {
		return nodeagent.TemplateInfo{
			TemplateID: n.config.TemplateID,
			Profile:    imagespec.Profile{CPUCount: n.config.CPUCount, MemoryMB: n.config.MemoryMB, DiskSizeMB: n.config.DiskSizeMB},
			Ready:      true,
			Managed:    new(false),
		}, true
	}
	return nodeagent.TemplateInfo{}, false
}

func (n *executionNode) templates() []nodeagent.TemplateInfo {
	if len(n.info.TemplateCatalog) > 0 {
		out := make([]nodeagent.TemplateInfo, 0, len(n.info.TemplateCatalog))
		ids := n.heartbeat.ReadyTemplates
		for _, t := range n.info.TemplateCatalog {
			for len(ids) > 0 && ids[0] < t.TemplateID {
				ids = ids[1:]
			}
			if t.Ready && (len(n.heartbeat.ReadyTemplates) == 0 || len(ids) != 0 && ids[0] == t.TemplateID) {
				out = append(out, t)
			}
		}
		return out
	}
	if n.config.TemplateID != "" && (len(n.heartbeat.ReadyTemplates) == 0 || slices.Contains(n.heartbeat.ReadyTemplates, n.config.TemplateID)) {
		return []nodeagent.TemplateInfo{{
			TemplateID: n.config.TemplateID,
			Profile:    imagespec.Profile{CPUCount: n.config.CPUCount, MemoryMB: n.config.MemoryMB, DiskSizeMB: n.config.DiskSizeMB},
			Ready:      true,
			Managed:    new(false),
		}}
	}
	return nil
}

func (n *executionNode) readyTemplateIDs() []string {
	entries := n.templates()
	if len(entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.TemplateID)
	}
	return out
}

func (d *executionRouter) templateStatus(templateID string) (known bool, complete bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	complete = true
	for _, n := range d.byID {
		if !n.capabilityObserved {
			complete = false
		}
		if _, ok := n.templateFor(templateID); ok {
			known = true
		}
	}
	return known, complete
}

// Static reservations exist even when artifacts failed to load. Check
// ownership and whether absence is authoritative against the same observation.
func (d *executionRouter) staticTemplateStatus(templateID string) (exactStaticExists, catalogComplete bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	catalogComplete = true
	for _, n := range d.byID {
		catalogComplete = catalogComplete && n.capabilityObserved
		if !exactStaticExists {
			i, found := slices.BinarySearchFunc(n.info.TemplateCatalog, templateID, func(t nodeagent.TemplateInfo, id string) int {
				return strings.Compare(t.TemplateID, id)
			})
			if found && n.info.TemplateCatalog[i].Managed != nil {
				exactStaticExists = n.info.TemplateCatalog[i].IsStatic()
			} else {
				// Older nodes report only their configured default as static.
				exactStaticExists = templateID != "" && n.config.TemplateID == templateID
			}
		}
		if exactStaticExists && !catalogComplete {
			break
		}
	}
	return exactStaticExists, catalogComplete
}

func (d *executionRouter) nodeTemplate(n *executionNode, templateID string) (nodeagent.TemplateInfo, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if n == nil || d.byID[n.config.ID] != n {
		return nodeagent.TemplateInfo{}, false
	}
	return n.templateFor(templateID)
}

func (d *executionRouter) updateEligible(n *executionNode) {
	// Capacity is an advisory observation, not durable policy. Keep a fresh,
	// non-cordoned owner selectable after its last advertised slot was full.
	eligible := d.schedulingReady(n) && !n.seen.IsZero() && time.Since(n.seen) < d.lease && n.hasAnyTemplate()
	if eligible && n.slot < 0 {
		n.slot = len(d.eligible)
		d.eligible = append(d.eligible, n)
	}
	if !eligible && n.slot >= 0 {
		last := len(d.eligible) - 1
		d.eligible[n.slot] = d.eligible[last]
		d.eligible[n.slot].slot = n.slot
		d.eligible[last] = nil
		d.eligible = d.eligible[:last]
		n.slot = -1
	}
}

// Size DB-free admission from the current directory, including registry
// arrivals. Selection and the node remain authoritative for individual fits.
func (d *executionRouter) createLimit() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	limit := 0
	for _, n := range d.eligible {
		if n.config.MaxInstances >= maxSelectionHints-limit {
			return maxSelectionHints
		}
		limit += n.config.MaxInstances
	}
	return max(16, limit)
}

func (d *executionRouter) candidate(ctx context.Context) (*executionNode, error) {
	node, _, err := d.selectCandidate(ctx, "", false, nil, nil, nil, false)
	return node, err
}

func (d *executionRouter) candidateFor(ctx context.Context, templateID string) (*executionNode, error) {
	node, _, err := d.selectCandidate(ctx, templateID, false, nil, nil, nil, false)
	return node, err
}

// automaticCandidate acquires advisory work before the caller allocates identity.
// Excluded owners have already conclusively refused this ordinary create.
func (d *executionRouter) automaticCandidate(ctx context.Context, excluded []*executionNode) (*executionNode, func(), error) {
	return d.selectCandidate(ctx, "", true, excluded, nil, nil, false)
}

// The caller holds router.mu. A configuration hint or the absence of a
// negative signal is not evidence that a node supports the command.
func (n *executionNode) supportsPlaceholderSubstitutions() bool {
	return n.capabilityObserved && n.info.DynamicPlaceholderSubstitutions
}

func (d *executionRouter) selectCandidate(ctx context.Context, templateID string, tracked bool, excluded []*executionNode, labels labelScores, tolerations []Toleration, requiresPlaceholderSubstitutions bool) (*executionNode, func(), error) {
	d.mu.Lock()
	now := time.Now()
	if tracked {
		d.expireSelections(now)
	}
	var negative [placementCandidates]*executionNode
	count := 0
	var best, cooled *executionNode
	start := d.next
	if tracked || templateID != "" || len(d.nodeTaints) != 0 || requiresPlaceholderSubstitutions {
		// Refresh lease eligibility before scanning so swap-removals cannot
		// perturb the rotated pass over template-capable owners.
		for index := len(d.eligible) - 1; index >= 0; index-- {
			d.updateEligible(d.eligible[index])
		}
		matched := 0
		total := len(d.eligible)
		for offset := 0; offset < total && (matched < placementCandidates || labels != nil); offset++ {
			n := d.eligible[(start+uint64(offset))%uint64(total)]
			d.next = start + uint64(offset) + 1
			if requiresPlaceholderSubstitutions && !n.supportsPlaceholderSubstitutions() ||
				!labels.allows(n) || slices.Contains(excluded, n) || !d.allowsScheduling(n, tolerations) {
				continue
			}
			if templateID != "" {
				if _, ok := n.templateFor(templateID); !ok {
					continue
				}
			}
			if now.Before(n.cooldownUntil) {
				if cooled == nil || n.heartbeat.Accepting && !cooled.heartbeat.Accepting {
					cooled = n
				}
				continue
			}
			matched++
			if n.heartbeat.Accepting {
				if !tracked && d.softTaints(n, tolerations) == 0 {
					d.mu.Unlock()
					return n, nil, nil
				}
				if tracked && n.outstanding == 0 && labels == nil && d.burst == nil && d.scoped[n.config.ID] == nil && d.softTaints(n, tolerations) == 0 {
					complete, err := d.trackSelection(n)
					d.mu.Unlock()
					if err != nil {
						return nil, nil, err
					}
					return n, complete, nil
				}
				if d.betterSelection(n, best, labels, tolerations, now) {
					best = n
				}
				continue
			}
			if count < len(negative) {
				negative[count] = n
				count++
			}
		}
	} else {
		for attempt := 0; attempt < placementCandidates && len(d.eligible) > 0; attempt++ {
			n := d.eligible[d.next%uint64(len(d.eligible))]
			d.next++
			d.updateEligible(n)
			if n.slot < 0 || slices.Contains(excluded, n) || !d.allowsScheduling(n, tolerations) {
				continue
			}
			if n.heartbeat.Accepting {
				d.mu.Unlock()
				return n, nil, nil
			}
			duplicate := false
			for _, previous := range negative[:count] {
				duplicate = duplicate || previous == n
			}
			if !duplicate {
				negative[count] = n
				count++
			}
		}
	}
	if tracked {
		d.next = start + 1
	}
	if best == nil && cooled != nil {
		if cooled.heartbeat.Accepting {
			best = cooled
		} else if count == 0 {
			negative[0], count = cooled, 1
		}
	}
	if best != nil {
		if !tracked {
			d.mu.Unlock()
			return best, nil, nil
		}
		complete, err := d.trackSelection(best)
		d.mu.Unlock()
		if err != nil {
			return nil, nil, err
		}
		return best, complete, nil
	}
	d.mu.Unlock()
	return d.probeCandidates(ctx, templateID, negative[:count], tracked, excluded, labels, tolerations, requiresPlaceholderSubstitutions)
}

// A new owner means a new anonymous execution ID. Only an authoritative
// refusal before admission makes that safe, never a missing or late reply.
func (n *executionNode) isSpilloverRefusal(err error) bool {
	var e *nodeagent.Error
	if !nodeagent.NotAccepted(err) || !errors.As(err, &e) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if n.config.Address != "" && !e.AuthenticatedDisposition() {
		return false
	}
	switch e.Code {
	case "node_capacity", "node_draining", "policy_version_conflict", "template_unavailable", "template_manifest_mismatch", "closed":
		return true
	}
	return false
}

func (d *executionRouter) coolDown(n *executionNode, h *nodeagent.PlacementCapacityHint) {
	d.mu.Lock()
	defer d.mu.Unlock()
	until := time.Now().Add(250*time.Millisecond + rand.N(250*time.Millisecond))
	if until.After(n.cooldownUntil) {
		n.cooldownUntil = until
	}
	// A newer successful completion may have overtaken the refusal in transit.
	if h != nil && n.placement.info != nil && h.ResourceEpoch == n.placement.epoch && h.ResourceSequence < n.placement.sequence {
		n.clearCooldownOnCapacity()
	}
}

func (d *executionRouter) probeCandidates(ctx context.Context, templateID string, negative []*executionNode, tracked bool, excluded []*executionNode, labels labelScores, tolerations []Toleration, requiresPlaceholderSubstitutions bool) (*executionNode, func(), error) {
	if len(negative) == 0 {
		return nil, nil, errors.New("no accepting execution node")
	}
	// Only a wholly negative bounded sample needs an authority refresh. Probe
	// concurrently outside the directory lock: one slow owner cannot delay a
	// healthy answer or unrelated routing, and the whole sample has one budget.
	probeCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	type result struct {
		node *executionNode
		info nodeagent.NodeInfo
		err  error
	}
	results := make(chan result, len(negative))
	for _, n := range negative {
		go func(n *executionNode) {
			info, recorded, err := d.refreshNode(probeCtx, n, d.cluster, true)
			if err == nil && !recorded {
				err = errors.New("node observation does not admit work")
			}
			results <- result{node: n, info: info, err: err}
		}(n)
	}
	for range len(negative) {
		select {
		case observed := <-results:
			if observed.err == nil {
				if !tracked {
					d.mu.RLock()
					allowed := (!requiresPlaceholderSubstitutions || observed.node.supportsPlaceholderSubstitutions()) &&
						d.allowsScheduling(observed.node, tolerations)
					if allowed && templateID != "" {
						_, allowed = observed.node.templateFor(templateID)
					}
					d.mu.RUnlock()
					if !allowed {
						continue
					}
					return observed.node, nil, nil
				}
				d.mu.Lock()
				now := time.Now()
				d.expireSelections(now)
				// Only compare this bounded sample, including any owner whose
				// newer observation arrived while its original probe was held.
				// Selection and hint acquisition share this lock; a fast
				// response cannot bypass fresh, less-busy accepting work.
				var best *executionNode
				for _, n := range negative {
					d.updateEligible(n)
					if requiresPlaceholderSubstitutions && !n.supportsPlaceholderSubstitutions() ||
						n.slot < 0 || d.byID[n.config.ID] != n || !n.heartbeat.Accepting || slices.Contains(excluded, n) || !d.allowsScheduling(n, tolerations) {
						continue
					}
					if templateID != "" {
						if _, ok := n.templateFor(templateID); !ok {
							continue
						}
					}
					if d.betterSelection(n, best, labels, tolerations, now) {
						best = n
					}
				}
				if best == nil {
					d.mu.Unlock()
					continue
				}
				complete, err := d.trackSelection(best)
				d.mu.Unlock()
				if err != nil {
					return nil, nil, err
				}
				return best, complete, nil
			}
		case <-probeCtx.Done():
			return nil, nil, errors.New("no accepting execution node")
		}
	}
	return nil, nil, errors.New("no accepting execution node")
}

func observedHeartbeat(h core.NodeHeartbeat) core.NodeHeartbeat {
	h.ReadyTemplates = slices.Clone(h.ReadyTemplates)
	h.Hardware = nodeagent.SanitizeHardware(h.Hardware)
	return h
}

func (d *executionRouter) refreshAdmission(n *executionNode, info nodeagent.NodeInfo) bool {
	start, ok := d.beginObservation(n)
	if !ok {
		return false
	}
	return d.refreshAdmissionObserved(n, info, start)
}

func (d *executionRouter) refreshAdmissionObserved(n *executionNode, info nodeagent.NodeInfo, start nodeObservationState) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n.fenced(d.nodeFailover) || start.generation != n.observationGeneration || d.byID[n.config.ID] != n ||
		n.seen != start.seen || n.capabilityObserved != start.capabilityObserved {
		return false
	}
	d.updateEligible(n)
	if nodeagent.ValidatePlacementInfo(info) != nil || nodeagent.ValidateTemplateCatalog(info) != nil || n.slot < 0 ||
		info.Owner != n.info.Owner || info.RouteTag != n.info.RouteTag ||
		!n.policyCustodyMatches(&info) ||
		info.PoolIdentity == "" || (n.info.PoolIdentity != "" && info.PoolIdentity != n.info.PoolIdentity) ||
		info.NativeHomeIdentity == "" || (n.info.NativeHomeIdentity != "" && info.NativeHomeIdentity != n.info.NativeHomeIdentity) ||
		info.PortMin != n.config.PortMin || info.PortMax != n.config.PortMax ||
		(!info.DynamicHTTPPorts && !slices.Equal(info.HTTPPorts, n.info.HTTPPorts)) ||
		info.PolicyVersion != n.policyVersion || info.DurableMaxInstances() != n.config.MaxInstances || info.MaxSnapshots != n.maxSnapshots {
		n.placement.info = nil
		return false
	}
	if n.config.TemplateID == "" && len(info.TemplateCatalog) == 0 {
		return false
	}
	h := info.Heartbeat
	if h.ID != n.config.ID || h.Incarnation != n.info.Owner.Incarnation ||
		h.TemplateID != n.config.TemplateID || h.CPUCount != n.config.CPUCount ||
		h.MemoryMB != n.config.MemoryMB || h.DiskSizeMB != n.config.DiskSizeMB || h.ActiveInstances < 0 {
		return false
	}
	n.info.PoolIdentity = info.PoolIdentity
	n.info.NativeHomeIdentity = info.NativeHomeIdentity
	if info.TemplateCatalog != nil {
		n.info.TemplateCatalog = slices.Clone(info.TemplateCatalog)
		n.catalogGeneration = 0 // admission refreshes are not full owner observations
	}
	n.recordPortCapabilities(info, true)
	d.acceptPlacement(n, info, start, time.Now())
	n.info.Diagnostics = info.Diagnostics
	n.info.RemoteHibernate = info.RemoteHibernate
	n.info.SupportsRelocatableVolumes = info.SupportsRelocatableVolumes
	n.info.DynamicPlaceholderSubstitutions = info.DynamicPlaceholderSubstitutions
	now := time.Now()
	d.templateObserved(n, now)
	n.capabilityObserved = true
	n.heartbeat = observedHeartbeat(h)
	n.projectHardware(n.heartbeat.Hardware)
	n.setInfoConditions(info.Conditions)
	n.seen = now
	d.updateEligible(n)
	return n.slot >= 0 && h.Accepting
}

// recordObservation accepts only the currently installed, fully pinned owner.
// Its result permits pending policy application, not admission: an old policy
// response may identify that owner without renewing its admission evidence.
func (d *executionRouter) recordObservation(n *executionNode, info nodeagent.NodeInfo, cluster string, start nodeObservationState) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n.fenced(d.nodeFailover) || start.generation != n.observationGeneration {
		return false
	}
	if d.byID[n.config.ID] != n || info.Owner != n.info.Owner || info.RouteTag != n.info.RouteTag ||
		!n.policyCustodyMatches(&info) ||
		(n.info.PoolIdentity != "" && info.PoolIdentity != n.info.PoolIdentity) ||
		(n.capabilityObserved && !info.DynamicHTTPPorts && !slices.Equal(info.HTTPPorts, n.info.HTTPPorts)) ||
		(n.info.NativeHomeIdentity != "" && info.NativeHomeIdentity != n.info.NativeHomeIdentity) ||
		!d.acceptObservedProfile(n, info, cluster) {
		if d.byID[n.config.ID] == n {
			n.placement.info = nil
		}
		return false
	}
	// A registered owner unavailable at startup may establish missing pins, but
	// an observation never replaces an existing owner, pool or native home.
	n.info.PoolIdentity = info.PoolIdentity
	n.info.NativeHomeIdentity = info.NativeHomeIdentity
	if n.labelHardware == nil {
		n.projectHardware(nodeagent.SanitizeHardware(info.Heartbeat.Hardware))
	}
	n.recordPortCapabilities(info, !n.capabilityObserved || info.PolicyVersion == n.info.PolicyVersion)
	if info.TemplateCatalog != nil {
		n.catalogGeneration = start.generation
	}
	catalogChanged := info.TemplateCatalog != nil && !slices.EqualFunc(n.info.TemplateCatalog, info.TemplateCatalog, nodeagent.TemplateInfo.Equal)
	if catalogChanged {
		n.info.TemplateCatalog = slices.Clone(info.TemplateCatalog)
	}
	now := time.Now()
	d.acceptPlacement(n, info, start, now)
	d.templateObserved(n, now)
	if info.PolicyVersion == n.info.PolicyVersion && info.PolicyVersion == n.policyVersion &&
		info.DurableMaxInstances() == n.config.MaxInstances && info.MaxSnapshots == n.maxSnapshots {
		if n.seen == start.seen && n.capabilityObserved == start.capabilityObserved {
			n.heartbeat = observedHeartbeat(info.Heartbeat)
			n.projectHardware(n.heartbeat.Hardware)
			n.setInfoConditions(info.Conditions)
			n.seen = now
		} else if catalogChanged {
			// Preserve newer coarse admission evidence while replacing the ID
			// projection together with its validated catalog.
			n.heartbeat.ReadyTemplates = slices.Clone(info.Heartbeat.ReadyTemplates)
		}
	}
	n.info.Diagnostics = info.Diagnostics
	n.info.RemoteHibernate = info.RemoteHibernate
	n.info.SupportsRelocatableVolumes = info.SupportsRelocatableVolumes
	n.info.DynamicPlaceholderSubstitutions = info.DynamicPlaceholderSubstitutions
	n.capabilityObserved = true
	// Info cannot prove the Draining payload or resolve unknown policy. Only
	// policy application updates applied evidence; delayed Info cannot roll it
	// back, clear guards, or overwrite observations that
	// advanced after this request began, even within the same policy revision.
	d.updateEligible(n)
	return true
}

// Full Info owns the export and static capabilities. An older observation
// must not undo an acknowledged port policy or demotion source.
func (n *executionNode) recordPortCapabilities(info nodeagent.NodeInfo, currentPolicy bool) {
	n.info.SharedFSExports = maps.Clone(info.SharedFSExports)
	if currentPolicy {
		if !slices.Equal(n.info.HTTPPorts, info.HTTPPorts) {
			// A direct peer owns no host pool allocation for these ports.
			// Keep the resource sequence fence: a repeated sample or a stale
			// hint must not revive placement from the old declaration.
			n.info.HTTPPorts = slices.Clone(info.HTTPPorts)
			n.placement.info = nil
			n.placement.hint = nodeagent.PlacementCapacityHint{}
		}
		n.info.DynamicHTTPPorts = info.DynamicHTTPPorts
		n.info.TieredDemotionSource = info.TieredDemotionSource
		n.info.HTTPPortPolicy = nil
		if info.HTTPPortPolicy != nil {
			p := *info.HTTPPortPolicy
			p.Ports, p.Ranges = slices.Clone(p.Ports), slices.Clone(p.Ranges)
			n.info.HTTPPortPolicy = &p
		}
	}
}

func (d *executionRouter) resolve(id string) (*executionNode, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if tag, ok := core.ExecutionIDTag(id); ok {
		if n := d.byTag[tag]; n != nil {
			return n, nil
		}
	}
	return nil, nodeagent.ErrNotFound
}
func (d *executionRouter) nodes() []*executionNode {
	return d.snapshotNodes(false)
}

func (d *executionRouter) snapshotNodes(staticOnly bool) []*executionNode {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]*executionNode, 0, len(d.byID))
	for _, n := range d.byID {
		if !staticOnly || !n.registered {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].config.ID < out[j].config.ID })
	return out
}

// ValidatePlacementInfo checked the complete report. Like a pushed heartbeat,
// a newer Info replaces the previous report, including when all signals clear.
func (n *executionNode) setInfoConditions(reports []nodeagent.NodeConditionReport) {
	n.conditions = slices.Grow(n.conditions[:0], len(reports))
	for _, c := range reports {
		n.conditions = append(n.conditions, NodeCondition{
			Type: NodeConditionType(c.Type), Status: ConditionStatus(c.Status),
			Reason: c.Reason, Message: c.Message, LastTransitionTime: c.LastTransitionTime,
		})
	}
}

var errNodeFenced = errors.New("node incarnation fenced")

func (d *executionRouter) observe(h core.NodeHeartbeat, conditions ...NodeCondition) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.byID[h.ID]
	if d.nodeFailover.fencesIncarnation(h.ID, h.Incarnation) ||
		n != nil && h.Incarnation == n.info.Owner.Incarnation && !n.registryFencedAt.IsZero() {
		return errNodeFenced
	}
	if n == nil || !n.policyCustodyMatches(&n.info) || h.Incarnation != n.info.Owner.Incarnation || h.TemplateID != n.config.TemplateID || h.CPUCount != n.config.CPUCount || h.MemoryMB != n.config.MemoryMB || h.DiskSizeMB != n.config.DiskSizeMB || h.ActiveInstances < 0 {
		return errors.New("node identity or profile mismatch")
	}
	if len(h.ReadyTemplates) > nodeagent.PlacementMaxCatalogEntries {
		return errors.New("node heartbeat template catalog exceeds bound")
	}
	catalog := n.info.TemplateCatalog
	for index, id := range h.ReadyTemplates {
		if !core.ValidStaticTemplateID(id) || (index > 0 && h.ReadyTemplates[index-1] >= id) {
			return errors.New("node heartbeat template catalog invalid")
		}
		if len(n.info.TemplateCatalog) == 0 && id == n.config.TemplateID {
			continue
		}
		for len(catalog) > 0 && catalog[0].TemplateID < id {
			catalog = catalog[1:]
		}
		if len(catalog) == 0 || catalog[0].TemplateID != id || !catalog[0].Ready {
			return errors.New("node heartbeat advertises unknown template")
		}
	}
	now := time.Now()
	d.templateObserved(n, now)
	n.heartbeat = observedHeartbeat(h)
	n.projectHardware(n.heartbeat.Hardware)
	// Template degradation comes from the authenticated Info catalog; older
	// controllers reject new condition kinds on the unnegotiated push path.
	var templateCondition NodeCondition
	for _, condition := range n.conditions {
		if condition.Type == NodeConditionTemplateDegraded {
			templateCondition = condition
			break
		}
	}
	n.conditions = slices.Clone(conditions)
	if templateCondition.Type != "" && !slices.ContainsFunc(n.conditions, func(c NodeCondition) bool { return c.Type == NodeConditionTemplateDegraded }) {
		n.conditions = append(n.conditions, templateCondition)
	}
	n.seen = now
	d.updateEligible(n)
	return nil
}

// nodePolicyTarget pins the installed pointer, owner, custody and profile before
// releasing the directory lock for an RPC. Delayed ACKs cannot authorize a
// replacement, even if its desired revision happens to be the same.
type nodePolicyTarget struct {
	node       *executionNode
	owner      core.ExecutionOwner
	pool       string
	home       string
	config     core.NodeConfig
	service    nodeagent.Service
	policyPool string
	policyHome string
	pending    bool // Owns applyingPolicy; another concurrent RPC must not clear it.
}

func captureNodePolicyTarget(n *executionNode) nodePolicyTarget {
	return nodePolicyTarget{node: n, owner: n.info.Owner, pool: n.info.PoolIdentity, home: n.info.NativeHomeIdentity, config: n.config, service: n.service, policyPool: n.policyPoolIdentity, policyHome: n.policyNativeHomeIdentity}
}

// matches requires the caller to hold the directory lock.
func (target nodePolicyTarget) matches(d *executionRouter) bool {
	n := target.node
	return target.matchesOwner(d) && n.info.PoolIdentity == target.pool && n.info.NativeHomeIdentity == target.home &&
		n.policyPoolIdentity == target.policyPool && n.policyNativeHomeIdentity == target.policyHome
}

// matchesOwner permits retaining durable desired policy before observed custody
// is available. It does not authorize a node RPC or an applied projection.
func (target nodePolicyTarget) matchesOwner(d *executionRouter) bool {
	n := target.node
	return n != nil && d.byID[target.config.ID] == n && n.config == target.config && n.info.Owner == target.owner
}
func (d *executionRouter) pendingPolicy(id string) (nodePolicyTarget, nodeagent.NodePolicy, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.byID[id]
	if n == nil || n.fenced(d.nodeFailover) || !n.policyCustodyMatches(&n.info) || n.policyUnknown || n.applyingPolicy || n.info.PolicyVersion == n.policyVersion {
		return nodePolicyTarget{}, nodeagent.NodePolicy{}, false
	}
	n.applyingPolicy = true
	target := captureNodePolicyTarget(n)
	target.pending = true
	policy, err := n.overrides.applyTo(nodeagent.NodePolicy{
		Version: n.policyVersion, Draining: n.draining, MaxInstances: n.config.MaxInstances, MaxSnapshots: n.maxSnapshots,
	})
	if err != nil {
		n.applyingPolicy = false
		d.blockPolicyNode(n)
		return nodePolicyTarget{}, nodeagent.NodePolicy{}, false
	}
	return target, policy, true
}
func (d *executionRouter) finishPolicy(target nodePolicyTarget, p nodeagent.NodePolicy, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := target.node
	if target.pending && n != nil {
		n.applyingPolicy = false
	}
	if !target.matches(d) {
		return
	}
	if err != nil || n.fenced(d.nodeFailover) || !n.policyCustodyMatches(&n.info) || n.policyUnknown || n.policyVersion != p.Version || n.draining != p.Draining ||
		n.config.MaxInstances != p.MaxInstances || n.maxSnapshots != p.MaxSnapshots {
		return
	}
	n.recordAppliedPolicy(p)
	// Application never renews seen or invents a fresh capacity observation.
	d.updateEligible(n)
}

func (n *executionNode) recordAppliedPolicy(p nodeagent.NodePolicy) {
	n.info.PolicyVersion = p.Version
	n.info.MaxInstances, n.info.MaxSnapshots = p.MaxInstances, p.MaxSnapshots
	if p.HTTPPortPolicy != nil {
		n.info.HTTPPortPolicy = p.HTTPPortPolicy
	}
	if p.TieredDemotion != nil {
		n.info.TieredDemotionSource = nodeagent.TieredDemotionPersisted
	} else if p.ClearTieredDemotion {
		n.info.TieredDemotionSource = nodeagent.TieredDemotionFile
	}
}
func (d *executionRouter) close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		if d.burst != nil {
			d.burst.RetainNodes(nil)
		}
		ch := d.closeCh
		d.mu.Unlock()
		if ch != nil {
			close(ch)
		}
		for _, n := range d.nodes() {
			if n.revokeRoute != nil {
				n.revokeRoute()
			}
			if err := n.service.Close(); err != nil {
				d.closeErr = errors.Join(d.closeErr, err)
			}
		}
	})
	return d.closeErr
}

type catalogResult struct {
	Instances        []core.Instance
	UnreachableNodes []string
}

// catalogWithStatus has a single overall observation deadline and fixed worker count.
// As before the authority cutover, only fully observed owners contribute to
// this non-linearizable list. An unknown page never proves an object absent.
// Owners whose lease has expired receive a shorter probe budget so a dead or
// hung node still listed in controller.json cannot stall every list call for
// the full observation timeout.
func (d *executionRouter) catalogWithStatus(ctx context.Context, startsOnly, includeFailed bool) (catalogResult, error) {
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	type catalogTarget struct {
		node       *executionNode
		leaseFresh bool
	}
	now := time.Now()
	d.mu.RLock()
	targets := make([]catalogTarget, 0, len(d.byID))
	for _, n := range d.byID {
		targets = append(targets, catalogTarget{
			node:       n,
			leaseFresh: !n.seen.IsZero() && now.Sub(n.seen) < d.lease,
		})
	}
	d.mu.RUnlock()
	sort.Slice(targets, func(i, j int) bool { return targets[i].node.config.ID < targets[j].node.config.ID })
	jobs := make(chan catalogTarget)
	type result struct {
		id    string
		items []core.Instance
		err   error
	}
	results := make(chan result, len(targets))
	var workers sync.WaitGroup
	count := len(targets)
	if count > 8 {
		count = 8
	}
	for range count {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for target := range jobs {
				n := target.node
				var items []core.Instance
				cursor := ""
				var err error
				for {
					reqCtx := ctx
					var pageCancel context.CancelFunc
					if !target.leaseFresh && cursor == "" {
						// Bound only the initial liveness probe on lease-expired
						// nodes so dead nodes fail fast in 200ms while reachable
						// nodes with multiple pages still get the full budget.
						reqCtx, pageCancel = context.WithTimeout(ctx, offlineCatalogProbeTimeout)
					}
					var page nodeagent.InstancePage
					page, err = n.service.Instances(reqCtx, nodeagent.CatalogRequest{Cursor: cursor, Limit: 1000, Drain: startsOnly, IncludeFailed: includeFailed})
					if pageCancel != nil {
						pageCancel()
					}
					if err != nil {
						break
					}
					if startsOnly {
						// The read-only drain inventory includes unexpired and
						// unsettled starts without exposing provisional secrets.
						for i := range page.Items {
							item := &page.Items[i]
							switch item.State {
							case nodeagent.DrainAsyncStarting:
								items = append(items, core.Instance{ID: item.ID, State: "starting"})
							case "queued", "starting":
								items = append(items, core.Instance{ID: item.ID, State: item.State})
							}
						}
					} else {
						items = append(items, page.Items...)
					}
					// Complete describes this observation, not exhaustion while
					// a continuation cursor is present. Byte-bounded pages may
					// advertise continuation independently of row count.
					if page.NextCursor == "" {
						if !page.Complete {
							err = errors.New("incomplete node catalog")
						}
						break
					}
					if page.NextCursor <= cursor {
						err = errors.New("non-advancing node catalog")
						break
					}
					cursor = page.NextCursor
					if ctx.Err() != nil {
						err = ctx.Err()
						break
					}
				}
				results <- result{n.config.ID, items, err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, target := range targets {
			select {
			case jobs <- target:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { workers.Wait(); close(results) }()
	var out []core.Instance
	succeeded := make(map[string]bool, len(targets))
	completed := 0
collect:
	for completed < len(targets) {
		select {
		case r, ok := <-results:
			if !ok {
				break collect
			}
			completed++
			if r.err == nil {
				succeeded[r.id] = true
				out = append(out, r.items...)
			} else if startsOnly {
				return catalogResult{}, r.err
			}
		case <-ctx.Done():
			break collect
		}
	}
	if startsOnly && completed != len(targets) {
		return catalogResult{}, errors.New("incomplete startup inventory")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	res := catalogResult{Instances: out}
	// A deadline can stop dispatch before some targets even reach a worker.
	// Only fully collected owners count as reachable, including empty ones.
	for _, target := range targets {
		id := target.node.config.ID
		if !succeeded[id] && identifier.MatchString(id) {
			res.UnreachableNodes = append(res.UnreachableNodes, id)
		}
	}
	res.UnreachableNodes = slices.Compact(res.UnreachableNodes) // targets are sorted by ID
	return res, nil
}

// nodeCatalog fetches the bounded instance list from a single configured node.
// Used by controller-role internal maintenance tooling (e.g. inspecting which
// sandboxes are still blocking a node drain) without touching other nodes.
func (d *executionRouter) nodeCatalog(ctx context.Context, id string) ([]core.Instance, error) {
	d.mu.RLock()
	n := d.byID[id]
	d.mu.RUnlock()
	if n == nil {
		return nil, nodeagent.ErrNotFound
	}
	return n.instanceCatalog(ctx, nodeagent.CatalogRequest{Limit: 1000})
}

func (n *executionNode) instanceCatalog(ctx context.Context, req nodeagent.CatalogRequest) ([]core.Instance, error) {
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	var items []core.Instance
	for {
		page, err := n.service.Instances(ctx, req)
		if err != nil {
			return nil, err
		}
		items = append(items, page.Items...)
		if page.NextCursor == "" {
			if !page.Complete {
				return nil, errors.New("incomplete node catalog")
			}
			break
		}
		if page.NextCursor <= req.Cursor {
			return nil, errors.New("non-advancing node catalog")
		}
		req.Cursor = page.NextCursor
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if req.Drain {
		return items, nil
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	return items, nil
}

type readinessStatus struct {
	Ready         bool   `json:"ready"`
	Admitting     bool   `json:"admitting"`
	Reason        string `json:"reason,omitempty"`
	TotalNodes    int    `json:"totalNodes"`
	EligibleNodes int    `json:"eligibleNodes"`
}

// readiness inspects in-memory execution router state without touching PG or
// remote node RPCs so load-balancer readiness probes stay fast and non-blocking.
// Draining all nodes sets admitting=false while keeping ready=true so shared
// load balancers do not cut off existing sandbox traffic during a drain.
func (d *executionRouter) readiness() readinessStatus {
	d.mu.RLock()
	defer d.mu.RUnlock()
	now := time.Now()
	total := len(d.byID)
	fresh := 0
	eligible := 0
	superseded := total > 0
	for _, n := range d.byID {
		if !n.policyDirectoryInvalid {
			superseded = false
		}
		if !n.policyDirectoryInvalid && !n.seen.IsZero() && now.Sub(n.seen) < d.lease {
			fresh++
			if d.schedulingReady(n) && n.hasAnyTemplate() {
				eligible++
			}
		}
	}
	if superseded {
		return readinessStatus{Ready: false, Admitting: false, Reason: "configuration_superseded", TotalNodes: total, EligibleNodes: 0}
	}
	if fresh == 0 {
		return readinessStatus{Ready: false, Admitting: false, Reason: "no_eligible_nodes", TotalNodes: total, EligibleNodes: 0}
	}
	return readinessStatus{Ready: true, Admitting: eligible > 0, TotalNodes: total, EligibleNodes: eligible}
}
