package nodeagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"sort"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	PlacementVersion            = 1
	PlacementMaxCatalogEntries  = worker.MaxTemplates
	PlacementMaxStorageBindings = 64
	PlacementMaxHTTPPorts       = 16
	PlacementMaxInfoBytes       = 4 << 20
	MaxHeartbeatBytes           = 512 << 10
)

type PlacementInfo struct {
	Version          int                  `json:"version"`
	ResourceEpoch    string               `json:"resourceEpoch,omitempty"`
	ResourceSequence uint64               `json:"resourceSequence,omitempty"`
	Capacity         *PlacementCapacity   `json:"capacity"`
	CreateGate       *PlacementCreateGate `json:"createGate"`
	Catalog          *PlacementCatalog    `json:"catalog,omitempty"`
	Storage          *PlacementStorage    `json:"storage"`
}

// PlacementCapacityHint updates only the fast-changing part of a validated
// Info observation. It cannot establish custody, policy, or a resource epoch.
type PlacementCapacityHint struct {
	ResourceEpoch        string `json:"resourceEpoch"`
	ResourceSequence     uint64 `json:"resourceSequence"`
	PolicyVersion        uint64 `json:"policyVersion"`
	CreateGateOpen       bool   `json:"createGateOpen"`
	AvailableSlots       int    `json:"availableSlots"`
	CapacityCPUMilli     *int64 `json:"capacityCPUMilli,omitempty"` // nil for legacy hints; zero is a valid ceiling.
	AvailableCPUMilli    int64  `json:"availableCPUMilli"`
	AvailableMemoryBytes int64  `json:"availableMemoryBytes"`
	ActiveStartupClaims  int64  `json:"activeStartupClaims"`
	Waiting              int64  `json:"waiting"`
}

type placementHints struct {
	observer atomic.Pointer[func(*PlacementCapacityHint, time.Duration)]
}

// SetPlacementHintObserver receives local or owner-authenticated command
// feedback synchronously. The observer must not modify the hint.
func (p *placementHints) SetPlacementHintObserver(f func(*PlacementCapacityHint, time.Duration)) {
	p.observer.Store(&f)
}

func (p *placementHints) reportHint(h *PlacementCapacityHint, started time.Time) {
	if f := p.observer.Load(); f != nil && *f != nil && h != nil {
		(*f)(h, time.Since(started))
	}
}

// Each gate publication has a new pointer. It must span the capacity
// observation's sequence allocation, not just the start of the read.
func (a *Agent) observePlacement(ctx context.Context) (*placementSnapshot, worker.PlacementCapacityObservation) {
	for {
		s := a.infoEnvelope.current.Load()
		if s == nil || s.closed {
			return s, worker.PlacementCapacityObservation{}
		}
		obs := a.resources.ObservePlacementCapacity(ctx)
		if obs.ResourceSequence == 0 {
			return s, obs
		}
		if s == a.infoEnvelope.current.Load() {
			s.queue.project(&obs)
			return s, obs
		}
	}
}

// Pending is a subset of committed in the placement protocol. The worker's
// observation is an owned copy; never change its physical reservation ledger.
func (q queuedResources) project(obs *worker.PlacementCapacityObservation) {
	if q.queued == 0 && q.startingMemoryBytes == 0 {
		return
	}
	c := &obs.Capacity
	c.Waiting += q.queued - min(q.slotWaiters, c.Waiting)
	c.AvailableCPUMilli = remainingNonNegative(c.AvailableCPUMilli, q.queuedCPUMilli-q.slottedCPU)
	charge := func(available, pending, committed *int64, demand int64) {
		*available = remainingNonNegative(*available, demand)
		*pending += min(demand, math.MaxInt64-*pending)
		*committed += min(demand, math.MaxInt64-*committed)
	}
	// Only agent-scheduled starts can overlap worker pending charges. The
	// background fill remains fully charged to the projected budgets.
	memory := c.PendingMemoryBytes - obs.StandbyFillPendingMemoryBytes
	charge(&c.AvailableMemoryBytes, &c.PendingMemoryBytes, &c.CommittedMemoryBytes,
		q.queuedMemoryBytes+remainingNonNegative(q.startingMemoryBytes, memory))
	if d := c.Disk; d != nil {
		bytes := d.PendingBytes - obs.StandbyFillPendingDiskBytes
		inodes := d.PendingInodes - obs.StandbyFillPendingDiskInodes
		charge(&d.AvailableBytes, &d.PendingBytes, &d.CommittedBytes,
			q.queuedDiskBytes+remainingNonNegative(q.startingDiskBytes, bytes))
		charge(&d.AvailableInodes, &d.PendingInodes, &d.CommittedInodes,
			q.queuedInodes+remainingNonNegative(q.startingInodes, inodes))
	}
}

func (a *Agent) placementHint() *PlacementCapacityHint {
	s, obs := a.observePlacement(context.Background())
	if obs.ResourceSequence == 0 || s.info.Placement == nil {
		return nil
	}
	cpuCapacity := obs.StartupCPUCapacityMilli
	return &PlacementCapacityHint{
		ResourceEpoch: obs.ResourceEpoch, ResourceSequence: obs.ResourceSequence,
		PolicyVersion: s.info.PolicyVersion, CreateGateOpen: s.slots > 0, AvailableSlots: s.slots,
		CapacityCPUMilli:  &cpuCapacity,
		AvailableCPUMilli: obs.Capacity.AvailableCPUMilli, AvailableMemoryBytes: obs.Capacity.AvailableMemoryBytes,
		ActiveStartupClaims: obs.ActiveStartupClaims, Waiting: int64(obs.Capacity.Waiting),
	}
}

type PlacementCapacity struct {
	Availability string                   `json:"availability"`
	ReasonCode   string                   `json:"reasonCode,omitempty"`
	Values       *PlacementCapacityValues `json:"values,omitempty"`
}
type PlacementCapacityValues struct {
	SampleAgeMillis          *int64                 `json:"sampleAgeMillis"`
	SourceMaxAgeMillis       *int64                 `json:"sourceMaxAgeMillis"`
	CapacityCPUMilli         *int64                 `json:"capacityCPUMilli"` // Effective startup ceiling, not physical CPU capacity.
	AvailableCPUMilli        *int64                 `json:"availableCPUMilli"`
	ClaimedCPUMilli          *int64                 `json:"claimedCPUMilli"`
	StartupCPUMilliPerVCPU   int64                  `json:"startupCPUMilliPerVCPU"`
	StartupMemoryPercent     int                    `json:"startupMemoryPercent"`
	StartupOverflowMode      string                 `json:"startupOverflowMode"`
	StartupOverflowMaxQueued *int                   `json:"startupOverflowMaxQueued"`
	MemoryPolicy             string                 `json:"memoryPolicy"`
	MemoryPoolBytes          *int64                 `json:"memoryPoolBytes"`
	CommittedMemoryBytes     *int64                 `json:"committedMemoryBytes"`
	PendingMemoryBytes       *int64                 `json:"pendingMemoryBytes"`
	AvailableMemoryBytes     *int64                 `json:"availableMemoryBytes"`
	ActiveStartupClaims      *int64                 `json:"activeStartupClaims"`
	Waiting                  *int64                 `json:"waiting"`
	Disk                     *PlacementDiskCapacity `json:"disk,omitempty"`
}

// PlacementDiskCapacity carries node-authoritative disk byte, host inode and
// cache budget headroom when disk/inode quota is enrolled on the node.
type PlacementDiskCapacity struct {
	PoolBytes            *int64 `json:"poolBytes"`
	CommittedBytes       *int64 `json:"committedBytes"`
	PendingBytes         *int64 `json:"pendingBytes"`
	AvailableBytes       *int64 `json:"availableBytes"`
	InodePool            *int64 `json:"inodePool"`
	CommittedInodes      *int64 `json:"committedInodes"`
	PendingInodes        *int64 `json:"pendingInodes"`
	AvailableInodes      *int64 `json:"availableInodes"`
	MaxSandboxDiskBytes  *int64 `json:"maxSandboxDiskBytes"`
	MaxSandboxInodes     *int64 `json:"maxSandboxInodes"`
	PerSandboxHostInodes *int64 `json:"perSandboxHostInodes"`
	CacheBudgetBytes     *int64 `json:"cacheBudgetBytes"`
	CacheCommittedBytes  *int64 `json:"cacheCommittedBytes"`
	CacheAvailableBytes  *int64 `json:"cacheAvailableBytes"`
	CacheBudgetInodes    *int64 `json:"cacheBudgetInodes"`
	CacheCommittedInodes *int64 `json:"cacheCommittedInodes"`
	CacheAvailableInodes *int64 `json:"cacheAvailableInodes"`
}
type PlacementCreateGate struct {
	State          string  `json:"state"`
	ReasonCode     string  `json:"reasonCode,omitempty"`
	AvailableSlots *int    `json:"availableSlots,omitempty"`
	PolicyVersion  *uint64 `json:"policyVersion,omitempty"`
}
type PlacementCatalog struct {
	Availability string `json:"availability"`
	Epoch        string `json:"epoch,omitempty"`
	Revision     uint64 `json:"revision,omitempty"`
	Complete     bool   `json:"complete"`
}
type PlacementStorage struct {
	None     bool     `json:"none"`
	Bindings []string `json:"bindings"`
	Complete bool     `json:"complete"`
}

func placementHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func newPlacementEpoch() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("system random unavailable")
	}
	return hex.EncodeToString(b[:])
}
func placementReason(s string) bool {
	switch s {
	case "resource_missing", "request_cancelled", "resource_unavailable", "resource_stale", "memory_limit_shrank", "disk_limit_shrank", "ledger_unavailable", "resource_closed":
		return true
	}
	return false
}

func remainingNonNegative(pool, committed int64) int64 {
	if committed >= pool {
		return 0
	}
	return pool - committed
}

func validCatalogTemplateID(t TemplateInfo) bool {
	if t.Managed != nil && *t.Managed {
		return templatebuild.ValidTemplateID(t.TemplateID)
	}
	return core.ValidStaticTemplateID(t.TemplateID)
}

// ValidateTemplateCatalog validates a node's advertised template catalog and
// ready template set independently of capacity placement.
func ValidateTemplateCatalog(info NodeInfo) error {
	invalid := errors.New("invalid node template catalog")
	if len(info.TemplateCatalog) > PlacementMaxCatalogEntries || len(info.Heartbeat.ReadyTemplates) > PlacementMaxCatalogEntries ||
		info.Heartbeat.TemplateID != "" && !core.ValidStaticTemplateID(info.Heartbeat.TemplateID) {
		return invalid
	}
	defaultFound := false
	for n, t := range info.TemplateCatalog {
		if !validCatalogTemplateID(t) || n > 0 && info.TemplateCatalog[n-1].TemplateID >= t.TemplateID || t.Profile.CPUCount < 1 || t.Profile.CPUCount > 255 || t.Profile.MemoryMB < 1 || int64(t.Profile.MemoryMB) > (1<<43)-1 || t.Profile.DiskSizeMB < 1 {
			return invalid
		}
		if t.LoadError != "" {
			if t.LoadError != TemplateArtifactsInvalid || t.Ready || !t.IsStatic() || t.ManifestSHA256 != "" {
				return invalid
			}
		} else if t.ManifestSHA256 == "" && (t.TemplateID != info.Heartbeat.TemplateID || info.Heartbeat.TemplateID == "") || t.ManifestSHA256 != "" && !validCheckpointDigest(t.ManifestSHA256) {
			return invalid
		}
		if info.Heartbeat.TemplateID != "" && t.TemplateID == info.Heartbeat.TemplateID {
			if t.Profile.CPUCount != info.Heartbeat.CPUCount || t.Profile.MemoryMB != info.Heartbeat.MemoryMB || t.Profile.DiskSizeMB != info.Heartbeat.DiskSizeMB {
				return invalid
			}
			defaultFound = true
		}
	}
	if info.Heartbeat.TemplateID != "" && len(info.TemplateCatalog) > 0 && !defaultFound {
		return invalid
	}
	// Both lists are strictly ordered. A heartbeat may advertise a subset.
	catalog := info.TemplateCatalog
	for n, id := range info.Heartbeat.ReadyTemplates {
		if n > 0 && info.Heartbeat.ReadyTemplates[n-1] >= id {
			return invalid
		}
		if info.TemplateCatalog == nil && id != "" && id == info.Heartbeat.TemplateID {
			continue
		}
		for len(catalog) > 0 && catalog[0].TemplateID < id {
			catalog = catalog[1:]
		}
		if len(catalog) == 0 || catalog[0].TemplateID != id || !catalog[0].Ready {
			return invalid
		}
	}
	return nil
}

// AllowsSharedDirs checks the complete set on one node. A legacy or disabled
// node advertises no names; a missing entry must not look like a writable one.
func (info *NodeInfo) AllowsSharedDirs(mounts []firecracker.SharedDirMountSpec) bool {
	return allowsSharedDirs(info.SharedFSExports, mounts)
}

func allowsSharedDirs(exports map[string]bool, mounts []firecracker.SharedDirMountSpec) bool {
	for _, mount := range mounts {
		if ro, ok := exports[mount.Name]; !ok || ro && !mount.ReadOnly {
			return false
		}
	}
	return true
}

// ValidatePlacementInfo validates the typed projection, not its freshness at a
// particular controller. Legacy peers remain identifiable by a nil projection.
func ValidatePlacementInfo(info NodeInfo) error {
	if !validNodeConditions(info.Conditions) {
		return errors.New("invalid node conditions")
	}
	if !validEgressAdmissionReason(info.AdmissionReasonCode) || info.AdmissionReasonCode != "" && info.Heartbeat.Accepting {
		return errors.New("invalid private admission reason")
	}
	for name := range info.SharedFSExports {
		if !firecracker.ValidSharedDirName(name) {
			return errors.New("invalid advertised shared directory")
		}
	}
	if info.HTTPPortPolicy != nil && (!info.DynamicHTTPPorts || info.HTTPPortPolicy.Validate() != nil) {
		return errors.New("invalid advertised HTTP port policy")
	}
	switch info.TieredDemotionSource {
	case "", TieredDemotionPersisted, TieredDemotionFile: // Older peers omit the source.
	default:
		return errors.New("invalid tiered demotion source")
	}
	p := info.Placement
	if p == nil {
		return nil
	}
	invalid := errors.New("invalid capacity placement projection")
	if p.Version != PlacementVersion || p.Capacity == nil || p.CreateGate == nil || p.Storage == nil || !info.portsFitPlacement() || info.MaxInstances < 1 || info.MaxSnapshots < 1 {
		return invalid
	}
	for n, port := range info.HTTPPorts {
		if port < 1 || port > 65535 || port == core.EnvdPort || n > 0 && info.HTTPPorts[n-1] >= port {
			return invalid
		}
	}
	c := p.Capacity
	switch c.Availability {
	case "available":
		if !placementHex(p.ResourceEpoch, 32) || p.ResourceSequence == 0 || c.ReasonCode != "" || c.Values == nil {
			return invalid
		}
		v := c.Values
		if v.StartupCPUMilliPerVCPU < 1 || v.StartupCPUMilliPerVCPU > 1000 {
			return invalid
		}
		if v.StartupMemoryPercent < 1 || v.StartupMemoryPercent > 100 || v.MemoryPolicy == string(worker.Guaranteed) && v.StartupMemoryPercent != 100 {
			return invalid
		}
		if v.StartupOverflowMode != "queue" && v.StartupOverflowMode != "reject" || v.StartupOverflowMaxQueued == nil || *v.StartupOverflowMaxQueued < 0 || *v.StartupOverflowMaxQueued > 10000 || v.StartupOverflowMode == "queue" && *v.StartupOverflowMaxQueued == 0 {
			return invalid
		}
		for _, n := range []*int64{v.SampleAgeMillis, v.SourceMaxAgeMillis, v.CapacityCPUMilli, v.AvailableCPUMilli, v.ClaimedCPUMilli, v.MemoryPoolBytes, v.CommittedMemoryBytes, v.PendingMemoryBytes, v.AvailableMemoryBytes, v.ActiveStartupClaims, v.Waiting} {
			if n == nil || *n < 0 {
				return invalid
			}
		}
		if *v.SourceMaxAgeMillis <= 0 || *v.SourceMaxAgeMillis > 24*60*60*1000 || *v.SampleAgeMillis > *v.SourceMaxAgeMillis || *v.MemoryPoolBytes <= 0 || v.MemoryPolicy != string(worker.Guaranteed) && v.MemoryPolicy != string(worker.MeasuredHeadroom) {
			return invalid
		}
		if *v.AvailableCPUMilli > max(int64(0), *v.CapacityCPUMilli-*v.ClaimedCPUMilli) || *v.PendingMemoryBytes > *v.CommittedMemoryBytes || *v.AvailableMemoryBytes > remainingNonNegative(*v.MemoryPoolBytes, *v.CommittedMemoryBytes) || (*v.ActiveStartupClaims == 0) != (*v.ClaimedCPUMilli == 0) || *v.ActiveStartupClaims > *v.ClaimedCPUMilli {
			return invalid
		}
		if d := v.Disk; d != nil {
			for _, n := range []*int64{
				d.PoolBytes, d.CommittedBytes, d.PendingBytes, d.AvailableBytes,
				d.InodePool, d.CommittedInodes, d.PendingInodes, d.AvailableInodes,
				d.MaxSandboxDiskBytes, d.MaxSandboxInodes, d.PerSandboxHostInodes,
				d.CacheBudgetBytes, d.CacheCommittedBytes, d.CacheAvailableBytes,
				d.CacheBudgetInodes, d.CacheCommittedInodes, d.CacheAvailableInodes,
			} {
				if n == nil || *n < 0 {
					return invalid
				}
			}
			if *d.PoolBytes <= 0 || *d.InodePool <= 0 || *d.MaxSandboxDiskBytes <= 0 || *d.MaxSandboxDiskBytes > *d.PoolBytes ||
				*d.MaxSandboxInodes <= 0 || *d.PerSandboxHostInodes < worker.MinSandboxHostInodes || *d.PerSandboxHostInodes > *d.InodePool ||
				*d.CacheBudgetBytes <= 0 || *d.CacheBudgetInodes <= 0 {
				return invalid
			}
			if *d.PendingBytes > *d.CommittedBytes || *d.AvailableBytes > remainingNonNegative(*d.PoolBytes, *d.CommittedBytes) ||
				*d.PendingInodes > *d.CommittedInodes || *d.AvailableInodes > remainingNonNegative(*d.InodePool, *d.CommittedInodes) ||
				*d.CacheAvailableBytes > remainingNonNegative(*d.CacheBudgetBytes, *d.CacheCommittedBytes) ||
				*d.CacheAvailableInodes > remainingNonNegative(*d.CacheBudgetInodes, *d.CacheCommittedInodes) {
				return invalid
			}
		}
	case "unavailable":
		if c.Values != nil || p.ResourceEpoch != "" || p.ResourceSequence != 0 || !placementReason(c.ReasonCode) {
			return invalid
		}
	default:
		return invalid
	}
	g := p.CreateGate
	if g.ReasonCode != info.AdmissionReasonCode || g.ReasonCode != "" && g.State != "closed" {
		return invalid
	}
	switch g.State {
	case "unknown":
		if g.AvailableSlots != nil || g.PolicyVersion != nil {
			return invalid
		}
	case "open", "closed":
		if g.AvailableSlots == nil || g.PolicyVersion == nil || *g.PolicyVersion != info.PolicyVersion || *g.AvailableSlots < 0 || *g.AvailableSlots > info.MaxInstances || info.PortMin < 1 || info.PortMax > 65535 || info.PortMax < info.PortMin {
			return invalid
		}
		if (g.State == "open") != (*g.AvailableSlots > 0) {
			return invalid
		}
	default:
		return invalid
	}
	if len(p.Storage.Bindings) > PlacementMaxStorageBindings || p.Storage.Bindings == nil {
		return invalid
	}
	for n, id := range p.Storage.Bindings {
		if !identifier.MatchString(id) || n > 0 && p.Storage.Bindings[n-1] >= id {
			return invalid
		}
	}
	if (info.TemplateCatalog == nil) != (p.Catalog == nil) {
		return invalid
	}
	if cat := p.Catalog; cat != nil {
		switch cat.Availability {
		case "available":
			if !placementHex(cat.Epoch, 32) || cat.Revision == 0 {
				return invalid
			}
		case "unavailable":
			if cat.Epoch != "" || cat.Revision != 0 || cat.Complete || len(info.TemplateCatalog) != 0 {
				return invalid
			}
		default:
			return invalid
		}
	}
	if ValidateTemplateCatalog(info) != nil {
		return invalid
	}
	return nil
}

// placementSnapshot couples the immutable policy envelope to its derived slot
// count. All writers hold a.mu; Info never needs the journal or lifetime guard.
// These observations remain advisory: execute rechecks current admission state.
type placementSnapshot struct {
	queue           queuedResources
	info            *NodeInfo
	templates       *agentTemplateCatalog
	slots           int
	activeInstances int
	closed          bool
	admissionReason string
}
type placementEnvelope struct {
	current atomic.Pointer[placementSnapshot]
}

// effectiveAdmissionFenceLocked gives cluster authority precedence over the
// independent egress policy, which can be refreshed without reopening a node.
func (a *Agent) effectiveAdmissionFenceLocked() string {
	if a.selfFenced.Load() {
		return AdmissionFenceNodeFenced
	}
	if a.bootFencePending {
		return AdmissionFenceBootVerify
	}
	return a.egressAdmissionFence
}

func (a *Agent) placementSlotsLocked() int {
	if a.policy.Draining || a.effectiveAdmissionFenceLocked() != "" {
		return 0
	}
	slots := a.maxInstancesLocked() - a.instanceCount
	if a.directPeer == nil {
		slots = min(slots, len(a.freePorts)/(len(a.cfg.HTTPPorts)+1))
	}
	return max(0, slots)
}

// publishPlacementGateLocked derives the observation from existing admission
// accounting, never from a second set of reservations.
func (a *Agent) publishPlacementGateLocked() {
	previous := a.infoEnvelope.current.Load()
	if previous == nil {
		return // Initialization publishes the complete envelope after recovery.
	}
	slots := a.placementSlotsLocked()
	reason := a.effectiveAdmissionFenceLocked()
	if slots != previous.slots || a.instanceCount != previous.activeInstances || a.closed != previous.closed || reason != previous.admissionReason || a.starts.queuedResources != previous.queue {
		a.infoEnvelope.current.Store(&placementSnapshot{info: previous.info, templates: previous.templates, slots: slots, activeInstances: a.instanceCount, closed: a.closed, admissionReason: reason, queue: a.starts.queuedResources})
	}
}

func (info *NodeInfo) portsFitPlacement() bool {
	return len(info.HTTPPorts) <= PlacementMaxHTTPPorts || info.DynamicHTTPPorts && len(info.HTTPPorts) <= maxPolicyPorts
}

func (a *Agent) cacheInfoEnvelope() {
	p := a.cfg.Worker
	info := NodeInfo{Owner: a.owner(1), Heartbeat: core.NodeHeartbeat{ID: a.cfg.ID, Incarnation: a.Incarnation(), TemplateID: a.cfg.TemplateID, CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB}, RouteTag: a.routeTag, PoolIdentity: a.resources.Identity(), NativeHomeIdentity: a.nativeHomeIdentity, PortMin: a.cfg.PortMin, PortMax: a.cfg.PortMax, HTTPPorts: append([]int(nil), a.cfg.HTTPPorts...), MaxInstances: a.maxInstancesLocked(), MaxSnapshots: a.policy.MaxSnapshots, PolicyVersion: a.policy.Version, Diagnostics: true, DynamicPlaceholderSubstitutions: true}
	if info.MaxInstances != a.policy.MaxInstances {
		info.PolicyMaxInstances = a.policy.MaxInstances
	}

	if prev := a.infoEnvelope.current.Load(); prev != nil {
		info.Heartbeat.Hardware = prev.info.Heartbeat.Hardware
	}
	if a.checkpoints != nil {
		_, info.RemoteHibernate = a.engine.(worker.RemoteSuspensionEngine)
	}
	info.SupportsRelocatableVolumes = a.relocatableVolumesEnabled()
	templates := a.catalogSnap.Load()
	hasCatalog := a.hasCatalog
	if templates != nil {
		hasCatalog = templates.hasCatalog
	}
	info.Heartbeat.ReadyTemplates = a.readyTemplates()
	if hasCatalog {
		info.TemplateCatalog = a.templateCatalogList()
	}
	info.SharedFSExports = a.sharedFSExports
	info.DynamicHTTPPorts = a.directPeer != nil
	info.HTTPPortPolicy = a.policy.HTTPPortPolicy
	info.TieredDemotionSource = a.tieredDemotionSourceLocked()
	bindingCount := len(a.storageBindings)
	if p := a.runtimePolicy.current.Load(); p != nil && p.bindings != nil {
		bindingCount = len(p.bindings)
	}
	if info.portsFitPlacement() && bindingCount <= PlacementMaxStorageBindings && len(info.TemplateCatalog) <= PlacementMaxCatalogEntries {
		ids := make([]string, 0, bindingCount)
		for id := range a.storageBindings {
			if a.storageAdmissionAllowed(id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		info.Placement = &PlacementInfo{Version: PlacementVersion, Storage: &PlacementStorage{None: true, Bindings: ids, Complete: true}}
		if hasCatalog {
			info.Placement.Catalog = &PlacementCatalog{Availability: "available", Epoch: a.catalogEpoch, Revision: max(uint64(1), a.catalogRevision), Complete: true}
		}
	}
	a.infoEnvelope.current.Store(&placementSnapshot{info: &info, templates: templates, slots: a.placementSlotsLocked(), activeInstances: a.instanceCount, closed: a.closed, admissionReason: a.effectiveAdmissionFenceLocked(), queue: a.starts.queuedResources})
}

func (a *Agent) copyInfoEnvelope(snapshot *placementSnapshot) NodeInfo {
	info := *snapshot.info
	if info.Heartbeat.Hardware != nil {
		hardware := *info.Heartbeat.Hardware
		info.Heartbeat.Hardware = &hardware
	}
	info.HTTPPorts = append([]int(nil), info.HTTPPorts...)
	info.HTTPPortPolicy = info.HTTPPortPolicy.clone()
	info.SharedFSExports = maps.Clone(info.SharedFSExports)
	info.Heartbeat.ReadyTemplates = append([]string(nil), info.Heartbeat.ReadyTemplates...)
	info.Conditions = append([]NodeConditionReport(nil), info.Conditions...)
	if info.TemplateCatalog != nil {
		info.TemplateCatalog = cloneTemplateCatalog(info.TemplateCatalog)
	}
	if info.Placement != nil {
		p := *info.Placement
		s := *p.Storage
		s.Bindings = make([]string, len(p.Storage.Bindings))
		copy(s.Bindings, p.Storage.Bindings)
		p.Storage = &s
		if p.Catalog != nil {
			cat := *p.Catalog
			p.Catalog = &cat
		}
		info.Placement = &p
	}
	return info
}
func (a *Agent) routineInfo(ctx context.Context) response {
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	snapshot, obs := a.observePlacement(ctx)
	if snapshot == nil || snapshot.closed {
		return refused("closed")
	}
	info := a.copyInfoEnvelope(snapshot)
	reason, slots := snapshot.admissionReason, snapshot.slots
	if a.selfFenced.Load() {
		reason, slots = AdmissionFenceNodeFenced, 0
	}
	info.AdmissionReasonCode = reason
	c := obs.Capacity
	info.Conditions = a.observeNodeConditions(ctx, c, reason)
	info.Heartbeat.CPUCapacityMilli = c.CapacityCPUMilli
	info.Heartbeat.MemoryPoolBytes = uint64(max(int64(0), c.MemoryPoolBytes))
	info.Heartbeat.ActiveInstances = snapshot.activeInstances
	overflow := a.resources.StartupOverflow()
	fitsProfile := func(vcpus, memoryMB, diskSizeMB int) bool {
		cpuDemand := a.resources.StartupCPUDemand(vcpus)
		cpuAccepting := cpuDemand <= c.AvailableCPUMilli
		if overflow.Mode == "queue" {
			cpuAccepting = cpuDemand <= obs.StartupCPUCapacityMilli && c.Waiting < overflow.MaxQueued
		}
		diskAccepting := true
		if c.Disk != nil {
			diskDemand := worker.SandboxDiskDemand(diskSizeMB)
			diskAccepting = diskDemand > 0 &&
				diskDemand <= c.Disk.MaxSandboxDiskBytes &&
				diskDemand <= c.Disk.AvailableBytes &&
				c.Disk.PerSandboxHostInodes <= c.Disk.AvailableInodes
		}
		return cpuAccepting && diskAccepting && worker.StartupMemoryDemand(int64(memoryMB)<<20, a.resources.StartupMemoryPercent()) <= c.AvailableMemoryBytes
	}
	var profileAccepting bool
	if snapshot.templates != nil {
		profileAccepting = readyTemplateFits(snapshot.templates.list, fitsProfile)
	} else {
		profileAccepting = a.anyReadyTemplateFits(fitsProfile, info.Heartbeat.CPUCount, info.Heartbeat.MemoryMB, info.Heartbeat.DiskSizeMB)
	}
	info.Heartbeat.Accepting = c.Availability == "available" && slots > 0 && profileAccepting
	if info.Placement != nil {
		p := info.Placement
		state := "closed"
		if slots > 0 {
			state = "open"
		}
		p.CreateGate = &PlacementCreateGate{State: state, ReasonCode: reason, AvailableSlots: &slots, PolicyVersion: &info.PolicyVersion}
		if c.Availability == "available" {
			// All pointers share the owned observation allocation, except Waiting,
			// whose diagnostic representation is an int rather than an int64.
			waiting := int64(c.Waiting)
			p.ResourceEpoch, p.ResourceSequence = obs.ResourceEpoch, obs.ResourceSequence
			p.Capacity = &PlacementCapacity{Availability: "available", Values: &PlacementCapacityValues{SampleAgeMillis: &obs.SampleAgeMillis, SourceMaxAgeMillis: &obs.SourceMaxAgeMillis, CapacityCPUMilli: &obs.StartupCPUCapacityMilli, AvailableCPUMilli: &obs.Capacity.AvailableCPUMilli, ClaimedCPUMilli: &obs.Capacity.ClaimedCPUMilli, StartupCPUMilliPerVCPU: a.resources.StartupCPUDemand(1), MemoryPolicy: c.MemoryPolicy, MemoryPoolBytes: &obs.Capacity.MemoryPoolBytes, CommittedMemoryBytes: &obs.Capacity.CommittedMemoryBytes, PendingMemoryBytes: &obs.Capacity.PendingMemoryBytes, AvailableMemoryBytes: &obs.Capacity.AvailableMemoryBytes, ActiveStartupClaims: &obs.ActiveStartupClaims, Waiting: &waiting}}
			p.Capacity.Values.StartupMemoryPercent = a.resources.StartupMemoryPercent()
			p.Capacity.Values.StartupOverflowMode = overflow.Mode
			p.Capacity.Values.StartupOverflowMaxQueued = &overflow.MaxQueued
			if d := obs.Capacity.Disk; d != nil {
				p.Capacity.Values.Disk = &PlacementDiskCapacity{
					PoolBytes:            &d.PoolBytes,
					CommittedBytes:       &d.CommittedBytes,
					PendingBytes:         &d.PendingBytes,
					AvailableBytes:       &d.AvailableBytes,
					InodePool:            &d.InodePool,
					CommittedInodes:      &d.CommittedInodes,
					PendingInodes:        &d.PendingInodes,
					AvailableInodes:      &d.AvailableInodes,
					MaxSandboxDiskBytes:  &d.MaxSandboxDiskBytes,
					MaxSandboxInodes:     &d.MaxSandboxInodes,
					PerSandboxHostInodes: &d.PerSandboxHostInodes,
					CacheBudgetBytes:     &d.CacheBudgetBytes,
					CacheCommittedBytes:  &d.CacheCommittedBytes,
					CacheAvailableBytes:  &d.CacheAvailableBytes,
					CacheBudgetInodes:    &d.CacheBudgetInodes,
					CacheCommittedInodes: &d.CacheCommittedInodes,
					CacheAvailableInodes: &d.CacheAvailableInodes,
				}
			}
		} else {
			p.Capacity = &PlacementCapacity{Availability: "unavailable", ReasonCode: c.ReasonCode}
		}
	}

	return response{Info: &info}
}

func validateInfoResponse(r response, size int) error {
	if r.Info == nil || size > PlacementMaxInfoBytes {
		return errors.New("invalid Info response envelope")
	}
	return ValidatePlacementInfo(*r.Info)
}
func boundLocalInfo(r response) (response, error) {
	b, err := json.Marshal(r)
	if err == nil {
		err = validateInfoResponse(r, len(b)+1)
	}
	return r, err
}
