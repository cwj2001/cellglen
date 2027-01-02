package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/dirsync"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sync/singleflight"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Agent struct {
	serviceMethods
	placementHints
	cfg                          Config
	engine                       worker.Engine
	directPeer                   worker.DirectPeerEngine
	local                        bool
	resources                    *worker.NodeResources
	standbyPool                  *standbyPool
	journal                      *journal
	exitSummaries                *exitSummaryWriter
	outcomeSync                  dirsync.Barrier
	egressAdmissionFence         string
	egressCustodyGen             uint64 // Under mu; every admission edge invalidates an idle recovery probe.
	egressCeilingGen             uint64 // Under mu; only committed custody and admission fence changes.
	selfFenced                   atomic.Bool
	selfFenceOnce                sync.Once
	fenceCtx                     context.Context
	fenceCancel                  context.CancelFunc
	fencePersistMu               sync.Mutex // Serializes persistence attempts, never native teardown.
	persistFenceDone             chan struct{}
	fencedPersisted              atomic.Bool
	controllerFence              chan struct{}
	bootID                       string // Immutable host boot identity for this agent lifetime.
	bootFencePending             bool   // Guarded by mu after publication.
	rebootDetected               bool
	dynamicRulesReloadMu         sync.Mutex // Serializes file reads through publication.
	conditionMu                  sync.Mutex
	kvmProbe, helperProbe        func() error
	conditionSince               map[string]time.Time
	defaultMemoryPressure        bool // Guarded by conditionMu, independent of PSI and limit-shrank reasons.
	defaultDiskPressure          bool // Guarded by conditionMu.
	pressureObservedAt           time.Time
	pressureSeq                  uint64
	eventSink                    atomic.Pointer[observability.AsyncEventSink]
	ownsEventSink                bool // Guarded by mu.
	redMetrics                   atomic.Pointer[observability.REDMetrics]
	storageBindings              map[string]core.Storage
	sharedFSMu                   sync.RWMutex    // Serializes reloads with full quiescence proofs; acquired before mu.
	sharedFSExports              map[string]bool // Immutable name -> read-only ceiling, never host paths.
	checkpoints                  *checkpointstore.Store
	rangeReaders                 sync.Map // sandbox ID -> *checkpointstore.RangeChunkReader
	sandboxLocks                 *ShardedSandboxLocks
	activities                   sync.Map // sandbox ID -> *sandboxActivity; fields guarded by sandboxLocks
	volumeState                  volumeState
	expiryWheel                  *TimerWheel
	volumeMgr                    *volumes.Manager
	volumeStore                  volumes.Store
	ownsLocalVolumeCatalog       bool
	volumeRecoveryBudget         time.Duration
	volumePublishCtx             context.Context
	stopVolumePublish            context.CancelFunc
	volumeRenewals               volumeRenewalObservations
	demoter                      atomic.Pointer[TieredDemoter]
	demotionUsage                atomic.Pointer[demotionUsageCache]
	foregroundCreates            atomic.Int64
	balloon                      *BalloonReclaimController
	psiMu                        sync.Mutex // Serialize sampling and replacement without blocking admission.
	psi                          *PSIPressureController
	psiRoot                      string
	psiObservation               atomic.Pointer[psiObservation]
	rewind                       *RewindManager
	chunkCache                   *worker.SharedChunkCache
	stepForker                   *StepForker
	mu                           sync.Mutex
	active                       map[string]bool
	custodyUnknown               map[string]bool // Under mu; an unproven birth cannot authorize slot cleanup.
	pendingCustodyPersist        map[string]bool // Under mu; pending SQLite projection -> independent marker durable.
	custodyNotifications         sync.WaitGroup
	custodyNotificationsOpen     bool                 // Under mu; stop receiving before closing the journal.
	fencedOps                    map[string]*fencedOp // Reserved together with active, under mu.
	fencePending                 map[string]*fenceTarget
	fenceInventoryPending        bool
	fenceStandbyPending          bool
	starts                       startupQueue                                 // Admissions, native handoff and readiness are serialized by mu.
	removals                     map[string]*removalWait                      // Under mu; nil entry until the first exact replay.
	pendingExits                 map[string]*worker.UnexpectedExitObservation // Under mu; emergency teardown retains active until durable.
	restoreRefs                  map[string]int
	dataStreams                  map[string]*dataStreamGroup
	wakeGroup                    singleflight.Group
	closed                       bool
	wg                           sync.WaitGroup
	cancel                       context.CancelFunc
	closeOnce                    sync.Once
	closeErr                     error
	streams                      *agentStreams
	runtimePolicy                nodeRuntimePolicy
	heartbeatTransport           *http.Transport
	heartbeatWake                chan struct{}
	guestTransport               *guestTransport
	expiryCancel                 context.CancelFunc
	policy                       NodePolicy
	lifeCtx                      context.Context
	wallNow                      atomic.Pointer[func() time.Time] // Also read outside mu.
	nativeHomeIdentity           string
	routeTag                     string
	instanceCount, snapshotCount int
	freePorts                    []int
	reservedPorts                map[string][]core.PortMapping
	reservedSnapshots            map[string]bool
	ambiguousAdmissions          map[string]bool
	diagnosticCursorKey          string
	diagnosticSlots              chan struct{}
	egressAudit                  *egressAuditRuntime
	egressDNS                    *egressDNSRuntime
	egressBroker                 *egressBrokerRuntime
	// Positive verification fingerprints only, bounded by cfg.MaxInstances and
	// guarded by mu. Every lookup still reads current authority and private bytes.
	observationProofs      map[string][32]byte
	infoEnvelope           placementEnvelope
	templateStore          templatebuild.ArtifactStore
	templateCacheID        string
	templateCtx            context.Context
	stopTemplates          context.CancelFunc
	templateMu             sync.Mutex                            // Serializes cache publication/removal; acquired before mu.
	templatePullMu         sync.Mutex                            // Never held while acquiring mu.
	templatePulls          map[TemplateSyncRequest]*templatePull // Guarded by templatePullMu.
	templatePublication    string                                // Guarded by mu; ID fenced during an authority write.
	templateNotify         chan struct{}                         // Guarded by mu; closed on catalog publication.
	templates              map[string]TemplateInfo
	templateList           []TemplateInfo
	catalogSnap            atomic.Pointer[agentTemplateCatalog]
	hasCatalog             bool // Immutable after construction; legacy readers do not hold mu.
	staticTemplates        map[string]bool
	dynamicTemplateDirs    map[string]templateRegistration
	catalogEpoch           string
	catalogRevision        uint64
	terminalSeen           map[string]time.Time
	terminalRetention      time.Duration
	terminalCursor         string
	startingAbandonedSeen  map[string]time.Time
	abandonedStartingGrace time.Duration
	startingCursor         string
	lastPruneAt            time.Time
}

func New(c Config, e worker.Engine, r *worker.NodeResources) (*Agent, error) {
	return newAgent(c, e, r, false)
}

func NewLocal(c Config, e worker.Engine, r *worker.NodeResources) (Service, error) {
	a, err := newAgent(c, e, r, true)
	if err != nil {
		return nil, err
	}
	a.InitHardware()
	return a, nil
}

func newAgent(c Config, e worker.Engine, r *worker.NodeResources, local bool) (_ *Agent, resultErr error) {
	if fc, ok := e.(*worker.Firecracker); ok {
		defer func() {
			if resultErr != nil {
				resultErr = errors.Join(resultErr, fc.CloseSharedFS())
			}
		}()
	}
	startup := context.Background()
	if _, err := managementjson.NormalizeAllowanceSeconds(c.ManagementBodyTimeoutSeconds); err != nil {
		return nil, err
	}
	if e == nil || r == nil {
		return nil, errors.New("agent requires engine and shared physical resource authority")
	}
	if r.Identity() == "" {
		return nil, errors.New("agent requires persistent physical resource identity")
	}
	var err error
	c, err = NormalizeConfigFields(c, local)
	if err != nil {
		return nil, err
	}
	standby, supported := e.(standbyEngine)
	if c.StandbyPool != nil && c.StandbyPool.Enabled && !supported {
		return nil, errors.New("standbyPool requires a Firecracker standby engine")
	}
	p := e.Config()
	if !p.Equal(c.Worker) || p.CPUCount < 1 || p.MemoryMB < 1 || p.DiskSizeMB < 1 || p.OperationTimeoutSeconds < 1 {
		return nil, errors.New("engine does not match configured node profile")
	}
	templates, templateList, hasCatalog, err := buildAgentTemplateCatalog(c, e)
	if err != nil {
		return nil, err
	}
	if quota, enabled := r.DiskQuota(); c.TemplateCacheMaxBytes == 0 && enabled {
		c.TemplateCacheMaxBytes = quota.CacheBudgetBytes
	}
	var templateStore templatebuild.ArtifactStore
	if c.TemplateStore != nil {
		if err = validateTemplateCacheDir(c, c.TemplateCacheDir, true); err != nil {
			return nil, err
		}
		if _, singleCopy := e.(worker.DynamicBundleTemplateEngine); !singleCopy {
			if err = protectedDir(c.TemplateCacheDir); err != nil {
				return nil, errors.New("nodeagent templateCacheDir requires an owned private directory")
			}
		}
		templateStore, err = templatebuild.OpenStore(*c.TemplateStore)
		if err != nil {
			return nil, errors.New("cannot initialize private template store")
		}
		hasCatalog = true
	}
	streams := newAgentStreams(c)
	var t *http.Transport
	if !local {
		t, err = ControllerTransport(c.TLS, c.ID, streams.controllerMatches)
		if err != nil {
			return nil, err
		}
	}
	bindings := make(map[string]core.Storage, len(c.StorageBindings))
	for _, binding := range c.StorageBindings {
		bindings[binding.ID] = binding.Storage
	}
	var artifacts *checkpointstore.Store
	if c.CheckpointStore != nil {
		artifacts, err = checkpointstore.Open(*c.CheckpointStore)
		if err != nil {
			if t != nil {
				t.CloseIdleConnections()
			}
			return nil, errors.New("cannot initialize private checkpoint store")
		}
	}
	j, err := openJournal(c, r.Identity())
	if err != nil {
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	a := &Agent{cfg: c, engine: e, resources: r, journal: j, storageBindings: bindings, active: make(map[string]bool), restoreRefs: make(map[string]int), heartbeatTransport: t, guestTransport: newGuestTransport(c.MaxConcurrentGuestRequests), templates: templates, templateList: templateList, hasCatalog: hasCatalog}
	if c.StandbyPool != nil && c.StandbyPool.Enabled {
		a.standbyPool = newStandbyPool(a, standby)
	}
	a.streams = streams
	a.cfg.DynamicRulesKey = nil // Only the broker retains a private key copy.
	a.sharedFSExports = c.sharedFSExports()
	a.starts.init(c)
	a.redMetrics.Store(&observability.REDMetrics{})
	if t != nil && len(t.TLSClientConfig.Certificates) != 0 {
		a.redMetrics.Load().SetCertNotAfter(t.TLSClientConfig.Certificates[0].Leaf.NotAfter)
	}
	a.sandboxLocks = NewShardedSandboxLocks(DefaultSandboxLockShards)
	a.expiryWheel = NewTimerWheel(TimerWheelConfig{TickInterval: 100 * time.Millisecond, Now: a.wallTime})
	a.rewind, err = NewRewindManager(agentRewindBackend{a}, RewindConfig{Clock: a.wallTime})
	if err != nil {
		j.close()
		return nil, err
	}
	cacheBytes := c.SharedChunkCacheBytes
	if cacheBytes <= 0 {
		cacheBytes = 64 << 20
	}
	a.chunkCache = worker.NewSharedChunkCache(cacheBytes)
	if fc, ok := e.(*worker.Firecracker); ok {
		fc.SharedChunkCache = a.chunkCache
		fc.ParallelZstdWorkers = 0
		if c.CheckpointStore != nil {
			fc.ParallelZstdWorkers = c.CheckpointStore.ParallelZstdWorkers
		}
		a.guestTransport.vsock = fc
	}
	a.stepForker, err = NewStepForker(a.rewind, agentRewindBackend{a}, a.chunkCache)
	if err != nil {
		j.close()
		return nil, err
	}
	if c.PSI != nil && c.PSI.Enabled {
		ctrl, err := NewPSIPressureController(c.PSI.PSIPressureConfig)
		if err != nil {
			j.close()
			return nil, err
		}
		a.SetPSIController(ctrl, c.PSI.CgroupRoot)
	}
	if driver, ok := e.(BalloonDriver); ok && c.BalloonReclaim != nil {
		cfg := *c.BalloonReclaim
		if cfg.Now == nil {
			cfg.Now = a.wallTime
		}
		controller, err := NewBalloonReclaimController(driver, cfg)
		if err != nil {
			j.close()
			return nil, err
		}
		a.SetBalloonController(controller)
	}
	a.directPeer, _ = e.(worker.DirectPeerEngine)
	a.templateStore = templateStore
	a.catalogRevision = 1
	if hasCatalog {
		a.catalogEpoch = newPlacementEpoch()
	}
	a.staticTemplates = make(map[string]bool, len(templates))
	for id := range templates {
		a.staticTemplates[id] = true
	}
	a.dynamicTemplateDirs = make(map[string]templateRegistration)
	a.guestTransport.DialContext = guestproxy.StreamDialContext(a.guestTransport.DialContext)
	a.diagnosticCursorKey = randomID()
	a.diagnosticSlots = make(chan struct{}, 16)
	a.checkpoints = artifacts
	a.local = local
	a.routeTag = core.ExecutionRouteTag(c.ID, j.incarnation, c.ClusterID)
	a.nativeHomeIdentity, err = homeIdentity(c.Worker.Home)
	if err != nil {
		j.close()
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	if r.DiskQuotaEnabled() {
		if err = r.VerifyStoragePath(c.Worker.Home); err != nil {
			j.close()
			if t != nil {
				t.CloseIdleConnections()
			}
			return nil, err
		}
		if c.CheckpointStore != nil {
			if err = r.VerifyStoragePath(c.StateDir); err != nil {
				j.close()
				if t != nil {
					t.CloseIdleConnections()
				}
				return nil, errors.New("nodeagent stateDir must reside on the backing filesystem protected by nodeResources.disk.root when checkpointStore and disk quota are enabled")
			}
		}
	}
	if err = a.restoreTemplates(startup); err != nil {
		j.close()
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	a.publishTemplateCatalog()
	ctx, cancel := context.WithCancel(context.Background())
	a.expiryCancel = cancel
	a.lifeCtx = ctx
	a.fenceCtx, a.fenceCancel = context.WithCancel(context.Background())
	a.volumePublishCtx, a.stopVolumePublish = context.WithCancel(context.WithoutCancel(ctx))
	a.controllerFence = make(chan struct{}, 1)
	if !local {
		a.heartbeatWake = make(chan struct{}, 1)
	}
	if templateStore != nil {
		a.templateCtx, a.stopTemplates = context.WithCancel(ctx)
	}
	ring, err := loadDynamicRulesKey(c)
	if err == nil {
		err = a.startEgressBroker(ctx, ring)
		ring.Clear()
	}
	if err != nil {
		cancel()
		a.stopVolumePublish()
		j.close()
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	storedBootID, currentBootID, err := a.loadBootIdentity(startup)
	if err == nil {
		a.bootID = currentBootID
		// Restore the grant table before egress custody recovery.
		err = a.restoreStreamGrants(startup)
	}
	var protected map[string]bool
	if err == nil {
		a.startCustodyNotifications()
		protected, err = a.loadAuthority(startup)
	}
	if err != nil {
		a.stopCustodyNotifications()
		cancel()
		a.stopVolumePublish()
		a.stopEgressBroker()
		a.joinFencePersistence()
		j.close()
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	if err = a.startEgressAudit(ctx); err != nil {
		a.stopCustodyNotifications()
		cancel()
		a.stopVolumePublish()
		a.stopEgressBroker()
		j.close()
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	// Boot recovery is the first possible producer, before serving starts.
	a.exitSummaries = newExitSummaryWriter(j)
	sink, err := c.EventSink.open()
	a.eventSink.Store(sink)
	a.ownsEventSink = sink != nil
	if err == nil && c.Volumes != nil {
		err = a.openVolumeManager(startup, *c.Volumes)
		if err == nil {
			err = a.recoverVolumes(startup, protected)
		}
	}
	if err == nil {
		// Reboot retirement must be able to prove interrupted downloads absent.
		err = a.sweepCheckpointStaging(startup)
	}
	if err == nil && a.rebootDetected {
		err = a.recoverBootIDChange(startup, currentBootID, protected)
	}
	if err == nil {
		err = a.recoverAuthority(startup)
	}
	if err == nil && storedBootID == "" {
		err = a.persistBootID(startup, currentBootID)
	}
	if err == nil {
		var exporter *observability.OTLPExporter
		exporter, err = c.OTLP.Open("cellglen-node-agent")
		a.runtimePolicy.otlp.Store(exporter)
	}
	if err == nil {
		err = a.startSandboxMetrics()
	}
	if p := a.standbyPool; p != nil {
		p.mu.Lock()
		p.recovered = r.AnonymousStandbys(c.Worker.Home)
		p.mu.Unlock()
	}
	// A recovery RPC may report node fencing before the background listener
	// exists, including on a path that will fail startup. Finish teardown
	// while the journal, volume manager, and engine are still usable.
	a.drainControllerFence()
	if err != nil {
		a.stopCustodyNotifications()
		a.stopVolumePublish()
		_ = a.closeTelemetry()
		_ = a.replaceEventSink(nil)
		_ = a.closeVolumeStages()
		if a.volumeStore != nil {
			a.volumeStore.Close()
		}
		cancel()
		a.stopEgressAudit()
		a.joinFencePersistence()
		a.exitSummaries.close()
		j.close()
		if t != nil {
			t.CloseIdleConnections()
		}
		return nil, err
	}
	// Firecracker placement uses the shared node's RuntimeCPU observation.
	a.cacheInfoEnvelope()
	if a.bootFencePending && !a.selfFenced.Load() {
		probe, cancelProbe := context.WithTimeout(startup, 3*time.Second)
		a.heartbeat(probe)
		cancelProbe()
	}
	a.wg.Go(a.listenControllerFence)
	a.serviceMethods = serviceMethods{invoke: a.invoke, generate: a.newID, validatedInfo: true}
	if err := a.restoreStreamRuntime(); err != nil {
		_ = a.Close()
		return nil, err
	}
	if pool := a.standbyPool; pool != nil {
		if a.policy.Draining {
			pool.pause()
		}
		pool.start()
	}
	a.startRuntimeDemoter()
	a.wg.Go(a.balloonLoop)
	// A remote worker may own a local lease catalog, never the object prefix.
	if m := a.volumeMgr; m != nil && a.ownsLocalVolumeCatalog {
		a.wg.Go(func() { m.RunLeaseCleanup(ctx) })
		if a.local {
			a.wg.Go(func() { m.RunObjectSweep(ctx) })
		}
	}
	a.expiryWheel.Start(a.lifeCtx)
	a.wg.Add(1)
	go a.expiry(ctx)
	a.startExitReconciler()
	a.startEgressFenceReconciler()
	return a, nil
}

// ReloadDynamicRulesKey rereads the startup key file. Without a file, or if
// loading fails, it leaves the broker's current keys in place.
func (a *Agent) ReloadDynamicRulesKey() error {
	path := a.cfg.DynamicRulesKeyFile
	if path == "" {
		return nil
	}
	// Serialize the read as well as the swap so a slow read cannot publish
	// an older file after another reload has published its replacement.
	a.dynamicRulesReloadMu.Lock()
	defer a.dynamicRulesReloadMu.Unlock()

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return net.ErrClosed
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()

	ring, err := loadDynamicRulesKey(Config{DynamicRulesKeyFile: path})
	if err != nil {
		return errors.New("cannot reload dynamic rules key file")
	}
	defer ring.Clear()

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return net.ErrClosed
	}
	a.egressBroker.broker.ReloadEnvelopeKeyring(ring)
	return nil
}

// ReloadSharedFS publishes only export names and access modes, and only after
// the engine has successfully pinned the new generation. A nil policy disables
// new grants without revoking grants issued to existing sandboxes.
func (a *Agent) ReloadSharedFS(cfg *sharedfs.Config) error {
	a.sharedFSMu.Lock()
	defer a.sharedFSMu.Unlock()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return net.ErrClosed
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()

	engine, ok := a.engine.(interface{ ReloadSharedFS(sharedfs.Config) error })
	if !ok {
		return sharedfs.ErrDisabled
	}
	c := a.cfg
	c.Worker.SharedFS = cfg
	if c.TemplateCacheDir != "" {
		if err := validateTemplateCacheDir(c, c.TemplateCacheDir, true); err != nil {
			return err
		}
	}
	var policy sharedfs.Config
	if cfg != nil {
		policy = *cfg
	}
	// Scanning a new writable export must not hold the admission mutex.
	if err := engine.ReloadSharedFS(policy); err != nil {
		return err
	}
	exports := c.sharedFSExports()
	a.mu.Lock()
	a.sharedFSExports = exports
	a.cacheInfoEnvelope()
	a.mu.Unlock()
	return nil
}

// SetEventSink swaps the destination before draining a config-owned sink.
// Injected sinks remain the caller's responsibility.
func (a *Agent) SetEventSink(sink *observability.AsyncEventSink) {
	_ = a.replaceEventSink(sink)
}

func (a *Agent) replaceEventSink(sink *observability.AsyncEventSink) error {
	a.mu.Lock()
	old := a.eventSink.Swap(sink)
	owned := a.ownsEventSink && old != sink
	if owned {
		a.ownsEventSink = false
	}
	a.mu.Unlock()
	if !owned {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return old.Close(ctx)
}

func (a *Agent) EventSink() *observability.AsyncEventSink { return a.eventSink.Load() }

func (a *Agent) sandboxEvent(kind observability.EventType, i core.Instance) observability.RuntimeEvent {
	return observability.RuntimeEvent{
		Type: kind, Time: a.wallTime().UTC(), SandboxID: i.ID, NodeID: a.cfg.ID, TemplateID: i.TemplateID,
		Resources: observability.ResourceCounters{VCPUs: i.CPUCount, MemoryMB: i.MemoryMB, DiskMB: i.DiskSizeMB},
	}
}

func (a *Agent) emitSandboxEvent(kind observability.EventType, i core.Instance) {
	if sink := a.EventSink(); sink != nil {
		sink.Emit(a.sandboxEvent(kind, i))
	}
}

func (a *Agent) SetREDMetrics(m *observability.REDMetrics) {
	a.redMetrics.Store(m)
	a.syncREDMetrics()
}

func (a *Agent) REDMetrics() *observability.REDMetrics { return a.syncREDMetrics() }

func (a *Agent) syncREDMetrics() *observability.REDMetrics {
	m := a.redMetrics.Load()
	if m == nil {
		return nil
	}
	m.SetEventSink(a.EventSink())
	syncBalloonGauge(m, a.balloonController())
	var avg10 float64
	if psi := a.psiObservation.Load(); psi != nil && psi.snapshot.Supported {
		avg10 = psi.snapshot.Memory.Some.Avg10
	}
	m.SetPSIMemoryAvg10(avg10)
	if c := a.chunkCache; c != nil {
		hits, misses := c.Hits(), c.Misses()
		if hits+misses > 0 {
			m.SetSharedChunkCacheHitRatio(float64(hits) / float64(hits+misses))
		}
	}
	return m
}

func (a *Agent) Incarnation() string { return a.journal.incarnation }
func (a *Agent) Handler() http.Handler {
	return a.WithProbes(http.HandlerFunc(a.serveTracedHTTP))
}

func scrubCommandSecrets(q *command) {
	if q == nil {
		return
	}
	if q.Create != nil && len(q.Create.DynamicCredentials) > 0 {
		egressbroker.ClearDynamicRoutes(q.Create.DynamicCredentials)
		q.Create.DynamicCredentials = nil
	}
	if q.UpdateNetwork != nil && len(q.UpdateNetwork.DynamicCredentials) > 0 {
		egressbroker.ClearDynamicRoutes(q.UpdateNetwork.DynamicCredentials)
		q.UpdateNetwork.DynamicCredentials = nil
	}
}
func one(r *http.Request, key string) string {
	v := r.Header.Values(key)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}
func (a *Agent) authorized(r *http.Request, data bool) (uint64, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return 0, false
	}
	cert := r.TLS.PeerCertificates[0]
	if !a.peerMatchesRole(cert, roleController) && !(data && a.peerMatchesRole(cert, roleDataGateway)) {
		return 0, false
	}
	inc := one(r, HeaderIncarnation)
	if one(r, HeaderNodeID) != a.cfg.ID || (inc != "" && inc != a.Incarnation()) || one(r, HeaderClusterID) != a.cfg.ClusterID {
		return 0, false
	}
	s := one(r, HeaderGeneration)
	g, e := strconv.ParseUint(s, 10, 64)
	return g, e == nil && strconv.FormatUint(g, 10) == s && (inc != "" || g == 0)
}
func (a *Agent) owner(g uint64) core.ExecutionOwner {
	return core.ExecutionOwner{NodeID: a.cfg.ID, Incarnation: a.Incarnation(), Generation: g}
}
func answer(w http.ResponseWriter, r response) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Info != nil {
		body, err := json.Marshal(r)
		if err != nil || validateInfoResponse(r, len(body)+1) != nil {
			http.Error(w, "invalid execution Info response", http.StatusInternalServerError)
			return
		}
		w.Write(append(body, '\n'))
		return
	}
	json.NewEncoder(w).Encode(r)
}
func (a *Agent) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.EscapedPath() == "/metrics" {
		a.serveMetrics(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") {
		a.serveRewind(w, r)
		return
	}
	data := strings.HasPrefix(r.URL.EscapedPath(), "/v1/executions/")
	g, ok := a.authorized(r, data)
	if !ok {
		http.Error(w, "execution authorization denied", http.StatusForbidden)
		return
	}
	if data {
		a.mu.Lock()
		if a.closed || a.selfFenced.Load() {
			a.mu.Unlock()
			refuseRelay(w, r, "execution agent unavailable", http.StatusServiceUnavailable)
			return
		}
		a.wg.Add(1)
		a.mu.Unlock()
		defer a.wg.Done()
		a.relay(w, r, g)
		return
	}
	owner := a.owner(g)
	if r.URL.Path != "/v1/commands" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	w, r = a.traceManagement(w, r, "commands")
	allowance, _ := managementjson.Allowance(a.cfg.ManagementBodyTimeoutSeconds)
	r = managementjson.WithAllowance(r, allowance)
	var q command
	if managementjson.Decode(w, r, &q, 2<<20) != nil {
		answer(w, response{Owner: owner, Code: "invalid_request", CleanupConfirmed: true})
		return
	}
	defer scrubCommandSecrets(&q)
	if q.Operation == "info" && validCommand(q) {
		// Info reads immutable projections only, so Close need not join it.
		out := a.routineInfo(r.Context())
		if out.Code == "closed" {
			http.Error(w, "execution agent unavailable", http.StatusServiceUnavailable)
			return
		}
		out.Owner = owner
		if one(r, headerTemplateLoadStatus) != "1" {
			out = legacyTemplateLoadStatus(out)
		}
		answer(w, out)
		return
	}
	// Decode before lifetime admission so diagnostic reads can refuse contention
	// without joining the unbounded mutex queue of native proof/writer commands.
	// Non-diagnostic commands retain blocking admission; data relay is unchanged.
	if q.Operation == "diagnostics" || q.Operation == "egressAudit" {
		if r.Context().Err() != nil {
			answer(w, response{Owner: owner, Code: "request_cancelled", CleanupConfirmed: true})
			return
		}
		if !a.mu.TryLock() {
			answer(w, response{Owner: owner, Code: "diagnostics_busy", CleanupConfirmed: true})
			return
		}
	} else {
		a.mu.Lock()
	}
	if a.closed {
		a.mu.Unlock()
		http.Error(w, "execution agent unavailable", http.StatusServiceUnavailable)
		return
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()
	ctx := r.Context()
	if q.Operation == "remove" && one(r, headerDismissFailure) == "1" {
		ctx = context.WithValue(ctx, dismissFailureKey{}, true)
	}
	if q.Operation == "instances" && q.Catalog != nil {
		q.Catalog.IncludeFailed = one(r, headerIncludeFailed) == "1"
	}
	out := a.dispatch(ctx, q, &owner)
	out.Owner = owner
	if one(r, headerPlacementHint) != "1" {
		out.PlacementHint = nil
	}
	if one(r, headerTemplateLoadStatus) != "1" {
		out = legacyTemplateLoadStatus(out)
	}
	answer(w, out)
}

func (a *Agent) dispatch(ctx context.Context, q command, o *core.ExecutionOwner) (out response) {
	// Both authenticated RPC and the local adapter cross this delivery boundary.
	// Projection and refusal to disclose observations never rewrite authority.
	defer func() { out = deliveryResponse(out) }()
	if q.Operation == "egressAudit" {
		return a.egressAuditCommand(ctx, q, o)
	}
	if q.Operation == "diagnostics" {
		return a.diagnosticCommand(ctx, q, o)
	}
	// Live volume operations fence the current binding while reserving it.
	if o != nil && q.Operation != "info" && q.Operation != "proof" && !isLiveVolumeOperation(q.Operation) {
		a.mu.Lock()
		expected := a.owner(1)
		switch q.Operation {
		case "instance", "capture", "refresh", "remove", "lifetimeSet", "updateNetwork", "pause", "hibernate", "remoteHibernate", "resume":
			if i, _, err := a.journal.instance(q.ID); err == nil {
				expected = i.Owner
			}
		case "snapshot", "restore", "removeSnapshot", "checkpointPublish":
			if s, _, err := a.journal.snapshot(q.ID); err == nil {
				expected = s.Owner
			}
		}
		a.mu.Unlock()
		if *o != expected || o.Generation == 0 {
			return refused("owner_mismatch")
		}
	}
	if q.Operation == "applyStreamPolicy" {
		if !validCommand(q) || a.applyStreamPolicy(*q.StreamPolicy) != nil {
			return refused("stream_policy_rejected")
		}
		return response{}
	}
	lifetime := a.lifeCtx
	if q.Operation == "templateSync" && a.templateCtx != nil {
		lifetime = a.templateCtx
	}
	run, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)
	defer stop()
	defer cancel()
	started := time.Now()
	if o == nil && q.eviction() {
		q.RequiredDrainPolicyVersion = RequiredDrainPolicyVersion(ctx)
	}
	if isLiveVolumeOperation(q.Operation) {
		return a.executeLiveVolumeCommand(run, q, o)
	}
	// Unlike routine Info, a full proof reads the export map directly
	// between its two admission-lock sections.
	if q.Operation == "proof" {
		a.sharedFSMu.RLock()
		defer a.sharedFSMu.RUnlock()
	}
	out = a.executeCommand(run, q, executionOptions{userRemove: q.Operation == "remove" && ctx.Value(dismissFailureKey{}) == true})
	// Only the delivery copy carries feedback, never a journaled result.
	if q.Operation == "create" || q.Operation == "restore" || q.Operation == "remove" ||
		out.Code == "node_capacity" || out.Code == "node_draining" {
		out.PlacementHint = a.placementHint()
		if o == nil {
			a.reportHint(out.PlacementHint, started)
		}
	}
	return out
}

// Before forwarding, the whole upload is still unread. Prevent reuse and
// bound net/http's final Body.Close without forcing an early response flush:
// the gateway uses the exact length of the relay's suspension refusal.
func guardUnreadRelayBody(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody {
		w.Header().Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
}

func refuseRelay(w http.ResponseWriter, r *http.Request, message string, status int) {
	guardUnreadRelayBody(w, r)
	http.Error(w, message, status)
}

func refuseRelayProblem(w http.ResponseWriter, r *http.Request, problem *guestproxy.Error) {
	if problem.IsTerminalFailure() {
		guardUnreadRelayBody(w, r)
		problem.WriteJSON(w)
	} else {
		refuseRelay(w, r, problem.Message, problem.Status)
	}
}

func (a *Agent) relay(w http.ResponseWriter, r *http.Request, g uint64) {
	if g == 0 {
		refuseRelay(w, r, "execution relay denied", http.StatusForbidden)
		return
	}
	raw := strings.TrimPrefix(r.URL.EscapedPath(), "/v1/executions/")
	id, suffix, ok := strings.Cut(raw, "/")
	if !ok || !identifier.MatchString(id) {
		refuseRelay(w, r, "execution relay denied", http.StatusForbidden)
		return
	}
	// serveHTTP has already verified the mTLS role and execution owner.
	if values := r.Header.Values(HeaderPortTokenAuth); len(values) != 0 {
		if len(values) != 1 || values[0] != portTokenAuthCookie && values[0] != portTokenAuthBootstrap {
			refuseRelay(w, r, "execution relay denied", http.StatusForbidden)
			return
		}
		r = r.WithContext(guestproxy.WithPortCookieAuth(r.Context(), values[0] == portTokenAuthBootstrap))
	}
	selection, problem := guestproxy.InspectWithOptions(r, "/"+suffix, guestproxy.InspectOptions{AllowPublicAppHeader: true})
	if problem != nil {
		refuseRelay(w, r, problem.Message, problem.Status)
		return
	}
	if selection.ID != id {
		refuseRelay(w, r, "execution relay denied", http.StatusForbidden)
		return
	}
	owner := a.owner(g)
	if selection.BootstrapPortCookie {
		if r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
			refuseRelay(w, r, "execution relay denied", http.StatusForbidden)
			return
		}
		_, problem := a.guestTarget(r.Context(), selection, owner, false)
		if problem != nil {
			refuseRelayProblem(w, r, problem)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if selection.WebSocket && r.ProtoMajor != 1 {
		http.Error(w, "websocket upgrade requires HTTP/1.1", http.StatusUpgradeRequired)
		return
	}
	if err := guestproxy.EnableFullDuplex(w, r); err != nil {
		refuseRelay(w, r, "execution relay unavailable", http.StatusServiceUnavailable)
		return
	}
	envdHealth := r.Method == http.MethodGet && selection.GuestPort == core.EnvdPort && selection.Path == "/health"
	waitCtx := r.Context()
	if selection.GuestPort == core.EnvdPort && guestproxy.IsNativeEnvdPath(selection.Path) {
		waitCtx = guestproxy.WithNativeEnvdRoute(waitCtx)
	}
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody {
		if conn := waitCtx.Value(relayConnKey{}); conn != nil {
			waitCtx = context.WithValue(waitCtx, uploadConnKey{}, conn)
		}
	}
	transport, problem := a.guestTarget(waitCtx, selection, owner, envdHealth)
	if problem != nil && !problem.IsTerminalFailure() && problem.Status != http.StatusUnauthorized && problem.Status != http.StatusForbidden && problem.Status != http.StatusServiceUnavailable {
		if woke, wakeErr := a.MaybeWakeForTraffic(r.Context(), selection, owner); wakeErr != nil {
			problem = wakeErr
		} else if woke {
			// Resolve again before touching the upload or upgrading the socket.
			transport, problem = a.guestTarget(waitCtx, selection, owner, envdHealth)
		}
	}
	if problem != nil {
		if problem.Status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		refuseRelayProblem(w, r, problem)
		return
	}
	if !selection.PublicApp {
		observability.MarkTraceAuthorized(r.Context())
	}
	transport.relay = true
	if selection.TrafficToken != "" {
		r = r.WithContext(guestproxy.WithTrafficTokenAuth(r.Context(), selection.TrafficToken))
	}
	r, finishStreamIO := guestproxy.BindStreamIO(w, r)
	defer finishStreamIO()
	if selection.WebSocket {
		w = guestproxy.BindUpgradeWriter(r.Context(), w)
	}
	proxy := httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(&transport.target)
		p.Out.URL.Path = selection.Path
		p.Out.URL.RawPath = selection.RawPath
		p.Out.URL.RawQuery = p.In.URL.RawQuery
		p.Out.URL.ForceQuery = p.In.URL.ForceQuery
		if selection.GuestPort == core.EnvdPort {
			p.Out.Host = transport.target.Host
		} else {
			// If the pin is empty, net/http uses the guest URL's Host on the
			// wire; the original empty authority stays in X-Forwarded-Host.
			guestproxy.RewriteAppForwardingPinned(p.Out, p.In, one(p.In, HeaderPublicHost), len(p.In.Header.Values(HeaderPublicHost)) == 1)
		}
		p.Out.Header.Del(HeaderPublicHost)
		guestproxy.PrepareStreamRequest(p.Out)
	}, Transport: transport, FlushInterval: -1, ModifyResponse: func(response *http.Response) error {
		if response.StatusCode == http.StatusSwitchingProtocols && (!selection.WebSocket || !strings.EqualFold(response.Header.Get("Upgrade"), "websocket")) {
			return errors.New("unexpected protocol upgrade")
		}
		guestproxy.PrepareStreamResponse(r.Context(), w, response)
		guestproxy.PrepareServiceUnavailableResponse(w, r, response)
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
		if errors.Is(e, guestproxy.ErrLocalTCPTunnelHandled) {
			return
		}
		if r.Context().Err() != nil {
			panic(http.ErrAbortHandler)
		}
		guestproxy.PrepareStreamResponse(r.Context(), w, nil)
		var problem *guestproxy.Error
		if errors.As(e, &problem) {
			refuseRelayProblem(w, r, problem)
			return
		}
		http.Error(w, "execution relay unavailable", 502)
	}}
	if exporter := a.runtimePolicy.otlp.Load(); exporter != nil && selection.GuestPort == core.EnvdPort && (selection.Path == "/exec" || selection.Path == "/process.Process/Start") {
		exporter.TraceHandler("exec", proxy.ServeHTTP)(w, r)
		return
	}
	proxy.ServeHTTP(w, r)
}
func (a *Agent) heartbeat(ctx context.Context) {
	info := a.routineInfo(ctx)
	if info.Info == nil {
		return
	}
	b, err := json.Marshal(HeartbeatPayload{NodeHeartbeat: info.Info.Heartbeat, Conditions: heartbeatWireConditions(info.Info.Conditions), StreamPolicy: a.streams.ack.Load()})
	if err != nil || len(b) > MaxHeartbeatBytes {
		return
	}
	a.sendHeartbeat(observability.WithUnsampledTrace(ctx), b)
}

// Renewal runs under a sandbox lock. Let the heartbeat worker verify the
// next reachable controller without waiting here or replaying the mutation.
func (a *Agent) wakeHeartbeat() {
	select {
	case a.heartbeatWake <- struct{}{}:
	default:
	}
}

func (a *Agent) newHTTPServer() (*http.Server, error) {
	tc, err := tlsMaterial(a.cfg.TLS, a.cfg.ID)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr: a.cfg.Listen, Handler: a.Handler(), TLSConfig: tc, ConnContext: relayConnContext,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 2048},
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10,
	}, nil
}

func (a *Agent) Run(ctx context.Context) error {
	if _, err := managementjson.Allowance(a.cfg.ManagementBodyTimeoutSeconds); err != nil {
		return err
	}
	server, err := a.newHTTPServer()
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.closed || a.cancel != nil {
		a.mu.Unlock()
		return ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.wg.Add(2) // Close cancels Run and joins both the HTTP drain and heartbeats.
	a.watchStreams(ctx)
	a.mu.Unlock()
	defer a.wg.Done()
	defer cancel()
	go func() {
		defer a.wg.Done()
		interval := time.Duration(a.cfg.HeartbeatIntervalSeconds) * time.Second
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			case <-a.heartbeatWake:
			}
			timer.Reset(interval - interval/10 + rand.N(interval/5+1))
			a.heartbeat(ctx)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServeTLS("", "") }()
	select {
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("node HTTPS listener stopped")
	case <-ctx.Done():
		shutdownAgentHTTP(server, a.cfg.Worker.OperationTimeoutSeconds)
		<-done
		return nil
	}
}

func agentHTTPDrainTimeout(seconds int) time.Duration {
	if seconds == 0 {
		seconds = 30
	}
	return time.Duration(min(max(seconds, 5), 90)) * time.Second
}

func shutdownAgentHTTP(server *http.Server, operationTimeoutSeconds int) {
	ctx, cancel := context.WithTimeout(context.Background(), agentHTTPDrainTimeout(operationTimeoutSeconds))
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
	}
}

func (a *Agent) Close() error {
	a.closeOnce.Do(func() {
		// A replacement may be waiting on the worker while holding mu. Stop
		// template work first, but revoke stream grants with their specific
		// cause before canceling the shared agent lifetime.
		if a.stopTemplates != nil {
			a.stopTemplates()
		}
		a.mu.Lock()
		a.closed = true
		if p := a.standbyPool; p != nil {
			p.pause()
		}
		a.publishPlacementGateLocked()
		a.closeDataStreamsLocked()
		if a.expiryCancel != nil {
			a.expiryCancel()
		}
		a.closeStartupsLocked()
		if a.cancel != nil {
			a.cancel()
		}
		a.mu.Unlock()
		// A generation prepared before closed was set may still be committing.
		if a.streams != nil {
			a.streams.policyMu.Lock()
			a.streams.policyMu.Unlock()
		}
		if a.expiryWheel != nil {
			a.expiryWheel.Stop()
		}
		if d := a.tieredDemoter(); d != nil {
			d.Stop()
		}
		a.wg.Wait()
		if a.stopVolumePublish != nil {
			a.stopVolumePublish()
		}
		a.drainControllerFence()
		a.joinFencePersistence()
		a.rangeReaders.Range(func(id, _ any) bool {
			a.closeRemoteRangeReader(id.(string))
			return true
		})
		a.stopEgressAudit()
		if a.heartbeatTransport != nil {
			a.heartbeatTransport.CloseIdleConnections()
		}
		a.guestTransport.CloseIdleConnections()
		if pool := a.standbyPool; pool != nil {
			pool.resources.SetStandbyEvictionSignal(nil)
			pool.engine.SetStandbySlotReclaimer(nil)
			// The monitor has stopped. Give retained births a final proof
			// attempt even if the previous sweep backed off.
			pool.mu.Lock()
			pool.nextProbe = time.Time{}
			pool.mu.Unlock()
			drainCtx, cancel := pool.drainContext()
			a.closeErr = pool.drain(drainCtx)
			// No monitor remains after Wait. Retry only pre-effect failures,
			// bounded by the original shutdown deadline.
			for errors.Is(a.closeErr, worker.ErrStandbyRetirementRetry) && drainCtx.Err() == nil {
				select {
				case <-drainCtx.Done():
				case <-time.After(100 * time.Millisecond):
					a.closeErr = pool.drain(drainCtx)
				}
			}
			cancel()
		}
		a.closeErr = errors.Join(a.closeErr, a.closeTelemetry(), a.replaceEventSink(nil), a.closeVolumeStages())
		if fc, ok := a.engine.(*worker.Firecracker); ok {
			a.closeErr = errors.Join(a.closeErr, fc.CloseSharedFS())
		}
		if a.volumeStore != nil {
			a.closeErr = errors.Join(a.closeErr, a.volumeStore.Close())
		}
		a.stopCustodyNotifications()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		a.closeErr = errors.Join(a.closeErr, a.retryPendingCustody(ctx))
		cancel()
		a.exitSummaries.close()
		a.closeErr = errors.Join(a.closeErr, a.journal.close())
	})
	return a.closeErr
}
