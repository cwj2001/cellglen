package worker

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

// RunIdentity is the native accepted-current-run v2 receipt, not an ownership ACK.
type RunIdentity struct {
	PID        uint32 `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
	UID        uint32 `json:"uid"`
}

// MemoryPolicy is an operator pool policy, never a tenant resource override.
type MemoryPolicy string

const (
	Guaranteed         MemoryPolicy = "guaranteed"
	MeasuredHeadroom   MemoryPolicy = "measured-headroom"
	systemReserveBytes int64        = 4 << 30

	// A Firecracker wave takes about 450–550 ms under load. Buffer bursts
	// across several waves, but shed new arrivals once the oldest wait hits the target.
	defaultStartupTargetSojourn = 2 * time.Second
	defaultStartupMaxSojourn    = 6 * time.Second
	defaultStartupQueueWaves    = 8
)

const (
	resourcePolicyDefinition   = "policy (id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL, pool INTEGER NOT NULL)"
	resourceResidentDefinition = "resident (sid TEXT PRIMARY KEY, bytes INTEGER NOT NULL CHECK(bytes>0), charged INTEGER NOT NULL CHECK(charged>=0 AND charged<=bytes), phase TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL, pid INTEGER NOT NULL DEFAULT 0, start_ticks INTEGER NOT NULL DEFAULT 0, uid INTEGER NOT NULL DEFAULT 0, exe_dev INTEGER NOT NULL DEFAULT 0, exe_ino INTEGER NOT NULL DEFAULT 0)"
	resourceMetadataDefinition = "metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
)

const (
	startupCleanupPendingReason = "startup-cleanup-pending"
	standbyNetworkOnlyReason    = "standby-network-before-spawn"
	startupCustodyPendingReason = "native-startup-identity-pending"
	startupCustodyUnknownReason = "native-startup-custody-unknown"
)

// NodeResourceConfig describes the single physical node/UID resource scope.
// StateDir must be persistent and shared by every template on that node.
type NodeResourceConfig struct {
	StateDir        string       `json:"stateDir"`
	MemoryPolicy    MemoryPolicy `json:"memoryPolicy"`
	MemoryPoolBytes int64        `json:"memoryPoolBytes"`
	// StartupCPUMilliPerVCPU reserves milliCPU per declared vCPU until startup
	// finishes. Zero defaults to 1000; this is independent of runtime ceilings.
	StartupCPUMilliPerVCPU int64 `json:"startupCPUMilliPerVCPU"`
	// StartupMemoryPercent forecasts startup RAM only in measured-headroom mode.
	// Zero defaults to 100; lower values deliberately oversubscribe declared RAM.
	StartupMemoryPercent int                    `json:"startupMemoryPercent"`
	StartupOverflow      *StartupOverflowConfig `json:"startupOverflow,omitempty"`
	// RuntimeCPU opts into a persistent, CPU-aware pool policy. Nil preserves
	// the legacy schema; an enrolled pool cannot be reopened without its policy.
	RuntimeCPU *RuntimeCPUConfig `json:"runtimeCPU,omitempty"`
	// AllowCrashRebootRebind lets startup retire CPU receipts from an earlier
	// boot without releasing the memory/disk reservations that still own files.
	AllowCrashRebootRebind bool `json:"-"`
	// Disk opts into hard per-sandbox and node-wide physical disk byte & inode
	// protection. Nil preserves legacy behavior (reporting "disk" unsupported).
	Disk *DiskQuotaConfig `json:"disk,omitempty"`
	// DiskIO throttles the backing block device for newly created runtime CPU groups.
	DiskIO *DiskIOLimits `json:"diskIO,omitempty"`
}

// StartupOverflowConfig bounds pre-native admission waits. Nil selects defaults.
type StartupOverflowConfig struct {
	Mode           string `json:"mode"`
	MaxQueued      int    `json:"maxQueued"`
	MaxWaitSeconds int    `json:"maxWaitSeconds"`
}

// NormalizeStartupOverflow checks an operator declaration without observing
// the node. Nil selects the automatic queue.
func NormalizeStartupOverflow(config *StartupOverflowConfig) (*StartupOverflowConfig, error) {
	if config == nil {
		return nil, nil
	}
	p := *config
	if p.Mode == "" {
		p.Mode = "queue"
	}
	if p.MaxWaitSeconds == 0 {
		p.MaxWaitSeconds = 30
	}
	if p.Mode != "queue" && p.Mode != "reject" {
		return nil, errors.New("startupOverflow.mode must be queue or reject")
	}
	if p.MaxQueued < 0 || p.MaxQueued > 10000 || p.Mode == "queue" && p.MaxQueued == 0 {
		return nil, errors.New("startupOverflow.maxQueued must be between 0 and 10000, and positive in queue mode")
	}
	if p.MaxWaitSeconds < 1 || p.MaxWaitSeconds > 300 {
		return nil, errors.New("startupOverflow.maxWaitSeconds must be between 1 and 300")
	}
	return &p, nil
}

// MaxSojourn is the wait limit after normalization. Only the automatic queue
// keeps MaxWaitSeconds at zero to select the default limit and sojourn target.
func (p StartupOverflowConfig) MaxSojourn() time.Duration {
	if p.MaxWaitSeconds == 0 && p.Mode == "queue" {
		return defaultStartupMaxSojourn
	}
	return time.Duration(p.MaxWaitSeconds) * time.Second
}

func (p StartupOverflowConfig) overTarget(oldestDeadline time.Time) bool {
	return p.MaxWaitSeconds == 0 && time.Until(oldestDeadline) <= defaultStartupMaxSojourn-defaultStartupTargetSojourn
}

var ErrResourceUnavailable = errors.New("node resources unavailable")

// ErrStartupCPUCapacity distinguishes an impossible demand from a temporarily
// full planning queue. Waiting for existing launches cannot make it fit.
var ErrStartupCPUCapacity = fmt.Errorf("%w: demand exceeds effective startup CPU capacity", ErrResourceUnavailable)

const (
	unconditionalStateReserveBytes  int64 = 64 << 20
	unconditionalStateReserveInodes int64 = 1024
	stateReserveReason                    = "state filesystem below 64MiB/1024-inode safety reserve"
)

func stateReserveLow(bytes, freeInodes, totalInodes int64) bool {
	return bytes < unconditionalStateReserveBytes || totalInodes > 0 && freeInodes < unconditionalStateReserveInodes
}

// memoryEnvelope keeps the host and shared ancestors separate from the one
// proven workload-only cgroup. The latter already excludes host headroom.
type memoryEnvelope struct {
	memory, memoryTotal                        int64
	dedicatedMemoryValid                       bool
	dedicatedMemoryAvail, dedicatedMemoryTotal int64
}

func (m *memoryEnvelope) applyLimit(limit, current int64, dedicated bool) {
	// Both raw counters are nonnegative int64s. Keep signed deficits when
	// memory.current exceeds a newly lowered maximum; never credit file cache.
	free := limit - current
	if dedicated {
		m.dedicatedMemoryValid = true
		m.dedicatedMemoryAvail, m.dedicatedMemoryTotal = free, limit
		return
	}
	m.memory = min(m.memory, free)
	m.memoryTotal = min(m.memoryTotal, limit)
}

func (m *memoryEnvelope) effectivePoolLimit() int64 {
	limit := saturatingSub(m.memoryTotal, systemReserveBytes)
	if m.dedicatedMemoryValid {
		limit = min(limit, m.dedicatedMemoryTotal)
	}
	return limit
}

func (m *memoryEnvelope) effectiveHeadroom() int64 {
	free := saturatingSub(m.memory, systemReserveBytes)
	if m.dedicatedMemoryValid {
		free = min(free, m.dedicatedMemoryAvail)
	}
	return free
}

type resourceFrame struct {
	memoryEnvelope
	at                time.Time
	capacity, freeCPU int64 // milliCPU, already excluding unreserved busy work
	disk              diskFrame
	err               error
	reason            string
	guestCreditReason string // Advisory only; withheld credit does not close admission.
	current, previous *linuxSnapshot
	physicalCapacity  int64
	stateAvailBytes   int64
	stateFreeInodes   int64
	stateTotalInodes  int64
	stateObserved     bool
}
type resourceReader interface {
	sample(time.Time, map[string]*startingRun) resourceFrame
	validate(RunIdentity, string) (executableIdentity, error)
}

type stateDirectorySampler interface {
	configureStateDir(string) error
	closeStateDir() error
}

type startingRun struct {
	identity   RunIdentity
	executable string
	runtimeCPU *RuntimeCPURun
	claimCPU   int64
}
type executableIdentity struct{ device, inode uint64 }
type resourceWaiter struct {
	ctx              context.Context
	trace            *phasetrace.Recorder
	sid, owner       string
	vcpus            int
	cpu, memory      int64
	declaredMemory   int64
	diskBytes        int64
	diskInodes       int64
	guestInodes      int64
	externalPersist  bool
	admitted         chan struct{}
	probe            chan struct{}
	probing          bool
	probeCancel      context.CancelFunc
	waitWriter       bool
	existingChecked  bool
	standbyWait      bool
	credit, previous residentReservation
	native           nativeOwner
	done             chan struct{}
	lease            *StartupClaim
	err              error
	deadline         time.Time
}

// result observes cancellation after admission, before transferring the claim.
func (w *resourceWaiter) result() (*StartupClaim, error) {
	if err := w.ctx.Err(); err != nil {
		if w.lease != nil {
			w.lease.Finish(false, false)
		}
		return nil, err
	}
	return w.lease, w.err
}

// NodeResources is an exclusive node authority, shared explicitly by all Workers.
// Close is called only after all Workers stop using it; closing never erases RAM promises.
type NodeResources struct {
	mu                          sync.Mutex
	cfg                         NodeResourceConfig
	identity                    string
	placementEpoch              string
	placementSequence           atomic.Uint64
	capacitySeq                 atomic.Uint64
	capacitySnapshot            atomic.Pointer[capacitySnapshot]
	db                          *sql.DB
	readDB                      *sql.DB
	batcher                     SQLiteBatcher
	inflight                    sync.WaitGroup
	lock                        *os.File
	reader                      resourceReader
	cadence                     time.Duration
	frame                       resourceFrame
	queue                       []*resourceWaiter
	starting                    map[string]*startingRun
	claims                      map[string]*StartupClaim
	nativeMu                    sync.RWMutex           // readers need not join admission; writers also hold mu
	native                      map[string]nativeOwner // both keys of each committed ownership record
	nativeSync                  func(*os.File) error
	knownResidents              map[string]bool
	fillingStandbys             map[string]standbyCharge // preparations still owned by the filler
	standbyFillPending          standbyCharge            // subset of pending resource amounts
	standbyFillCPU              int64
	standbyFillClaims           int64
	readyStandbys               map[string]evictableStandbyCharge
	evictableStandbys           map[string]evictableStandbyCharge
	evictableCharge             standbyCharge
	withdrawnStandbys           map[string]standbyCharge
	standbyRetirementOnly       map[string]bool // Anonymous retirement must retry; only proven settlement clears it.
	standbySettledAt            time.Time
	standbyEvictionSignal       func(error)
	standbySampleChanged        chan struct{}
	removing                    map[string]*residentRemoval
	indeterminateCustody        map[string]int64 // SID fenced; nonzero is the full RAM charge already accounted for in memory.
	rebootRetiredUnknownCustody map[string]bool
	pendingCustodyPromotions    map[string]string
	pendingFenceChecks          map[string]struct{}
	custodyNotifier             func(string)
	fencedCPUMilli              map[string]int64
	fencedCPU                   int64                // Reserved ceilings, never part of active startup CPU.
	startingIdentities          map[RunIdentity]bool // Includes in-flight registrations.
	committed, pending, cpu     int64
	activeClaims                int64 // CPU-bearing claims only; claims also holds settling SIDs.
	startupMu                   sync.Mutex
	startupSnapshot             atomic.Pointer[startupPressure]
	startupOverflow             atomic.Pointer[StartupOverflowConfig]
	startupActive               int64
	startupActiveCPU            int64
	startupCapacity             int64
	startupQueue                []*startupWaiter
	diskCommitSeq               uint64
	diskCommitBytes             int64
	diskCommitInodes            int64
	disk                        *diskQuotaResources
	committedDiskBytes          int64
	committedDiskInodes         int64
	pendingDiskBytes            int64
	pendingDiskInodes           int64
	committedCacheBytes         int64
	committedCacheInodes        int64
	unconsumedDiskBytes         int64
	unconsumedDiskInodes        int64
	ledgerErr                   error // latched on write/recovery failures; admission never queries diagnostics
	ledgerErrRecoverable        bool
	ledgerErrSeq                uint64
	observeLedgerErr            error // transient read-only error; cleared by a fresh healthy observe() tick
	observeLedgerErrSeq         uint64
	stop                        chan struct{}
	stopped                     chan struct{}
	closeOnce                   sync.Once
	closeErr                    error
	runtimeCPU                  *runtimeCPUResources
	resolveBackingDevice        func(string) (DeviceID, error)
	ownerClosed                 bool
}

// Called under mu or during exclusive recovery. A transient failure must never
// make an already structural failure recoverable, or hide a storage-full cause.
func (n *NodeResources) latchLedgerErrLocked(err error) {
	if err == nil {
		return
	}
	n.ledgerErrSeq++
	retryable := isRetryableLedgerError(err)
	if n.ledgerErr == nil {
		slog.Warn("node resource ledger unavailable; admission fenced", "error", err)
	} else if retryable && (!n.ledgerErrRecoverable || isSQLiteContentionError(err)) {
		return
	}
	n.ledgerErr, n.ledgerErrRecoverable = err, retryable
}

var errLedgerCommitUnproven = errors.New("ledger commit outcome is unproven")

// SQLite FULL and BUSY fail the transaction; the driver rolls back on a failed
// COMMIT. An I/O error carrying ENOSPC/EDQUOT at that boundary is not by itself
// evidence of rollback. Keep the ledger fenced unless the outcome is proven.
func ledgerCommitOutcome(err error, writesComplete bool) error {
	if writesComplete && IsStorageFullError(err) && !isSQLiteFullResult(err) {
		return errors.Join(errLedgerCommitUnproven, err)
	}
	return err
}

// SetBackingDeviceResolver overrides backing-device discovery for new runs.
// Passing nil restores the platform resolver.
func (n *NodeResources) SetBackingDeviceResolver(resolve func(string) (DeviceID, error)) {
	n.mu.Lock()
	n.resolveBackingDevice = resolve
	n.mu.Unlock()
}

func (n *NodeResources) resolveDevice(owner string) (DeviceID, error) {
	n.mu.Lock()
	resolve := n.resolveBackingDevice
	n.mu.Unlock()
	if resolve == nil {
		resolve = ResolveBackingBlockDevice
	}
	return resolve(owner)
}

// StartupCPUDemand is the startup reservation shared by execution and placement.
// vCPUs is the validated declared vCPU count, not a running CPU ceiling.
func (n *NodeResources) StartupCPUDemand(vCPUs int) int64 {
	return int64(vCPUs) * n.cfg.StartupCPUMilliPerVCPU
}

// StartupMemoryDemand forecasts validated positive, MiB-aligned declared RAM.
// percent must be the normalized or advertised value in the range 1–100.
func StartupMemoryDemand(declaredBytes int64, percent int) int64 {
	if declaredBytes <= 0 {
		return declaredBytes
	}
	// Divide before multiplying so even the largest declared geometry is safe.
	scaled := declaredBytes/100*int64(percent) + (declaredBytes%100*int64(percent)+99)/100
	return ((scaled-1)/(1<<20) + 1) << 20
}

// StartupMemoryPercent is the node-authoritative normalized startup forecast.
func (n *NodeResources) StartupMemoryPercent() int { return n.cfg.StartupMemoryPercent }

// MemoryPoolBytes returns the assigned pool fixed by the persisted memory policy at open.
func (n *NodeResources) MemoryPoolBytes() int64 { return n.cfg.MemoryPoolBytes }

// StartupOverflow returns the normalized node-authoritative queue policy.
func (n *NodeResources) StartupOverflow() StartupOverflowConfig {
	if p := n.startupOverflow.Load(); p != nil {
		return *p
	}
	return *n.cfg.StartupOverflow
}

// PrepareStartupOverflow validates a replacement without changing either
// queue. Existing waiters keep the time budget under which they were admitted.
func (n *NodeResources) PrepareStartupOverflow(config *StartupOverflowConfig, override bool) (func(), error) {
	var p *StartupOverflowConfig
	if override {
		var err error
		p, err = NormalizeStartupOverflow(config)
		if err != nil {
			return nil, err
		}
		if p == nil {
			p = n.automaticStartupOverflow()
		}
	}
	return func() { n.startupOverflow.Store(p) }, nil
}

func (n *NodeResources) automaticStartupOverflow() *StartupOverflowConfig {
	return &StartupOverflowConfig{Mode: "queue", MaxQueued: min(10000, defaultStartupQueueWaves*n.MaxConcurrentStarts())}
}

// MaxConcurrentStarts is the pipeline limit for one-vCPU starts. The pipeline
// is independent of the authoritative FIFO for actual resource reservations.
func (n *NodeResources) MaxConcurrentStarts() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return max(1, int(n.frame.capacity/max(1, n.cfg.StartupCPUMilliPerVCPU)))
}

type startupWaiter struct {
	ctx      context.Context
	cpu      int64
	deadline time.Time
	done     chan struct{}
	err      error
}

var errResourcesClosed = errors.New("node resource authority closed")

// AcquireStartupSlot bounds planning and admission before any durable claim.
// Releasing a slot never releases a resident or an actual startup reservation.
func (n *NodeResources) AcquireStartupSlot(ctx context.Context, cpuMilli int64) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	perCPU := max(1, n.cfg.StartupCPUMilliPerVCPU)
	n.startupMu.Lock()
	defer n.startupMu.Unlock()
	policy := n.StartupOverflow()
	s := n.capacitySnapshot.Load()
	n.startupCapacity = s.startupBudget(perCPU)
	select {
	case <-n.stop:
		return nil, errResourcesClosed
	default:
	}
	if n.startupCapacity == 0 || s.fencedCPU != 0 && cpuMilli > n.startupCapacity {
		return nil, ErrStartupCPUCapacity
	}
	demand := min(max(cpuMilli, perCPU), n.startupCapacity)
	if len(n.startupQueue) == 0 && demand <= n.startupCapacity-n.startupActiveCPU {
		n.startupActive++
		n.startupActiveCPU += demand
		n.publishStartupLocked()
		return n.startupRelease(demand), nil
	}
	if policy.Mode != "queue" || len(n.startupQueue) >= policy.MaxQueued ||
		len(n.startupQueue) > 0 && policy.overTarget(n.startupQueue[0].deadline) {
		return nil, ErrResourceUnavailable
	}
	w := &startupWaiter{ctx: ctx, cpu: demand, deadline: time.Now().Add(policy.MaxSojourn()), done: make(chan struct{})}
	n.startupQueue = append(n.startupQueue, w)
	n.publishStartupLocked()
	n.startupMu.Unlock()
	timer := time.NewTimer(time.Until(w.deadline))
	defer timer.Stop()
	select {
	case <-w.done:
	case <-ctx.Done():
	case <-timer.C:
	}
	n.startupMu.Lock()
	select {
	case <-w.done:
		// The grant or refusal won the race with the timer.
	default:
		for i, queued := range n.startupQueue {
			if queued == w {
				n.startupQueue = append(n.startupQueue[:i], n.startupQueue[i+1:]...)
				break
			}
		}
		n.drainStartupLocked()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, ErrResourceUnavailable
	}
	if w.err != nil {
		return nil, w.err
	}
	if err := ctx.Err(); err != nil {
		n.startupActive--
		n.startupActiveCPU -= w.cpu
		n.drainStartupLocked()
		return nil, err
	}
	return n.startupRelease(w.cpu), nil
}

func (n *NodeResources) startupRelease(cpu int64) func() {
	return sync.OnceFunc(func() {
		n.startupMu.Lock()
		n.startupActive--
		n.startupActiveCPU -= cpu
		n.drainStartupLocked()
		n.startupMu.Unlock()
	})
}

func (s *capacitySnapshot) startupBudget(perCPU int64) int64 {
	if s.capacity <= 0 && s.fencedCPU == 0 {
		return perCPU // Preserve the planning slot before the first CPU sample.
	}
	return max(0, saturatingSub(s.capacity, s.fencedCPU))
}

func (n *NodeResources) drainStartupLocked() {
	defer n.publishStartupLocked()
	s := n.capacitySnapshot.Load()
	n.startupCapacity = s.startupBudget(max(1, n.cfg.StartupCPUMilliPerVCPU))
	for len(n.startupQueue) != 0 {
		w := n.startupQueue[0]
		select {
		case <-n.stop:
			w.err = errResourcesClosed
		default:
			w.err = w.ctx.Err()
			if w.err == nil && s.fencedCPU != 0 && w.cpu > n.startupCapacity {
				w.err = ErrStartupCPUCapacity
			} else if w.err == nil && !time.Now().Before(w.deadline) {
				w.err = ErrResourceUnavailable
			}
		}
		if w.err == nil {
			cpu := min(w.cpu, n.startupCapacity)
			if cpu > n.startupCapacity-n.startupActiveCPU {
				return
			}
			w.cpu = cpu
			n.startupActive++
			n.startupActiveCPU += cpu
		}
		n.startupQueue[0] = nil
		n.startupQueue = n.startupQueue[1:]
		close(w.done)
	}
}

func NewNodeResources(c NodeResourceConfig) (*NodeResources, error) {
	if err := validateRuntimeCPUConfig(c); err != nil {
		return nil, err
	}
	if err := validateDiskQuotaConfig(c); err != nil {
		return nil, err
	}
	reader, err := newLinuxResourceReader()
	if err != nil {
		return nil, err
	}
	return openNodeResources(c, reader, 100*time.Millisecond)
}

func openNodeResources(c NodeResourceConfig, reader resourceReader, cadence time.Duration) (*NodeResources, error) {
	c.RuntimeCPU = cloneRuntimeCPUConfig(c.RuntimeCPU)
	c.Disk = cloneDiskQuotaConfig(c.Disk)
	if err := validateRuntimeCPUConfig(c); err != nil {
		return nil, err
	}
	if err := validateDiskQuotaConfig(c); err != nil {
		return nil, err
	}
	if err := normalizeResourceFields(&c); err != nil {
		return nil, err
	}
	n := &NodeResources{cfg: c, reader: reader, cadence: cadence}
	if c.RuntimeCPU != nil {
		root, err := OpenRuntimeCPURoot(c.RuntimeCPU.Root)
		if err != nil {
			return nil, err
		}
		n.runtimeCPU = &runtimeCPUResources{root: root, receipt: root.Receipt(), runs: make(map[string]*RuntimeCPURun)}
		if err := n.validateRuntimeCPUCapacity(); err != nil {
			root.Close()
			return nil, err
		}
	}
	if err := n.openResourceLedger(); err != nil {
		return nil, err
	}
	return n, nil
}

// Open the exclusive authority only after establishing the host resource scope.
// Recover all durable promises before publishing capacity or starting sampling.
func (n *NodeResources) openResourceLedger() (err error) {
	defer func() {
		if err != nil {
			n.closeRuntimeCPU()
			n.closeDiskQuota()
			n.closeStateDir()
		}
	}()
	var placementEpoch [16]byte
	if _, err := rand.Read(placementEpoch[:]); err != nil {
		return errors.New("cannot generate node resource observation epoch")
	}
	n.placementEpoch = fmt.Sprintf("%x", placementEpoch)
	n.starting = make(map[string]*startingRun)
	n.claims = make(map[string]*StartupClaim)
	n.stop, n.stopped = make(chan struct{}), make(chan struct{})
	c := &n.cfg
	if err := privateDir(c.StateDir); err != nil {
		return err
	}
	if sampler, ok := n.reader.(stateDirectorySampler); ok {
		if err := sampler.configureStateDir(c.StateDir); err != nil {
			return err
		}
	}
	var initialDiskFrame diskFrame
	if c.Disk != nil {
		mon, df, err := openDiskDomainMonitor(c.Disk.Root, c.StateDir)
		if err != nil {
			return err
		}
		n.disk = &diskQuotaResources{monitor: mon, rootID: mon.rootID, stateID: mon.stateID, sameFS: mon.sameFS}
		initialDiskFrame = df
		if configurable, ok := n.reader.(interface{ configureDiskMonitor(*diskDomainMonitor) }); ok {
			configurable.configureDiskMonitor(mon)
		}
	}
	flags := os.O_RDWR | unix.O_NOFOLLOW | os.O_CREATE
	lock, err := os.OpenFile(filepath.Join(c.StateDir, "authority.lock"), flags, 0600)
	if err != nil {
		return errors.New("cannot open node resource authority lock")
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	st, err := lock.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return errors.New("node resource authority lock must be private regular0600")
	}
	var lockStat unix.Stat_t
	if unix.Fstat(int(lock.Fd()), &lockStat) != nil || lockStat.Uid != uint32(os.Geteuid()) {
		return errors.New("node resource authority lock owner mismatch")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("another node resource authority owns stateDir")
	}
	dbPath := filepath.Join(c.StateDir, "resources.sqlite")
	f, err := os.OpenFile(dbPath, flags, 0600)
	if err != nil {
		return errors.New("cannot open node resource ledger")
	}
	f.Close()
	f, err = privateFile(dbPath, 0600)
	if err != nil {
		return err
	}
	f.Close()
	u := url.URL{Scheme: "file", Path: dbPath}
	db, err := sql.Open("sqlite3", u.String()+"?_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on&_busy_timeout=10000&_txlock=immediate")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	n.db = db
	n.lock = lock
	if n.runtimeCPU != nil {
		if err = n.pinRuntimeCPUAuthority(); err != nil {
			return err
		}
	}
	err = n.withPolicyTx(func(tx *sql.Tx) error {
		return n.prepareResourcePolicies(tx, initialDiskFrame)
	})
	if err != nil {
		return err
	}
	if err = n.loadNativeBindings(context.Background()); err != nil {
		return err
	}
	if c.Disk != nil {
		if err = n.checkpointDiskPolicy(); err != nil {
			return err
		}
	}
	if n.runtimeCPU != nil {
		if err = n.checkpointRuntimeCPUPolicy(); err != nil {
			return err
		}
		if err = n.recoverRuntimeCPUCustody(); err != nil {
			return err
		}
	}
	if n.cfg.StartupOverflow == nil {
		n.cfg.StartupOverflow = n.automaticStartupOverflow()
	}
	n.readDB, err = OpenSQLiteWALReader(u)
	if err != nil {
		return err
	}
	n.publishCapacityLocked()
	go n.observe()
	return nil
}

type policyDB interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
	Exec(string, ...any) (sql.Result, error)
}

// The ledger is opened with _txlock=immediate. Enrollment, drain checks,
// policy replacements and commitment reads share one snapshot and commit.
// A later rejection (including an over-budget cache) rolls back every policy.
func (n *NodeResources) withPolicyTx(apply func(*sql.Tx) error) error {
	// Policy transactions run only during exclusive open. Do not cache a
	// proof from the transaction: a later policy check must see its outcome.
	if n.runtimeCPU != nil {
		n.runtimeCPU.policyVerified.Store(false)
	}
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := apply(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (n *NodeResources) prepareResourcePolicies(tx *sql.Tx, initialDiskFrame diskFrame) error {
	policyMode := "mode"
	if n.runtimeCPU != nil {
		policyMode = "memory_mode"
		if err := n.prepareRuntimeCPUPolicy(tx); err != nil {
			return err
		}
	} else if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS " + resourcePolicyDefinition + "; CREATE TABLE IF NOT EXISTS " + resourceResidentDefinition); err != nil {
		return err
	}
	var mode string
	var pool int64
	err := tx.QueryRow("SELECT "+policyMode+",pool FROM policy WHERE id=1").Scan(&mode, &pool)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if n.runtimeCPU != nil && err == nil && pool == 0 {
		var retained int
		if err = tx.QueryRow("SELECT (SELECT COUNT(*) FROM resident)+(SELECT COUNT(*) FROM runtime_cpu_run)").Scan(&retained); err != nil || retained != 0 {
			return errors.New("runtimeCPU initial pool assignment has unexpected retained custody")
		}
		err = sql.ErrNoRows
	}
	// Legacy readers must refuse the CPU-aware schema before sampling.
	n.frame = n.reader.sample(time.Now(), n.starting)
	if n.cfg.Disk != nil && !n.frame.disk.observed {
		n.frame.disk = initialDiskFrame
	}
	if err == nil {
		if err = n.reopenMemoryPolicy(tx, policyMode, mode, pool); err != nil {
			return err
		}
	} else {
		pool = n.cfg.MemoryPoolBytes
		if pool == 0 {
			pool = n.frame.effectiveHeadroom()
		}
		if pool <= 0 {
			return errors.New("initial node memory headroom does not exceed 4GiB system reserve; configure an assigned pool only with adequate headroom")
		}
		if pool > n.frame.effectivePoolLimit() {
			return errors.New("initial assigned memory pool exceeds total memory limit minus reserve")
		}
		n.cfg.MemoryPoolBytes = pool
		if n.runtimeCPU != nil {
			err = n.assignRuntimeCPUPool(tx)
		} else {
			_, err = tx.Exec("INSERT INTO policy(id,mode,pool) VALUES(1,?,?)", string(n.cfg.MemoryPolicy), pool)
		}
		if err != nil {
			return err
		}
	}
	if err = tx.QueryRow("SELECT COALESCE(SUM(charged),0) FROM resident").Scan(&n.committed); err != nil {
		return err
	}
	if n.cfg.Disk != nil {
		if err = n.prepareDiskQuotaPolicy(tx); err != nil {
			return err
		}
		if err = n.loadDiskCommitments(tx); err != nil {
			return err
		}
	} else if err = refuseEnrolledDiskWithoutConfig(tx); err != nil {
		return err
	}
	n.identity, err = persistentIdentity(tx)
	if err != nil {
		return err
	}
	return n.loadCustodyFences(tx)
}

func (n *NodeResources) loadCustodyFences(tx *sql.Tx) error {
	// An unfinished native intent without a verified birth is also the durable
	// fallback if SQLite could not record a later identity rejection.
	// Only the original owner authenticated by prepareRuntimeCPUPolicy can
	// use a reboot retirement. Its artifacts remain charged until removal.
	rows, err := tx.Query(`SELECT sid,bytes,charged,
		? AND EXISTS (SELECT 1 FROM metadata m WHERE m.key=?||resident.sid AND m.value=resident.owner)
		FROM resident WHERE reason IN (?,?) OR (phase='native-starting' AND reason IN (?,?) AND (pid=0 OR start_ticks=0))`,
		n.runtimeCPU != nil && n.cfg.AllowCrashRebootRebind, runtimeCPURebootKey,
		startupCustodyUnknownReason, runtimeCPUCustodyUnknownReason, startupCustodyPendingReason, standbyNetworkOnlyReason)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		var declared, charged int64
		var retired bool
		if err := rows.Scan(&sid, &declared, &charged, &retired); err != nil {
			return err
		}
		if retired {
			// Reboot ended the old execution, not the need for a guarded
			// proof of the current slot before the agent can release volumes.
			if n.rebootRetiredUnknownCustody == nil {
				n.rebootRetiredUnknownCustody = make(map[string]bool)
			}
			n.rebootRetiredUnknownCustody[sid] = true
			continue
		}
		// CPU recovery authenticates the original, possibly scaled, limit
		// before any capacity is published.
		n.fenceCustodyLocked(sid, declared, charged)
	}
	return rows.Err()
}

func (n *NodeResources) reopenMemoryPolicy(tx *sql.Tx, modeColumn, oldMode string, oldPool int64) error {
	mode, pool := string(n.cfg.MemoryPolicy), n.cfg.MemoryPoolBytes
	// An unchanged pool may exceed the current limit or have outstanding debt.
	// Preserve that custody across reopen so absence can still be settled.
	if pool == 0 || pool == oldPool {
		pool = oldPool
	} else if pool > n.frame.effectivePoolLimit() {
		return errors.New("explicit assigned memory pool exceeds current total memory limit minus reserve")
	}
	n.cfg.MemoryPoolBytes = pool
	if mode == oldMode && pool == oldPool {
		return nil
	}
	update := "UPDATE policy SET " + modeColumn + "=?,pool=? WHERE id=1 AND " + modeColumn + "=? AND pool=?"
	if pool < oldPool || mode != oldMode {
		changed, err := updateDrainedPolicy(tx, update, "", mode, pool, oldMode, oldPool)
		if err != nil {
			return err
		}
		if !changed {
			return errors.New("memory pool shrink or policy change requires explicit drain of all tracked sandboxes; original policy retained")
		}
		return nil
	}
	result, err := tx.Exec(update, mode, pool, oldMode, oldPool)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("memory policy changed during reopen")
	}
	return nil
}

// updateDrainedPolicy is only for exclusive open. An immediate transaction
// holds the schema stable from optional-table discovery through the UPDATE.
// Test each ledger independently: an orphan still represents custody.
func updateDrainedPolicy(tx policyDB, update, requiredTable string, args ...any) (bool, error) {
	var disk, cpu, metadata bool
	if err := tx.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name='disk_resident' COLLATE NOCASE),
		EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name='runtime_cpu_run' COLLATE NOCASE),
		EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name='metadata' COLLATE NOCASE)`).Scan(&disk, &cpu, &metadata); err != nil {
		return false, err
	}
	update += " AND (SELECT COUNT(*) FROM resident)=0"
	if metadata {
		update += " AND NOT EXISTS(SELECT 1 FROM metadata WHERE " + nativeCustodySQL + ")"
	}
	if disk || requiredTable == "disk_resident" {
		update += " AND (SELECT COUNT(*) FROM disk_resident)=0"
	}
	if cpu || requiredTable == "runtime_cpu_run" {
		update += " AND (SELECT COUNT(*) FROM runtime_cpu_run)=0"
	}
	result, err := tx.Exec(update, args...)
	if err != nil {
		return false, err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return false, err
	}
	return true, nil
}

var poolUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Identity identifies this persistent physical pool, not a Worker or native home.
// It remains unchanged by policy changes, restarts, and normal authority Close.
func (n *NodeResources) Identity() string { return n.identity }

// BatchStats returns the cumulative write batch statistics for the resource ledger.
func (n *NodeResources) BatchStats() SQLiteBatchStats { return n.batcher.Stats() }

func persistentIdentity(db policyDB) (string, error) {
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS " + resourceMetadataDefinition); err != nil {
		return "", errors.New("cannot open node resource identity metadata")
	}
	var identity string
	err := db.QueryRow("SELECT value FROM metadata WHERE key='pool_uuid'").Scan(&identity)
	if errors.Is(err, sql.ErrNoRows) {
		var random [16]byte
		if _, err = rand.Read(random[:]); err != nil {
			return "", errors.New("cannot generate node resource pool identity")
		}
		random[6] = random[6]&0x0f | 0x40
		random[8] = random[8]&0x3f | 0x80
		identity = fmt.Sprintf("%x-%x-%x-%x-%x", random[:4], random[4:6], random[6:8], random[8:10], random[10:])
		if _, err = db.Exec("INSERT INTO metadata(key,value) VALUES('pool_uuid',?)", identity); err != nil {
			return "", errors.New("cannot persist node resource pool identity")
		}
	} else if err != nil {
		return "", errors.New("cannot read node resource pool identity")
	}
	if !poolUUID.MatchString(identity) {
		return "", errors.New("invalid persisted node resource pool identity")
	}
	return identity, nil
}

func (n *NodeResources) readHandle() *sql.DB {
	if n.readDB != nil {
		return n.readDB
	}
	return n.db
}

// Called with mu held. Close takes the same lock before closing stop, so no
// positive Add can race the shutdown Wait after the last operation finishes.
func (n *NodeResources) beginWorkLocked() error {
	select {
	case <-n.stop:
		return errResourcesClosed
	default:
		n.inflight.Add(1)
		return nil
	}
}

func (n *NodeResources) observe() {
	defer close(n.stopped)
	timer := time.NewTicker(n.cadence)
	defer timer.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-timer.C:
		}
		n.observeSample()
	}
}

func (n *NodeResources) retryPendingLedgerSettlements() {
	type promotion struct {
		sid, reason    string
		custody, check bool
		guard          *residentRemoval
	}
	var claims []*StartupClaim
	var promotions []promotion
	n.mu.Lock()
	select {
	case <-n.stop:
		n.mu.Unlock()
		return
	default:
	}
	if n.ledgerErr == nil {
		n.mu.Unlock()
		return
	}
	for _, c := range n.claims {
		if c.retryFinish {
			claims = append(claims, c)
		}
	}
	collect := func(pending map[string]string, custody bool) {
		for sid, reason := range pending {
			if n.claims[sid] == nil && !n.removingLocked(sid) {
				_, check := n.pendingFenceChecks[sid]
				promotions = append(promotions, promotion{sid, reason, custody, check, n.guardRemovalLocked(sid)})
			}
		}
	}
	collect(n.pendingCustodyPromotions, true)
	if n.runtimeCPU != nil {
		collect(n.runtimeCPU.pendingRetirementCharges, false)
	}
	for sid := range n.pendingFenceChecks {
		if n.claims[sid] == nil && !n.removingLocked(sid) {
			promotions = append(promotions, promotion{sid: sid, check: true, guard: n.guardRemovalLocked(sid)})
		}
	}
	n.mu.Unlock()
	for _, c := range claims {
		_ = c.Finish(false, false)
	}
	for _, p := range promotions {
		p.guard.mu.Lock()
		if p.check {
			_ = n.checkRuntimeCPUFence(p.sid)
		}
		if p.custody {
			_ = n.settleCustodyPromotion(p.sid, p.reason)
		} else if p.reason != "" {
			_ = n.settleRuntimeCPURetirementCharge(p.sid, p.reason)
		}
		p.guard.mu.Unlock()
		n.mu.Lock()
		n.releaseRemovalLocked(p.sid)
		n.mu.Unlock()
	}
}

func (n *NodeResources) observeSample() {
	n.retryPendingLedgerSettlements()
	n.mu.Lock()
	select {
	case <-n.stop:
		n.mu.Unlock()
		return
	default:
	}
	runs := maps.Clone(n.starting)
	seq, bytes, inodes := n.diskCommitSeq, n.diskCommitBytes, n.diskCommitInodes
	ledgerSeq, observeLedgerSeq := n.ledgerErrSeq, n.observeLedgerErrSeq
	checkWriter := n.ledgerErrRecoverable && n.ledgerCanRecoverLocked()
	n.mu.Unlock()

	frame := n.reader.sample(time.Now(), runs)
	var pool, charge int64
	probeErr := n.readHandle().QueryRow("SELECT pool,COALESCE((SELECT charged FROM resident LIMIT 1),0) FROM policy WHERE id=1").Scan(&pool, &charge)
	if probeErr == nil && n.cfg.Disk != nil {
		probeErr = n.readHandle().QueryRow("SELECT pool_bytes FROM disk_policy WHERE id=1").Scan(&pool)
	}
	var charges ledgerCharges
	recoveryErr := probeErr
	checkWriter = checkWriter && probeErr == nil && frame.stateObserved &&
		!stateReserveLow(frame.stateAvailBytes, frame.stateFreeInodes, frame.stateTotalInodes)
	if checkWriter {
		charges, recoveryErr = n.probeLedgerWriter()
	}

	n.mu.Lock()
	if n.diskCommitSeq != seq {
		frame.disk.availBytes = max(0, frame.disk.availBytes-(n.diskCommitBytes-bytes))
		frame.disk.freeInodes = max(0, frame.disk.freeInodes-(n.diskCommitInodes-inodes))
	}
	n.frame = frame.withoutDepartedRuns(n.starting, runs)
	if errors.Is(frame.err, ErrRuntimeCPUUnsupported) {
		n.latchLedgerErrLocked(frame.err)
	}
	// A successful probe must not clear a Status failure recorded during the sample.
	if n.observeLedgerErrSeq == observeLedgerSeq || probeErr != nil {
		n.observeLedgerErr = probeErr
	}
	if n.ledgerErrRecoverable && n.ledgerErrSeq == ledgerSeq {
		if recoveryErr != nil {
			// Contention cannot settle the storage-full latch. Keep admission
			// closed and let the next sample attempt recovery again.
			if !isSQLiteContentionError(recoveryErr) {
				n.latchLedgerErrLocked(recoveryErr)
			}
		} else if checkWriter && n.ledgerCanRecoverLocked() && charges.coveredBy(n) {
			n.ledgerErr, n.ledgerErrRecoverable = nil, false
			slog.Info("node resource ledger writer recovered; admission reopened")
		}
	}
	n.publishCapacityLocked()
	if !n.standbySettledAt.IsZero() {
		s := n.capacitySnapshot.Load()
		if s.at.After(n.standbySettledAt) && s.standbyPhysicalFresh() {
			n.standbySettledAt = time.Time{}
		}
	}
	if n.standbySampleChanged != nil {
		close(n.standbySampleChanged)
		n.standbySampleChanged = nil
	}
	n.drainLocked()
	n.startupMu.Lock()
	n.drainStartupLocked()
	n.startupMu.Unlock()
	n.mu.Unlock()
}

func (n *NodeResources) ledgerCanRecoverLocked() bool {
	return len(n.claims) == 0 && len(n.removing) == 0 && len(n.pendingCustodyPromotions) == 0 && len(n.pendingFenceChecks) == 0 &&
		(n.runtimeCPU == nil || len(n.runtimeCPU.pendingRetirementCharges) == 0)
}

type ledgerCharges struct {
	memory, diskBytes, diskInodes, cacheBytes, cacheInodes int64
	unconsumedBytes, unconsumedInodes                      int64
}

// Never drop a retained charge on ambiguous settlement. Reopen only when the
// existing accounting already covers the durable commitment in every domain.
func (c ledgerCharges) coveredBy(n *NodeResources) bool {
	return c.memory <= n.committed && c.diskBytes <= n.committedDiskBytes && c.diskInodes <= n.committedDiskInodes &&
		c.cacheBytes <= n.committedCacheBytes && c.cacheInodes <= n.committedCacheInodes &&
		c.unconsumedBytes <= n.unconsumedDiskBytes && c.unconsumedInodes <= n.unconsumedDiskInodes
}

func (n *NodeResources) probeLedgerWriter() (ledgerCharges, error) {
	var c ledgerCharges
	err := n.batcher.Do(context.Background(), n.db, func(tx *sql.Tx) error {
		if err := tx.QueryRow("SELECT COALESCE(SUM(charged),0) FROM resident").Scan(&c.memory); err != nil {
			return err
		}
		if n.cfg.Disk != nil {
			var diskBytes, diskInodes, cacheBytes, cacheInodes int64
			if err := tx.QueryRow(`SELECT COALESCE(SUM(disk_bytes),0),COALESCE(SUM(disk_inodes),0),
				COALESCE(SUM(disk_bytes-allocated_bytes),0),COALESCE(SUM(disk_inodes-allocated_inodes),0)
				FROM disk_resident`).Scan(&c.diskBytes, &c.diskInodes, &diskBytes, &diskInodes); err != nil {
				return err
			}
			if err := tx.QueryRow(`SELECT COALESCE(SUM(bytes),0),COALESCE(SUM(inodes),0),
				COALESCE(SUM(bytes-allocated_bytes),0),COALESCE(SUM(inodes-allocated_inodes),0)
				FROM disk_cache`).Scan(&c.cacheBytes, &c.cacheInodes, &cacheBytes, &cacheInodes); err != nil {
				return err
			}
			c.unconsumedBytes = saturatingAdd(diskBytes, cacheBytes)
			c.unconsumedInodes = saturatingAdd(diskInodes, cacheInodes)
		}
		_, err := tx.Exec(`INSERT INTO metadata(key,value) VALUES('ledger_health_seq','1')
			ON CONFLICT(key) DO UPDATE SET value=CAST(value AS INTEGER)+1`)
		return err
	})
	return c, err
}

func (n *NodeResources) closeStateDir() error {
	if sampler, ok := n.reader.(stateDirectorySampler); ok {
		return sampler.closeStateDir()
	}
	return nil
}

func (n *NodeResources) Close() error {
	n.closeOnce.Do(func() {
		n.mu.Lock()
		close(n.stop)
		for _, w := range n.queue {
			if w.probeCancel != nil {
				w.probeCancel()
			}
			w.err = errResourcesClosed
			close(w.done)
		}
		n.queue = nil
		n.publishCapacityLocked()
		n.mu.Unlock()
		n.startupMu.Lock()
		n.drainStartupLocked()
		n.startupMu.Unlock()
		<-n.stopped
		n.inflight.Wait()
		n.mu.Lock()
		defer n.mu.Unlock()
		// Close only this reference. IMPORT may retain the same flock OFD in
		// a child; LOCK_UN here would incorrectly unlock every duplicate.
		n.ownerClosed = true
		if n.readDB != nil {
			n.closeErr = n.readDB.Close()
		}
		n.closeErr = errors.Join(n.closeErr, n.closeRuntimeCPU(), n.closeDiskQuota(), n.closeStateDir(), n.db.Close(), n.lock.Close())
	})
	return n.closeErr
}

// Acquire reserves startup CPU and forecast RAM before any native creation.
// memory is the declared geometry; guaranteed RAM remains durable until absence.
// On a disk-quota-enrolled authority, callers must use AcquireWithDisk.
func (n *NodeResources) Acquire(ctx context.Context, sid, owner string, cpu, memory int64) (*StartupClaim, error) {
	return n.AcquireWithDisk(ctx, sid, owner, cpu, memory, 0, 0)
}

// AcquireWithDisk atomically reserves startup CPU, forecast RAM, rootfs bytes
// and host inodes. An optional verified guest inode count is persisted with
// the reservation, without charging it against the host inode pool.
func (n *NodeResources) AcquireWithDisk(ctx context.Context, sid, owner string, cpu, memory, rootfsBytes, diskInodes int64, guestInodes ...int64) (*StartupClaim, error) {
	return n.acquireWithDisk(ctx, sid, owner, 1, cpu, memory, rootfsBytes, 0, diskInodes, guestInodes...)
}

// Only the guest rootfs is geometry-limited. Queue and persist the entire
// private reservation so overlays compete for the same physical headroom.
func (n *NodeResources) acquireWithDisk(ctx context.Context, sid, owner string, vcpus int, cpu, memory, rootfsBytes, extraBytes, diskInodes int64, guestInodes ...int64) (*StartupClaim, error) {
	return n.acquireRun(ctx, nativeOwner{}, sid, owner, vcpus, cpu, memory, rootfsBytes, extraBytes, diskInodes, guestInodes...)
}

func (n *NodeResources) acquireRun(ctx context.Context, native nativeOwner, sid, owner string, vcpus int, cpu, memory, rootfsBytes, extraBytes, diskInodes int64, guestInodes ...int64) (*StartupClaim, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var guest int64
	if len(guestInodes) == 1 {
		guest = guestInodes[0]
	}
	if len(guestInodes) > 1 || guest < 0 || n.cfg.Disk == nil && guest != 0 || n.cfg.Disk != nil && guest > n.cfg.Disk.MaxSandboxInodes {
		return nil, errors.New("invalid sandbox guest inode demand")
	}
	if !identifier.MatchString(sid) || !filepath.IsAbs(owner) || cpu <= 0 || memory <= 0 || rootfsBytes < 0 || extraBytes < 0 || diskInodes < 0 {
		return nil, errors.New("invalid node resource demand")
	}
	if n.cfg.Disk != nil && (rootfsBytes <= 0 || diskInodes <= 0) {
		return nil, errors.New("disk quota authority requires positive sandbox disk byte and inode demands")
	}
	diskBytes := saturatingAdd(rootfsBytes, extraBytes)
	if n.cfg.Disk == nil && (diskBytes != 0 || diskInodes != 0) {
		return nil, errors.New("disk resource demand supplied to authority without disk quota")
	}
	declaredMemory := memory
	memory = StartupMemoryDemand(memory, n.cfg.StartupMemoryPercent)
	trace := phasetrace.FromContext(ctx)
	// An independently leased writer (e.g. ledger maintenance) is not a
	// group commit. Keep the FIFO head unreserved until that lease returns.
	waitWriter := n.batcher.writerLeased(n.db)
	n.mu.Lock()
	select {
	case <-n.stop:
		n.mu.Unlock()
		return nil, errors.New("node resource authority closed")
	default:
	}
	if n.nativeCustodyFencedLocked(sid) || n.rebootRetiredUnknownCustody[sid] {
		n.mu.Unlock()
		return nil, errIndeterminateCustody
	}
	if cpu > max(0, saturatingSub(n.frame.capacity, n.fencedCPU)) {
		n.mu.Unlock()
		return nil, ErrStartupCPUCapacity
	}
	if memory > n.cfg.MemoryPoolBytes {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: demand exceeds assigned node memory pool", ErrResourceUnavailable)
	}
	if n.cfg.Disk != nil {
		if rootfsBytes > n.cfg.Disk.MaxSandboxDiskBytes {
			n.mu.Unlock()
			return nil, fmt.Errorf("%w: sandbox disk demand exceeds configured maxSandboxDiskBytes", ErrResourceUnavailable)
		}
		if diskBytes > n.cfg.Disk.PoolBytes || diskInodes > n.cfg.Disk.InodePool {
			n.mu.Unlock()
			return nil, fmt.Errorf("%w: demand exceeds assigned node disk or inode pool", ErrResourceUnavailable)
		}
	}
	if native.State == nativeFilling {
		w := resourceWaiter{
			ctx: ctx, trace: trace, native: native, sid: sid, owner: owner, vcpus: vcpus,
			cpu: cpu, memory: memory, declaredMemory: declaredMemory, diskBytes: diskBytes, diskInodes: diskInodes, guestInodes: guest,
			externalPersist: true,
		}
		err := n.tryStandbyReservationLocked(&w, waitWriter)
		n.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return n.persistAdmission(&w)
	}
	policy := n.StartupOverflow()
	if policy.Mode == "queue" && (len(n.queue) >= policy.MaxQueued || len(n.queue) > 0 && policy.overTarget(n.queue[0].deadline)) {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: startup queue full", ErrResourceUnavailable)
	}
	w := &resourceWaiter{
		ctx: ctx, trace: trace, native: native, sid: sid, owner: owner, vcpus: vcpus, cpu: cpu, memory: memory, declaredMemory: declaredMemory,
		diskBytes: diskBytes, diskInodes: diskInodes, guestInodes: guest,
		externalPersist: true, waitWriter: waitWriter, probe: make(chan struct{}),
		admitted: make(chan struct{}), done: make(chan struct{}),
	}
	if policy.Mode == "queue" {
		w.deadline = time.Now().Add(policy.MaxSojourn())
	}
	n.queue = append(n.queue, w)
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()

	var timeout <-chan time.Time
	if !w.deadline.IsZero() {
		timer := time.NewTimer(time.Until(w.deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	probe := w.probe
	for {
		select {
		case <-w.done:
			return w.result()
		case <-w.admitted:
			return n.persistAdmission(w)
		case <-probe:
			probe = nil
			n.probeReservation(w)
			continue
		case <-timeout:
		case <-ctx.Done():
		}
		n.mu.Lock()
		for i, queued := range n.queue {
			if queued == w {
				n.queue = append(n.queue[:i], n.queue[i+1:]...)
				n.publishCapacityLocked()
				n.drainLocked()
				n.mu.Unlock()
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("%w: startup queue wait expired", ErrResourceUnavailable)
			}
		}
		// Admission won the race. Its in-flight reference and tentative
		// reservation must be settled even if the caller just cancelled.
		admitted := w.lease != nil
		n.mu.Unlock()
		if admitted {
			return n.persistAdmission(w)
		}
		return w.result()
	}
}

type residentCharge struct {
	declared, charged int64
}

// Only an asynchronous custody loss can join an existing guard. Serialize
// the two ledger settlements, never the supervisor against native teardown.
// NodeResources.mu protects users, slotDirected and the original debit.
type residentRemoval struct {
	residentCharge
	mu           sync.Mutex
	users        int
	slotDirected bool
}

func (n *NodeResources) removingLocked(sid string) bool {
	return n.removing[sid] != nil
}

func (n *NodeResources) guardRemovalLocked(sid string) *residentRemoval {
	if n.removing == nil {
		n.removing = make(map[string]*residentRemoval)
	}
	g := n.removing[sid]
	if g == nil {
		g = &residentRemoval{}
		n.removing[sid] = g
	}
	g.users++
	return g
}

func (n *NodeResources) releaseRemovalLocked(sid string) {
	g := n.removing[sid]
	g.users--
	if g.users == 0 {
		delete(n.removing, sid)
	}
}

type residentReservation struct {
	exists                          bool
	charge                          int64
	phase, reason                   string
	diskBytes, diskInodes           int64
	allocatedBytes, allocatedInodes int64
	diskPhase, diskReason           string
}

var (
	errMemoryGeometry = errors.New("sandbox memory reservation geometry or owner differs")
	errDiskGeometry   = errors.New("sandbox disk reservation geometry or owner differs")
	errResidentOwner  = errors.New("node memory reservation owner mismatch")
)

type indeterminateCustodyError struct{}

func (indeterminateCustodyError) Error() string              { return "original native run custody is unproven" }
func (indeterminateCustodyError) IndeterminateCustody() bool { return true }

var errIndeterminateCustody = indeterminateCustodyError{}

func (n *NodeResources) fenceCustodyLocked(sid string, declared, charged int64) {
	n.dropStandbyLocked(sid)
	if n.indeterminateCustody == nil {
		n.indeterminateCustody = make(map[string]int64)
	}
	if n.indeterminateCustody[sid] == 0 {
		n.indeterminateCustody[sid] = declared
		n.committed += declared - charged
	}
}

func (n *NodeResources) nativeCustodyFencedLocked(sid string) bool {
	_, fenced := n.indeterminateCustody[sid]
	return fenced
}

// NativeCustodyUnknown reports a per-sandbox fence without consulting SQLite.
func (n *NodeResources) NativeCustodyUnknown(sid string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.nativeCustodyFencedLocked(sid)
}

// RebootRetiredUnknownCustody identifies an old unknown birth whose cgroup
// was retired by authenticated reboot rebind, not by native slot cleanup.
func (n *NodeResources) RebootRetiredUnknownCustody(sid string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rebootRetiredUnknownCustody[sid]
}

// A pager can lose the run before registration, during Finish or after startup.
// Serialize with the claim's last write, or guard the settled resident against
// a concurrent removal. Late inventory results cannot resurrect a removed SID.
func (n *NodeResources) markNativeCustodyUnknown(sid string, cause error) error {
	n.mu.Lock()
	if o := n.native[sid]; o.LogicalSID != "" {
		sid = o.LogicalSID
	}
	c := n.claims[sid]
	if c != nil {
		// Latch under the same lock that publishes the transfer. Waiting
		// for opMu first could let publication authorize a lost birth.
		if c.transferring && c.native.State == nativeClaiming {
			loss := errors.Join(errIndeterminateCustody, cause)
			if c.transferCustodyLost == nil {
				c.transferCustodyLost = loss
			}
			n.mu.Unlock()
			return loss
		}
		if !c.transferring {
			n.fenceCustodyLocked(sid, 0, 0)
		}
		n.mu.Unlock()
		c.opMu.Lock()
		defer c.opMu.Unlock()
		n.mu.Lock()
		if o := n.native[sid]; o.LogicalSID != "" {
			sid = o.LogicalSID
		}
		if c.transferring {
			n.mu.Unlock()
			return errors.Join(cause, errIndeterminateCustody)
		}
		if n.claims[sid] == c {
			if err := n.beginWorkLocked(); err != nil {
				n.mu.Unlock()
				return err
			}
			defer n.inflight.Done()
			c.custodyUnknown = true
			c.runtimeCPUUnknown = n.runtimeCPU != nil
			c.fenceCustodyLocked()
			n.publishCapacityLocked()
			n.mu.Unlock()
			return n.persistNativeCustodyLoss(sid, cause)
		}
	}
	n.mu.Unlock()
	return n.fenceResident(context.Background(), sid, cause)
}

type residentReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (w *resourceWaiter) readReservation(ctx context.Context, db residentReader) (residentReservation, error) {
	var r residentReservation
	var bytes int64
	var owner string
	err := db.QueryRowContext(ctx, "SELECT bytes,owner,charged,phase,reason FROM resident WHERE sid=?", w.sid).Scan(&bytes, &owner, &r.charge, &r.phase, &r.reason)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if r.reason == startupCustodyUnknownReason || r.reason == runtimeCPUCustodyUnknownReason {
		return r, errIndeterminateCustody
	}
	if bytes != w.declaredMemory || owner != w.owner {
		return r, errMemoryGeometry
	}
	r.exists = true
	if w.diskBytes != 0 {
		err = db.QueryRowContext(ctx, "SELECT owner,disk_bytes,disk_inodes,allocated_bytes,allocated_inodes,phase,reason FROM disk_resident WHERE sid=?", w.sid).
			Scan(&owner, &r.diskBytes, &r.diskInodes, &r.allocatedBytes, &r.allocatedInodes, &r.diskPhase, &r.diskReason)
		if errors.Is(err, sql.ErrNoRows) {
			return r, errors.New("resident custody missing matching disk quota reservation")
		}
		if err != nil {
			return r, err
		}
		if owner != w.owner || r.diskBytes != w.diskBytes || r.diskInodes != w.diskInodes {
			return r, errDiskGeometry
		}
	}
	return r, nil
}

func (n *NodeResources) reservationErrorLocked(w *resourceWaiter, err error) {
	w.err = err
	if err != errMemoryGeometry && err != errDiskGeometry && err != errIndeterminateCustody {
		n.latchLedgerErrLocked(err)
	}
}

// Only the head may need existing credit. Its caller performs the probe while
// it retains its place; no other waiter can spend the same credit.
func (n *NodeResources) probeReservation(w *resourceWaiter) {
	n.mu.Lock()
	if w.err != nil || !w.probing || n.beginWorkLocked() != nil {
		n.mu.Unlock()
		return
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if w.deadline.IsZero() {
		ctx, cancel = context.WithCancel(w.ctx)
	} else {
		ctx, cancel = context.WithDeadline(w.ctx, w.deadline)
	}
	w.probeCancel = cancel
	n.mu.Unlock()
	defer n.inflight.Done()
	defer cancel()

	var err error
	if w.waitWriter {
		var conn *sql.Conn
		conn, err = n.db.Conn(ctx)
		if err == nil {
			err = conn.Close()
		}
	}
	var r residentReservation
	if err == nil {
		r, err = w.readReservation(ctx, n.readHandle())
	}
	n.mu.Lock()
	w.probeCancel = nil
	w.probing = false
	if w.err == nil && !w.existingChecked && ctx.Err() == nil {
		if err != nil {
			n.reservationErrorLocked(w, err)
		} else {
			w.credit, w.existingChecked = r, true
		}
	}
	n.drainLocked()
	n.mu.Unlock()
}

// The pool already includes the resident's charge. Only reserve the excess
// forecast; a smaller forecast cannot release an unsettled promise.
func (w *resourceWaiter) memoryDebit(charged int64) int64 {
	return max(0, w.memory-charged)
}

func (n *NodeResources) hardLimitLocked(w *resourceWaiter) error {
	if err := stateStandbyDeficit(n.frame.stateObserved, n.frame.stateAvailBytes, n.frame.stateFreeInodes, n.frame.stateTotalInodes); err != nil {
		return err
	}
	r := w.credit
	if w.memory-r.charge > n.cfg.MemoryPoolBytes-n.committed {
		return fmt.Errorf("%w: resident maximum RAM commitments fill assigned pool", ErrMemoryDeficit)
	}
	cfg, df := n.cfg.Disk, n.frame.disk
	if cfg == nil {
		return nil
	}
	if w.diskBytes-r.diskBytes > saturatingSub(cfg.PoolBytes, n.committedDiskBytes) {
		return fmt.Errorf("%w: resident disk commitments fill assigned pool", ErrDiskDeficit)
	}
	if w.diskInodes-r.diskInodes > saturatingSub(cfg.InodePool, n.committedDiskInodes) {
		return fmt.Errorf("%w: resident host inode commitments fill assigned pool", ErrInodeDeficit)
	}
	if df.observed {
		if diskLimitShrank(cfg, df) {
			return fmt.Errorf("%w: assigned disk or inode limit shrank below persisted pool", ErrResourceUnavailable)
		}
		if err := diskStateStandbyDeficit(cfg, df); err != nil {
			return err
		}
		ab, ai := prospectiveDiskBudget(cfg, df, n.committedDiskBytes, n.committedDiskInodes, n.unconsumedDiskBytes, n.unconsumedDiskInodes, r.diskBytes, r.diskBytes-r.allocatedBytes, r.diskInodes, r.diskInodes-r.allocatedInodes)
		if w.diskBytes > ab {
			return ErrDiskDeficit
		}
		if w.diskInodes > ai {
			return ErrInodeDeficit
		}
	}
	return nil
}

func (n *NodeResources) drainLocked() {
	for len(n.queue) != 0 {
		w := n.queue[0]
		switch {
		case w.err != nil:
		case !w.deadline.IsZero() && !time.Now().Before(w.deadline):
			w.err = fmt.Errorf("%w: startup queue wait expired", ErrResourceUnavailable)
		case w.ctx.Err() != nil:
			w.err = w.ctx.Err()
		case n.nativeCustodyFencedLocked(w.sid) || n.rebootRetiredUnknownCustody[w.sid]:
			w.err = errIndeterminateCustody
		case w.cpu > max(0, saturatingSub(n.frame.capacity, n.fencedCPU)):
			w.err = ErrStartupCPUCapacity
		case n.claims[w.sid] != nil || n.removingLocked(w.sid):
			w.err = errors.New("startup claim already active for sandbox")
		case !n.nativeAdmissionLocked(w):
			w.err = errNativeBinding
		case w.probing:
			return
		default:
			if !w.externalPersist {
				// Synchronous internal waiters have no caller to run a probe.
				r, err := w.readReservation(w.ctx, n.db)
				if err != nil {
					n.reservationErrorLocked(w, err)
					break
				}
				w.credit, w.existingChecked = r, true
			}
			limit := n.hardLimitLocked(w)
			if !w.existingChecked && (limit != nil || n.knownResidents[w.sid] || w.waitWriter) {
				w.probing = true
				close(w.probe)
				return
			}
			// Grants use raw live accounting, including any changes not yet published.
			current := n.capacityLocked()
			if limit != nil || !n.admissionWithDisk(&current, w.cpu, w.memory, w.diskBytes, w.diskInodes, &w.credit).Accepting {
				if n.awaitStandbyEvictionLocked(w, &current) {
					return
				}
				if limit == nil {
					// Signal even when the block isn't currently actionable (e.g.
					// CPU only). The coordinator rechecks the head before eviction.
					if len(n.evictableStandbys) > 0 && n.standbyEvictionSignal != nil {
						n.standbyEvictionSignal(nil)
					}
					return
				}
				w.err = limit
				break
			}
			if w.externalPersist {
				if w.err = n.beginWorkLocked(); w.err != nil {
					break
				}
			} else if err := singleTransaction(context.Background(), n.db, w.persist, nil); err != nil {
				n.reservationErrorLocked(w, err)
				break
			}
			n.reserveStartupLocked(w)
			if !w.externalPersist {
				n.acceptReservationLocked(w)
			}
		}
		n.queue[0] = nil
		n.queue = n.queue[1:]
		n.publishCapacityLocked()
		if w.externalPersist && w.lease != nil {
			close(w.admitted)
		} else {
			close(w.done)
		}
	}
}

func (n *NodeResources) reserveStartupLocked(w *resourceWaiter) {
	c := &StartupClaim{node: n, trace: w.trace, native: w.native, sid: w.sid, vcpus: w.vcpus, cpu: w.cpu, memory: w.memory, declaredMemory: w.declaredMemory, diskBytes: w.diskBytes, diskInodes: w.diskInodes, guestInodes: w.guestInodes}
	c.transferring = w.externalPersist && w.native.NativeID != ""
	w.lease, n.claims[w.sid] = c, c
	n.cpu += w.cpu
	n.activeClaims++
	n.pending += w.memory
	n.pendingDiskBytes += w.diskBytes
	n.pendingDiskInodes += w.diskInodes
	r := w.credit
	n.adjustCommitmentLocked(w.memoryDebit(r.charge), w.diskBytes-r.diskBytes, w.diskInodes-r.diskInodes, 0, 0)
}

func (w *resourceWaiter) persist(tx *sql.Tx) error {
	r, err := w.readReservation(context.Background(), tx)
	if err != nil {
		return err
	}
	if w.native.NativeID != "" {
		if r.exists {
			return errNativeBinding
		}
		if w.native.State == nativeFilling {
			err = changeNative(tx, nativeOwner{}, w.native)
		} else {
			err = verifyNative(tx, w.native)
		}
		if err != nil {
			return err
		}
	}
	if !r.exists {
		// A later incarnation must never inherit a previous removal's proof.
		if _, err = tx.Exec("DELETE FROM metadata WHERE key=?", fencedSettlementKey+w.sid); err != nil {
			return err
		}
		err = requireResidentUpdate(tx.Exec("INSERT INTO resident(sid,bytes,charged,phase,owner) VALUES(?,?,?,'reserved',?)", w.sid, w.declaredMemory, w.memory, w.owner))
		if err == nil && w.diskBytes != 0 {
			err = requireResidentUpdate(tx.Exec("INSERT INTO disk_resident(sid,owner,disk_bytes,disk_inodes,allocated_bytes,allocated_inodes,guest_inodes,phase,reason) VALUES(?,?,?,?,0,0,?,'reserved','')", w.sid, w.owner, w.diskBytes, w.diskInodes, w.guestInodes))
		}
	} else if r.charge > w.memory {
		// The larger durable charge already covers startup. Keep both custody
		// reasons intact until the previous run is settled.
		if w.guestInodes != 0 {
			_, err = tx.Exec("UPDATE disk_resident SET guest_inodes=? WHERE sid=?", w.guestInodes, w.sid)
		}
	} else {
		_, err = tx.Exec("UPDATE resident SET charged=?,phase='reserved',reason='' WHERE sid=?", w.memory, w.sid)
		if err == nil && w.diskBytes != 0 {
			_, err = tx.Exec("UPDATE disk_resident SET phase='reserved',reason='',guest_inodes=COALESCE(NULLIF(?,0),guest_inodes) WHERE sid=?", w.guestInodes, w.sid)
		}
	}
	w.previous = r
	return err
}

func (n *NodeResources) adjustCommitmentLocked(memory, bytes, inodes, allocatedBytes, allocatedInodes int64) {
	n.committed += memory
	n.committedDiskBytes = saturatingAdd(n.committedDiskBytes, bytes)
	n.committedDiskInodes = saturatingAdd(n.committedDiskInodes, inodes)
	n.unconsumedDiskBytes = saturatingAdd(n.unconsumedDiskBytes, bytes-allocatedBytes)
	n.unconsumedDiskInodes = saturatingAdd(n.unconsumedDiskInodes, inodes-allocatedInodes)
}

func (n *NodeResources) acceptReservationLocked(w *resourceWaiter) {
	r, credit := w.previous, w.credit
	// A row charged at open may not have been probed. Replace only the
	// tentative debit with the one based on the transaction's actual row.
	delta := w.memoryDebit(r.charge) - w.memoryDebit(credit.charge)
	n.adjustCommitmentLocked(delta, credit.diskBytes-r.diskBytes, credit.diskInodes-r.diskInodes, 0, 0)
	w.lease.previous, w.lease.newReservation = r, !r.exists
	if n.knownResidents == nil {
		n.knownResidents = make(map[string]bool)
	}
	n.knownResidents[w.sid] = true
	if w.native.State == nativeFilling {
		n.publishNativeLocked(nativeOwner{}, w.native)
	}
}

func (n *NodeResources) persistAdmission(w *resourceWaiter) (*StartupClaim, error) {
	defer n.inflight.Done()
	c := w.lease
	native := w.native.NativeID != ""
	if native {
		c.opMu.Lock()
		defer c.opMu.Unlock()
	}
	ctx := c.writeContext()
	var written bool
	writeErr := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		err := w.persist(tx)
		written = err == nil
		return err
	})
	err := writeErr
	committed := err == nil
	if native {
		err = ledgerCommitOutcome(err, written)
		if written && err != nil && !isSQLiteFullResult(writeErr) && !isSQLiteContentionError(writeErr) {
			var proofErr error
			committed, proofErr = w.readNativeAdmission(ctx, n.readHandle())
			if proofErr != nil {
				cause := errors.Join(errLedgerCommitUnproven, writeErr, proofErr)
				n.mu.Lock()
				n.latchLedgerErrLocked(cause)
				n.publishCapacityLocked()
				n.drainLocked()
				n.mu.Unlock()
				return nil, errors.Join(errIndeterminateCustody, cause)
			}
		}
	}
	n.mu.Lock()
	if !committed {
		delete(n.claims, w.sid)
		n.releasePendingLocked(c)
		delete(n.fillingStandbys, w.sid)
		r := w.credit
		n.adjustCommitmentLocked(-w.memoryDebit(r.charge), r.diskBytes-w.diskBytes, r.diskInodes-w.diskInodes, 0, 0)
		n.reservationErrorLocked(w, writeErr)
	} else {
		n.acceptReservationLocked(w)
		// Readback proved the reservation but did not erase the I/O error.
		if writeErr != nil {
			n.latchLedgerErrLocked(writeErr)
		} else {
			err = w.ctx.Err()
		}
		if err != nil {
			// No caller has received the reservation or entered native
			// intent. Settle it under the same claim and shutdown reference.
			if settleErr := c.finishLocked(false, false); native && settleErr != nil {
				return nil, errors.Join(errIndeterminateCustody, err, settleErr)
			}
			return nil, err
		}
	}
	c.transferring = false
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// StartupClaim is one exact-once startup lease, including guest init/storage/health.
type StartupClaim struct {
	// Serialize operations on this claim only, including Finish versus Start.
	// Never acquire opMu while holding NodeResources.mu.
	opMu                            sync.Mutex
	node                            *NodeResources
	trace                           *phasetrace.Recorder
	sid                             string
	vcpus                           int // declared geometry, independent of the startup milliCPU forecast
	cpu, memory, declaredMemory     int64
	diskBytes, diskInodes           int64
	guestInodes, pendingGuestInodes int64
	newReservation                  bool
	previous                        residentReservation
	native                          nativeOwner
	transferring                    bool  // native admission or transfer has not handed off custody
	takeoverPending                 bool  // opMu: one consumer may claim or refund the reserved transfer
	transferCustodyLost             error // latched under node.mu until ownership is resolved
	retryOwned, retryReady          bool
	nativeIntent                    bool
	standbyNetworkOnly              bool
	finished                        bool
	finishSettled                   bool // Durable Finish outcome, protected by NodeResources.mu.
	startAttempted                  bool
	custodyUnknown                  bool
	runtimeCPUUnknown               bool
	runtimeCPURetirementPending     bool
	runtimeCPUMilli                 int64 // Original run ceiling, transferred on release if fenced.
	retryFinish                     bool  // retry only SQLite settlement; claims[sid] excludes other work
	runtimeCPUOperation             string
}

// On success the caller owns both locks. Drop node.mu before any I/O and
// retain the per-claim lock and shutdown reference until endOperation.
func (c *StartupClaim) lockOperation() error {
	c.opMu.Lock()
	n := c.node
	n.mu.Lock()
	if err := n.beginWorkLocked(); err != nil {
		n.mu.Unlock()
		c.opMu.Unlock()
		return err
	}
	return nil
}

func (c *StartupClaim) endOperation() {
	c.node.inflight.Done()
	c.opMu.Unlock()
}

// A traced admission may outlive cancellation; durable work must always settle.
func (c *StartupClaim) writeContext() context.Context {
	return phasetrace.WithRecorder(context.Background(), c.trace)
}

var errPreviousRun = errors.New("previous native run absence unproven before new mutation intent")

func (c *StartupClaim) previousRun(db residentReader) (RunIdentity, error) {
	var previous RunIdentity
	err := db.QueryRowContext(context.Background(), "SELECT pid,start_ticks,uid FROM resident WHERE sid=?", c.sid).Scan(&previous.PID, &previous.StartTicks, &previous.UID)
	return previous, err
}

// BeginNative durably records mutation intent before invoking a native creator.
// It is not an ownership ACK. A previous ended run cannot prove this attempt absent.
func (c *StartupClaim) BeginNative() error {
	return c.beginNative(false)
}

func (c *StartupClaim) beginNative(networkedStandby bool) error {
	if err := c.lockOperation(); err != nil {
		return err
	}
	defer c.endOperation()
	n := c.node
	if n.nativeCustodyFencedLocked(c.sid) {
		n.mu.Unlock()
		return errIndeterminateCustody
	}
	if c.finished || c.nativeIntent || c.runtimeCPURetirementPending || c.runtimeCPUUnknown {
		n.mu.Unlock()
		return errors.New("startup native intent already entered or finished")
	}
	n.mu.Unlock()
	// Procfs proof can be slow. Hold the claim's exclusion token, not the
	// SQLite writer, while proving that the original accepted identity ended.
	var previous RunIdentity
	var err error
	if !c.newReservation {
		previous, err = c.previousRun(n.readHandle())
		if err == nil && acceptedRunState(previous) != "run-ended" {
			err = errPreviousRun
		}
	}
	// Without a runtime CPU group, only an explicit pre-dispatch intent can
	// distinguish a network reservation from a VMM whose spawn ACK was lost.
	reason := startupCustodyPendingReason
	if networkedStandby && n.runtimeCPU == nil {
		reason = standbyNetworkOnlyReason
	}
	if err == nil && n.runtimeCPU != nil {
		err = c.beginRuntimeCPUNative()
	} else if err == nil {
		err = n.batcher.Do(c.writeContext(), n.db, func(tx *sql.Tx) error {
			if !c.newReservation {
				current, err := c.previousRun(tx)
				if err != nil {
					return err
				}
				if current != previous {
					return errPreviousRun
				}
			}
			_, err := tx.Exec("UPDATE resident SET phase='native-starting',reason=?,pid=0,start_ticks=0,uid=0,exe_dev=0,exe_ino=0 WHERE sid=?", reason, c.sid)
			if err == nil && n.cfg.Disk != nil {
				_, err = tx.Exec("UPDATE disk_resident SET phase='native-starting',reason=?,guest_inodes=COALESCE(NULLIF(?,0),guest_inodes) WHERE sid=?", reason, c.pendingGuestInodes, c.sid)
			}
			return err
		})
	}
	n.mu.Lock()
	if err == nil {
		c.nativeIntent = true
		c.standbyNetworkOnly = reason == standbyNetworkOnlyReason
		c.pendingGuestInodes = 0
	} else if _, pending := errors.AsType[*runtimeCPURetirementPendingError](err); pending {
		// Preserve the full charge (or its deferred promotion) for the previous
		// original run. This claim did not enter its own native intent.
		c.runtimeCPURetirementPending = true
	} else if err != errPreviousRun && !IsIndeterminateCustody(err) {
		n.latchLedgerErrLocked(err)
	}
	n.publishCapacityLocked()
	n.mu.Unlock()
	return err
}

// launchNative holds the claim's one-shot start exclusion. Consume the
// network-only proof durably before the helper can receive spawn.
func (c *StartupClaim) commitStandbySpawnIntent() error {
	n := c.node
	var written bool
	err := n.batcher.Do(c.writeContext(), n.db, func(tx *sql.Tx) error {
		if err := verifyNative(tx, c.native); err != nil {
			return err
		}
		err := requireResidentUpdate(tx.Exec(`UPDATE resident SET reason=? WHERE sid=? AND owner=?
			AND phase='native-starting' AND reason=? AND pid=0 AND start_ticks=0`,
			startupCustodyPendingReason, c.sid, c.native.Home, standbyNetworkOnlyReason))
		if err == nil && n.cfg.Disk != nil {
			err = requireResidentUpdate(tx.Exec(`UPDATE disk_resident SET reason=? WHERE sid=? AND owner=?
				AND phase='native-starting' AND reason=?`,
				startupCustodyPendingReason, c.sid, c.native.Home, standbyNetworkOnlyReason))
		}
		written = err == nil
		return err
	})
	if err != nil {
		err = ledgerCommitOutcome(err, written)
		n.mu.Lock()
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
		n.mu.Unlock()
		return err
	}
	c.standbyNetworkOnly = false
	return nil
}

func (c *StartupClaim) registrationErrorLocked(run RunIdentity) error {
	n := c.node
	if c.finished {
		return errors.New("startup claim already finished")
	}
	if !c.nativeIntent || c.standbyNetworkOnly {
		return errors.New("native run registration requires prior durable startup intent")
	}
	if c.custodyUnknown || n.nativeCustodyFencedLocked(c.sid) {
		return errIndeterminateCustody
	}
	if n.starting[c.sid] != nil {
		return errors.New("startup run identity already registered")
	}
	if n.startingIdentities[run] {
		return errors.New("accepted native run is already bound to another startup")
	}
	return nil
}

var (
	errNativeProcessExited     = errors.New("accepted native process exited")
	errRunExitedBeforeRegister = errors.New("native process exited before registration")
)

// MarkRuntimeCPUUnknown retains the full charge when the launcher cannot
// corroborate a lost process with an exact, dead helper receipt.
func (c *StartupClaim) MarkRuntimeCPUUnknown(cause error) error {
	if err := c.lockOperation(); err != nil {
		return err
	}
	defer c.endOperation()
	n := c.node
	if c.finished {
		n.mu.Unlock()
		return errors.New("startup claim already finished")
	}
	enabled := n.runtimeCPU != nil
	n.mu.Unlock()
	if !enabled {
		return cause
	}
	return c.loseRuntimeCPUCustody(cause)
}

// The Firecracker launcher has abandoned registration without proving that
// the accepted birth died. A later registration attempt cannot clear this.
func (c *StartupClaim) markNativeCustodyUnknown(cause error) error {
	if err := c.lockOperation(); err != nil {
		return errors.Join(cause, err)
	}
	defer c.endOperation()
	n := c.node
	if c.finished {
		n.mu.Unlock()
		return cause
	}
	if n.runtimeCPU != nil {
		alreadyUnknown := c.runtimeCPUUnknown
		n.mu.Unlock()
		if alreadyUnknown {
			return cause
		}
		return c.loseRuntimeCPUCustody(cause)
	}
	c.custodyUnknown = true
	c.fenceCustodyLocked()
	n.publishCapacityLocked()
	n.mu.Unlock()
	return cause
}

func (c *StartupClaim) fenceCustodyLocked() {
	// The reservation never refunds an older, larger charge on admission.
	charged := max(c.memory, c.previous.charge)
	c.node.fenceCustodyLocked(c.sid, c.declaredMemory, min(charged, c.declaredMemory))
}

func (c *StartupClaim) Register(run RunIdentity, executable string) error {
	if err := c.lockOperation(); err != nil {
		return err
	}
	defer c.endOperation()
	n := c.node
	if err := c.registrationErrorLocked(run); err != nil {
		// Never poison an already registered run. Fence a rejected first
		// birth before releasing the lock, just like failed validation.
		rejected := !c.finished && c.nativeIntent && n.starting[c.sid] == nil && !c.custodyUnknown && !c.runtimeCPUUnknown
		if rejected {
			c.custodyUnknown = true
			c.fenceCustodyLocked()
			n.publishCapacityLocked()
		}
		n.mu.Unlock()
		if rejected && n.runtimeCPU != nil {
			return c.loseRuntimeCPUCustody(err)
		}
		return err
	}
	// Reserve identity, but don't give it any sampled CPU credit until durable.
	if n.startingIdentities == nil {
		n.startingIdentities = make(map[RunIdentity]bool)
	}
	n.startingIdentities[run] = true
	var ownedRun *RuntimeCPURun
	if n.runtimeCPU != nil {
		ownedRun = n.runtimeCPU.runs[c.sid]
	}
	n.mu.Unlock()

	var proof executableIdentity
	var err error
	if n.runtimeCPU != nil {
		proof, err = c.validateRuntimeCPURegistration(run, executable, ownedRun)
		// The validator authenticates the configured ledger receipt before
		// examining procfs. An early exit can precede its first group check.
		if err == errNativeProcessExited {
			if _, err = ownedRun.Status(); err == nil {
				err = errRunExitedBeforeRegister
			}
		}
	} else {
		proof, err = n.reader.validate(run, executable)
		if err == errNativeProcessExited {
			err = errRunExitedBeforeRegister
		}
	}
	validated := err == nil
	if validated {
		var written bool
		err = n.batcher.Do(c.writeContext(), n.db, func(tx *sql.Tx) error {
			err := requireResidentUpdate(tx.Exec("UPDATE resident SET pid=?,start_ticks=?,uid=?,exe_dev=?,exe_ino=? WHERE sid=?", run.PID, run.StartTicks, run.UID, proof.device, proof.inode, c.sid))
			if err == nil && c.native.State == nativeRewinding {
				err = changeNative(tx, c.native, c.native.withState(nativeClaimed))
			}
			written = err == nil
			return err
		})
		err = ledgerCommitOutcome(err, written)
	}
	n.mu.Lock()
	// The per-claim operation lock and reserved identity remain held through
	// validation and commit. No other caller can finish this claim or use run.
	if err == nil {
		n.starting[c.sid] = &startingRun{identity: run, executable: executable, runtimeCPU: ownedRun, claimCPU: c.cpu}
		if c.native.State == nativeRewinding {
			next := c.native.withState(nativeClaimed)
			n.publishNativeLocked(c.native, next)
			c.native = next
		}
	} else {
		delete(n.startingIdentities, run)
		if err != errRunExitedBeforeRegister {
			c.custodyUnknown = true
			c.fenceCustodyLocked()
		}
		if validated {
			n.latchLedgerErrLocked(err)
		}
	}
	n.publishCapacityLocked()
	n.mu.Unlock()
	if err != nil && n.runtimeCPU != nil && err != errRunExitedBeforeRegister && !IsIndeterminateCustody(err) {
		return c.loseRuntimeCPUCustody(err)
	}
	return err
}

func (n *NodeResources) releasePendingLocked(c *StartupClaim) {
	n.cpu -= c.cpu
	n.activeClaims--
	if n.runtimeCPU != nil && (c.runtimeCPUUnknown || n.nativeCustodyFencedLocked(c.sid)) {
		milli := c.runtimeCPUMilli
		if milli == 0 {
			p := n.cfg.RuntimeCPU
			milli = quotaToMilli(p.runQuota(n.runtimeCPU.receipt.ParentLimit, c.vcpus), p.PeriodUS)
		}
		n.fenceCPULocked(c.sid, milli)
	}
	n.pending -= c.memory
	n.pendingDiskBytes -= c.diskBytes
	n.pendingDiskInodes -= c.diskInodes
	if c.native.State == nativeFilling {
		n.standbyFillPending.add(standbyCharge{memory: -c.memory, diskBytes: -c.diskBytes, diskInodes: -c.diskInodes})
		n.standbyFillCPU -= c.cpu
		n.standbyFillClaims--
	}
}

// Finish releases startup CPU. Unknown cleanup keeps RAM; only a successful
// measured-headroom startup relinquishes its future RAM commitment.
func (c *StartupClaim) Finish(owned, ready bool) error {
	if err := c.lockOperation(); err != nil {
		return err
	}
	defer c.endOperation()
	n := c.node
	if !c.finished && (ready || owned || c.nativeIntent) && !c.runtimeCPUUnknown && n.runtimeCPU != nil {
		if run := n.runtimeCPU.runs[c.sid]; run != nil {
			// Keep opMu, the claim and its in-flight reference through settlement.
			// Even checking the boost takes run.mu; never nest it under n.mu.
			n.mu.Unlock()
			if err := run.settleWeight(true); err != nil {
				// A weight-only failure is local. Recheck the full authority
				// and original hard cap before allowing other SIDs to start.
				boundaryErr := n.checkRuntimeCPUFence(c.sid)
				n.mu.Lock()
				c.runtimeCPUUnknown = true
				return errors.Join(&runtimeCPUCustodyUnknownError{cause: errors.Join(err, boundaryErr)}, c.finishLocked(owned, ready))
			}
			n.mu.Lock()
		}
	}
	return c.finishLocked(owned, ready)
}

// finishLocked consumes the resource lock and returns with it unlocked.
func (c *StartupClaim) finishLocked(owned, ready bool) error {
	n := c.node
	ctx := context.Background()
	var invalidReady error
	if c.finished {
		if !c.retryFinish {
			n.mu.Unlock()
			return nil
		}
		// Retry only the latched SQLite settlement, never the native effects.
		owned, ready = c.retryOwned, c.retryReady
	} else {
		if ready && c.native.NativeID != "" && (!owned || n.starting[c.sid] == nil) {
			invalidReady = errors.New("ready native ownership requires a registered run")
			ready = false
		}
		ctx = c.writeContext()
		c.finished = true
		if starting := n.starting[c.sid]; starting != nil {
			delete(n.startingIdentities, starting.identity)
			delete(n.starting, c.sid)
		}
		if n.frame.current != nil {
			if _, credited := n.frame.current.runs[c.sid]; credited {
				n.frame = n.frame.withoutDepartedRuns(n.starting, nil)
			}
		}
		n.releasePendingLocked(c)
		if c.custodyUnknown || c.runtimeCPUUnknown {
			c.fenceCustodyLocked()
		}
		// Keep claims[sid] as the exclusion token until durable settlement.
		n.publishCapacityLocked()
	}
	n.mu.Unlock()

	requestedReady := ready
	unknown := c.custodyUnknown || c.runtimeCPUUnknown
	if unknown {
		owned, ready = true, false
	}
	retain := owned || c.nativeIntent
	remove := !retain && c.newReservation
	var removed residentReservation
	var chargeDelta, settledCharge int64
	var err error
	next := c.native
	if owned && ready && !c.runtimeCPURetirementPending {
		switch c.native.State {
		case nativeFilling:
			next.State = nativeStandby
		case nativeClaiming:
			next.State = nativeClaimed
		}
	}
	if remove {
		// A failed replacement reservation never acquired the retained slot.
		removed, err = n.removeResident(ctx, c.sid, "", false, c.native.State == nativeRewinding)
	} else if !c.runtimeCPURetirementPending {
		charge, phase, reason := max(c.memory, c.previous.charge), "unknown", startupCleanupPendingReason
		if c.runtimeCPUUnknown {
			reason = runtimeCPUCustodyUnknownReason
		} else if c.custodyUnknown {
			reason = startupCustodyUnknownReason
		}
		if ready {
			phase, reason = "resident", ""
			if n.cfg.MemoryPolicy == MeasuredHeadroom {
				charge = 0
			}
		}
		diskPhase, diskReason := phase, reason
		if !retain {
			charge, phase, reason = c.previous.charge, c.previous.phase, c.previous.reason
			diskPhase, diskReason = c.previous.diskPhase, c.previous.diskReason
		}
		var writesComplete bool
		err = n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
			var declared, old int64
			err := tx.QueryRow("SELECT bytes,charged FROM resident WHERE sid=?", c.sid).Scan(&declared, &old)
			if err != nil {
				return err
			}
			if unknown {
				charge = declared
			}
			chargeDelta, settledCharge = charge-old, charge
			err = requireResidentUpdate(tx.Exec("UPDATE resident SET phase=?,charged=?,reason=? WHERE sid=?", phase, charge, reason, c.sid))
			if err == nil && n.cfg.Disk != nil {
				err = requireResidentUpdate(tx.Exec("UPDATE disk_resident SET phase=?,reason=?,guest_inodes=COALESCE(NULLIF(?,0),guest_inodes) WHERE sid=?", diskPhase, diskReason, c.pendingGuestInodes, c.sid))
			}
			if err == nil && next != c.native {
				err = changeNative(tx, c.native, next)
			}
			writesComplete = err == nil
			return err
		})
		err = ledgerCommitOutcome(err, writesComplete)
	}
	n.mu.Lock()
	_, retirementPending := errors.AsType[*runtimeCPURetirementPendingError](err)
	custodyUnknown := IsIndeterminateCustody(err)
	c.retryFinish = (!retain || unknown || c.native.NativeID != "") &&
		!retirementPending && !custodyUnknown && isRetryableLedgerError(err)
	// A proven rollback of anonymous readiness leaves only a cleanup
	// obligation. Retrying must not make a failed fill claimable.
	c.retryOwned, c.retryReady = owned, ready && c.native.State != nativeFilling
	// Admission cleanup never handed a claim to the caller. If its own
	// settlement is unproven, keep excluding removal rather than allowing
	// a second teardown based on the failed admission.
	if !c.retryFinish && (err == nil || !c.transferring) {
		c.transferring = false
		delete(n.claims, c.sid)
	}
	if err != nil {
		// The caller cannot continue normal fill cleanup after a failed
		// settlement. A ledger retry holds the claim and raw commitments,
		// not an active fill for foreground work to cancel or reclaim.
		if c.native.State == nativeFilling {
			delete(n.fillingStandbys, c.sid)
		}
		if c.transferring || !retirementPending && !custodyUnknown {
			n.latchLedgerErrLocked(err)
		}
	} else {
		c.finishSettled = !c.runtimeCPURetirementPending
		delete(n.pendingCustodyPromotions, c.sid)
		if next != c.native {
			n.publishNativeLocked(c.native, next)
		}
		if remove {
			n.forgetResidentLocked(c.sid, removed)
		} else if n.indeterminateCustody[c.sid] == 0 {
			n.committed += chargeDelta
			if c.native.State == nativeFilling && next.State == nativeStandby {
				n.recordReadyStandbyLocked(c, settledCharge)
			}
		}
	}
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()
	if requestedReady && unknown {
		err = errors.Join(err, errIndeterminateCustody)
	}
	if invalidReady != nil {
		return errors.Join(invalidReady, err)
	}
	return err
}

// The caller owns either a claim or a removal guard for this SID. Authenticate
// the owner before retiring a group, then read the exact debits and delete in
// the same transaction. An empty owner denotes the claim's own reservation.
func (n *NodeResources) removeResident(ctx context.Context, sid, owner string, fenced, preserveAlias bool) (residentReservation, error) {
	var r residentReservation
	o := n.nativeFor(sid)
	var next nativeOwner
	if o.NativeID != "" {
		if o.sid() != sid || owner != "" && owner != o.Home {
			return r, errResidentOwner
		}
		if preserveAlias {
			if o.LogicalSID == "" || o.State != nativeClaimed && o.State != nativeRewinding {
				return r, errNativeBinding
			}
			next = o.withState(nativeRewinding)
		}
	}
	var settlement string
	if fenced {
		prefix, err := n.fencedSettlementPrefix(sid)
		if err != nil {
			return r, err
		}
		settlement = prefix + owner
	}
	var retired *retiredRuntimeCPURun
	if n.runtimeCPU != nil {
		var exists bool
		var err error
		retired, exists, err = n.prepareRetireRuntimeCPURunForDelete(ctx, sid, owner)
		if err != nil || !exists && o.NativeID == "" {
			return r, err
		}
	}
	var writesComplete bool
	err := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		var actual string
		err := tx.QueryRow("SELECT owner,charged FROM resident WHERE sid=?", sid).Scan(&actual, &r.charge)
		if errors.Is(err, sql.ErrNoRows) {
			if retired != nil {
				return errRuntimeCPUDeleteReceiptChanged
			}
			if o.NativeID != "" {
				if o.State == nativeRewinding && preserveAlias && !fenced {
					if err := verifyNative(tx, o); err != nil {
						return err
					}
					return n.verifyNoNativeResident(tx, o)
				}
				if o.State != nativeRetiring || preserveAlias || fenced {
					return errNativeBinding
				}
				err = changeNative(tx, o, next)
				writesComplete = err == nil
				return err
			}
			if fenced {
				// An idempotent replay cannot mint its own evidence.
				var found int
				return tx.QueryRow("SELECT 1 FROM metadata WHERE key=? AND value=?", fencedSettlementKey+sid, settlement).Scan(&found)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if owner != "" && actual != owner || o.NativeID != "" && o.Home != actual {
			return errResidentOwner
		}
		r.exists = true
		if preserveAlias && o.NativeID != "" && o == next {
			if err := verifyNative(tx, o); err != nil {
				return err
			}
		}
		if retired != nil {
			result, err := tx.Exec(`DELETE FROM runtime_cpu_run
				WHERE sid=? AND owner=? AND operation=? AND receipt=? AND state IN ('intent','retired')`,
				sid, actual, retired.operation, retired.encoded)
			if err != nil {
				return err
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if affected != 1 {
				return errRuntimeCPUDeleteReceiptChanged
			}
		}
		if n.cfg.Disk != nil {
			err = tx.QueryRow("SELECT disk_bytes,disk_inodes,allocated_bytes,allocated_inodes FROM disk_resident WHERE sid=?", sid).
				Scan(&r.diskBytes, &r.diskInodes, &r.allocatedBytes, &r.allocatedInodes)
			if err != nil {
				return err
			}
			if err = requireResidentUpdate(tx.Exec("DELETE FROM disk_resident WHERE sid=?", sid)); err != nil {
				return err
			}
		}
		if n.runtimeCPU != nil {
			if _, err = tx.Exec("DELETE FROM metadata WHERE key=?", runtimeCPURebootKey+sid); err != nil {
				return err
			}
		}
		if fenced {
			if _, err = tx.Exec("INSERT INTO metadata(key,value) VALUES(?,?)", fencedSettlementKey+sid, settlement); err != nil {
				return err
			}
		}
		err = requireResidentUpdate(tx.Exec("DELETE FROM resident WHERE sid=?", sid))
		if err == nil && o != next {
			err = changeNative(tx, o, next)
		}
		writesComplete = err == nil
		return err
	})
	err = ledgerCommitOutcome(err, writesComplete)
	if errors.Is(err, errRuntimeCPUDeleteReceiptChanged) {
		return r, n.runtimeCPUUnknown(sid, err)
	}
	if err == nil && o != next {
		n.mu.Lock()
		n.publishNativeLocked(o, next)
		n.mu.Unlock()
	}
	if err == nil && retired != nil && retired.run != nil {
		n.mu.Lock()
		delete(n.runtimeCPU.runs, sid)
		n.mu.Unlock()
		// The promise is already durably gone. A close error cannot undo
		// the settlement or prevent the caller from refunding the debits.
		if closeErr := retired.run.Close(); closeErr != nil {
			slog.Warn("close retired runtime CPU custody", "error", closeErr)
		}
	}
	return r, err
}

func (n *NodeResources) forgetResidentLocked(sid string, r residentReservation) {
	if _, withdrawn := n.withdrawnStandbys[sid]; withdrawn {
		n.standbySettledAt = time.Now()
	}
	n.dropStandbyLocked(sid)
	delete(n.standbyRetirementOnly, sid)
	delete(n.knownResidents, sid)
	r.charge = max(r.charge, n.indeterminateCustody[sid])
	delete(n.indeterminateCustody, sid)
	delete(n.rebootRetiredUnknownCustody, sid)
	delete(n.pendingCustodyPromotions, sid)
	delete(n.pendingFenceChecks, sid)
	n.refundFencedCPULocked(sid)
	if n.runtimeCPU != nil {
		delete(n.runtimeCPU.pendingRetirementCharges, sid)
	}
	n.adjustCommitmentLocked(-r.charge, -r.diskBytes, -r.diskInodes, -r.allocatedBytes, -r.allocatedInodes)
	// A FIFO head may have probed this row before absence was proved.
	if len(n.queue) != 0 && n.queue[0].sid == sid {
		n.queue[0].credit = residentReservation{}
		n.queue[0].existingChecked = true
	}
}

// ResourceAdmission is the bounded prospective budget for one new sandbox.
// Available values include startup forecasts; committed RAM already includes
// pending claims and must not be debited a second time from the assigned pool.
type ResourceAdmission struct {
	Accepting                             bool
	Reason                                string
	CapacityCPU, AvailableCPU             int64
	MemoryPoolBytes, AvailableMemoryBytes int64
	DiskQuotaEnabled                      bool
	DiskPoolBytes, AvailableDiskBytes     int64
	DiskInodePool, AvailableDiskInodes    int64
}

// Admission reads only sampled/cached authority state, never resident diagnostics.
// On a disk-quota-enrolled authority, callers must use AdmissionWithDisk.
func (n *NodeResources) Admission(cpuMilli, memoryBytes int64) ResourceAdmission {
	return n.AdmissionWithDisk(cpuMilli, memoryBytes, 0, 0)
}

// AdmissionWithDisk evaluates a new sandbox against one published snapshot.
// Unlike the reservation queue, this projection takes rootfs bytes only.
func (n *NodeResources) AdmissionWithDisk(cpuMilli, memoryBytes, rootfsBytes, diskInodes int64) ResourceAdmission {
	if cpuMilli <= 0 {
		return ResourceAdmission{Reason: "invalid node resource demand"}
	}
	s := n.capacitySnapshot.Load()
	policy := n.StartupOverflow()
	queue := policy.Mode == "queue" && cpuMilli <= max(0, saturatingSub(s.capacity, s.fencedCPU))
	if queue {
		cpuMilli = 0 // CPU headroom can become available while queued.
	}
	advisory := s.standbyAdvisory()
	a := n.admissionWithDisk(&advisory, cpuMilli, StartupMemoryDemand(memoryBytes, n.cfg.StartupMemoryPercent), rootfsBytes, diskInodes, &residentReservation{})
	if s.diskEnabled && rootfsBytes > s.diskConfig.MaxSandboxDiskBytes {
		a.Accepting = false
		a.Reason = "sandbox disk demand exceeds configured maxSandboxDiskBytes"
	} else if queue && a.Accepting && s.waiting >= policy.MaxQueued {
		a.Accepting = false
		a.Reason = "startup queue full"
	}
	return a
}

// Only an exact reacquisition can credit an existing durable reservation.
func (n *NodeResources) admissionWithDisk(s *capacitySnapshot, cpuMilli, memoryBytes, diskBytes, diskInodes int64, credit *residentReservation) ResourceAdmission {
	availableCPU, availableMemory := s.prospectiveBudget(credit.charge)
	a := ResourceAdmission{
		CapacityCPU:          s.capacity,
		AvailableCPU:         availableCPU,
		MemoryPoolBytes:      s.pool,
		AvailableMemoryBytes: availableMemory,
	}
	if s.diskEnabled {
		a.DiskQuotaEnabled = true
		a.DiskPoolBytes = s.diskConfig.PoolBytes
		a.DiskInodePool = s.diskConfig.InodePool
		a.AvailableDiskBytes, a.AvailableDiskInodes = prospectiveDiskBudget(
			&s.diskConfig, s.diskFrame,
			s.committedDiskBytes, s.committedDiskInodes,
			s.unconsumedDiskBytes, s.unconsumedDiskInodes,
			credit.diskBytes, credit.diskBytes-credit.allocatedBytes,
			credit.diskInodes, credit.diskInodes-credit.allocatedInodes,
		)
	}
	select {
	case <-n.stop:
		a.Reason = "node resource authority closed"
	default:
	}
	if a.Reason != "" {
		return a
	}
	switch {
	case s.ledgerUnavailable:
		a.Reason = "node resource ledger unavailable"
	case cpuMilli < 0 || memoryBytes < 0 || memoryBytes == 0 && !credit.exists || diskBytes < 0 || diskInodes < 0:
		a.Reason = "invalid node resource demand"
	case s.diskEnabled && (diskBytes <= 0 || diskInodes <= 0):
		a.Reason = "invalid node disk resource demand"
	case !s.diskEnabled && (diskBytes != 0 || diskInodes != 0):
		a.Reason = "disk resource demand supplied to authority without disk quota"
	case s.frameReason != "":
		a.Reason = s.frameReason
	case time.Since(s.at) > 3*s.cadence:
		a.Reason = "CPU observation stale"
	case s.pool > s.effectivePoolLimit():
		a.Reason = "assigned memory limit shrank below persisted pool; existing promises retained, no new grants"
	case s.stateObserved && stateReserveLow(s.stateAvailBytes, s.stateFreeInodes, s.stateTotalInodes):
		a.Reason = stateReserveReason
	case s.diskEnabled && !s.diskFrame.observed:
		a.Reason = "node disk observation unavailable"
	case s.diskEnabled && diskLimitShrank(&s.diskConfig, s.diskFrame):
		a.Reason = "assigned disk or inode limit shrank below persisted pool; existing promises retained, no new grants"
	case s.diskEnabled && diskStateReserveLow(&s.diskConfig, s.diskFrame):
		a.Reason = "state filesystem below disk recovery reserve"
	case s.diskEnabled && diskBytes > a.AvailableDiskBytes:
		a.Reason = "insufficient physical disk headroom"
	case s.diskEnabled && diskInodes > a.AvailableDiskInodes:
		a.Reason = "insufficient physical host inode headroom"
	case cpuMilli > 0 && (cpuMilli > a.AvailableCPU || cpuMilli > saturatingSub(s.capacity, s.fencedCPU)):
		a.Reason = "insufficient startup CPU headroom"
	case memoryBytes > a.AvailableMemoryBytes:
		a.Reason = "insufficient startup memory headroom"
	default:
		a.Accepting = true
	}
	return a
}

// NodeResourceStatus exposes the current admission reason, not a future CPU/RSS guarantee.
type NodeResourceStatus struct {
	MemoryPolicy                                              MemoryPolicy
	MemoryPoolBytes, CommittedMemoryBytes, PendingMemoryBytes int64
	AvailableMemoryBytes                                      int64 // physical headroom before pending forecasts
	ClaimedCPU, AvailableCPU, CapacityCPU                     int64
	DiskQuotaEnabled                                          bool
	DiskPoolBytes, CommittedDiskBytes, PendingDiskBytes       int64
	AvailableDiskBytes                                        int64
	DiskInodePool, CommittedDiskInodes, PendingDiskInodes     int64
	AvailableDiskInodes                                       int64
	CacheBudgetBytes, CommittedCacheBytes                     int64
	AvailableCacheBytes                                       int64
	CacheBudgetInodes, CommittedCacheInodes                   int64
	AvailableCacheInodes                                      int64
	TrackedResidents, Waiting                                 int
	Reason                                                    string
	PendingReasons                                            map[string]string
}

func (n *NodeResources) Status() NodeResourceStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	s := NodeResourceStatus{
		MemoryPolicy: n.cfg.MemoryPolicy, MemoryPoolBytes: n.cfg.MemoryPoolBytes,
		CommittedMemoryBytes: n.committed, PendingMemoryBytes: n.pending,
		AvailableMemoryBytes: n.frame.effectiveHeadroom(),
		ClaimedCPU:           n.cpu, AvailableCPU: n.frame.freeCPU, CapacityCPU: n.frame.capacity,
		Waiting: len(n.queue), Reason: n.frame.reason,
	}
	if n.cfg.Disk != nil {
		availDiskB, availDiskI := prospectiveDiskBudget(n.cfg.Disk, n.frame.disk, n.committedDiskBytes, n.committedDiskInodes, n.unconsumedDiskBytes, n.unconsumedDiskInodes, 0, 0, 0, 0)
		availCacheB, availCacheI := prospectiveCacheBudget(n.cfg.Disk, n.frame.disk, n.committedCacheBytes, n.committedCacheInodes, n.unconsumedDiskBytes, n.unconsumedDiskInodes)
		s.DiskQuotaEnabled = true
		s.DiskPoolBytes = n.cfg.Disk.PoolBytes
		s.CommittedDiskBytes = n.committedDiskBytes
		s.PendingDiskBytes = n.pendingDiskBytes
		s.AvailableDiskBytes = availDiskB
		s.DiskInodePool = n.cfg.Disk.InodePool
		s.CommittedDiskInodes = n.committedDiskInodes
		s.PendingDiskInodes = n.pendingDiskInodes
		s.AvailableDiskInodes = availDiskI
		s.CacheBudgetBytes = n.cfg.Disk.CacheBudgetBytes
		s.CommittedCacheBytes = n.committedCacheBytes
		s.AvailableCacheBytes = availCacheB
		s.CacheBudgetInodes = n.cfg.Disk.CacheBudgetInodes
		s.CommittedCacheInodes = n.committedCacheInodes
		s.AvailableCacheInodes = availCacheI
	}
	if n.frame.err != nil {
		s.Reason = n.frame.err.Error()
	} else if time.Since(n.frame.at) > 3*n.cadence {
		s.Reason = "CPU observation stale"
	} else if n.cfg.MemoryPoolBytes > n.frame.effectivePoolLimit() {
		s.Reason = "assigned memory limit shrank below persisted pool; existing promises retained, no new grants"
	} else if n.frame.stateObserved && stateReserveLow(n.frame.stateAvailBytes, n.frame.stateFreeInodes, n.frame.stateTotalInodes) {
		s.Reason = stateReserveReason
	} else if n.cfg.Disk != nil && !n.frame.disk.observed {
		s.Reason = "node disk observation unavailable"
	} else if n.cfg.Disk != nil && diskLimitShrank(n.cfg.Disk, n.frame.disk) {
		s.Reason = "assigned disk or inode limit shrank below persisted pool; existing promises retained, no new grants"
	} else if n.cfg.Disk != nil && diskStateReserveLow(n.cfg.Disk, n.frame.disk) {
		s.Reason = "state filesystem below disk recovery reserve"
	}
	recordReadFailure := func(err error) {
		s.Reason = "node resource ledger unavailable"
		n.observeLedgerErr = err
		n.observeLedgerErrSeq++
	}
	if err := n.readHandle().QueryRow("SELECT COUNT(*) FROM resident").Scan(&s.TrackedResidents); err != nil {
		recordReadFailure(err)
	} else if n.ledgerErr != nil || n.observeLedgerErr != nil {
		s.Reason = "node resource ledger unavailable"
	}
	rows, err := n.readHandle().Query("SELECT sid,reason FROM resident WHERE reason!=''")
	if err != nil {
		recordReadFailure(err)
		return s
	}
	defer rows.Close()
	for rows.Next() {
		var sid, reason string
		if err = rows.Scan(&sid, &reason); err != nil {
			recordReadFailure(err)
			return s
		}
		if s.PendingReasons == nil {
			s.PendingReasons = make(map[string]string)
		}
		s.PendingReasons[sid] = reason
	}
	if err := rows.Err(); err != nil {
		recordReadFailure(err)
	}
	return s
}

// HasResponsibility checks canonical pool custody, independently of the CPU and
// memory observations used to admit new work. Schema, policy and pool identity
// must match this authority; unreadable or uncertain ledger state fails closed.
// A false result is not native absence; callers must still prove their owned
// native inventory empty.
func (n *NodeResources) HasResponsibility() (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if n.ledgerErr != nil {
		return true, errors.New("node resource custody unavailable")
	}
	var retained bool
	var identity, mode string
	var pool int64
	var residentSQL, policySQL, metadataSQL string
	policyMode, policyDefinition := "mode", resourcePolicyDefinition
	if n.runtimeCPU != nil {
		policyMode, policyDefinition = "memory_mode", runtimeCPUResourcePolicyDefinition
		if err := n.verifyRuntimeCPUPolicy(); err != nil {
			n.latchLedgerErrLocked(err)
			return true, err
		}
	}
	if err := n.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM resident) OR EXISTS(SELECT 1 FROM metadata WHERE `+nativeCustodySQL+`),
 (SELECT value FROM metadata WHERE key='pool_uuid'),
 (SELECT `+policyMode+` FROM policy WHERE id=1),
 (SELECT pool FROM policy WHERE id=1),
 (SELECT sql FROM sqlite_master WHERE type='table' AND name='resident'),
 (SELECT sql FROM sqlite_master WHERE type='table' AND name='policy'),
 (SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata')`).Scan(&retained, &identity, &mode, &pool, &residentSQL, &policySQL, &metadataSQL); err != nil {
		n.latchLedgerErrLocked(err)
		return true, errors.New("node resource custody unavailable")
	}
	if !resourceTableMatches(residentSQL, resourceResidentDefinition) || !resourceTableMatches(policySQL, policyDefinition) || !resourceTableMatches(metadataSQL, resourceMetadataDefinition) {
		return true, errors.New("node resource custody schema changed")
	}
	if identity != n.identity || !poolUUID.MatchString(identity) || (mode != string(Guaranteed) && mode != string(MeasuredHeadroom)) || pool <= 0 || (n.cfg.MemoryPolicy != "" && mode != string(n.cfg.MemoryPolicy)) || (n.cfg.MemoryPoolBytes != 0 && pool != n.cfg.MemoryPoolBytes) {
		return true, errors.New("node resource custody identity or policy changed")
	}
	var diskRetained bool
	if n.cfg.Disk != nil {
		if err := validateDiskSchema(n.db); err != nil {
			return true, err
		}
		if err := n.db.QueryRow("SELECT EXISTS(SELECT 1 FROM disk_resident) OR EXISTS(SELECT 1 FROM disk_cache WHERE kind!='template' OR phase!='committed')").Scan(&diskRetained); err != nil {
			n.latchLedgerErrLocked(err)
			return true, errors.New("node disk resource custody unavailable")
		}
		diskRetained = diskRetained || n.committedDiskBytes != 0 || n.committedDiskInodes != 0 || n.pendingDiskBytes != 0 || n.pendingDiskInodes != 0
	}
	return retained || diskRetained || n.committed != 0 || n.pending != 0 || n.cpu != 0 || n.fencedCPU != 0 ||
		len(n.indeterminateCustody) != 0 || len(n.rebootRetiredUnknownCustody) != 0 ||
		len(n.pendingCustodyPromotions) != 0 || len(n.pendingFenceChecks) != 0 ||
		len(n.queue) != 0 || len(n.claims) != 0 || len(n.starting) != 0, nil
}

func resourceTableMatches(statement, definition string) bool {
	statement, ok := strings.CutPrefix(statement, "CREATE TABLE ")
	return ok && strings.TrimPrefix(statement, "IF NOT EXISTS ") == definition
}

// ConfirmAbsent is called only after the exclusive native authority proves absence.
func (n *NodeResources) ConfirmAbsent(sid, owner string) error {
	if err := n.beginResidentRemoval(sid, owner, false); err != nil {
		return err
	}
	defer n.endResidentRemoval(sid)
	return n.settleResidentRemoval(sid, owner, false, false)
}

// Slot-directed teardown cannot prove absence on its own when the original
// birth is unknown. Hold the removal guard across native and ledger effects.
func (n *NodeResources) beginResidentRemoval(sid, owner string, slotDirected bool) error {
	if owner == "" {
		return errResidentOwner
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if o := n.native[sid]; o.NativeID != "" && (o.sid() != sid || o.Home != owner) {
		return errResidentOwner
	}
	if slotDirected && (n.nativeCustodyFencedLocked(sid) || n.rebootRetiredUnknownCustody[sid]) {
		return errIndeterminateCustody
	}
	if n.claims[sid] != nil || n.removingLocked(sid) {
		return errors.New("cannot release resident memory while startup claim remains active")
	}
	if err := n.startResidentGuardLocked(sid, slotDirected); err != nil {
		return err
	}
	if n.withdrawStandbyLocked(sid) {
		n.publishCapacityLocked()
	}
	return nil
}

func (n *NodeResources) beginResidentProof(sid string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.claims[sid] != nil || n.removingLocked(sid) {
		return errIndeterminateCustody
	}
	return n.startResidentGuardLocked(sid, false)
}

func (n *NodeResources) startResidentGuardLocked(sid string, slotDirected bool) error {
	if err := n.beginWorkLocked(); err != nil {
		return err
	}
	n.guardRemovalLocked(sid).slotDirected = slotDirected
	return nil
}

func (n *NodeResources) endResidentRemoval(sid string) {
	defer n.inflight.Done()
	n.mu.Lock()
	n.releaseRemovalLocked(sid)
	delete(n.withdrawnStandbys, sid)
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()
}

func (n *NodeResources) settleResidentRemoval(sid, owner string, fenced, preserveAlias bool) error {
	n.mu.Lock()
	g := n.removing[sid]
	o := n.native[sid]
	n.mu.Unlock()
	if !preserveAlias && !fenced && o.State == nativeRewinding {
		return n.retireOrphanAliasGuarded(context.Background(), sid, o.NativeID, owner, g)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.slotDirected && n.NativeCustodyUnknown(sid) {
		return errIndeterminateCustody
	}
	if o.NativeID != "" {
		if err := n.syncNativeRemoval(owner); err != nil {
			return err
		}
	}
	removed, err := n.removeResident(context.Background(), sid, owner, fenced, preserveAlias)
	n.mu.Lock()
	if err == nil {
		if !preserveAlias || o.State != nativeRewinding || removed.exists {
			n.forgetResidentLocked(sid, removed)
		}
	} else if _, pending := errors.AsType[*runtimeCPURetirementPendingError](err); err != errResidentOwner && !pending && !IsIndeterminateCustody(err) {
		n.latchLedgerErrLocked(err)
	}
	n.mu.Unlock()
	return err
}

// ResidentRunIdentity reads the durable receipt without changing admission
// health. In particular, a cancelled sweep is not a ledger failure.
func (n *NodeResources) ResidentRunIdentity(ctx context.Context, sid, home string) (RunIdentity, bool, error) {
	if n == nil {
		return RunIdentity{}, false, ErrResourceUnavailable
	}
	db := n.readHandle()
	if db == nil {
		return RunIdentity{}, false, ErrResourceUnavailable
	}
	var id RunIdentity
	var owner string
	err := db.QueryRowContext(ctx, "SELECT pid,start_ticks,uid,owner FROM resident WHERE sid=?", sid).Scan(&id.PID, &id.StartTicks, &id.UID, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return RunIdentity{}, false, nil
	}
	if err != nil {
		return RunIdentity{}, false, err
	}
	if owner != home {
		return RunIdentity{}, false, errResidentOwner
	}
	return id, true, nil
}

func (n *NodeResources) residentIdentity(sid, owner string) (RunIdentity, bool, error) {
	return n.residentIdentityContext(context.Background(), sid, owner)
}

// Suspension and absence proofs, unlike passive inspection, must publish
// structural ledger failures to admission.
func (n *NodeResources) residentIdentityContext(ctx context.Context, sid, owner string) (RunIdentity, bool, error) {
	id, found, err := n.ResidentRunIdentity(ctx, sid, owner)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return RunIdentity{}, false, ctxErr
		}
		if err == errResidentOwner || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return RunIdentity{}, false, err
		}
		n.mu.Lock()
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
		n.mu.Unlock()
	}
	return id, found, err
}
