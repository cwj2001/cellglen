package worker

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

// MemoryPolicy is an operator pool policy, never a tenant resource override.
type MemoryPolicy string

const (
	Guaranteed         MemoryPolicy = "guaranteed"
	MeasuredHeadroom   MemoryPolicy = "measured-headroom"
	systemReserveBytes int64        = 4 << 30
	// defaultStartupQueueWaves sizes the default startup queue as this many
	// waves of the node's concurrent one-vCPU startup capacity.
	defaultStartupQueueWaves int64 = 8
)

const (
	resourcePolicyDefinition   = "policy (id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL, pool INTEGER NOT NULL)"
	resourceResidentDefinition = "resident (sid TEXT PRIMARY KEY, bytes INTEGER NOT NULL CHECK(bytes>0), charged INTEGER NOT NULL CHECK(charged>=0 AND charged<=bytes), phase TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL, pid INTEGER NOT NULL DEFAULT 0, start_ticks INTEGER NOT NULL DEFAULT 0, uid INTEGER NOT NULL DEFAULT 0, exe_dev INTEGER NOT NULL DEFAULT 0, exe_ino INTEGER NOT NULL DEFAULT 0)"
	resourceMetadataDefinition = "metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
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
	// Disk opts into hard per-sandbox and node-wide physical disk byte & inode
	// protection. Nil preserves legacy behavior (reporting "disk" unsupported).
	Disk *DiskQuotaConfig `json:"disk,omitempty"`
}

// StartupOverflowConfig bounds pre-native admission waits. Nil selects defaults.
type StartupOverflowConfig struct {
	Mode           string `json:"mode"`
	MaxQueued      int    `json:"maxQueued"`
	MaxWaitSeconds int    `json:"maxWaitSeconds"`
}

var ErrResourceUnavailable = errors.New("node resources unavailable")

type resourceFrame struct {
	at                time.Time
	capacity, freeCPU int64 // milliCPU, already excluding unreserved busy work
	memory            int64
	memoryTotal       int64
	disk              diskFrame
	err               error
	reason            string
	current, previous *linuxSnapshot
	physicalCapacity  int64
}
type resourceReader interface {
	sample(time.Time, map[string]*startingRun) resourceFrame
	validate(RunIdentity, string) (executableIdentity, error)
}
type startingRun struct {
	identity   RunIdentity
	executable string
	runtimeCPU *RuntimeCPURun
}
type executableIdentity struct{ device, inode uint64 }
type resourceWaiter struct {
	ctx            context.Context
	sid, owner     string
	cpu, memory    int64
	declaredMemory int64
	diskBytes      int64
	diskInodes     int64
	done           chan struct{}
	lease          *StartupClaim
	err            error
	deadline       time.Time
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
	mu                      sync.Mutex
	cfg                     NodeResourceConfig
	identity                string
	placementEpoch          string
	placementSequence       atomic.Uint64
	capacitySnapshot        atomic.Pointer[capacitySnapshot]
	db                      *sql.DB
	lock                    *os.File
	reader                  resourceReader
	cadence                 time.Duration
	frame                   resourceFrame
	queue                   []*resourceWaiter
	starting                map[string]*startingRun
	claims                  map[string]*StartupClaim
	committed, pending, cpu int64
	disk                    *diskQuotaResources
	committedDiskBytes      int64
	committedDiskInodes     int64
	pendingDiskBytes        int64
	pendingDiskInodes       int64
	committedCacheBytes     int64
	committedCacheInodes    int64
	unconsumedDiskBytes     int64
	unconsumedDiskInodes    int64
	ledgerErr               error // latched on write/recovery failures; admission never queries diagnostics
	observeLedgerErr        error // transient read-only probe error; self-heals on next healthy observe() tick
	stop                    chan struct{}
	stopped                 chan struct{}
	closeOnce               sync.Once
	closeErr                error
	runtimeCPU              *runtimeCPUResources
	ownerClosed             bool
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

// StartupOverflow returns the normalized node-authoritative queue policy.
func (n *NodeResources) StartupOverflow() StartupOverflowConfig { return *n.cfg.StartupOverflow }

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
	var placementEpoch [16]byte
	if _, err := rand.Read(placementEpoch[:]); err != nil {
		return nil, errors.New("cannot generate node resource observation epoch")
	}
	n := &NodeResources{cfg: c, reader: reader, cadence: cadence, starting: make(map[string]*startingRun), claims: make(map[string]*StartupClaim), stop: make(chan struct{}), stopped: make(chan struct{})}
	n.placementEpoch = fmt.Sprintf("%x", placementEpoch)
	opened := false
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
	defer func() {
		if !opened {
			n.closeRuntimeCPU()
			n.closeDiskQuota()
		}
	}()
	if err := privateDir(c.StateDir); err != nil {
		return nil, err
	}
	var initialDiskFrame diskFrame
	if c.Disk != nil {
		mon, df, err := openDiskDomainMonitor(c.Disk.Root, c.StateDir)
		if err != nil {
			return nil, err
		}
		n.disk = &diskQuotaResources{monitor: mon, rootID: mon.rootID, stateID: mon.stateID, sameFS: mon.sameFS}
		initialDiskFrame = df
		if configurable, ok := reader.(interface{ configureDiskMonitor(*diskDomainMonitor) }); ok {
			configurable.configureDiskMonitor(mon)
		}
	}
	flags := os.O_RDWR | unix.O_NOFOLLOW | os.O_CREATE
	lock, err := os.OpenFile(filepath.Join(c.StateDir, "authority.lock"), flags, 0600)
	if err != nil {
		return nil, errors.New("cannot open node resource authority lock")
	}
	fail := func(e error) (*NodeResources, error) {
		lock.Close()
		return nil, e
	}
	st, err := lock.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return fail(errors.New("node resource authority lock must be private regular0600"))
	}
	var lockStat unix.Stat_t
	if unix.Fstat(int(lock.Fd()), &lockStat) != nil || lockStat.Uid != uint32(os.Geteuid()) {
		return fail(errors.New("node resource authority lock owner mismatch"))
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(errors.New("another node resource authority owns stateDir"))
	}
	dbPath := filepath.Join(c.StateDir, "resources.sqlite")
	f, err := os.OpenFile(dbPath, flags, 0600)
	if err != nil {
		return fail(errors.New("cannot open node resource ledger"))
	}
	f.Close()
	f, err = privateFile(dbPath, 0600)
	if err != nil {
		return fail(err)
	}
	f.Close()
	u := url.URL{Scheme: "file", Path: dbPath}
	db, err := sql.Open("sqlite3", u.String()+"?_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on&_busy_timeout=10000&_txlock=immediate")
	if err != nil {
		return fail(err)
	}
	db.SetMaxOpenConns(1)
	n.db = db
	n.lock = lock
	if n.runtimeCPU != nil {
		n.runtimeCPU.authority, err = n.runtimeCPUAuthorityReceipt()
		if err != nil {
			db.Close()
			return fail(err)
		}
	}
	if n.runtimeCPU != nil {
		err = n.prepareRuntimeCPUPolicy()
	} else {
		_, err = n.db.Exec("CREATE TABLE IF NOT EXISTS " + resourcePolicyDefinition + "; CREATE TABLE IF NOT EXISTS " + resourceResidentDefinition)
	}
	if err != nil {
		db.Close()
		return fail(err)
	}
	var mode string
	var pool int64
	policyMode := "mode"
	if n.runtimeCPU != nil {
		policyMode = "memory_mode"
	}
	err = db.QueryRow("SELECT "+policyMode+",pool FROM policy WHERE id=1").Scan(&mode, &pool)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		db.Close()
		return fail(err)
	}
	if n.runtimeCPU != nil && err == nil && pool == 0 {
		var retained int
		if err = db.QueryRow("SELECT (SELECT COUNT(*) FROM resident)+(SELECT COUNT(*) FROM runtime_cpu_run)").Scan(&retained); err != nil || retained != 0 {
			db.Close()
			return fail(errors.New("runtimeCPU initial pool assignment has unexpected retained custody"))
		}
		// Enrollment already bound immutable CPU/root/database policy. Only
		// the initial memory-pool assignment remains after an interrupted open.
		err = sql.ErrNoRows
	}
	// Read policy before the first sampler call: legacy readers must refuse the
	// CPU-aware schema rather than observing or serving an enabled authority.
	n.frame = reader.sample(time.Now(), n.starting)
	if c.Disk != nil && !n.frame.disk.observed {
		n.frame.disk = initialDiskFrame
	}
	// A real CPU delta still needs two observations before admission.
	if err == nil {
		var residents int
		if err = db.QueryRow("SELECT COUNT(*) FROM resident").Scan(&residents); err != nil {
			db.Close()
			return fail(err)
		}
		if mode != string(c.MemoryPolicy) && residents != 0 {
			db.Close()
			return fail(errors.New("memory policy change requires explicit drain of all tracked starting/resident/deleting sandboxes"))
		}
		if c.MemoryPoolBytes != 0 {
			if c.MemoryPoolBytes < pool {
				db.Close()
				return fail(errors.New("explicit assigned memory pool is smaller than the persisted pool; operator shrink is not allowed"))
			}
			if c.MemoryPoolBytes > pool && c.MemoryPoolBytes > n.frame.memoryTotal-systemReserveBytes {
				db.Close()
				return fail(errors.New("explicit assigned memory pool exceeds current total memory limit minus reserve"))
			}
			pool = c.MemoryPoolBytes
		}
		// UNKNOWN runtime custody may conservatively charge more than the pool.
		// Preserve that debt across reopen so absence can still be settled;
		// signed prospective headroom fences new admission until it is repaid.
		if _, err = n.db.Exec("UPDATE policy SET "+policyMode+"=?,pool=? WHERE id=1", string(c.MemoryPolicy), pool); err != nil {
			db.Close()
			return fail(err)
		}
		n.cfg.MemoryPoolBytes = pool
	} else if errors.Is(err, sql.ErrNoRows) {
		pool = c.MemoryPoolBytes
		if pool == 0 {
			pool = n.frame.memory - systemReserveBytes
		}
		if pool <= 0 {
			db.Close()
			return fail(errors.New("initial node memory headroom does not exceed 4GiB system reserve; configure an assigned pool only with adequate headroom"))
		}
		if pool > n.frame.memoryTotal-systemReserveBytes {
			db.Close()
			return fail(errors.New("initial assigned memory pool exceeds total memory limit minus reserve"))
		}
		n.cfg.MemoryPoolBytes = pool
		if n.runtimeCPU != nil {
			err = n.assignRuntimeCPUPool(pool)
		} else {
			_, err = n.db.Exec("INSERT INTO policy(id,mode,pool) VALUES(1,?,?)", string(c.MemoryPolicy), pool)
		}
		if err != nil {
			db.Close()
			return fail(err)
		}
	} else {
		db.Close()
		return fail(err)
	}
	if err = db.QueryRow("SELECT COALESCE(SUM(charged),0) FROM resident").Scan(&n.committed); err != nil {
		db.Close()
		return fail(err)
	}
	if c.Disk != nil {
		if err = n.prepareDiskQuotaPolicy(); err != nil {
			db.Close()
			return fail(err)
		}
		if err = n.loadDiskCommitments(); err != nil {
			db.Close()
			return fail(err)
		}
		if err = n.checkpointDiskPolicy(); err != nil {
			db.Close()
			return fail(err)
		}
	} else {
		if err = n.refuseEnrolledDiskWithoutConfig(); err != nil {
			db.Close()
			return fail(err)
		}
	}
	n.identity, err = persistentIdentity(db)
	if err != nil {
		db.Close()
		return fail(err)
	}
	if n.runtimeCPU != nil {
		if err = n.checkpointRuntimeCPUPolicy(); err != nil {
			db.Close()
			return fail(err)
		}
		if err = n.recoverRuntimeCPURuns(); err != nil {
			// Recovery uncertainty is resident custody, not an invitation to
			// create a replacement. Keep this authority available for settlement.
			n.ledgerErr = err
		}
	}
	if n.cfg.StartupOverflow == nil {
		n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "queue", MaxQueued: int(max(int64(1), min(int64(10000), defaultStartupQueueWaves*(n.frame.capacity/n.cfg.StartupCPUMilliPerVCPU)))), MaxWaitSeconds: 30}
	}
	n.publishCapacityLocked()
	go n.observe()
	opened = true
	return n, nil
}

var poolUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Identity identifies this persistent physical pool, not a Worker or native home.
// It remains unchanged by policy changes, restarts, and normal authority Close.
func (n *NodeResources) Identity() string { return n.identity }

func persistentIdentity(db *sql.DB) (string, error) {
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

func (n *NodeResources) observe() {
	defer close(n.stopped)
	timer := time.NewTicker(n.cadence)
	defer timer.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-timer.C:
			n.mu.Lock()
			n.frame = n.reader.sample(time.Now(), n.starting)
			var pool, charge int64
			var probeErr error
			if err := n.db.QueryRow("SELECT pool,COALESCE((SELECT charged FROM resident LIMIT 1),0) FROM policy WHERE id=1").Scan(&pool, &charge); err != nil {
				probeErr = err
			}
			if probeErr == nil && n.cfg.Disk != nil {
				var diskPool int64
				if err := n.db.QueryRow("SELECT pool_bytes FROM disk_policy WHERE id=1").Scan(&diskPool); err != nil {
					probeErr = err
				}
			}
			n.observeLedgerErr = probeErr
			n.publishCapacityLocked()
			n.drainLocked()
			n.mu.Unlock()
		}
	}
}
func (n *NodeResources) Close() error {
	n.closeOnce.Do(func() {
		close(n.stop)
		<-n.stopped
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, w := range n.queue {
			w.err = errors.New("node resource authority closed")
			close(w.done)
		}
		n.queue = nil
		n.publishCapacityLocked()
		// Close only this reference. IMPORT may retain the same flock OFD in
		// a child; LOCK_UN here would incorrectly unlock every duplicate.
		n.ownerClosed = true
		n.closeErr = errors.Join(n.closeErr, n.closeRuntimeCPU(), n.closeDiskQuota(), n.db.Close(), n.lock.Close())
	})
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.closeErr
}

// Acquire reserves startup CPU and forecast RAM before any native creation.
// memory is the declared geometry; guaranteed RAM remains durable until absence.
// On a disk-quota-enrolled authority, callers must use AcquireWithDisk.
func (n *NodeResources) Acquire(ctx context.Context, sid, owner string, cpu, memory int64) (*StartupClaim, error) {
	return n.AcquireWithDisk(ctx, sid, owner, cpu, memory, 0, 0)
}

// AcquireWithDisk atomically reserves startup CPU, forecast RAM, and (when disk
// quota is enrolled) worst-case private CoW disk bytes and host inodes before
// any native creation.
func (n *NodeResources) AcquireWithDisk(ctx context.Context, sid, owner string, cpu, memory, diskBytes, diskInodes int64) (*StartupClaim, error) {
	return n.acquireWithDisk(ctx, sid, owner, cpu, memory, diskBytes, 0, diskInodes)
}

// Only the guest rootfs is geometry-limited. Queue and persist the entire
// private reservation so overlays compete for the same physical headroom.
func (n *NodeResources) acquireWithDisk(ctx context.Context, sid, owner string, cpu, memory, rootfsBytes, extraBytes, diskInodes int64) (*StartupClaim, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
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
	n.mu.Lock()
	select {
	case <-n.stop:
		n.mu.Unlock()
		return nil, errors.New("node resource authority closed")
	default:
	}
	if cpu > n.frame.capacity || memory > n.cfg.MemoryPoolBytes {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: demand exceeds assigned node CPU or memory pool", ErrResourceUnavailable)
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
	if n.cfg.StartupOverflow.Mode == "queue" && len(n.queue) >= n.cfg.StartupOverflow.MaxQueued {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: startup queue full", ErrResourceUnavailable)
	}
	w := &resourceWaiter{ctx: ctx, sid: sid, owner: owner, cpu: cpu, memory: memory, declaredMemory: declaredMemory, diskBytes: diskBytes, diskInodes: diskInodes, done: make(chan struct{})}
	if n.cfg.StartupOverflow.Mode == "queue" {
		w.deadline = time.Now().Add(time.Duration(n.cfg.StartupOverflow.MaxWaitSeconds) * time.Second)
	}
	n.queue = append(n.queue, w)
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()
	var timeout <-chan time.Time
	if n.cfg.StartupOverflow.Mode == "queue" {
		timer := time.NewTimer(time.Until(w.deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-w.done:
		return w.result()
	case <-timeout:
		n.mu.Lock()
		for j, q := range n.queue {
			if q == w {
				n.queue = append(n.queue[:j], n.queue[j+1:]...)
				n.publishCapacityLocked()
				n.drainLocked()
				n.mu.Unlock()
				return nil, fmt.Errorf("%w: startup queue wait expired", ErrResourceUnavailable)
			}
		}
		// Admission won the race with the deadline; its claim is authoritative.
		n.mu.Unlock()
		return w.result()
	case <-ctx.Done():
		n.mu.Lock()
		for j, q := range n.queue {
			if q == w {
				n.queue = append(n.queue[:j], n.queue[j+1:]...)
				n.publishCapacityLocked()
				break
			}
		}
		lease := w.lease
		n.drainLocked()
		n.mu.Unlock()
		if lease != nil {
			lease.Finish(false, false)
		}
		return nil, ctx.Err()
	}
}

func (n *NodeResources) drainLocked() {
	defer n.publishCapacityLocked()
	for len(n.queue) > 0 {
		w := n.queue[0]
		if !w.deadline.IsZero() && !time.Now().Before(w.deadline) {
			w.err = fmt.Errorf("%w: startup queue wait expired", ErrResourceUnavailable)
			n.queue = n.queue[1:]
			n.publishCapacityLocked()
			close(w.done)
			continue
		}
		if err := w.ctx.Err(); err != nil {
			w.err = err
			n.queue = n.queue[1:]
			n.publishCapacityLocked()
			close(w.done)
			continue
		}
		if w.cpu > n.frame.capacity {
			w.err = fmt.Errorf("%w: demand exceeds current assigned CPU capacity", ErrResourceUnavailable)
			n.queue = n.queue[1:]
			n.publishCapacityLocked()
			close(w.done)
			continue
		}
		if _, exists := n.claims[w.sid]; exists {
			w.err = errors.New("startup claim already active for sandbox")
		} else {
			var bytes, charged int64
			var owner, phase, reason string
			err := n.db.QueryRow("SELECT bytes,owner,charged,phase,reason FROM resident WHERE sid=?", w.sid).Scan(&bytes, &owner, &charged, &phase, &reason)
			existing := err == nil
			var prevDiskBytes, prevDiskInodes, prevDiskAllocBytes, prevDiskAllocInodes int64
			var prevDiskPhase, prevDiskReason string
			var diskRowErr error
			if err == nil && n.cfg.Disk != nil {
				var diskOwner string
				diskRowErr = n.db.QueryRow("SELECT owner,disk_bytes,disk_inodes,allocated_bytes,allocated_inodes,phase,reason FROM disk_resident WHERE sid=?", w.sid).
					Scan(&diskOwner, &prevDiskBytes, &prevDiskInodes, &prevDiskAllocBytes, &prevDiskAllocInodes, &prevDiskPhase, &prevDiskReason)
				if diskRowErr != nil {
					if errors.Is(diskRowErr, sql.ErrNoRows) {
						err = errors.New("resident custody missing matching disk quota reservation")
					} else {
						err = diskRowErr
					}
				} else if diskOwner != w.owner || prevDiskBytes != w.diskBytes || prevDiskInodes != w.diskInodes {
					err = errors.New("sandbox disk reservation geometry or owner differs")
				}
			}
			creditedDiskBytes, creditedDiskInodes := int64(0), int64(0)
			creditedUnconsumedBytes, creditedUnconsumedInodes := int64(0), int64(0)
			if existing && n.cfg.Disk != nil && err == nil {
				creditedDiskBytes = prevDiskBytes
				creditedDiskInodes = prevDiskInodes
				creditedUnconsumedBytes = prevDiskBytes - prevDiskAllocBytes
				creditedUnconsumedInodes = prevDiskInodes - prevDiskAllocInodes
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				w.err = err
				if diskRowErr != nil || !strings.Contains(err.Error(), "geometry or owner differs") {
					n.ledgerErr = err
				}
			} else if existing && (bytes != w.declaredMemory || owner != w.owner) {
				w.err = errors.New("sandbox memory reservation geometry or owner differs")
			} else if w.memory-charged > n.cfg.MemoryPoolBytes-n.committed {
				w.err = fmt.Errorf("%w: resident maximum RAM commitments fill assigned pool", ErrResourceUnavailable)
			} else if n.cfg.Disk != nil && w.diskBytes-creditedDiskBytes > saturatingSub(n.cfg.Disk.PoolBytes, n.committedDiskBytes) {
				w.err = fmt.Errorf("%w: resident disk commitments fill assigned pool", ErrResourceUnavailable)
			} else if n.cfg.Disk != nil && w.diskInodes-creditedDiskInodes > saturatingSub(n.cfg.Disk.InodePool, n.committedDiskInodes) {
				w.err = fmt.Errorf("%w: resident host inode commitments fill assigned pool", ErrResourceUnavailable)
			} else if n.cfg.Disk != nil && n.frame.disk.observed && diskLimitShrank(n.cfg.Disk, n.frame.disk) {
				w.err = fmt.Errorf("%w: assigned disk or inode limit shrank below persisted pool", ErrResourceUnavailable)
			} else if n.cfg.Disk != nil && n.frame.disk.observed && diskStateReserveLow(n.cfg.Disk, n.frame.disk) {
				w.err = fmt.Errorf("%w: state filesystem below disk recovery reserve", ErrResourceUnavailable)
			} else if n.cfg.Disk != nil && n.frame.disk.observed && func() bool {
				ab, ai := prospectiveDiskBudget(n.cfg.Disk, n.frame.disk, n.committedDiskBytes, n.committedDiskInodes, n.unconsumedDiskBytes, n.unconsumedDiskInodes, creditedDiskBytes, creditedUnconsumedBytes, creditedDiskInodes, creditedUnconsumedInodes)
				return w.diskBytes > ab || w.diskInodes > ai
			}() {
				w.err = fmt.Errorf("%w: insufficient physical disk byte or inode headroom", ErrResourceUnavailable)
			} else if !w.deadline.IsZero() && !time.Now().Before(w.deadline) {
				w.err = fmt.Errorf("%w: startup queue wait expired", ErrResourceUnavailable)
			} else if !n.admissionWithDiskLocked(w.cpu, w.memory, charged, w.diskBytes, w.diskInodes, creditedDiskBytes, creditedUnconsumedBytes, creditedDiskInodes, creditedUnconsumedInodes).Accepting {
				return
			} else {
				tx, txErr := n.db.Begin()
				if txErr != nil {
					err = txErr
				} else {
					if !existing {
						_, err = tx.Exec("INSERT INTO resident(sid,bytes,charged,phase,owner) VALUES(?,?,?,'reserved',?)", w.sid, w.declaredMemory, w.memory, w.owner)
						if err == nil && n.cfg.Disk != nil {
							_, err = tx.Exec("INSERT INTO disk_resident(sid,owner,disk_bytes,disk_inodes,allocated_bytes,allocated_inodes,guest_inodes,phase,reason) VALUES(?,?,?,?,0,0,0,'reserved','')", w.sid, w.owner, w.diskBytes, w.diskInodes)
						}
					} else {
						_, err = tx.Exec("UPDATE resident SET charged=?,phase='reserved',reason='' WHERE sid=?", w.memory, w.sid)
						if err == nil && n.cfg.Disk != nil {
							_, err = tx.Exec("UPDATE disk_resident SET phase='reserved',reason='' WHERE sid=?", w.sid)
						}
					}
					if err == nil {
						err = tx.Commit()
					} else {
						_ = tx.Rollback()
					}
				}
				if err != nil {
					w.err = err
					n.ledgerErr = err
				} else {
					n.committed += w.memory - charged
					if n.cfg.Disk != nil {
						if !existing {
							n.committedDiskBytes = saturatingAdd(n.committedDiskBytes, w.diskBytes)
							n.committedDiskInodes = saturatingAdd(n.committedDiskInodes, w.diskInodes)
							n.unconsumedDiskBytes = saturatingAdd(n.unconsumedDiskBytes, w.diskBytes)
							n.unconsumedDiskInodes = saturatingAdd(n.unconsumedDiskInodes, w.diskInodes)
						}
						n.pendingDiskBytes = saturatingAdd(n.pendingDiskBytes, w.diskBytes)
						n.pendingDiskInodes = saturatingAdd(n.pendingDiskInodes, w.diskInodes)
					}
					claim := &StartupClaim{
						node: n, sid: w.sid, cpu: w.cpu, memory: w.memory,
						diskBytes: w.diskBytes, diskInodes: w.diskInodes,
						newReservation: !existing, previousCharge: charged, previousPhase: phase, previousReason: reason,
						previousDiskBytes: prevDiskBytes, previousDiskInodes: prevDiskInodes,
						previousDiskAllocatedBytes: prevDiskAllocBytes, previousDiskAllocatedInodes: prevDiskAllocInodes,
						previousDiskPhase: prevDiskPhase, previousDiskReason: prevDiskReason,
					}
					n.claims[w.sid] = claim
					n.cpu += w.cpu
					n.pending += w.memory
					w.lease = claim
				}
			}
		}
		n.queue = n.queue[1:]
		n.publishCapacityLocked()
		close(w.done)
	}
}

// StartupClaim is one exact-once startup lease, including guest init/storage/health.
type StartupClaim struct {
	node                        *NodeResources
	sid                         string
	cpu, memory                 int64
	diskBytes, diskInodes       int64
	newReservation              bool
	previousCharge              int64
	previousPhase               string
	previousReason              string
	previousDiskBytes           int64
	previousDiskInodes          int64
	previousDiskAllocatedBytes  int64
	previousDiskAllocatedInodes int64
	previousDiskPhase           string
	previousDiskReason          string
	nativeIntent                bool
	finished                    bool
	startAttempted              bool
	runtimeCPUUnknown           bool
	runtimeCPUOperation         string
}

// BeginNative durably records mutation intent before invoking a native creator.
// It is not an ownership ACK. A previous ended run cannot prove this attempt absent.
func (c *StartupClaim) BeginNative() error {
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if c.finished || c.nativeIntent {
		return errors.New("startup native intent already entered or finished")
	}
	if !c.newReservation {
		var previous RunIdentity
		if err := n.db.QueryRow("SELECT pid,start_ticks,uid FROM resident WHERE sid=?", c.sid).Scan(&previous.PID, &previous.StartTicks, &previous.UID); err != nil {
			n.ledgerErr = err
			return err
		}
		if acceptedRunState(previous) != "run-ended" {
			return errors.New("previous native run absence unproven before new mutation intent")
		}
	}
	if n.runtimeCPU != nil {
		return c.beginRuntimeCPUNativeLocked()
	}
	tx, err := n.db.Begin()
	if err != nil {
		n.ledgerErr = err
		return err
	}
	if _, err = tx.Exec("UPDATE resident SET phase='native-starting',reason='native-startup-identity-pending',pid=0,start_ticks=0,uid=0,exe_dev=0,exe_ino=0 WHERE sid=?", c.sid); err != nil {
		_ = tx.Rollback()
		n.ledgerErr = err
		return err
	}
	if n.cfg.Disk != nil {
		if _, err = tx.Exec("UPDATE disk_resident SET phase='native-starting',reason='native-startup-identity-pending' WHERE sid=?", c.sid); err != nil {
			_ = tx.Rollback()
			n.ledgerErr = err
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		n.ledgerErr = err
		return err
	}
	c.nativeIntent = true
	return nil
}

func (c *StartupClaim) Register(run RunIdentity, executable string) error {
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if c.finished {
		return errors.New("startup claim already finished")
	}
	if !c.nativeIntent {
		return errors.New("native run registration requires prior durable startup intent")
	}
	if _, registered := n.starting[c.sid]; registered {
		return errors.New("startup run identity already registered")
	}
	for _, existing := range n.starting {
		if existing.identity == run {
			return errors.New("accepted native run is already bound to another startup")
		}
	}
	var proof executableIdentity
	var err error
	if n.runtimeCPU != nil {
		proof, err = c.validateRuntimeCPURegistrationLocked(run, executable)
	} else {
		proof, err = n.reader.validate(run, executable)
	}
	if err != nil {
		return err
	}
	if _, err = n.db.Exec("UPDATE resident SET pid=?,start_ticks=?,uid=?,exe_dev=?,exe_ino=? WHERE sid=?", run.PID, run.StartTicks, run.UID, proof.device, proof.inode, c.sid); err != nil {
		n.ledgerErr = err
		if n.runtimeCPU != nil {
			c.runtimeCPUUnknown = true
			return n.runtimeCPUUnknownLocked(c.sid, err)
		}
		return err
	}
	starting := &startingRun{identity: run, executable: executable}
	if n.runtimeCPU != nil {
		starting.runtimeCPU = n.runtimeCPU.runs[c.sid]
	}
	n.starting[c.sid] = starting
	return nil
}

// Finish releases startup CPU. Unknown cleanup keeps RAM; only a successful
// measured-headroom startup relinquishes its future RAM commitment.
func (c *StartupClaim) Finish(owned, ready bool) error {
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	if c.finished {
		return nil
	}
	c.finished = true
	// Remove subtraction membership before freeing forecast CPU: the departing
	// guest becomes background in the same last-observed frame, without an idle gap.
	delete(n.starting, c.sid)
	if n.frame.current != nil && n.frame.err == nil {
		if _, credited := n.frame.current.runs[c.sid]; credited {
			delete(n.frame.current.runs, c.sid)
			n.frame = cpuHeadroom(n.frame, n.frame.current, n.frame.previous, n.frame.physicalCapacity)
		}
	}
	delete(n.claims, c.sid)
	n.cpu -= c.cpu
	n.pending -= c.memory
	if n.cfg.Disk != nil {
		n.pendingDiskBytes = saturatingSub(n.pendingDiskBytes, c.diskBytes)
		n.pendingDiskInodes = saturatingSub(n.pendingDiskInodes, c.diskInodes)
	}
	n.publishCapacityLocked()
	var err error
	if c.runtimeCPUUnknown {
		owned, ready = true, false
	}
	retain := owned || c.nativeIntent
	if !retain && c.newReservation {
		err = n.removeLocked(c.sid)
	} else {
		charged := c.memory
		phase := "unknown"
		reason := "startup-cleanup-pending"
		diskPhase := "unknown"
		diskReason := "startup-cleanup-pending"
		if ready {
			phase = "resident"
			reason = ""
			diskPhase = "resident"
			diskReason = ""
			if n.cfg.MemoryPolicy == MeasuredHeadroom {
				charged = 0
			}
		}
		if !retain {
			charged = c.previousCharge
			phase = c.previousPhase
			reason = c.previousReason
			diskPhase = c.previousDiskPhase
			diskReason = c.previousDiskReason
		}
		// Cleanup may already have proven absence and removed the row.
		var declaredMemory, oldCharge int64
		err = n.db.QueryRow("SELECT bytes,charged FROM resident WHERE sid=?", c.sid).Scan(&declaredMemory, &oldCharge)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		} else if err == nil {
			if c.runtimeCPUUnknown {
				// RuntimeCPU custody uncertainty is not a healthy startup window.
				// Keep its conservative full charge even when startup used a forecast.
				charged = declaredMemory
			}
			tx, txErr := n.db.Begin()
			if txErr != nil {
				err = txErr
			} else {
				_, err = tx.Exec("UPDATE resident SET phase=?,charged=?,reason=? WHERE sid=?", phase, charged, reason, c.sid)
				if err == nil && n.cfg.Disk != nil {
					if diskPhase == "" {
						diskPhase = phase
					}
					_, err = tx.Exec("UPDATE disk_resident SET phase=?,reason=? WHERE sid=?", diskPhase, diskReason, c.sid)
				}
				if err == nil {
					err = tx.Commit()
				} else {
					_ = tx.Rollback()
				}
			}
			if err == nil {
				n.committed += charged - oldCharge
			}
		}
	}
	if err != nil {
		n.ledgerErr = err
	}
	n.publishCapacityLocked()
	n.drainLocked()
	return err
}
func (n *NodeResources) removeLocked(sid string) error {
	defer n.publishCapacityLocked()
	if err := n.retireRuntimeCPURunLocked(sid); err != nil {
		return err
	}
	var bytes int64
	err := n.db.QueryRow("SELECT charged FROM resident WHERE sid=?", sid).Scan(&bytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		n.ledgerErr = err
		return err
	}
	var diskBytes, diskInodes, allocBytes, allocInodes int64
	hasDiskRow := false
	if n.cfg.Disk != nil {
		dErr := n.db.QueryRow("SELECT disk_bytes,disk_inodes,allocated_bytes,allocated_inodes FROM disk_resident WHERE sid=?", sid).
			Scan(&diskBytes, &diskInodes, &allocBytes, &allocInodes)
		if dErr == nil {
			hasDiskRow = true
		} else if !errors.Is(dErr, sql.ErrNoRows) {
			n.ledgerErr = dErr
			return dErr
		}
	}
	tx, err := n.db.Begin()
	if err != nil {
		n.ledgerErr = err
		return err
	}
	if hasDiskRow {
		if _, err = tx.Exec("DELETE FROM disk_resident WHERE sid=?", sid); err != nil {
			_ = tx.Rollback()
			n.ledgerErr = err
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM resident WHERE sid=?", sid); err != nil {
		_ = tx.Rollback()
		n.ledgerErr = err
		return err
	}
	if err = tx.Commit(); err != nil {
		n.ledgerErr = err
		return err
	}
	n.committed -= bytes
	if hasDiskRow {
		n.committedDiskBytes = saturatingSub(n.committedDiskBytes, diskBytes)
		n.committedDiskInodes = saturatingSub(n.committedDiskInodes, diskInodes)
		n.unconsumedDiskBytes = saturatingSub(n.unconsumedDiskBytes, diskBytes-allocBytes)
		n.unconsumedDiskInodes = saturatingSub(n.unconsumedDiskInodes, diskInodes-allocInodes)
	}
	return nil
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

// AdmissionWithDisk evaluates prospective CPU, RAM, disk byte and host inode
// headroom against the cached authority state without mutating reservations.
func (n *NodeResources) AdmissionWithDisk(cpuMilli, memoryBytes, diskBytes, diskInodes int64) ResourceAdmission {
	n.mu.Lock()
	defer n.mu.Unlock()
	if cpuMilli <= 0 {
		return ResourceAdmission{Reason: "invalid node resource demand"}
	}
	a := n.admissionWithDiskLocked(cpuMilli, StartupMemoryDemand(memoryBytes, n.cfg.StartupMemoryPercent), 0, diskBytes, diskInodes, 0, 0, 0, 0)
	if n.cfg.StartupOverflow.Mode == "queue" && cpuMilli <= n.frame.capacity {
		a = n.admissionWithDiskLocked(0, StartupMemoryDemand(memoryBytes, n.cfg.StartupMemoryPercent), 0, diskBytes, diskInodes, 0, 0, 0, 0)
		if a.Accepting && len(n.queue) >= n.cfg.StartupOverflow.MaxQueued {
			a.Accepting = false
			a.Reason = "startup queue full"
		}
	}
	if n.cfg.Disk != nil && diskBytes > n.cfg.Disk.MaxSandboxDiskBytes {
		a.Accepting = false
		a.Reason = "sandbox disk demand exceeds configured maxSandboxDiskBytes"
	}
	return a
}

func (n *NodeResources) admissionLocked(cpuMilli, memoryBytes, credited int64) ResourceAdmission {
	return n.admissionWithDiskLocked(cpuMilli, memoryBytes, credited, 0, 0, 0, 0, 0, 0)
}

// credited is the existing durable charge when reacquiring an exact reservation.
func (n *NodeResources) admissionWithDiskLocked(cpuMilli, memoryBytes, credited, diskBytes, diskInodes, creditedDiskBytes, creditedUnconsumedBytes, creditedDiskInodes, creditedUnconsumedInodes int64) ResourceAdmission {
	availableCPU, availableMemory := n.prospectiveBudgetLocked(credited)
	a := ResourceAdmission{
		CapacityCPU:          n.frame.capacity,
		AvailableCPU:         availableCPU,
		MemoryPoolBytes:      n.cfg.MemoryPoolBytes,
		AvailableMemoryBytes: availableMemory,
	}
	if n.cfg.Disk != nil {
		availDiskBytes, availDiskInodes := prospectiveDiskBudget(
			n.cfg.Disk, n.frame.disk,
			n.committedDiskBytes, n.committedDiskInodes,
			n.unconsumedDiskBytes, n.unconsumedDiskInodes,
			creditedDiskBytes, creditedUnconsumedBytes,
			creditedDiskInodes, creditedUnconsumedInodes,
		)
		a.DiskQuotaEnabled = true
		a.DiskPoolBytes = n.cfg.Disk.PoolBytes
		a.AvailableDiskBytes = availDiskBytes
		a.DiskInodePool = n.cfg.Disk.InodePool
		a.AvailableDiskInodes = availDiskInodes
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
	case n.ledgerErr != nil || n.observeLedgerErr != nil:
		a.Reason = "node resource ledger unavailable"
	case cpuMilli < 0 || memoryBytes <= 0 || diskBytes < 0 || diskInodes < 0:
		a.Reason = "invalid node resource demand"
	case n.cfg.Disk != nil && (diskBytes <= 0 || diskInodes <= 0):
		a.Reason = "invalid node disk resource demand"
	case n.cfg.Disk == nil && (diskBytes != 0 || diskInodes != 0):
		a.Reason = "disk resource demand supplied to authority without disk quota"
	case n.frame.err != nil:
		a.Reason = "node resource observation unavailable"
	case n.frame.reason != "":
		a.Reason = n.frame.reason
	case time.Since(n.frame.at) > 3*n.cadence:
		a.Reason = "CPU observation stale"
	case n.cfg.MemoryPoolBytes > n.frame.memoryTotal-systemReserveBytes:
		a.Reason = "assigned memory limit shrank below persisted pool; existing promises retained, no new grants"
	case n.cfg.Disk != nil && !n.frame.disk.observed:
		a.Reason = "node disk observation unavailable"
	case n.cfg.Disk != nil && diskLimitShrank(n.cfg.Disk, n.frame.disk):
		a.Reason = "assigned disk or inode limit shrank below persisted pool; existing promises retained, no new grants"
	case n.cfg.Disk != nil && diskStateReserveLow(n.cfg.Disk, n.frame.disk):
		a.Reason = "state filesystem below disk recovery reserve"
	case n.cfg.Disk != nil && diskBytes > a.AvailableDiskBytes:
		a.Reason = "insufficient physical disk headroom"
	case n.cfg.Disk != nil && diskInodes > a.AvailableDiskInodes:
		a.Reason = "insufficient physical host inode headroom"
	case cpuMilli > 0 && cpuMilli > a.AvailableCPU:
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
	AvailableMemoryBytes                                      int64 // observed min host/cgroup headroom minus the system reserve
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
	s := NodeResourceStatus{MemoryPolicy: n.cfg.MemoryPolicy, MemoryPoolBytes: n.cfg.MemoryPoolBytes, CommittedMemoryBytes: n.committed, PendingMemoryBytes: n.pending, AvailableMemoryBytes: n.frame.memory - systemReserveBytes, ClaimedCPU: n.cpu, AvailableCPU: n.frame.freeCPU, CapacityCPU: n.frame.capacity, Waiting: len(n.queue), Reason: n.frame.reason}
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
	} else if n.cfg.MemoryPoolBytes > n.frame.memoryTotal-systemReserveBytes {
		s.Reason = "assigned memory limit shrank below persisted pool; existing promises retained, no new grants"
	} else if n.cfg.Disk != nil && !n.frame.disk.observed {
		s.Reason = "node disk observation unavailable"
	} else if n.cfg.Disk != nil && diskLimitShrank(n.cfg.Disk, n.frame.disk) {
		s.Reason = "assigned disk or inode limit shrank below persisted pool; existing promises retained, no new grants"
	} else if n.cfg.Disk != nil && diskStateReserveLow(n.cfg.Disk, n.frame.disk) {
		s.Reason = "state filesystem below disk recovery reserve"
	}
	if err := n.db.QueryRow("SELECT COUNT(*) FROM resident").Scan(&s.TrackedResidents); err != nil {
		s.Reason = "node resource ledger unavailable"
		n.observeLedgerErr = err
		n.publishCapacityLocked()
	} else if n.ledgerErr != nil || n.observeLedgerErr != nil {
		s.Reason = "node resource ledger unavailable"
	}
	rows, err := n.db.Query("SELECT sid,reason FROM resident WHERE reason!=''")
	if err != nil {
		s.Reason = "node resource ledger unavailable"
		n.ledgerErr = err
		return s
	}
	defer rows.Close()
	for rows.Next() {
		var sid, reason string
		if err = rows.Scan(&sid, &reason); err != nil {
			s.Reason = "node resource ledger unavailable"
			n.ledgerErr = err
			return s
		}
		if s.PendingReasons == nil {
			s.PendingReasons = make(map[string]string)
		}
		s.PendingReasons[sid] = reason
	}
	if rows.Err() != nil {
		s.Reason = "node resource ledger unavailable"
		n.ledgerErr = rows.Err()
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
		if err := n.validateRuntimeCPUPolicy(); err != nil {
			return true, err
		}
	}
	if err := n.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM resident),
 (SELECT value FROM metadata WHERE key='pool_uuid'),
 (SELECT `+policyMode+` FROM policy WHERE id=1),
 (SELECT pool FROM policy WHERE id=1),
 (SELECT sql FROM sqlite_master WHERE type='table' AND name='resident'),
 (SELECT sql FROM sqlite_master WHERE type='table' AND name='policy'),
 (SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata')`).Scan(&retained, &identity, &mode, &pool, &residentSQL, &policySQL, &metadataSQL); err != nil {
		n.ledgerErr = err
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
		if err := n.validateDiskSchema(); err != nil {
			return true, err
		}
		if err := n.db.QueryRow("SELECT EXISTS(SELECT 1 FROM disk_resident) OR EXISTS(SELECT 1 FROM disk_cache WHERE kind!='template' OR phase!='committed')").Scan(&diskRetained); err != nil {
			n.ledgerErr = err
			return true, errors.New("node disk resource custody unavailable")
		}
		diskRetained = diskRetained || n.committedDiskBytes != 0 || n.committedDiskInodes != 0 || n.pendingDiskBytes != 0 || n.pendingDiskInodes != 0
	}
	return retained || diskRetained || n.committed != 0 || n.pending != 0 || n.cpu != 0 || len(n.queue) != 0 || len(n.claims) != 0 || len(n.starting) != 0, nil
}

func resourceTableMatches(statement, definition string) bool {
	statement, ok := strings.CutPrefix(statement, "CREATE TABLE ")
	return ok && strings.TrimPrefix(statement, "IF NOT EXISTS ") == definition
}

// ConfirmAbsent is called only after the exclusive native authority proves absence.
func (n *NodeResources) ConfirmAbsent(sid, owner string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	var actual string
	err := n.db.QueryRow("SELECT owner FROM resident WHERE sid=?", sid).Scan(&actual)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		n.ledgerErr = err
		return err
	}
	if actual != owner {
		return errors.New("node memory reservation owner mismatch")
	}
	if _, active := n.claims[sid]; active {
		return errors.New("cannot release resident memory while startup claim remains active")
	}
	err = n.removeLocked(sid)
	n.drainLocked()
	return err
}

// The immutable SQL handle serializes receipt reads independently of admission
// sampling. Only publishing a shared ledger error requires the admission mutex.
func (n *NodeResources) residentIdentity(sid, owner string) (RunIdentity, bool, error) {
	var id RunIdentity
	var actual string
	err := n.db.QueryRow("SELECT pid,start_ticks,uid,owner FROM resident WHERE sid=?", sid).Scan(&id.PID, &id.StartTicks, &id.UID, &actual)
	if errors.Is(err, sql.ErrNoRows) {
		return id, false, nil
	}
	if err != nil {
		n.mu.Lock()
		n.ledgerErr = err
		n.publishCapacityLocked()
		n.mu.Unlock()
		return id, false, err
	}
	if actual != owner {
		return id, false, errors.New("node memory reservation owner mismatch")
	}
	return id, true, nil
}
