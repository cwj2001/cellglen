//go:build linux

package worker

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
	"golang.org/x/sys/unix"
)

const (
	runtimeCPUReadLimit     = 64 << 10
	runtimeCPURetireTimeout = 2 * time.Second
	runtimeCPURetirePoll    = 5 * time.Millisecond
	maxCPUBurstUS           = 60_000_000
)

// RuntimeCPURoot retains an operator-created, exclusively delegated cgroup-v2
// domain. It never enables controllers, changes parent limits, moves processes,
// or discovers children. Only an authenticated original receipt authorizes
// RecoverRun; Close does not close child custody.
type RuntimeCPURoot struct {
	mu              sync.RWMutex
	dir             *os.File
	path            string
	id              RuntimeCPUDirectoryIdentity
	limit           RuntimeCPULimit
	bootID          string
	createOnce      sync.Once
	createSlots     chan struct{}
	checkManagement func(string) error // nil uses the kernel hierarchy.
}

func runtimeCPUCreateParallelism(cpus int) int {
	return min(max(cpus/2, 4), 32)
}

// RuntimeCPURun owns precisely one exclusive mkdir result, including custody
// recovered with its authenticated original receipt. The retained FD pins the
// original directory and is the clone3 cgroup FD, NOT a native ExtraFile.
// There is no resource authority in this module.
type RuntimeCPURun struct {
	mu                sync.Mutex
	root              *os.File
	child             *os.File
	receipt           RuntimeCPUReceipt
	draining          bool
	startupBoosted    bool
	removeDir         func(int, string) error // nil uses unlinkat(AT_REMOVEDIR)
	telemetrySampling atomic.Bool
	telemetryPrevious *sandboxCgroupCounters // Guarded by mu; lives only with this original run.
}

// OpenRuntimeCPURoot performs real Linux capability checks, not a qualification
// claim. The caller must independently establish exclusive operator delegation.
// The management process must be outside this workload hierarchy. Unsupported
// filesystem/controller/domain layouts fail closed before creating anything.
func OpenRuntimeCPURoot(path string) (*RuntimeCPURoot, error) {
	dir, err := runtimeCPUOpenDirectory(path)
	if err != nil {
		return nil, fmt.Errorf("open runtime CPU root: %w", err)
	}
	fail := func(err error) (*RuntimeCPURoot, error) { dir.Close(); return nil, err }
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return fail(err)
	}
	if uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return fail(fmt.Errorf("%w: root is not cgroup-v2", ErrRuntimeCPUUnsupported))
	}
	id, err := runtimeCPUIdentity(dir)
	if err != nil {
		return fail(err)
	}
	bootID, err := runtimeCPUReadBootID()
	if err != nil {
		return fail(err)
	}
	root := &RuntimeCPURoot{dir: dir, path: path, id: id, bootID: bootID}
	limit, err := root.validate()
	if err != nil {
		return fail(err)
	}
	root.limit = limit
	return root, nil
}

func (r *RuntimeCPURoot) validate() (RuntimeCPULimit, error) {
	var zero RuntimeCPULimit
	if r.dir == nil {
		return zero, errors.New("runtime CPU root closed")
	}
	bootID, err := runtimeCPUReadBootID()
	if err != nil {
		return zero, err
	}
	if bootID != r.bootID {
		return zero, errors.New("runtime CPU root boot identity changed")
	}
	if err := runtimeCPUVerifyRoot(r.dir, r.path, r.id); err != nil {
		return zero, err
	}
	kind, err := runtimeCPUReadAt(r.dir, "cgroup.type")
	if err != nil || strings.TrimSpace(kind) != "domain" {
		return zero, fmt.Errorf("%w: root is not a domain: %v", ErrRuntimeCPUUnsupported, err)
	}
	for _, name := range []string{"cgroup.controllers", "cgroup.subtree_control"} {
		value, readErr := runtimeCPUReadAt(r.dir, name)
		if readErr != nil || !runtimeCPUHasField(value, "cpu") {
			return zero, fmt.Errorf("%w: CPU controller not delegated in %s: %v", ErrRuntimeCPUUnsupported, name, readErr)
		}
	}
	procs, err := runtimeCPUReadAt(r.dir, "cgroup.procs")
	if err != nil {
		return zero, err
	}
	count, err := runtimeCPUProcessCount(procs)
	if err != nil || count != 0 {
		return zero, errors.New("runtime CPU workload root must have no resident management processes")
	}
	checkManagement := r.checkManagement
	if checkManagement == nil {
		checkManagement = runtimeCPUCheckManagement
	}
	if err = checkManagement(r.path); err != nil {
		return zero, err
	}
	value, err := runtimeCPUReadAt(r.dir, "cpu.max")
	if err != nil {
		return zero, err
	}
	limit, err := runtimeCPUParseLimit(value)
	if err != nil {
		return zero, fmt.Errorf("finite runtime CPU parent capacity unavailable: %w", err)
	}
	return limit, nil
}

func (r *RuntimeCPURoot) verifyRoot() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.verifyRootLocked()
}

func (r *RuntimeCPURoot) verifyRootLocked() error {
	limit, err := r.validate()
	if err != nil {
		return err
	}
	if limit != r.limit {
		return errors.New("runtime CPU parent limit changed")
	}
	return nil
}

// CreateRun returns non-nil custody whenever mkdir succeeded, EVEN WITH ERROR.
// The parent must retain this exact result and receipt for error settlement.
// Recovery after restart requires RecoverRun and the authenticated original receipt.
func (r *RuntimeCPURoot) CreateRun(spec RuntimeCPURunSpec) (*RuntimeCPURun, error) {
	return r.createRun(spec, nil)
}

func (r *RuntimeCPURoot) createRun(spec RuntimeCPURunSpec, trace *phasetrace.Recorder) (*RuntimeCPURun, error) {
	r.createOnce.Do(func() {
		if r.createSlots == nil {
			r.createSlots = make(chan struct{}, runtimeCPUCreateParallelism(runtime.NumCPU()))
		}
	})
	var queued time.Time
	if trace != nil {
		queued = time.Now()
	}
	// Do not hold the root lock while waiting: Close, recovery and accounting
	// must not queue behind mutations that have not started.
	r.createSlots <- struct{}{}
	if trace != nil {
		start := time.Now()
		defer func() {
			trace.Record("cgroup", "create_queue", queued, start.Sub(queued))
			trace.Record("cgroup", "create_run", start, time.Since(start))
		}()
	}
	defer func() { <-r.createSlots }()
	// Only Close mutates the root. Distinct children use exclusive mkdirat;
	// a slow child configuration must not stall the accounting sampler.
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := runtimeCPUValidateSpec(spec, r.limit); err != nil {
		return nil, err
	}
	if err := r.verifyRootLocked(); err != nil {
		return nil, err
	}
	return runtimeCPUCreate(r.dir, r.path, r.id, r.limit, spec)
}

// WorkloadOOMKillCount reads the hierarchical counter from the pinned root.
// Not every delegated hierarchy exposes memory events.
func (n *NodeResources) WorkloadOOMKillCount() (uint64, bool) {
	if !n.SandboxCgroupMetricsEnabled() || n.runtimeCPU.root == nil {
		return 0, false
	}
	root := n.runtimeCPU.root
	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.dir == nil {
		return 0, false
	}
	count, ok := memoryCounter(root.dir, "memory.events", "oom_kill")
	if !ok {
		return 0, false
	}
	return count, true
}

// Receipt exposes immutable root identity/capacity for the parent's accepted
// plan before mkdir. Root receipts always have zero Child/Spec/Created fields.
func (r *RuntimeCPURoot) Receipt() RuntimeCPUReceipt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RuntimeCPUReceipt{BootID: r.bootID, RootPath: r.path, Root: r.id, ParentLimit: r.limit}
}

// Close releases only this root handle. Independently retained run handles still
// own their original groups; neither Close method removes a group implicitly.
func (r *RuntimeCPURoot) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == nil {
		return nil
	}
	err := r.dir.Close()
	r.dir = nil
	return err
}

func runtimeCPUCreate(root *os.File, path string, id RuntimeCPUDirectoryIdentity, limit RuntimeCPULimit, spec RuntimeCPURunSpec) (*RuntimeCPURun, error) {
	bootID, err := runtimeCPUReadBootID()
	if err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	run := &RuntimeCPURun{root: os.NewFile(uintptr(fd), path), receipt: RuntimeCPUReceipt{BootID: bootID, RootPath: path, Root: id, Spec: spec, ParentLimit: limit}}
	if err = unix.Mkdirat(fd, spec.Name, 0700); err != nil {
		run.root.Close()
		return nil, fmt.Errorf("exclusive runtime CPU child creation: %w", err)
	}
	run.receipt.Created = true
	// After mkdir no failure path discards custody or silently deletes the group.
	var st unix.Stat_t
	if err = unix.Fstatat(fd, spec.Name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return run, fmt.Errorf("created runtime CPU child identity unavailable: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return run, errors.New("created runtime CPU child identity drifted before capture")
	}
	run.receipt.Child = RuntimeCPUDirectoryIdentity{Device: uint64(st.Dev), Inode: st.Ino}
	childFD, err := unix.Openat(fd, spec.Name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return run, err
	}
	run.child = os.NewFile(uintptr(childFD), spec.Name)
	err = run.configure()
	return run, err
}

func (r *RuntimeCPURun) configure() error {
	r.receipt.Configured = false
	if err := r.verify(); err != nil {
		return err
	}
	kind, err := runtimeCPUReadAt(r.child, "cgroup.type")
	if err != nil || strings.TrimSpace(kind) != "domain" {
		return fmt.Errorf("%w: created CPU child is not a domain: %v", ErrRuntimeCPUUnsupported, err)
	}
	spec := r.receipt.Spec
	max := fmt.Sprintf("%d %d", spec.Limit.QuotaUS, spec.Limit.PeriodUS)
	if err = runtimeCPUWriteAt(r.child, "cpu.max", max); err != nil {
		return err
	}
	if err = runtimeCPUConfigureBurst(r.child, spec.Limit.QuotaUS, runtimeCPUWriteAt); err != nil {
		return err
	}
	r.startupBoosted = spec.StartupWeight > spec.Weight
	if err = runtimeCPUWriteAt(r.child, "cpu.weight", strconv.FormatUint(r.effectiveWeight(), 10)); err != nil {
		return err
	}
	if err = r.verifyConfiguration(); err != nil {
		return err
	}
	r.receipt.Configured = true
	return nil
}

func runtimeCPUConfigureBurst(dir *os.File, quotaUS uint64, write func(*os.File, string, string) error) error {
	if quotaUS == 0 {
		return nil
	}
	err := write(dir, "cpu.max.burst", strconv.FormatUint(min(quotaUS, maxCPUBurstUS), 10))
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
		return nil // Older kernels need not expose or implement this control.
	}
	return err
}

// effectiveWeight is called under mu or before publishing a new run.
func (r *RuntimeCPURun) effectiveWeight() uint64 {
	spec := r.receipt.Spec
	if r.startupBoosted && spec.StartupWeight > spec.Weight {
		return spec.StartupWeight
	}
	return spec.Weight
}

// IsStartupBoosted reports whether the original startup weight is unsettled.
func (r *RuntimeCPURun) IsStartupBoosted() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.startupBoosted
}

// SettleSteadyWeight restores the original steady weight only after proving
// original custody and the expected startup configuration. It is idempotent
// after a verified settlement. Failure permanently fences this handle even
// when the original controls later appear healthy again.
func (r *RuntimeCPURun) SettleSteadyWeight() error {
	return r.settleWeight(false)
}

// Finish also checks a run that never had a startup boost. A second public
// settlement, in contrast, must remain an idempotent no-op.
func (r *RuntimeCPURun) settleWeight(checkSteady bool) (err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer func() {
		if err != nil {
			r.markDraining()
		}
	}()
	if !r.startupBoosted {
		if checkSteady {
			return r.verifyConfiguration()
		}
		return nil
	}
	if r.draining || r.receipt.Retired || r.child == nil {
		return errors.New("original runtime CPU group is unavailable for startup weight settlement")
	}
	if err := r.verifyConfiguration(); err != nil {
		return err
	}
	steady := r.receipt.Spec.Weight
	if err := runtimeCPUWriteAt(r.child, "cpu.weight", strconv.FormatUint(steady, 10)); err != nil {
		return err
	}
	weight, err := r.readWeight()
	if err != nil {
		return err
	}
	if weight != steady {
		return errRuntimeCPUWeightMismatch
	}
	if err := r.verify(); err != nil {
		return err
	}
	r.startupBoosted = false
	return nil
}

func (r *RuntimeCPURun) Receipt() RuntimeCPUReceipt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.receipt
}

// ApplyDiskIO writes and verifies a device rule on the retained run directory.
func (r *RuntimeCPURun) ApplyDiskIO(dev DeviceID, limits DiskIOLimits) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.draining || r.receipt.Retired || r.child == nil {
		return errors.New("original runtime CPU group is unavailable for disk I/O throttling")
	}
	return ApplyDiskIOLimits(int(r.child.Fd()), dev, limits)
}

// Start atomically places the command using clone3 before any native CLI/VMM
// code executes. It preserves unrelated SysProcAttr fields and ExtraFiles. A
// Start error is returned without fallback/retry and is NOT proof of native
// absence: the parent owns original process-birth settlement. The mutex and
// retained FD keep custody alive through Start and exclude local retirement.
func (r *RuntimeCPURun) Start(cmd *exec.Cmd) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cmd == nil || cmd.Process != nil || cmd.ProcessState != nil {
		return errors.New("runtime CPU Start requires an unstarted command")
	}
	if r.draining || !r.receipt.Configured || r.receipt.Retired {
		return errors.New("runtime CPU group is not launchable")
	}
	if err := r.verifyConfiguration(); err != nil {
		return err
	}
	if err := runtimeCPUCheckManagement(r.receipt.RootPath); err != nil {
		return err
	}
	attr, err := runtimeCPUCommandAttr(cmd.SysProcAttr, int(r.child.Fd()))
	if err != nil {
		return err
	}
	original := cmd.SysProcAttr
	cmd.SysProcAttr = &attr
	// Do not leave a borrowed numeric descriptor in a reusable command after
	// Start. Go consumes SysProcAttr synchronously; the process stays contained.
	defer func() { cmd.SysProcAttr = original }()
	return cmd.Start()
}

// Placement reports the verified original child for an external launcher.
// Membership is proven afterwards by identity, never by this path alone.
func (r *RuntimeCPURun) Placement() (RuntimeCPUPlacement, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.draining || !r.receipt.Configured || r.receipt.Retired {
		return RuntimeCPUPlacement{}, errors.New("runtime CPU group is not launchable")
	}
	if err := r.verifyConfiguration(); err != nil {
		return RuntimeCPUPlacement{}, err
	}
	if err := runtimeCPUCheckManagement(r.receipt.RootPath); err != nil {
		return RuntimeCPUPlacement{}, err
	}
	return RuntimeCPUPlacement{Name: r.receipt.Spec.Name}, nil
}

func runtimeCPUCommandAttr(original *syscall.SysProcAttr, fd int) (syscall.SysProcAttr, error) {
	var attr syscall.SysProcAttr
	if original != nil {
		attr = *original
		if attr.UseCgroupFD {
			return attr, errors.New("command already has a cgroup attachment")
		}
	}
	if fd < 0 {
		return attr, errors.New("runtime CPU cgroup descriptor unavailable")
	}
	attr.UseCgroupFD = true
	attr.CgroupFD = fd
	return attr, nil
}

const errRuntimeCPUThreadOutside = nativeProofMismatch("native accepted run thread is outside its exact original runtimeCPU child")

// VerifyThreadMembership proves exact membership in the configured original
// child. The caller must separately bracket the proof with PID birth checks.
func (r *RuntimeCPURun) VerifyThreadMembership(pid uint32) error {
	return r.verifyThreadMembership(pid, processCgroup)
}

func (r *RuntimeCPURun) verifyThreadMembership(pid uint32, readCgroup func(string) (string, error)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.receipt.Configured || !r.hasDirectoryCustody() {
		return nativeProofMismatch("native run has no Configured original runtimeCPU child")
	}
	if err := r.verifyConfiguration(); err != nil {
		return err
	}
	pidText := strconv.FormatUint(uint64(pid), 10)
	path, err := readCgroup(pidText)
	if err != nil {
		return err
	}
	if err := r.verifyMembershipDirectory(path); err != nil {
		return err
	}

	// Read from the pinned child so a replacement pathname can never supply
	// positive thread evidence even if it appears only during the read.
	threads, err := runtimeCPUOpenControl(r.child, "cgroup.threads", unix.O_RDONLY)
	if err != nil {
		return fmt.Errorf("cannot read assigned cgroup thread membership: %w", err)
	}
	defer threads.Close()
	members, err := runtimeCPUReadBoundedBytes(threads, runtimeCPUReadLimit)
	if err != nil {
		return fmt.Errorf("cannot read assigned cgroup thread membership: %w", err)
	}
	member, err := cgroupThreadsContain(members, pid)
	if err != nil {
		return err
	}
	if !member {
		return errRuntimeCPUThreadOutside
	}
	after, err := readCgroup(pidText)
	if err != nil {
		return err
	}
	if after != path {
		return nativeProofMismatch("native accepted run cgroup changed during original membership proof")
	}
	if err := r.verifyMembershipDirectory(after); err != nil {
		return err
	}
	return r.verifyConfiguration()
}

func (r *RuntimeCPURun) verifyMembershipDirectory(path string) error {
	dir, err := runtimeCPUOpenDirectory(path)
	if err != nil {
		return err
	}
	identity, err := runtimeCPUIdentity(dir)
	closeErr := dir.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if identity != r.receipt.Child {
		return nativeProofMismatch("native accepted run is outside its exact original runtimeCPU child")
	}
	return nil
}

// Status returns no partial-success observation on identity/configuration/read
// failure. Reads are bounded; values are raw non-atomic kernel observations.
func (r *RuntimeCPURun) Status() (RuntimeCPUStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status()
}

func (r *RuntimeCPURun) status() (RuntimeCPUStatus, error) {
	var status RuntimeCPUStatus
	if err := r.verifyConfiguration(); err != nil {
		return status, err
	}
	stat, err := runtimeCPUReadAt(r.child, "cpu.stat")
	if err != nil {
		return status, err
	}
	counters, err := runtimeCPUParseCounters(stat)
	if err != nil {
		return status, err
	}
	for _, key := range []string{"usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled", "throttled_usec"} {
		if _, ok := counters[key]; !ok {
			return status, fmt.Errorf("runtime CPU stat missing %s", key)
		}
	}
	events, err := runtimeCPUReadAt(r.child, "cgroup.events")
	if err != nil {
		return status, err
	}
	flags, err := runtimeCPUParseCounters(events)
	if err != nil {
		return status, err
	}
	populated, hasPopulated := flags["populated"]
	frozen, hasFrozen := flags["frozen"]
	if !hasPopulated || !hasFrozen || populated > 1 || frozen > 1 {
		return status, errors.New("invalid runtime CPU cgroup.events")
	}
	procs, err := runtimeCPUReadAt(r.child, "cgroup.procs")
	if err != nil {
		return status, err
	}
	count, err := runtimeCPUProcessCount(procs)
	if err != nil {
		return status, err
	}
	if err = r.verify(); err != nil {
		return status, err
	}
	return RuntimeCPUStatus{Limit: r.receipt.Spec.Limit, Weight: r.effectiveWeight(),
		UsageUS: counters["usage_usec"], UserUS: counters["user_usec"], SystemUS: counters["system_usec"],
		Periods: counters["nr_periods"], Throttled: counters["nr_throttled"], ThrottledUS: counters["throttled_usec"],
		Populated: populated == 1, Frozen: frozen == 1, ProcessCount: count}, nil
}

// drain permanently fences new launches on this handle.
func (r *RuntimeCPURun) drain() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.markDraining()
}

// Called with mu held.
func (r *RuntimeCPURun) markDraining() {
	r.draining = true
	r.telemetryPrevious = nil
}

// Retire may be called ONLY after the parent has settled all accepted original
// process births and fenced future native launches. It permanently fences Start
// on this handle, verifies original identities and empty procs/events, then
// removes the original directory with rmdir (polling within a brief bounded
// window only while kernel cgroup teardown reports processes, populated=1, or
// EBUSY). No kill, recursive removal, migration or foreign adoption.
// Failure retains the handle and receipt for recovery, including partial creates.
func (r *RuntimeCPURun) Retire() error {
	return r.retire(runtimeCPURetireTimeout, runtimeCPURetirePoll, time.Now, time.Sleep, r.removeDir)
}

func (r *RuntimeCPURun) retire(timeout, poll time.Duration, now func() time.Time, sleep func(time.Duration), removeDir func(int, string) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.markDraining()
	if r.receipt.Retired {
		return nil
	}
	if r.child == nil {
		if err := r.retainOriginalChild(); err != nil {
			return err
		}
	}
	if removeDir == nil {
		removeDir = func(dirFD int, name string) error {
			return unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR)
		}
	}
	deadline := now().Add(timeout)
	for attempt := 0; ; attempt++ {
		retry, err := r.retireAttempt(attempt, removeDir)
		if err == nil {
			r.receipt.Retired = true
			r.receipt.Configured = false
			return nil
		}
		if !retry {
			return err
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return fmt.Errorf("%w: %w", errRuntimeCPURetireBusy, err)
		}
		wait := poll
		if wait <= 0 || wait > remaining {
			wait = remaining
		}
		sleep(wait)
	}
}

func (r *RuntimeCPURun) retireAttempt(attempt int, removeDir func(int, string) error) (retry bool, err error) {
	if attempt > 0 {
		// While the kernel is still draining, prove retained descriptor
		// custody but don't walk the root path or read cgroup.procs.
		if err := r.verifyPinned(); err != nil {
			return false, err
		}
		populated, err := r.retirementPopulated()
		if err != nil {
			return false, err
		}
		if populated {
			return true, errRuntimeCPURetirePopulated
		}
	}

	// Always validate both control files on the first attempt, even if busy.
	// A later empty observation also takes this full proof before unlinking.
	if err := r.verify(); err != nil {
		return false, err
	}
	if busy, err := r.retirementEmpty(); err != nil {
		return busy, err
	}
	if err := r.verify(); err != nil {
		return false, err
	}
	if err := removeDir(int(r.root.Fd()), r.receipt.Spec.Name); err != nil {
		return errors.Is(err, unix.EBUSY), fmt.Errorf("retire original runtime CPU child: %w", err)
	}
	return false, nil
}

// proveEmpty reads original custody and both occupancy signals without changing
// the run. The caller holds the sandbox's removal exclusion separately.
func (r *RuntimeCPURun) proveEmpty() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.verifyRetirementControls(); err != nil {
		return err
	}
	if busy, err := r.retirementEmpty(); err != nil {
		if busy {
			return fmt.Errorf("%w: %w", errRuntimeCPURetireBusy, err)
		}
		return err
	}
	return r.verify()
}

func (r *RuntimeCPURun) retirementEmpty() (busy bool, err error) {
	procs, err := runtimeCPUReadAt(r.child, "cgroup.procs")
	if err != nil {
		return false, err
	}
	count, err := runtimeCPUProcessCount(procs)
	if err != nil {
		return false, errors.New("runtime CPU retirement requires empty original cgroup.procs")
	}
	populated, err := r.retirementPopulated()
	if err != nil {
		return false, err
	}
	if count != 0 {
		return true, errors.New("runtime CPU retirement requires empty original cgroup.procs")
	}
	if populated {
		return true, errRuntimeCPURetirePopulated
	}
	return false, nil
}

var errRuntimeCPURetirePopulated = errors.New("runtime CPU retirement requires unpopulated original cgroup.events")

func (r *RuntimeCPURun) retirementPopulated() (bool, error) {
	events, err := runtimeCPUReadAt(r.child, "cgroup.events")
	if err != nil {
		return false, err
	}
	flags, err := runtimeCPUParseCounters(events)
	populated, ok := flags["populated"]
	if err != nil || !ok || populated > 1 {
		return false, errRuntimeCPURetirePopulated
	}
	if frozen, hasFrozen := flags["frozen"]; hasFrozen && frozen > 1 {
		return false, errRuntimeCPURetirePopulated
	}
	return populated == 1, nil
}

// Close relinquishes descriptor custody, NOT absence/retirement evidence. Parent
// must persist original ownership before closing a live or failed-created run.
func (r *RuntimeCPURun) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.markDraining()
	var childErr, rootErr error
	if r.child != nil {
		childErr = r.child.Close()
		r.child = nil
	}
	if r.root != nil {
		rootErr = r.root.Close()
		r.root = nil
	}
	return errors.Join(childErr, rootErr)
}

// A failed open after exclusive mkdir may reopen only the already captured
// original inode through the still-retained root. Unknown identities and closed
// custody require authenticated original-receipt recovery, never path adoption.
func (r *RuntimeCPURun) retainOriginalChild() error {
	if r.root == nil || !r.receipt.Created || r.receipt.Child.Inode == 0 {
		return errors.New("original runtime CPU child identity was not captured")
	}
	if err := runtimeCPUVerifyRoot(r.root, r.receipt.RootPath, r.receipt.Root); err != nil {
		return err
	}
	fd, err := unix.Openat(int(r.root.Fd()), r.receipt.Spec.Name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return errRuntimeCPUChildMissing
	}
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), r.receipt.Spec.Name)
	id, err := runtimeCPUIdentity(file)
	if err != nil || id != r.receipt.Child {
		file.Close()
		return errors.New("original runtime CPU child identity changed before recovery")
	}
	r.child = file
	return nil
}

func (r *RuntimeCPURun) verify() error {
	if !r.hasDirectoryCustody() {
		return nativeProofMismatch("original runtime CPU directory custody unavailable")
	}
	if err := runtimeCPUVerifyRootPath(r.receipt.RootPath, r.receipt.Root); err != nil {
		return err
	}
	return r.verifyPinned()
}

func (r *RuntimeCPURun) verifyRetirementCustody() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.child == nil {
		if err := r.retainOriginalChild(); err != nil {
			return err
		}
	}
	if err := r.verifyRetirementControls(); err != nil {
		return err
	}
	return r.verify()
}

// Weight affects scheduling shares, not containment. The authenticated child
// identity, domain type and both hard ceilings must still hold.
func (r *RuntimeCPURun) verifyRetirementControls() error {
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.verifyChildDomain(); err != nil {
		return err
	}
	return r.verifyLimits()
}

func (r *RuntimeCPURun) verifyChildDomain() error {
	kind, err := runtimeCPUReadAt(r.child, "cgroup.type")
	if err != nil || strings.TrimSpace(kind) != "domain" {
		return fmt.Errorf("original runtime CPU child domain readback failed: %v", err)
	}
	return nil
}

func (r *RuntimeCPURun) hasDirectoryCustody() bool {
	return r.root != nil && r.child != nil && r.receipt.Created && !r.receipt.Retired && r.receipt.Child.Inode != 0
}

// verifyPinned authenticates the retained descriptors and the child name
// beneath the retained root without re-walking the absolute root path.
func (r *RuntimeCPURun) verifyPinned() error {
	if !r.hasDirectoryCustody() {
		return nativeProofMismatch("original runtime CPU directory custody unavailable")
	}
	root, err := runtimeCPUIdentity(r.root)
	if err != nil {
		return err
	}
	if root != r.receipt.Root {
		return nativeProofMismatch("retained runtime CPU root identity changed")
	}
	id, err := runtimeCPUIdentity(r.child)
	if err != nil {
		return err
	}
	if id != r.receipt.Child {
		return nativeProofMismatch("retained runtime CPU child identity changed")
	}
	var st unix.Stat_t
	if err = unix.Fstatat(int(r.root.Fd()), r.receipt.Spec.Name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != id.Device || st.Ino != id.Inode {
		return nativeProofMismatch("runtime CPU child path identity changed")
	}
	return nil
}

const errRuntimeCPUWeightMismatch = nativeProofMismatch("runtime CPU child weight readback mismatch")

func (r *RuntimeCPURun) verifyConfiguration() error {
	weight, err := r.readConfigurationWeight()
	if err != nil {
		return err
	}
	if weight != r.effectiveWeight() {
		return errRuntimeCPUWeightMismatch
	}
	return nil
}

// readConfigurationWeight authenticates the directory and both quotas before
// returning the observed weight. Only the caller knows which weight is allowed.
func (r *RuntimeCPURun) readConfigurationWeight() (uint64, error) {
	if err := r.verify(); err != nil {
		return 0, err
	}
	if err := r.verifyLimits(); err != nil {
		return 0, err
	}
	weight, err := r.readWeight()
	if err != nil {
		return 0, err
	}
	return weight, r.verify()
}

func (r *RuntimeCPURun) verifyLimits() error {
	parent, err := runtimeCPUReadAt(r.root, "cpu.max")
	if err != nil {
		return err
	}
	limit, err := runtimeCPUParseLimit(parent)
	if err != nil || limit != r.receipt.ParentLimit {
		return nativeProofMismatch("runtime CPU parent capacity changed")
	}
	max, err := runtimeCPUReadAt(r.child, "cpu.max")
	if err != nil {
		return err
	}
	limit, err = runtimeCPUParseLimit(max)
	if err != nil || limit != r.receipt.Spec.Limit {
		return nativeProofMismatch("runtime CPU child quota readback mismatch")
	}
	return nil
}

func (r *RuntimeCPURun) readWeight() (uint64, error) {
	weight, err := runtimeCPUReadAt(r.child, "cpu.weight")
	if err != nil {
		return 0, err
	}
	parsed, err := runtimeCPUParseWeight(weight)
	if err != nil {
		return 0, errRuntimeCPUWeightMismatch
	}
	return parsed, nil
}

func runtimeCPUValidateSpec(spec RuntimeCPURunSpec, parent RuntimeCPULimit) error {
	if len(spec.Name) == 0 || len(spec.Name) > 128 || spec.Name == "." || spec.Name == ".." {
		return errors.New("invalid runtime CPU child name")
	}
	for _, c := range spec.Name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return errors.New("runtime CPU name must be a single explicit identity component")
		}
	}
	if strings.TrimSpace(spec.PoolID) == "" || len(spec.PoolID) > 512 || strings.TrimSpace(spec.OperationID) == "" || len(spec.OperationID) > 512 || !filepath.IsAbs(spec.Home) || filepath.Clean(spec.Home) != spec.Home || strings.ContainsRune(spec.Home, 0) {
		return errors.New("runtime CPU requires pool, canonical home and original operation identity")
	}
	if !runtimeCPUValidLimit(parent) || !runtimeCPUValidLimit(spec.Limit) || spec.Weight < 1 || spec.Weight > 10000 {
		return errors.New("invalid explicit runtime CPU quota, period or weight")
	}
	if !runtimeCPUValidStartupWeight(spec.Weight, spec.StartupWeight) {
		return errors.New("runtime CPU startup weight must be zero or between steady weight and 10000")
	}
	// Compare ratios without overflow or floating-point rounding.
	lh, ll := bits.Mul64(spec.Limit.QuotaUS, parent.PeriodUS)
	rh, rl := bits.Mul64(parent.QuotaUS, spec.Limit.PeriodUS)
	if lh > rh || lh == rh && ll > rl {
		return errors.New("runtime CPU run quota exceeds observed parent capacity")
	}
	return nil
}

func runtimeCPUParseLimit(value string) (RuntimeCPULimit, error) {
	var limit RuntimeCPULimit
	fields := strings.Fields(value)
	if len(fields) != 2 {
		return limit, errors.New("invalid cpu.max fields")
	}
	quota, err := runtimeCPUUint(fields[0])
	if err != nil {
		return limit, err
	}
	period, err := runtimeCPUUint(fields[1])
	if err != nil {
		return limit, err
	}
	limit = RuntimeCPULimit{QuotaUS: quota, PeriodUS: period}
	if !runtimeCPUValidLimit(limit) {
		return RuntimeCPULimit{}, errors.New("cpu.max must be finite and within kernel bounds")
	}
	return limit, nil
}

func runtimeCPUParseWeight(value string) (uint64, error) {
	fields := strings.Fields(value)
	if len(fields) != 1 {
		return 0, errors.New("invalid cpu.weight fields")
	}
	weight, err := runtimeCPUUint(fields[0])
	if err != nil || weight < 1 || weight > 10000 {
		return 0, errors.New("invalid cpu.weight")
	}
	return weight, nil
}

func runtimeCPUUint(value string) (uint64, error) {
	if value == "" {
		return 0, errors.New("missing runtime CPU integer")
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid runtime CPU unsigned integer")
		}
	}
	return strconv.ParseUint(value, 10, 64)
}

func runtimeCPUParseCounters(value string) (map[string]uint64, error) {
	counters := make(map[string]uint64)
	for _, line := range strings.Split(strings.TrimSpace(value), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errors.New("invalid runtime CPU counter fields")
		}
		if _, exists := counters[fields[0]]; exists {
			return nil, errors.New("duplicate runtime CPU counter")
		}
		n, err := runtimeCPUUint(fields[1])
		if err != nil {
			return nil, err
		}
		counters[fields[0]] = n
	}
	return counters, nil
}

func runtimeCPUProcessCount(value string) (int, error) {
	fields := strings.Fields(value)
	for _, field := range fields {
		pid, err := runtimeCPUUint(field)
		// task_pid_vnr/pid_nr_ns can return 0 during exit or for a task
		// outside the reader's PID namespace. The entry still counts as occupied.
		if err != nil || (pid == 0 && field != "0") || pid > math.MaxInt32 {
			return 0, errors.New("invalid runtime CPU cgroup.procs")
		}
	}
	return len(fields), nil
}

func runtimeCPUHasField(value, field string) bool {
	for _, item := range strings.Fields(value) {
		if item == field {
			return true
		}
	}
	return false
}

func runtimeCPUOpenControl(dir *os.File, name string, access int) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, access|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, errors.New("runtime CPU control is not a regular file")
	}
	return os.NewFile(uintptr(fd), name), nil
}

func runtimeCPUReadAt(dir *os.File, name string) (string, error) {
	file, err := runtimeCPUOpenControl(dir, name, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return runtimeCPUReadBounded(file, runtimeCPUReadLimit)
}

func runtimeCPUReadBounded(reader io.Reader, limit int64) (string, error) {
	data, err := runtimeCPUReadBoundedBytes(reader, limit)
	return string(data), err
}

func runtimeCPUReadBoundedBytes(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("runtime CPU observation exceeds read bound")
	}
	return data, nil
}

func runtimeCPUWriteAt(dir *os.File, name, value string) error {
	file, err := runtimeCPUOpenControl(dir, name, unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	n, err := io.WriteString(file, value)
	if err == nil && n != len(value) {
		err = io.ErrShortWrite
	}
	return err
}

// Walk from / with O_NOFOLLOW on EVERY component. A clean path alone or
// EvalSymlinks followed by Open would allow symlink replacement races.
func runtimeCPUOpenDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return nil, errors.New("runtime CPU directory must be canonical and absolute")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if path != "/" {
		for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
			next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(fd)
			if openErr != nil {
				return nil, openErr
			}
			fd = next
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func runtimeCPUIdentity(file *os.File) (RuntimeCPUDirectoryIdentity, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return RuntimeCPUDirectoryIdentity{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Ino == 0 {
		return RuntimeCPUDirectoryIdentity{}, errors.New("invalid runtime CPU directory identity")
	}
	return RuntimeCPUDirectoryIdentity{Device: uint64(st.Dev), Inode: st.Ino}, nil
}

func runtimeCPUVerifyRoot(dir *os.File, path string, expected RuntimeCPUDirectoryIdentity) error {
	id, err := runtimeCPUIdentity(dir)
	if err != nil || id != expected {
		return errors.New("retained runtime CPU root identity changed")
	}
	return runtimeCPUVerifyRootPath(path, expected)
}

func runtimeCPUVerifyRootPath(path string, expected RuntimeCPUDirectoryIdentity) error {
	current, err := runtimeCPUOpenDirectory(path)
	if err != nil {
		return err
	}
	defer current.Close()
	id, err := runtimeCPUIdentity(current)
	if err != nil {
		return err
	}
	if id != expected {
		return nativeProofMismatch("runtime CPU root path identity changed")
	}
	return nil
}
