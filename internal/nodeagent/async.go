package nodeagent

import (
	"container/list"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Agent.mu protects admission. queued includes reservations awaiting
// COMMIT and workers awaiting a physical slot, not just the linked FIFO.
type startupQueue struct {
	queuedResources
	byID        map[string]*sandboxStartup
	volumes     map[string]startupVolumeHolds
	fifo        list.List
	workers     int
	limit       int
	waiters     atomic.Int32 // cancelled waiters leave without re-entering admission
	maxWaiters  int
	waitTimeout time.Duration
}

// This value is copied into the immutable placement envelope under Agent.mu.
type queuedResources struct {
	queued            int
	queuedCPUMilli    int64
	queuedMemoryBytes int64
	queuedDiskBytes   int64
	queuedInodes      int64
	// Native startup and the worker's physical claims overlap. Count all
	// create/restore starts so a concurrent sync claim cannot mask an async one.
	startingMemoryBytes int64
	startingDiskBytes   int64
	startingInodes      int64
	// Workers acquiring a slot are also visible in the planning FIFO;
	// acquired slots are already charged in worker placement observations.
	slotWaiters int
	slottedCPU  int64
}

type startupDemand struct {
	cpu, memory, disk, inodes int64
	hasSlot                   bool
	templateIdentity          string // admitted, pinned generation; never a wire hint
}

type startupVolumeHolds struct {
	readers int
	writer  bool
}

type sandboxStartup struct {
	readyCh     chan struct{}
	failedCh    chan struct{} // Lazy readiness notification; never releases teardown waiters.
	expiresAt   time.Time
	cancel      context.CancelFunc
	fenceCancel context.CancelFunc // Synchronous starts are cancellable only by a node fence.
	cancelled   bool               // DELETE or node fence, not a boot failure or agent shutdown.
	cleaned     bool               // published to DELETE waiters by closing readyCh
	job         *asyncCreate       // nil once native execution owns the binding
	volumes     []VolumeAttachmentRequest
}

// Keep the command and effective instance in the journal, not in a closure
// retaining the HTTP request. Dynamic credentials deliberately never go to disk.
type asyncCreate struct {
	startupDemand
	trace           *phasetrace.Recorder // bounded, never retains the request or its cancellation
	id, key, digest string
	snapshot        core.Snapshot
	imported        *checkpointImport
	storage         core.Storage
	credentials     []egressbroker.DynamicRoute
	brokerAdmission *egressbroker.RouteAdmission
	build           *templateBuildWait
	releaseSlot     func()
	releaseTemplate func()
	waitingSlot     bool
	element         *list.Element
}

func (s *startupQueue) init(c Config) {
	s.byID = make(map[string]*sandboxStartup)
	s.maxWaiters = min(4096, max(128, c.MaxAsyncQueued))
	s.waitTimeout = asyncReadyWaitTimeout
}

func (a *Agent) validLegacyPorts(req CreateRequest) bool {
	apps, ok := requestedAppPorts(req, PlacementMaxHTTPPorts)
	if !ok || len(apps) > PlacementMaxHTTPPorts {
		return false
	}
	// Synchronous legacy TCP opt-ins can include unmapped ports; the
	// immutable host mapping still gates access. Queued starts require all.
	if !req.Async {
		return true
	}
	for _, port := range apps {
		if _, found := slices.BinarySearch(a.cfg.HTTPPorts, port); !found {
			return false
		}
	}
	return true
}

// This preflight does not acquire a lease. BeginAttach rechecks the same
// conflict rule transactionally before any staging, including across nodes.
func availableVolumes(ctx context.Context, manager *volumes.Manager, sandboxID string, mounts []VolumeAttachmentRequest) bool {
	for _, mount := range mounts {
		ok, err := manager.CanAttach(ctx, mount.VolumeID, sandboxID, mount.ReadOnly)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func (s *startupQueue) volumeConflict(m VolumeAttachmentRequest) bool {
	held := s.volumes[m.VolumeID]
	return held.writer || (!m.ReadOnly && held.readers != 0)
}

func (s *startupQueue) volumesReserved(mounts []VolumeAttachmentRequest) bool {
	return slices.ContainsFunc(mounts, s.volumeConflict)
}

func (s *startupQueue) holdVolume(m VolumeAttachmentRequest) {
	if s.volumes == nil {
		s.volumes = make(map[string]startupVolumeHolds)
	}
	held := s.volumes[m.VolumeID]
	if m.ReadOnly {
		held.readers++
	} else {
		held.writer = true
	}
	s.volumes[m.VolumeID] = held
}

func (s *startupQueue) releaseVolume(m VolumeAttachmentRequest) {
	held := s.volumes[m.VolumeID]
	if m.ReadOnly {
		held.readers--
	} else {
		held.writer = false
	}
	if held == (startupVolumeHolds{}) {
		delete(s.volumes, m.VolumeID)
	} else {
		s.volumes[m.VolumeID] = held
	}
}

func (s *startupQueue) reserve(req *CreateRequest, d startupDemand) {
	if req.Async {
		s.queued++
		s.queuedCPUMilli += d.cpu
		s.queuedMemoryBytes += d.memory
		s.queuedDiskBytes += d.disk
		s.queuedInodes += d.inodes
		if d.hasSlot {
			s.slottedCPU += d.cpu
		}
	}
	for _, m := range req.Volumes {
		s.holdVolume(m)
	}
}

func (s *startupQueue) releaseVolumes(mounts []VolumeAttachmentRequest) {
	for _, m := range mounts {
		s.releaseVolume(m)
	}
}

func (a *Agent) releaseQueuedLocked(d startupDemand) {
	s := &a.starts
	s.queued--
	s.queuedCPUMilli -= d.cpu
	s.queuedMemoryBytes -= d.memory
	s.queuedDiskBytes -= d.disk
	s.queuedInodes -= d.inodes
	if d.hasSlot {
		s.slottedCPU -= d.cpu
	}
	a.publishPlacementGateLocked()
}

func (a *Agent) startupDemand(t TemplateInfo) startupDemand {
	r := a.resources
	d := startupDemand{
		cpu: r.StartupCPUDemand(t.Profile.CPUCount), memory: worker.StartupMemoryDemand(int64(t.Profile.MemoryMB)<<20, r.StartupMemoryPercent()),
		inodes: r.SandboxHostInodeDemand(), templateIdentity: t.ManifestSHA256,
	}
	if r.DiskQuotaEnabled() {
		d.disk = worker.SandboxDiskDemand(t.Profile.DiskSizeMB)
	}
	return d
}

func (s *startupQueue) beginStarting(d startupDemand) {
	s.startingMemoryBytes += d.memory
	s.startingDiskBytes += d.disk
	s.startingInodes += d.inodes
}

func (a *Agent) endStarting(d startupDemand) {
	a.mu.Lock()
	a.starts.startingMemoryBytes -= d.memory
	a.starts.startingDiskBytes -= d.disk
	a.starts.startingInodes -= d.inodes
	a.publishPlacementGateLocked()
	a.mu.Unlock()
}

// A blocked async create hasn't entered the resource FIFO yet. Ask only for
// fill preemption, never eviction of ready births or speculative capacity.
func (p *standbyPool) yieldForAsync(ctx context.Context, d startupDemand) {
	r := p.resources
	if cpu, known := r.StartupCPUCapacityMilli(); !known || d.cpu > cpu || d.memory > r.MemoryPoolBytes() {
		return
	}
	if quota, enabled := r.DiskQuota(); enabled && (d.disk > min(quota.MaxSandboxDiskBytes, quota.PoolBytes) || d.inodes > quota.InodePool) {
		return
	}
	for p.hasFill() {
		// A concurrent TTL flight may finish first. Recheck the fill rather
		// than mistaking an unrelated settlement for its completion.
		if ok, err := p.EvictFor(ctx, evictFill, time.Time{}); !ok || err != nil {
			return
		}
	}
}

func (a *Agent) asyncCapacityLocked(ctx context.Context, t TemplateInfo) (startupDemand, bool) {
	s := &a.starts
	if s.queued >= a.maxAsyncQueued() {
		return startupDemand{}, false
	}
	r := a.resources
	d := a.startupDemand(t)
	budget := r.AdmissionWithDisk(d.cpu, int64(t.Profile.MemoryMB)<<20, d.disk, d.inodes)
	if !budget.Accepting {
		return d, false
	}
	// Use one worker cut for pending claims and the available headroom they
	// already debit. Project exactly the same outstanding promises as Info.
	obs := r.ObservePlacementCapacity(ctx)
	if obs.ResourceSequence == 0 || d.cpu > obs.StartupCPUCapacityMilli {
		return d, false
	}
	s.project(&obs)
	c := &obs.Capacity
	if p := r.StartupOverflow(); p.Mode == "queue" {
		if c.Waiting >= p.MaxQueued {
			return d, false
		}
	} else if budget.AvailableCPU < d.cpu || s.queuedCPUMilli > budget.AvailableCPU-d.cpu {
		return d, false
	}
	return d, d.memory <= c.AvailableMemoryBytes &&
		(c.Disk == nil || d.disk <= c.Disk.AvailableBytes && d.inodes <= c.Disk.AvailableInodes)
}

func (a *Agent) enqueueLocked(start *sandboxStartup, job *asyncCreate) {
	start.job = job
	if a.closed {
		// Close raced the admission COMMIT. No execution is authorized;
		// startup recovery retires this durable queued row.
		a.dropQueuedLocked(job)
		return
	}
	a.scheduleExpiry(job.id, start.expiresAt)
	if job.build != nil {
		// At most MaxAsyncQueued node-owned waits; they count toward all
		// queue budgets without blocking unrelated native startup workers.
		ctx, cancel := context.WithCancel(a.lifeCtx)
		start.cancel = cancel
		a.wg.Go(func() {
			defer cancel()
			a.waitQueuedTemplate(ctx, job, start)
		})
		return
	}
	a.enqueueBootLocked(job)
}

func (a *Agent) enqueueBootLocked(job *asyncCreate) {
	s := &a.starts
	job.element = s.fifo.PushBack(job)
	if s.limit == 0 {
		s.limit = a.startupWorkerLimitLocked()
	}
	if s.workers < s.limit {
		s.workers++
		a.wg.Go(a.drainAsync)
	}
}

func (a *Agent) startupWorkerLimitLocked() int {
	return min(64, a.maxInstancesLocked(), max(1, a.resources.MaxConcurrentStarts()/a.cfg.Worker.CPUCount))
}

func (a *Agent) refreshStartupWorkersLocked() {
	s := &a.starts
	s.limit = a.startupWorkerLimitLocked()
	s.maxWaiters = min(4096, max(128, a.maxAsyncQueued()))
	for range min(s.limit-s.workers, s.fifo.Len()) {
		s.workers++
		a.wg.Go(a.drainAsync)
	}
}

func (a *Agent) drainAsync() {
	for {
		a.mu.Lock()
		front := a.starts.fifo.Front()
		if a.closed || a.selfFenced.Load() || front == nil || a.starts.workers > a.starts.limit {
			a.starts.workers--
			a.mu.Unlock()
			return
		}
		job := a.starts.fifo.Remove(front).(*asyncCreate)
		job.element = nil
		ctx, cancel := context.WithCancel(a.lifeCtx)
		start := a.starts.byID[job.id]
		start.cancel = cancel
		release, releaseTemplate := job.releaseSlot, job.releaseTemplate
		job.releaseSlot, job.releaseTemplate = nil, nil
		if release == nil {
			job.waitingSlot = true
			a.starts.slotWaiters++
			a.publishPlacementGateLocked()
		}
		a.mu.Unlock()
		a.runAsync(ctx, job, start, release, releaseTemplate)
		cancel()
	}
}

// A competing planner can fill the FIFO between admission and handoff. Only
// the bounded workers wait for room, within one original queue wait budget.
func (a *Agent) asyncStartupSlot(ctx context.Context, cpu int64, expires time.Time) (func(), error) {
	budget := min(a.resources.StartupOverflow().MaxSojourn(), expires.Sub(a.wallTime()))
	wait, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for delay := time.Millisecond; ; delay = min(2*delay, 50*time.Millisecond) {
		// The published ceiling may have shrunk since the job was admitted.
		if capacity, known := a.resources.StartupCPUCapacityMilli(); known && cpu > capacity && wait.Err() == nil {
			return nil, worker.ErrStartupCPUCapacity
		}
		release, err := a.resources.AcquireStartupSlot(wait, cpu)
		if !errors.Is(err, worker.ErrResourceUnavailable) || errors.Is(err, worker.ErrStartupCPUCapacity) {
			return release, err
		}
		select {
		case <-wait.Done():
			return nil, wait.Err()
		case <-time.After(delay):
		}
	}
}

func (a *Agent) runAsync(ctx context.Context, job *asyncCreate, start *sandboxStartup, release, releaseTemplate func()) {
	if job.trace != nil {
		ctx = phasetrace.WithRecorder(ctx, job.trace)
		defer job.trace.Start("nodeagent", "async_startup").End()
	}
	var slotErr error
	if release == nil {
		if a.resources.StartupOverflow().Mode == "reject" {
			release, slotErr = a.resources.AcquireStartupSlot(ctx, job.cpu)
		} else {
			release, slotErr = a.asyncStartupSlot(ctx, job.cpu, start.expiresAt)
		}
	}
	started := false
	defer func() {
		if releaseTemplate != nil {
			releaseTemplate()
		}
		if release != nil {
			release()
		}
		if started {
			a.mu.Lock()
			a.finishStartupLocked(job.id)
			a.mu.Unlock()
		}
	}()
	a.mu.Lock()
	if a.waitAdmissionLocked(ctx, command{ID: job.id}) != "" || a.starts.byID[job.id] != start || start.job != job {
		a.mu.Unlock() // DELETE or Close won while acquiring the slot.
		return
	}
	if job.waitingSlot {
		job.waitingSlot = false
		a.starts.slotWaiters--
		if release != nil {
			job.hasSlot = true
			a.starts.slottedCPU += job.cpu
		}
		a.publishPlacementGateLocked()
	}
	i, phase, err := a.journal.instance(job.id)
	var q command
	code := ""
	switch {
	case err != nil || phase != "queued" || i.Owner != a.owner(1) || i.ID != job.id:
		code = "execution_failed"
	case a.selfFenced.Load():
		code = "instance_cancelled"
	case a.instanceExpired(i):
		code = "expired"
	case slotErr != nil:
		code = "node_capacity"
	case a.directPeer != nil && !a.queuedPortsAllowedLocked(i):
		code = "instance_cancelled"
	case a.egressIntegrityFencedLocked(i.ID):
		code = "execution_failed"
	default:
		if claimErr := a.claimQueuedLocked(job, i, &q); claimErr == errStartupExpired {
			code = "expired"
		} else if claimErr != nil {
			code = "execution_failed"
		}
	}
	if code != "" {
		if err != nil || phase != "queued" || a.cancelQueuedLocked(i, code, 0).Pending {
			// An uncertain write never grants permission to start or reuse
			// the reservation. Explicit deletion/recovery can settle it.
			a.dropQueuedLocked(job)
		}
		a.mu.Unlock()
		return
	}
	started = true
	start.job = nil
	a.starts.beginStarting(job.startupDemand)
	a.releaseQueuedLocked(job.startupDemand)
	// Close or a port revocation may have crossed the unlocked COMMIT.
	// Settle the committed start without authorizing native work.
	if a.closed || a.selfFenced.Load() || a.directPeer != nil && !a.queuedPortsAllowedLocked(i) || a.egressIntegrityFencedLocked(i.ID) {
		start.cancel()
	}
	a.addForegroundCreateLocked(1)
	a.mu.Unlock()

	defer egressbroker.ClearDynamicRoutes(job.credentials)
	defer a.finishForegroundCreate()
	i.State = "starting"
	q.brokerAdmission = job.brokerAdmission
	out := a.runAdmitted(ctx, q, i, job.snapshot, admittedOperation{
		storage: job.storage, imported: job.imported, credentials: job.credentials,
		related: job.snapshot.ID, accepted: pending(), demand: job.startupDemand,
	})
	// Only a committed cancellation permits rollback of uncertain effects.
	// The durable cancellation reaper also owns this work across crashes.
	a.mu.Lock()
	remove := false
	if !a.closed && !a.custodyUnknown[job.id] && (out.Pending || start.cancelled) {
		_, phase, err := a.journal.instance(job.id)
		remove = err == nil && phase == "cancelling"
		// An interrupted launch can already have a public failure while
		// native cleanup is still pending. Wake readers to recheck the
		// journal, but keep readyCh open for DELETE and node fencing.
		if remove && start.failedCh != nil && publicAsyncFailure(out.Code) != "" {
			close(start.failedCh)
		}
	}
	a.mu.Unlock()
	if remove {
		a.execute(a.lifeCtx, command{Operation: "remove", ID: job.id, Key: "remove:" + job.id, startupCleanup: true})
	}
}

func (a *Agent) queuedPortsAllowedLocked(i core.Instance) bool {
	// The durable binding can also contain inherited compatibility mappings.
	// Revoking one of those must not cancel an otherwise authorized request.
	apps, ok := requestedAppPorts(CreateRequest{ID: i.ID, Metadata: i.Metadata}, maxPolicyPorts)
	if !ok || len(apps) > maxPolicyPorts {
		return false
	}
	for _, port := range apps {
		if !a.allowsAppPortLocked(port) {
			return false
		}
	}
	return true
}

// Reuse the admission barrier: DELETE, expiry and the startup worker all
// wait on the same subject before reading its phase. The caller holds mu on
// entry and until it has applied the outcome, including on a failed COMMIT.
func (a *Agent) queuedWriteLocked(id string, write func(*sql.Tx) error) error {
	j := a.journal
	done := make(chan struct{})
	if j.admittingIDs == nil {
		j.admittingIDs = make(map[string]chan struct{})
	}
	j.admittingIDs[id] = done
	a.mu.Unlock()
	err := j.batcher.Do(context.Background(), j.db, write)
	a.mu.Lock()
	delete(j.admittingIDs, id)
	close(done)
	return err
}

var errStartupExpired = errors.New("queued startup expired")

// Crossing this transaction is the only path from a queued binding to native
// I/O. Recovery never makes this transition, even if a matching intent exists.
func (a *Agent) claimQueuedLocked(job *asyncCreate, i core.Instance, q *command) error {
	return a.queuedWriteLocked(job.id, func(tx *sql.Tx) error {
		if a.instanceExpired(i) {
			return errStartupExpired
		}
		var raw []byte
		if err := tx.QueryRow("SELECT payload FROM intents WHERE key=?", job.key).Scan(&raw); err != nil {
			return err
		}
		if digestPayload(raw) != job.digest || json.Unmarshal(raw, q) != nil || q.Create == nil || !q.Create.Async || q.Create.ID != job.id || q.Key != job.key ||
			q.Operation == "create" && !sameQoSOverride(q.Create.QoS, i.QoS) {
			return errors.New("invalid queued intent")
		}
		var id string
		if err := tx.QueryRow("UPDATE operations SET phase='pending' WHERE sid=? AND key=? AND digest=? AND phase='queued' RETURNING sid", job.id, job.key, job.digest).Scan(&id); err != nil {
			return err
		}
		return tx.QueryRow("UPDATE bindings SET phase='starting' WHERE id=? AND phase='queued' RETURNING id", job.id).Scan(&id)
	})
}

func (a *Agent) finishStartupLocked(id string) {
	if start := a.starts.byID[id]; start != nil {
		delete(a.starts.byID, id)
		a.starts.releaseVolumes(start.volumes)
		if start.cancelled {
			_, held := a.reservedPorts[id]
			start.cleaned = !held
		}
		close(start.readyCh)
	}
}

func (a *Agent) dropQueuedLocked(job *asyncCreate) {
	if job.waitingSlot {
		job.waitingSlot = false
		a.starts.slotWaiters--
	}
	if job.element != nil {
		a.starts.fifo.Remove(job.element)
	}
	if job.releaseSlot != nil {
		job.releaseSlot()
	}
	if job.releaseTemplate != nil {
		job.releaseTemplate()
	}
	if stop := a.starts.byID[job.id].cancel; stop != nil {
		stop()
	}
	egressbroker.ClearDynamicRoutes(job.credentials)
	a.releaseQueuedLocked(job.startupDemand)
	a.clearActiveLocked(job.id, job.snapshot.ID, true)
	a.finishStartupLocked(job.id)
}

func (a *Agent) cancelStartingLocked(i core.Instance, start *sandboxStartup, startupOnly bool) bool {
	tx, err := a.journal.db.Begin()
	if err != nil {
		return false
	}
	defer tx.Rollback()
	// Ready publication uses the writer without mu. Check on the same cut as
	// markCancelling so an old drain plan cannot remove a now-running guest.
	if startupOnly {
		var phase string
		if tx.QueryRow("SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&phase) != nil || phase != "starting" {
			return false
		}
	}
	// Preserve the cause even if native cleanup needs a later remove or the
	// process exits. A failed boot also uses the cancelling phase.
	out := response{Code: "instance_cancelled", NativeStarted: true, Pending: true}
	if markCancelling(tx, i.ID, "instance") != nil || writeStartResult(tx, i, out) != nil || tx.Commit() != nil {
		return false
	}
	a.invalidateDataStreamsLocked(i.ID)
	start.cancelled = true
	start.cancel()
	return true
}

func (start *sandboxStartup) waitRemoval(ctx context.Context) response {
	select {
	case <-start.readyCh:
		if start.cleaned {
			return response{}
		}
	case <-ctx.Done():
	}
	return pending()
}

// DrainAsyncStarting is a drain-inventory-only state. Older agents' plain
// "starting" does not prove a conditional cancellation is available.
const DrainAsyncStarting = "async-starting"

func (a *Agent) cancellableStartupLocked(id string) bool {
	start := a.starts.byID[id]
	return start != nil && start.cancel != nil && start.job == nil && a.active[id]
}

// CancelStartup is a drain-only conditional removal. It must never be
// emulated with Instance followed by Remove: ready can win between calls.
func (s *serviceMethods) CancelStartup(ctx context.Context, id string) error {
	_, err := s.invoke(ctx, command{Operation: "cancelStartup", ID: id, Key: "remove:" + id, RequiredDrainPolicyVersion: RequiredDrainPolicyVersion(ctx)})
	return err
}

func (a *Agent) closeStartupsLocked() {
	for id, start := range a.starts.byID {
		// Close has already fenced new work, so wait even though ordinary
		// waitAdmissionLocked callers now receive "closed".
		for a.starts.byID[id] == start && start.job != nil {
			done := a.journal.admittingIDs[id]
			if done == nil {
				a.dropQueuedLocked(start.job)
				break
			}
			a.mu.Unlock()
			<-done
			a.mu.Lock()
		}
	}
}

func (a *Agent) cancelQueuedLocked(i core.Instance, code string, required uint64) response {
	err := a.queuedWriteLocked(i.ID, func(tx *sql.Tx) error {
		if required != 0 {
			// The cordon can change while the queue waits for the writer.
			var raw []byte
			var policy NodePolicy
			if err := tx.QueryRow("SELECT value FROM authority WHERE key='policy'").Scan(&raw); err != nil {
				return err
			}
			if json.Unmarshal(raw, &policy) != nil || !policy.Draining || policy.Version != required {
				return ErrConflict
			}
		}
		return settleQueued(tx, i, code)
	})
	if err == ErrConflict {
		return refused("policy_version_conflict")
	}
	if err != nil {
		return pending()
	}
	if start := a.starts.byID[i.ID]; start != nil {
		a.dropQueuedLocked(start.job)
	}
	a.releaseAdmission(i.ID, "instance")
	return response{}
}

func settleQueued(tx *sql.Tx, i core.Instance, code string) error {
	var phase string
	if tx.QueryRow("SELECT phase FROM bindings WHERE id=? AND kind='instance'", i.ID).Scan(&phase) != nil || phase != "queued" {
		return errors.New("execution no longer queued")
	}
	terminal := "cancelled"
	if code != "instance_cancelled" {
		terminal = "removed"
	}
	if err := terminalBinding(tx, i.ID, terminal); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM deadlines WHERE id=?", i.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM cancellations WHERE id=?", i.ID); err != nil {
		return err
	}
	return settleStart(tx, i, code, false)
}

func asyncFailureCode(ctx context.Context, db failureReader, id string) (string, error) {
	var code sql.NullString
	err := db.QueryRowContext(ctx, `SELECT json_extract(CAST(result AS TEXT),'$.code') FROM operations
		WHERE sid=? AND (key GLOB 'create:*' OR key GLOB 'restore:*')`, id).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return publicAsyncFailure(code.String), err
}

func publicAsyncFailure(code string) string {
	switch code {
	case "execution_failed", templateBuildFailed, "node_capacity", "storage_busy", "expired":
		return code
	}
	return ""
}

func (a *Agent) asyncFailureLocked(ctx context.Context, i core.Instance) response {
	code, err := asyncFailureCode(ctx, a.journal.reader(), i.ID)
	if err != nil {
		return pending()
	}
	if code == "" {
		return refused("not_found")
	}
	i.State, i.AccessToken, i.ErrorCode = "failed", "", code
	d := instanceWire(i)
	return response{Code: code, Instance: &d}
}

func settleStart(tx *sql.Tx, i core.Instance, code string, started bool) error {
	return writeStartResult(tx, i, response{Code: code, CleanupConfirmed: true, NativeStarted: started})
}

func writeStartResult(tx *sql.Tx, i core.Instance, out response) error {
	d := instanceWire(i)
	out.Instance = &d
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	phase := "done"
	if out.Pending {
		phase = "pending"
	}
	_, err = tx.Exec(`UPDATE operations SET result=?,phase=? WHERE sid=? AND phase IN ('queued','pending') AND (key GLOB 'create:*' OR key GLOB 'restore:*')`, raw, phase, i.ID)
	return err
}

func startupCancelled(tx *sql.Tx, id string) (bool, error) {
	var cancelled bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations WHERE sid=? AND phase='pending'
		AND (key GLOB 'create:*' OR key GLOB 'restore:*')
		AND json_extract(CAST(result AS TEXT),'$.code')='instance_cancelled')`, id).Scan(&cancelled)
	return cancelled, err
}
