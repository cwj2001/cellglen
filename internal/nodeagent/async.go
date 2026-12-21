package nodeagent

import (
	"container/list"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

// All fields are protected by Agent.mu. queued includes reservations awaiting
// COMMIT and workers awaiting a physical slot, not just the linked FIFO.
type startupQueue struct {
	byID        map[string]*sandboxStartup
	volumes     map[string]bool
	fifo        list.List
	queued      int
	workers     int
	limit       int
	waiters     int
	maxWaiters  int
	waitTimeout time.Duration
}

type sandboxStartup struct {
	readyCh   chan struct{}
	expiresAt time.Time
	cancel    context.CancelFunc
	job       *asyncCreate // nil once native execution owns the binding
	volumes   []VolumeAttachmentRequest
}

// Keep the command and effective instance in the journal, not in a closure
// retaining the HTTP request. Dynamic credentials deliberately never go to disk.
type asyncCreate struct {
	id, key, digest string
	cpu             int64
	snapshot        core.Snapshot
	imported        *checkpointImport
	storage         core.Storage
	credentials     []egressbroker.DynamicRoute
	releaseSlot     func()
	element         *list.Element
}

func (s *startupQueue) init(c Config) {
	s.byID = make(map[string]*sandboxStartup)
	s.maxWaiters = min(4096, max(128, c.MaxAsyncQueued))
	s.waitTimeout = asyncReadyWaitTimeout
}

func (a *Agent) validAsyncPorts(req CreateRequest) bool {
	if raw, ok := req.Metadata[guestproxy.HTTPPortsMetadata]; ok {
		var ports []int
		if json.Unmarshal([]byte(raw), &ports) != nil || ports == nil {
			return false
		}
		ports, err := guestproxy.NormalizeSandboxHTTPPorts(ports, 0)
		if err != nil {
			return false
		}
		for _, p := range ports {
			if _, ok := slices.BinarySearch(a.cfg.HTTPPorts, p); !ok {
				return false
			}
		}
	}
	if grant, ok := req.Metadata[guestproxy.TCPPortsMetadata]; ok {
		id, raw, _ := strings.Cut(grant, ":")
		var ports []uint16
		if id != req.ID || json.Unmarshal([]byte(raw), &ports) != nil || len(ports) == 0 {
			return false
		}
		if _, err := guestproxy.NormalizeTCPPorts(ports); err != nil {
			return false
		}
		for _, p := range ports {
			if _, ok := slices.BinarySearch(a.cfg.HTTPPorts, int(p)); !ok {
				return false
			}
		}
	}
	return true
}

func availableVolumes(ctx context.Context, manager *volumes.Manager, mounts []VolumeAttachmentRequest) bool {
	for _, mount := range mounts {
		v, err := manager.Get(ctx, mount.VolumeID)
		if err != nil || v.State != volumes.VolumeStateAvailable {
			return false
		}
	}
	return true
}

func (s *startupQueue) volumesReserved(mounts []VolumeAttachmentRequest) bool {
	for _, m := range mounts {
		if s.volumes[m.VolumeID] {
			return true
		}
	}
	return false
}

func (s *startupQueue) reserve(req *CreateRequest) {
	s.queued++
	if len(req.Volumes) != 0 && s.volumes == nil {
		s.volumes = make(map[string]bool)
	}
	for _, m := range req.Volumes {
		s.volumes[m.VolumeID] = true
	}
}

func (s *startupQueue) releaseVolumes(mounts []VolumeAttachmentRequest) {
	for _, m := range mounts {
		delete(s.volumes, m.VolumeID)
	}
}

func (s *startupQueue) unreserve(mounts []VolumeAttachmentRequest) {
	s.queued--
	s.releaseVolumes(mounts)
}

func (a *Agent) asyncCapacityLocked(t TemplateInfo) bool {
	if a.starts.queued >= a.cfg.MaxAsyncQueued {
		return false
	}
	var disk int64
	if a.resources.DiskQuotaEnabled() {
		disk = worker.SandboxDiskDemand(t.Profile.DiskSizeMB)
	}
	return a.resources.AdmissionWithDisk(a.resources.StartupCPUDemand(t.Profile.CPUCount), int64(t.Profile.MemoryMB)<<20, disk, a.resources.SandboxHostInodeDemand()).Accepting
}

func (a *Agent) enqueueLocked(start *sandboxStartup, job *asyncCreate, mounts []VolumeAttachmentRequest) {
	s := &a.starts
	start.job, start.volumes = job, slices.Clone(mounts)
	if a.closed {
		// Close raced the admission COMMIT. No execution is authorized;
		// startup recovery retires this durable queued row.
		a.dropQueuedLocked(job)
		return
	}
	a.scheduleExpiry(job.id, start.expiresAt)
	job.element = s.fifo.PushBack(job)
	if s.limit == 0 {
		s.limit = min(64, a.cfg.MaxInstances, max(1, a.resources.MaxConcurrentStarts()/a.cfg.Worker.CPUCount))
	}
	if s.workers < s.limit {
		s.workers++
		a.wg.Go(a.drainAsync)
	}
}

func (a *Agent) drainAsync() {
	for {
		a.mu.Lock()
		front := a.starts.fifo.Front()
		if a.closed || front == nil {
			a.starts.workers--
			a.mu.Unlock()
			return
		}
		job := a.starts.fifo.Remove(front).(*asyncCreate)
		job.element = nil
		ctx, cancel := context.WithCancel(a.lifeCtx)
		a.starts.byID[job.id].cancel = cancel
		release := job.releaseSlot
		job.releaseSlot = nil
		a.mu.Unlock()
		a.runAsync(ctx, job, release)
		cancel()
	}
}

func (a *Agent) runAsync(ctx context.Context, job *asyncCreate, release func()) {
	var slotErr error
	if release == nil {
		release, slotErr = a.resources.AcquireStartupSlot(ctx, job.cpu)
	}
	if release != nil {
		defer release()
	}
	a.mu.Lock()
	start := a.starts.byID[job.id]
	if start == nil || start.job != job {
		a.mu.Unlock() // DELETE or Close won while acquiring the slot.
		return
	}
	i, phase, err := a.journal.instance(job.id)
	var q command
	code := ""
	switch {
	case err != nil || phase != "queued" || i.Owner != a.owner(1) || i.ID != job.id:
		code = "execution_failed"
	case slotErr != nil:
		code = "node_capacity"
	case a.instanceExpired(i):
		code = "expired"
	case a.egressIntegrityFencedLocked(i.ID) || !a.claimQueuedLocked(job, &q):
		code = "execution_failed"
	}
	if code != "" {
		if err != nil || phase != "queued" || a.cancelQueuedLocked(i, code).Pending {
			// An uncertain write never grants permission to start or reuse
			// the reservation. Explicit deletion/recovery can settle it.
			a.dropQueuedLocked(job)
		}
		a.mu.Unlock()
		return
	}
	start.job = nil
	a.starts.queued--
	a.mu.Unlock()

	defer egressbroker.ClearDynamicRoutes(job.credentials)
	a.foregroundCreates.Add(1)
	defer a.foregroundCreates.Add(-1)
	i.State = "starting"
	out := a.runAdmitted(ctx, q, i, job.snapshot, admittedOperation{
		storage: job.storage, imported: job.imported, credentials: job.credentials,
		related: job.snapshot.ID, accepted: pending(),
	})
	if out.Pending {
		// Only a committed cancellation permits rollback of uncertain effects.
		// The durable cancellation reaper also owns this work across crashes.
		a.mu.Lock()
		_, phase, err := a.journal.instance(job.id)
		remove := !a.closed && err == nil && phase == "cancelling"
		a.mu.Unlock()
		if remove {
			a.execute(a.lifeCtx, command{Operation: "remove", ID: job.id, Key: "remove:" + job.id})
		}
	}
}

// Crossing this transaction is the only path from a queued binding to native
// I/O. Recovery never makes this transition, even if a matching intent exists.
func (a *Agent) claimQueuedLocked(job *asyncCreate, q *command) bool {
	tx, err := a.journal.db.Begin()
	if err != nil {
		return false
	}
	defer tx.Rollback()
	var raw []byte
	if tx.QueryRow("SELECT payload FROM intents WHERE key=?", job.key).Scan(&raw) != nil || digestPayload(raw) != job.digest || json.Unmarshal(raw, q) != nil || q.Create == nil || !q.Create.Async || q.Create.ID != job.id || q.Key != job.key {
		return false
	}
	var id string
	if tx.QueryRow("UPDATE operations SET phase='pending' WHERE sid=? AND key=? AND digest=? AND phase='queued' RETURNING sid", job.id, job.key, job.digest).Scan(&id) != nil ||
		tx.QueryRow("UPDATE bindings SET phase='starting' WHERE id=? AND phase='queued' RETURNING id", job.id).Scan(&id) != nil {
		return false
	}
	return tx.Commit() == nil
}

func (a *Agent) finishStartupLocked(id string) {
	if start := a.starts.byID[id]; start != nil {
		delete(a.starts.byID, id)
		a.starts.releaseVolumes(start.volumes)
		close(start.readyCh)
	}
}

func (a *Agent) dropQueuedLocked(job *asyncCreate) {
	if job.element != nil {
		a.starts.fifo.Remove(job.element)
	}
	if job.releaseSlot != nil {
		job.releaseSlot()
	}
	if stop := a.starts.byID[job.id].cancel; stop != nil {
		stop()
	}
	egressbroker.ClearDynamicRoutes(job.credentials)
	a.starts.queued--
	a.clearActiveLocked(job.id, job.snapshot.ID, true)
	a.finishStartupLocked(job.id)
}

func (a *Agent) cancelStartingLocked(id string) bool {
	start := a.starts.byID[id]
	if start == nil || start.cancel == nil || start.job != nil {
		return false
	}
	start.cancel()
	a.finishStartupLocked(id)
	return true
}

func (a *Agent) closeStartupsLocked() {
	for id, start := range a.starts.byID {
		if start.job != nil {
			a.dropQueuedLocked(start.job)
		} else {
			a.finishStartupLocked(id)
		}
	}
}

func (a *Agent) cancelQueuedLocked(i core.Instance, code string) response {
	tx, err := a.journal.db.Begin()
	if err != nil {
		return pending()
	}
	defer tx.Rollback()
	if settleQueued(tx, i, code) != nil || tx.Commit() != nil {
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

func (a *Agent) asyncFailureLocked(ctx context.Context, i core.Instance) response {
	var code string
	err := a.journal.reader().QueryRowContext(ctx, `SELECT json_extract(CAST(result AS TEXT),'$.code') FROM operations
		WHERE sid=? AND (key GLOB 'create:*' OR key GLOB 'restore:*')`, i.ID).Scan(&code)
	if err != nil {
		return pending()
	}
	switch code {
	case "execution_failed", "node_capacity", "storage_busy", "expired":
	default:
		return refused("not_found")
	}
	i.State, i.AccessToken = "failed", ""
	d := instanceWire(i)
	return response{Code: code, Instance: &d}
}

func settleStart(tx *sql.Tx, i core.Instance, code string, started bool) error {
	d := instanceWire(i)
	raw, err := json.Marshal(response{Code: code, Instance: &d, CleanupConfirmed: true, NativeStarted: started})
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE operations SET result=?,phase='done' WHERE sid=? AND phase IN ('queued','pending') AND (key GLOB 'create:*' OR key GLOB 'restore:*')`, raw, i.ID)
	return err
}
