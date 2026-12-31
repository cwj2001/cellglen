package worker

import (
	"context"
	"database/sql"
	"errors"
	"os"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// StandbyGeometry is the exact reservation, not incremental takeover demand.
// Disk fields are zero on an authority without disk quota.
type StandbyGeometry struct {
	VCPUs                                           int
	MemoryBytes, DiskBytes, DiskInodes, GuestInodes int64
}

// AcquireStandby records anonymous custody in the reservation transaction,
// before any native mutation. It never queues or joins foreground planning.
// Only a registered, ready run becomes standby.
func (n *NodeResources) AcquireStandby(ctx context.Context, standbyID, home string, g StandbyGeometry) (*StartupClaim, error) {
	o := nativeOwner{NativeID: standbyID, Home: home, PoolUUID: n.identity, VCPUs: g.VCPUs, State: nativeFilling}
	if !o.valid(n.identity) {
		return nil, errNativeBinding
	}
	return n.acquireRun(ctx, o, standbyID, home, g.VCPUs, n.StartupCPUDemand(g.VCPUs), g.MemoryBytes, g.DiskBytes, 0, g.DiskInodes, g.GuestInodes)
}

func (n *NodeResources) takeoverDemand(g StandbyGeometry) (int64, residentReservation) {
	credit := residentReservation{exists: true, diskBytes: g.DiskBytes, diskInodes: g.DiskInodes}
	if n.cfg.MemoryPolicy == MeasuredHeadroom {
		return StartupMemoryDemand(g.MemoryBytes, n.cfg.StartupMemoryPercent), credit
	}
	credit.charge = g.MemoryBytes
	return 0, credit
}

func (n *NodeResources) takeoverFitsLocked(cpu, memory int64, credit *residentReservation) bool {
	if len(n.queue) != 0 || cpu <= 0 {
		return false
	}
	frame := n.capacityLocked()
	return n.admissionWithDisk(&frame, cpu, memory, credit.diskBytes, credit.diskInodes, credit).Accepting
}

// TryReserveStandby consumes a published birth only with an actual startup
// grant. The caller holds the pool lock; no claim lock or I/O is needed here.
// On success pass the reservation to ProvisionStandby or release it off-lock.
func (n *NodeResources) TryReserveStandby(ctx context.Context, standby *Standby, sandboxID string) (*StandbyReservation, bool) {
	if standby == nil || standby.retireFill != nil {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	id := standby.NativeID
	ready, ok := n.evictableStandbys[id]
	if !ok || ready.geometry != standby.Geometry {
		return nil, false
	}
	x, err := n.reserveStandbyLocked(ctx, n.native[id].Home, id, sandboxID, standby.Geometry, standby.Birth)
	return x, err == nil
}

// TakeoverClaim deliberately has no BeginNative or Register: the exact birth
// and pinned cgroup already exist. Its lease participates in the same claim,
// asynchronous fence and settlement machinery as an ordinary startup.
type TakeoverClaim struct{ lease *StartupClaim }

func (t *TakeoverClaim) Finish(owned, ready bool) error { return t.lease.Finish(owned, ready) }

// ClaimStandby transfers custody only. It neither resumes a monitor nor makes
// a failed activation reusable. As for cold launches the agent holds its
// planning slot. Direct callers acquire their startup grant here.
func (f *Firecracker) ClaimStandby(ctx context.Context, standbyID, sandboxID string, g StandbyGeometry, birth RunIdentity) (*TakeoverClaim, error) {
	return f.claimStandby(ctx, standbyID, sandboxID, g, birth, nil, (*sql.Tx).Commit)
}

type standbyTransferDisposition uint8

const (
	transferUnresolved standbyTransferDisposition = iota
	transferNotAttempted
	transferRolledBack
	transferRemoved
)

// This disposition concerns the logical ID, not whether anonymous cleanup
// succeeded. Its proof comes from the transfer authority, never from absence
// in the in-memory owner index after a failed acknowledgement.
type standbyTransferFailure struct {
	error
	disposition standbyTransferDisposition
}

func (e *standbyTransferFailure) Unwrap() error { return e.error }

// StandbyReservation excludes both owners and the exact birth until the
// transfer is resolved. It grants no authority to resume the guest.
type StandbyReservation struct {
	from, to  nativeOwner
	geometry  StandbyGeometry
	birth     RunIdentity
	slot      int
	exe       executableIdentity
	group     *RuntimeCPURun
	cpuRecord runtimeCPUResourceRun
	lease     *StartupClaim
}

// Keep single-use state on the shared lease, not a copy of the handle.
// On success the caller holds opMu until the grant has been resolved.
func (x *StandbyReservation) consume() bool {
	c := x.lease
	c.opMu.Lock()
	if !c.takeoverPending {
		c.opMu.Unlock()
		return false
	}
	c.takeoverPending = false
	return true
}

// Release refunds an unconsumed grant, not the standby's resident charge.
// The popped birth is retirement-only even between the refund and teardown.
func (x *StandbyReservation) Release() {
	if !x.consume() {
		return
	}
	defer x.lease.opMu.Unlock()
	n := x.lease.node
	n.mu.Lock()
	n.markStandbyRetirementOnlyLocked(x.from.NativeID)
	x.refundLocked()
	n.mu.Unlock()
	n.inflight.Done()
}

func (x *StandbyReservation) refundLocked() {
	c := x.lease
	n := c.node
	c.transferring = false
	delete(n.startingIdentities, x.birth)
	delete(n.claims, x.from.NativeID)
	delete(n.claims, c.sid)
	n.releasePendingLocked(c)
	n.committed -= c.memory
	n.publishCapacityLocked()
	n.drainLocked()
}

func (f *Firecracker) claimStandby(ctx context.Context, standbyID, sandboxID string, g StandbyGeometry, birth RunIdentity, x *StandbyReservation, commit func(*sql.Tx) error) (*TakeoverClaim, error) {
	n := f.w.resources
	preReserved := x != nil
	if !preReserved {
		var err error
		n.mu.Lock()
		x, err = n.reserveStandbyLocked(ctx, f.w.config.Home, standbyID, sandboxID, g, birth)
		n.mu.Unlock()
		if err != nil {
			return nil, &standbyTransferFailure{err, transferNotAttempted}
		}
	}
	c, o := x.lease, x.from
	if !x.consume() {
		return nil, &standbyTransferFailure{errNativeBinding, transferNotAttempted}
	}
	defer n.inflight.Done()

	// Never hold n.mu during a helper, cgroup or SQLite operation.
	err := x.authenticate(ctx, f)
	var attempted, committed bool
	if err == nil {
		committed, attempted, err = x.transfer(ctx, commit)
	}
	if err != nil && attempted {
		// A lost acknowledgement can mean either side owns the VM. Cancellation
		// cannot shorten this proof or permit release of either exclusion.
		var proofErr error
		committed, proofErr = x.readback()
		if proofErr != nil {
			err = errors.Join(errLedgerCommitUnproven, err, proofErr)
			n.mu.Lock()
			// The claim still excludes both IDs. Fence them in memory,
			// without assuming which resident row exists or changing its charge.
			n.fenceCustodyLocked(standbyID, 0, 0)
			n.fenceCustodyLocked(sandboxID, 0, 0)
			n.latchLedgerErrLocked(err)
			n.publishCapacityLocked()
			n.drainLocked()
			n.mu.Unlock()
			c.opMu.Unlock()
			return nil, errors.Join(errIndeterminateCustody, err)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	var retireErr error
	var retireRetry bool
	if attempted && !committed {
		// A second caller must not take the original while cleanup starts.
		retireErr = n.transitionNative(context.Background(), o, nativeRetiring, nil)
		retireRetry = retryableRetirementTransition(retireErr)
	}
	// Resolve the WAL outcome before giving either ID back. An interrupted
	// transfer must never be returned to a caller as authority to resume.
	n.mu.Lock()
	if committed {
		c.transferring = false
		n.publishNativeLocked(o, x.to)
		if x.group != nil {
			delete(n.runtimeCPU.runs, standbyID)
			n.runtimeCPU.runs[sandboxID] = x.group
		}
		delete(n.knownResidents, standbyID)
		n.knownResidents[sandboxID] = true
		n.starting[sandboxID] = &startingRun{identity: birth, executable: f.w.config.Firecracker, runtimeCPU: x.group, claimCPU: c.cpu}
		delete(n.claims, standbyID)
		n.publishCapacityLocked()
		n.drainLocked()
	} else {
		if retireRetry || preReserved && !attempted {
			n.markStandbyRetirementOnlyLocked(standbyID)
		} else if retireErr != nil {
			n.fenceCustodyLocked(standbyID, 0, 0)
		}
		x.refundLocked()
	}
	n.mu.Unlock()
	c.opMu.Unlock()
	if err == nil {
		return &TakeoverClaim{lease: c}, nil
	}
	if !attempted {
		return nil, &standbyTransferFailure{err, transferNotAttempted}
	}
	if retireErr != nil {
		if retireRetry {
			err = errors.Join(err, ErrStandbyRetirementRetry, retireErr)
		} else {
			err = errors.Join(err, retireErr, n.markNativeCustodyUnknown(standbyID, retireErr))
		}
		return nil, &standbyTransferFailure{err, transferRolledBack}
	}
	cleanup, cancel := f.w.operation(context.WithoutCancel(ctx))
	defer cancel()
	if !committed {
		i := core.Instance{ID: standbyID}
		if _, ok := f.driver.(fcStandbyDriver); ok {
			standby := Standby{NativeID: standbyID, Geometry: g, Birth: birth, Slot: x.slot}
			run := fcRun{PID: int(birth.PID), StartTicks: birth.StartTicks}
			retireErr = f.retireStandby(cleanup, i, standby, run, nativeRetiring, true, nil)
		} else {
			dispatched, removeErr := f.removeVM(cleanup, i, nil)
			switch {
			case removeErr == nil:
			case !dispatched && !IsIndeterminateCustody(removeErr) && !errors.Is(removeErr, errLedgerCommitUnproven) &&
				!errors.Is(removeErr, errResidentOwner) && !errors.Is(removeErr, errNativeBinding) && nativeObservationError(removeErr) != nil:
				retireErr = errors.Join(ErrStandbyRetirementRetry, removeErr)
			default:
				retireErr = errors.Join(errIndeterminateCustody, removeErr, n.markNativeCustodyUnknown(standbyID, removeErr))
			}
		}
		if retireErr == nil {
			retireErr = ErrStandbyNotTransferred
		}
		return nil, &standbyTransferFailure{errors.Join(err, retireErr), transferRolledBack}
	}
	if settleErr := c.Finish(true, false); settleErr != nil {
		return nil, errors.Join(err, settleErr, n.markNativeCustodyUnknown(sandboxID, settleErr))
	}
	if removeErr := f.Remove(cleanup, core.Instance{ID: sandboxID}); removeErr != nil {
		return nil, errors.Join(err, removeErr, n.markNativeCustodyUnknown(sandboxID, removeErr))
	}
	return nil, &standbyTransferFailure{err, transferRemoved}
}

func (n *NodeResources) markStandbyRetirementOnlyLocked(id string) {
	if n.standbyRetirementOnly == nil {
		n.standbyRetirementOnly = make(map[string]bool)
	}
	n.standbyRetirementOnly[id] = true
}

// All refusal paths precede the first mutation. The new lease is published
// as transferring so a concurrent custody notification cannot mutate it.
func (n *NodeResources) reserveStandbyLocked(ctx context.Context, home, source, dest string, g StandbyGeometry, birth RunIdentity) (*StandbyReservation, error) {
	from := nativeOwner{NativeID: source, Home: home, PoolUUID: n.identity, VCPUs: g.VCPUs, State: nativeStandby}
	to := from.withState(nativeClaiming)
	to.LogicalSID = dest
	if !to.valid(n.identity) || g.MemoryBytes <= 0 || birth.PID <= 1 || birth.StartTicks == 0 ||
		g.GuestInodes < 0 || n.cfg.Disk == nil && g.GuestInodes != 0 {
		return nil, errNativeBinding
	}
	conflict := func(id string) bool {
		return n.nativeCustodyFencedLocked(id) || n.rebootRetiredUnknownCustody[id] || n.fencedCPUMilli[id] != 0 ||
			n.claims[id] != nil || n.removingLocked(id) || n.starting[id] != nil
	}
	if n.native[dest].NativeID != "" || n.knownResidents[dest] {
		return nil, errNativeBinding
	}
	if conflict(dest) || n.runtimeCPU != nil && n.runtimeCPU.runs[dest] != nil {
		return nil, errIndeterminateCustody
	}
	if n.native[source] != from || !n.knownResidents[source] || n.startingIdentities[birth] || n.standbyRetirementOnly[source] {
		return nil, errNativeBinding
	}
	if conflict(source) {
		return nil, errIndeterminateCustody
	}
	var group *RuntimeCPURun
	if n.runtimeCPU != nil {
		group = n.runtimeCPU.runs[source]
		if group == nil {
			return nil, errIndeterminateCustody
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cpu := n.StartupCPUDemand(g.VCPUs)
	memory, credit := n.takeoverDemand(g)
	if !n.takeoverFitsLocked(cpu, memory, &credit) {
		return nil, ErrResourceUnavailable
	}
	if err := n.beginWorkLocked(); err != nil {
		return nil, err
	}
	c := &StartupClaim{node: n, trace: phasetrace.FromContext(ctx), sid: dest, native: to,
		vcpus: g.VCPUs, cpu: cpu, memory: memory, declaredMemory: g.MemoryBytes,
		previous: credit, nativeIntent: true, transferring: true, takeoverPending: true}
	if n.startingIdentities == nil {
		n.startingIdentities = make(map[RunIdentity]bool)
	}
	n.startingIdentities[birth] = true
	n.dropStandbyLocked(source)
	n.claims[source], n.claims[dest] = c, c
	n.activeClaims++
	n.cpu += c.cpu
	n.pending += c.memory
	n.committed += c.memory
	n.publishCapacityLocked()
	return &StandbyReservation{from: from, to: to, geometry: g, birth: birth, group: group, lease: c}, nil
}

func (x *StandbyReservation) authenticate(ctx context.Context, f *Firecracker) error {
	n, source, dest := x.lease.node, x.from.NativeID, x.to.LogicalSID
	for _, path := range [...]string{f.netPathByNativeID(dest), f.vmDirByNativeID(dest), f.materializedSnapshotDir(dest)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errNativeBinding
		}
	}
	network, err := f.readNetwork(source)
	if err != nil {
		return err
	}
	f.netMu.RLock()
	conflict := f.retiringNet[source] != 0 || f.retiringNet[dest] != 0 || f.netByID[dest] != 0 ||
		f.netByID[source] != 0 && f.netByID[source] != network.Index || f.netUsed[network.Index] != "" && f.netUsed[network.Index] != source
	f.netMu.RUnlock()
	driver, ok := f.driver.(fcCustodyDriver)
	if !ok || conflict || !network.Vsock {
		return errIndeterminateCustody
	}
	// Status-by-ID consults the helper's synchronized, unique slot index.
	// Only its empty result proves absence; even a dead slot owns the ID.
	destination, err := driver.Status(ctx, dest)
	if err != nil || destination != (firecracker.Status{}) {
		return errors.Join(errNativeBinding, err)
	}
	status, err := driver.Status(ctx, source)
	if err != nil {
		return err
	}
	if !status.Alive || !status.AirGapped || status.UFFD || status.Slot != network.Index ||
		status.Run != (firecracker.RunIdentity{PID: int(x.birth.PID), StartTicks: x.birth.StartTicks}) {
		return errIndeterminateCustody
	}
	x.slot = network.Index
	if x.group != nil {
		if err := n.verifyRuntimeCPUBoundary(); err != nil {
			return err
		}
		x.cpuRecord, err = n.readRuntimeCPURunContext(ctx, source)
		if err != nil && !errors.Is(err, sql.ErrNoRows) && nativeObservationError(err) != nil {
			return err
		}
		if err != nil || x.cpuRecord.state != "configured" || x.group.Receipt() != x.cpuRecord.receipt {
			return errors.Join(errIndeterminateCustody, err)
		}
		x.lease.runtimeCPUOperation = x.cpuRecord.operation
	}
	x.exe, err = n.verifyNativeBirth(x.birth, f.w.config.Firecracker, x.group)
	return err
}

func (n *NodeResources) verifyNativeBirth(birth RunIdentity, executable string, group *RuntimeCPURun) (executableIdentity, error) {
	if n.runtimeCPU == nil {
		return n.reader.validate(birth, executable)
	}
	v, ok := n.reader.(interface {
		validateRuntimeCPU(RunIdentity, string, *RuntimeCPURun) (executableIdentity, error)
	})
	if !ok || group == nil {
		return executableIdentity{}, errIndeterminateCustody
	}
	return v.validateRuntimeCPU(birth, executable, group)
}

// The ledger DSN uses _txlock=immediate and foreign keys. Do not rename a
// parent in place: both child tables reference resident and cascade on delete.
func (x *StandbyReservation) transfer(ctx context.Context, commit func(*sql.Tx) error) (committed, attempted bool, err error) {
	c, source, dest := x.lease, x.from.NativeID, x.to.LogicalSID
	n := c.node
	tx, err := n.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()
	if err := verifyNative(tx, x.from); err != nil {
		return false, false, err
	}
	var conflict, settled bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM resident WHERE sid=?) OR
		EXISTS(SELECT 1 FROM metadata WHERE key IN (?,?,?,?,?)),
		EXISTS(SELECT 1 FROM metadata WHERE key=?)`, dest, nativeOwnerKey+dest, nativeBindingKey+dest,
		nativeBindingKey+source, runtimeCPURebootKey+source, runtimeCPURebootKey+dest, fencedSettlementKey+dest).Scan(&conflict, &settled)
	if err != nil || conflict {
		return false, false, errors.Join(errNativeBinding, err)
	}
	result, err := tx.Exec(`DELETE FROM metadata WHERE key=?`, fencedSettlementKey+dest)
	if err != nil {
		return false, false, err
	}
	if rows, err := result.RowsAffected(); err != nil || rows > 1 || (rows == 1) != settled {
		return false, false, errors.Join(errNativeBinding, err)
	}
	err = requireResidentUpdate(tx.Exec(`INSERT INTO resident(sid,bytes,charged,phase,reason,owner,pid,start_ticks,uid,exe_dev,exe_ino)
		SELECT ?,bytes,charged+?,phase,reason,owner,pid,start_ticks,uid,exe_dev,exe_ino FROM resident
		WHERE sid=? AND owner=? AND phase='resident' AND reason='' AND bytes=? AND charged=?
		AND pid=? AND start_ticks=? AND uid=? AND exe_dev=? AND exe_ino=?`, dest, c.memory, source, x.from.Home,
		c.declaredMemory, c.previous.charge, x.birth.PID, x.birth.StartTicks, x.birth.UID, x.exe.device, x.exe.inode))
	if err != nil {
		return false, false, err
	}
	if n.cfg.Disk != nil {
		g := x.geometry
		err = requireResidentUpdate(tx.Exec(`UPDATE disk_resident SET sid=? WHERE sid=? AND owner=? AND phase='resident'
			AND reason='' AND disk_bytes=? AND disk_inodes=? AND guest_inodes=?`, dest, source, x.from.Home, g.DiskBytes, g.DiskInodes, g.GuestInodes))
		if err != nil {
			return false, false, err
		}
	}
	if n.runtimeCPU != nil {
		err = requireResidentUpdate(tx.Exec(`UPDATE runtime_cpu_run SET sid=? WHERE sid=? AND owner=? AND state='configured'
			AND operation=? AND receipt=?`, dest, source, x.from.Home, x.cpuRecord.operation, x.cpuRecord.encoded))
		if err != nil {
			return false, false, err
		}
	}
	if err := requireResidentUpdate(tx.Exec(`DELETE FROM resident WHERE sid=?`, source)); err != nil {
		return false, false, err
	}
	if err := changeNative(tx, x.from, x.to); err != nil {
		return false, false, err
	}
	err = ledgerCommitOutcome(commit(tx), true)
	return err == nil, true, err
}

// A single fresh SQLite snapshot must prove exactly one complete disposition.
// Never infer rollback from a missing destination alone.
func (x *StandbyReservation) readback() (bool, error) {
	var sid, owner, binding string
	var birth RunIdentity
	var exe executableIdentity
	var charge, memory int64
	err := x.lease.node.readHandle().QueryRow(`SELECT
		(SELECT value FROM metadata WHERE key=?), COALESCE((SELECT value FROM metadata WHERE key=?),''),
		sid,bytes,charged,pid,start_ticks,uid,exe_dev,exe_ino FROM resident
		WHERE sid IN (?,?) AND owner=? AND phase='resident' AND reason=''
		AND (SELECT COUNT(*) FROM resident WHERE sid IN (?,?))=1`, nativeOwnerKey+x.from.NativeID, nativeBindingKey+x.to.LogicalSID,
		x.from.NativeID, x.to.LogicalSID, x.from.Home, x.from.NativeID, x.to.LogicalSID).
		Scan(&owner, &binding, &sid, &memory, &charge, &birth.PID, &birth.StartTicks, &birth.UID, &exe.device, &exe.inode)
	if err != nil || birth != x.birth || exe != x.exe || memory != x.geometry.MemoryBytes {
		return false, errors.Join(errNativeBinding, err)
	}
	if sid == x.to.LogicalSID && owner == x.to.encoded() && binding == owner && charge == x.lease.previous.charge+x.lease.memory {
		return true, nil
	}
	if sid == x.from.NativeID && owner == x.from.encoded() && binding == "" && charge == x.lease.previous.charge {
		return false, nil
	}
	return false, errNativeBinding
}
