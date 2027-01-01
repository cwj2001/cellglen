package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	if owner := standby.preparedBy; owner != nil && (owner.w.resources != n || owner.w.config.Home != n.native[id].Home) {
		return nil, false
	}
	x, err := n.reserveStandbyLocked(ctx, n.native[id].Home, standby, sandboxID)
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
	standby   Standby // immutable retirement receipt, independent of the caller's descriptor
	slot      int
	exe       executableIdentity
	group     *RuntimeCPURun
	cpuRecord runtimeCPUResourceRun
	lease     *StartupClaim
}

// Keep single-use state on the shared lease, not a copy of the handle.
func (x *StandbyReservation) consume() bool {
	c := x.lease
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if !c.takeoverPending {
		return false
	}
	c.takeoverPending = false
	return true
}

func (x *StandbyReservation) custodyLost() bool {
	n := x.lease.node
	n.mu.Lock()
	defer n.mu.Unlock()
	return x.lease.transferCustodyLost != nil
}

// Release refunds an unconsumed grant, not the standby's resident charge.
// The popped birth is retirement-only even between the refund and teardown.
func (x *StandbyReservation) Release() {
	if !x.consume() {
		return
	}
	defer x.lease.node.inflight.Done()
	x.refund(true, nil)
}

// Refund only a proven non-transfer. Fence the source before giving either
// ID back, then notify and persist outside both locks.
func (x *StandbyReservation) refund(retirementOnly bool, retireErr error) (lost error) {
	c := x.lease
	n := c.node
	// Receipt takes the run lock; never nest it under the resource lock.
	var ceiling int64
	if x.group != nil {
		ceiling = x.group.Receipt().Spec.Limit.milli()
	}
	defer func() {
		if lost != nil {
			lost = errors.Join(lost, n.markNativeCustodyUnknown(x.from.NativeID, lost))
		}
	}()
	c.opMu.Lock()
	defer c.opMu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	lost = c.transferCustodyLost
	switch {
	case lost != nil:
		n.fenceCustodyLocked(x.from.NativeID, c.declaredMemory, c.previous.charge)
	case retirementOnly:
		n.markStandbyRetirementOnlyLocked(x.from.NativeID)
	case retireErr != nil:
		n.fenceCustodyLocked(x.from.NativeID, 0, 0)
	}
	c.transferring = false
	delete(n.startingIdentities, x.standby.Birth)
	delete(n.claims, x.from.NativeID)
	delete(n.claims, c.sid)
	if lost != nil {
		// With the source exclusion gone, charge its ceiling directly,
		// not to the destination lease being refunded.
		n.fenceCPULocked(x.from.NativeID, max(ceiling, c.runtimeCPUMilli))
	}
	n.releasePendingLocked(c)
	n.committed -= c.memory
	n.publishCapacityLocked()
	n.drainLocked()
	return lost
}

// Preserve both exclusions and the debit when a commit cannot be proved.
func (x *StandbyReservation) fenceUnresolved(cause error) {
	n := x.lease.node
	n.mu.Lock()
	defer n.mu.Unlock()
	n.fenceCustodyLocked(x.from.NativeID, 0, 0)
	n.fenceCustodyLocked(x.to.LogicalSID, 0, 0)
	n.latchLedgerErrLocked(cause)
	n.publishCapacityLocked()
	n.drainLocked()
}

func (x *StandbyReservation) publishTransfer(executable string) error {
	c := x.lease
	n, source, dest := c.node, x.from.NativeID, x.to.LogicalSID
	c.opMu.Lock()
	defer c.opMu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	c.transferring = false
	n.publishNativeLocked(x.from, x.to)
	if x.group != nil {
		delete(n.runtimeCPU.runs, source)
		n.runtimeCPU.runs[dest] = x.group
	}
	delete(n.knownResidents, source)
	n.knownResidents[dest] = true
	n.starting[dest] = &startingRun{identity: x.standby.Birth, executable: executable, runtimeCPU: x.group, claimCPU: c.cpu}
	delete(n.claims, source)
	if c.transferCustodyLost != nil {
		c.custodyUnknown = true
		c.runtimeCPUUnknown = n.runtimeCPU != nil
		c.fenceCustodyLocked()
	}
	n.publishCapacityLocked()
	n.drainLocked()
	return c.transferCustodyLost
}

func (f *Firecracker) claimStandby(ctx context.Context, standbyID, sandboxID string, g StandbyGeometry, birth RunIdentity, x *StandbyReservation, commit func(*sql.Tx) error) (_ *TakeoverClaim, err error) {
	n := f.w.resources
	preReserved := x != nil
	if !preReserved {
		n.mu.Lock()
		vm := Standby{NativeID: standbyID, Geometry: g, Birth: birth}
		x, err = n.reserveStandbyLocked(ctx, f.w.config.Home, &vm, sandboxID)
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

	// A panic before dispatch can refund the grant. Once commit has been
	// dispatched, only conclusive readback permits releasing either ID.
	var commitPending, resolved bool
	defer func() {
		if !resolved {
			if commitPending {
				x.fenceUnresolved(errLedgerCommitUnproven)
			} else {
				x.refund(true, nil)
			}
		}
	}()

	// Neither the resource nor the lease mutex spans helper or SQLite I/O.
	var attempted, committed bool
	if !x.custodyLost() {
		err = x.authenticate(ctx, f)
	}
	if err == nil && !x.custodyLost() {
		committed, attempted, err = x.transfer(ctx, func(tx *sql.Tx) error {
			commitPending = true
			return commit(tx)
		})
	}
	if err != nil && attempted {
		var proofErr error
		committed, proofErr = x.readback()
		if proofErr != nil {
			err = errors.Join(errLedgerCommitUnproven, err, proofErr)
			resolved = true
			x.fenceUnresolved(err)
			return nil, errors.Join(errIndeterminateCustody, err)
		}
		commitPending = committed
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
	resolved = true
	if committed {
		if lost := x.publishTransfer(f.w.config.Firecracker); lost != nil {
			defer func() { err = errors.Join(err, c.Finish(true, false)) }()
			return nil, errors.Join(lost, err, n.persistNativeCustodyLoss(sandboxID, lost))
		}
	} else if lost := x.refund(retireRetry || preReserved && !attempted, retireErr); lost != nil {
		disposition := transferNotAttempted
		if attempted {
			disposition = transferRolledBack
		}
		return nil, &standbyTransferFailure{errors.Join(lost, err, retireErr), disposition}
	}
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

// All refusal paths precede the first mutation. Publish as transferring so
// a concurrent loss can be latched without guessing which ID owns the birth.
func (n *NodeResources) reserveStandbyLocked(ctx context.Context, home string, vm *Standby, dest string) (*StandbyReservation, error) {
	source, g, birth := vm.NativeID, vm.Geometry, vm.Birth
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
	trace := phasetrace.FromContext(ctx)
	if err := n.beginWorkLocked(); err != nil {
		return nil, err
	}
	c := &StartupClaim{node: n, trace: trace, sid: dest, native: to,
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
	return &StandbyReservation{from: from, to: to, standby: *vm, group: group, lease: c}, nil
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
	if !ok || conflict || x.standby.Slot != 0 && network.Index != x.standby.Slot ||
		!network.Vsock && network.Namespace != fmt.Sprintf("cgvm-%d", network.Index) {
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
	if !status.Alive || status.AirGapped != network.Vsock || status.UFFD || status.Pager != (firecracker.RunIdentity{}) || status.Slot != network.Index ||
		status.Run != (firecracker.RunIdentity{PID: int(x.standby.Birth.PID), StartTicks: x.standby.Birth.StartTicks}) {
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
	x.exe, err = n.verifyNativeBirth(x.standby.Birth, f.w.config.Firecracker, x.group)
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
		c.declaredMemory, c.previous.charge, x.standby.Birth.PID, x.standby.Birth.StartTicks, x.standby.Birth.UID, x.exe.device, x.exe.inode))
	if err != nil {
		return false, false, err
	}
	if n.cfg.Disk != nil {
		g := x.standby.Geometry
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
	if err != nil || birth != x.standby.Birth || exe != x.exe || memory != x.standby.Geometry.MemoryBytes {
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
