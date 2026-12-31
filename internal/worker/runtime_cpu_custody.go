package worker

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"math/bits"
	"strings"
)

func quotaToMilli(quotaUS, periodUS uint64) int64 {
	hi, lo := bits.Mul64(quotaUS, 1000)
	if hi >= periodUS {
		return math.MaxInt64
	}
	q, rem := bits.Div64(hi, lo, periodUS)
	if q >= math.MaxInt64 {
		return math.MaxInt64
	}
	if rem != 0 {
		q++
	}
	return int64(q)
}

func (limit RuntimeCPULimit) milli() int64 {
	return quotaToMilli(limit.QuotaUS, limit.PeriodUS)
}

// An unfinished claim already reserves startup CPU. Transfer its original
// ceiling under the same lock as releasePendingLocked, never charge both.
func (n *NodeResources) fenceCPULocked(sid string, milli int64) {
	if n.runtimeCPU == nil || milli <= n.fencedCPUMilli[sid] {
		return
	}
	if c := n.claims[sid]; c != nil && !c.finished {
		c.runtimeCPUMilli = max(c.runtimeCPUMilli, milli)
		return
	}
	if n.fencedCPUMilli == nil {
		n.fencedCPUMilli = make(map[string]int64)
	}
	n.dropStandbyLocked(sid)
	n.fencedCPU = saturatingAdd(n.fencedCPU, milli-n.fencedCPUMilli[sid])
	n.fencedCPUMilli[sid] = milli
}

func (n *NodeResources) refundFencedCPULocked(sid string) {
	milli := n.fencedCPUMilli[sid]
	if milli == 0 {
		return
	}
	delete(n.fencedCPUMilli, sid)
	if n.fencedCPU != math.MaxInt64 {
		n.fencedCPU -= milli
		return
	}
	// A saturated sum cannot be inverted. The per-SID limits are exact.
	n.fencedCPU = 0
	for _, remaining := range n.fencedCPUMilli {
		n.fencedCPU = saturatingAdd(n.fencedCPU, remaining)
	}
}

// CrashRebootRebindEnabled reports the operator's explicit recovery opt-in.
func (n *NodeResources) CrashRebootRebindEnabled() bool { return n.cfg.AllowCrashRebootRebind }

// SetCustodyNotifier installs the independent agent journal sink for pager
// failures. It is called outside resource locks, before the SQLite write.
func (n *NodeResources) SetCustodyNotifier(notify func(string)) {
	n.mu.Lock()
	n.custodyNotifier = notify
	n.mu.Unlock()
}

const fencedSettlementKey = "fenced_settled:"

// Bind replay to this pool, its original database/lock, the SID and its
// native home. The next reservation consumes the receipt in its own txn.
func (n *NodeResources) fencedSettlementPrefix(sid string) (string, error) {
	authority, err := n.runtimeCPUAuthorityReceipt()
	if err != nil {
		return "", err
	}
	return n.identity + ":" + sid + ":" + authority + ":", nil
}

func (n *NodeResources) fencedRemovalSettled(ctx context.Context, sid, home string) (bool, error) {
	var value string
	err := n.readHandle().QueryRowContext(ctx, `SELECT value FROM metadata WHERE key=?
		AND NOT EXISTS (SELECT 1 FROM resident WHERE sid=?)
		AND (SELECT value FROM metadata WHERE key='pool_uuid')=?`,
		fencedSettlementKey+sid, sid, n.identity).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	prefix, err := n.fencedSettlementPrefix(sid)
	if err != nil {
		return false, err
	}
	owner, ok := strings.CutPrefix(value, prefix)
	// Only a late pager notification can arrive without a home. Native
	// cleanup always supplies and must match the exact execution home.
	return ok && owner != "" && (home == "" || owner == home), nil
}

// RestoreCustodyFence projects startup evidence into resource accounting.
// A logical alias can first lose custody during the later helper inventory,
// after the agent has already loaded its journal. Notify outside all guards;
// the anonymous reaper has no logical operation or agent binding to fence.
func (n *NodeResources) RestoreCustodyFence(ctx context.Context, sid string) error {
	if err := n.fenceResident(ctx, sid, nil); err != nil {
		return err
	}
	if o := n.nativeFor(sid); o.LogicalSID != "" && o.LogicalSID == sid &&
		(n.NativeCustodyUnknown(sid) || n.RebootRetiredUnknownCustody(sid)) {
		n.notifyCustodyLoss(sid)
	}
	return nil
}

func (n *NodeResources) fenceResident(ctx context.Context, sid string, cause error) error {
	n.mu.Lock()
	if cause == nil && n.nativeCustodyFencedLocked(sid) {
		n.mu.Unlock()
		return nil
	}
	if n.claims[sid] != nil {
		n.mu.Unlock()
		return errIndeterminateCustody
	}
	if err := n.beginWorkLocked(); err != nil {
		n.mu.Unlock()
		return err
	}
	g := n.guardRemovalLocked(sid)
	if g.slotDirected {
		// Stop a competing ordinary teardown immediately, even when the
		// WAL reader or independent journal is stalled.
		n.fenceCustodyLocked(sid, 0, 0)
	}
	n.mu.Unlock()
	defer n.endResidentRemoval(sid)
	g.mu.Lock()
	defer g.mu.Unlock()
	n.mu.Lock()
	var run *RuntimeCPURun
	if n.runtimeCPU != nil {
		run = n.runtimeCPU.runs[sid]
	}
	retained := run != nil || n.knownResidents[sid] || n.starting[sid] != nil ||
		n.nativeCustodyFencedLocked(sid) || n.rebootRetiredUnknownCustody[sid]
	n.mu.Unlock()
	var charge residentCharge
	var rebootRetired bool
	err := n.readHandle().QueryRowContext(ctx, `SELECT bytes,charged,
		EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=resident.owner) FROM resident WHERE sid=?`,
		runtimeCPURebootKey+sid, sid).Scan(&charge.declared, &charge.charged, &rebootRetired)
	if errors.Is(err, sql.ErrNoRows) {
		if !retained {
			if cause == nil {
				return nil // The agent may be replaying a completed removal.
			}
			if settled, proofErr := n.fencedRemovalSettled(ctx, sid, ""); settled {
				return nil
			} else if proofErr != nil {
				err = errors.Join(err, proofErr)
			}
		}
		// A live handle or failed guard cannot be reconciled to a missing
		// debit. Keep the fence and notify even though promotion is impossible.
	} else if err != nil && cause == nil {
		return err
	}
	if cause == nil && run == nil && n.runtimeCPU != nil && n.cfg.AllowCrashRebootRebind && rebootRetired {
		if _, err := n.readRuntimeCPURunContext(ctx, sid); errors.Is(err, sql.ErrNoRows) {
			return nil
		}
	}
	// Reserve the retained ceiling before either journal can block.
	var milli int64
	if run != nil {
		milli = run.Receipt().Spec.Limit.milli()
	}
	n.mu.Lock()
	n.latchLedgerErrLocked(err)
	n.fenceCustodyLocked(sid, charge.declared, charge.charged)
	n.fenceCPULocked(sid, milli)
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()
	if errors.Is(err, sql.ErrNoRows) {
		if cause != nil {
			n.notifyCustodyLoss(sid)
		}
		return errors.Join(errIndeterminateCustody, cause, err)
	}
	err = n.persistNativeCustodyLoss(sid, cause)
	if cause == nil {
		// The independent marker is already durable. Resource write errors
		// are latched here and retried before admission can reopen.
		return nil
	}
	return err
}

func (n *NodeResources) notifyCustodyLoss(sid string) {
	n.mu.Lock()
	notify := n.custodyNotifier
	n.mu.Unlock()
	if notify != nil {
		notify(sid)
	}
}

func (n *NodeResources) persistNativeCustodyLoss(sid string, cause error) error {
	if cause != nil {
		n.notifyCustodyLoss(sid)
	}
	if n.runtimeCPU != nil {
		return n.loseRuntimeCPUCustody(sid, cause)
	}
	return n.settleCustodyPromotion(sid, startupCustodyUnknownReason)
}

// An unlink can precede a failed ledger commit. Only the corresponding
// retirement intent can explain this difference in the pinned handle.
func (record runtimeCPUResourceRun) matchesHandle(run *RuntimeCPURun) bool {
	if run == nil {
		return true
	}
	r := run.Receipt()
	if r == record.receipt {
		return true
	}
	retired := record.receipt
	retired.Retired, retired.Configured = true, false
	return record.state == "retiring" && r == retired
}

func (n *NodeResources) verifyNoRuntimeCPUOrphan(ctx context.Context, sid string) error {
	var orphan bool
	if err := n.readHandle().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM runtime_cpu_run WHERE sid=?)", sid).Scan(&orphan); err != nil {
		return err
	}
	n.mu.Lock()
	retained := n.knownResidents[sid] || n.nativeCustodyFencedLocked(sid)
	n.mu.Unlock()
	if orphan || retained {
		return sql.ErrNoRows
	}
	return nil
}

// ProveRuntimeCPUAbsentOrEmpty never adopts, configures, drains or removes a
// group. Failure of an authority invariant still closes resource admission.
func (n *NodeResources) ProveRuntimeCPUAbsentOrEmpty(ctx context.Context, sid string) error {
	if err := n.beginResidentProof(sid); err != nil {
		return err
	}
	defer n.endResidentRemoval(sid)
	return n.proveRuntimeCPUAbsentOrEmptyGuarded(ctx, sid)
}

func (n *NodeResources) proveRuntimeCPUAbsentOrEmptyGuarded(ctx context.Context, sid string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n.runtimeCPU == nil {
		return errIndeterminateCustody
	}
	err := n.proveRuntimeCPUAbsentOrEmpty(ctx, sid)
	if err == nil {
		return ctx.Err()
	}
	if !IsIndeterminateCustody(err) && !errors.Is(err, errRuntimeCPURetireBusy) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		n.mu.Lock()
		n.latchBoundaryErrorLocked(err)
		n.publishCapacityLocked()
		n.mu.Unlock()
	}
	return errors.Join(errIndeterminateCustody, err)
}

func (n *NodeResources) proveRuntimeCPUAbsentOrEmpty(ctx context.Context, sid string) error {
	if err := n.verifyRuntimeCPUBoundary(); err != nil {
		return err
	}
	n.mu.Lock()
	run := n.runtimeCPU.runs[sid]
	n.mu.Unlock()
	record, err := n.readRuntimeCPURunContext(ctx, sid)
	if errors.Is(err, sql.ErrNoRows) && run == nil {
		var rebootRetired bool
		err = n.readHandle().QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM metadata WHERE key=? AND value=resident.owner) FROM resident WHERE sid=?`,
			runtimeCPURebootKey+sid, sid).Scan(&rebootRetired)
		if errors.Is(err, sql.ErrNoRows) {
			// Worker settlement committed before the agent's terminal txn.
			return n.verifyNoRuntimeCPUOrphan(ctx, sid)
		}
		if err == nil && (!n.cfg.AllowCrashRebootRebind || !rebootRetired) {
			return sql.ErrNoRows
		}
		return err
	}
	if err != nil {
		return err
	}
	if !record.matchesHandle(run) {
		return errRuntimeCPUDeleteReceiptChanged
	}
	r := record.receipt
	if r.Retired {
		return nil
	}
	if record.state == "intent" && run == nil {
		return n.runtimeCPU.root.proveIntentAbsent(r)
	}
	original, err := n.runtimeCPU.root.openOriginalForRetirement(r)
	if record.state == "retiring" && errors.Is(err, errRuntimeCPUChildMissing) {
		return run.verifyRetirementUnlinked()
	}
	if err != nil {
		return err
	}
	defer original.Close()
	if run != nil && run.Receipt().Retired {
		return errRuntimeCPUDeleteReceiptChanged
	}
	return original.proveEmpty()
}

func (n *NodeResources) verifyRuntimeCPUBoundary() error {
	if err := n.verifyRuntimeCPUPolicy(); err != nil {
		return err
	}
	var identity, schema string
	err := n.readHandle().QueryRow(`SELECT value,(SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata')
		FROM metadata WHERE key='pool_uuid'`).Scan(&identity, &schema)
	if err != nil {
		return err
	}
	if identity != n.identity || !resourceTableMatches(schema, resourceMetadataDefinition) {
		return errRuntimeCPUPolicyMismatch
	}
	return n.runtimeCPU.root.verifyRoot()
}

// Only SQLite's own contention/full results can defer boundary verification.
// An errno from the filesystem is not evidence of a rolled-back transaction.
func (n *NodeResources) latchBoundaryErrorLocked(err error) (retry bool) {
	n.latchLedgerErrLocked(err)
	if isSQLiteContentionError(err) || isSQLiteFullResult(err) {
		return true
	}
	n.ledgerErrRecoverable = false
	return false
}

func (n *NodeResources) checkRuntimeCPUFence(sid string) error {
	err := n.verifyRuntimeCPUFence(sid)
	n.recordFenceCheck(sid, err)
	return err
}

func (n *NodeResources) recordFenceCheck(sid string, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err != nil && !IsIndeterminateCustody(err) && n.latchBoundaryErrorLocked(err) {
		if n.pendingFenceChecks == nil {
			n.pendingFenceChecks = make(map[string]struct{})
		}
		n.pendingFenceChecks[sid] = struct{}{}
	} else {
		delete(n.pendingFenceChecks, sid)
	}
	n.publishCapacityLocked()
}

// A native or weight failure can be isolated only while the original hard
// ceiling is still enforceable. A retry never reapplies startup weights.
func (n *NodeResources) verifyRuntimeCPUFence(sid string) error {
	n.mu.Lock()
	run := n.runtimeCPU.runs[sid]
	n.mu.Unlock()
	if run != nil {
		run.drain()
	}
	if err := n.verifyRuntimeCPUBoundary(); err != nil {
		return err
	}
	record, err := n.readRuntimeCPURun(sid)
	if err != nil {
		return err
	}
	r := record.receipt
	if run != nil && run.Receipt() != r {
		return errRuntimeCPUDeleteReceiptChanged
	}
	n.mu.Lock()
	c := n.claims[sid]
	if c != nil && c.runtimeCPUOperation != "" && c.runtimeCPUOperation != record.operation {
		n.mu.Unlock()
		return errRuntimeCPUDeleteReceiptChanged
	}
	n.fenceCPULocked(sid, r.Spec.Limit.milli())
	n.mu.Unlock()
	if record.state == "intent" && run == nil {
		return n.runtimeCPU.root.proveIntentAbsent(r)
	}
	if run == nil || !r.Created || r.Retired || r.Child.Inode == 0 {
		return errors.New("original runtimeCPU child custody unavailable")
	}
	return run.verifyRetirementCustody()
}

func (c *StartupClaim) loseRuntimeCPUCustody(cause error) error {
	c.node.mu.Lock()
	c.runtimeCPUUnknown = true
	c.node.mu.Unlock()
	return c.node.loseRuntimeCPUCustody(c.sid, cause)
}

func (n *NodeResources) loseRuntimeCPUCustody(sid string, cause error) error {
	fault := n.checkRuntimeCPUFence(sid)
	if errors.Is(cause, ErrRuntimeCPUUnsupported) || errors.Is(cause, ErrDiskIOControllerUnavailable) {
		return n.runtimeCPUUnknown(sid, cause)
	}
	err := n.promoteUnknownCustody(n.readHandle(), sid, nil)
	return &runtimeCPUCustodyUnknownError{cause: errors.Join(errIndeterminateCustody, cause, fault, err)}
}

// Structural receipt, authority or group failures cannot be downgraded by a
// successful debit promotion. Keep the original fault independent of its write.
func (n *NodeResources) runtimeCPUUnknown(sid string, cause error) error {
	err := n.promoteUnknownCustody(n.db, sid, cause)
	return &runtimeCPUCustodyUnknownError{cause: err}
}

func (n *NodeResources) promoteUnknownCustody(reader *sql.DB, sid string, structural error) error {
	n.mu.Lock()
	if c := n.claims[sid]; c != nil {
		c.fenceCustodyLocked()
	} else if n.indeterminateCustody[sid] == 0 {
		// Prefer the debit pinned by removal even if the writer is broken.
		var r residentCharge
		if g := n.removing[sid]; g != nil {
			r = g.residentCharge
		}
		if r.declared == 0 {
			n.mu.Unlock()
			err := reader.QueryRow("SELECT bytes,charged FROM resident WHERE sid=?", sid).Scan(&r.declared, &r.charged)
			n.mu.Lock()
			n.latchLedgerErrLocked(err)
		}
		n.fenceCustodyLocked(sid, r.declared, r.charged)
	}
	if n.runtimeCPU != nil {
		delete(n.runtimeCPU.pendingRetirementCharges, sid)
	}
	if structural != nil {
		n.latchLedgerErrLocked(structural)
		n.ledgerErrRecoverable = false
	}
	n.publishCapacityLocked()
	n.drainLocked()
	n.mu.Unlock()
	return errors.Join(structural, n.settleCustodyPromotion(sid, runtimeCPUCustodyUnknownReason))
}

// The caller owns the SID (claim, removal guard, or exclusive recovery).
// A successful retry supplies the debit if even the original WAL read failed.
func (n *NodeResources) settleCustodyPromotion(sid, reason string) error {
	declared, delta, err := n.promoteResidentCharge(sid, reason)
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		n.fenceCustodyLocked(sid, declared, declared-delta)
	}
	if isRetryableLedgerError(err) {
		if n.pendingCustodyPromotions == nil {
			n.pendingCustodyPromotions = make(map[string]string)
		}
		n.pendingCustodyPromotions[sid] = reason
	} else {
		delete(n.pendingCustodyPromotions, sid)
	}
	n.latchLedgerErrLocked(err)
	n.publishCapacityLocked()
	return err
}
