package worker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	nativeOwnerKey   = "native_owner:"
	nativeBindingKey = "native_binding:"
	nativeCustodySQL = `key LIKE 'native_binding:%' OR key LIKE 'native_owner:%'`

	nativeFilling   = "filling"
	nativeStandby   = "standby"
	nativeClaiming  = "claiming"
	nativeClaimed   = "claimed"
	nativeRewinding = "rewinding"
	nativeRetiring  = "retiring"
)

var standbyIDPattern = regexp.MustCompile(`^sb-[0-9a-f]{32}$`)
var errNativeBinding = errors.New("native ownership binding is inconsistent")

// An alias survives changes of process, including a rewind with no resident.
// Only resident is authoritative for the current registered birth and charge.
// Both keys contain the same canonical value, changed together by compare-and-swap.
type nativeOwner struct {
	NativeID   string `json:"nativeID"`
	LogicalSID string `json:"logicalSID"`
	Home       string `json:"home"`
	PoolUUID   string `json:"poolUUID"`
	VCPUs      int    `json:"vcpus"`
	State      string `json:"state"`
}

func (o nativeOwner) sid() string {
	if o.LogicalSID != "" {
		return o.LogicalSID
	}
	return o.NativeID
}

func (o nativeOwner) valid(pool string) bool {
	if o.PoolUUID != pool || !standbyIDPattern.MatchString(o.NativeID) || o.VCPUs < 1 ||
		!filepath.IsAbs(o.Home) || filepath.Clean(o.Home) != o.Home || strings.ContainsRune(o.Home, 0) {
		return false
	}
	if o.LogicalSID == "" {
		return o.State == nativeFilling || o.State == nativeStandby || o.State == nativeRetiring
	}
	return identifier.MatchString(o.LogicalSID) && !standbyIDPattern.MatchString(o.LogicalSID) &&
		(o.State == nativeClaiming || o.State == nativeClaimed || o.State == nativeRewinding || o.State == nativeRetiring)
}

func (o nativeOwner) encoded() string {
	b, _ := json.Marshal(o) // only strings and an integer
	return string(b)
}

func (o nativeOwner) withState(state string) nativeOwner {
	o.State = state
	return o
}

// Called during exclusive startup. Reject an orphaned index, collisions or a
// foreign resident instead of arbitrarily choosing one side of a broken pair.
func (n *NodeResources) loadNativeBindings(ctx context.Context) error {
	rows, err := n.readHandle().QueryContext(ctx, `SELECT key,value FROM metadata WHERE `+nativeCustodySQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	owners := make(map[string]nativeOwner)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return err
		}
		var o nativeOwner
		if json.Unmarshal([]byte(value), &o) != nil || !o.valid(n.identity) || o.encoded() != value {
			return errNativeBinding
		}
		switch key {
		case nativeOwnerKey + o.NativeID:
			owners[o.NativeID] = o
		case nativeBindingKey + o.LogicalSID:
			if o.LogicalSID == "" {
				return errNativeBinding
			}
			owners[o.LogicalSID] = o
		default:
			return errNativeBinding
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, o := range owners {
		if owners[o.sid()] != o || owners[o.NativeID] != o {
			return errNativeBinding
		}
		if id != o.NativeID {
			continue
		}
		var conflict bool
		if err := n.readHandle().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM resident
			WHERE (sid=? AND owner<>?) OR (sid=? AND sid<>?))`, o.sid(), o.Home, o.NativeID, o.sid()).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return errNativeBinding
		}
	}
	n.mu.Lock()
	n.nativeMu.Lock()
	n.native = owners
	n.nativeMu.Unlock()
	n.mu.Unlock()
	return nil
}

// The index is a projection of committed SQLite rows, never a second journal.
// Publish before dropping the corresponding claim/removal exclusion.
func (n *NodeResources) publishNativeLocked(before, after nativeOwner) {
	n.nativeMu.Lock()
	defer n.nativeMu.Unlock()
	if before.NativeID != "" {
		delete(n.native, before.NativeID)
		delete(n.native, before.LogicalSID)
	}
	if after.NativeID != "" {
		if n.native == nil {
			n.native = make(map[string]nativeOwner)
		}
		n.native[after.NativeID] = after
		n.native[after.sid()] = after
	}
}

func (n *NodeResources) nativeFor(id string) nativeOwner {
	n.nativeMu.RLock()
	defer n.nativeMu.RUnlock()
	return n.native[id]
}

// AnonymousStandbys reports retained ownership after the startup reaper.
// Their original template targets are not persisted, so they cannot be reused.
func (n *NodeResources) AnonymousStandbys(home string) []string {
	n.nativeMu.RLock()
	defer n.nativeMu.RUnlock()
	var ids []string
	for id, o := range n.native {
		if o.Home == home && o.LogicalSID == "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// OwnsAnonymousStandby includes an admission with an unresolved commit. A
// committed takeover, even if fenced, is charged to the logical owner instead.
func (n *NodeResources) OwnsAnonymousStandby(id string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if o, ok := n.native[id]; ok {
		return o.LogicalSID == ""
	}
	return n.claims[id] != nil && n.claims[id].native.State == nativeFilling
}

// WithdrawStandbyPool publishes the entire drain barrier in one capacity cut.
func (n *NodeResources) WithdrawStandbyPool(home string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id := range n.evictableStandbys {
		if n.native[id].Home == home {
			n.withdrawStandbyLocked(id)
		}
	}
	n.publishCapacityLocked()
}

// An older, never-enrolled ledger may predate metadata. Never enroll a new
// resource domain around a temporarily resident-less native promise.
func retainedNativeCustody(db policyDB) (bool, error) {
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='metadata' COLLATE NOCASE)`).Scan(&exists); err != nil || !exists {
		return false, err
	}
	err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM metadata WHERE ` + nativeCustodySQL + `)`).Scan(&exists)
	return exists, err
}

func (n *NodeResources) nativeAdmissionLocked(w *resourceWaiter) bool {
	o := n.native[w.sid]
	switch w.native.State {
	case "", nativeFilling:
		return o.NativeID == ""
	case nativeRewinding:
		return o == w.native && o.LogicalSID == w.sid && o.Home == w.owner && o.VCPUs == w.vcpus
	default:
		return false
	}
}

func verifyNative(tx *sql.Tx, o nativeOwner) error {
	var matches bool
	encoded := o.encoded()
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=?)
		AND (?='' OR EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=?))
		AND (SELECT value FROM metadata WHERE key='pool_uuid')=?`,
		nativeOwnerKey+o.NativeID, encoded, o.LogicalSID, nativeBindingKey+o.LogicalSID, encoded, o.PoolUUID).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return errNativeBinding
	}
	return nil
}

// An empty before/after denotes admission/removal. A new logical key must not
// already exist: an UPSERT must never overwrite another owner's binding.
func changeNative(tx *sql.Tx, before, after nativeOwner) error {
	if before.NativeID == "" && after.NativeID == "" {
		return nil
	}
	old, next := before.encoded(), after.encoded()
	change := func(prefix, from, to string) error {
		switch {
		case from == "" && to == "":
			return nil
		case from == "":
			return requireResidentUpdate(tx.Exec(`INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, prefix+to, next))
		case to == "":
			return requireResidentUpdate(tx.Exec(`DELETE FROM metadata WHERE key=? AND value=?`, prefix+from, old))
		case from != to:
			return errNativeBinding
		default:
			return requireResidentUpdate(tx.Exec(`UPDATE metadata SET value=? WHERE key=? AND value=?`, next, prefix+from, old))
		}
	}
	if err := change(nativeBindingKey, before.LogicalSID, after.LogicalSID); err != nil {
		return err
	}
	return change(nativeOwnerKey, before.NativeID, after.NativeID)
}

// Read an independent WAL snapshot, not the writer's possibly failed
// transaction. A matching binding or a missing resident alone proves nothing.
func (w *resourceWaiter) readNativeAdmission(ctx context.Context, db *sql.DB) (bool, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	o := w.native
	var count int
	var exact bool
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN sid=? AND owner=?
		AND bytes=? AND charged=? AND phase='reserved' AND reason=''
		AND pid=0 AND start_ticks=0 AND uid=0 AND exe_dev=0 AND exe_ino=0 THEN 1 END)=1
		FROM resident WHERE sid IN (?,?)`, w.sid, w.owner, w.declaredMemory, w.memory, w.sid, o.NativeID).
		Scan(&count, &exact)
	if err != nil || count != 0 && (count != 1 || !exact) {
		return false, errors.Join(errNativeBinding, err)
	}
	committed := count == 1
	var native, binding, pool sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT (SELECT value FROM metadata WHERE key=?),
		(SELECT value FROM metadata WHERE key=?), (SELECT value FROM metadata WHERE key='pool_uuid')`,
		nativeOwnerKey+o.NativeID, nativeBindingKey+w.sid).Scan(&native, &binding, &pool)
	if err != nil {
		return false, err
	}
	encoded := o.encoded()
	wantOwner, wantBinding := committed || o.LogicalSID != "", o.LogicalSID != ""
	if pool.String != o.PoolUUID || native.Valid != wantOwner || wantOwner && native.String != encoded ||
		binding.Valid != wantBinding || wantBinding && binding.String != encoded {
		return false, errNativeBinding
	}
	if w.diskBytes != 0 {
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*)=? AND COUNT(CASE WHEN sid=? AND owner=?
			AND disk_bytes=? AND disk_inodes=? AND guest_inodes=? AND allocated_bytes=0 AND allocated_inodes=0
			AND phase='reserved' AND reason='' THEN 1 END)=?
			FROM disk_resident WHERE sid IN (?,?)`, count, w.sid, w.owner,
			w.diskBytes, w.diskInodes, w.guestInodes, count, w.sid, o.NativeID).Scan(&exact)
		if err != nil || !exact {
			return false, errors.Join(errNativeBinding, err)
		}
	}
	return committed, nil
}

func (n *NodeResources) verifyNoNativeResident(tx *sql.Tx, o nativeOwner) error {
	query := `SELECT NOT EXISTS(SELECT 1 FROM resident WHERE sid IN (?,?))`
	args := []any{o.sid(), o.NativeID}
	if n.cfg.Disk != nil {
		query += ` AND NOT EXISTS(SELECT 1 FROM disk_resident WHERE sid IN (?,?))`
		args = append(args, o.sid(), o.NativeID)
	}
	var absent bool
	if err := tx.QueryRow(query, args...).Scan(&absent); err != nil {
		return err
	}
	if !absent {
		return errNativeBinding
	}
	return nil
}

type runBinding struct{ nativeID, resourceSID string }

func (f *Firecracker) resolveRunBinding(id string) runBinding {
	if f.w != nil && f.w.resources != nil {
		if o := f.w.resources.nativeFor(id); o.NativeID != "" && o.Home == f.w.config.Home {
			return runBinding{o.NativeID, o.sid()}
		}
	}
	return runBinding{id, id}
}

// NativeIDFor returns the helper's run ID for a logical sandbox.
func (f *Firecracker) NativeIDFor(sandboxID string) string {
	return f.resolveRunBinding(sandboxID).nativeID
}

func (f *Firecracker) resourceSID(nativeID string) string {
	return f.resolveRunBinding(nativeID).resourceSID
}

// HasNativeBinding distinguishes an interrupted takeover from an ordinary
// abandoned start. A missing agent witness is not proof of non-execution.
func (f *Firecracker) HasNativeBinding(sid string) bool {
	return f.resolveRunBinding(sid).nativeID != sid
}

// The caller holds the SID removal guard. A resident-less rewind must keep
// both keys until physical cleanup has succeeded, including on cancellation.
func (n *NodeResources) beginNativeRetirement(ctx context.Context, sid, home string) error {
	o := n.nativeFor(sid)
	if o.NativeID == "" {
		return nil
	}
	if o.sid() != sid || o.Home != home {
		return errResidentOwner
	}
	if o.State == nativeRewinding {
		if _, found, err := n.ResidentRunIdentity(ctx, sid, home); err != nil || !found {
			return err
		}
	}
	return n.transitionNative(ctx, o, nativeRetiring, nil)
}

// Only conclusive pre-effect failures may return an anonymous retirement
// continuation. A lost commit with failed readback is never a cancellation.
func retryableRetirementTransition(err error) bool {
	return !IsIndeterminateCustody(err) && !errors.Is(err, errLedgerCommitUnproven) &&
		(isRetryableLedgerError(err) || errors.Is(err, context.Canceled) ||
			errors.Is(err, context.DeadlineExceeded) || errors.Is(err, sql.ErrTxDone))
}

// A retirement changes only the ownership metadata. Read both keys and the
// pool identity in one independent WAL snapshot, even after caller cancellation.
func (n *NodeResources) readNativeRetirement(before, after nativeOwner) (bool, error) {
	var owner, binding, pool sql.NullString
	err := n.readHandle().QueryRow(`SELECT (SELECT value FROM metadata WHERE key=?),
		(SELECT value FROM metadata WHERE key=?), (SELECT value FROM metadata WHERE key='pool_uuid')`,
		nativeOwnerKey+before.NativeID, nativeBindingKey+before.LogicalSID).Scan(&owner, &binding, &pool)
	if err != nil {
		return false, err
	}
	if !owner.Valid || !pool.Valid || pool.String != before.PoolUUID ||
		binding.Valid != (before.LogicalSID != "") || binding.Valid && binding.String != owner.String {
		return false, errNativeBinding
	}
	switch owner.String {
	case after.encoded():
		return true, nil
	case before.encoded():
		return false, nil
	default:
		return false, errNativeBinding
	}
}

func (n *NodeResources) transitionNative(ctx context.Context, o nativeOwner, state string, adopted *recoveryResident) error {
	next := o.withState(state)
	var written bool
	err := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		if r := adopted; r != nil {
			// Settle the exact verified takeover, not a later replacement or a
			// full charge promoted by a custody fence.
			if err := requireResidentUpdate(tx.Exec(`UPDATE resident SET charged=0
				WHERE sid=? AND owner=? AND phase='resident' AND reason='' AND charged=?
				AND pid=? AND start_ticks=? AND uid=? AND exe_dev=? AND exe_ino=?`,
				o.sid(), o.Home, r.charged, r.birth.PID, r.birth.StartTicks, r.birth.UID, r.exe.device, r.exe.inode)); err != nil {
				return err
			}
		}
		err := changeNative(tx, o, next)
		written = err == nil
		return err
	})
	err = ledgerCommitOutcome(err, written)
	retirement := state == nativeRetiring && adopted == nil
	committed := err == nil
	if retirement && written && (errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, sql.ErrTxDone)) {
		var proofErr error
		committed, proofErr = n.readNativeRetirement(o, next)
		if proofErr != nil {
			// Keep cancellation in the diagnostic, not in the error chain:
			// only a conclusive outcome may be retried by the caller.
			err = fmt.Errorf("%w: %w (retirement commit: %v; WAL readback: %v)",
				errIndeterminateCustody, errLedgerCommitUnproven, err, proofErr)
		} else if !committed {
			return err
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if committed {
		n.publishNativeLocked(o, next)
		if adopted != nil && !n.nativeCustodyFencedLocked(o.sid()) {
			n.committed -= adopted.charged
			n.publishCapacityLocked()
			n.drainLocked()
		}
		if retirement && err == nil {
			return ctx.Err()
		}
	} else if ctx.Err() == nil || written {
		if retirement && errors.Is(err, errIndeterminateCustody) {
			n.fenceCustodyLocked(o.sid(), 0, 0)
		}
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
	}
	return err
}

// RetireOrphanAlias is only for a proven stopped, cleaned rewind without a
// replacement reservation. It cannot settle a resident or a different alias.
func (n *NodeResources) RetireOrphanAlias(ctx context.Context, logicalSID, nativeID, home string) error {
	n.mu.Lock()
	if n.removingLocked(logicalSID) || !n.retirableOrphanAliasLocked(logicalSID, nativeID, home) {
		n.mu.Unlock()
		return errNativeBinding
	}
	if err := n.beginWorkLocked(); err != nil {
		n.mu.Unlock()
		return err
	}
	g := n.guardRemovalLocked(logicalSID)
	n.mu.Unlock()
	defer n.endResidentRemoval(logicalSID)
	return n.retireOrphanAliasGuarded(ctx, logicalSID, nativeID, home, g)
}

func (n *NodeResources) retirableOrphanAliasLocked(logicalSID, nativeID, home string) bool {
	o := n.native[logicalSID]
	return logicalSID != "" && o.NativeID == nativeID && o.LogicalSID == logicalSID && o.Home == home &&
		o.State == nativeRewinding && o.PoolUUID == n.identity && n.native[nativeID] == o &&
		n.claims[logicalSID] == nil && n.claims[nativeID] == nil && !n.nativeCustodyFencedLocked(logicalSID) &&
		!n.rebootRetiredUnknownCustody[logicalSID] && (n.runtimeCPU == nil || n.runtimeCPU.runs[logicalSID] == nil)
}

func (n *NodeResources) retireOrphanAliasGuarded(ctx context.Context, logicalSID, nativeID, home string, g *residentRemoval) error {
	o := n.nativeFor(logicalSID)
	g.mu.Lock()
	defer g.mu.Unlock()
	n.mu.Lock()
	current := n.nativeFor(logicalSID) == o && n.retirableOrphanAliasLocked(logicalSID, nativeID, home)
	n.mu.Unlock()
	if !current {
		return errNativeBinding
	}
	for _, path := range [...]string{
		filepath.Join(home, "vms", nativeID),
		filepath.Join(home, "networks", nativeID+".json"),
		nativeMaterializedDir(home, nativeID),
	} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errIndeterminateCustody
		}
	}
	if err := n.syncNativeRemoval(home); err != nil {
		return err
	}
	var written bool
	err := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		if err := verifyNative(tx, o); err != nil {
			return err
		}
		if err := n.verifyNoNativeResident(tx, o); err != nil {
			return err
		}
		err := changeNative(tx, o, nativeOwner{})
		written = err == nil
		return err
	})
	err = ledgerCommitOutcome(err, written)
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		n.publishNativeLocked(o, nativeOwner{})
	} else if !errors.Is(err, errNativeBinding) && (ctx.Err() == nil || written) {
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
	}
	return err
}
