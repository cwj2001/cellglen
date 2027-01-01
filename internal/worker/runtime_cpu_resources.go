package worker

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// RuntimeCPUConfig is an explicit per-run ceiling under a preexisting exclusively
// delegated cgroup-v2 domain. No quota, period, weight or controller is defaulted.
// Enrollment is permanent. Only a fully drained authority may reopen with
// different base limits or parent capacity, or rebind its root after a reboot.
// ScaleByVCPU and StartupWeight affect new runs only; original runs retain their
// exact settings.
type RuntimeCPUConfig struct {
	Root          string `json:"root"`
	QuotaUS       uint64 `json:"quotaUS"`
	PeriodUS      uint64 `json:"periodUS"`
	Weight        uint64 `json:"weight"`
	ScaleByVCPU   bool   `json:"scaleByVcpu,omitempty"`
	StartupWeight uint64 `json:"startupWeight,omitempty"`
}

var errRuntimeCPURetireBusy = errors.New("runtime CPU cgroup retirement busy")

const (
	runtimeCPUCustodyUnknownReason     = "runtime-cpu-original-custody-unknown"
	runtimeCPURetirementPendingReason  = "runtime-cpu-retirement-pending"
	runtimeCPUResourcePolicyDefinition = "policy (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=2), memory_mode TEXT NOT NULL, pool INTEGER NOT NULL, cpu_root_receipt TEXT NOT NULL, cpu_authority_receipt TEXT NOT NULL, cpu_quota_us INTEGER NOT NULL, cpu_period_us INTEGER NOT NULL, cpu_weight INTEGER NOT NULL)"
	runtimeCPUResourceRunDefinition    = "runtime_cpu_run (sid TEXT PRIMARY KEY REFERENCES resident(sid) ON DELETE CASCADE, owner TEXT NOT NULL, operation TEXT NOT NULL UNIQUE, receipt TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('intent','configured','unknown','retired')))"
)

// The root and authority are immutable; NodeResources.mu protects the runs map.
// Claim or removal ownership serializes operations on a SID. Run handles have
// their own locking and must never be called under the resource mutex.
type runtimeCPUResources struct {
	root           *RuntimeCPURoot
	receipt        RuntimeCPUReceipt
	authority      string // immutable original stateDir/database/authority.lock identity
	lockDev        uint64
	lockIno        uint64
	databaseDev    uint64
	databaseIno    uint64
	policyVerified atomic.Bool // Only published after a full check outside a policy transaction.
	runs           map[string]*RuntimeCPURun
	// A known run must carry its full promise before the writer probe can
	// reopen admission, even if the first promotion could not reach SQLite.
	pendingRetirementCharges map[string]string
}

type retiredRuntimeCPURun struct {
	run                *RuntimeCPURun
	operation, encoded string
}

var errRuntimeCPUDeleteReceiptChanged = errors.New("original runtimeCPU durable receipt changed before deletion")
var errRuntimeCPUChildMissing = fmt.Errorf("open original runtime CPU child: %w", unix.ENOENT)

// A per-SID disposition, not a ledger error. Structural and SQLite failures
// are classified at their source, before joining them with the native cause.
type runtimeCPUCustodyUnknownError struct{ cause error }

func (e *runtimeCPUCustodyUnknownError) Error() string              { return e.cause.Error() }
func (e *runtimeCPUCustodyUnknownError) Unwrap() error              { return e.cause }
func (e *runtimeCPUCustodyUnknownError) IndeterminateCustody() bool { return true }

type runtimeCPURetirementPendingError struct{ cause error }

func (e *runtimeCPURetirementPendingError) Error() string { return e.cause.Error() }
func (e *runtimeCPURetirementPendingError) Unwrap() error { return e.cause }

type runtimeCPUResourceRun struct {
	owner, operation, encoded, state, residentPhase string
	receipt                                         RuntimeCPUReceipt
}

func cloneRuntimeCPUConfig(c *RuntimeCPUConfig) *RuntimeCPUConfig {
	if c == nil {
		return nil
	}
	copy := *c
	return &copy
}

func validateRuntimeCPUConfig(c NodeResourceConfig) error {
	p := c.RuntimeCPU
	if p == nil {
		return nil
	}
	if runtime.GOOS != "linux" {
		return ErrRuntimeCPUUnsupported
	}
	if !filepath.IsAbs(p.Root) || filepath.Clean(p.Root) != p.Root || strings.ContainsRune(p.Root, 0) {
		return errors.New("runtimeCPU root must be a canonical absolute delegated domain")
	}
	if !runtimeCPUValidLimit(RuntimeCPULimit{QuotaUS: p.QuotaUS, PeriodUS: p.PeriodUS}) || p.Weight < 1 || p.Weight > 10000 {
		return errors.New("runtimeCPU requires explicit finite quotaUS, periodUS and weight within kernel bounds")
	}
	if !runtimeCPUValidStartupWeight(p.Weight, p.StartupWeight) {
		return errors.New("runtimeCPU startupWeight must be zero or between weight and 10000")
	}
	return nil
}

func (n *NodeResources) validateRuntimeCPUCeiling() error {
	p, parent := n.cfg.RuntimeCPU, n.runtimeCPU.receipt.ParentLimit
	lh, ll := bits.Mul64(p.QuotaUS, parent.PeriodUS)
	rh, rl := bits.Mul64(parent.QuotaUS, p.PeriodUS)
	if parent.QuotaUS == 0 || parent.PeriodUS == 0 || lh > rh || lh == rh && ll > rl {
		return errors.New("runtimeCPU ceiling exceeds original delegated parent capacity")
	}
	return nil
}

func (p *RuntimeCPUConfig) runQuota(parent RuntimeCPULimit, vcpus int) uint64 {
	if p.ScaleByVCPU {
		return p.scaledQuotaUS(parent, vcpus)
	}
	return p.QuotaUS
}

// validateRuntimeCPUCeiling ensures one base quota fits. Convert the parent
// to the child's period, rounding down, without overflowing either product.
func (p *RuntimeCPUConfig) scaledQuotaUS(parent RuntimeCPULimit, vcpus int) uint64 {
	if vcpus <= 1 {
		return p.QuotaUS
	}
	if vcpus > maxFirecrackerVCPUs {
		vcpus = maxFirecrackerVCPUs
	}
	ceiling := uint64(math.MaxInt64)
	hi, lo := bits.Mul64(parent.QuotaUS, p.PeriodUS)
	if hi < parent.PeriodUS { // otherwise the quotient doesn't fit in uint64
		equivalent, _ := bits.Div64(hi, lo, parent.PeriodUS)
		ceiling = min(ceiling, max(1000, equivalent))
	}
	hi, lo = bits.Mul64(uint64(vcpus), p.QuotaUS)
	if hi != 0 {
		return ceiling
	}
	return min(lo, ceiling)
}

// Scaling can be toggled between launches without changing the pool policy.
// Accept only a possible whole-vCPU multiple or the exact capped limit.
// Recovery and live registration also verify the original child's readback.
func (p *RuntimeCPUConfig) matchesRunLimit(limit, parent RuntimeCPULimit) bool {
	if limit.PeriodUS != p.PeriodUS || limit.QuotaUS < p.QuotaUS {
		return false
	}
	if limit.QuotaUS == p.QuotaUS {
		return true
	}
	upper := p.scaledQuotaUS(parent, maxFirecrackerVCPUs)
	return limit.QuotaUS == upper || limit.QuotaUS < upper && limit.QuotaUS%p.QuotaUS == 0
}

func (n *NodeResources) validateRuntimeCPUCapacity() error {
	if err := n.validateRuntimeCPUCeiling(); err != nil {
		return err
	}
	reader, ok := n.reader.(interface {
		configureRuntimeCPUAccounting(*RuntimeCPURoot) error
	})
	if !ok {
		return errors.New("resource reader cannot account for the original runtimeCPU hierarchy")
	}
	return reader.configureRuntimeCPUAccounting(n.runtimeCPU.root)
}

func runtimeCPUEncodeReceipt(receipt RuntimeCPUReceipt) (string, error) {
	encoded, err := json.Marshal(receipt)
	return string(encoded), err
}

// prepareRuntimeCPUPolicy enrolls only a fresh/drained legacy pool, atomically
// replacing the policy table rather than leaving a legacy-readable mode alias.
// It never deletes an enabled schema on failure. Tests may exercise this SQL seam
// with receipts as data; only the constructor opens a real kernel root.
func (n *NodeResources) prepareRuntimeCPUPolicy(tx *sql.Tx) error {
	if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS " + resourceResidentDefinition); err != nil {
		return err
	}
	var residentSQL string
	if err := tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='resident'").Scan(&residentSQL); err != nil || !resourceTableMatches(residentSQL, resourceResidentDefinition) {
		return errors.New("runtimeCPU resident schema is unavailable or changed")
	}
	var statement string
	err := tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='policy'").Scan(&statement)
	if err == nil && resourceTableMatches(statement, runtimeCPUResourcePolicyDefinition) {
		return n.checkRuntimeCPUPolicy(tx, true)
	}
	fresh := errors.Is(err, sql.ErrNoRows)
	if !fresh && (err != nil || !resourceTableMatches(statement, resourcePolicyDefinition)) {
		return errors.New("runtimeCPU cannot enroll an unrecognized policy schema")
	}
	var residents, cpuTables int
	if err := tx.QueryRow("SELECT COUNT(*) FROM resident").Scan(&residents); err != nil {
		return err
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='runtime_cpu_run'").Scan(&cpuTables); err != nil {
		return err
	}
	retained, err := retainedNativeCustody(tx)
	if err != nil {
		return err
	}
	if residents != 0 || cpuTables != 0 || retained {
		return errors.New("runtimeCPU enrollment requires an explicitly drained legacy pool with no CPU custody")
	}
	mode := string(n.cfg.MemoryPolicy)
	var pool int64
	if !fresh {
		err = tx.QueryRow("SELECT mode,pool FROM policy WHERE id=1").Scan(&mode, &pool)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	root, err := runtimeCPUEncodeReceipt(n.runtimeCPU.receipt)
	if err != nil {
		return err
	}
	if !fresh {
		if _, err = tx.Exec("DROP TABLE policy"); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("CREATE TABLE " + runtimeCPUResourcePolicyDefinition + "; CREATE TABLE " + runtimeCPUResourceRunDefinition); err != nil {
		return err
	}
	p := n.cfg.RuntimeCPU
	if _, err = tx.Exec("INSERT INTO policy(id,version,memory_mode,pool,cpu_root_receipt,cpu_authority_receipt,cpu_quota_us,cpu_period_us,cpu_weight) VALUES(1,2,?,?,?,?,?,?,?)", mode, pool, root, n.runtimeCPU.authority, p.QuotaUS, p.PeriodUS, p.Weight); err != nil {
		return err
	}
	return nil
}

// An interrupted enrollment may already have a durable CPU/root/authority
// policy. Never replace it while completing the first memory assignment.
func (n *NodeResources) assignRuntimeCPUPool(tx *sql.Tx) error {
	if err := n.checkRuntimeCPUPolicy(tx, false); err != nil {
		return err
	}
	result, err := tx.Exec("UPDATE policy SET memory_mode=?,pool=? WHERE id=1 AND pool=0", string(n.cfg.MemoryPolicy), n.cfg.MemoryPoolBytes)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errors.New("runtimeCPU initial memory-pool assignment changed")
	}
	return nil
}

var errRuntimeCPUPolicyMismatch = errors.New("runtimeCPU policy, boot, root identity or parent limit differs; original custody retained")

const runtimeCPURebootKey = "runtime_cpu_reboot:"

func (n *NodeResources) pinRuntimeCPUAuthority() error {
	authority, err := n.runtimeCPUAuthorityReceipt()
	if err != nil {
		return err
	}
	// Bind the fast checks to the very same identities as the durable receipt.
	var ids struct{ DatabaseDevice, DatabaseInode, LockDevice, LockInode uint64 }
	if err = json.Unmarshal([]byte(authority), &ids); err != nil {
		return err
	}
	cpu := n.runtimeCPU
	cpu.authority = authority
	cpu.lockDev, cpu.lockIno = ids.LockDevice, ids.LockInode
	cpu.databaseDev, cpu.databaseIno = ids.DatabaseDevice, ids.DatabaseInode
	return nil
}

// Only exclusive reopen may repair a mismatch. Live custody and launch checks
// must compare the policy without adopting or overwriting a changed ledger.
func (n *NodeResources) verifyRuntimeCPUPolicy() error {
	err := n.checkRuntimeCPUPolicy(n.readHandle(), false)
	n.runtimeCPU.policyVerified.Store(err == nil)
	return err
}

func (n *NodeResources) verifyRuntimeCPUPolicyFast() error {
	cpu := n.runtimeCPU
	if !cpu.policyVerified.Load() {
		return n.verifyRuntimeCPUPolicy()
	}
	// The cache covers policy SQL, not filesystem identity. A retained lock
	// alone would miss replacement of the lock or database at its pathname.
	var lock, pathLock, database unix.Stat_t
	if n.lock == nil || unix.Fstat(int(n.lock.Fd()), &lock) != nil ||
		uint64(lock.Dev) != cpu.lockDev || lock.Ino != cpu.lockIno ||
		unix.Lstat(filepath.Join(n.cfg.StateDir, "authority.lock"), &pathLock) != nil ||
		pathLock.Dev != lock.Dev || pathLock.Ino != lock.Ino ||
		unix.Lstat(filepath.Join(n.cfg.StateDir, "resources.sqlite"), &database) != nil ||
		uint64(database.Dev) != cpu.databaseDev || database.Ino != cpu.databaseIno ||
		database.Mode&(unix.S_IFMT|0777) != unix.S_IFREG|0600 || database.Uid != uint32(os.Geteuid()) {
		cpu.policyVerified.Store(false)
		return errors.New("original runtimeCPU database or authority lock identity changed")
	}
	return nil
}

func (n *NodeResources) checkRuntimeCPUPolicy(db policyDB, allowDrainedChange bool) error {
	current, err := n.runtimeCPUAuthorityReceipt()
	if err != nil || current != n.runtimeCPU.authority {
		return errors.New("original runtimeCPU database or authority lock identity changed")
	}
	for _, table := range []struct{ name, definition string }{
		{"policy", runtimeCPUResourcePolicyDefinition}, {"runtime_cpu_run", runtimeCPUResourceRunDefinition},
		{"resident", resourceResidentDefinition},
	} {
		var statement string
		err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", table.name).Scan(&statement)
		if isRetryableLedgerError(err) {
			return err
		}
		if err != nil || !resourceTableMatches(statement, table.definition) {
			return errors.New("runtimeCPU policy or original run schema is unavailable or changed")
		}
	}
	var version int
	var root, authority string
	var quota, period, weight uint64
	err = db.QueryRow("SELECT version,cpu_root_receipt,cpu_authority_receipt,cpu_quota_us,cpu_period_us,cpu_weight FROM policy WHERE id=1").Scan(&version, &root, &authority, &quota, &period, &weight)
	if err != nil {
		return err
	}
	expected, err := runtimeCPUEncodeReceipt(n.runtimeCPU.receipt)
	if err != nil {
		return err
	}
	p := n.cfg.RuntimeCPU
	if version != 2 || authority != n.runtimeCPU.authority || n.runtimeCPU.receipt.RootPath != p.Root {
		return errRuntimeCPUPolicyMismatch
	}
	sameLimits := quota == p.QuotaUS && period == p.PeriodUS && weight == p.Weight
	if root == expected && sameLimits {
		return nil
	}
	if !allowDrainedChange {
		return errRuntimeCPUPolicyMismatch
	}
	sameParentLimit := true
	var previousRoot RuntimeCPUReceipt
	if root != expected {
		var original RuntimeCPUReceipt
		if err := json.Unmarshal([]byte(root), &original); err != nil {
			return errRuntimeCPUPolicyMismatch
		}
		canonical, err := runtimeCPUEncodeReceipt(original)
		if err != nil || canonical != root || !runtimeCPUCanonicalBootID(original.BootID) ||
			original.RootPath != p.Root || original.Root.Inode == 0 || original.Created || !runtimeCPUValidLimit(original.ParentLimit) {
			return errRuntimeCPUPolicyMismatch
		}
		// Only a reboot may change the root device and inode. Parent capacity
		// may change on the same boot, but the path and all other fields must match.
		current := n.runtimeCPU.receipt
		if original.BootID != current.BootID {
			previousRoot = original
			original.BootID, original.Root = current.BootID, current.Root
		}
		sameParentLimit = original.ParentLimit == current.ParentLimit
		original.ParentLimit = current.ParentLimit
		if original != current {
			return errRuntimeCPUPolicyMismatch
		}
	}
	if err := validateRuntimeCPUConfig(n.cfg); err != nil {
		return err
	}
	if err := n.validateRuntimeCPUCeiling(); err != nil {
		return err
	}
	if n.cfg.AllowCrashRebootRebind && previousRoot.BootID != "" && sameLimits && sameParentLimit {
		if err := n.authenticateRebootRuns(db, previousRoot); err != nil {
			return err
		}
		// Exclusive startup holds the original authority and an IMMEDIATE
		// policy transaction. Linux destroyed every old-boot group, but its
		// artifacts still require the full resident and disk charge until
		// the agent authenticates their removal.
		result, err := db.Exec(`UPDATE policy SET cpu_root_receipt=?
			WHERE id=1 AND version=2 AND cpu_root_receipt=? AND cpu_authority_receipt=?`,
			expected, root, authority)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return errRuntimeCPUPolicyMismatch
		}
		// Record the specific native custody that the reboot retired. If
		// the agent crashes again before ConfirmAbsent, it must still be
		// able to distinguish these SIDs from missing/corrupt run receipts.
		if _, err = db.Exec(`INSERT INTO metadata(key,value)
			SELECT ?||sid,owner FROM runtime_cpu_run`, runtimeCPURebootKey); err != nil {
			return err
		}
		_, err = db.Exec("DELETE FROM runtime_cpu_run")
		return err
	}
	// A zero pool is interrupted first enrollment, not a drained assignment.
	// Reboot recovery can still rebind its root, but neither set of limits may change.
	changed, err := updateDrainedPolicy(db, `UPDATE policy
		SET cpu_root_receipt=?,cpu_quota_us=?,cpu_period_us=?,cpu_weight=?
		WHERE id=1 AND version=2 AND cpu_root_receipt=? AND cpu_authority_receipt=?
		AND cpu_quota_us=? AND cpu_period_us=? AND cpu_weight=? AND (pool>0 OR ?)`, "runtime_cpu_run",
		expected, p.QuotaUS, p.PeriodUS, p.Weight, root, authority, quota, period, weight, sameLimits && sameParentLimit)
	if err != nil {
		return err
	}
	if !changed {
		return errRuntimeCPUPolicyMismatch
	}
	return nil
}

// The new boot proves death, not ownership. Validate every old receipt in
// the same IMMEDIATE transaction, before replacing the root or deleting any.
func (n *NodeResources) authenticateRebootRuns(db policyDB, root RuntimeCPUReceipt) error {
	var pool string
	if err := db.QueryRow("SELECT value FROM metadata WHERE key='pool_uuid'").Scan(&pool); err != nil {
		return err
	}
	if !poolUUID.MatchString(pool) {
		return errRuntimeCPUPolicyMismatch
	}
	rows, err := db.Query(`SELECT c.owner,c.operation,c.receipt,c.state,r.owner
		FROM runtime_cpu_run c LEFT JOIN resident r ON r.sid=c.sid`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var record runtimeCPUResourceRun
		var owner string
		if err := rows.Scan(&record.owner, &record.operation, &record.encoded, &record.state, &owner); err != nil {
			return err
		}
		if _, err := n.cfg.RuntimeCPU.decodeRun(record, owner, pool, root); err != nil {
			return err
		}
	}
	return rows.Err()
}

// The main database, not a WAL-only schema marker, must reject older readers
// before any group mkdir/launch. No checkpoint error permits legacy downgrade.
func (n *NodeResources) checkpointRuntimeCPUPolicy() error {
	var busy, log, done int
	if err := n.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &done); err != nil {
		return err
	}
	if busy != 0 || log != 0 || done != 0 {
		return errors.New("runtimeCPU policy checkpoint incomplete; enrollment retained without group effects")
	}
	file, err := os.Open(filepath.Join(n.cfg.StateDir, "resources.sqlite"))
	if err != nil {
		return err
	}
	err = errors.Join(file.Sync(), file.Close())
	if err != nil {
		return err
	}
	dir, err := os.Open(n.cfg.StateDir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (n *NodeResources) readRuntimeCPURun(sid string) (runtimeCPUResourceRun, error) {
	return n.readRuntimeCPURunContext(context.Background(), sid)
}

func (n *NodeResources) readRuntimeCPURunContext(ctx context.Context, sid string) (runtimeCPUResourceRun, error) {
	var record runtimeCPUResourceRun
	var residentOwner string
	err := n.readHandle().QueryRowContext(ctx, "SELECT c.owner,c.operation,c.receipt,c.state,r.owner,r.phase FROM runtime_cpu_run c JOIN resident r ON r.sid=c.sid WHERE c.sid=?", sid).
		Scan(&record.owner, &record.operation, &record.encoded, &record.state, &residentOwner, &record.residentPhase)
	if err != nil {
		return record, err
	}
	record, err = n.decodeRuntimeCPURun(record, residentOwner)
	if err != nil {
		// A successfully read but invalid receipt contradicts the pinned run.
		return record, nativeProofMismatch(err.Error())
	}
	return record, nil
}

func (n *NodeResources) decodeRuntimeCPURun(record runtimeCPUResourceRun, residentOwner string) (runtimeCPUResourceRun, error) {
	return n.cfg.RuntimeCPU.decodeRun(record, residentOwner, n.identity, n.runtimeCPU.receipt)
}

func (p *RuntimeCPUConfig) decodeRun(record runtimeCPUResourceRun, residentOwner, pool string, root RuntimeCPUReceipt) (runtimeCPUResourceRun, error) {
	decoder := json.NewDecoder(strings.NewReader(record.encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record.receipt); err != nil {
		return record, errors.New("original runtimeCPU receipt unreadable")
	}
	canonical, err := runtimeCPUEncodeReceipt(record.receipt)
	if err != nil || canonical != record.encoded {
		return record, errors.New("original runtimeCPU receipt encoding changed")
	}
	r := record.receipt
	token, tokenErr := hex.DecodeString(record.operation)
	if tokenErr != nil || len(token) != 16 || hex.EncodeToString(token) != record.operation || record.owner != residentOwner ||
		r.Spec.OperationID != record.operation || r.Spec.Name != "run-"+record.operation || r.Spec.PoolID != pool || r.Spec.Home != record.owner ||
		!filepath.IsAbs(record.owner) || filepath.Clean(record.owner) != record.owner || strings.ContainsRune(record.owner, 0) ||
		!p.matchesRunLimit(r.Spec.Limit, root.ParentLimit) || r.Spec.Weight != p.Weight || !runtimeCPUValidStartupWeight(r.Spec.Weight, r.Spec.StartupWeight) ||
		r.BootID != root.BootID || r.RootPath != root.RootPath || r.Root != root.Root || r.ParentLimit != root.ParentLimit {
		return record, errors.New("original runtimeCPU receipt does not match its exact pool, SID/home operation and root policy")
	}
	if !r.Created && (r.Configured || r.Retired || r.Child != (RuntimeCPUDirectoryIdentity{})) || r.Configured && (r.Retired || r.Child.Inode == 0) {
		return record, errors.New("original runtimeCPU receipt creation state is inconsistent")
	}
	switch record.state {
	case "intent":
		// The v0.9.1 CHECK permits only intent/configured/unknown/retired.
		// Creation intent has no child. Intent with an authenticated original
		// child is the write-ahead marker for retirement, never for launch.
		if r.Created && r.Child.Inode != 0 && !r.Retired {
			record.state = "retiring"
		} else if r.Created || r.Retired {
			return record, errors.New("original runtimeCPU intent state changed")
		}
	case "configured":
		if !r.Created || !r.Configured || r.Retired {
			return record, errors.New("original runtimeCPU configured state changed")
		}
	case "unknown":
		if r.Retired {
			return record, errors.New("original runtimeCPU unknown state changed")
		}
	case "retired":
		if !r.Created || !r.Retired || r.Configured || r.Child.Inode == 0 {
			return record, errors.New("original runtimeCPU retirement state changed")
		}
	default:
		return record, errors.New("original runtimeCPU operation state unknown")
	}
	return record, nil
}

// Retry startup if a proven retirement could not be recorded. For custody
// failures, keep the authority available for settlement, but don't let a
// healthy writer probe clear the fence for incomplete recovery.
func (n *NodeResources) recoverRuntimeCPUCustody() error {
	if err := n.recoverRuntimeCPURuns(); err != nil {
		if _, pending := errors.AsType[*runtimeCPURetirementPendingError](err); pending {
			return err
		}
		n.latchLedgerErrLocked(err)
		n.ledgerErrRecoverable = false
	}
	return nil
}

func (n *NodeResources) recoverRuntimeCPURuns() error {
	// Capture the original debits before decoding any receipt or attempting
	// any write. A failed receipt read must not turn a reservation into zero.
	rows, err := n.db.Query(`SELECT c.sid,COALESCE(r.bytes,0),COALESCE(r.charged,0),COALESCE(r.reason,'')
		FROM runtime_cpu_run c LEFT JOIN resident r ON r.sid=c.sid
		UNION ALL SELECT r.sid,r.bytes,r.charged,r.reason FROM resident r
		WHERE NOT EXISTS (SELECT 1 FROM runtime_cpu_run c WHERE c.sid=r.sid)
		AND NOT (r.phase='reserved' AND r.pid=0 AND r.start_ticks=0 AND r.uid=0)
		AND NOT (? AND EXISTS (SELECT 1 FROM metadata m WHERE m.key=?||r.sid AND m.value=r.owner))`,
		n.cfg.AllowCrashRebootRebind, runtimeCPURebootKey)
	if err != nil {
		return err
	}
	type recovery struct {
		sid, reason string
		residentCharge
	}
	var pending []recovery
	for rows.Next() {
		var r recovery
		if err = rows.Scan(&r.sid, &r.declared, &r.charged, &r.reason); err != nil {
			break
		}
		pending = append(pending, r)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	var structural, rootErr error
	if len(pending) != 0 {
		rootErr = n.verifyRuntimeCPUBoundary()
	}
	for _, r := range pending {
		sid := r.sid
		record, err := n.readRuntimeCPURun(sid)
		var milli int64
		if err == nil {
			milli = record.receipt.Spec.Limit.milli()
			if n.nativeCustodyFencedLocked(sid) {
				n.fenceCPULocked(sid, milli)
			}
			err = rootErr
		}
		if err == nil && record.receipt.Retired {
			continue
		}
		if err == nil {
			err = n.recoverRuntimeCPURun(sid, record, r.reason, r.residentCharge)
		}
		if err == nil {
			continue
		}
		if _, pending := errors.AsType[*runtimeCPURetirementPendingError](err); pending {
			return err
		}
		n.fenceCustodyLocked(sid, r.declared, r.charged)
		n.fenceCPULocked(sid, milli)
		if !IsIndeterminateCustody(err) {
			structural = errors.Join(structural, err)
			n.latchLedgerErrLocked(err)
			n.ledgerErrRecoverable = false
		}
		_ = n.settleCustodyPromotion(sid, runtimeCPUCustodyUnknownReason)
	}
	return structural
}

func (n *NodeResources) recoverRuntimeCPURun(sid string, record runtimeCPUResourceRun, reason string, charge residentCharge) error {
	r := record.receipt
	if record.state == "intent" {
		// Never discover or recreate an unauthenticated mkdir. Even an empty
		// intent is a fence until explicit dead-only removal.
		if n.runtimeCPU.runs[sid] != nil {
			return errRuntimeCPUDeleteReceiptChanged
		}
		if err := n.runtimeCPU.root.proveIntentAbsent(r); err != nil {
			return err
		}
		return errIndeterminateCustody
	}
	allowBoost := record.state == "configured" && (record.residentPhase == "native-starting" ||
		record.residentPhase == "unknown" && reason == startupCleanupPendingReason)
	run, err := n.runtimeCPU.root.recoverRun(r, allowBoost)
	if record.state == "retiring" && errors.Is(err, errRuntimeCPUChildMissing) {
		// Only ENOENT opening this exact child proves the interrupted unlink.
		r.Retired, r.Configured = true, false
		err = n.persistRuntimeCPUReceipt(context.Background(), sid, record.operation, record.encoded, r, "retired")
		if isRetryableLedgerError(err) {
			return &runtimeCPURetirementPendingError{cause: fmt.Errorf("record recovered runtime CPU retirement for %s: %w", sid, err)}
		}
		return err
	}
	if run == nil {
		return err
	}
	n.runtimeCPU.runs[sid] = run
	if err == nil && run.IsStartupBoosted() {
		err = run.SettleSteadyWeight()
	}
	if err != nil || record.state == "unknown" || !r.Configured {
		run.drain()
		if failure := run.verifyRetirementCustody(); failure != nil {
			return failure
		}
		return errIndeterminateCustody
	}
	if n.nativeCustodyFencedLocked(sid) {
		run.drain()
	}
	if charge.charged < charge.declared {
		if allowBoost {
			if err := n.recoverRuntimeCPUStartupCharge(sid, record.residentPhase, reason, charge); err != nil {
				if isRetryableLedgerError(err) {
					n.latchLedgerErrLocked(err)
					return errIndeterminateCustody
				}
				return err
			}
		} else if n.nativeCustodyFencedLocked(sid) {
			return errIndeterminateCustody
		}
	}
	return nil
}

// A registered birth and a steady weight do not prove Finish committed.
// Preserve the startup phase and original custody reason for native recovery.
func (n *NodeResources) recoverRuntimeCPUStartupCharge(sid, phase, reason string, r residentCharge) error {
	result, err := n.db.Exec(`UPDATE resident SET charged=bytes
		WHERE sid=? AND phase=? AND reason=? AND bytes=? AND charged=?`,
		sid, phase, reason, r.declared, r.charged)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("runtimeCPU interrupted startup reservation changed")
	}
	// loadCustodyFences already covered the difference for unverified births.
	if n.indeterminateCustody[sid] == 0 {
		n.committed += r.declared - r.charged
	}
	return nil
}

func requireResidentUpdate(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed != 1 {
		return sql.ErrNoRows
	}
	return err
}

func (n *NodeResources) promoteResidentCharge(sid, reason string) (int64, int64, error) {
	var charged, maximum int64
	var writesComplete bool
	err := n.batcher.Do(context.Background(), n.db, func(tx *sql.Tx) error {
		if err := tx.QueryRow("SELECT charged,bytes FROM resident WHERE sid=?", sid).Scan(&charged, &maximum); err != nil {
			return err
		}
		err := requireResidentUpdate(tx.Exec(`UPDATE resident SET phase='unknown',charged=bytes,
			reason=CASE WHEN reason IN (?,?) THEN reason ELSE ? END WHERE sid=?`,
			startupCustodyUnknownReason, runtimeCPUCustodyUnknownReason, reason, sid))
		if err == nil && n.cfg.Disk != nil {
			err = requireResidentUpdate(tx.Exec(`UPDATE disk_resident SET phase='unknown',
				reason=CASE WHEN reason IN (?,?) THEN reason ELSE ? END WHERE sid=?`,
				startupCustodyUnknownReason, runtimeCPUCustodyUnknownReason, reason, sid))
		}
		if err != nil {
			return err
		}
		writesComplete = true
		return nil
	})
	if err != nil {
		return 0, 0, ledgerCommitOutcome(err, writesComplete)
	}
	return maximum, maximum - charged, nil
}

// The caller holds the claim or removal guard for this SID, so an eventual
// promotion cannot race with refunding the same reservation.
func (n *NodeResources) settleRuntimeCPURetirementCharge(sid, reason string) error {
	_, delta, err := n.promoteResidentCharge(sid, reason)
	n.mu.Lock()
	if n.indeterminateCustody[sid] == 0 {
		n.committed += delta
	}
	if isRetryableLedgerError(err) {
		if n.runtimeCPU.pendingRetirementCharges == nil {
			n.runtimeCPU.pendingRetirementCharges = make(map[string]string)
		}
		n.runtimeCPU.pendingRetirementCharges[sid] = reason
	} else {
		delete(n.runtimeCPU.pendingRetirementCharges, sid)
	}
	n.latchLedgerErrLocked(err)
	n.publishCapacityLocked()
	n.mu.Unlock()
	return err
}

func (n *NodeResources) runtimeCPURetirementPending(sid string, cause error) error {
	reason := runtimeCPURetirementPendingReason
	if errors.Is(cause, errRuntimeCPURetireBusy) {
		reason = "runtime-cpu-retire-busy"
	} else {
		n.mu.Lock()
		n.latchLedgerErrLocked(cause)
		n.publishCapacityLocked()
		n.mu.Unlock()
	}
	if err := n.settleRuntimeCPURetirementCharge(sid, reason); err != nil {
		// Preserve the original storage/contention cause when both operations
		// are transient. A structural promotion failure takes precedence.
		if !isRetryableLedgerError(err) || reason == "runtime-cpu-retire-busy" {
			cause = err
		}
	}
	return &runtimeCPURetirementPendingError{cause: cause}
}

func (c *StartupClaim) unknownRuntimeCPU(cause error) error {
	n := c.node
	n.mu.Lock()
	c.runtimeCPUUnknown = true
	n.mu.Unlock()
	// A failed receipt read is not evidence of a changed receipt. Verify
	// the original boundary before reopening, even if the debit commits.
	if n.runtimeCPU != nil && (isSQLiteContentionError(cause) || isSQLiteFullResult(cause)) {
		n.recordFenceCheck(c.sid, cause)
		err := n.promoteUnknownCustody(n.readHandle(), c.sid, nil)
		return &runtimeCPUCustodyUnknownError{cause: errors.Join(cause, err)}
	}
	return n.runtimeCPUUnknown(c.sid, cause)
}

func (c *StartupClaim) beginRuntimeCPUNative() error {
	n := c.node
	if err := n.verifyRuntimeCPUPolicy(); err != nil {
		if c.newReservation {
			// This claim has neither a native intent nor a group operation;
			// BeginNative fences admission but allows its no-effect Finish.
			return err
		}
		if isRetryableLedgerError(err) {
			n.mu.Lock()
			run := n.runtimeCPU.runs[c.sid]
			n.mu.Unlock()
			return n.runtimeCPURetirementReadFailed(c.sid, run, err)
		}
		return c.unknownRuntimeCPU(err)
	}
	// acceptedRunState was checked by BeginNative before this call. Retirement
	// joins that native absence proof to the exact previous original group.
	if err := n.retireRuntimeCPURun(c.sid); err != nil {
		if _, unknown := errors.AsType[*runtimeCPUCustodyUnknownError](err); unknown {
			n.mu.Lock()
			c.runtimeCPUUnknown = true
			n.mu.Unlock()
		}
		return err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	operation := hex.EncodeToString(random[:])
	var owner string
	if err := n.readHandle().QueryRow("SELECT owner FROM resident WHERE sid=?", c.sid).Scan(&owner); err != nil {
		if isRetryableLedgerError(err) {
			return err
		}
		return c.unknownRuntimeCPU(err)
	}
	p := n.cfg.RuntimeCPU
	receipt := n.runtimeCPU.receipt
	quota := p.runQuota(receipt.ParentLimit, c.vcpus)
	startupWeight := p.StartupWeight
	if c.native.State == nativeFilling {
		startupWeight = 0
	}
	receipt.Spec = RuntimeCPURunSpec{Name: "run-" + operation, PoolID: n.identity, Home: owner, OperationID: operation, Limit: RuntimeCPULimit{QuotaUS: quota, PeriodUS: p.PeriodUS}, Weight: p.Weight, StartupWeight: startupWeight}
	encoded, err := runtimeCPUEncodeReceipt(receipt)
	if err != nil {
		return err
	}
	// No mkdir occurs until this exact intent and the native identity reset
	// commit together. A known rollback leaves Finish free to settle the claim.
	err = n.persistRuntimeCPUIntent(c.writeContext(), c.sid, owner, operation, encoded)
	if err != nil {
		if isRetryableLedgerError(err) {
			return err
		}
		return c.unknownRuntimeCPU(err)
	}
	n.mu.Lock()
	c.nativeIntent = true
	c.runtimeCPUOperation = operation
	c.runtimeCPUMilli = receipt.Spec.Limit.milli()
	n.mu.Unlock()
	run, createErr := n.runtimeCPU.root.createRun(receipt.Spec, c.trace)
	return c.completeRuntimeCPUCreation(run, createErr, operation, encoded)
}

// The original handle remains in custody even if applying I/O limits fails.
func (c *StartupClaim) completeRuntimeCPUCreation(run *RuntimeCPURun, createErr error, operation, encoded string) error {
	n := c.node
	var receipt RuntimeCPUReceipt
	var err error
	if run != nil {
		receipt = run.Receipt()
		n.mu.Lock()
		n.runtimeCPU.runs[c.sid] = run
		c.runtimeCPUMilli = receipt.Spec.Limit.milli()
		n.mu.Unlock()
		if createErr == nil && n.cfg.DiskIO != nil {
			var dev DeviceID
			dev, createErr = n.resolveDevice(receipt.Spec.Home)
			if createErr == nil {
				createErr = run.ApplyDiskIO(dev, *n.cfg.DiskIO)
			}
		}
		state := "unknown"
		if createErr == nil && receipt.Configured {
			state = "configured"
		}
		err = n.persistRuntimeCPUReceipt(c.writeContext(), c.sid, operation, encoded, receipt, state)
	}
	if err != nil {
		// A captured handle without its durable receipt is structural
		// even if the failed SQLite statement itself was retryable.
		return errors.Join(createErr, c.unknownRuntimeCPU(errors.Join(errRuntimeCPUDeleteReceiptChanged, err)))
	}
	if createErr == nil && !receipt.Configured {
		createErr = errors.New("original runtimeCPU group was not configured")
	}
	if createErr != nil {
		return c.loseRuntimeCPUCustody(createErr)
	}
	return nil
}

func (n *NodeResources) persistRuntimeCPUIntent(ctx context.Context, sid, owner, operation, encoded string) error {
	var guest int64
	if n.cfg.Disk != nil {
		n.mu.Lock()
		if c := n.claims[sid]; c != nil {
			guest = c.pendingGuestInodes
		}
		n.mu.Unlock()
	}
	var writesComplete bool
	err := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM runtime_cpu_run WHERE sid=? AND state='retired'", sid); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM metadata WHERE key=?", runtimeCPURebootKey+sid); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO runtime_cpu_run(sid,owner,operation,receipt,state) VALUES(?,?,?,?,'intent')", sid, owner, operation, encoded); err != nil {
			return err
		}
		result, err := tx.Exec("UPDATE resident SET phase='native-starting',reason=?,pid=0,start_ticks=0,uid=0,exe_dev=0,exe_ino=0 WHERE sid=? AND owner=?", startupCustodyPendingReason, sid, owner)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			return errors.New("original runtimeCPU resident reservation changed before intent")
		}
		if n.cfg.Disk != nil {
			if err = requireResidentUpdate(tx.Exec("UPDATE disk_resident SET phase='native-starting',reason=?,guest_inodes=COALESCE(NULLIF(?,0),guest_inodes) WHERE sid=? AND owner=?", startupCustodyPendingReason, guest, sid, owner)); err != nil {
				return err
			}
		}
		writesComplete = true
		return nil
	})
	if writesComplete && IsStorageFullError(err) && !isSQLiteFullResult(err) {
		// This guarded operation has not attempted mkdir. A read that
		// rules out our intent also rules out the accompanying identity reset.
		var present bool
		if probeErr := n.readHandle().QueryRow(`SELECT EXISTS(
			SELECT 1 FROM runtime_cpu_run WHERE sid=? AND operation=?)`, sid, operation).Scan(&present); probeErr == nil && !present {
			return err
		}
	}
	return ledgerCommitOutcome(err, writesComplete)
}

func (n *NodeResources) persistRuntimeCPUReceipt(ctx context.Context, sid, operation, previous string, receipt RuntimeCPUReceipt, state string) error {
	encoded, err := runtimeCPUEncodeReceipt(receipt)
	if err != nil {
		return err
	}
	var written bool
	err = n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE runtime_cpu_run SET receipt=?,state=?
			WHERE sid=? AND owner=? AND operation=? AND receipt=? AND state='intent'`,
			encoded, state, sid, receipt.Spec.Home, operation, previous)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			return errRuntimeCPUDeleteReceiptChanged
		}
		written = true
		return nil
	})
	return ledgerCommitOutcome(err, written)
}

// startNativeCommand is the sole original-claim launch hook. It synchronously
// starts exactly once, never waits and never retries/falls back after any error.
func (c *StartupClaim) startNativeCommand(cmd *exec.Cmd) error {
	if cmd == nil {
		return errors.New("native command requires one active original startup intent")
	}
	_, err := c.launchNative(cmd)
	return err
}

// nativePlacement consumes the same single start attempt as startNativeCommand.
// Register then proves membership for the process started by the launcher.
func (c *StartupClaim) nativePlacement() (RuntimeCPUPlacement, error) {
	return c.launchNative(nil)
}

func (c *StartupClaim) launchNative(cmd *exec.Cmd) (RuntimeCPUPlacement, error) {
	var placement RuntimeCPUPlacement
	if err := c.lockOperation(); err != nil {
		return placement, err
	}
	defer c.endOperation()
	n := c.node
	if c.finished || !c.nativeIntent || c.startAttempted {
		n.mu.Unlock()
		return placement, errors.New("native launch requires one active original startup intent")
	}
	c.startAttempted = true
	if n.runtimeCPU == nil {
		n.mu.Unlock()
		if c.standbyNetworkOnly {
			if err := c.commitStandbySpawnIntent(); err != nil {
				return placement, err
			}
		}
		if cmd != nil {
			return placement, cmd.Start()
		}
		return placement, nil
	}
	run := n.runtimeCPU.runs[c.sid]
	n.mu.Unlock()
	record, err := n.readRuntimeCPURun(c.sid)
	if err == nil && (c.runtimeCPUUnknown || record.operation != c.runtimeCPUOperation || record.state != "configured" || run == nil || run.Receipt() != record.receipt) {
		err = errors.New("native Start requires the persisted Configured original runtimeCPU receipt")
	}
	if err == nil {
		err = n.verifyRuntimeCPUPolicy()
	}
	if err != nil {
		return RuntimeCPUPlacement{}, c.unknownRuntimeCPU(err)
	}
	if cmd == nil {
		placement, err = run.Placement()
	} else {
		err = run.Start(cmd)
	}
	if err != nil {
		return RuntimeCPUPlacement{}, c.loseRuntimeCPUCustody(err)
	}
	return placement, nil
}

func (c *StartupClaim) validateRuntimeCPURegistration(id RunIdentity, executable string, run *RuntimeCPURun) (executableIdentity, error) {
	n := c.node
	var proof executableIdentity
	record, err := n.readRuntimeCPURun(c.sid)
	if err == nil && (!c.startAttempted || c.runtimeCPUUnknown || record.operation != c.runtimeCPUOperation || record.state != "configured" || run == nil || run.Receipt() != record.receipt) {
		err = errors.New("native registration requires the original started runtimeCPU group")
	}
	if err != nil {
		return proof, c.unknownRuntimeCPU(err)
	}
	validator, ok := n.reader.(interface {
		validateRuntimeCPU(RunIdentity, string, *RuntimeCPURun) (executableIdentity, error)
	})
	if !ok {
		return proof, c.unknownRuntimeCPU(errors.New("resource reader cannot prove original runtimeCPU child membership"))
	}
	return validator.validateRuntimeCPU(id, executable, run)
}

// Called only at existing native-absence cutpoints, or for a reservation that
// never entered native/group intent. An absent path is not original retirement.
func (n *NodeResources) prepareRetireRuntimeCPURunForDelete(ctx context.Context, sid, owner string) (*retiredRuntimeCPURun, bool, error) {
	var actual, phase string
	var previous RunIdentity
	var rebootRetired bool
	var record runtimeCPUResourceRun
	var charge residentCharge
	var operation sql.NullString
	err := n.readHandle().QueryRowContext(ctx, `SELECT r.owner,r.phase,r.pid,r.start_ticks,r.uid,r.bytes,r.charged,
		CASE WHEN c.sid IS NULL AND ? THEN EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=r.owner) ELSE 0 END,
		COALESCE(c.owner,''),c.operation,COALESCE(c.receipt,''),COALESCE(c.state,'')
		FROM resident r LEFT JOIN runtime_cpu_run c ON c.sid=r.sid WHERE r.sid=?`,
		n.cfg.AllowCrashRebootRebind, runtimeCPURebootKey+sid, sid).
		Scan(&actual, &phase, &previous.PID, &previous.StartTicks, &previous.UID, &charge.declared, &charge.charged,
			&rebootRetired, &record.owner, &operation, &record.encoded, &record.state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// Do not promote on a read failure before an explicit owner has
		// been authenticated. The original handle and promise stay put.
		return nil, false, err
	}
	if err == nil && owner != "" && actual != owner {
		return nil, false, errResidentOwner
	}
	n.mu.Lock()
	run := n.runtimeCPU.runs[sid]
	if err == nil && n.removingLocked(sid) {
		n.removing[sid].residentCharge = charge
	}
	n.mu.Unlock()
	if !operation.Valid {
		if run != nil {
			return nil, false, n.runtimeCPUUnknown(sid, errors.New("retained runtimeCPU custody has no original durable operation"))
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, n.verifyNoRuntimeCPUOrphan(ctx, sid)
		}
		if phase == "reserved" && previous == (RunIdentity{}) {
			return nil, true, nil
		}
		if !rebootRetired {
			return nil, false, n.runtimeCPUUnknown(sid, errors.New("native runtimeCPU intent has no original durable operation"))
		}
		if err := n.verifyRuntimeCPUPolicyFast(); err != nil {
			return nil, false, n.runtimeCPURetirementReadFailed(sid, nil, err)
		}
		return nil, true, nil
	}

	record.operation = operation.String
	record, err = n.decodeRuntimeCPURun(record, actual)
	if err != nil {
		return nil, false, n.runtimeCPUUnknown(sid, err)
	}
	if err = n.verifyRuntimeCPUPolicyFast(); err != nil {
		return nil, false, n.runtimeCPURetirementReadFailed(sid, run, err)
	}
	if record.state == "intent" {
		if run != nil {
			return nil, false, n.runtimeCPUUnknown(sid, errRuntimeCPUDeleteReceiptChanged)
		}
		if err = n.verifyRuntimeCPUBoundary(); err != nil {
			return nil, false, n.runtimeCPURetirementReadFailed(sid, nil, err)
		}
		if err = n.runtimeCPU.root.proveIntentAbsent(record.receipt); err != nil {
			if IsIndeterminateCustody(err) {
				n.mu.Lock()
				n.fenceCPULocked(sid, record.receipt.Spec.Limit.milli())
				n.mu.Unlock()
				return nil, false, errors.Join(err, n.promoteUnknownCustody(n.readHandle(), sid, nil))
			}
			return nil, false, n.runtimeCPUUnknown(sid, err)
		}
	} else if !record.receipt.Retired {
		run, err = n.retireOriginalRuntimeCPURun(sid, record, run)
		if err != nil {
			return nil, false, err
		}
	} else if run != nil && run.Receipt() != record.receipt {
		return nil, false, n.runtimeCPUUnknown(sid, errors.New("in-memory original runtimeCPU custody differs from its durable retirement receipt"))
	}
	return &retiredRuntimeCPURun{run: run, operation: record.operation, encoded: record.encoded}, true, nil
}

func (n *NodeResources) runtimeCPURetirementReadFailed(sid string, run *RuntimeCPURun, err error) error {
	if !isSQLiteContentionError(err) && !isSQLiteFullResult(err) {
		return n.runtimeCPUUnknown(sid, err)
	}
	if run != nil {
		return n.runtimeCPURetirementPending(sid, err)
	}
	return err
}

// The begin-native path must record durable retirement before replacing a run
// intent. Unlike removal, it keeps the original resident reservation.
func (n *NodeResources) retireRuntimeCPURun(sid string) error {
	if n.runtimeCPU == nil {
		return nil
	}
	n.mu.Lock()
	run := n.runtimeCPU.runs[sid]
	n.mu.Unlock()
	record, err := n.readRuntimeCPURun(sid)
	if errors.Is(err, sql.ErrNoRows) {
		if run != nil {
			return n.runtimeCPUUnknown(sid, errors.New("retained runtimeCPU custody has no original durable operation"))
		}
		var phase string
		var previous RunIdentity
		var rebootRetired bool
		err = n.readHandle().QueryRow(`SELECT phase,pid,start_ticks,uid,
			EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=resident.owner)
			FROM resident WHERE sid=?`, runtimeCPURebootKey+sid, sid).
			Scan(&phase, &previous.PID, &previous.StartTicks, &previous.UID, &rebootRetired)
		if errors.Is(err, sql.ErrNoRows) || err == nil && phase == "reserved" && previous == (RunIdentity{}) {
			return nil
		}
		if err == nil {
			if rebootRetired && n.cfg.AllowCrashRebootRebind {
				err = n.verifyRuntimeCPUPolicy()
				if err == nil {
					return nil
				}
			} else {
				err = errors.New("native runtimeCPU intent has no original durable operation")
			}
		}
	}
	if err != nil {
		return n.runtimeCPURetirementReadFailed(sid, run, err)
	}
	if err := n.verifyRuntimeCPUPolicy(); err != nil {
		return n.runtimeCPURetirementReadFailed(sid, run, err)
	}
	if record.state == "intent" {
		// Even ENOENT does not authorize a second launch. Only explicit
		// absence settlement can consume an interrupted creation intent.
		return n.loseRuntimeCPUCustody(sid, errIndeterminateCustody)
	}
	if record.receipt.Retired {
		if run == nil {
			return nil
		}
		if run.Receipt() != record.receipt {
			return n.runtimeCPUUnknown(sid, errors.New("in-memory original runtimeCPU custody differs from its durable retirement receipt"))
		}
	} else {
		run, err = n.retireOriginalRuntimeCPURun(sid, record, run)
		if err != nil {
			return err
		}
		retired := record.receipt
		retired.Retired, retired.Configured = true, false
		if err = n.persistRuntimeCPUReceipt(context.Background(), sid, record.operation, record.encoded, retired, "retired"); err != nil {
			// Whether the write rolled back or left the exact retired
			// receipt, the same retained handle can prove it on retry.
			return n.runtimeCPURetirementReadFailed(sid, run, err)
		}
	}
	if run != nil {
		n.mu.Lock()
		delete(n.runtimeCPU.runs, sid)
		n.mu.Unlock()
		if err := run.Close(); err != nil {
			slog.Warn("close retired runtime CPU custody", "error", err)
		}
	}
	return nil
}

func (n *NodeResources) retireOriginalRuntimeCPURun(sid string, record runtimeCPUResourceRun, run *RuntimeCPURun) (*RuntimeCPURun, error) {
	if !record.receipt.Created || record.receipt.Child.Inode == 0 {
		return nil, n.runtimeCPUUnknown(sid, errors.New("original runtimeCPU mkdir/identity remains unknown; path absence cannot retire it"))
	}
	if !record.matchesHandle(run) {
		return nil, n.runtimeCPUUnknown(sid, errRuntimeCPUDeleteReceiptChanged)
	}
	if err := n.runtimeCPU.root.verifyRoot(); err != nil {
		return nil, n.runtimeCPUUnknown(sid, err)
	}
	if run == nil || record.state == "retiring" {
		original, err := n.runtimeCPU.root.openOriginalForRetirement(record.receipt)
		if record.state == "retiring" && errors.Is(err, errRuntimeCPUChildMissing) {
			if err := run.verifyRetirementUnlinked(); err != nil {
				return nil, n.runtimeCPUUnknown(sid, err)
			}
			return run, nil
		}
		if err != nil {
			return nil, n.runtimeCPUUnknown(sid, err)
		}
		if run == nil {
			run = original
			n.mu.Lock()
			n.runtimeCPU.runs[sid] = run
			n.mu.Unlock()
		} else {
			original.Close()
		}
	}
	// Never turn a missing, substituted or unbounded group into evidence
	// of our own unlink. A retry keeps the original intent and receipt.
	if err := run.verifyRetirementCustody(); err != nil {
		return nil, n.runtimeCPUUnknown(sid, err)
	}
	if record.state != "retiring" {
		var written bool
		err := n.batcher.Do(context.Background(), n.db, func(tx *sql.Tx) error {
			result, err := tx.Exec(`UPDATE runtime_cpu_run SET state='intent'
				WHERE sid=? AND owner=? AND operation=? AND receipt=? AND state=?`,
				sid, record.owner, record.operation, record.encoded, record.state)
			if err != nil {
				return err
			}
			if changed, err := result.RowsAffected(); err != nil || changed != 1 {
				return errRuntimeCPUDeleteReceiptChanged
			}
			written = true
			return nil
		})
		if err != nil {
			return nil, n.runtimeCPURetirementReadFailed(sid, run, ledgerCommitOutcome(err, written))
		}
	}
	if err := run.Retire(); err != nil {
		if errors.Is(err, errRuntimeCPURetireBusy) || isRetryableLedgerError(err) {
			if custodyErr := run.verifyRetirementCustody(); custodyErr != nil {
				// A retryable errno must not hide loss of the original.
				return nil, n.runtimeCPUUnknown(sid, errors.Join(custodyErr, err))
			}
			return nil, n.runtimeCPURetirementPending(sid, err)
		}
		return nil, n.runtimeCPUUnknown(sid, err)
	}
	return run, nil
}

func (n *NodeResources) closeRuntimeCPU() error {
	if n.runtimeCPU == nil {
		return nil
	}
	var err error
	for _, run := range n.runtimeCPU.runs {
		err = errors.Join(err, run.Close())
	}
	if n.runtimeCPU.root != nil {
		err = errors.Join(err, n.runtimeCPU.root.Close())
	}
	return err
}
