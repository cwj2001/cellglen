package worker

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// RuntimeCPUConfig is an explicit per-run ceiling under a preexisting exclusively
// delegated cgroup-v2 domain. No quota, period, weight or controller is defaulted.
// Enrollment is permanent: changing these fields or the original root receipt
// requires a different drained authority, not reinterpretation of existing runs.
type RuntimeCPUConfig struct {
	Root     string `json:"root"`
	QuotaUS  uint64 `json:"quotaUS"`
	PeriodUS uint64 `json:"periodUS"`
	Weight   uint64 `json:"weight"`
}

const (
	runtimeCPUResourcePolicyDefinition = "policy (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=2), memory_mode TEXT NOT NULL, pool INTEGER NOT NULL, cpu_root_receipt TEXT NOT NULL, cpu_authority_receipt TEXT NOT NULL, cpu_quota_us INTEGER NOT NULL, cpu_period_us INTEGER NOT NULL, cpu_weight INTEGER NOT NULL)"
	runtimeCPUResourceRunDefinition    = "runtime_cpu_run (sid TEXT PRIMARY KEY REFERENCES resident(sid) ON DELETE CASCADE, owner TEXT NOT NULL, operation TEXT NOT NULL UNIQUE, receipt TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('intent','configured','unknown','retired')))"
)

// All fields and handles are protected by NodeResources.mu. Calls acquire run.mu
// only inside that lock; none waits for a process or calls back into the authority.
type runtimeCPUResources struct {
	root      *RuntimeCPURoot
	receipt   RuntimeCPUReceipt
	authority string // immutable original stateDir/database/authority.lock identity
	runs      map[string]*RuntimeCPURun
}

type runtimeCPUResourceRun struct {
	owner, operation, encoded, state string
	receipt                          RuntimeCPUReceipt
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
	if p.QuotaUS < 1000 || p.QuotaUS > math.MaxInt64 || p.PeriodUS < 1000 || p.PeriodUS > 1000000 || p.Weight < 1 || p.Weight > 10000 {
		return errors.New("runtimeCPU requires explicit finite quotaUS, periodUS and weight within kernel bounds")
	}
	return nil
}

func (n *NodeResources) validateRuntimeCPUCapacity() error {
	p, parent := n.cfg.RuntimeCPU, n.runtimeCPU.receipt.ParentLimit
	lh, ll := bits.Mul64(p.QuotaUS, parent.PeriodUS)
	rh, rl := bits.Mul64(parent.QuotaUS, p.PeriodUS)
	if parent.QuotaUS == 0 || parent.PeriodUS == 0 || lh > rh || lh == rh && ll > rl {
		return errors.New("runtimeCPU ceiling exceeds original delegated parent capacity")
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
func (n *NodeResources) prepareRuntimeCPUPolicy() error {
	if _, err := n.db.Exec("CREATE TABLE IF NOT EXISTS " + resourceResidentDefinition); err != nil {
		return err
	}
	var residentSQL string
	if err := n.db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='resident'").Scan(&residentSQL); err != nil || !resourceTableMatches(residentSQL, resourceResidentDefinition) {
		return errors.New("runtimeCPU resident schema is unavailable or changed")
	}
	var statement string
	err := n.db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='policy'").Scan(&statement)
	if err == nil && resourceTableMatches(statement, runtimeCPUResourcePolicyDefinition) {
		return n.validateRuntimeCPUPolicy()
	}
	fresh := errors.Is(err, sql.ErrNoRows)
	if !fresh && (err != nil || !resourceTableMatches(statement, resourcePolicyDefinition)) {
		return errors.New("runtimeCPU cannot enroll an unrecognized policy schema")
	}
	var residents, cpuTables int
	if err := n.db.QueryRow("SELECT COUNT(*) FROM resident").Scan(&residents); err != nil {
		return err
	}
	if err := n.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='runtime_cpu_run'").Scan(&cpuTables); err != nil {
		return err
	}
	if residents != 0 || cpuTables != 0 {
		return errors.New("runtimeCPU enrollment requires an explicitly drained legacy pool with no CPU custody")
	}
	mode := string(n.cfg.MemoryPolicy)
	var pool int64
	if !fresh {
		err = n.db.QueryRow("SELECT mode,pool FROM policy WHERE id=1").Scan(&mode, &pool)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	root, err := runtimeCPUEncodeReceipt(n.runtimeCPU.receipt)
	if err != nil {
		return err
	}
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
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
	return tx.Commit()
}

// The CPU/root/authority policy is already durable, even if the initial memory
// observation failed. Never replace it while completing the first assignment.
func (n *NodeResources) assignRuntimeCPUPool(pool int64) error {
	if err := n.validateRuntimeCPUPolicy(); err != nil {
		return err
	}
	result, err := n.db.Exec("UPDATE policy SET memory_mode=?,pool=? WHERE id=1 AND pool=0", string(n.cfg.MemoryPolicy), pool)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errors.New("runtimeCPU initial memory-pool assignment changed")
	}
	return nil
}

func (n *NodeResources) validateRuntimeCPUPolicy() error {
	current, err := n.runtimeCPUAuthorityReceipt()
	if err != nil || current != n.runtimeCPU.authority {
		return errors.New("original runtimeCPU database or authority lock identity changed")
	}
	for _, table := range []struct{ name, definition string }{{"policy", runtimeCPUResourcePolicyDefinition}, {"runtime_cpu_run", runtimeCPUResourceRunDefinition}} {
		var statement string
		if err := n.db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", table.name).Scan(&statement); err != nil || !resourceTableMatches(statement, table.definition) {
			return errors.New("runtimeCPU policy or original run schema is unavailable or changed")
		}
	}
	var version int
	var root, authority string
	var quota, period, weight uint64
	err = n.db.QueryRow("SELECT version,cpu_root_receipt,cpu_authority_receipt,cpu_quota_us,cpu_period_us,cpu_weight FROM policy WHERE id=1").Scan(&version, &root, &authority, &quota, &period, &weight)
	if err != nil {
		return err
	}
	expected, err := runtimeCPUEncodeReceipt(n.runtimeCPU.receipt)
	if err != nil {
		return err
	}
	p := n.cfg.RuntimeCPU
	if version != 2 || root != expected || authority != n.runtimeCPU.authority || n.runtimeCPU.receipt.RootPath != p.Root || quota != p.QuotaUS || period != p.PeriodUS || weight != p.Weight {
		return errors.New("runtimeCPU immutable policy, boot, root identity or parent limit differs; original custody retained")
	}
	return nil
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
	var record runtimeCPUResourceRun
	var residentOwner string
	err := n.db.QueryRow("SELECT c.owner,c.operation,c.receipt,c.state,r.owner FROM runtime_cpu_run c JOIN resident r ON r.sid=c.sid WHERE c.sid=?", sid).Scan(&record.owner, &record.operation, &record.encoded, &record.state, &residentOwner)
	if err != nil {
		return record, err
	}
	decoder := json.NewDecoder(strings.NewReader(record.encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record.receipt); err != nil {
		return record, errors.New("original runtimeCPU receipt unreadable")
	}
	canonical, err := runtimeCPUEncodeReceipt(record.receipt)
	if err != nil || canonical != record.encoded {
		return record, errors.New("original runtimeCPU receipt encoding changed")
	}
	r, root, p := record.receipt, n.runtimeCPU.receipt, n.cfg.RuntimeCPU
	token, tokenErr := hex.DecodeString(record.operation)
	if tokenErr != nil || len(token) != 16 || hex.EncodeToString(token) != record.operation || record.owner != residentOwner || r.Spec.OperationID != record.operation || r.Spec.Name != "run-"+record.operation || r.Spec.PoolID != n.identity || r.Spec.Home != record.owner || r.Spec.Limit != (RuntimeCPULimit{QuotaUS: p.QuotaUS, PeriodUS: p.PeriodUS}) || r.Spec.Weight != p.Weight || r.BootID != root.BootID || r.RootPath != root.RootPath || r.Root != root.Root || r.ParentLimit != root.ParentLimit {
		return record, errors.New("original runtimeCPU receipt does not match its exact pool, SID/home operation and root policy")
	}
	if !r.Created && (r.Configured || r.Retired || r.Child != (RuntimeCPUDirectoryIdentity{})) || r.Configured && (r.Retired || r.Child.Inode == 0) {
		return record, errors.New("original runtimeCPU receipt creation state is inconsistent")
	}
	switch record.state {
	case "intent":
		if r.Created || r.Configured || r.Retired {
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

func (n *NodeResources) recoverRuntimeCPURuns() error {
	rows, err := n.db.Query("SELECT sid FROM runtime_cpu_run")
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var sid string
		if err = rows.Scan(&sid); err != nil {
			break
		}
		ids = append(ids, sid)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	var unknown error
	for _, sid := range ids {
		record, err := n.readRuntimeCPURun(sid)
		if err == nil && record.receipt.Retired {
			continue
		}
		if err == nil && (!record.receipt.Created || record.receipt.Child.Inode == 0) {
			err = errors.New("original runtimeCPU intent or partial mkdir has no captured child identity; no rediscovery or recreation permitted")
		}
		if err == nil {
			var run *RuntimeCPURun
			run, err = n.runtimeCPU.root.RecoverRun(record.receipt)
			if run != nil {
				n.runtimeCPU.runs[sid] = run
			}
		}
		if err != nil {
			unknown = errors.Join(unknown, n.runtimeCPUUnknownLocked(sid, err))
		}
	}
	return unknown
}

func (n *NodeResources) runtimeCPUUnknownLocked(sid string, cause error) error {
	defer n.publishCapacityLocked()
	n.ledgerErr = cause
	n.publishCapacityLocked()
	var charged, maximum int64
	err := n.db.QueryRow("SELECT charged,bytes FROM resident WHERE sid=?", sid).Scan(&charged, &maximum)
	if err == nil {
		_, err = n.db.Exec("UPDATE resident SET phase='unknown',reason='runtime-cpu-original-custody-unknown',charged=bytes WHERE sid=?", sid)
		if err == nil {
			n.committed += maximum - charged
			if n.cfg.Disk != nil {
				_, err = n.db.Exec("UPDATE disk_resident SET phase='unknown',reason='runtime-cpu-original-custody-unknown' WHERE sid=?", sid)
			}
		}
	}
	if err != nil {
		n.ledgerErr = errors.Join(cause, err)
	}
	return n.ledgerErr
}

func (c *StartupClaim) beginRuntimeCPUNativeLocked() error {
	n := c.node
	if err := n.validateRuntimeCPUPolicy(); err != nil {
		if c.newReservation {
			// This claim has neither a native intent nor a group operation.
			// Keep global admission fenced, but allow its own no-effect Finish.
			n.ledgerErr = err
			return err
		}
		c.runtimeCPUUnknown = true
		return n.runtimeCPUUnknownLocked(c.sid, err)
	}
	// acceptedRunState was checked by BeginNative before this call. Retirement
	// joins that native absence proof to the exact previous original group.
	if err := n.retireRuntimeCPURunLocked(c.sid); err != nil {
		c.runtimeCPUUnknown = true
		return err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	operation := hex.EncodeToString(random[:])
	var owner string
	if err := n.db.QueryRow("SELECT owner FROM resident WHERE sid=?", c.sid).Scan(&owner); err != nil {
		n.ledgerErr = err
		return err
	}
	p := n.cfg.RuntimeCPU
	receipt := n.runtimeCPU.receipt
	receipt.Spec = RuntimeCPURunSpec{Name: "run-" + operation, PoolID: n.identity, Home: owner, OperationID: operation, Limit: RuntimeCPULimit{QuotaUS: p.QuotaUS, PeriodUS: p.PeriodUS}, Weight: p.Weight}
	encoded, err := runtimeCPUEncodeReceipt(receipt)
	if err != nil {
		return err
	}
	// Even a failed/ambiguous commit retains the reservation. No mkdir occurs
	// until this exact intent and the native identity reset commit together.
	c.nativeIntent = true
	c.runtimeCPUOperation = operation
	err = n.persistRuntimeCPUIntent(c.sid, owner, operation, encoded)
	if err != nil {
		c.runtimeCPUUnknown = true
		return n.runtimeCPUUnknownLocked(c.sid, err)
	}
	run, createErr := n.runtimeCPU.root.CreateRun(receipt.Spec)
	if run != nil {
		n.runtimeCPU.runs[c.sid] = run
		receipt = run.Receipt()
		state := "unknown"
		if createErr == nil && receipt.Configured {
			state = "configured"
		}
		err = n.persistRuntimeCPUReceipt(c.sid, operation, encoded, receipt, state)
	}
	if createErr != nil || run == nil || err != nil || !receipt.Configured {
		c.runtimeCPUUnknown = true
		cause := errors.Join(createErr, err)
		if cause == nil {
			cause = errors.New("original runtimeCPU group was not configured")
		}
		return n.runtimeCPUUnknownLocked(c.sid, cause)
	}
	return nil
}

func (n *NodeResources) persistRuntimeCPUIntent(sid, owner, operation, encoded string) error {
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM runtime_cpu_run WHERE sid=? AND state='retired'", sid); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO runtime_cpu_run(sid,owner,operation,receipt,state) VALUES(?,?,?,?,'intent')", sid, owner, operation, encoded); err != nil {
		return err
	}
	result, err := tx.Exec("UPDATE resident SET phase='native-starting',reason='native-startup-identity-pending',pid=0,start_ticks=0,uid=0,exe_dev=0,exe_ino=0 WHERE sid=? AND owner=?", sid, owner)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errors.New("original runtimeCPU resident reservation changed before intent")
	}
	if n.cfg.Disk != nil {
		if _, err = tx.Exec("UPDATE disk_resident SET phase='native-starting',reason='native-startup-identity-pending' WHERE sid=? AND owner=?", sid, owner); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (n *NodeResources) persistRuntimeCPUReceipt(sid, operation, previous string, receipt RuntimeCPUReceipt, state string) error {
	encoded, err := runtimeCPUEncodeReceipt(receipt)
	if err != nil {
		return err
	}
	result, err := n.db.Exec("UPDATE runtime_cpu_run SET receipt=?,state=? WHERE sid=? AND operation=? AND receipt=?", encoded, state, sid, operation, previous)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errors.New("original runtimeCPU durable receipt changed")
	}
	return nil
}

// startNativeCommand is the sole original-claim launch hook. It synchronously
// starts exactly once, never waits and never retries/falls back after any error.
func (c *StartupClaim) startNativeCommand(cmd *exec.Cmd) error {
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if c.finished || !c.nativeIntent || c.startAttempted || cmd == nil {
		return errors.New("native command requires one active original startup intent")
	}
	select {
	case <-n.stop:
		return errors.New("node resource authority closed before native Start")
	default:
	}
	c.startAttempted = true
	if n.runtimeCPU == nil {
		return cmd.Start()
	}
	record, err := n.readRuntimeCPURun(c.sid)
	run := n.runtimeCPU.runs[c.sid]
	if err == nil && (c.runtimeCPUUnknown || record.operation != c.runtimeCPUOperation || record.state != "configured" || run == nil || run.Receipt() != record.receipt) {
		err = errors.New("native Start requires the persisted Configured original runtimeCPU receipt")
	}
	if err == nil {
		err = n.validateRuntimeCPUPolicy()
	}
	if err == nil {
		err = run.Start(cmd)
	}
	if err != nil {
		c.runtimeCPUUnknown = true
		return n.runtimeCPUUnknownLocked(c.sid, err)
	}
	return nil
}

// nativePlacement is the launch hook for launchers that place the process
// themselves. It consumes the single start attempt exactly like
// startNativeCommand; Register then proves exact child membership.
func (c *StartupClaim) nativePlacement() (RuntimeCPUPlacement, error) {
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if c.finished || !c.nativeIntent || c.startAttempted {
		return RuntimeCPUPlacement{}, errors.New("native launch requires one active original startup intent")
	}
	select {
	case <-n.stop:
		return RuntimeCPUPlacement{}, errors.New("node resource authority closed before native Start")
	default:
	}
	c.startAttempted = true
	if n.runtimeCPU == nil {
		return RuntimeCPUPlacement{}, nil
	}
	record, err := n.readRuntimeCPURun(c.sid)
	run := n.runtimeCPU.runs[c.sid]
	if err == nil && (c.runtimeCPUUnknown || record.operation != c.runtimeCPUOperation || record.state != "configured" || run == nil || run.Receipt() != record.receipt) {
		err = errors.New("native Start requires the persisted Configured original runtimeCPU receipt")
	}
	if err == nil {
		err = n.validateRuntimeCPUPolicy()
	}
	var placement RuntimeCPUPlacement
	if err == nil {
		placement, err = run.Placement()
	}
	if err != nil {
		c.runtimeCPUUnknown = true
		return RuntimeCPUPlacement{}, n.runtimeCPUUnknownLocked(c.sid, err)
	}
	return placement, nil
}

func (c *StartupClaim) validateRuntimeCPURegistrationLocked(id RunIdentity, executable string) (executableIdentity, error) {
	n := c.node
	var proof executableIdentity
	record, err := n.readRuntimeCPURun(c.sid)
	run := n.runtimeCPU.runs[c.sid]
	if err == nil && (!c.startAttempted || c.runtimeCPUUnknown || record.operation != c.runtimeCPUOperation || record.state != "configured" || run == nil || run.Receipt() != record.receipt) {
		err = errors.New("native registration requires the original started runtimeCPU group")
	}
	if err == nil {
		validator, ok := n.reader.(interface {
			validateRuntimeCPU(RunIdentity, string, *RuntimeCPURun) (executableIdentity, error)
		})
		if !ok {
			err = errors.New("resource reader cannot prove original runtimeCPU child membership")
		} else {
			proof, err = validator.validateRuntimeCPU(id, executable, run)
		}
	}
	if err != nil {
		c.runtimeCPUUnknown = true
		return proof, n.runtimeCPUUnknownLocked(c.sid, err)
	}
	return proof, nil
}

// Called only at existing native-absence cutpoints, or for a reservation that
// never entered native/group intent. An absent path is not original retirement.
func (n *NodeResources) retireRuntimeCPURunLocked(sid string) error {
	if n.runtimeCPU == nil {
		return nil
	}
	record, err := n.readRuntimeCPURun(sid)
	if errors.Is(err, sql.ErrNoRows) {
		var phase string
		var previous RunIdentity
		err = n.db.QueryRow("SELECT phase,pid,start_ticks,uid FROM resident WHERE sid=?", sid).Scan(&phase, &previous.PID, &previous.StartTicks, &previous.UID)
		if errors.Is(err, sql.ErrNoRows) || err == nil && phase == "reserved" && previous == (RunIdentity{}) {
			return nil
		}
		if err == nil {
			err = errors.New("native runtimeCPU intent has no original durable operation")
		}
	}
	if err != nil {
		return n.runtimeCPUUnknownLocked(sid, err)
	}
	if err := n.validateRuntimeCPUPolicy(); err != nil {
		return n.runtimeCPUUnknownLocked(sid, err)
	}
	if record.receipt.Retired {
		return nil
	}
	if !record.receipt.Created || record.receipt.Child.Inode == 0 {
		return n.runtimeCPUUnknownLocked(sid, errors.New("original runtimeCPU mkdir/identity remains unknown; path absence cannot retire it"))
	}
	run := n.runtimeCPU.runs[sid]
	if run == nil {
		run, err = n.runtimeCPU.root.RecoverRun(record.receipt)
		if run != nil {
			n.runtimeCPU.runs[sid] = run
		}
		if err != nil {
			return n.runtimeCPUUnknownLocked(sid, err)
		}
	}
	// A failed receipt write after mkdir/retire must never turn the in-memory
	// original into a newly observed child. Only that same operation may settle.
	current := run.Receipt()
	if current.Spec != record.receipt.Spec || current.Root != record.receipt.Root || current.BootID != record.receipt.BootID || current.Child != record.receipt.Child {
		return n.runtimeCPUUnknownLocked(sid, errors.New("in-memory original runtimeCPU custody differs from its durable receipt"))
	}
	if err = run.Retire(); err != nil {
		return n.runtimeCPUUnknownLocked(sid, err)
	}
	if err = n.persistRuntimeCPUReceipt(sid, record.operation, record.encoded, run.Receipt(), "retired"); err != nil {
		return n.runtimeCPUUnknownLocked(sid, err)
	}
	delete(n.runtimeCPU.runs, sid)
	return run.Close()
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
