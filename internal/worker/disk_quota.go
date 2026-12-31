package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
)

const (
	// MinSandboxHostInodes bounds per-sandbox host filesystem entries
	// (VM dir, rootfs.ext4, network record + temp, witness + temp, jail entries).
	MinSandboxHostInodes int64 = 16
	// DefaultSnapshotHostInodes bounds host inodes for one local snapshot/capture
	// or checkpoint import directory plus atomic staging overlap.
	DefaultSnapshotHostInodes int64 = 16
	// DefaultTemplateCacheHostInodes bounds host inodes for one published template
	// cache directory plus atomic staging overlap.
	DefaultTemplateCacheHostInodes int64 = 12
	// DefaultStagingHostInodes bounds host inodes for one checkpoint export or
	// download staging directory plus partial file overlap.
	DefaultStagingHostInodes int64 = 8
)

const (
	diskPolicyDefinition   = "disk_policy (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=1), root_path TEXT NOT NULL, root_dev INTEGER NOT NULL, root_ino INTEGER NOT NULL, root_fsid0 INTEGER NOT NULL, root_fsid1 INTEGER NOT NULL, root_fs_type INTEGER NOT NULL, state_dev INTEGER NOT NULL, state_ino INTEGER NOT NULL, state_fsid0 INTEGER NOT NULL, state_fsid1 INTEGER NOT NULL, state_fs_type INTEGER NOT NULL, same_fs INTEGER NOT NULL CHECK(same_fs IN (0,1)), pool_bytes INTEGER NOT NULL CHECK(pool_bytes>0), headroom_bytes INTEGER NOT NULL CHECK(headroom_bytes>0), recovery_reserve_bytes INTEGER NOT NULL CHECK(recovery_reserve_bytes>0), inode_pool INTEGER NOT NULL CHECK(inode_pool>0), headroom_inodes INTEGER NOT NULL CHECK(headroom_inodes>0), recovery_reserve_inodes INTEGER NOT NULL CHECK(recovery_reserve_inodes>0), max_sandbox_disk_bytes INTEGER NOT NULL CHECK(max_sandbox_disk_bytes>0), max_sandbox_inodes INTEGER NOT NULL CHECK(max_sandbox_inodes>0), per_sandbox_host_inodes INTEGER NOT NULL CHECK(per_sandbox_host_inodes>0), cache_budget_bytes INTEGER NOT NULL CHECK(cache_budget_bytes>0), cache_budget_inodes INTEGER NOT NULL CHECK(cache_budget_inodes>0))"
	diskResidentDefinition = "disk_resident (sid TEXT PRIMARY KEY REFERENCES resident(sid) ON DELETE CASCADE, owner TEXT NOT NULL, disk_bytes INTEGER NOT NULL CHECK(disk_bytes>0), disk_inodes INTEGER NOT NULL CHECK(disk_inodes>0), allocated_bytes INTEGER NOT NULL DEFAULT 0 CHECK(allocated_bytes>=0 AND allocated_bytes<=disk_bytes), allocated_inodes INTEGER NOT NULL DEFAULT 0 CHECK(allocated_inodes>=0 AND allocated_inodes<=disk_inodes), guest_inodes INTEGER NOT NULL DEFAULT 0 CHECK(guest_inodes>=0), phase TEXT NOT NULL CHECK(phase IN ('reserved','native-starting','resident','unknown','deleting')), reason TEXT NOT NULL DEFAULT '')"
	diskCacheDefinition    = "disk_cache (key TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('template','snapshot','staging')), owner TEXT NOT NULL, bytes INTEGER NOT NULL CHECK(bytes>0), inodes INTEGER NOT NULL CHECK(inodes>0), allocated_bytes INTEGER NOT NULL DEFAULT 0 CHECK(allocated_bytes>=0 AND allocated_bytes<=bytes), allocated_inodes INTEGER NOT NULL DEFAULT 0 CHECK(allocated_inodes>=0 AND allocated_inodes<=inodes), phase TEXT NOT NULL CHECK(phase IN ('reserving','committed','unknown','removing')), reason TEXT NOT NULL DEFAULT '')"
)

// DiskCacheKind classifies bounded host-side cache/artifact storage.
// None is automatically evicted.
type DiskCacheKind string

const (
	DiskCacheTemplate DiskCacheKind = "template"
	DiskCacheSnapshot DiskCacheKind = "snapshot"
	DiskCacheStaging  DiskCacheKind = "staging"
)

// DiskQuotaConfig enrolls explicit hard per-sandbox and node-wide physical disk
// byte and inode protection inside NodeResources. Nil preserves legacy behavior
// (reporting "disk" as unsupported). There are no inferred defaults or
// RAM-derived disk percentages.
type DiskQuotaConfig struct {
	Root                  string `json:"root"`
	PoolBytes             int64  `json:"poolBytes"`
	HeadroomBytes         int64  `json:"headroomBytes"`
	RecoveryReserveBytes  int64  `json:"recoveryReserveBytes"`
	InodePool             int64  `json:"inodePool"`
	HeadroomInodes        int64  `json:"headroomInodes"`
	RecoveryReserveInodes int64  `json:"recoveryReserveInodes"`
	MaxSandboxDiskBytes   int64  `json:"maxSandboxDiskBytes"`
	MaxSandboxInodes      int64  `json:"maxSandboxInodes"`
	PerSandboxHostInodes  int64  `json:"perSandboxHostInodes"`
	CacheBudgetBytes      int64  `json:"cacheBudgetBytes"`
	CacheBudgetInodes     int64  `json:"cacheBudgetInodes"`
}

type diskFSIdentity struct {
	Path   string
	Dev    uint64
	Ino    uint64
	FSID0  int32
	FSID1  int32
	FSType int64
}

type diskFrame struct {
	observed         bool
	totalBytes       int64
	availBytes       int64
	totalInodes      int64
	freeInodes       int64
	sameFS           bool
	stateTotalBytes  int64
	stateAvailBytes  int64
	stateTotalInodes int64
	stateFreeInodes  int64
}

type diskQuotaResources struct {
	monitor *diskDomainMonitor
	rootID  diskFSIdentity
	stateID diskFSIdentity
	sameFS  bool
}

// DiskCacheClaim owns one bounded host-side template/snapshot/staging cache
// reservation in NodeResources.
type DiskCacheClaim struct {
	node      *NodeResources
	key       string
	kind      DiskCacheKind
	owner     string
	bytes     int64
	inodes    int64
	reused    bool
	settled   bool
	committed bool
}

var errDiskCacheClaimSettled = errors.New("disk cache claim already settled")

func cloneDiskQuotaConfig(c *DiskQuotaConfig) *DiskQuotaConfig {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func addInt64Checked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

func saturatingAdd(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func saturatingSub(a, b int64) int64 {
	if b > 0 && a < math.MinInt64+b {
		return math.MinInt64
	}
	if b < 0 && a > math.MaxInt64+b {
		return math.MaxInt64
	}
	return a - b
}

func validateDiskQuotaConfig(c NodeResourceConfig) error {
	p := c.Disk
	if p == nil {
		return nil
	}
	if !filepath.IsAbs(p.Root) || filepath.Clean(p.Root) != p.Root || p.Root == "/" || strings.ContainsRune(p.Root, 0) {
		return errors.New("disk.root must be a canonical absolute directory path other than /")
	}
	if p.PoolBytes <= 0 || p.HeadroomBytes <= 0 || p.RecoveryReserveBytes <= 0 {
		return errors.New("disk poolBytes, headroomBytes and recoveryReserveBytes must be positive")
	}
	if p.InodePool <= 0 || p.HeadroomInodes <= 0 || p.RecoveryReserveInodes <= 0 {
		return errors.New("disk inodePool, headroomInodes and recoveryReserveInodes must be positive")
	}
	if p.MaxSandboxDiskBytes < fctemplate.MiB || p.MaxSandboxDiskBytes%fctemplate.MiB != 0 || p.MaxSandboxDiskBytes > p.PoolBytes {
		return errors.New("disk.maxSandboxDiskBytes must be a positive MiB multiple not exceeding disk.poolBytes")
	}
	if p.MaxSandboxInodes < 1 || p.MaxSandboxInodes > math.MaxUint32 {
		return errors.New("disk.maxSandboxInodes must be between 1 and 4294967295")
	}
	if p.PerSandboxHostInodes < MinSandboxHostInodes || p.PerSandboxHostInodes > p.InodePool {
		return fmt.Errorf("disk.perSandboxHostInodes must be between %d and disk.inodePool", MinSandboxHostInodes)
	}
	if p.CacheBudgetBytes <= 0 || p.CacheBudgetInodes <= 0 {
		return errors.New("disk.cacheBudgetBytes and disk.cacheBudgetInodes must be positive")
	}
	reserveBytes, ok := addInt64Checked(p.HeadroomBytes, p.RecoveryReserveBytes)
	if !ok {
		return errors.New("disk byte headroom and recovery reserve overflow int64")
	}
	totalBudgetBytes, ok := addInt64Checked(p.PoolBytes, p.CacheBudgetBytes)
	if !ok {
		return errors.New("disk poolBytes and cacheBudgetBytes overflow int64")
	}
	if _, ok := addInt64Checked(totalBudgetBytes, reserveBytes); !ok {
		return errors.New("disk byte ceilings and reserves overflow int64")
	}
	reserveInodes, ok := addInt64Checked(p.HeadroomInodes, p.RecoveryReserveInodes)
	if !ok {
		return errors.New("disk inode headroom and recovery reserve overflow int64")
	}
	totalBudgetInodes, ok := addInt64Checked(p.InodePool, p.CacheBudgetInodes)
	if !ok {
		return errors.New("disk inodePool and cacheBudgetInodes overflow int64")
	}
	if _, ok := addInt64Checked(totalBudgetInodes, reserveInodes); !ok {
		return errors.New("disk inode ceilings and reserves overflow int64")
	}
	return nil
}

// DiskQuotaEnabled reports whether explicit physical disk & inode protection is
// enrolled on this authority.
func (n *NodeResources) DiskQuotaEnabled() bool {
	return n != nil && n.cfg.Disk != nil
}

// DiskQuota returns a copy of the configured disk/inode quota policy when enabled.
func (n *NodeResources) DiskQuota() (DiskQuotaConfig, bool) {
	if n == nil || n.cfg.Disk == nil {
		return DiskQuotaConfig{}, false
	}
	return *n.cfg.Disk, true
}

// SandboxDiskDemand returns the worst-case private CoW disk byte demand for one
// Firecracker sandbox of raw size diskSizeMB MiB.
func SandboxDiskDemand(diskSizeMB int) int64 {
	if diskSizeMB < 1 || int64(diskSizeMB) > math.MaxInt64/fctemplate.MiB {
		return -1
	}
	return int64(diskSizeMB) * fctemplate.MiB
}

// SandboxHostInodeDemand returns the node-authoritative per-sandbox host inode
// envelope when disk quota is enabled, or 0 otherwise.
func (n *NodeResources) SandboxHostInodeDemand() int64 {
	if n == nil || n.cfg.Disk == nil {
		return 0
	}
	return n.cfg.Disk.PerSandboxHostInodes
}

func (n *NodeResources) closeDiskQuota() error {
	if n.disk == nil || n.disk.monitor == nil {
		return nil
	}
	return n.disk.monitor.close()
}

func refuseEnrolledDiskWithoutConfig(tx *sql.Tx) error {
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('disk_policy','disk_resident','disk_cache')").Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return errors.New("disk-quota enrolled resource pool cannot reopen without explicit disk configuration")
	}
	return nil
}

func (n *NodeResources) prepareDiskQuotaPolicy(tx *sql.Tx) error {
	var statement string
	err := tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='disk_policy'").Scan(&statement)
	if err == nil {
		if !resourceTableMatches(statement, diskPolicyDefinition) {
			return errors.New("disk quota policy schema is unavailable or changed")
		}
		return n.reopenDiskQuotaPolicy(tx)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Enrollment requires a fresh or drained pool so no untracked residents
	// exist outside disk/inode accounting.
	var residents, extraTables int
	if err := tx.QueryRow("SELECT COUNT(*) FROM resident").Scan(&residents); err != nil {
		return err
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('disk_resident','disk_cache')").Scan(&extraTables); err != nil {
		return err
	}
	retained, err := retainedNativeCustody(tx)
	if err != nil {
		return err
	}
	if residents != 0 || extraTables != 0 || retained {
		return errors.New("disk quota enrollment requires a fresh or explicitly drained resource pool")
	}
	p := n.cfg.Disk
	if err := n.checkDiskConfigFitsFrame(p, n.frame.disk); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE TABLE " + diskPolicyDefinition + "; CREATE TABLE " + diskResidentDefinition + "; CREATE TABLE " + diskCacheDefinition); err != nil {
		return err
	}
	sameFS := 0
	if n.disk.sameFS {
		sameFS = 1
	}
	if _, err = tx.Exec(`INSERT INTO disk_policy(
		id,version,root_path,root_dev,root_ino,root_fsid0,root_fsid1,root_fs_type,
		state_dev,state_ino,state_fsid0,state_fsid1,state_fs_type,same_fs,
		pool_bytes,headroom_bytes,recovery_reserve_bytes,
		inode_pool,headroom_inodes,recovery_reserve_inodes,
		max_sandbox_disk_bytes,max_sandbox_inodes,per_sandbox_host_inodes,
		cache_budget_bytes,cache_budget_inodes
	) VALUES(1,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		n.disk.rootID.Path, int64(n.disk.rootID.Dev), int64(n.disk.rootID.Ino), n.disk.rootID.FSID0, n.disk.rootID.FSID1, n.disk.rootID.FSType,
		int64(n.disk.stateID.Dev), int64(n.disk.stateID.Ino), n.disk.stateID.FSID0, n.disk.stateID.FSID1, n.disk.stateID.FSType, sameFS,
		p.PoolBytes, p.HeadroomBytes, p.RecoveryReserveBytes,
		p.InodePool, p.HeadroomInodes, p.RecoveryReserveInodes,
		p.MaxSandboxDiskBytes, p.MaxSandboxInodes, p.PerSandboxHostInodes,
		p.CacheBudgetBytes, p.CacheBudgetInodes); err != nil {
		return err
	}
	return nil
}

func (n *NodeResources) checkDiskConfigFitsFrame(p *DiskQuotaConfig, df diskFrame) error {
	if !df.observed {
		return errors.New("initial backing filesystem observation unavailable for disk quota")
	}
	if p.PoolBytes+p.CacheBudgetBytes > saturatingSub(saturatingSub(df.totalBytes, p.HeadroomBytes), p.RecoveryReserveBytes) {
		return errors.New("configured disk poolBytes + cacheBudgetBytes exceeds backing filesystem total minus headroom and recovery reserve")
	}
	if p.InodePool+p.CacheBudgetInodes > saturatingSub(saturatingSub(df.totalInodes, p.HeadroomInodes), p.RecoveryReserveInodes) {
		return errors.New("configured disk inodePool + cacheBudgetInodes exceeds backing filesystem total inodes minus headroom and recovery reserve")
	}
	if !df.sameFS {
		if df.stateTotalBytes < p.RecoveryReserveBytes || df.stateTotalInodes < p.RecoveryReserveInodes {
			return errors.New("stateDir filesystem total capacity is below disk recovery reserve")
		}
	}
	return nil
}

func (n *NodeResources) reopenDiskQuotaPolicy(tx *sql.Tx) error {
	if err := validateDiskSchema(tx); err != nil {
		return err
	}
	var (
		version                                            int
		rootPath                                           string
		rootDev, rootIno, rootFSType                       int64
		rootFSID0, rootFSID1                               int32
		stateDev, stateIno, stateFSType                    int64
		stateFSID0, stateFSID1                             int32
		sameFS                                             int
		poolBytes, headroomBytes, recoveryBytes            int64
		inodePool, headroomInodes, recoveryInodes          int64
		maxSandboxDisk, maxSandboxInodes, perSandboxInodes int64
		cacheBudgetBytes, cacheBudgetInodes                int64
	)
	err := tx.QueryRow(`SELECT
		version,root_path,root_dev,root_ino,root_fsid0,root_fsid1,root_fs_type,
		state_dev,state_ino,state_fsid0,state_fsid1,state_fs_type,same_fs,
		pool_bytes,headroom_bytes,recovery_reserve_bytes,
		inode_pool,headroom_inodes,recovery_reserve_inodes,
		max_sandbox_disk_bytes,max_sandbox_inodes,per_sandbox_host_inodes,
		cache_budget_bytes,cache_budget_inodes
		FROM disk_policy WHERE id=1`).Scan(
		&version, &rootPath, &rootDev, &rootIno, &rootFSID0, &rootFSID1, &rootFSType,
		&stateDev, &stateIno, &stateFSID0, &stateFSID1, &stateFSType, &sameFS,
		&poolBytes, &headroomBytes, &recoveryBytes,
		&inodePool, &headroomInodes, &recoveryInodes,
		&maxSandboxDisk, &maxSandboxInodes, &perSandboxInodes,
		&cacheBudgetBytes, &cacheBudgetInodes,
	)
	if err != nil {
		return err
	}
	p := n.cfg.Disk
	if version != 1 || rootPath != p.Root {
		return errors.New("persisted disk quota root path differs; original custody retained")
	}
	wantSameFS := 0
	if n.disk.sameFS {
		wantSameFS = 1
	}
	if uint64(rootDev) != n.disk.rootID.Dev || uint64(rootIno) != n.disk.rootID.Ino ||
		rootFSID0 != n.disk.rootID.FSID0 || rootFSID1 != n.disk.rootID.FSID1 || rootFSType != n.disk.rootID.FSType ||
		uint64(stateDev) != n.disk.stateID.Dev || uint64(stateIno) != n.disk.stateID.Ino ||
		stateFSID0 != n.disk.stateID.FSID0 || stateFSID1 != n.disk.stateID.FSID1 || stateFSType != n.disk.stateID.FSType ||
		sameFS != wantSameFS {
		return errors.New("backing storage root or stateDir mount identity changed; original custody retained")
	}
	shrank := p.PoolBytes < poolBytes || p.InodePool < inodePool || p.CacheBudgetBytes < cacheBudgetBytes || p.CacheBudgetInodes < cacheBudgetInodes
	budgetChanged := p.PoolBytes != poolBytes || p.InodePool != inodePool || p.CacheBudgetBytes != cacheBudgetBytes || p.CacheBudgetInodes != cacheBudgetInodes ||
		p.HeadroomBytes != headroomBytes || p.RecoveryReserveBytes != recoveryBytes || p.HeadroomInodes != headroomInodes || p.RecoveryReserveInodes != recoveryInodes
	if budgetChanged {
		if err := n.checkDiskConfigFitsFrame(p, n.frame.disk); err != nil {
			return err
		}
	}
	update := `UPDATE disk_policy SET
		pool_bytes=?,headroom_bytes=?,recovery_reserve_bytes=?,
		inode_pool=?,headroom_inodes=?,recovery_reserve_inodes=?,
		max_sandbox_disk_bytes=?,max_sandbox_inodes=?,per_sandbox_host_inodes=?,
		cache_budget_bytes=?,cache_budget_inodes=? WHERE id=1`
	args := []any{
		p.PoolBytes, p.HeadroomBytes, p.RecoveryReserveBytes,
		p.InodePool, p.HeadroomInodes, p.RecoveryReserveInodes,
		p.MaxSandboxDiskBytes, p.MaxSandboxInodes, p.PerSandboxHostInodes,
		p.CacheBudgetBytes, p.CacheBudgetInodes,
	}
	if shrank {
		// The reservation ceilings, not allocated blocks or artifact phase,
		// determine whether existing cache promises fit the smaller budgets.
		changed, err := updateDrainedPolicy(tx, update+`
			AND (SELECT COALESCE(SUM(bytes),0)<=? AND COALESCE(SUM(inodes),0)<=? FROM disk_cache)`,
			"disk_resident", append(args, p.CacheBudgetBytes, p.CacheBudgetInodes)...)
		if err != nil {
			return err
		}
		if !changed {
			return errors.New("disk or cache pool shrink requires draining tracked sandboxes and retaining all cache reservations within the new budgets")
		}
		return nil
	}
	tightensLimits := p.MaxSandboxDiskBytes < maxSandboxDisk || p.MaxSandboxInodes < maxSandboxInodes || p.PerSandboxHostInodes != perSandboxInodes
	if tightensLimits {
		retained, err := retainedNativeCustody(tx)
		if err != nil {
			return err
		}
		if retained {
			return errors.New("changing per-sandbox disk/inode limits requires draining retained native custody")
		}
		update += " AND (SELECT COUNT(*) FROM disk_resident)=0"
	}
	result, err := tx.Exec(update, args...)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("changing per-sandbox disk/inode limits requires draining tracked disk residents")
	}
	return nil
}

func validateDiskSchema(db policyDB) error {
	for _, table := range []struct{ name, def string }{
		{"disk_policy", diskPolicyDefinition},
		{"disk_resident", diskResidentDefinition},
		{"disk_cache", diskCacheDefinition},
	} {
		var stmt string
		if err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", table.name).Scan(&stmt); err != nil || !resourceTableMatches(stmt, table.def) {
			return errors.New("disk quota ledger schema is unavailable or changed")
		}
	}
	return nil
}

func (n *NodeResources) loadDiskCommitments(tx *sql.Tx) error {
	// Every resident row on a disk-enrolled pool must have matching disk_resident custody.
	var orphans int
	if err := tx.QueryRow("SELECT COUNT(*) FROM resident r LEFT JOIN disk_resident d ON d.sid=r.sid WHERE d.sid IS NULL").Scan(&orphans); err != nil {
		return err
	}
	if orphans != 0 {
		return errors.New("resident custody missing matching disk quota reservation")
	}
	var resBytes, resInodes, resUnconsumedBytes, resUnconsumedInodes int64
	if err := tx.QueryRow("SELECT COALESCE(SUM(disk_bytes),0), COALESCE(SUM(disk_inodes),0), COALESCE(SUM(disk_bytes-allocated_bytes),0), COALESCE(SUM(disk_inodes-allocated_inodes),0) FROM disk_resident").
		Scan(&resBytes, &resInodes, &resUnconsumedBytes, &resUnconsumedInodes); err != nil {
		return err
	}
	var cacheBytes, cacheInodes, cacheUnconsumedBytes, cacheUnconsumedInodes int64
	if err := tx.QueryRow("SELECT COALESCE(SUM(bytes),0), COALESCE(SUM(inodes),0), COALESCE(SUM(bytes-allocated_bytes),0), COALESCE(SUM(inodes-allocated_inodes),0) FROM disk_cache").
		Scan(&cacheBytes, &cacheInodes, &cacheUnconsumedBytes, &cacheUnconsumedInodes); err != nil {
		return err
	}
	n.committedDiskBytes = resBytes
	n.committedDiskInodes = resInodes
	n.committedCacheBytes = cacheBytes
	n.committedCacheInodes = cacheInodes
	n.unconsumedDiskBytes = saturatingAdd(resUnconsumedBytes, cacheUnconsumedBytes)
	n.unconsumedDiskInodes = saturatingAdd(resUnconsumedInodes, cacheUnconsumedInodes)
	return nil
}

func (n *NodeResources) checkpointDiskPolicy() error {
	var busy, logPages, done int
	if err := n.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &done); err != nil {
		return err
	}
	if busy != 0 || logPages != 0 || done != 0 {
		return errors.New("disk quota policy checkpoint incomplete")
	}
	file, err := os.Open(filepath.Join(n.cfg.StateDir, "resources.sqlite"))
	if err != nil {
		return err
	}
	if err = errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	dir, err := os.Open(n.cfg.StateDir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// VerifyStoragePath checks that path resides on the exact same backing
// filesystem monitored by this authority's disk quota. No-op when disk quota is
// not enrolled.
func (n *NodeResources) VerifyStoragePath(path string) error {
	if n == nil || n.cfg.Disk == nil || n.disk == nil || n.disk.monitor == nil {
		return nil
	}
	return n.disk.monitor.matchesRoot(path)
}

func diskLimitShrank(cfg *DiskQuotaConfig, df diskFrame) bool {
	if cfg == nil || !df.observed {
		return false
	}
	if cfg.PoolBytes+cfg.CacheBudgetBytes > saturatingSub(saturatingSub(df.totalBytes, cfg.HeadroomBytes), cfg.RecoveryReserveBytes) {
		return true
	}
	if cfg.InodePool+cfg.CacheBudgetInodes > saturatingSub(saturatingSub(df.totalInodes, cfg.HeadroomInodes), cfg.RecoveryReserveInodes) {
		return true
	}
	if !df.sameFS {
		if df.stateTotalBytes < cfg.RecoveryReserveBytes || df.stateTotalInodes < cfg.RecoveryReserveInodes {
			return true
		}
	}
	return false
}

func diskStateReserveLow(cfg *DiskQuotaConfig, df diskFrame) bool {
	if cfg == nil || !df.observed || df.sameFS {
		return false
	}
	return df.stateAvailBytes < cfg.RecoveryReserveBytes || df.stateFreeInodes < cfg.RecoveryReserveInodes
}

func prospectiveDiskBudget(cfg *DiskQuotaConfig, df diskFrame, committedBytes, committedInodes, unconsumedBytes, unconsumedInodes, creditedBytes, creditedUnconsumedBytes, creditedInodes, creditedUnconsumedInodes int64) (availBytes, availInodes int64) {
	if cfg == nil {
		return 0, 0
	}
	poolAvailBytes := saturatingAdd(saturatingSub(cfg.PoolBytes, committedBytes), creditedBytes)
	poolAvailInodes := saturatingAdd(saturatingSub(cfg.InodePool, committedInodes), creditedInodes)
	reserveBytes := saturatingAdd(cfg.HeadroomBytes, cfg.RecoveryReserveBytes)
	reserveInodes := saturatingAdd(cfg.HeadroomInodes, cfg.RecoveryReserveInodes)
	fsAvailBytes := saturatingAdd(saturatingSub(saturatingSub(df.availBytes, reserveBytes), unconsumedBytes), creditedUnconsumedBytes)
	fsAvailInodes := saturatingAdd(saturatingSub(saturatingSub(df.freeInodes, reserveInodes), unconsumedInodes), creditedUnconsumedInodes)
	return min(poolAvailBytes, fsAvailBytes), min(poolAvailInodes, fsAvailInodes)
}

func prospectiveCacheBudget(cfg *DiskQuotaConfig, df diskFrame, committedCacheBytes, committedCacheInodes, unconsumedBytes, unconsumedInodes int64) (availBytes, availInodes int64) {
	if cfg == nil {
		return 0, 0
	}
	budgetAvailBytes := saturatingSub(cfg.CacheBudgetBytes, committedCacheBytes)
	budgetAvailInodes := saturatingSub(cfg.CacheBudgetInodes, committedCacheInodes)
	reserveBytes := saturatingAdd(cfg.HeadroomBytes, cfg.RecoveryReserveBytes)
	reserveInodes := saturatingAdd(cfg.HeadroomInodes, cfg.RecoveryReserveInodes)
	fsAvailBytes := saturatingSub(saturatingSub(df.availBytes, reserveBytes), unconsumedBytes)
	fsAvailInodes := saturatingSub(saturatingSub(df.freeInodes, reserveInodes), unconsumedInodes)
	return min(budgetAvailBytes, fsAvailBytes), min(budgetAvailInodes, fsAvailInodes)
}

func validDiskCacheKind(kind DiskCacheKind) bool {
	return kind == DiskCacheTemplate || kind == DiskCacheSnapshot || kind == DiskCacheStaging
}

func validDiskCacheKey(key string) bool {
	return len(key) > 0 && len(key) <= 256 && !strings.ContainsAny(key, "\r\n\x00")
}

// ReserveCache atomically reserves bounded host-side disk bytes and inodes for a
// template cache, local snapshot/capture/import, or checkpoint staging copy.
// When disk quota is not enrolled, it returns a no-op claim without mutating the ledger.
// Re-reserving an already-committed template key with identical owner/kind/bounds
// is idempotent and does not double-charge the cache budget.
func (n *NodeResources) ReserveCache(ctx context.Context, key string, kind DiskCacheKind, owner string, bytes, inodes int64) (*DiskCacheClaim, error) {
	return n.reserveCache(ctx, key, kind, owner, bytes, inodes, false)
}

// Physical template caches retain their original quota key on upgrade. The
// optional launch manifest can increase its metadata overhead, but another
// alias must never shrink or double-charge the existing cache.
func (n *NodeResources) reservePhysicalTemplateCache(ctx context.Context, home, identity string, bytes int64) (*DiskCacheClaim, error) {
	return n.reserveCache(ctx, "template:"+identity, DiskCacheTemplate, home, bytes, DefaultTemplateCacheHostInodes, true)
}

func (n *NodeResources) reserveCache(ctx context.Context, key string, kind DiskCacheKind, owner string, bytes, inodes int64, physicalTemplate bool) (*DiskCacheClaim, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !validDiskCacheKey(key) || !validDiskCacheKind(kind) || !filepath.IsAbs(owner) || bytes <= 0 || inodes <= 0 {
		return nil, errors.New("invalid disk cache reservation request")
	}
	if n == nil || n.cfg.Disk == nil {
		return &DiskCacheClaim{node: n, key: key, kind: kind, owner: owner, bytes: bytes, inodes: inodes, settled: true}, nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	select {
	case <-n.stop:
		return nil, errors.New("node resource authority closed")
	default:
	}
	if n.ledgerErr != nil || n.observeLedgerErr != nil {
		return nil, errors.New("node resource ledger unavailable")
	}
	// Idempotent reuse check for already-committed immutable entries (e.g. template cache on restart).
	var existingKind, existingOwner, existingPhase string
	var existingBytes, existingInodes int64
	demandBytes, demandInodes := bytes, inodes
	grow := false
	err := n.db.QueryRow("SELECT kind,owner,bytes,inodes,phase FROM disk_cache WHERE key=?", key).Scan(&existingKind, &existingOwner, &existingBytes, &existingInodes, &existingPhase)
	if err == nil {
		reusable := kind == DiskCacheTemplate && existingPhase == "committed" && existingKind == string(kind) && existingOwner == owner && existingInodes == inodes
		if reusable && (existingBytes == bytes || physicalTemplate && existingBytes > bytes) {
			return &DiskCacheClaim{node: n, key: key, kind: kind, owner: owner, bytes: existingBytes, inodes: inodes, reused: true, committed: true}, nil
		}
		if !reusable || !physicalTemplate {
			return nil, fmt.Errorf("%w: disk cache key %q already has active or unsettled custody (%s)", ErrResourceUnavailable, key, existingPhase)
		}
		grow = true
		demandBytes, demandInodes = bytes-existingBytes, 0
	} else if !errors.Is(err, sql.ErrNoRows) {
		n.latchLedgerErrLocked(err)
		return nil, err
	}
	if !n.frame.disk.observed {
		return nil, fmt.Errorf("%w: backing disk observation unavailable", ErrResourceUnavailable)
	}
	if n.frame.err != nil {
		// Allow initial open-time template cache registration when only the
		// second CPU delta sample is pending, provided disk observation itself is valid.
		if n.frame.err.Error() != "awaiting first complete CPU observation" {
			return nil, fmt.Errorf("%w: node resource observation unavailable", ErrResourceUnavailable)
		}
	}
	if n.frame.reason != "" || n.frame.at.IsZero() || time.Since(n.frame.at) > 3*n.cadence {
		return nil, fmt.Errorf("%w: node disk observation stale or unavailable", ErrResourceUnavailable)
	}
	if diskLimitShrank(n.cfg.Disk, n.frame.disk) {
		return nil, fmt.Errorf("%w: assigned disk or inode limit shrank below persisted pool", ErrResourceUnavailable)
	}
	if diskStateReserveLow(n.cfg.Disk, n.frame.disk) {
		return nil, fmt.Errorf("%w: state filesystem below disk recovery reserve", ErrResourceUnavailable)
	}
	if bytes > n.cfg.Disk.CacheBudgetBytes || inodes > n.cfg.Disk.CacheBudgetInodes {
		return nil, fmt.Errorf("%w: cache request exceeds configured host cache budget", ErrResourceUnavailable)
	}
	availBytes, availInodes := prospectiveCacheBudget(n.cfg.Disk, n.frame.disk, n.committedCacheBytes, n.committedCacheInodes, n.unconsumedDiskBytes, n.unconsumedDiskInodes)
	if demandBytes > availBytes {
		return nil, fmt.Errorf("%w: insufficient host cache or physical disk byte budget", ErrResourceUnavailable)
	}
	if demandInodes > availInodes {
		return nil, fmt.Errorf("%w: insufficient host cache or physical inode budget", ErrResourceUnavailable)
	}
	if grow {
		_, err = n.db.Exec("UPDATE disk_cache SET bytes=? WHERE key=?", bytes, key)
	} else {
		_, err = n.db.Exec("INSERT INTO disk_cache(key,kind,owner,bytes,inodes,allocated_bytes,allocated_inodes,phase,reason) VALUES(?,?,?,?,?,0,0,'reserving','')", key, string(kind), owner, bytes, inodes)
	}
	if err != nil {
		n.latchLedgerErrLocked(err)
		return nil, err
	}
	n.committedCacheBytes = saturatingAdd(n.committedCacheBytes, demandBytes)
	n.committedCacheInodes = saturatingAdd(n.committedCacheInodes, demandInodes)
	n.unconsumedDiskBytes = saturatingAdd(n.unconsumedDiskBytes, demandBytes)
	n.unconsumedDiskInodes = saturatingAdd(n.unconsumedDiskInodes, demandInodes)
	return &DiskCacheClaim{node: n, key: key, kind: kind, owner: owner, bytes: bytes, inodes: inodes, reused: grow, committed: grow}, nil
}

// Shrink lowers the cache byte reservation to the actual footprint (at least one
// byte), without changing the inode reservation.
func (c *DiskCacheClaim) Shrink(actualBytes int64) error {
	if actualBytes < 0 {
		return errors.New("disk cache footprint must not be negative")
	}
	if c == nil || c.node == nil || c.node.cfg.Disk == nil || c.reused {
		return nil
	}
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	select {
	case <-n.stop:
		return errors.New("node resource authority closed")
	default:
	}
	if n.ledgerErr != nil {
		return errors.New("node resource ledger unavailable")
	}
	if c.settled {
		return errDiskCacheClaimSettled
	}
	if actualBytes > c.bytes {
		return fmt.Errorf("disk cache claim cannot grow from %d to %d bytes", c.bytes, actualBytes)
	}
	var oldBytes, oldAllocBytes int64
	var phase string
	err := n.db.QueryRow("SELECT bytes, allocated_bytes, phase FROM disk_cache WHERE key=?", c.key).Scan(&oldBytes, &oldAllocBytes, &phase)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			n.latchLedgerErrLocked(err)
		}
		return err
	}
	if phase != "reserving" && phase != "committed" {
		return fmt.Errorf("cannot shrink disk cache reservation in %q phase", phase)
	}
	if actualBytes > oldBytes {
		return fmt.Errorf("disk cache reservation cannot grow from %d to %d bytes", oldBytes, actualBytes)
	}
	newBytes := max(actualBytes, int64(1))
	if newBytes == oldBytes {
		c.bytes = newBytes
		return nil
	}
	newAllocBytes := min(oldAllocBytes, newBytes)
	bytesDelta := oldBytes - newBytes
	unconsumedDelta := (oldBytes - oldAllocBytes) - (newBytes - newAllocBytes)
	if _, err = n.db.Exec("UPDATE disk_cache SET bytes=?, allocated_bytes=? WHERE key=?", newBytes, newAllocBytes, c.key); err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	n.committedCacheBytes = saturatingSub(n.committedCacheBytes, bytesDelta)
	n.unconsumedDiskBytes = saturatingSub(n.unconsumedDiskBytes, unconsumedDelta)
	c.bytes = newBytes
	n.drainLocked()
	return nil
}

// Commit marks the cache artifact published with verified non-shared allocated
// bytes and inodes (0 <= allocated <= reserved). Already-allocated non-shared
// blocks reduce only the unconsumed physical promise U = B - C so statfs free
// space is not subtracted twice, while full B remains charged against CacheBudget.
func (c *DiskCacheClaim) Commit(allocatedBytes, allocatedInodes int64) error {
	if c == nil || c.node == nil || c.node.cfg.Disk == nil || c.reused {
		return nil
	}
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if c.settled {
		return errDiskCacheClaimSettled
	}
	if allocatedBytes < 0 {
		allocatedBytes = 0
	}
	if allocatedBytes > c.bytes {
		allocatedBytes = c.bytes
	}
	if allocatedInodes < 0 {
		allocatedInodes = 0
	}
	if allocatedInodes > c.inodes {
		allocatedInodes = c.inodes
	}
	var oldAllocBytes, oldAllocInodes int64
	if err := n.db.QueryRow("SELECT allocated_bytes,allocated_inodes FROM disk_cache WHERE key=?", c.key).Scan(&oldAllocBytes, &oldAllocInodes); err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	if _, err := n.db.Exec("UPDATE disk_cache SET allocated_bytes=?,allocated_inodes=?,phase='committed',reason='' WHERE key=?", allocatedBytes, allocatedInodes, c.key); err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	n.unconsumedDiskBytes = saturatingSub(n.unconsumedDiskBytes, allocatedBytes-oldAllocBytes)
	n.unconsumedDiskInodes = saturatingSub(n.unconsumedDiskInodes, allocatedInodes-oldAllocInodes)
	// Deduct newly-credited physical consumption from the cached statfs frame
	// immediately so avail - H - E - U never jumps upward before the next
	// post-write statfs tick.
	n.diskCommitSeq++
	n.diskCommitBytes += max(0, allocatedBytes-oldAllocBytes)
	n.diskCommitInodes += max(0, allocatedInodes-oldAllocInodes)
	if deltaBytes := allocatedBytes - oldAllocBytes; deltaBytes > 0 {
		n.frame.disk.availBytes = max(int64(0), saturatingSub(n.frame.disk.availBytes, deltaBytes))
	}
	if deltaInodes := allocatedInodes - oldAllocInodes; deltaInodes > 0 {
		n.frame.disk.freeInodes = max(int64(0), saturatingSub(n.frame.disk.freeInodes, deltaInodes))
	}
	c.committed = true
	return nil
}

// MarkUnknown retains the full worst-case cache obligation across restarts when
// creation or cleanup could not be proven absent.
func (c *DiskCacheClaim) MarkUnknown(reason string) error {
	if c == nil || c.node == nil || c.node.cfg.Disk == nil || c.reused {
		return nil
	}
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	if c.settled {
		return nil
	}
	if reason == "" {
		reason = "cache-cleanup-pending"
	}
	var oldAllocBytes, oldAllocInodes int64
	if err := n.db.QueryRow("SELECT allocated_bytes,allocated_inodes FROM disk_cache WHERE key=?", c.key).Scan(&oldAllocBytes, &oldAllocInodes); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.settled = true
			return nil
		}
		n.latchLedgerErrLocked(err)
		return err
	}
	if _, err := n.db.Exec("UPDATE disk_cache SET allocated_bytes=0,allocated_inodes=0,phase='unknown',reason=? WHERE key=?", reason, c.key); err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	// Restore conservative full unconsumed promise U = B on UNKNOWN custody.
	n.unconsumedDiskBytes = saturatingAdd(n.unconsumedDiskBytes, oldAllocBytes)
	n.unconsumedDiskInodes = saturatingAdd(n.unconsumedDiskInodes, oldAllocInodes)
	c.settled = true
	return nil
}

// Release frees an uncommitted or proven-absent cache reservation. Callers must
// only call Release after proving no partial files or active readers remain.
func (c *DiskCacheClaim) Release() error {
	if c == nil || c.node == nil || c.node.cfg.Disk == nil || c.reused {
		return nil
	}
	n := c.node
	n.mu.Lock()
	defer n.mu.Unlock()
	if c.settled {
		return nil
	}
	defer n.publishCapacityLocked()
	c.settled = true
	return n.confirmCacheAbsentLocked(c.key, c.owner)
}

// MarkCacheUnknown marks an existing cache reservation unknown by (key, owner)
// and restores its conservative full unconsumed promise U = B across restarts.
func (n *NodeResources) MarkCacheUnknown(key, owner, reason string) error {
	if n == nil || n.cfg.Disk == nil {
		return nil
	}
	if reason == "" {
		reason = "cache-cleanup-pending"
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	select {
	case <-n.stop:
		return errors.New("node resource authority closed")
	default:
	}
	var actualOwner string
	var oldAllocBytes, oldAllocInodes int64
	err := n.db.QueryRow("SELECT owner,allocated_bytes,allocated_inodes FROM disk_cache WHERE key=?", key).Scan(&actualOwner, &oldAllocBytes, &oldAllocInodes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	if actualOwner != owner {
		return errors.New("disk cache reservation owner mismatch")
	}
	if _, err = n.db.Exec("UPDATE disk_cache SET allocated_bytes=0,allocated_inodes=0,phase='unknown',reason=? WHERE key=?", reason, key); err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	n.unconsumedDiskBytes = saturatingAdd(n.unconsumedDiskBytes, oldAllocBytes)
	n.unconsumedDiskInodes = saturatingAdd(n.unconsumedDiskInodes, oldAllocInodes)
	return nil
}

// EnsureStagingCache reuses an existing staging reservation for the exact same
// (key, owner, bytes, inodes) on retry/recovery, or reserves a fresh one if absent.
func (n *NodeResources) EnsureStagingCache(ctx context.Context, key, owner string, bytes, inodes int64) (*DiskCacheClaim, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !validDiskCacheKey(key) || !filepath.IsAbs(owner) || bytes <= 0 || inodes <= 0 {
		return nil, errors.New("invalid disk cache reservation request")
	}
	if n == nil || n.cfg.Disk == nil {
		return &DiskCacheClaim{node: n, key: key, kind: DiskCacheStaging, owner: owner, bytes: bytes, inodes: inodes, settled: true}, nil
	}
	n.mu.Lock()
	select {
	case <-n.stop:
		n.mu.Unlock()
		return nil, errors.New("node resource authority closed")
	default:
	}
	if n.ledgerErr != nil || n.observeLedgerErr != nil {
		n.mu.Unlock()
		return nil, errors.New("node resource ledger unavailable")
	}
	var existingKind, existingOwner string
	var existingBytes, existingInodes int64
	err := n.db.QueryRow("SELECT kind,owner,bytes,inodes FROM disk_cache WHERE key=?", key).Scan(&existingKind, &existingOwner, &existingBytes, &existingInodes)
	n.mu.Unlock()
	if err == nil && existingKind == string(DiskCacheStaging) && existingOwner == owner && existingBytes == bytes && existingInodes == inodes {
		return &DiskCacheClaim{node: n, key: key, kind: DiskCacheStaging, owner: owner, bytes: bytes, inodes: inodes}, nil
	}
	return n.ReserveCache(ctx, key, DiskCacheStaging, owner, bytes, inodes)
}

// Only the worker's startup reconciliation, fenced against publishers, may
// resume these claims. Normal ReserveCache must still refuse unsettled keys.
func (n *NodeResources) pendingTemplateClaims(home string) ([]DiskCacheClaim, error) {
	if !n.DiskQuotaEnabled() {
		return nil, nil
	}
	rows, err := n.readHandle().Query(`SELECT key,bytes,inodes FROM disk_cache
		WHERE owner=? AND kind='template' AND key GLOB 'template:*' AND phase!='committed'`, home)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var claims []DiskCacheClaim
	for rows.Next() {
		claim := DiskCacheClaim{node: n, kind: DiskCacheTemplate, owner: home}
		if err := rows.Scan(&claim.key, &claim.bytes, &claim.inodes); err != nil {
			return nil, err
		}
		if validSHA256(strings.TrimPrefix(claim.key, "template:")) {
			claims = append(claims, claim)
		}
	}
	return claims, rows.Err()
}

// ListCacheKeys returns reservations in any phase for this owner and key namespace.
func (n *NodeResources) ListCacheKeys(owner string, prefixes ...string) ([]string, error) {
	if !n.DiskQuotaEnabled() {
		return nil, nil
	}
	rows, err := n.readHandle().Query("SELECT key FROM disk_cache WHERE owner=?", owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		for _, prefix := range prefixes {
			if strings.HasPrefix(key, prefix) {
				keys = append(keys, key)
				break
			}
		}
	}
	return keys, rows.Err()
}

// ConfirmCacheAbsent removes a cache reservation only after the caller has
// proven the underlying directory/files and readers are absent.
func (n *NodeResources) ConfirmCacheAbsent(key, owner string) error {
	if n == nil || n.cfg.Disk == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	defer n.publishCapacityLocked()
	return n.confirmCacheAbsentLocked(key, owner)
}

func (n *NodeResources) confirmCacheAbsentLocked(key, owner string) error {
	select {
	case <-n.stop:
		return errors.New("node resource authority closed")
	default:
	}
	var actualOwner string
	var bytes, inodes, allocBytes, allocInodes int64
	err := n.db.QueryRow("SELECT owner,bytes,inodes,allocated_bytes,allocated_inodes FROM disk_cache WHERE key=?", key).Scan(&actualOwner, &bytes, &inodes, &allocBytes, &allocInodes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	if actualOwner != owner {
		return errors.New("disk cache reservation owner mismatch")
	}
	if _, err = n.db.Exec("DELETE FROM disk_cache WHERE key=?", key); err != nil {
		n.latchLedgerErrLocked(err)
		return err
	}
	n.committedCacheBytes = saturatingSub(n.committedCacheBytes, bytes)
	n.committedCacheInodes = saturatingSub(n.committedCacheInodes, inodes)
	n.unconsumedDiskBytes = saturatingSub(n.unconsumedDiskBytes, bytes-allocBytes)
	n.unconsumedDiskInodes = saturatingSub(n.unconsumedDiskInodes, inodes-allocInodes)
	n.drainLocked()
	return nil
}

// SetResidentGuestInodes records the verified guest ext4 inode ceiling for an
// active startup claim inside the ledger for observability/custody tracking.
func (c *StartupClaim) SetResidentGuestInodes(guestInodes int64) error {
	if c == nil || c.node == nil || c.node.cfg.Disk == nil || guestInodes <= 0 {
		return nil
	}
	if err := c.lockOperation(); err != nil {
		return err
	}
	defer c.endOperation()
	n := c.node
	defer n.mu.Unlock()
	if c.finished {
		return errors.New("startup claim already finished")
	}
	if guestInodes > n.cfg.Disk.MaxSandboxInodes {
		return fmt.Errorf("guest ext4 inode count %d exceeds configured sandbox inode limit %d", guestInodes, n.cfg.Disk.MaxSandboxInodes)
	}
	if guestInodes == c.guestInodes {
		return nil
	}
	if !c.nativeIntent {
		c.guestInodes, c.pendingGuestInodes = guestInodes, guestInodes
		return nil
	}
	n.mu.Unlock()
	err := n.batcher.Do(context.Background(), n.db, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE disk_resident SET guest_inodes=? WHERE sid=?", guestInodes, c.sid)
		return err
	})
	n.mu.Lock()
	if err != nil {
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
	} else {
		c.guestInodes = guestInodes
	}
	return err
}
