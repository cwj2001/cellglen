package worker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type diskNumericReader struct {
	*numericResources
	diskMu   sync.Mutex
	disk     diskFrame
	diskErr  error
	diskHook func() (diskFrame, error)
}

func newDiskNumericReader(df diskFrame) *diskNumericReader {
	return &diskNumericReader{numericResources: numericReader(), disk: df}
}

func (r *diskNumericReader) sample(now time.Time, runs map[string]*startingRun) resourceFrame {
	frame := r.numericResources.sample(now, runs)
	r.diskMu.Lock()
	hook, df, err := r.diskHook, r.disk, r.diskErr
	r.diskMu.Unlock()
	if hook != nil {
		df, err = hook()
	}
	if err != nil {
		frame.err = err
		return frame
	}
	frame.disk = df
	return frame
}

func testDiskConfig(root string) *DiskQuotaConfig {
	return &DiskQuotaConfig{
		Root:                  root,
		PoolBytes:             4 << 30,
		HeadroomBytes:         1 << 30,
		RecoveryReserveBytes:  1 << 30,
		InodePool:             256,
		HeadroomInodes:        100,
		RecoveryReserveInodes: 100,
		MaxSandboxDiskBytes:   1 << 30,
		MaxSandboxInodes:      4096,
		PerSandboxHostInodes:  64,
		CacheBudgetBytes:      2 << 30,
		CacheBudgetInodes:     64,
	}
}

func testDiskFrame() diskFrame {
	return diskFrame{
		observed:         true,
		totalBytes:       20 << 30,
		availBytes:       12 << 30,
		totalInodes:      100000,
		freeInodes:       50000,
		sameFS:           true,
		stateTotalBytes:  20 << 30,
		stateAvailBytes:  12 << 30,
		stateTotalInodes: 100000,
		stateFreeInodes:  50000,
	}
}

func openDiskNumeric(t *testing.T, stateDir string, diskCfg *DiskQuotaConfig, df diskFrame, policy MemoryPolicy) (*NodeResources, *diskNumericReader) {
	t.Helper()
	r := newDiskNumericReader(df)
	cfg := NodeResourceConfig{
		StateDir:        stateDir,
		MemoryPolicy:    policy,
		MemoryPoolBytes: 8 << 30,
		Disk:            diskCfg,
	}
	n, err := openNodeResources(cfg, r, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	n.mu.Lock()
	n.frame = r.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	return n, r
}

func makeExt4File(t *testing.T, path string, sizeBytes int64, inodes uint32) {
	t.Helper()
	mkfs, err := exec.LookPath("mkfs.ext4")
	if err != nil {
		for _, candidate := range []string{"/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"} {
			if _, statErr := os.Stat(candidate); statErr == nil {
				mkfs = candidate
				break
			}
		}
	}
	if mkfs != "" && sizeBytes >= 2<<20 {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.Truncate(sizeBytes); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(mkfs, "-q", "-F", "-N", fmt.Sprint(inodes), path).CombinedOutput(); err == nil {
			return
		} else {
			t.Logf("mkfs.ext4 fallback to synthetic ext4: %v: %s", err, out)
		}
	}
	// Deterministic synthetic ext4 superblock matching exact kernel invariants.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = f.Truncate(sizeBytes); err != nil {
		t.Fatal(err)
	}
	var sb [1024]byte
	const blockSize = 4096
	blocks := uint32(sizeBytes / blockSize)
	binary.LittleEndian.PutUint32(sb[0x00:0x04], inodes)
	binary.LittleEndian.PutUint32(sb[0x04:0x08], blocks)
	binary.LittleEndian.PutUint32(sb[0x0c:0x10], blocks/2)
	binary.LittleEndian.PutUint32(sb[0x10:0x14], inodes/2)
	binary.LittleEndian.PutUint32(sb[0x18:0x1c], 2) // 4096B blocks
	binary.LittleEndian.PutUint32(sb[0x20:0x24], blocks)
	binary.LittleEndian.PutUint32(sb[0x28:0x2c], inodes)
	binary.LittleEndian.PutUint16(sb[0x38:0x3a], 0xEF53)
	binary.LittleEndian.PutUint32(sb[0x4c:0x50], 1)
	binary.LittleEndian.PutUint16(sb[0x58:0x5a], 256)
	if _, err = f.WriteAt(sb[:], 1024); err != nil {
		t.Fatal(err)
	}
}

func TestDiskQuotaConfigValidation(t *testing.T) {
	base := func() NodeResourceConfig {
		return NodeResourceConfig{
			StateDir: "/var/lib/cellglen/resources",
			Disk:     testDiskConfig("/srv/cellglen/fc"),
		}
	}
	if _, err := NormalizeResourceConfigFields(base()); err != nil {
		t.Fatalf("valid disk quota config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*DiskQuotaConfig){
		"relative-root":           func(d *DiskQuotaConfig) { d.Root = "srv/fc" },
		"slash-root":              func(d *DiskQuotaConfig) { d.Root = "/" },
		"unclean-root":            func(d *DiskQuotaConfig) { d.Root = "/srv/cellglen/../fc" },
		"zero-pool":               func(d *DiskQuotaConfig) { d.PoolBytes = 0 },
		"zero-headroom":           func(d *DiskQuotaConfig) { d.HeadroomBytes = 0 },
		"zero-recovery":           func(d *DiskQuotaConfig) { d.RecoveryReserveBytes = 0 },
		"zero-inode-pool":         func(d *DiskQuotaConfig) { d.InodePool = 0 },
		"zero-headroom-inodes":    func(d *DiskQuotaConfig) { d.HeadroomInodes = 0 },
		"zero-recovery-inodes":    func(d *DiskQuotaConfig) { d.RecoveryReserveInodes = 0 },
		"unaligned-max-disk":      func(d *DiskQuotaConfig) { d.MaxSandboxDiskBytes = (1 << 20) + 1 },
		"max-disk-exceeds-pool":   func(d *DiskQuotaConfig) { d.MaxSandboxDiskBytes = d.PoolBytes + (1 << 20) },
		"zero-max-inodes":         func(d *DiskQuotaConfig) { d.MaxSandboxInodes = 0 },
		"huge-max-inodes":         func(d *DiskQuotaConfig) { d.MaxSandboxInodes = math.MaxUint32 + 1 },
		"low-host-inodes":         func(d *DiskQuotaConfig) { d.PerSandboxHostInodes = MinSandboxHostInodes - 1 },
		"host-inodes-exceed-pool": func(d *DiskQuotaConfig) { d.PerSandboxHostInodes = d.InodePool + 1 },
		"zero-cache-bytes":        func(d *DiskQuotaConfig) { d.CacheBudgetBytes = 0 },
		"zero-cache-inodes":       func(d *DiskQuotaConfig) { d.CacheBudgetInodes = 0 },
		"byte-reserve-overflow":   func(d *DiskQuotaConfig) { d.HeadroomBytes = math.MaxInt64; d.RecoveryReserveBytes = 1 },
		"inode-budget-overflow":   func(d *DiskQuotaConfig) { d.InodePool = math.MaxInt64; d.CacheBudgetInodes = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			mutate(cfg.Disk)
			if _, err := NormalizeResourceConfigFields(cfg); err == nil {
				t.Fatalf("invalid disk config %s accepted", name)
			}
		})
	}
}

func TestDiskAndInodeAdmissionRefusesBeforeOvercommit(t *testing.T) {
	root := t.TempDir()
	diskCfg := testDiskConfig(root)
	diskCfg.PoolBytes = 2 << 30 // fits exactly 2 x 1 GiB sandboxes
	diskCfg.InodePool = 192     // fits 3 x 64 host inodes
	n, reader := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), diskCfg, testDiskFrame(), Guaranteed)

	// Legacy zero-disk Acquire/Admission must fail closed on a disk-quota pool.
	if _, err := n.Acquire(context.Background(), "legacy-bypass", root, 1000, 512<<20); err == nil {
		t.Fatal("legacy Acquire bypassed disk quota")
	}
	if a := n.Admission(1000, 512<<20); a.Accepting {
		t.Fatalf("legacy Admission accepted without disk demand: %+v", a)
	}
	// Demand exceeding MaxSandboxDiskBytes refuses immediately.
	if _, err := n.AcquireWithDisk(context.Background(), "too-big", root, 1000, 512<<20, 2<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("demand exceeding MaxSandboxDiskBytes was not refused: %v", err)
	}

	// Admit 2 sandboxes filling PoolBytes (2 GiB).
	c1, err := n.AcquireWithDisk(context.Background(), "sb-1", root, 500, 256<<20, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err = c1.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err = c1.Finish(true, true); err != nil {
		t.Fatal(err)
	}
	c2, err := n.AcquireWithDisk(context.Background(), "sb-2", root, 500, 256<<20, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err = c2.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err = c2.Finish(true, true); err != nil {
		t.Fatal(err)
	}

	// 3rd sandbox must be refused immediately (PoolBytes exhausted).
	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); a.Accepting || a.AvailableDiskBytes != 0 {
		t.Fatalf("full disk pool still advertised accepting: %+v", a)
	}
	if _, err := n.AcquireWithDisk(context.Background(), "sb-3", root, 500, 256<<20, 1<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("over-pool sandbox was not refused: %v", err)
	}

	// Release sb-2; now test physical statfs headroom + recovery reserve gate.
	if err = n.ConfirmAbsent("sb-2", root); err != nil {
		t.Fatal(err)
	}
	// Only 1 GiB committed (unconsumed=1 GiB), H=1 GiB, E=1 GiB.
	// Drop fs availBytes to 3.5 GiB -> avail - H - E - U = 3.5 - 1 - 1 - 1 = 0.5 GiB < 1 GiB!
	df := testDiskFrame()
	df.availBytes = (3 << 30) + (512 << 20)
	reader.diskMu.Lock()
	reader.disk = df
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()

	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); a.Accepting || a.AvailableDiskBytes != 512<<20 {
		t.Fatalf("headroom/reserve gate failed: %+v", a)
	}
	if _, err := n.AcquireWithDisk(context.Background(), "sb-headroom", root, 500, 256<<20, 1<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("physical headroom exhaustion admitted sandbox: %v", err)
	}

	// Restore byte space, exhaust host free inodes via H_inodes + E_inodes + U_inodes.
	// sb-1 holds 64 unconsumed inodes; H=100, E=100; set freeInodes = 300 -> 300 - 200 - 64 = 36 < 64.
	df = testDiskFrame()
	df.freeInodes = 300
	reader.diskMu.Lock()
	reader.disk = df
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()

	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); a.Accepting || a.AvailableDiskInodes != 36 {
		t.Fatalf("inode headroom gate failed: %+v", a)
	}
	if _, err := n.AcquireWithDisk(context.Background(), "sb-inodes", root, 500, 256<<20, 1<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("host inode exhaustion admitted sandbox: %v", err)
	}

	// Separate stateDir filesystem below recovery reserve must also refuse.
	df = testDiskFrame()
	df.sameFS = false
	df.stateAvailBytes = diskCfg.RecoveryReserveBytes - 1
	reader.diskMu.Lock()
	reader.disk = df
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()

	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); a.Accepting || !strings.Contains(a.Reason, "recovery reserve") {
		t.Fatalf("low state filesystem recovery reserve did not refuse: %+v", a)
	}
	if _, err := n.AcquireWithDisk(context.Background(), "sb-state-low", root, 500, 256<<20, 1<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("low state filesystem recovery reserve admitted sandbox: %v", err)
	}

	// Verify cleanup releases all disk/inode custody.
	if err = n.ConfirmAbsent("sb-1", root); err != nil {
		t.Fatal(err)
	}
	st := n.Status()
	if st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 || st.PendingDiskBytes != 0 || st.PendingDiskInodes != 0 {
		t.Fatalf("ConfirmAbsent left leaked disk commitments: %+v", st)
	}
}

func TestOverlayDiskQuotaSeparatesRootfsFromPrivateStorage(t *testing.T) {
	root := t.TempDir()
	cfg := testDiskConfig(root)
	const extra = 4096 + 73 // decoded page and compressed parent
	cfg.PoolBytes = cfg.MaxSandboxDiskBytes + extra
	n, _ := openDiskNumeric(t, filepath.Join(root, "state"), cfg, testDiskFrame(), Guaranteed)
	acquire := func(rootfs, private int64) (*StartupClaim, error) {
		return n.acquireWithDisk(t.Context(), "vm", root, 1, 500, 256<<20, rootfs, private, cfg.PerSandboxHostInodes+2, cfg.MaxSandboxInodes)
	}
	if a := n.AdmissionWithDisk(500, 256<<20, cfg.MaxSandboxDiskBytes+1, cfg.PerSandboxHostInodes); a.Accepting || !strings.Contains(a.Reason, "maxSandboxDiskBytes") {
		t.Fatalf("oversized rootfs advertised despite free physical capacity: %+v", a)
	}
	if _, err := acquire(cfg.MaxSandboxDiskBytes+1, 0); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("oversized rootfs admitted: %v", err)
	}
	if _, err := acquire(cfg.MaxSandboxDiskBytes, extra+1); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("private storage exceeded node pool: %v", err)
	}
	claim, err := acquire(cfg.MaxSandboxDiskBytes, extra)
	fcMust(t, err)
	defer claim.Finish(false, false)
	var bytes, host, guest int64
	fcMust(t, n.readHandle().QueryRow("SELECT disk_bytes,disk_inodes,guest_inodes FROM disk_resident WHERE sid='vm'").Scan(&bytes, &host, &guest))
	if bytes != cfg.PoolBytes || host != cfg.PerSandboxHostInodes+2 || guest != cfg.MaxSandboxInodes {
		t.Fatalf("wrong private storage reservation: bytes=%d host=%d guest=%d", bytes, host, guest)
	}
	if s := n.Status(); s.CommittedDiskBytes != cfg.PoolBytes || s.AvailableDiskBytes != 0 {
		t.Fatalf("private storage not fully charged: %+v", s)
	}
}

func TestDiskInodePoolExhaustionRefusesBeforeOvercommit(t *testing.T) {
	root := t.TempDir()
	diskCfg := testDiskConfig(root)
	diskCfg.PoolBytes = 4 << 30
	diskCfg.InodePool = 128 // fits exactly 2 x 64 host inodes even though bytes fit 4
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), diskCfg, testDiskFrame(), MeasuredHeadroom)

	for _, sid := range []string{"ino-1", "ino-2"} {
		c, err := n.AcquireWithDisk(context.Background(), sid, root, 500, 256<<20, 1<<30, 64)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.BeginNative(); err != nil {
			t.Fatal(err)
		}
		if err = c.Finish(true, true); err != nil {
			t.Fatal(err)
		}
	}
	// Notice MeasuredHeadroom released RAM charge on ready, yet MUST retain full disk bytes & inodes!
	st := n.Status()
	if st.CommittedMemoryBytes != 0 || st.CommittedDiskBytes != 2<<30 || st.CommittedDiskInodes != 128 {
		t.Fatalf("measured-headroom ready dropped disk/inode commitments: %+v", st)
	}
	if _, err := n.AcquireWithDisk(context.Background(), "ino-3", root, 500, 256<<20, 1<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("inode pool overflow admitted 3rd sandbox: %v", err)
	}
}

func TestBatchDiskReadsWhileWriterAndAdmissionAreBusy(t *testing.T) {
	root := t.TempDir()
	cfg := testDiskConfig(root)
	n, _ := openDiskNumeric(t, filepath.Join(root, "state"), cfg, testDiskFrame(), Guaranteed)
	key := "template:" + strings.Repeat("a", 64)
	claim, err := n.ReserveCache(t.Context(), key, DiskCacheTemplate, root, 4096, 1)
	fcMust(t, err)
	defer claim.Release()
	writer, err := n.db.Conn(t.Context())
	fcMust(t, err)
	defer writer.Close()
	n.mu.Lock()
	defer n.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		if a := n.AdmissionWithDisk(500, 256<<20, cfg.MaxSandboxDiskBytes, cfg.PerSandboxHostInodes); !a.Accepting {
			done <- fmt.Errorf("healthy disk admission refused: %+v", a)
			return
		}
		keys, err := n.ListCacheKeys(root, "template:")
		if err != nil || !slices.Equal(keys, []string{key}) {
			done <- fmt.Errorf("cache keys %v: %v", keys, err)
			return
		}
		pending, err := n.pendingTemplateClaims(root)
		if err != nil || len(pending) != 1 || pending[0].key != key || pending[0].bytes != 4096 {
			done <- fmt.Errorf("missing pending template claim: %v", err)
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		fcMust(t, err)
	case <-time.After(time.Second):
		t.Fatal("disk reads waited for the admission mutex or SQLite writer")
	}
}

func TestDiskCacheKeysScopePersistedReservations(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	cfg := testDiskConfig(root)
	n, _ := openDiskNumeric(t, state, cfg, testDiskFrame(), Guaranteed)
	for key, owner := range map[string]string{"tplstage-current": root, "template-source:legacy": root, "snapshot:other": root, "tplstage-foreign": other} {
		claim, err := n.ReserveCache(t.Context(), key, DiskCacheTemplate, owner, 4096, 1)
		fcMust(t, err)
		if key == "template-source:legacy" {
			fcMust(t, claim.Commit(0, 1))
		}
	}
	fcMust(t, n.Close())
	reopened, _ := openDiskNumeric(t, state, cfg, testDiskFrame(), Guaranteed)
	keys, err := reopened.ListCacheKeys(root, "tplstage-", "template-source:")
	fcMust(t, err)
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"template-source:legacy", "tplstage-current"}) {
		t.Fatalf("wrong persisted source reservations: %v", keys)
	}
}

func TestUnknownDiskAndCacheCustodySurvivesRestartAndBlocksOvercommit(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	diskCfg := testDiskConfig(root)
	diskCfg.PoolBytes = 1 << 30
	diskCfg.CacheBudgetBytes = 1 << 30
	diskCfg.CacheBudgetInodes = 16

	r1 := newDiskNumericReader(testDiskFrame())
	n1, err := openNodeResources(NodeResourceConfig{
		StateDir:        stateDir,
		MemoryPolicy:    Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, r1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	n1.mu.Lock()
	n1.frame = r1.sample(time.Now(), n1.starting)
	n1.publishCapacityLocked()
	n1.mu.Unlock()

	// Enter native mutation intent and fail -> UNKNOWN disk + RAM custody.
	claim, err := n1.AcquireWithDisk(context.Background(), "unknown-sb", root, 500, 256<<20, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err = claim.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err = claim.Finish(true, false); err != nil {
		t.Fatal(err)
	}
	// Reserve a snapshot cache and leave it UNKNOWN as well.
	cacheClaim, err := n1.ReserveCache(context.Background(), "snapshot:unknown-snap", DiskCacheSnapshot, root, 1<<30, 16)
	if err != nil {
		t.Fatal(err)
	}
	if err = cacheClaim.MarkUnknown("interrupted-snapshot"); err != nil {
		t.Fatal(err)
	}
	if err = n1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening WITHOUT Disk config must fail closed.
	if bad, err := openNodeResources(NodeResourceConfig{StateDir: stateDir, MemoryPolicy: Guaranteed, MemoryPoolBytes: 4 << 30}, numericReader(), time.Hour); err == nil {
		bad.Close()
		t.Fatal("disk-enrolled pool reopened without disk config")
	}

	// Retained sandbox custody must prevent an explicit disk pool shrink.
	shrunk := cloneDiskQuotaConfig(diskCfg)
	shrunk.PoolBytes = 512 << 20
	shrunk.MaxSandboxDiskBytes = 512 << 20
	if bad, err := openNodeResources(NodeResourceConfig{StateDir: stateDir, MemoryPolicy: Guaranteed, MemoryPoolBytes: 4 << 30, Disk: shrunk}, newDiskNumericReader(testDiskFrame()), time.Hour); err == nil {
		bad.Close()
		t.Fatal("disk pool explicit shrink accepted")
	}

	// Reopen with same config: UNKNOWN disk & cache custody must survive intact.
	r2 := newDiskNumericReader(testDiskFrame())
	n2, err := openNodeResources(NodeResourceConfig{
		StateDir:        stateDir,
		MemoryPolicy:    Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, r2, time.Hour)
	if err != nil {
		t.Fatalf("failed to reopen disk-enrolled authority: %v", err)
	}
	defer n2.Close()
	n2.mu.Lock()
	n2.frame = r2.sample(time.Now(), n2.starting)
	n2.publishCapacityLocked()
	n2.mu.Unlock()

	retained, err := n2.HasResponsibility()
	if err != nil || !retained {
		t.Fatalf("UNKNOWN disk/cache custody lost after reopen: retained=%t err=%v", retained, err)
	}
	st := n2.Status()
	if st.CommittedDiskBytes != 1<<30 || st.CommittedDiskInodes != 64 || st.CommittedCacheBytes != 1<<30 || st.CommittedCacheInodes != 16 {
		t.Fatalf("reopened commitments mismatch: %+v", st)
	}
	if _, err = n2.AcquireWithDisk(context.Background(), "second-sb", root, 500, 256<<20, 1<<30, 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("new sandbox bypassed UNKNOWN disk custody after reopen: %v", err)
	}
	if _, err = n2.ReserveCache(context.Background(), "snapshot:second", DiskCacheSnapshot, root, 1<<20, 1); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("new cache bypassed UNKNOWN cache custody after reopen: %v", err)
	}

	// Settle UNKNOWN sandbox and UNKNOWN cache -> capacity and quiescence restored.
	if err = n2.ConfirmAbsent("unknown-sb", root); err != nil {
		t.Fatal(err)
	}
	if retained, err = n2.HasResponsibility(); err != nil || !retained {
		t.Fatalf("UNKNOWN snapshot cache should still retain responsibility: retained=%t err=%v", retained, err)
	}
	if err = n2.ConfirmCacheAbsent("snapshot:unknown-snap", root); err != nil {
		t.Fatal(err)
	}
	if retained, err = n2.HasResponsibility(); err != nil || retained {
		t.Fatalf("settled pool still reports responsibility: retained=%t err=%v", retained, err)
	}
	next, err := n2.AcquireWithDisk(context.Background(), "after-settle", root, 500, 256<<20, 1<<30, 64)
	if err != nil {
		t.Fatalf("admission did not recover after settling UNKNOWN custody: %v", err)
	}
	if err = next.Finish(false, false); err != nil {
		t.Fatal(err)
	}
}

func TestDiskQuotaShrinkRetainsAllCacheReservations(t *testing.T) {
	const cacheBytes, cacheInodes = 512 << 20, 32
	for _, tc := range []struct {
		name              string
		byteGap, inodeGap int64
	}{
		{name: "exact fit"},
		{name: "one byte short", byteGap: 1},
		{name: "one inode short", inodeGap: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, state := t.TempDir(), filepath.Join(t.TempDir(), "state")
			original := testDiskConfig(root)
			first, _ := openDiskNumeric(t, state, original, testDiskFrame(), Guaranteed)
			id := first.Identity()
			if _, err := first.db.Exec(`INSERT INTO disk_cache
				(key,kind,owner,bytes,inodes,allocated_bytes,allocated_inodes,phase) VALUES
				('a','template',?,134217728,8,134217728,8,'committed'),
				('b','snapshot',?,134217728,8,0,0,'unknown'),
				('c','staging',?,134217728,8,0,0,'reserving'),
				('d','snapshot',?,134217728,8,0,0,'removing')`, root, root, root, root); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			smaller := *original
			smaller.PoolBytes, smaller.InodePool = 2<<30, 128
			smaller.CacheBudgetBytes, smaller.CacheBudgetInodes = cacheBytes-tc.byteGap, cacheInodes-tc.inodeGap
			var n *NodeResources
			var want DiskQuotaConfig
			if tc.byteGap == 0 && tc.inodeGap == 0 {
				frame := testDiskFrame()
				frame.totalBytes, frame.availBytes = 4608<<20, 4<<30
				frame.totalInodes, frame.freeInodes = 360, 336
				frame.stateTotalBytes, frame.stateAvailBytes = frame.totalBytes, frame.availBytes
				frame.stateTotalInodes, frame.stateFreeInodes = frame.totalInodes, frame.freeInodes
				n, _ = openDiskNumeric(t, state, &smaller, frame, Guaranteed)
				want = smaller
				if _, err := n.ReserveCache(t.Context(), "extra", DiskCacheSnapshot, root, 1, 1); !errors.Is(err, ErrResourceUnavailable) {
					t.Fatalf("retained reservations failed to consume the smaller budgets: %v", err)
				}
				if err := n.Close(); err != nil {
					t.Fatal(err)
				}
				// The smaller policy is durable, so a subsequent physical
				// drop below it still permits reopening to settle custody.
				frame.totalBytes--
				n, _ = openDiskNumeric(t, state, &smaller, frame, Guaranteed)
			} else {
				cfg := NodeResourceConfig{StateDir: state, MemoryPolicy: MeasuredHeadroom, MemoryPoolBytes: 4 << 30, Disk: &smaller}
				bad, err := openNodeResources(cfg, newDiskNumericReader(testDiskFrame()), time.Hour)
				if err == nil {
					bad.Close()
					t.Fatal("shrink discarded cache promises to fit smaller budgets")
				}
				if !strings.Contains(err.Error(), "retaining all cache reservations") {
					t.Fatalf("unsafe cache shrink failed for the wrong reason: %v", err)
				}
				// Read the committed ledger before another explicit assignment
				// could hide a partially applied memory shrink.
				db, err := OpenSQLiteWALReader(url.URL{Scheme: "file", Path: filepath.Join(state, "resources.sqlite")})
				if err != nil {
					t.Fatal(err)
				}
				var mode MemoryPolicy
				var pool int64
				err = db.QueryRow("SELECT mode,pool FROM policy WHERE id=1").Scan(&mode, &pool)
				db.Close()
				if err != nil || mode != Guaranteed || pool != 8<<30 {
					t.Fatalf("cache rejection partially committed memory policy %s/%d: %v", mode, pool, err)
				}
				n, _ = openDiskNumeric(t, state, original, testDiskFrame(), Guaranteed)
				want = *original
			}
			s := n.Status()
			if n.Identity() != id || s.DiskPoolBytes != want.PoolBytes || s.DiskInodePool != want.InodePool ||
				s.CacheBudgetBytes != want.CacheBudgetBytes || s.CacheBudgetInodes != want.CacheBudgetInodes ||
				s.CommittedCacheBytes != cacheBytes || s.CommittedCacheInodes != cacheInodes {
				t.Fatalf("pool identity, ceilings, or cache commitments changed unexpectedly: %+v", s)
			}
			keys, err := n.ListCacheKeys(root, "")
			slices.Sort(keys)
			if err != nil || !slices.Equal(keys, []string{"a", "b", "c", "d"}) {
				t.Fatalf("cache custody changed: keys=%v err=%v", keys, err)
			}
		})
	}
}

func TestDiskQuotaReopenPolicyRejectsUnsafeShrink(t *testing.T) {
	for _, tc := range []struct {
		name, custody, wantError string
		replaceRoot              bool
		change                   func(*DiskQuotaConfig, *diskFrame)
	}{
		{
			name: "bytes with resident only", custody: "resident", wantError: "requires draining",
			change: func(p *DiskQuotaConfig, _ *diskFrame) { p.PoolBytes-- },
		},
		{
			name: "inodes with orphan disk reservation", custody: "disk orphan", wantError: "requires draining",
			change: func(p *DiskQuotaConfig, _ *diskFrame) { p.InodePool-- },
		},
		{
			name: "cache bytes with orphan runtime CPU intent", custody: "runtime CPU orphan", wantError: "requires draining",
			change: func(p *DiskQuotaConfig, _ *diskFrame) { p.CacheBudgetBytes-- },
		},
		{
			name: "cache inodes with resident only", custody: "resident", wantError: "requires draining",
			change: func(p *DiskQuotaConfig, _ *diskFrame) { p.CacheBudgetInodes-- },
		},
		{
			name: "per-sandbox limit with orphan disk reservation", custody: "disk orphan", wantError: "changing per-sandbox disk/inode limits",
			change: func(p *DiskQuotaConfig, _ *diskFrame) { p.PerSandboxHostInodes-- },
		},
		{
			name: "byte frame too small", custody: "drained", wantError: "backing filesystem total minus",
			change: func(p *DiskQuotaConfig, df *diskFrame) {
				p.PoolBytes = 2 << 30
				df.totalBytes = 6<<30 - 1
			},
		},
		{
			name: "inode frame too small", custody: "drained", wantError: "backing filesystem total inodes",
			change: func(p *DiskQuotaConfig, df *diskFrame) {
				p.InodePool = 128
				df.totalInodes = 391
			},
		},
		{
			name: "state frame too small", custody: "drained", wantError: "stateDir filesystem total capacity",
			change: func(p *DiskQuotaConfig, df *diskFrame) {
				p.PoolBytes--
				df.sameFS, df.stateTotalBytes = false, 1<<30-1
			},
		},
		{
			name: "changed root path", custody: "drained", wantError: "root path differs",
			change: func(p *DiskQuotaConfig, _ *diskFrame) {
				p.PoolBytes--
				p.Root = filepath.Dir(p.Root)
			},
		},
		{
			name: "replaced backing root", custody: "drained", wantError: "mount identity changed", replaceRoot: true,
			change: func(p *DiskQuotaConfig, _ *diskFrame) { p.PoolBytes-- },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, state := t.TempDir(), filepath.Join(t.TempDir(), "state")
			original := testDiskConfig(root)
			n, _ := openDiskNumeric(t, state, original, testDiskFrame(), Guaranteed)
			seedPolicyChangeCustody(t, n, tc.custody)
			if err := n.Close(); err != nil {
				t.Fatal(err)
			}
			if tc.replaceRoot {
				if err := os.Rename(root, root+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			}
			next, frame := *original, testDiskFrame()
			tc.change(&next, &frame)
			cfg := NodeResourceConfig{StateDir: state, MemoryPoolBytes: 8 << 30, Disk: &next}
			bad, err := openNodeResources(cfg, newDiskNumericReader(frame), time.Hour)
			if err == nil {
				bad.Close()
				t.Fatal("unsafe disk policy change was accepted")
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("unsafe disk policy change failed for the wrong reason: %v", err)
			}
			db, err := OpenSQLiteWALReader(url.URL{Scheme: "file", Path: filepath.Join(state, "resources.sqlite")})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var stored DiskQuotaConfig
			err = db.QueryRow(`SELECT pool_bytes,inode_pool,cache_budget_bytes,cache_budget_inodes FROM disk_policy WHERE id=1`).
				Scan(&stored.PoolBytes, &stored.InodePool, &stored.CacheBudgetBytes, &stored.CacheBudgetInodes)
			if err != nil || stored.PoolBytes != original.PoolBytes || stored.InodePool != original.InodePool ||
				stored.CacheBudgetBytes != original.CacheBudgetBytes || stored.CacheBudgetInodes != original.CacheBudgetInodes {
				t.Fatalf("rejected shrink changed persisted disk policy: %+v, %v", stored, err)
			}
		})
	}
}

func TestDiskQuotaExpansionStillWorksWithRetainedSandbox(t *testing.T) {
	root, state := t.TempDir(), filepath.Join(t.TempDir(), "state")
	original := testDiskConfig(root)
	first, _ := openDiskNumeric(t, state, original, testDiskFrame(), Guaranteed)
	c, err := first.AcquireWithDisk(t.Context(), "retained", root, 500, 256<<20, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Finish(true, false); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	expanded := *original
	expanded.PoolBytes, expanded.InodePool = 5<<30, 512
	expanded.CacheBudgetBytes, expanded.CacheBudgetInodes = 3<<30, 128
	reopened, _ := openDiskNumeric(t, state, &expanded, testDiskFrame(), Guaranteed)
	s := reopened.Status()
	if reopened.Identity() != first.Identity() || s.CommittedDiskBytes != 1<<30 || s.CommittedDiskInodes != 64 ||
		s.DiskPoolBytes != 5<<30 || s.DiskInodePool != 512 || s.CacheBudgetBytes != 3<<30 || s.CacheBudgetInodes != 128 {
		t.Fatalf("expansion changed identity or custody, or failed to increase ceilings: %+v", s)
	}
}

func TestConcurrentDiskAndCacheAdmissionContention(t *testing.T) {
	root := t.TempDir()
	diskCfg := testDiskConfig(root)
	diskCfg.PoolBytes = 4 << 30
	diskCfg.InodePool = 256 // exactly 4 sandboxes at 1 GiB / 64 inodes
	diskCfg.CacheBudgetBytes = 2 << 30
	diskCfg.CacheBudgetInodes = 32 // exactly 2 caches at 1 GiB / 16 inodes

	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), diskCfg, testDiskFrame(), Guaranteed)

	const workers = 24
	var admitted atomic.Int32
	var refused atomic.Int32
	var wg sync.WaitGroup
	claims := make(chan *StartupClaim, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := fmt.Sprintf("conc-%02d", idx)
			c, err := n.AcquireWithDisk(context.Background(), sid, root, 100, 128<<20, 1<<30, 64)
			if err != nil {
				if errors.Is(err, ErrResourceUnavailable) {
					refused.Add(1)
					return
				}
				t.Errorf("unexpected AcquireWithDisk error for %s: %v", sid, err)
				return
			}
			admitted.Add(1)
			claims <- c
		}(i)
	}
	wg.Wait()
	close(claims)

	if admitted.Load() != 4 || refused.Load() != workers-4 {
		t.Fatalf("concurrent sandbox admission over/under-committed: admitted=%d refused=%d", admitted.Load(), refused.Load())
	}
	st := n.Status()
	if st.CommittedDiskBytes != 4<<30 || st.CommittedDiskInodes != 256 || st.PendingDiskBytes != 4<<30 || st.PendingDiskInodes != 256 {
		t.Fatalf("unexpected concurrent disk commitments: %+v", st)
	}
	for c := range claims {
		if err := c.Finish(false, false); err != nil {
			t.Fatal(err)
		}
	}
	st = n.Status()
	if st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 || st.PendingDiskBytes != 0 || st.PendingDiskInodes != 0 {
		t.Fatalf("concurrent finish leaked disk commitments: %+v", st)
	}

	// Concurrent cache budget contention.
	var cacheAdmitted atomic.Int32
	var cacheRefused atomic.Int32
	cacheClaims := make(chan *DiskCacheClaim, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("snapshot:conc-%02d", idx)
			cc, err := n.ReserveCache(context.Background(), key, DiskCacheSnapshot, root, 1<<30, 16)
			if err != nil {
				if errors.Is(err, ErrResourceUnavailable) {
					cacheRefused.Add(1)
					return
				}
				t.Errorf("unexpected ReserveCache error for %s: %v", key, err)
				return
			}
			cacheAdmitted.Add(1)
			cacheClaims <- cc
		}(i)
	}
	wg.Wait()
	close(cacheClaims)
	if cacheAdmitted.Load() != 2 || cacheRefused.Load() != workers-2 {
		t.Fatalf("concurrent cache admission over/under-committed: admitted=%d refused=%d", cacheAdmitted.Load(), cacheRefused.Load())
	}
	for cc := range cacheClaims {
		if err := cc.Release(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCacheUnconsumedPromiseDoesNotDoubleSubtractCommittedNonSharedBytes(t *testing.T) {
	root := t.TempDir()
	diskCfg := testDiskConfig(root)
	diskCfg.PoolBytes = 2 << 30
	diskCfg.CacheBudgetBytes = 2 << 30
	diskCfg.HeadroomBytes = 1 << 30
	diskCfg.RecoveryReserveBytes = 1 << 30

	// Suppose fs avail is 4 GiB -> avail - H - E = 2 GiB.
	df := testDiskFrame()
	df.availBytes = 4 << 30
	n, reader := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), diskCfg, df, Guaranteed)

	// Reserve 1 GiB non-shared cache file (unconsumed = 1 GiB -> remaining fs = 1 GiB).
	cc, err := n.ReserveCache(context.Background(), "staging:exp-1", DiskCacheStaging, root, 1<<30, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Suppose the file wrote 1 GiB to disk, reducing statfs.Bavail from 4 GiB -> 3 GiB,
	// and Commit records C = 1 GiB so U = B - C = 0 (not subtracted twice!).
	if err = cc.Commit(1<<30, 2); err != nil {
		t.Fatal(err)
	}
	df.availBytes = 3 << 30
	reader.diskMu.Lock()
	reader.disk = df
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()

	// Remaining physical budget must still be 3 - 1 - 1 - 0 = 1 GiB (not 0!).
	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); !a.Accepting || a.AvailableDiskBytes != 1<<30 {
		t.Fatalf("committed non-shared cache bytes were double-subtracted: %+v", a)
	}
	// Meanwhile cache budget ceiling STILL charges full 1 GiB against CacheBudgetBytes (2 GiB -> 1 GiB left).
	obs := n.ObserveCapacity(context.Background())
	if obs.Disk == nil || obs.Disk.CacheCommittedBytes != 1<<30 || obs.Disk.CacheAvailableBytes != 1<<30 {
		t.Fatalf("unexpected cache capacity observation: %+v", obs.Disk)
	}
	if err = cc.Release(); err != nil {
		t.Fatal(err)
	}
}

func TestDiskCacheClaimShrinkReclaimsByteBudget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	cfg := testDiskConfig(root)
	df := testDiskFrame()
	df.availBytes = 4 << 30 // 2 GiB of headroom above the reserves, matching the cache budget.
	n, _ := openDiskNumeric(t, stateDir, cfg, df, Guaranteed)

	const key = "snapshot:shrink"
	cc, err := n.ReserveCache(ctx, key, DiskCacheSnapshot, root, 1536<<20, 4)
	if err != nil {
		t.Fatal(err)
	}
	checkBudget := func(committed, available int64) {
		t.Helper()
		obs := n.ObserveCapacity(ctx)
		if d := obs.Disk; obs.Availability != "available" || d == nil || d.CacheCommittedBytes != committed ||
			d.CacheCommittedInodes != 4 || d.CacheAvailableBytes != available || d.AvailableBytes != available {
			t.Fatalf("expected %d committed and %d available cache/physical bytes with 4 committed inodes: %+v", committed, available, obs)
		}
	}
	checkBudget(1536<<20, 512<<20)
	const nextKey = "snapshot:fits-after-shrink"
	if _, err = n.ReserveCache(ctx, nextKey, DiskCacheSnapshot, root, 1<<30, 4); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("reservation should exceed both remaining budgets before shrink: %v", err)
	}
	if err = cc.Shrink(768 << 20); err != nil {
		t.Fatal(err)
	}
	checkBudget(768<<20, 1280<<20)
	next, err := n.ReserveCache(ctx, nextKey, DiskCacheSnapshot, root, 1<<30, 4)
	if err != nil {
		t.Fatalf("shrink did not free both budgets: %v", err)
	}
	if err = next.Release(); err != nil {
		t.Fatal(err)
	}

	if err = cc.Commit(512<<20, 2); err != nil {
		t.Fatal(err)
	}
	if err = cc.Shrink(640 << 20); err != nil {
		t.Fatal(err)
	}
	checkBudget(640<<20, 1408<<20)
	if err = cc.Shrink(256 << 20); err != nil {
		t.Fatalf("shrink below committed allocated bytes failed: %v", err)
	}
	// Shrinking below allocated bytes frees only the remaining 128 MiB
	// unconsumed promise; it must not credit free space statfs hasn't seen.
	checkBudget(256<<20, 1536<<20)
	for range 2 {
		if err = cc.Shrink(0); err != nil {
			t.Fatal(err)
		}
		checkBudget(1, 1536<<20)
	}

	if err = n.Close(); err != nil {
		t.Fatal(err)
	}
	if err = cc.Shrink(0); err == nil {
		t.Fatal("shrink succeeded on a closed authority")
	}
	// Model the same physical footprint on the first statfs observation after
	// reopen as was conservatively deducted from the previous cached frame.
	df.availBytes -= 512 << 20
	df.freeInodes -= 2
	n, _ = openDiskNumeric(t, stateDir, cfg, df, Guaranteed)
	checkBudget(1, 1536<<20)
	if err = n.ConfirmCacheAbsent(key, root); err != nil {
		t.Fatal(err)
	}
	if s := n.Status(); s.CommittedCacheBytes != 0 || s.CommittedCacheInodes != 0 {
		t.Fatalf("removing the reopened claim leaked quota: %+v", s)
	}
}

func TestDiskCacheReservationsRequireHealthyLedgerReads(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), testDiskConfig(root), testDiskFrame(), Guaranteed)

	const existingKey, newKey, snapshotKey = "staging:existing", "staging:fresh", "snapshot:fresh"
	existing, err := n.ReserveCache(ctx, existingKey, DiskCacheStaging, root, 64, 1)
	fcMust(t, err)

	const ledgerUnavailable = "node resource ledger unavailable"
	withLedgerProbeFailure(t, &n.readDB, func() error { return errors.New("diagnostic reader unavailable") }, func() {
		if s := n.Status(); s.Reason != ledgerUnavailable {
			t.Fatalf("Status did not report the read failure: %+v", s)
		}
	})
	// Restore the reader without sampling: the writer is healthy, but new
	// reservation or recovery claims must wait for a healthy observation.
	if claim, err := n.ReserveCache(ctx, snapshotKey, DiskCacheSnapshot, root, 64, 1); claim != nil || err == nil || err.Error() != ledgerUnavailable {
		t.Errorf("ReserveCache returned claim=%v, error=%v during the read fence", claim, err)
	}
	for _, key := range []string{newKey, existingKey} {
		if claim, err := n.EnsureStagingCache(ctx, key, root, 64, 1); claim != nil || err == nil || err.Error() != ledgerUnavailable {
			t.Errorf("EnsureStagingCache(%q) returned claim=%v, error=%v during the read fence", key, claim, err)
		}
	}

	fcMust(t, existing.Commit(32, 1))
	fcMust(t, n.ConfirmCacheAbsent(existingKey, root))
	if s := n.Status(); s.Reason != ledgerUnavailable || s.CommittedCacheBytes != 0 || s.CommittedCacheInodes != 0 {
		t.Fatalf("settlement and cleanup did not clear the charges while preserving the fence: %+v", s)
	}

	n.observeSample()
	snapshot, err := n.ReserveCache(ctx, snapshotKey, DiskCacheSnapshot, root, 64, 1)
	fcMust(t, err)
	fcMust(t, snapshot.Release())
	staging, err := n.EnsureStagingCache(ctx, newKey, root, 64, 1)
	fcMust(t, err)
	fcMust(t, staging.Release())
}

func TestDiskCacheClaimShrinkRejectsInvalidChanges(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), testDiskConfig(root), testDiskFrame(), Guaranteed)

	const key = "staging:shrink-guard"
	cc, err := n.ReserveCache(ctx, key, DiskCacheStaging, root, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, bytes := range []int64{-1, 65} {
		if err = cc.Shrink(bytes); err == nil {
			t.Fatalf("shrink accepted invalid byte count %d", bytes)
		}
	}
	if s := n.Status(); s.CommittedCacheBytes != 64 {
		t.Fatalf("rejected shrink changed the reservation: %+v", s)
	}

	stale, err := n.EnsureStagingCache(ctx, key, root, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = cc.Shrink(32); err != nil {
		t.Fatal(err)
	}
	for _, claim := range []*DiskCacheClaim{cc, stale} {
		if err = claim.Shrink(33); err == nil {
			t.Fatalf("shrink regrew the reservation using claim %p", claim)
		}
	}
	if err = cc.Commit(64, 1); err != nil {
		t.Fatalf("commit did not honor the shrunken claim limit: %v", err)
	}
	if err = cc.MarkUnknown("possible partial artifact"); err != nil {
		t.Fatal(err)
	}
	for _, claim := range []*DiskCacheClaim{cc, stale} {
		if err = claim.Shrink(16); err == nil {
			t.Fatalf("shrink reduced unknown custody using claim %p", claim)
		}
	}
	if s := n.Status(); s.CommittedCacheBytes != 32 {
		t.Fatalf("rejected shrink changed unknown custody: %+v", s)
	}
	if err = n.ConfirmCacheAbsent(key, root); err != nil {
		t.Fatal(err)
	}
	if err = stale.Shrink(16); err == nil {
		t.Fatal("shrink succeeded without a ledger row")
	}

	cc, err = n.ReserveCache(ctx, key, DiskCacheStaging, root, 64, 1)
	if err != nil {
		t.Fatalf("shrink of missing custody obstructed cache admission: %v", err)
	}
	if err = cc.Release(); err != nil {
		t.Fatal(err)
	}
	if err = cc.Shrink(16); err == nil {
		t.Fatal("shrink succeeded after release")
	}
}

func TestDiskCacheClaimShrinkNoopClaimsStillRejectNegativeBytes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), testDiskConfig(root), testDiskFrame(), Guaranteed)

	const key = "template:shrink-reused"
	original, err := n.ReserveCache(ctx, key, DiskCacheTemplate, root, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = original.Commit(32, 1); err != nil {
		t.Fatal(err)
	}
	reused, err := n.ReserveCache(ctx, key, DiskCacheTemplate, root, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := new(NodeResources).ReserveCache(ctx, key, DiskCacheTemplate, root, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		claim *DiskCacheClaim
	}{
		{"nil claim", nil},
		{"nil node", &DiskCacheClaim{}},
		{"disabled quota", disabled},
		{"reused", reused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.claim.Shrink(-1); err == nil {
				t.Fatal("negative shrink accepted")
			}
			if err := tc.claim.Shrink(0); err != nil {
				t.Fatalf("shrink of a no-op claim failed: %v", err)
			}
		})
	}
	if s := n.Status(); s.CommittedCacheBytes != 64 || s.CommittedCacheInodes != 1 {
		t.Fatalf("shrinking a reused template claim changed original custody: %+v", s)
	}
}

func TestConcurrentDiskCacheClaimShrinkAndSettlement(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testDiskConfig(root)
	cfg.CacheBudgetBytes = 1 << 30
	df := testDiskFrame()
	df.availBytes = 4 << 30
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), cfg, df, Guaranteed)

	const allocatedBytes = 1 << 20
	key := func(i int) string { return fmt.Sprintf("snapshot:shrink-concurrent-%02d", i) }
	var claims [32]*DiskCacheClaim
	for i := range claims {
		cc, err := n.ReserveCache(ctx, key(i), DiskCacheSnapshot, root, 8<<20, 1)
		if err != nil {
			t.Fatal(err)
		}
		claims[i] = cc
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	run := func(op func(int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := range claims {
				op(i)
			}
		}()
	}
	run(func(i int) {
		if err := claims[i].Shrink(4 << 20); err != nil && !errors.Is(err, errDiskCacheClaimSettled) {
			t.Errorf("concurrent shrink: %v", err)
		}
	})
	var commits int64
	run(func(i int) {
		if err := claims[i].Commit(allocatedBytes, 1); err == nil {
			commits++
		} else if !errors.Is(err, errDiskCacheClaimSettled) {
			t.Errorf("concurrent commit: %v", err)
		}
	})
	run(func(i int) {
		if err := claims[i].MarkUnknown("concurrent cleanup"); err != nil {
			t.Errorf("concurrent mark unknown: %v", err)
		}
	})
	release := func(i int) {
		if err := claims[i].Release(); err != nil {
			t.Errorf("concurrent release: %v", err)
		}
	}
	run(release)
	run(func(i int) { release(len(claims) - 1 - i) })
	run(func(_ int) {
		cc, err := n.ReserveCache(ctx, "staging:shrink-concurrent", DiskCacheStaging, root, 8<<20, 1)
		if err != nil {
			t.Errorf("concurrent reserve: %v", err)
			return
		}
		if err = cc.Release(); err != nil {
			t.Errorf("release of concurrent reservation: %v", err)
		}
	})
	run(func(_ int) {
		s := n.Status()
		if s.Reason != "" || s.CommittedCacheBytes < 0 || s.AvailableCacheBytes < 0 ||
			s.AvailableCacheBytes+s.CommittedCacheBytes != cfg.CacheBudgetBytes {
			t.Errorf("inconsistent status under cache contention: %+v", s)
		}
	})
	run(func(_ int) {
		obs := n.ObserveCapacity(ctx)
		if d := obs.Disk; obs.Availability != "available" || d == nil || d.CacheCommittedBytes < 0 ||
			d.CacheAvailableBytes+d.CacheCommittedBytes != cfg.CacheBudgetBytes {
			t.Errorf("inconsistent capacity under cache contention: %+v", obs)
		}
	})
	close(start)
	wg.Wait()

	for i := range claims {
		if err := n.ConfirmCacheAbsent(key(i), root); err != nil {
			t.Fatal(err)
		}
	}
	if s := n.Status(); s.Reason != "" || s.CommittedCacheBytes != 0 || s.CommittedCacheInodes != 0 ||
		s.AvailableDiskBytes != (2<<30)-commits*allocatedBytes {
		t.Fatalf("concurrent cache claims leaked quota or unconsumed promises: %+v", s)
	}
}

func TestDiskCapacityObservationAndShrinkAndOverflowProjection(t *testing.T) {
	root := t.TempDir()
	diskCfg := testDiskConfig(root)
	n, reader := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), diskCfg, testDiskFrame(), Guaranteed)

	obs := n.ObservePlacementCapacity(context.Background())
	c := obs.Capacity
	if c.Availability != "available" || c.Disk == nil {
		t.Fatalf("disk-enrolled observation missing disk capacity: %+v", obs)
	}
	wantUnsupported := []string{"io", "processes", "file_descriptors", "network"}
	if !reflect.DeepEqual(c.Unsupported, wantUnsupported) {
		t.Fatalf("Unsupported=%v want %v (disk must no longer be unsupported)", c.Unsupported, wantUnsupported)
	}
	if c.Disk.PoolBytes != diskCfg.PoolBytes || c.Disk.AvailableBytes != diskCfg.PoolBytes || c.Disk.InodePool != diskCfg.InodePool || c.Disk.AvailableInodes != diskCfg.InodePool {
		t.Fatalf("unexpected initial disk capacity values: %+v", c.Disk)
	}

	// Backing filesystem shrink below pool + cache + H + E -> partial with disk_limit_shrank.
	shrunk := testDiskFrame()
	shrunk.totalBytes = diskCfg.PoolBytes + diskCfg.CacheBudgetBytes + diskCfg.HeadroomBytes + diskCfg.RecoveryReserveBytes - 1
	shrunk.availBytes = shrunk.totalBytes
	reader.diskMu.Lock()
	reader.disk = shrunk
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()

	diag := n.DiagnosticSnapshot(context.Background())
	if diag.Availability != "partial" || diag.ReasonCode != "disk_limit_shrank" || diag.Disk == nil {
		t.Fatalf("backing FS shrink did not produce disk_limit_shrank: %+v", diag)
	}
	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); a.Accepting {
		t.Fatalf("shrunk backing FS still accepted work: %+v", a)
	}

	// Extreme overcommit must clamp diagnostics to 0 without wrapping signed admission positive.
	reader.diskMu.Lock()
	reader.disk = testDiskFrame()
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.committedDiskBytes = math.MaxInt64
	n.unconsumedDiskBytes = math.MaxInt64
	n.publishCapacityLocked()
	n.mu.Unlock()
	if a := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64); a.Accepting || a.AvailableDiskBytes >= 0 {
		t.Fatalf("extreme disk overcommit wrapped positive: %+v", a)
	}
	overObs := n.ObserveCapacity(context.Background())
	if overObs.Availability != "available" || overObs.Disk == nil || overObs.Disk.AvailableBytes != 0 {
		t.Fatalf("extreme disk overcommit did not clamp diagnostic availability to 0: %+v", overObs)
	}
}

func TestRealLinuxDiskMonitorDetectsDirectoryReplacement(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "backing")
	stateDir := filepath.Join(parent, "state")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	diskCfg := &DiskQuotaConfig{
		Root:                  root,
		PoolBytes:             64 << 20,
		HeadroomBytes:         8 << 20,
		RecoveryReserveBytes:  8 << 20,
		InodePool:             128,
		HeadroomInodes:        16,
		RecoveryReserveInodes: 16,
		MaxSandboxDiskBytes:   32 << 20,
		MaxSandboxInodes:      4096,
		PerSandboxHostInodes:  16,
		CacheBudgetBytes:      64 << 20,
		CacheBudgetInodes:     32,
	}
	n, err := NewNodeResources(NodeResourceConfig{
		StateDir:        stateDir,
		MemoryPolicy:    Guaranteed,
		MemoryPoolBytes: 128 << 20,
		Disk:            diskCfg,
	})
	if err != nil {
		t.Fatalf("NewNodeResources with real Linux disk monitor failed: %v", err)
	}
	defer n.Close()

	// Wait briefly for the real Linux sampler to collect 2 CPU frames + statfs.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if obs := n.ObserveCapacity(context.Background()); obs.Availability == "available" && obs.Disk != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	obs := n.ObserveCapacity(context.Background())
	if obs.Availability != "available" || obs.Disk == nil || !reflect.DeepEqual(obs.Unsupported, []string{"io", "processes", "file_descriptors", "network"}) {
		t.Fatalf("real Linux NodeResources did not publish disk capacity: %+v", obs)
	}

	// Replace the backing directory in place -> monitor must detect inode replacement and fence admission!
	moved := filepath.Join(parent, "backing-moved")
	if err = os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	fenced := false
	for time.Now().Before(deadline) {
		if a := n.AdmissionWithDisk(100, 16<<20, 16<<20, 16); !a.Accepting {
			fenced = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !fenced {
		t.Fatal("real Linux disk monitor did not fence admission after backing directory replacement")
	}
	if err = n.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopening after directory replacement must fail closed.
	if bad, err := NewNodeResources(NodeResourceConfig{
		StateDir:        stateDir,
		MemoryPolicy:    Guaranteed,
		MemoryPoolBytes: 128 << 20,
		Disk:            diskCfg,
	}); err == nil {
		bad.Close()
		t.Fatal("reopen succeeded after backing storage root directory was replaced")
	}
}

func TestFirecrackerEnforcesRootfsExt4QuotaAndCacheBudget(t *testing.T) {
	base := t.TempDir()
	templateDir := filepath.Join(base, "template")
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(templateDir, 0700); err != nil {
		t.Fatal(err)
	}

	const diskMiB = 4
	c := Config{
		Home:                    home,
		TemplateDir:             templateDir,
		Firecracker:             filepath.Join(templateDir, "firecracker"),
		Kernel:                  filepath.Join(templateDir, "kernel"),
		CPUCount:                1,
		MemoryMB:                128,
		DiskSizeMB:              diskMiB,
		OperationTimeoutSeconds: 2,
	}
	for path, body := range map[string]string{
		c.Firecracker: "vmm",
		c.Kernel:      "kernel",
		filepath.Join(templateDir, "snapshot.mem"):   "memory",
		filepath.Join(templateDir, "snapshot.state"): "state",
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	makeExt4File(t, filepath.Join(templateDir, "rootfs.ext4"), diskMiB*fctemplate.MiB, 1024)
	geom, err := firecracker.InspectRootfsExt4(filepath.Join(templateDir, "rootfs.ext4"))
	if err != nil {
		t.Fatal(err)
	}
	m := fctemplate.Manifest{
		Schema:            fctemplate.Schema,
		VCPUs:             c.CPUCount,
		MemMiB:            c.MemoryMB,
		DiskSizeMB:        diskMiB,
		DrivePath:         firecracker.JailDisk,
		FirecrackerSHA256: digestBytes([]byte("vmm")),
		KernelSHA256:      digestBytes([]byte("kernel")),
		EnvdSHA256:        digestBytes([]byte("envd")),
	}
	m, err = m.Measure(templateDir)
	if err != nil {
		t.Fatal(err)
	}
	writeFCTemplateManifest(t, templateDir, m)

	// 1. Over-limit guest ext4 inodes refused before creating Home.
	strictInodeCfg := testDiskConfig(base)
	strictInodeCfg.MaxSandboxInodes = int64(geom.InodesCount) - 1
	nStrict, _ := openDiskNumeric(t, filepath.Join(base, "state-strict"), strictInodeCfg, testDiskFrame(), Guaranteed)
	if _, _, err := loadFCTemplateWithQuota(c, nStrict); err == nil || !strings.Contains(err.Error(), "inode limit") {
		t.Fatalf("over-limit template ext4 inodes accepted: %v", err)
	}
	if _, statErr := os.Lstat(home); !os.IsNotExist(statErr) {
		t.Fatalf("rejected template created worker home: %v", statErr)
	}

	// 2. Tiny cache budget refuses template cache publication cleanly.
	tinyCacheCfg := testDiskConfig(base)
	tinyCacheCfg.MaxSandboxInodes = int64(geom.InodesCount)
	tinyCacheCfg.CacheBudgetBytes = 1 << 20 // smaller than 4 MiB template
	nTinyCache, _ := openDiskNumeric(t, filepath.Join(base, "state-tiny-cache"), tinyCacheCfg, testDiskFrame(), Guaranteed)
	if _, _, err := loadFCTemplateWithQuota(c, nTinyCache); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("template exceeding cache budget accepted: %v", err)
	}

	// 3. Valid quota loads template, reserves template cache idempotently, and stays quiescent.
	okCfg := testDiskConfig(base)
	okCfg.PoolBytes = 4 << 20 // fits exactly 1 x 4 MiB sandbox
	okCfg.MaxSandboxDiskBytes = 4 << 20
	okCfg.MaxSandboxInodes = int64(geom.InodesCount)
	okCfg.CacheBudgetBytes = 16 << 20
	nOK, _ := openDiskNumeric(t, filepath.Join(base, "state-ok"), okCfg, testDiskFrame(), Guaranteed)
	_, cacheDir1, err := loadFCTemplateWithQuota(c, nOK)
	if err != nil {
		t.Fatalf("valid quota template load failed: %v", err)
	}
	committedAfterFirst := nOK.Status().CommittedCacheBytes
	if committedAfterFirst <= 4<<20 {
		t.Fatalf("template cache bytes not recorded: %d", committedAfterFirst)
	}
	// Reloading same template must reuse cache reservation idempotently without double-charging.
	_, cacheDir2, err := loadFCTemplateWithQuota(c, nOK)
	if err != nil || cacheDir1 != cacheDir2 || nOK.Status().CommittedCacheBytes != committedAfterFirst {
		t.Fatalf("template cache reload failed or double-charged: dir1=%s dir2=%s before=%d after=%d err=%v", cacheDir1, cacheDir2, committedAfterFirst, nOK.Status().CommittedCacheBytes, err)
	}
	// Committed template cache alone must not block node quiescence (HasResponsibility == false).
	if retained, err := nOK.HasResponsibility(); err != nil || retained {
		t.Fatalf("idle node with committed template cache reported active responsibility: retained=%t err=%v", retained, err)
	}

	// 4. Firecracker.Provision refuses cleanly when disk pool is full before touching driver.
	held, err := nOK.AcquireWithDisk(context.Background(), "held-disk", home, 100, 128<<20, 4<<20, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Finish(false, false)
	driver := &fcAbsentDriver{}
	fc := &Firecracker{driver: driver, template: cacheDir1, validatedTemplate: m, w: &Worker{resources: nOK, config: c}}
	inst := core.Instance{ID: "refused-disk", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 128, DiskSizeMB: diskMiB, Ports: []core.PortMapping{{GuestPort: 49983, HostPort: 24983}}}
	_, err = fc.Provision(context.Background(), inst, core.Storage{})
	var startup *StartupError
	if !errors.Is(err, ErrResourceUnavailable) || !errors.As(err, &startup) || !startup.CleanupComplete() || startup.NativeStarted() || driver.kills != 0 {
		t.Fatalf("disk refusal did not stay clean pre-native: %v", err)
	}

	// 5. Firecracker.Capture refuses when snapshot cache budget is exhausted before creating snapshot dir,
	// and reports pre-native clean refusal so the healthy running source sandbox stays ready.
	var captureStartup *StartupError
	if _, err = fc.Capture(context.Background(), inst, "snap-over-budget"); !errors.Is(err, ErrResourceUnavailable) || !errors.As(err, &captureStartup) || !captureStartup.CleanupComplete() || captureStartup.NativeStarted() {
		t.Fatalf("over-budget snapshot capture did not return clean pre-native refusal: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(home, "snapshots", "snap-over-budget")); !os.IsNotExist(statErr) {
		t.Fatalf("refused snapshot created snapshot directory: %v", statErr)
	}
}

func TestCacheCommitDoesNotOvercommitBeforeNextStatfsTick(t *testing.T) {
	root := t.TempDir()
	diskCfg := testDiskConfig(root)
	diskCfg.PoolBytes = 4 << 30
	diskCfg.MaxSandboxDiskBytes = 2 << 30
	diskCfg.CacheBudgetBytes = 2 << 30
	diskCfg.HeadroomBytes = 1 << 30
	diskCfg.RecoveryReserveBytes = 1 << 30
	diskCfg.InodePool = 256
	diskCfg.HeadroomInodes = 100
	diskCfg.RecoveryReserveInodes = 100

	// fs availBytes = 4 GiB -> avail - H - E = 2 GiB.
	// fs freeInodes = 328 -> free - H - E = 128.
	df := testDiskFrame()
	df.availBytes = 4 << 30
	df.freeInodes = 328
	n, reader := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), diskCfg, df, Guaranteed)

	// Reserve 1 GiB / 64 host inodes -> remaining physical headroom = 1 GiB / 64 inodes.
	cc, err := n.ReserveCache(context.Background(), "staging:stale-tick", DiskCacheStaging, root, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Commit 1 GiB / 64 inodes WITHOUT calling reader.sample() (stale statfs window!).
	if err = cc.Commit(1<<30, 64); err != nil {
		t.Fatal(err)
	}

	// Immediately after Commit (before next statfs tick), avail - H - E - U MUST NOT jump from 1 GiB -> 2 GiB
	// or 64 -> 128 inodes!
	ad := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64)
	if !ad.Accepting || ad.AvailableDiskBytes != 1<<30 || ad.AvailableDiskInodes != 64 {
		t.Fatalf("Commit jumped cached headroom before next statfs tick: %+v", ad)
	}
	if _, err = n.AcquireWithDisk(context.Background(), "overcommit-bytes", root, 500, 256<<20, (1<<30)+(512<<20), 64); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("stale-statfs window allowed byte overcommit: %v", err)
	}
	if _, err = n.AcquireWithDisk(context.Background(), "overcommit-inodes", root, 500, 256<<20, 512<<20, 65); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("stale-statfs window allowed inode overcommit: %v", err)
	}

	// After the post-write statfs tick arrives reflecting the 1 GiB / 64 inode write,
	// available headroom stays exactly 1 GiB / 64 inodes (neither jumped nor double-subtracted).
	df.availBytes = 3 << 30
	df.freeInodes = 264
	reader.diskMu.Lock()
	reader.disk = df
	reader.diskMu.Unlock()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()

	adAfter := n.AdmissionWithDisk(500, 256<<20, 1<<30, 64)
	if !adAfter.Accepting || adAfter.AvailableDiskBytes != 1<<30 || adAfter.AvailableDiskInodes != 64 {
		t.Fatalf("post-write statfs headroom drifted: %+v", adAfter)
	}
	if err = cc.Release(); err != nil {
		t.Fatal(err)
	}
}

func TestFCNonSharedSnapshotBytesIgnoresSparseHoles(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, "snapshot.mem")
	f, err := os.OpenFile(memPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	// 64 MiB logical sparse file with 0 written bytes -> 0 allocated blocks.
	if err = f.Truncate(64 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("small-state"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := fcNonSharedSnapshotBytes(dir); got > 64<<10 {
		t.Fatalf("sparse snapshot.mem holes were credited as physical allocation: got=%d want<=65536", got)
	}
	// Write 2 MiB of actual non-zero data and fsync -> allocated bytes reflect real blocks, still << 64 MiB.
	f, err = os.OpenFile(memPath, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2<<20)
	for i := range buf {
		buf[i] = byte(i%251) + 1
	}
	if _, err = f.WriteAt(buf, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		t.Fatal(err)
	}
	got := fcNonSharedSnapshotBytes(dir)
	if got < 2<<20 || got > 4<<20 {
		t.Fatalf("allocated non-shared snapshot bytes out of expected physical range [2MiB, 4MiB]: got=%d", got)
	}
}

func TestVerifyStoragePathRejectsUnsupportedAndDifferentBackingFS(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), testDiskConfig(root), testDiskFrame(), Guaranteed)

	if err := n.VerifyStoragePath(other); err != nil {
		t.Fatalf("same backing filesystem path rejected: %v", err)
	}
	if err := n.VerifyStoragePath("/proc"); err == nil {
		t.Fatal("unsupported /proc filesystem accepted by VerifyStoragePath")
	}
	// Mutate expected monitor identity to simulate a distinct backing device/FSID.
	n.mu.Lock()
	orig := n.disk.monitor.rootID
	n.disk.monitor.rootID.Dev ^= 1
	n.disk.monitor.rootID.FSID0 ^= 1
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		n.disk.monitor.rootID = orig
		n.mu.Unlock()
	}()
	if err := n.VerifyStoragePath(other); err == nil {
		t.Fatal("distinct backing filesystem accepted by VerifyStoragePath")
	}
}

func TestMultiTemplateLoadValidatesEveryRootfsQuotaAndCachesWithoutDoubleCharge(t *testing.T) {
	base := t.TempDir()
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	fcBin := filepath.Join(binDir, "firecracker")
	kernelBin := filepath.Join(binDir, "kernel")
	if err := os.WriteFile(fcBin, []byte("vmm"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelBin, []byte("kernel"), 0600); err != nil {
		t.Fatal(err)
	}

	buildTemplate := func(name string, diskMiB int, inodes uint32, memTag string) (string, fctemplate.Manifest, firecracker.RootfsGeometry) {
		dir := filepath.Join(base, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "snapshot.mem"), []byte("memory-"+memTag), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("state-"+memTag), 0600); err != nil {
			t.Fatal(err)
		}
		makeExt4File(t, filepath.Join(dir, "rootfs.ext4"), int64(diskMiB)*fctemplate.MiB, inodes)
		geom, err := firecracker.InspectRootfsExt4(filepath.Join(dir, "rootfs.ext4"))
		if err != nil {
			t.Fatal(err)
		}
		m := fctemplate.Manifest{
			Schema:            fctemplate.Schema,
			VCPUs:             1,
			MemMiB:            128,
			DiskSizeMB:        diskMiB,
			DrivePath:         firecracker.JailDisk,
			FirecrackerSHA256: digestBytes([]byte("vmm")),
			KernelSHA256:      digestBytes([]byte("kernel")),
			EnvdSHA256:        digestBytes([]byte("envd-" + memTag)),
		}
		m, err = m.Measure(dir)
		if err != nil {
			t.Fatal(err)
		}
		writeFCTemplateManifest(t, dir, m)
		return dir, m, geom
	}

	smallDir, smallManifest, smallGeom := buildTemplate("tpl-small", 2, 512, "small")
	largeDir, largeManifest, largeGeom := buildTemplate("tpl-large", 4, 1024, "large")
	if smallGeom.InodesCount >= largeGeom.InodesCount {
		t.Fatalf("expected small template inodes (%d) < large template inodes (%d)", smallGeom.InodesCount, largeGeom.InodesCount)
	}

	makeCfg := func(home string) Config {
		return Config{
			Home:                    home,
			Firecracker:             fcBin,
			Kernel:                  kernelBin,
			CPUCount:                1,
			MemoryMB:                128,
			DiskSizeMB:              2,
			OperationTimeoutSeconds: 2,
			Templates: []TemplateConfig{
				{ID: "small", Dir: smallDir, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 2},
				{ID: "large", Dir: largeDir, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 4},
			},
		}
	}

	// 1. Reject multi-template load if any template exceeds MaxSandboxDiskBytes (before creating Home).
	homeDiskReject := filepath.Join(base, "home-disk-reject")
	diskLimitCfg := testDiskConfig(base)
	diskLimitCfg.MaxSandboxDiskBytes = 2 << 20 // small (2 MiB) fits, large (4 MiB) does not
	diskLimitCfg.MaxSandboxInodes = int64(largeGeom.InodesCount)
	nDiskReject, _ := openDiskNumeric(t, filepath.Join(base, "state-disk-reject"), diskLimitCfg, testDiskFrame(), Guaranteed)
	if _, err := loadFCTemplatesWithQuota(makeCfg(homeDiskReject), nDiskReject); err == nil {
		t.Fatal("multi-template load accepted template exceeding MaxSandboxDiskBytes")
	}
	if _, statErr := os.Lstat(homeDiskReject); !os.IsNotExist(statErr) {
		t.Fatalf("rejected multi-template disk load created worker home: %v", statErr)
	}

	// 2. Reject multi-template load if any template exceeds MaxSandboxInodes (before creating Home).
	homeInodeReject := filepath.Join(base, "home-inode-reject")
	inodeLimitCfg := testDiskConfig(base)
	inodeLimitCfg.MaxSandboxDiskBytes = 4 << 20
	inodeLimitCfg.MaxSandboxInodes = int64(largeGeom.InodesCount) - 1 // small fits, large exceeds
	nInodeReject, _ := openDiskNumeric(t, filepath.Join(base, "state-inode-reject"), inodeLimitCfg, testDiskFrame(), Guaranteed)
	if _, err := loadFCTemplatesWithQuota(makeCfg(homeInodeReject), nInodeReject); err == nil || !strings.Contains(err.Error(), "inode limit") {
		t.Fatalf("multi-template load accepted template exceeding MaxSandboxInodes: %v", err)
	}
	if _, statErr := os.Lstat(homeInodeReject); !os.IsNotExist(statErr) {
		t.Fatalf("rejected multi-template inode load created worker home: %v", statErr)
	}

	// 3. Reject when aggregate cache budget fits only one template, not both.
	smallCacheB, err := fcTemplateCacheBytes(smallManifest)
	if err != nil {
		t.Fatal(err)
	}
	largeCacheB, err := fcTemplateCacheBytes(largeManifest)
	if err != nil {
		t.Fatal(err)
	}
	tightCacheCfg := testDiskConfig(base)
	tightCacheCfg.MaxSandboxDiskBytes = 4 << 20
	tightCacheCfg.MaxSandboxInodes = int64(largeGeom.InodesCount)
	tightCacheCfg.CacheBudgetBytes = smallCacheB + (1 << 20) // fits small alone, not small+large
	nTightCache, _ := openDiskNumeric(t, filepath.Join(base, "state-tight-cache"), tightCacheCfg, testDiskFrame(), Guaranteed)
	if _, err := loadFCTemplatesWithQuota(makeCfg(filepath.Join(base, "home-tight-cache")), nTightCache); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("multi-template load exceeding aggregate cache budget was not refused cleanly: %v", err)
	}

	// Either entry fits alone. ID order ("large" before "small"), not the
	// input slice or goroutine scheduling, determines which one is committed.
	ordered := testDiskConfig(base)
	ordered.CacheBudgetBytes = largeCacheB
	nOrdered, _ := openDiskNumeric(t, filepath.Join(base, "state-ordered"), ordered, testDiskFrame(), Guaranteed)
	cfg := makeCfg(filepath.Join(base, "home-ordered"))
	if _, err := loadFCTemplatesWithQuota(cfg, nOrdered); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("second template was not refused: %v", err)
	}
	largeID, err := largeManifest.Identity()
	fcMust(t, err)
	largeDest := filepath.Join(cfg.Home, "snapshots", "template-"+largeID)
	fcMust(t, validateFCCache(largeDest, largeManifest))
	if s := nOrdered.Status(); s.CommittedCacheBytes != largeCacheB || s.CommittedCacheInodes != DefaultTemplateCacheHostInodes {
		t.Fatalf("wrong admitted prefix: %d bytes, %d inodes", s.CommittedCacheBytes, s.CommittedCacheInodes)
	}
	if pending, err := nOrdered.HasResponsibility(); err != nil || pending {
		t.Fatalf("quota refusal left a pending claim: %v, %v", pending, err)
	}

	// 4. Valid multi-template quota publishes both templates, charges exact sum once, and reloads idempotently.
	okCfg := testDiskConfig(base)
	okCfg.MaxSandboxDiskBytes = 4 << 20
	okCfg.MaxSandboxInodes = int64(largeGeom.InodesCount)
	okCfg.CacheBudgetBytes = smallCacheB + largeCacheB + (4 << 20)
	nOK, _ := openDiskNumeric(t, filepath.Join(base, "state-multi-ok"), okCfg, testDiskFrame(), Guaranteed)
	multiHome := filepath.Join(base, "home-multi-ok")
	loaded1, err := loadFCTemplatesWithQuota(makeCfg(multiHome), nOK)
	if err != nil {
		t.Fatalf("valid multi-template quota load failed: %v", err)
	}
	if len(loaded1) != 2 || loaded1[0].cacheDir == loaded1[1].cacheDir {
		t.Fatalf("expected 2 distinct template caches, got %+v", loaded1)
	}
	wantCacheBytes := smallCacheB + largeCacheB
	wantCacheInodes := 2 * DefaultTemplateCacheHostInodes
	if st := nOK.Status(); st.CommittedCacheBytes != wantCacheBytes || st.CommittedCacheInodes != wantCacheInodes {
		t.Fatalf("unexpected multi-template cache charges: got bytes=%d inodes=%d, want bytes=%d inodes=%d", st.CommittedCacheBytes, st.CommittedCacheInodes, wantCacheBytes, wantCacheInodes)
	}
	// A new authority must reserve a shared identity just once, even when
	// different source directories provide that identity under two IDs.
	aliasCfg := makeCfg(filepath.Join(base, "home-alias"))
	aliasCfg.Templates[0] = aliasCfg.Templates[1]
	aliasCfg.Templates[0].ID, aliasCfg.Templates[0].Dir = "alias", largeDest
	nAlias, _ := openDiskNumeric(t, filepath.Join(base, "state-alias"), ordered, testDiskFrame(), Guaranteed)
	aliases, err := loadFCTemplatesWithQuota(aliasCfg, nAlias)
	if err != nil || len(aliases) != 2 || aliases[0].cacheDir != aliases[1].cacheDir || nAlias.Status().CommittedCacheBytes != largeCacheB {
		t.Fatalf("shared identity could not reuse a single reservation: %v", err)
	}
	loaded2, err := loadFCTemplatesWithQuota(makeCfg(multiHome), nOK)
	if err != nil || len(loaded2) != 2 || loaded2[0].cacheDir != loaded1[0].cacheDir || loaded2[1].cacheDir != loaded1[1].cacheDir {
		t.Fatalf("idempotent multi-template reload failed: err=%v loaded1=%+v loaded2=%+v", err, loaded1, loaded2)
	}
	if st := nOK.Status(); st.CommittedCacheBytes != wantCacheBytes || st.CommittedCacheInodes != wantCacheInodes {
		t.Fatalf("idempotent multi-template reload double-charged cache budget: got bytes=%d inodes=%d, want bytes=%d inodes=%d", st.CommittedCacheBytes, st.CommittedCacheInodes, wantCacheBytes, wantCacheInodes)
	}
	if retained, err := nOK.HasResponsibility(); err != nil || retained {
		t.Fatalf("idle multi-template node with committed template caches reported responsibility: retained=%t err=%v", retained, err)
	}
}
