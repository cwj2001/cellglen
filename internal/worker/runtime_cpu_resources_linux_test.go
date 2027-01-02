//go:build linux

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
	"golang.org/x/sys/unix"
)

func TestRuntimeCPUSampledMembership(t *testing.T) {
	// Seed a prior successful sample. The live process is real but the
	// retained directory is not a cgroup, so any fresh proof must fail.
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	id := RunIdentity{PID: uint32(os.Getpid()), UID: uint32(os.Getuid())}
	id.StartTicks, err = readProcessStartTicks(id.PID)
	if err != nil {
		t.Fatal(err)
	}
	var reader linuxResourceReader
	if err := unix.SchedGetaffinity(int(id.PID), &reader.affinity); err != nil {
		t.Fatal(err)
	}
	owner := &RuntimeCPURun{root: dir, child: dir, receipt: RuntimeCPUReceipt{
		Created: true, Configured: true, Child: RuntimeCPUDirectoryIdentity{Inode: 1},
		Spec: RuntimeCPURunSpec{OperationID: "original"},
	}}
	run := &startingRun{identity: id, executable: "/proc/self/exe", runtimeCPU: owner}
	runs := map[string]*startingRun{"vm": run}
	check := func(t *testing.T, want bool) {
		t.Helper()
		frame := resourceFrame{}
		_, credited := reader.readStartingCounters(&frame, runs)["vm"]
		if credited != want || !want && frame.reason == "" {
			t.Fatalf("guest credit=%t, want %t; reason=%q", credited, want, frame.reason)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		check(t, false)
		reader.rememberMembership("vm", run, time.Now())
		check(t, true)
		if _, err := reader.validateRuntimeCPU(id, run.executable, owner); err == nil {
			t.Fatal("registration used a cached sample")
		}
		time.Sleep(1500 * time.Millisecond)
		check(t, true)
		time.Sleep(500 * time.Millisecond)
		check(t, false) // a cache hit must not slide the deadline
	})
	for name, change := range map[string]func(){
		"removed":      func() { reader.readStartingCounters(&resourceFrame{}, nil) },
		"new-claim":    func() { copy := *run; runs["vm"] = &copy },
		"new-group":    func() { owner.receipt.Child.Inode++ },
		"new-run":      func() { owner.receipt.Spec.OperationID = "replacement" },
		"retired":      func() { owner.receipt.Retired = true },
		"wrong-birth":  func() { run.identity.StartTicks++ },
		"replaced-exe": func() { run.executable = dir.Name() },
	} {
		t.Run(name, func(t *testing.T) {
			before, receipt := *run, owner.receipt
			defer func() { *run, runs["vm"], owner.receipt = before, run, receipt }()
			reader.rememberMembership("vm", run, time.Now())
			change()
			check(t, false)
		})
	}

	cmd := exec.Command("cat")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader.rememberMembership("vm", run, time.Now())
	run.identity.PID = uint32(cmd.Process.Pid)
	run.identity.StartTicks, err = readProcessStartTicks(run.identity.PID)
	if err != nil {
		t.Fatal(err)
	}
	run.executable = cmd.Path
	check(t, false) // a different, live PID needs its own proof
	reader.rememberMembership("vm", run, time.Now())
	check(t, true)
	in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	// Death cannot wait for the TTL, but is not an identity failure.
	var frame resourceFrame
	if counters := reader.readStartingCounters(&frame, runs); len(counters) != 0 || frame.err != nil || frame.reason != "" ||
		frame.guestCreditReason != "starting native run exited; no guest credit" {
		t.Fatalf("exited run: counters=%v frame=%+v", counters, frame)
	}
}

// This fixture exercises production SQLite policy/receipt code, NOT a kernel
// capability seam. Its root is deliberately closed: it cannot create, recover or
// launch a successful cgroup, even when the persisted receipt contains test data.
func runtimeCPUSQLAuthority(t *testing.T, dir string) *NodeResources {
	t.Helper()
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "resources.sqlite")
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite3", u.String()+"?_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on&_busy_timeout=10000&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	lock, err := os.OpenFile(filepath.Join(dir, "authority.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	n := &NodeResources{
		cfg: NodeResourceConfig{StateDir: dir, MemoryPolicy: Guaranteed, MemoryPoolBytes: 8 << 30, StartupOverflow: &StartupOverflowConfig{Mode: "queue", MaxQueued: 16, MaxWaitSeconds: 30}, RuntimeCPU: &RuntimeCPUConfig{Root: "/delegated/workloads", QuotaUS: 100000, PeriodUS: 100000, Weight: 100}},
		db:  db, cadence: time.Hour, starting: make(map[string]*startingRun), claims: make(map[string]*StartupClaim), stop: make(chan struct{}), stopped: make(chan struct{}),
		runtimeCPU: &runtimeCPUResources{root: &RuntimeCPURoot{}, receipt: RuntimeCPUReceipt{BootID: "12345678-1234-4234-8234-123456789abc", RootPath: "/delegated/workloads", Root: RuntimeCPUDirectoryIdentity{Device: 20, Inode: 30}, ParentLimit: RuntimeCPULimit{QuotaUS: 400000, PeriodUS: 100000}}, runs: make(map[string]*RuntimeCPURun)},
	}
	n.lock = lock
	if err = n.pinRuntimeCPUAuthority(); err != nil {
		lock.Close()
		db.Close()
		t.Fatal(err)
	}
	n.identity, err = persistentIdentity(db)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { n.closeRuntimeCPU(); db.Close(); lock.Close() })
	return n
}

func runtimeCPUEnrollSQL(t *testing.T, n *NodeResources) {
	t.Helper()
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); err != nil {
		t.Fatal(err)
	}
	var pool int64
	if err := n.db.QueryRow("SELECT pool FROM policy WHERE id=1").Scan(&pool); err != nil {
		t.Fatal(err)
	}
	if pool == 0 {
		if err := n.withPolicyTx(n.assignRuntimeCPUPool); err != nil {
			t.Fatal(err)
		}
	}
}

func runtimeCPUSQLReservation(t *testing.T, n *NodeResources, sid string) {
	t.Helper()
	if _, err := n.db.Exec("INSERT INTO resident(sid,bytes,charged,phase,owner) VALUES(?,?,?,'reserved',?)", sid, 1<<30, 1<<30, "/owned/home"); err != nil {
		t.Fatal(err)
	}
	n.committed += 1 << 30
}

func runtimeCPUSQLIntent(t *testing.T, n *NodeResources, sid string) RuntimeCPUReceipt {
	t.Helper()
	return runtimeCPUSQLIntentWithQuota(t, n, sid, n.cfg.RuntimeCPU.QuotaUS)
}

func runtimeCPUSQLIntentWithQuota(t *testing.T, n *NodeResources, sid string, quota uint64) RuntimeCPUReceipt {
	t.Helper()
	operation := digestBytes([]byte(sid))[:32]
	r := n.runtimeCPU.receipt
	r.Spec = RuntimeCPURunSpec{Name: "run-" + operation, PoolID: n.identity, Home: "/owned/home", OperationID: operation, Limit: RuntimeCPULimit{QuotaUS: quota, PeriodUS: n.cfg.RuntimeCPU.PeriodUS}, Weight: n.cfg.RuntimeCPU.Weight, StartupWeight: n.cfg.RuntimeCPU.StartupWeight}
	encoded, err := runtimeCPUEncodeReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = n.persistRuntimeCPUIntent(t.Context(), sid, r.Spec.Home, operation, encoded); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRuntimeCPUCrashRebindPreservesDiskAndResidentCustody(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "resources")
	n := runtimeCPUSQLAuthority(t, dir)
	runtimeCPUEnrollSQL(t, n)
	_, err := n.db.Exec("CREATE TABLE " + diskResidentDefinition)
	fcMust(t, err)
	const (
		diskBytes  = int64(1 << 30)
		diskInodes = int64(2048)
		allocated  = diskBytes / 2
	)
	for _, sid := range []string{"retained", "reused"} {
		runtimeCPUSQLReservation(t, n, sid)
		runtimeCPUSQLIntent(t, n, sid)
		_, err = n.db.Exec("UPDATE resident SET phase='resident',pid=321,start_ticks=42,uid=1000 WHERE sid=?", sid)
		fcMust(t, err)
		_, err = n.db.Exec(`INSERT INTO disk_resident(sid,owner,disk_bytes,disk_inodes,allocated_bytes,allocated_inodes,phase)
			VALUES(?,'/owned/home',?,?,?,?, 'resident')`, sid, diskBytes, diskInodes, allocated, 16)
		fcMust(t, err)
	}
	boot := n.runtimeCPU.receipt
	boot.BootID = "12345678-1234-4234-8234-123456789abd"
	boot.Root.Device, boot.Root.Inode = 40, 50
	n.runtimeCPU.receipt = boot
	n.cfg.AllowCrashRebootRebind = true
	fcMust(t, n.withPolicyTx(n.prepareRuntimeCPUPolicy))

	// Another crash after the policy transaction must not erase the proof
	// that only these prior runs were retired by reboot.
	fcMust(t, n.db.Close())
	n = runtimeCPUSQLAuthority(t, dir)
	n.runtimeCPU.receipt = boot
	n.cfg.AllowCrashRebootRebind = true
	fcMust(t, n.withPolicyTx(n.prepareRuntimeCPUPolicy))
	fcMust(t, n.verifyRuntimeCPUPolicy())
	var phase string
	var runCount, pid, charge, bytes, inodes, allocatedBytes int64
	fcMust(t, n.db.QueryRow("SELECT COUNT(*) FROM runtime_cpu_run").Scan(&runCount))
	fcMust(t, n.db.QueryRow(`SELECT r.phase,r.pid,r.charged,d.disk_bytes,d.disk_inodes,d.allocated_bytes
		FROM resident r JOIN disk_resident d USING(sid) WHERE r.sid='retained'`).
		Scan(&phase, &pid, &charge, &bytes, &inodes, &allocatedBytes))
	if runCount != 0 || phase != "resident" || pid != 321 || charge != 1<<30 || bytes != diskBytes || inodes != diskInodes || allocatedBytes != allocated {
		t.Fatalf("rebind changed durable custody: runs=%d phase=%q pid=%d ram=%d bytes=%d inodes=%d allocated=%d", runCount, phase, pid, charge, bytes, inodes, allocatedBytes)
	}

	n.cfg.Disk = testDiskConfig(dir)
	n.committed, n.committedDiskBytes, n.committedDiskInodes = 2*charge, 2*diskBytes, 2*diskInodes
	n.unconsumedDiskBytes, n.unconsumedDiskInodes = 2*(diskBytes-allocated), 2*(diskInodes-16)
	fcMust(t, n.ConfirmAbsent("retained", "/owned/home"))
	var remaining int
	fcMust(t, n.db.QueryRow(`SELECT (SELECT count(*) FROM resident WHERE sid='retained')
		+(SELECT count(*) FROM disk_resident WHERE sid='retained')+(SELECT count(*) FROM metadata WHERE key=?)`, runtimeCPURebootKey+"retained").Scan(&remaining))
	if remaining != 0 || n.committed != charge || n.committedDiskBytes != diskBytes || n.committedDiskInodes != diskInodes {
		t.Fatalf("native absence did not settle precisely one previous run: rows=%d ram=%d disk=%d/%d", remaining, n.committed, n.committedDiskBytes, n.committedDiskInodes)
	}

	// Starting a new current-boot group consumes its old reboot exemption.
	runtimeCPUSQLIntent(t, n, "reused")
	_, err = n.db.Exec("DELETE FROM runtime_cpu_run WHERE sid='reused'")
	fcMust(t, err)
	if err := n.ConfirmAbsent("reused", "/owned/home"); err == nil {
		t.Fatal("same-boot missing run receipt inherited the previous boot's exemption")
	}
	fcMust(t, n.db.QueryRow("SELECT count(*) FROM resident WHERE sid='reused'").Scan(&remaining))
	if remaining != 1 {
		t.Fatal("same-boot unknown custody lost its resident")
	}
}

func TestRuntimeCPUCrashRebindRejectsUnsafePolicyChanges(t *testing.T) {
	for _, change := range []string{"not opted in", "same boot", "root path", "quota", "period", "weight",
		"parent limit", "invalid old boot ID", "invalid old inode", "old child receipt"} {
		t.Run(change, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "resources"))
			runtimeCPUEnrollSQL(t, n)
			runtimeCPUSQLReservation(t, n, "retained")
			runtimeCPUSQLIntent(t, n, "retained")
			old := n.runtimeCPU.receipt
			n.cfg.AllowCrashRebootRebind = true
			n.runtimeCPU.receipt.BootID = "12345678-1234-4234-8234-123456789abd"
			n.runtimeCPU.receipt.Root.Inode++
			switch change {
			case "not opted in":
				n.cfg.AllowCrashRebootRebind = false
			case "same boot":
				n.runtimeCPU.receipt.BootID = old.BootID
			case "root path":
				n.cfg.RuntimeCPU.Root = "/different/path"
				n.runtimeCPU.receipt.RootPath = n.cfg.RuntimeCPU.Root
			case "quota":
				n.cfg.RuntimeCPU.QuotaUS++
			case "period":
				n.cfg.RuntimeCPU.PeriodUS++
			case "weight":
				n.cfg.RuntimeCPU.Weight++
			case "parent limit":
				n.runtimeCPU.receipt.ParentLimit.QuotaUS++
			case "invalid old boot ID":
				old.BootID = "not-a-boot-id"
			case "invalid old inode":
				old.Root.Inode = 0
			case "old child receipt":
				old.Created = true
			}
			encoded, err := runtimeCPUEncodeReceipt(old)
			fcMust(t, err)
			_, err = n.db.Exec("UPDATE policy SET cpu_root_receipt=?", encoded)
			fcMust(t, err)
			if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); !errors.Is(err, errRuntimeCPUPolicyMismatch) {
				t.Fatalf("rebind error = %v, want policy mismatch", err)
			}
			var root string
			var runs, residents, retirements int64
			fcMust(t, n.db.QueryRow(`SELECT cpu_root_receipt,(SELECT count(*) FROM runtime_cpu_run),
				(SELECT count(*) FROM resident),(SELECT count(*) FROM metadata WHERE key=?) FROM policy`,
				runtimeCPURebootKey+"retained").Scan(&root, &runs, &residents, &retirements))
			if root != encoded || runs != 1 || residents != 1 || retirements != 0 {
				t.Fatalf("rejected rebind changed custody: runs=%d residents=%d retirements=%d", runs, residents, retirements)
			}
		})
	}
}

func TestRuntimeCPUDurableIntentPrecedesBoundedCreateGate(t *testing.T) {
	for cpus, want := range map[int]int{1: 4, 8: 4, 16: 8, 24: 12, 31: 15, 32: 16, 64: 32, 128: 32} {
		if got := runtimeCPUCreateParallelism(cpus); got != want {
			t.Errorf("%d CPUs: create limit %d, want %d", cpus, got, want)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
		root := n.runtimeCPU.root
		root.limit = n.runtimeCPU.receipt.ParentLimit
		n.cfg.RuntimeCPU.StartupWeight = 400
		runtimeCPUEnrollSQL(t, n)
		n.cfg.StartupMemoryPercent = 100
		n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}

		// Model a saturated root without needing the host's cgroup delegation.
		root.createSlots = make(chan struct{}, 2)
		for range cap(root.createSlots) {
			root.createSlots <- struct{}{}
		}
		trace := phasetrace.NewRecorder("create", 16)
		ctx := phasetrace.WithRecorder(t.Context(), trace)
		claim, err := n.Acquire(ctx, "sandbox", "/owned/home", 500, 128<<20)
		fcMust(t, err)
		done := make(chan error, 1)
		go func() { done <- claim.BeginNative() }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("CreateRun bypassed its exhausted semaphore: %v", err)
		default:
		}

		record, err := n.readRuntimeCPURun(claim.sid)
		fcMust(t, err)
		if record.state != "intent" || record.receipt.Created || record.receipt.Spec.OperationID != claim.runtimeCPUOperation || record.receipt.Spec.StartupWeight != 400 {
			t.Fatalf("waiting creator lacks its original durable mutation intent: %+v", record)
		}
		time.Sleep(10 * time.Millisecond)
		// A queued creator must not hold the root RLock and prevent Close.
		fcMust(t, root.Close())
		<-root.createSlots
		if err := <-done; err == nil || !strings.Contains(err.Error(), "root closed") {
			t.Fatalf("queued creator did not validate against current root custody: %v", err)
		}
		if len(root.createSlots) != 1 {
			t.Fatal("failed creation leaked its mutation slot")
		}
		if breakdown := trace.Breakdown(); breakdown["cgroup/create_queue"] != 10000 || breakdown["count/sqlite/batches"] != 2 {
			t.Fatalf("create gate and durable intent missing from request trace: %v", breakdown)
		}
		fcMust(t, claim.Finish(false, false))
	})
}

func TestRuntimeCPUStartupClaimQuota(t *testing.T) {
	parent := RuntimeCPULimit{QuotaUS: 1200000, PeriodUS: 100000}
	for _, tc := range []struct {
		name          string
		scale         bool
		vcpus         int
		quota, period uint64
		parent        RuntimeCPULimit
		want          uint64
	}{
		{"flat 1c", false, 1, 150000, 100000, parent, 150000},
		{"flat 8c", false, 8, 150000, 100000, parent, 150000},
		{"unspecified geometry", true, 0, 100000, 100000, parent, 100000},
		{"1c", true, 1, 100000, 100000, parent, 100000},
		{"2c", true, 2, 100000, 100000, parent, 200000},
		{"4c", true, 4, 100000, 100000, parent, 400000},
		{"8c", true, 8, 100000, 100000, parent, 800000},
		{"16c capped to 12c", true, 16, 100000, 100000, parent, 1200000},
		{"half core per vCPU", true, 4, 35000, 70000, parent, 140000},
		{"unequal periods round down", true, 8, 100000, 100000, RuntimeCPULimit{250001, 60000}, 416668},
		{"minimum", true, 2, 1000, 1000, RuntimeCPULimit{1000, 1000}, 1000},
		{"wide products", true, 8, math.MaxInt64 / 2, 100000, RuntimeCPULimit{math.MaxInt64 - 1, 100000}, math.MaxInt64 - 1},
		{"wide quotient", true, 32, math.MaxInt64 / 2, 1000000, RuntimeCPULimit{math.MaxInt64, 1000}, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			p := n.cfg.RuntimeCPU
			p.QuotaUS, p.PeriodUS, p.ScaleByVCPU = tc.quota, tc.period, tc.scale
			n.runtimeCPU.receipt.ParentLimit = tc.parent
			n.runtimeCPU.root.limit = tc.parent
			fcMust(t, n.validateRuntimeCPUCeiling())
			runtimeCPUEnrollSQL(t, n)
			n.cfg.StartupMemoryPercent = 100
			n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}
			// Keep startup demand constant: it must not determine the run quota.
			claim, err := n.acquireWithDisk(t.Context(), "sandbox", "/owned/home", tc.vcpus, 500, 128<<20, 0, 0, 0)
			fcMust(t, err)
			// The SQL fixture has a closed root. CreateRun validates the actual
			// spec before this refusal, leaving the durable pre-mkdir intent.
			if err := claim.BeginNative(); err == nil || !strings.Contains(err.Error(), "root closed") {
				t.Fatalf("expected a valid intent to reach the closed root: %v", err)
			}
			record, err := n.readRuntimeCPURun(claim.sid)
			fcMust(t, err)
			if got := record.receipt.Spec.Limit; got != (RuntimeCPULimit{tc.want, tc.period}) || record.state != "intent" {
				t.Fatalf("persisted %s limit %+v, want %d %d", record.state, got, tc.want, tc.period)
			}
			fcMust(t, claim.Finish(false, false))
		})
	}
}

// Model the delegated root's controls and use the real hierarchy validator
// with fixture mount/membership evidence instead of the host's /proc.
func runtimeCPUAuthorityRoot(t *testing.T, r RuntimeCPUReceipt) *RuntimeCPURoot {
	t.Helper()
	root := runtimeCPURecoveryTestRoot(t, r)
	for name, value := range map[string]string{
		"cgroup.type": "domain\n", "cgroup.controllers": "cpu\n",
		"cgroup.subtree_control": "cpu\n", "cgroup.procs": "",
	} {
		runtimeCPUTestWrite(t, r.RootPath, name, value)
	}
	root.checkManagement = func(string) error {
		return runtimeCPUManagementOutside("/sys/fs/cgroup/workloads", "0::/management\n",
			"36 25 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
	}
	return root
}

func openRuntimeCPUStartupTestAuthority(t *testing.T, state string, root RuntimeCPUReceipt, startupWeight uint64) *NodeResources {
	t.Helper()
	n := runtimeCPUSQLAuthority(t, state)
	n.cfg.MemoryPolicy, n.cfg.StartupMemoryPercent = MeasuredHeadroom, 25
	n.cfg.RuntimeCPU.Root, n.cfg.RuntimeCPU.StartupWeight = root.RootPath, startupWeight
	n.runtimeCPU.root, n.runtimeCPU.receipt = runtimeCPUAuthorityRoot(t, root), root
	n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}
	runtimeCPUEnrollSQL(t, n)
	fcMust(t, n.db.QueryRow("SELECT COALESCE(SUM(charged),0) FROM resident").Scan(&n.committed))
	return n
}

func runtimeCPUStartupTestClaim(t *testing.T, startupWeight uint64) (*StartupClaim, *RuntimeCPURun, string) {
	t.Helper()
	_, path, id := runtimeCPUTestRoot(t)
	boot, err := runtimeCPUReadBootID()
	fcMust(t, err)
	root := RuntimeCPUReceipt{BootID: boot, RootPath: path, Root: id, ParentLimit: RuntimeCPULimit{400000, 100000}}
	runtimeCPUTestWrite(t, path, "cpu.max", "400000 100000\n")
	n := openRuntimeCPUStartupTestAuthority(t, filepath.Join(t.TempDir(), "node"), root, startupWeight)
	claim, run, child := runtimeCPURetirementClaimForSID(t, n, "starting")
	runtimeCPUTestWrite(t, child, "cgroup.type", "domain\n")
	runtimeCPUTestWrite(t, child, "cpu.max", "100000 100000\n")
	// Emulate kernel readback with ordinary control files. Keep the initial
	// string the same width as the first write, which does not truncate.
	initial := strings.Repeat("9", len(strconv.FormatUint(max(startupWeight, 100), 10)))
	runtimeCPUTestWrite(t, child, "cpu.weight", initial+"\n")
	fcMust(t, run.configure())
	return claim, run, child
}

func TestRuntimeCPUReadyFinishSettlesStartupWeightOffResourceLock(t *testing.T) {
	claim, run, child := runtimeCPUStartupTestClaim(t, 400)
	n := claim.node
	run.mu.Lock()
	n.mu.Lock()
	finished := make(chan error, 1)
	go func() { finished <- claim.Finish(true, true) }()
	deadline := time.Now().Add(2 * time.Second)
	for claim.opMu.TryLock() {
		claim.opMu.Unlock()
		if time.Now().After(deadline) {
			n.mu.Unlock()
			run.mu.Unlock()
			<-finished
			t.Fatal("Finish did not claim exclusive operation ownership")
		}
		runtime.Gosched()
	}
	// Give the current claim operation the resource lock before starting the
	// competing observer, with run custody still pinned by the test.
	runtime.Gosched()
	n.mu.Unlock()
	runtime.Gosched()
	observed := make(chan bool, 1)
	go func() {
		n.mu.Lock()
		observed <- n.claims[claim.sid] == claim && !claim.finished
		n.mu.Unlock()
	}()
	select {
	case pending := <-observed:
		run.mu.Unlock()
		fcMust(t, <-finished)
		if !pending {
			t.Fatal("Finish released claim ownership before verifying steady weight")
		}
	case <-time.After(2 * time.Second):
		run.mu.Unlock()
		<-finished
		<-observed
		t.Fatal("Finish blocked a resource observer while waiting for run custody")
	}

	var phase string
	var charged int64
	fcMust(t, n.db.QueryRow("SELECT phase,charged FROM resident WHERE sid=?", claim.sid).Scan(&phase, &charged))
	if phase != "resident" || charged != 0 || run.IsStartupBoosted() || n.cpu != 0 || n.pending != 0 {
		t.Fatalf("ready Finish failed to publish a steady resident and release startup capacity: phase=%s charged=%d", phase, charged)
	}
	weight, err := os.ReadFile(filepath.Join(child, "cpu.weight"))
	fcMust(t, err)
	if strings.TrimSpace(string(weight)) != "100" {
		t.Fatalf("ready Finish left active weight %q", weight)
	}

	// A second Finish must not even acquire the run, much less rewrite it.
	run.mu.Lock()
	go func() { finished <- claim.Finish(true, true) }()
	select {
	case err := <-finished:
		run.mu.Unlock()
		fcMust(t, err)
	case <-time.After(2 * time.Second):
		run.mu.Unlock()
		<-finished
		t.Fatal("repeat Finish attempted startup settlement again")
	}
}

func TestRuntimeCPUFailedStartupSettlesBoost(t *testing.T) {
	for _, owned := range []bool{false, true} {
		t.Run(fmt.Sprintf("owned=%t", owned), func(t *testing.T) {
			claim, run, child := runtimeCPUStartupTestClaim(t, 400)
			claim.nativeIntent = !owned // Exercise each retention condition independently.
			fcMust(t, claim.Finish(owned, false))
			weight, err := os.ReadFile(filepath.Join(child, "cpu.weight"))
			fcMust(t, err)
			if run.IsStartupBoosted() || strings.TrimSpace(string(weight)) != "100" ||
				claim.node.Status().PendingReasons[claim.sid] != "startup-cleanup-pending" {
				t.Fatalf("failed startup retained weight %q or lost cleanup custody: %+v", weight, claim.node.Status())
			}
		})
	}
}

func TestRuntimeCPUReopenFailedStartup(t *testing.T) {
	for _, reason := range []string{"startup-cleanup-pending", "unrelated"} {
		t.Run(reason, func(t *testing.T) {
			claim, _, child := runtimeCPUStartupTestClaim(t, 400)
			first := claim.node
			// A v0.9.1 rollback persisted the cleanup phase with only the
			// startup forecast charged and the original boost still applied.
			_, err := first.db.Exec("UPDATE resident SET phase='unknown',reason=? WHERE sid=?", reason, claim.sid)
			fcMust(t, err)
			n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, 700)
			weight, err := os.ReadFile(filepath.Join(child, "cpu.weight"))
			fcMust(t, err)
			if reason == "unrelated" {
				if n.ledgerErr != nil || !n.NativeCustodyUnknown(claim.sid) || strings.TrimSpace(string(weight)) != "400" {
					t.Fatalf("unrelated custody authorized boost settlement: %q, %v", weight, n.ledgerErr)
				}
				return
			}
			if strings.TrimSpace(string(weight)) != "100" || n.ledgerErr != nil || !n.Admission(500, 1<<30).Accepting ||
				n.Status().PendingReasons[claim.sid] != reason || n.committed != claim.declaredMemory {
				t.Fatalf("rollback recovery: weight=%q ledger=%v status=%+v", weight, n.ledgerErr, n.Status())
			}
		})
	}
}

func TestRuntimeCPUReadyFinishFailedReadbackKeepsFullCustody(t *testing.T) {
	// A shorter write leaves a suffix in this ordinary-file fixture, letting
	// the write succeed while the readback is not at the requested weight.
	claim, run, child := runtimeCPUStartupTestClaim(t, 1200)
	n := claim.node
	var declared, before int64
	fcMust(t, n.db.QueryRow("SELECT bytes,charged FROM resident WHERE sid=?", claim.sid).Scan(&declared, &before))
	if before >= declared {
		t.Fatalf("fixture did not start below full RAM commitment: %d of %d", before, declared)
	}
	err := claim.Finish(true, true)
	if _, unknown := errors.AsType[*runtimeCPUCustodyUnknownError](err); !unknown {
		t.Fatalf("failed settlement did not report original CPU custody uncertainty: %v", err)
	}
	var phase, reason string
	var charged int64
	fcMust(t, n.db.QueryRow("SELECT phase,reason,charged FROM resident WHERE sid=?", claim.sid).Scan(&phase, &reason, &charged))
	if phase != "unknown" || reason != runtimeCPUCustodyUnknownReason || charged != declared || n.committed != declared || n.ledgerErrRecoverable ||
		n.cpu != 0 || n.pending != 0 || n.claims[claim.sid] != nil || n.runtimeCPU.runs[claim.sid] != run || !run.IsStartupBoosted() {
		t.Fatalf("failed settlement lost full RAM or original CPU custody: phase=%s reason=%s charge=%d status=%+v", phase, reason, charged, n.Status())
	}
	if n.ledgerErr != nil || !n.NativeCustodyUnknown(claim.sid) || n.fencedCPU != 1000 || !n.Admission(500, 1<<30).Accepting {
		t.Fatalf("weight failure escaped its SID: %+v", n.Status())
	}
	weight, err := os.ReadFile(filepath.Join(child, "cpu.weight"))
	fcMust(t, err)
	if strings.TrimSpace(string(weight)) != "1000" {
		t.Fatalf("fixture failed to exercise post-write readback: weight=%q", weight)
	}
}

// Substitute only the independently opened cgroup root and numeric sampler.
// Reopen the actual authority lock, policy transaction, ledger and WAL reader.
func reopenRuntimeCPUStartup(t *testing.T, first *NodeResources, root RuntimeCPUReceipt, weight uint64) *NodeResources {
	t.Helper()
	fcMust(t, first.closeRuntimeCPU())
	fcMust(t, first.db.Close())
	fcMust(t, first.lock.Close())
	cfg := first.cfg
	cfg.RuntimeCPU = cloneRuntimeCPUConfig(cfg.RuntimeCPU)
	cfg.RuntimeCPU.StartupWeight = weight
	fcMust(t, normalizeResourceFields(&cfg))
	reader := numericReader()
	reader.sample(time.Now(), nil) // Baseline for the first published CPU sample.
	n := &NodeResources{
		cfg: cfg, reader: reader, cadence: time.Hour,
		runtimeCPU: &runtimeCPUResources{root: runtimeCPURecoveryTestRoot(t, root), receipt: root, runs: make(map[string]*RuntimeCPURun)},
	}
	n.runtimeCPU.root.checkManagement = first.runtimeCPU.root.checkManagement
	fcMust(t, n.openResourceLedger())
	t.Cleanup(func() { fcMust(t, n.Close()) })
	return n
}

func TestRuntimeCPURebootReclaimsInterruptedStartup(t *testing.T) {
	claim, _, _ := runtimeCPUStartupTestClaim(t, 400)
	first := claim.node
	first.cfg.AllowCrashRebootRebind = true
	root := first.runtimeCPU.receipt
	root.BootID = "12345678-1234-4234-8234-123456789abd"
	root.Root.Inode++
	n := reopenRuntimeCPUStartup(t, first, root, 400)
	if n.ledgerErr != nil || n.NativeCustodyUnknown(claim.sid) || len(n.runtimeCPU.runs) != 0 || !n.Admission(1000, 1<<30).Accepting {
		t.Fatalf("authenticated reboot retirement fenced recovery: %v, %+v", n.ledgerErr, n.Status())
	}
	var owner string
	fcMust(t, n.db.QueryRow("SELECT value FROM metadata WHERE key=?", runtimeCPURebootKey+claim.sid).Scan(&owner))
	if owner != "/owned/home" || n.committed != claim.memory {
		t.Fatalf("retirement lost the original reservation: owner=%q committed=%d", owner, n.committed)
	}
	// Old-boot cgroup retirement is not authority over the current slot.
	if !n.RebootRetiredUnknownCustody(claim.sid) || !IsIndeterminateCustody(n.beginResidentRemoval(claim.sid, owner, true)) {
		t.Fatal("interrupted birth lost its guarded-removal requirement after reboot")
	}
	fcMust(t, n.beginResidentRemoval(claim.sid, owner, false))
	defer n.endResidentRemoval(claim.sid)
	fcMust(t, n.settleResidentRemoval(claim.sid, owner, true, false))
	if s := n.Status(); s.TrackedResidents != 0 || s.CommittedMemoryBytes != 0 || n.ledgerErr != nil || n.RebootRetiredUnknownCustody(claim.sid) {
		t.Fatalf("reclaim left a charge or a latched error: %+v, %v", s, n.ledgerErr)
	}
}

func TestRuntimeCPUReopenDistinguishesNativeAndCPUFences(t *testing.T) {
	for _, reason := range []string{startupCustodyUnknownReason, runtimeCPUCustodyUnknownReason} {
		t.Run(reason, func(t *testing.T) {
			claim, run, _ := runtimeCPUStartupTestClaim(t, 400)
			first := claim.node
			fcMust(t, run.SettleSteadyWeight())
			_, err := first.db.Exec("UPDATE resident SET phase='unknown', reason=? WHERE sid=?", reason, claim.sid)
			fcMust(t, err)
			n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, 400)
			if !n.NativeCustodyUnknown(claim.sid) || n.committed != claim.declaredMemory ||
				n.ledgerErr != nil || n.fencedCPU != 1000 || !n.Admission(1000, 1<<30).Accepting {
				t.Fatalf("wrong fence scope: reason=%s ledger=%v status=%+v", reason, n.ledgerErr, n.Status())
			}
		})
	}
}

func TestRuntimeCPURecoverySettlesOnlyAuthenticatedStartup(t *testing.T) {
	for _, tc := range []struct {
		name, phase, state, actual, want string
		startup, reopened                uint64
		healthy                          bool
	}{
		{"interrupted startup", "native-starting", "configured", "400", "100", 400, 0, true},
		{"already settled before crash", "native-starting", "configured", "100", "100", 400, 700, true},
		{"completed resident drift", "resident", "configured", "400", "400", 400, 700, false},
		{"unknown creation state", "native-starting", "unknown", "400", "400", 400, 0, false},
		{"unexpected weight", "native-starting", "configured", "700", "700", 400, 700, false},
		{"failed settlement readback", "native-starting", "configured", "1200", "1000", 1200, 700, false},
		{"legacy receipt", "resident", "configured", "100", "100", 0, 700, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim, original, child := runtimeCPUStartupTestClaim(t, tc.startup)
			first := claim.node
			receipt := original.Receipt()
			record, err := first.readRuntimeCPURun(claim.sid)
			fcMust(t, err)
			if (tc.startup != 0) != strings.Contains(record.encoded, `"startupWeight":`) {
				t.Fatalf("unexpected receipt encoding for startupWeight=%d: %s", tc.startup, record.encoded)
			}
			_, err = first.db.Exec("UPDATE resident SET phase=? WHERE sid=?", tc.phase, claim.sid)
			fcMust(t, err)
			_, err = first.db.Exec("UPDATE runtime_cpu_run SET state=? WHERE sid=?", tc.state, claim.sid)
			fcMust(t, err)
			runtimeCPUTestWrite(t, child, "cpu.weight", tc.actual+"\n")
			weightPath := filepath.Join(child, "cpu.weight")
			old := time.Unix(1000000000, 0)
			fcMust(t, os.Chtimes(weightPath, old, old))
			n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, tc.reopened)
			var version int
			fcMust(t, n.db.QueryRow("SELECT version FROM policy").Scan(&version))
			if version != 2 {
				t.Fatalf("prospective startup config changed policy version: %d", version)
			}
			if n.ledgerErr != nil || !n.Admission(500, 1<<30).Accepting {
				t.Fatalf("original receipt recovery: ledger=%v status=%+v", n.ledgerErr, n.Status())
			}
			run := n.runtimeCPU.runs[claim.sid]
			if run == nil || run.Receipt() != receipt {
				t.Fatal("recovery lost or reinterpreted original CPU custody")
			}
			after, err := n.readRuntimeCPURun(claim.sid)
			fcMust(t, err)
			if after.encoded != record.encoded || after.state != tc.state {
				t.Fatalf("recovery changed original run receipt: %+v", after)
			}
			var phase, reason string
			var charged, declared int64
			fcMust(t, n.db.QueryRow("SELECT phase,reason,charged,bytes FROM resident WHERE sid=?", claim.sid).Scan(&phase, &reason, &charged, &declared))
			if tc.healthy {
				fcMust(t, run.verifyConfiguration())
				if phase == "native-starting" && (!n.NativeCustodyUnknown(claim.sid) || charged != declared || n.committed != declared) {
					t.Fatalf("interrupted startup lost its per-SID fence or full charge: charged=%d committed=%d", charged, n.committed)
				}
				if phase != tc.phase || run.IsStartupBoosted() || n.ledgerErr != nil {
					t.Fatalf("healthy recovery published a boost or changed original phase: %s, %v", phase, n.ledgerErr)
				}
			} else if phase != "unknown" || reason != runtimeCPUCustodyUnknownReason || charged != declared || n.committed != declared || !n.NativeCustodyUnknown(claim.sid) || n.fencedCPU != 1000 || n.ledgerErrRecoverable {
				t.Fatalf("failed recovery did not preserve full custody: phase=%s reason=%s charged=%d ledger=%v", phase, reason, charged, n.ledgerErr)
			}
			weight, err := os.ReadFile(weightPath)
			fcMust(t, err)
			info, err := os.Stat(weightPath)
			fcMust(t, err)
			if strings.TrimSpace(string(weight)) != tc.want || info.ModTime().Equal(old) != (tc.want == tc.actual) {
				t.Fatalf("phase %s/%s weight persisted as %q, mtime=%v, want %q", tc.phase, tc.state, weight, info.ModTime(), tc.want)
			}
			if !tc.healthy {
				// Restore matching counters; custody failure must still be final.
				runtimeCPUTestWrite(t, child, "cpu.weight", fmt.Sprintln(run.effectiveWeight()))
				if err := run.Start(exec.Command("true")); err == nil || !strings.Contains(err.Error(), "not launchable") {
					t.Fatalf("failed recovery left the original handle launchable: %v", err)
				}
			}
		})
	}
}

func TestRuntimeCPUScaledQuotaClampsToFirecrackerMaximum(t *testing.T) {
	p := RuntimeCPUConfig{QuotaUS: 100000, PeriodUS: 100000}
	vcpus := maxFirecrackerVCPUs + 1
	// Leave enough parent capacity that only the vCPU limit can cap the quota.
	parent := RuntimeCPULimit{QuotaUS: uint64(vcpus) * p.QuotaUS, PeriodUS: p.PeriodUS}
	limit := RuntimeCPULimit{QuotaUS: p.scaledQuotaUS(parent, vcpus), PeriodUS: p.PeriodUS}
	if want := maxFirecrackerVCPUs * p.QuotaUS; limit.QuotaUS != want {
		t.Fatalf("scaled quota for %d vCPUs = %d, want %d", vcpus, limit.QuotaUS, want)
	}
	if !p.matchesRunLimit(limit, parent) {
		t.Fatalf("scaled limit %+v rejected by readback", limit)
	}
}

func TestRuntimeCPUHeterogeneousRecovery(t *testing.T) {
	// Use the same ordinary-file observation seam as the recovery tests, with
	// independent child identities and the real SQLite policy and run ledger.
	_, path, id := runtimeCPUTestRoot(t)
	boot, err := runtimeCPUReadBootID()
	fcMust(t, err)
	root := RuntimeCPUReceipt{BootID: boot, RootPath: path, Root: id, ParentLimit: RuntimeCPULimit{1200000, 100000}}
	runtimeCPUTestWrite(t, path, "cpu.max", "1200000 100000\n")
	state := filepath.Join(t.TempDir(), "node")
	open := func(scale bool) *NodeResources {
		t.Helper()
		n := runtimeCPUSQLAuthority(t, state)
		n.cfg.RuntimeCPU.Root, n.cfg.RuntimeCPU.ScaleByVCPU = path, scale
		n.runtimeCPU.root = runtimeCPUAuthorityRoot(t, root)
		n.runtimeCPU.receipt = n.runtimeCPU.root.Receipt()
		runtimeCPUEnrollSQL(t, n)
		fcMust(t, n.verifyRuntimeCPUPolicy())
		return n
	}
	first := open(true)
	originals := make(map[string]RuntimeCPUReceipt)
	for sid, quota := range map[string]uint64{"one": 100000, "eight": 800000} {
		runtimeCPUSQLReservation(t, first, sid)
		r := runtimeCPUSQLIntentWithQuota(t, first, sid, quota)
		encoded, err := runtimeCPUEncodeReceipt(r)
		fcMust(t, err)
		child := filepath.Join(path, r.Spec.Name)
		fcMust(t, os.Mkdir(child, 0700))
		dir, err := runtimeCPUOpenDirectory(child)
		fcMust(t, err)
		r.Child, err = runtimeCPUIdentity(dir)
		fcMust(t, dir.Close())
		fcMust(t, err)
		runtimeCPUTestWrite(t, child, "cgroup.type", "domain\n")
		runtimeCPUTestWrite(t, child, "cpu.max", fmt.Sprintf("%d 100000\n", quota))
		runtimeCPUTestWrite(t, child, "cpu.weight", "100\n")
		r.Created, r.Configured = true, true
		fcMust(t, first.persistRuntimeCPUReceipt(t.Context(), sid, r.Spec.OperationID, encoded, r, "configured"))
		originals[sid] = r
	}
	fcMust(t, first.db.Close())

	// Reopen with scaling disabled and enabled again. Neither switch may
	// reinterpret a live run, change the base policy, or repair child drift.
	for _, scale := range []bool{false, true} {
		n := open(scale)
		fcMust(t, n.recoverRuntimeCPURuns())
		for sid, want := range originals {
			run := n.runtimeCPU.runs[sid]
			if run == nil || run.Receipt() != want {
				t.Fatalf("scale=%t: original %s receipt not recovered", scale, sid)
			}
			fcMust(t, run.verifyConfiguration())
		}
		if scale {
			runtimeCPUTestWrite(t, filepath.Join(path, originals["eight"].Spec.Name), "cpu.max", "100000 100000\n")
			if err := n.runtimeCPU.runs["eight"].verifyConfiguration(); err == nil {
				t.Fatal("accepted a live 8c child reset to the flat quota")
			}
		}
		fcMust(t, n.closeRuntimeCPU())
		fcMust(t, n.db.Close())
	}
}

func TestRuntimeCPUConfigAndReceiptStartupWeightBounds(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	p := n.cfg.RuntimeCPU
	for _, tc := range []struct {
		weight uint64
		valid  bool
	}{{0, true}, {99, false}, {100, true}, {101, true}, {10000, true}, {10001, false}} {
		p.StartupWeight = tc.weight
		if err := validateRuntimeCPUConfig(n.cfg); (err == nil) != tc.valid {
			t.Errorf("live startupWeight %d validation: %v", tc.weight, err)
		}
	}
	p.StartupWeight = 500
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "original")
	receipt := runtimeCPUSQLIntent(t, n, "original")
	for _, tc := range []struct {
		weight uint64
		valid  bool
	}{{0, true}, {99, false}, {100, true}, {101, true}, {10000, true}, {10001, false}} {
		receipt.Spec.StartupWeight = tc.weight
		encoded, err := runtimeCPUEncodeReceipt(receipt)
		fcMust(t, err)
		_, err = n.db.Exec("UPDATE runtime_cpu_run SET receipt=? WHERE sid='original'", encoded)
		fcMust(t, err)
		record, err := n.readRuntimeCPURun("original")
		if (err == nil) != tc.valid || tc.valid && record.receipt != receipt {
			t.Errorf("recorded startupWeight %d (live %d): receipt=%+v err=%v", tc.weight, p.StartupWeight, record.receipt, err)
		}
	}
}

func TestRuntimeCPURejectsImpossibleReceiptLimits(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	n.cfg.RuntimeCPU.ScaleByVCPU = true
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "original")
	r := runtimeCPUSQLIntent(t, n, "original")
	for _, limit := range []RuntimeCPULimit{{99999, 100000}, {100001, 100000}, {500000, 100000}, {200000, 99999}} {
		r.Spec.Limit = limit
		encoded, err := runtimeCPUEncodeReceipt(r)
		fcMust(t, err)
		_, err = n.db.Exec("UPDATE runtime_cpu_run SET receipt=? WHERE sid='original'", encoded)
		fcMust(t, err)
		if _, err := n.readRuntimeCPURun("original"); err == nil {
			t.Fatalf("accepted impossible original limit %+v", limit)
		}
	}
}

type runtimeCPUCountingReader struct {
	*numericResources
	samples int
}

func (r *runtimeCPUCountingReader) sample(now time.Time, runs map[string]*startingRun) resourceFrame {
	r.samples++
	return r.numericResources.sample(now, runs)
}

func TestRuntimeCPUVersionedPolicyDurablyRefusesLegacyReaders(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	n := runtimeCPUSQLAuthority(t, dir)
	runtimeCPUEnrollSQL(t, n)
	if err := n.checkpointRuntimeCPUPolicy(); err != nil {
		t.Fatal(err)
	}
	// immutable=1 reads the main file without WAL recovery. This must be a real
	// incompatible policy schema, not a marker only new readers know to inspect.
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, "resources.sqlite")}
	old, err := sql.Open("sqlite3", u.String()+"?immutable=1&mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	var pool int64
	if err = old.QueryRow("SELECT mode,pool FROM policy WHERE id=1").Scan(&mode, &pool); err == nil {
		t.Fatal("legacy main-file reader accepted enabled CPU policy")
	}
	old.Close()
	if err = n.db.Close(); err != nil {
		t.Fatal(err)
	}
	reader := &runtimeCPUCountingReader{numericResources: numericReader()}
	if opened, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPoolBytes: 8 << 30}, reader, time.Hour); err == nil {
		opened.Close()
		t.Fatal("nil runtimeCPU reopened an enrolled authority")
	}
	if reader.samples != 0 {
		t.Fatalf("legacy refusal occurred after %d sampler effects", reader.samples)
	}
}

func TestRuntimeCPUDisabledConstructorPreservesLegacySchemaAndDefaults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	n, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPoolBytes: 8 << 30}, numericReader(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	var statement, mode string
	var pool int64
	if err = n.db.QueryRow("SELECT sql FROM sqlite_master WHERE name='policy'").Scan(&statement); err != nil || !resourceTableMatches(statement, resourcePolicyDefinition) {
		t.Fatalf("legacy schema changed: %q %v", statement, err)
	}
	if err = n.db.QueryRow("SELECT mode,pool FROM policy WHERE id=1").Scan(&mode, &pool); err != nil || mode != string(Guaranteed) || pool != 8<<30 || n.runtimeCPU != nil || n.cfg.RuntimeCPU != nil {
		t.Fatalf("legacy default changed: mode=%q pool=%d err=%v", mode, pool, err)
	}
	encoded, err := json.Marshal(n.cfg)
	if err != nil || strings.Contains(string(encoded), "runtimeCPU") {
		t.Fatalf("disabled JSON acquired runtimeCPU fields: %s %v", encoded, err)
	}
	var tables int
	if err = n.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='runtime_cpu_run'").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("disabled constructor enrolled CPU state: tables=%d err=%v", tables, err)
	}
}

func TestRuntimeCPUEnrollmentRequiresActualResidentDrain(t *testing.T) {
	for _, drained := range []bool{false, true} {
		t.Run(map[bool]string{false: "resident", true: "drained"}[drained], func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			if _, err := n.db.Exec("CREATE TABLE " + resourcePolicyDefinition + "; CREATE TABLE " + resourceResidentDefinition); err != nil {
				t.Fatal(err)
			}
			if _, err := n.db.Exec("INSERT INTO policy(id,mode,pool) VALUES(1,?,?)", string(MeasuredHeadroom), 4<<30); err != nil {
				t.Fatal(err)
			}
			if !drained {
				runtimeCPUSQLReservation(t, n, "existing")
			}
			err := n.withPolicyTx(n.prepareRuntimeCPUPolicy)
			if !drained {
				if err == nil {
					t.Fatal("enrolled a nonempty pool")
				}
				var mode string
				if err = n.db.QueryRow("SELECT mode FROM policy WHERE id=1").Scan(&mode); err != nil || mode != string(MeasuredHeadroom) {
					t.Fatalf("failed enrollment rewrote legacy policy: %q %v", mode, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var mode string
			var pool int64
			if err = n.db.QueryRow("SELECT memory_mode,pool FROM policy WHERE id=1").Scan(&mode, &pool); err != nil || mode != string(MeasuredHeadroom) || pool != 4<<30 {
				t.Fatalf("drained enrollment discarded memory policy: %s %d %v", mode, pool, err)
			}
			if err = n.verifyRuntimeCPUPolicy(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRuntimeCPUImmutablePolicyRejectsMismatchWithoutRewriting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*NodeResources)
	}{
		{"quota", func(n *NodeResources) { n.cfg.RuntimeCPU.QuotaUS++ }},
		{"period", func(n *NodeResources) { n.cfg.RuntimeCPU.PeriodUS++ }},
		{"weight", func(n *NodeResources) { n.cfg.RuntimeCPU.Weight++ }},
		{"root-path", func(n *NodeResources) { n.cfg.RuntimeCPU.Root = "/different/workloads" }},
		{"root-inode", func(n *NodeResources) { n.runtimeCPU.receipt.Root.Inode++ }},
		{"root-device", func(n *NodeResources) { n.runtimeCPU.receipt.Root.Device++ }},
		{"boot", func(n *NodeResources) { n.runtimeCPU.receipt.BootID = "87654321-1234-4234-8234-123456789abc" }},
		{"parent-limit", func(n *NodeResources) { n.runtimeCPU.receipt.ParentLimit.QuotaUS++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			runtimeCPUEnrollSQL(t, n)
			runtimeCPUSQLReservation(t, n, "original")
			original := runtimeCPUSQLIntent(t, n, "original")
			before, err := runtimeCPUEncodeReceipt(original)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(n)
			if err = n.withPolicyTx(n.prepareRuntimeCPUPolicy); err == nil {
				t.Fatal("reinterpreted immutable original CPU policy")
			}
			var retained string
			var charge int64
			if err = n.db.QueryRow("SELECT c.receipt,r.charged FROM runtime_cpu_run c JOIN resident r ON r.sid=c.sid WHERE c.sid='original'").Scan(&retained, &charge); err != nil || retained != before || charge != 1<<30 {
				t.Fatalf("mismatch erased original custody: charge=%d err=%v", charge, err)
			}
		})
	}
}

func TestRuntimeCPUDrainedParentRebindRequiresOriginalRootCustody(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reboot  bool
		change  func(*NodeResources)
		corrupt func(*RuntimeCPUReceipt)
		rewrite func(string) string
	}{
		{name: "root path after reboot", reboot: true, change: func(n *NodeResources) {
			n.cfg.RuntimeCPU.Root = "/different/workloads"
			n.runtimeCPU.receipt.RootPath = n.cfg.RuntimeCPU.Root
		}},
		{name: "root device on same boot", change: func(n *NodeResources) { n.runtimeCPU.receipt.Root.Device++ }},
		{name: "root inode on same boot", change: func(n *NodeResources) { n.runtimeCPU.receipt.Root.Inode++ }},
		{name: "missing prior inode", reboot: true, corrupt: func(r *RuntimeCPUReceipt) { r.Root.Inode = 0 }},
		{name: "invalid prior boot", reboot: true, corrupt: func(r *RuntimeCPUReceipt) { r.BootID = "not-a-boot-id" }},
		{name: "unlimited prior parent", corrupt: func(r *RuntimeCPUReceipt) { r.ParentLimit.QuotaUS = 0 }},
		{name: "invalid prior period", corrupt: func(r *RuntimeCPUReceipt) { r.ParentLimit.PeriodUS = 999 }},
		{name: "prior child receipt", corrupt: func(r *RuntimeCPUReceipt) { r.Created = true }},
		{name: "malformed receipt", rewrite: func(string) string { return "{" }},
		{name: "missing receipt fields", rewrite: func(string) string {
			return `{"BootID":"12345678-1234-4234-8234-123456789abc","Root":{"Device":20,"Inode":30}}`
		}},
		{name: "unknown receipt field", rewrite: func(s string) string {
			return strings.TrimSuffix(s, "}") + `,"Unexpected":true}`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "node")
			first := runtimeCPUSQLAuthority(t, dir)
			runtimeCPUEnrollSQL(t, first)
			original := first.runtimeCPU.receipt
			if tc.corrupt != nil {
				tc.corrupt(&original)
			}
			before, err := runtimeCPUEncodeReceipt(original)
			fcMust(t, err)
			if tc.rewrite != nil {
				before = tc.rewrite(before)
			}
			if tc.corrupt != nil || tc.rewrite != nil {
				_, err = first.db.Exec("UPDATE policy SET cpu_root_receipt=? WHERE id=1", before)
				fcMust(t, err)
			}
			fcMust(t, first.db.Close())

			n := runtimeCPUSQLAuthority(t, dir)
			n.runtimeCPU.receipt.ParentLimit.QuotaUS = 600000
			n.cfg.RuntimeCPU.Weight++
			if tc.reboot {
				n.runtimeCPU.receipt.BootID = "87654321-1234-4234-8234-123456789abc"
				n.runtimeCPU.receipt.Root = RuntimeCPUDirectoryIdentity{Device: 21, Inode: 31}
			}
			if tc.change != nil {
				tc.change(n)
			}
			if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); !errors.Is(err, errRuntimeCPUPolicyMismatch) {
				t.Fatalf("reopened with invalid original root custody: %v", err)
			}
			var after string
			var weight uint64
			fcMust(t, n.db.QueryRow("SELECT cpu_root_receipt,cpu_weight FROM policy WHERE id=1").Scan(&after, &weight))
			if after != before || weight != 100 {
				t.Fatalf("rejected restart rewrote original receipt or weight: %q/%d", after, weight)
			}
		})
	}
}

func TestRuntimeCPUOriginalPendingIntentSurvivesRestartWithoutAdoption(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			first := custodyTestAuthority(t, Guaranteed)
			runtimeCPUSQLReservation(t, first, "pending")
			original := runtimeCPUSQLIntent(t, first, "pending")
			path := filepath.Join(original.RootPath, original.Spec.Name)
			if existing {
				fcMust(t, os.Mkdir(path, 0700))
			}
			n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, 0)
			if len(n.runtimeCPU.runs) != 0 || !n.NativeCustodyUnknown("pending") {
				t.Fatal("pending intent was adopted or lost its SID fence")
			}
			claim := &StartupClaim{node: n, sid: "pending", memory: 1 << 30}
			if err := claim.BeginNative(); !IsIndeterminateCustody(err) {
				t.Fatalf("pending original operation allowed another launch: %v", err)
			}
			record, err := n.readRuntimeCPURun("pending")
			if err != nil || record.receipt != original || record.state != "intent" || n.committed != 1<<30 {
				t.Fatalf("restart lost original intent: %+v charge=%d err=%v", record, n.committed, err)
			}
			if existing {
				if err := n.ProveRuntimeCPUAbsentOrEmpty(t.Context(), "pending"); !IsIndeterminateCustody(err) || !errors.Is(err, unix.EEXIST) {
					t.Fatalf("existing intent passed read-only proof: %v", err)
				}
				if err := n.ConfirmAbsent("pending", "/owned/home"); !IsIndeterminateCustody(err) {
					t.Fatalf("native absence released unknown mkdir custody: %v", err)
				}
				if !n.NativeCustodyUnknown("pending") || n.fencedCPU != 1000 || n.committed != 1<<30 ||
					n.ledgerErr != nil || !n.Admission(1000, 1<<30).Accepting {
					t.Fatalf("unidentified intent lost its charge or fenced unrelated SIDs: %+v", n.Status())
				}
				_, err = os.Stat(path)
				fcMust(t, err)
				return
			}
			if n.ledgerErr != nil || !n.Admission(1, 1).Accepting || n.fencedCPU != 1000 {
				t.Fatalf("missing original intent fenced unrelated sandboxes: %+v", n.Status())
			}
			fcMust(t, n.ProveRuntimeCPUAbsentOrEmpty(t.Context(), "pending"))
			fcMust(t, n.ConfirmAbsent("pending", "/owned/home"))
			if n.fencedCPU != 0 || n.committed != 0 || n.NativeCustodyUnknown("pending") {
				t.Fatal("absent intent retained its promise")
			}
		})
	}
}

// Bind an ordinary directory to a real reservation and durable receipt.
// Supply all controls required for an authenticated retirement; no process runs.
func runtimeCPURetirementClaim(t *testing.T, disk bool) (*StartupClaim, *RuntimeCPURun, string) {
	t.Helper()
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	_, path, id := runtimeCPUTestRoot(t)
	n.cfg.RuntimeCPU.Root = path
	n.runtimeCPU.receipt.RootPath, n.runtimeCPU.receipt.Root = path, id
	boot, err := runtimeCPUReadBootID()
	fcMust(t, err)
	n.runtimeCPU.receipt.BootID = boot
	n.runtimeCPU.root = runtimeCPUAuthorityRoot(t, n.runtimeCPU.receipt)
	runtimeCPUTestWrite(t, path, "cpu.max", "400000 100000\n")
	n.cfg.MemoryPolicy, n.cfg.StartupMemoryPercent = MeasuredHeadroom, 25
	n.frame = resourceFrame{at: time.Now(), capacity: 4000, freeCPU: 4000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}
	runtimeCPUEnrollSQL(t, n)
	if disk {
		n.cfg.Disk, n.frame.disk = testDiskConfig(path), testDiskFrame()
		_, err := n.db.Exec("CREATE TABLE " + diskResidentDefinition)
		fcMust(t, err)
	}
	return runtimeCPURetirementClaimForSID(t, n, "retiring")
}

func runtimeCPURetirementClaimForSID(t *testing.T, n *NodeResources, sid string) (*StartupClaim, *RuntimeCPURun, string) {
	t.Helper()
	var diskBytes, inodes int64
	if n.cfg.Disk != nil {
		diskBytes, inodes = 1<<30, n.cfg.Disk.PerSandboxHostInodes
	}
	claim, err := n.AcquireWithDisk(t.Context(), sid, "/owned/home", 1000, 1<<30, diskBytes, inodes)
	fcMust(t, err)
	receipt := runtimeCPUSQLIntent(t, n, claim.sid)
	encoded, err := runtimeCPUEncodeReceipt(receipt)
	fcMust(t, err)
	child := filepath.Join(receipt.RootPath, receipt.Spec.Name)
	fcMust(t, os.Mkdir(child, 0700))
	dir, err := runtimeCPUOpenDirectory(child)
	fcMust(t, err)
	t.Cleanup(func() { dir.Close() })
	root, err := runtimeCPUOpenDirectory(receipt.RootPath)
	fcMust(t, err)
	t.Cleanup(func() { root.Close() })
	receipt.Child, err = runtimeCPUIdentity(dir)
	fcMust(t, err)
	receipt.Created, receipt.Configured = true, true
	run := &RuntimeCPURun{root: root, child: dir, receipt: receipt}
	fcMust(t, claim.completeRuntimeCPUCreation(run, nil, receipt.Spec.OperationID, encoded))
	runtimeCPUTestWrite(t, child, "cgroup.type", "domain\n")
	runtimeCPUTestWrite(t, child, "cpu.max", "100000 100000\n")
	runtimeCPUTestWrite(t, child, "cpu.weight", "100\n")
	runtimeCPUTestWrite(t, child, "cgroup.procs", "")
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\n")
	return claim, run, child
}

func checkRuntimeCPURetireBusy(t *testing.T, n *NodeResources, sid string, run *RuntimeCPURun) {
	t.Helper()
	var phase, reason string
	var charge int64
	fcMust(t, n.db.QueryRow("SELECT phase,reason,charged FROM resident WHERE sid=?", sid).Scan(&phase, &reason, &charge))
	if phase != "unknown" || reason != "runtime-cpu-retire-busy" || charge != 1<<30 || n.committed != charge {
		t.Fatalf("busy resident: phase=%q reason=%q charge=%d committed=%d", phase, reason, charge, n.committed)
	}
	record, err := n.readRuntimeCPURun(sid)
	if err != nil || record.state != "retiring" || record.receipt != run.Receipt() || n.runtimeCPU.runs[sid] != run || !run.draining {
		t.Fatalf("lost original custody: record=%+v err=%v", record, err)
	}
	var admission ResourceAdmission
	if n.cfg.Disk == nil {
		admission = n.Admission(500, 1<<30)
	} else {
		var bytes, inodes int64
		fcMust(t, n.db.QueryRow("SELECT phase,reason,disk_bytes,disk_inodes FROM disk_resident WHERE sid=?", sid).Scan(&phase, &reason, &bytes, &inodes))
		if phase != "unknown" || reason != "runtime-cpu-retire-busy" || bytes != 1<<30 || inodes != n.cfg.Disk.PerSandboxHostInodes || n.committedDiskBytes != bytes || n.committedDiskInodes != inodes {
			t.Fatalf("busy disk reservation: phase=%q reason=%q bytes=%d inodes=%d", phase, reason, bytes, inodes)
		}
		admission = n.AdmissionWithDisk(500, 1<<30, bytes, inodes)
	}
	if n.ledgerErr != nil || !admission.Accepting || admission.AvailableMemoryBytes != n.cfg.MemoryPoolBytes-charge {
		t.Fatalf("busy resident fenced or mischarged other work: ledger=%v admission=%+v", n.ledgerErr, admission)
	}
}

func allowRuntimeCPURemoval(t *testing.T, run *RuntimeCPURun, child string) {
	t.Helper()
	// Unlike cgroupfs, a temp directory needs its ordinary control files
	// unlinked before the original directory can be removed.
	run.removeDir = func(fd int, name string) error {
		for _, control := range []string{"cgroup.procs", "cgroup.events", "cgroup.type", "cpu.max", "cpu.weight"} {
			fcMust(t, os.Remove(filepath.Join(child, control)))
		}
		return unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
	}
}

func TestRuntimeCPUConfirmAbsentBusyRetainsAndRefundsFullCharge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claim, run, child := runtimeCPURetirementClaim(t, false)
		n, sid, owner := claim.node, claim.sid, run.Receipt().Spec.Home
		fcMust(t, claim.Finish(true, true))
		if n.committed != 0 {
			t.Fatalf("ready measured resident still charged %d", n.committed)
		}
		start := time.Now()
		err := n.ConfirmAbsent(sid, owner)
		if !errors.Is(err, errRuntimeCPURetireBusy) || time.Since(start) != 2*time.Second {
			t.Fatalf("populated timeout after %v: %v", time.Since(start), err)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)

		// Even after populated clears, rmdir can still be busy. A second
		// timeout must not debit the already promoted resident again.
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
		run.removeDir = func(int, string) error { return unix.EBUSY }
		err = n.ConfirmAbsent(sid, owner)
		if !errors.Is(err, errRuntimeCPURetireBusy) || !errors.Is(err, unix.EBUSY) {
			t.Fatalf("rmdir timeout lost busy classification or errno: %v", err)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)

		allowRuntimeCPURemoval(t, run, child)
		fcMust(t, n.ConfirmAbsent(sid, owner))
		if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) || !run.Receipt().Retired || n.runtimeCPU.runs[sid] != nil {
			t.Fatalf("original child not retired on retry: %v", err)
		}
		var residents, receipts int
		fcMust(t, n.db.QueryRow("SELECT (SELECT COUNT(*) FROM resident), (SELECT COUNT(*) FROM runtime_cpu_run)").Scan(&residents, &receipts))
		if a := n.Admission(500, 1<<30); residents != 0 || receipts != 0 || n.committed != 0 || n.ledgerErr != nil || !a.Accepting || a.AvailableMemoryBytes != n.cfg.MemoryPoolBytes {
			t.Fatalf("retry did not refund the full promise: residents=%d receipts=%d committed=%d ledger=%v admission=%+v", residents, receipts, n.committed, n.ledgerErr, a)
		}
	})
}

func TestRuntimeCPUConfirmAbsentZeroPID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claim, run, child := runtimeCPURetirementClaim(t, false)
		n, sid, owner := claim.node, claim.sid, run.Receipt().Spec.Home
		fcMust(t, claim.Finish(true, true))
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
		runtimeCPUTestWrite(t, child, "cgroup.procs", "0\n")
		start := time.Now()
		err := n.ConfirmAbsent(sid, owner)
		if !errors.Is(err, errRuntimeCPURetireBusy) || time.Since(start) != runtimeCPURetireTimeout {
			t.Fatalf("zero PID timeout after %v: %v", time.Since(start), err)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)

		allowRuntimeCPURemoval(t, run, child)
		time.AfterFunc(runtimeCPURetirePoll/2, func() {
			if err := os.WriteFile(filepath.Join(child, "cgroup.procs"), nil, 0600); err != nil {
				t.Error(err)
			}
		})
		fcMust(t, n.ConfirmAbsent(sid, owner))
		if !run.Receipt().Retired || n.runtimeCPU.runs[sid] != nil || n.committed != 0 || n.ledgerErr != nil {
			t.Fatalf("zero PID did not settle: receipt=%+v committed=%d ledger=%v", run.Receipt(), n.committed, n.ledgerErr)
		}
	})
}

func TestRuntimeCPURetirementRequiresCommittedIntent(t *testing.T) {
	claim, run, child := runtimeCPUStartupTestClaim(t, 400)
	n := claim.node
	fcMust(t, claim.Finish(true, false))
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
	run.removeDir = func(int, string) error { return os.RemoveAll(child) }
	_, err := n.db.Exec(`CREATE TRIGGER reject_intent BEFORE UPDATE OF state ON runtime_cpu_run
		BEGIN SELECT RAISE(ABORT, 'intent rejected'); END`)
	fcMust(t, err)
	if err := n.ConfirmAbsent(claim.sid, run.Receipt().Spec.Home); err == nil || !strings.Contains(err.Error(), "intent rejected") {
		t.Fatalf("retirement ignored the failed intent: %v", err)
	}
	if _, err := os.Stat(child); err != nil || run.Receipt().Retired {
		t.Fatalf("unlinked without a durable intent: %v", err)
	}
}

func TestRuntimeCPURestartAcrossRetirementUnlink(t *testing.T) {
	for _, point := range []string{"before unlink", "after unlink", "unmarked", "wrong operation", "missing parent control", "replaced child"} {
		t.Run(point, func(t *testing.T) {
			claim, run, child := runtimeCPUStartupTestClaim(t, 400)
			first, sid, original := claim.node, claim.sid, run.Receipt()
			fcMust(t, claim.Finish(true, false))
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			if point == "unmarked" {
				fcMust(t, os.RemoveAll(child))
			} else {
				run.removeDir = func(int, string) error {
					// Observe the committed marker at the irreversible syscall.
					record, err := first.readRuntimeCPURun(sid)
					fcMust(t, err)
					if record.state != "retiring" || record.receipt != original {
						t.Fatalf("unlink without the original retirement intent: %+v", record)
					}
					if point == "before unlink" {
						return unix.ENOSPC
					}
					return os.RemoveAll(child) // emulate removal of cgroupfs control files
				}
				_, _, err := first.prepareRetireRuntimeCPURunForDelete(t.Context(), sid, original.Spec.Home)
				if point == "before unlink" {
					if !errors.Is(err, unix.ENOSPC) {
						t.Fatalf("expected interrupted unlink: %v", err)
					}
				} else {
					fcMust(t, err)
				}
			}
			switch point {
			case "wrong operation":
				_, err := first.db.Exec("UPDATE runtime_cpu_run SET operation=? WHERE sid=?", strings.Repeat("0", 32), sid)
				fcMust(t, err)
			case "missing parent control":
				fcMust(t, os.Remove(filepath.Join(original.RootPath, "cpu.max")))
			case "replaced child":
				fcMust(t, os.Mkdir(child, 0700))
			}
			charge := first.committed
			n := reopenRuntimeCPUStartup(t, first, first.runtimeCPU.receipt, 400)
			if point != "before unlink" && point != "after unlink" {
				if n.ledgerErr == nil || n.ledgerErrRecoverable || !n.NativeCustodyUnknown(sid) {
					t.Fatalf("unverified absence lost its fence: %v, %+v", n.ledgerErr, n.Status())
				}
				return
			}
			record, err := n.readRuntimeCPURun(sid)
			fcMust(t, err)
			if n.ledgerErr != nil || !n.Admission(500, 1<<30).Accepting || n.committed != charge || charge == 0 {
				t.Fatalf("restart lost charge or fenced admission: %v, %+v", n.ledgerErr, n.Status())
			}
			if point == "before unlink" {
				recovered := n.runtimeCPU.runs[sid]
				if recovered == nil || recovered.Receipt() != original || record.state != "retiring" {
					t.Fatal("restart lost the surviving original child")
				}
				recovered.removeDir = func(int, string) error { return os.RemoveAll(child) }
			} else if record.state != "retired" || !record.receipt.Retired || n.runtimeCPU.runs[sid] != nil {
				t.Fatal("restart did not finalize the unlinked child")
			}
			fcMust(t, n.ConfirmAbsent(sid, original.Spec.Home))
			if n.committed != 0 || n.Status().TrackedResidents != 0 {
				t.Fatalf("cleanup could not settle the original reservation: %+v", n.Status())
			}
		})
	}
}

func TestRuntimeCPUNarrowedRetirePreservesCustody(t *testing.T) {
	// cgroupfs removes control files with the directory; the fixture's
	// ordinary files need to be unlinked explicitly at the syscall seam.
	removeChild := func(fd int, name string) error {
		for _, control := range []string{"cgroup.procs", "cgroup.events", "cgroup.type", "cpu.max", "cpu.weight"} {
			if err := unix.Unlinkat(fd, filepath.Join(name, control), 0); err != nil {
				return err
			}
		}
		return unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
	}

	t.Run("128 concurrent teardowns", func(t *testing.T) {
		const count = 128
		claim, run, child := runtimeCPURetirementClaim(t, false)
		n, owner := claim.node, run.Receipt().Spec.Home
		var sids [count]string
		var runs [count]*RuntimeCPURun
		for i := range sids {
			if i > 0 {
				claim, run, child = runtimeCPURetirementClaimForSID(t, n, fmt.Sprintf("retiring-%d", i))
			}
			fcMust(t, claim.Finish(true, true))
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			run.removeDir = removeChild
			sids[i], runs[i] = claim.sid, run
		}
		start := make(chan struct{})
		results := make(chan error, count)
		for _, sid := range sids {
			go func() {
				<-start
				results <- n.ConfirmAbsent(sid, owner)
			}()
		}
		close(start)
		for range sids {
			if err := <-results; err != nil {
				t.Errorf("concurrent absence: %v", err)
			}
		}
		var remaining int
		fcMust(t, n.db.QueryRow("SELECT (SELECT count(*) FROM resident)+(SELECT count(*) FROM runtime_cpu_run)").Scan(&remaining))
		if remaining != 0 || len(n.runtimeCPU.runs) != 0 || n.Status().TrackedResidents != 0 {
			t.Fatalf("concurrent teardown retained %d rows and %d run handles", remaining, len(n.runtimeCPU.runs))
		}
		for i, run := range runs {
			if !run.Receipt().Retired || run.child != nil || run.root != nil {
				t.Fatalf("teardown of %s did not close retired custody", sids[i])
			}
		}
	})

	t.Run("failed commit retains the same run for a one-commit retry", func(t *testing.T) {
		claim, run, child := runtimeCPURetirementClaim(t, true)
		n, sid, original := claim.node, claim.sid, run.Receipt()
		owner := original.Spec.Home
		fcMust(t, claim.Finish(true, false))
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
		unlinks := 0
		run.removeDir = func(fd int, name string) error {
			unlinks++
			return removeChild(fd, name)
		}
		rebootKey := runtimeCPURebootKey + sid
		_, err := n.db.Exec("INSERT INTO metadata(key,value) VALUES(?,?)", rebootKey, owner)
		fcMust(t, err)
		_, err = n.db.Exec(`CREATE TABLE retire_commit_failure (sid TEXT REFERENCES resident(sid) DEFERRABLE INITIALLY DEFERRED);
			CREATE TRIGGER fail_retire_commit AFTER DELETE ON resident BEGIN
				INSERT INTO retire_commit_failure VALUES(OLD.sid);
			END`)
		fcMust(t, err)

		before := n.batcher.Stats().CommitAttempts
		if err = n.ConfirmAbsent(sid, "/not-the-owner"); !errors.Is(err, errResidentOwner) || unlinks != 0 || n.batcher.Stats().CommitAttempts != before {
			t.Fatalf("wrong owner reached retirement: err=%v unlinks=%d", err, unlinks)
		}
		err = n.ConfirmAbsent(sid, owner)
		if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") || unlinks != 1 {
			t.Fatalf("expected failed commit after unlink: err=%v unlinks=%d", err, unlinks)
		}
		record, err := n.readRuntimeCPURun(sid)
		fcMust(t, err)
		var rows int
		query := `SELECT (SELECT count(*) FROM resident WHERE sid=?)+(SELECT count(*) FROM runtime_cpu_run WHERE sid=?)
			+(SELECT count(*) FROM disk_resident WHERE sid=?)+(SELECT count(*) FROM metadata WHERE key=?)`
		fcMust(t, n.db.QueryRow(query, sid, sid, sid, rebootKey).Scan(&rows))
		if rows != 4 || record.state != "retiring" || record.receipt != original || n.runtimeCPU.runs[sid] != run || !run.Receipt().Retired ||
			run.child == nil || run.root == nil || n.committed != claim.memory || n.committedDiskBytes != claim.diskBytes || n.committedDiskInodes != claim.diskInodes {
			t.Fatalf("failed commit lost custody or charge: rows=%d record=%+v status=%+v", rows, record, n.Status())
		}
		_, err = n.db.Exec("DROP TRIGGER fail_retire_commit")
		fcMust(t, err)
		before = n.batcher.Stats().CommitAttempts
		fcMust(t, n.ConfirmAbsent(sid, owner))
		fcMust(t, n.db.QueryRow(query, sid, sid, sid, rebootKey).Scan(&rows))
		if rows != 0 || unlinks != 1 || n.batcher.Stats().CommitAttempts != before+1 || n.runtimeCPU.runs[sid] != nil ||
			run.child != nil || run.root != nil || n.committed != 0 || n.committedDiskBytes != 0 || n.committedDiskInodes != 0 {
			t.Fatalf("retired-handle retry did not settle atomically: rows=%d unlinks=%d commits=%d status=%+v", rows, unlinks, n.batcher.Stats().CommitAttempts-before, n.Status())
		}
		fcMust(t, n.ConfirmAbsent(sid, owner))
		if n.batcher.Stats().CommitAttempts != before+1 {
			t.Fatal("already absent SID submitted another write")
		}
	})

	t.Run("claim-owned removal needs no explicit owner", func(t *testing.T) {
		claim, run, child := runtimeCPURetirementClaim(t, false)
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
		run.removeDir = removeChild
		n := claim.node
		fcMust(t, claim.Finish(false, false))
		if !run.Receipt().Retired || n.runtimeCPU.runs[claim.sid] != nil || n.Status().TrackedResidents != 0 {
			t.Fatal("claim's own removal did not retire and settle")
		}
	})

	for _, update := range []struct{ name, stmt string }{
		{"state", "UPDATE runtime_cpu_run SET state='configured' WHERE sid=?"},
		{"operation", "UPDATE runtime_cpu_run SET operation='tampered' WHERE sid=?"},
		{"receipt", "UPDATE runtime_cpu_run SET receipt=receipt||' ' WHERE sid=?"},
	} {
		t.Run("CAS rejects changed "+update.name, func(t *testing.T) {
			claim, run, child := runtimeCPURetirementClaim(t, true)
			n, sid, owner := claim.node, claim.sid, run.Receipt().Spec.Home
			fcMust(t, claim.Finish(true, true))
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			run.removeDir = func(fd int, name string) error {
				if err := removeChild(fd, name); err != nil {
					return err
				}
				_, err := n.db.Exec(update.stmt, sid)
				return err
			}
			err := n.ConfirmAbsent(sid, owner)
			if !errors.Is(err, errRuntimeCPUDeleteReceiptChanged) || n.ledgerErrRecoverable ||
				n.runtimeCPU.runs[sid] != run || !run.Receipt().Retired || run.child == nil || run.root == nil {
				t.Fatalf("changed durable %s did not retain and fence the original: %v", update.name, err)
			}
			var reason string
			var charged int64
			var diskRows, runRows int
			fcMust(t, n.db.QueryRow(`SELECT reason,charged,(SELECT count(*) FROM disk_resident WHERE sid=r.sid),
				(SELECT count(*) FROM runtime_cpu_run WHERE sid=r.sid) FROM resident r WHERE sid=?`, sid).
				Scan(&reason, &charged, &diskRows, &runRows))
			if reason != runtimeCPUCustodyUnknownReason || charged != 1<<30 || n.committed != charged || diskRows != 1 || runRows != 1 ||
				n.AdmissionWithDisk(1000, 1<<30, claim.diskBytes, claim.diskInodes).Accepting {
				t.Fatalf("tampering released the promise: reason=%q charge=%d disk=%d run=%d", reason, charged, diskRows, runRows)
			}
		})
	}

	for _, test := range []struct {
		name string
		edit func(*testing.T, *NodeResources)
		want string
	}{
		{"lock replacement", func(t *testing.T, n *NodeResources) {
			path := filepath.Join(n.cfg.StateDir, "authority.lock")
			fcMust(t, os.Rename(path, path+"-original"))
			fcMust(t, os.WriteFile(path, nil, 0600))
		}, "authority lock identity changed"},
		{"policy transaction invalidation", func(t *testing.T, n *NodeResources) {
			fcMust(t, n.withPolicyTx(func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE policy SET cpu_weight=cpu_weight+1")
				return err
			}))
		}, "policy, boot, root identity or parent limit differs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			claim, run, child := runtimeCPURetirementClaim(t, false)
			n, sid, owner := claim.node, claim.sid, run.Receipt().Spec.Home
			fcMust(t, claim.Finish(true, true))
			fcMust(t, n.verifyRuntimeCPUPolicy())
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			run.removeDir = removeChild
			test.edit(t, n)
			if err := n.ConfirmAbsent(sid, owner); err == nil || !strings.Contains(err.Error(), test.want) ||
				run.Receipt().Retired || n.runtimeCPU.runs[sid] != run || n.committed != 1<<30 {
				t.Fatalf("cached policy accepted changed custody: %v", err)
			}
			_, err := os.Stat(child)
			fcMust(t, err)
		})
	}

	for _, test := range []struct {
		name   string
		waited int
		want   string
	}{
		{"root renamed while busy", 2, "root path identity changed"},
		{"child renamed while busy", 1, "child path identity changed"},
		{"malformed procs on first busy attempt", 0, "requires empty original cgroup.procs"},
		{"malformed procs when busy clears", 2, "requires empty original cgroup.procs"},
		{"malformed events while busy", 1, "requires unpopulated original cgroup.events"},
	} {
		t.Run(test.name, func(t *testing.T) {
			run, root, child := runtimeCPUTestObservation(t)
			originalChild := child
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\n")
			if test.waited == 0 {
				runtimeCPUTestWrite(t, child, "cgroup.procs", "+123\n")
			}
			now := time.Now()
			waited := 0
			removed := false
			err := run.retire(time.Second, runtimeCPURetirePoll, func() time.Time { return now }, func(wait time.Duration) {
				now = now.Add(wait)
				waited++
				if waited == 2 {
					runtimeCPUTestWrite(t, originalChild, "cgroup.events", "populated 0\n")
				}
				if waited != 1 {
					return
				}
				switch test.name {
				case "root renamed while busy":
					moved := root + "-original"
					fcMust(t, os.Rename(root, moved))
					t.Cleanup(func() { os.RemoveAll(moved) })
					fcMust(t, os.Mkdir(root, 0700))
					originalChild = filepath.Join(moved, filepath.Base(child))
				case "child renamed while busy":
					originalChild = child + "-original"
					fcMust(t, os.Rename(child, originalChild))
					fcMust(t, os.Mkdir(child, 0700))
				case "malformed procs when busy clears":
					runtimeCPUTestWrite(t, child, "cgroup.procs", "+123\n")
				case "malformed events while busy":
					runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\npopulated 0\n")
				}
			}, func(int, string) error {
				removed = true
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), test.want) || errors.Is(err, errRuntimeCPURetireBusy) ||
				waited != test.waited || removed || run.Receipt().Retired {
				t.Fatalf("invalid proof reached unlink or was misclassified: waits=%d removed=%v err=%v", waited, removed, err)
			}
			_, err = os.Stat(originalChild)
			fcMust(t, err)
		})
	}
}

func TestRuntimeCPUBeginNativeBusyRetainsFullPromise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		original, run, _ := runtimeCPURetirementClaim(t, true)
		n, sid := original.node, original.sid
		fcMust(t, original.Finish(true, true))
		// The previous accepted birth has ended; only the group is draining.
		_, err := n.db.Exec("UPDATE resident SET pid=?,start_ticks=1 WHERE sid=?", math.MaxInt32, sid)
		fcMust(t, err)
		claim, err := n.AcquireWithDisk(t.Context(), sid, run.Receipt().Spec.Home, 1000, 1<<30, original.diskBytes, original.diskInodes)
		fcMust(t, err)
		if n.committed != 256<<20 {
			t.Fatalf("expected only the startup forecast, got %d", n.committed)
		}
		if err := claim.BeginNative(); !errors.Is(err, errRuntimeCPURetireBusy) || claim.nativeIntent || claim.runtimeCPUUnknown {
			t.Fatalf("busy previous group did not stop the new claim before intent: %v", err)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)
		fcMust(t, claim.Finish(false, false))
		if n.cpu != 0 || n.pending != 0 || n.claims[sid] != nil {
			t.Fatal("failed claim retained startup resources")
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)
	})
}

func TestRuntimeCPUReacquireBusyKeepsPromotedCharge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		original, run, child := runtimeCPURetirementClaim(t, true)
		n, sid, owner := original.node, original.sid, run.Receipt().Spec.Home
		fcMust(t, original.Finish(true, true))
		_, err := n.db.Exec("UPDATE resident SET pid=?,start_ticks=1 WHERE sid=?", math.MaxInt32, sid)
		fcMust(t, err)
		if err := n.ConfirmAbsent(sid, owner); !errors.Is(err, errRuntimeCPURetireBusy) {
			t.Fatalf("expected a busy original group: %v", err)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)

		claim, err := n.AcquireWithDisk(t.Context(), sid, owner, 1000, 1<<30, original.diskBytes, original.diskInodes, 1024)
		fcMust(t, err)
		if n.pending != 256<<20 {
			t.Fatalf("startup forecast changed to %d", n.pending)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)
		var guest int64
		fcMust(t, n.db.QueryRow("SELECT guest_inodes FROM disk_resident WHERE sid=?", sid).Scan(&guest))
		if guest != 1024 {
			t.Fatalf("reacquisition lost guest inode update: %d", guest)
		}

		// Observe both budgets while Retire holds the run lock, before the
		// timeout could mask a premature refund by promoting the row again.
		result := make(chan error, 1)
		go func() { result <- claim.BeginNative() }()
		time.Sleep(time.Second)
		var charged int64
		fcMust(t, n.db.QueryRow("SELECT charged FROM resident WHERE sid=?", sid).Scan(&charged))
		if s := n.ObserveCapacity(t.Context()); charged != 1<<30 || s.CommittedMemoryBytes != charged || s.AvailableMemoryBytes != n.cfg.MemoryPoolBytes-charged {
			t.Fatalf("retirement exposed unearned headroom: charged=%d capacity=%+v", charged, s)
		}
		if err := <-result; !errors.Is(err, errRuntimeCPURetireBusy) {
			t.Fatalf("expected busy retirement during startup: %v", err)
		}
		checkRuntimeCPURetireBusy(t, n, sid, run)
		fcMust(t, claim.Finish(false, false))
		checkRuntimeCPURetireBusy(t, n, sid, run)

		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
		allowRuntimeCPURemoval(t, run, child)
		fcMust(t, n.ConfirmAbsent(sid, owner))
		if s := n.Status(); !run.Receipt().Retired || s.TrackedResidents != 0 || s.CommittedMemoryBytes != 0 || s.PendingMemoryBytes != 0 || s.CommittedDiskBytes != 0 || s.CommittedDiskInodes != 0 || n.ledgerErr != nil {
			t.Fatalf("retirement did not settle the promoted reservation: %+v", s)
		}
	})
}

func TestRuntimeCPUFinishBusyDoesNotForgetResident(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claim, run, _ := runtimeCPURetirementClaim(t, false)
		// A no-effect Finish must still respect the durable group it finds.
		if err := claim.Finish(false, false); !errors.Is(err, errRuntimeCPURetireBusy) {
			t.Fatalf("busy removal returned %v", err)
		}
		checkRuntimeCPURetireBusy(t, claim.node, claim.sid, run)
	})
}

func TestRuntimeCPURetireBusyPromotionFailureFencesAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claim, run, _ := runtimeCPURetirementClaim(t, true)
		n, sid, owner := claim.node, claim.sid, run.Receipt().Spec.Home
		fcMust(t, claim.Finish(true, true))
		_, err := n.db.Exec("CREATE TRIGGER fail_promotion BEFORE UPDATE ON disk_resident BEGIN SELECT RAISE(ABORT,'disk promotion failed'); END")
		fcMust(t, err)
		err = n.ConfirmAbsent(sid, owner)
		if err == nil || n.ledgerErr == nil || !strings.Contains(n.ledgerErr.Error(), "disk promotion failed") || errors.Is(n.ledgerErr, errRuntimeCPURetireBusy) {
			t.Fatalf("promotion error not latched: err=%v ledger=%v", err, n.ledgerErr)
		}
		var charge int64
		fcMust(t, n.db.QueryRow("SELECT charged FROM resident WHERE sid=?", sid).Scan(&charge))
		if charge != 0 || n.committed != 0 || n.runtimeCPU.runs[sid] != run {
			t.Fatalf("failed promotion was not atomic: charge=%d committed=%d", charge, n.committed)
		}
		prior := n.ledgerErr
		_, err = n.db.Exec("DROP TRIGGER fail_promotion")
		fcMust(t, err)
		if err = n.ConfirmAbsent(sid, owner); !errors.Is(err, errRuntimeCPURetireBusy) || n.ledgerErr != prior {
			t.Fatalf("later busy retirement changed an existing fence: err=%v ledger=%v", err, n.ledgerErr)
		}
		if a := n.AdmissionWithDisk(500, 1<<30, claim.diskBytes, claim.diskInodes); a.Accepting || a.Reason != "node resource ledger unavailable" {
			t.Fatalf("ledger failure did not fence admission: %+v", a)
		}
	})
}

func TestRuntimeCPUConfirmAbsentIdentityDriftFencesAndWarnsOnce(t *testing.T) {
	claim, _, child := runtimeCPURetirementClaim(t, false)
	n := claim.node
	fcMust(t, claim.Finish(true, true))
	fcMust(t, os.Rename(child, child+"-original"))
	fcMust(t, os.Mkdir(child, 0700))

	var logs strings.Builder
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	for range 2 {
		err := n.ConfirmAbsent(claim.sid, "/owned/home")
		if err == nil || errors.Is(err, errRuntimeCPURetireBusy) || n.ledgerErr == nil || n.committed != 1<<30 {
			t.Fatalf("replaced group did not fence custody: err=%v ledger=%v committed=%d", err, n.ledgerErr, n.committed)
		}
	}
	if a := n.Admission(500, 1<<30); a.Accepting || a.Reason != "node resource ledger unavailable" {
		t.Fatalf("custody loss did not fence admission: %+v", a)
	}
	if got := logs.String(); strings.Count(got, "node resource ledger unavailable; admission fenced") != 1 || !strings.Contains(got, "level=WARN") || !strings.Contains(got, `error="runtime CPU child path identity changed"`) {
		t.Fatalf("expected one structured custody warning, got %q", got)
	}
}

func TestRuntimeCPUFailedOriginalRetirementRetainsFullPromise(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "original")
	intent := runtimeCPUSQLIntent(t, n, "original")
	encoded, err := runtimeCPUEncodeReceipt(intent)
	if err != nil {
		t.Fatal(err)
	}
	original := intent
	original.Created, original.Configured = true, true
	original.Child = RuntimeCPUDirectoryIdentity{Device: 20, Inode: 40}
	if err = n.persistRuntimeCPUReceipt(t.Context(), "original", intent.Spec.OperationID, encoded, original, "configured"); err != nil {
		t.Fatal(err)
	}
	// No fake cgroup is created. A closed root cannot authenticate the original
	// child, so even the caller's independent native absence proof cannot settle.
	if err = n.ConfirmAbsent("original", "/owned/home"); err == nil {
		t.Fatal("released promise without original empty group retirement")
	}
	record, err := n.readRuntimeCPURun("original")
	if err != nil || record.receipt != original || record.state != "configured" || n.committed != 1<<30 || n.ledgerErr == nil {
		t.Fatalf("failed original retirement lost custody: %+v charge=%d err=%v", record, n.committed, err)
	}
	var phase string
	var charge int64
	if err = n.db.QueryRow("SELECT phase,charged FROM resident WHERE sid='original'").Scan(&phase, &charge); err != nil || phase != "unknown" || charge != 1<<30 {
		t.Fatalf("failed retirement weakened resident promise: %s %d %v", phase, charge, err)
	}
}

func TestRuntimeCPUReceiptWriteFailureCannotReleasePendingIntent(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "pending")
	intent := runtimeCPUSQLIntent(t, n, "pending")
	encoded, err := runtimeCPUEncodeReceipt(intent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.db.Exec("CREATE TRIGGER fail_cpu_receipt BEFORE UPDATE ON runtime_cpu_run BEGIN SELECT RAISE(ABORT,'injected receipt persistence failure'); END"); err != nil {
		t.Fatal(err)
	}
	// Test receipt data is not a constructed/launchable RuntimeCPURun.
	partial := intent
	partial.Created = true
	partial.Child = RuntimeCPUDirectoryIdentity{Device: 20, Inode: 40}
	if err = n.persistRuntimeCPUReceipt(t.Context(), "pending", intent.Spec.OperationID, encoded, partial, "unknown"); err == nil {
		t.Fatal("receipt trigger failed to reject update")
	}
	if err = n.runtimeCPUUnknown("pending", errors.New("original receipt persistence failed")); err == nil {
		t.Fatal("missing original receipt did not latch custody uncertainty")
	}
	if err = n.ConfirmAbsent("pending", "/owned/home"); err == nil {
		t.Fatal("released unknown partial mkdir after durable receipt failure")
	}
	record, err := n.readRuntimeCPURun("pending")
	if err != nil || record.receipt != intent || record.state != "intent" || n.committed != 1<<30 {
		t.Fatalf("receipt failure discarded original intent: %+v charge=%d err=%v", record, n.committed, err)
	}
}

func TestRuntimeCPUFinishBeforeIntentSettlesOnlyOwnNoEffectReservation(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "reserved")
	claim := &StartupClaim{node: n, sid: "reserved", cpu: 1000, memory: 1 << 30, newReservation: true}
	n.claims[claim.sid], n.cpu, n.activeClaims, n.pending = claim, claim.cpu, 1, claim.memory
	if err := claim.Finish(false, false); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := n.db.QueryRow("SELECT COUNT(*) FROM resident").Scan(&rows); err != nil || rows != 0 || n.committed != 0 || n.cpu != 0 || n.pending != 0 {
		t.Fatalf("no-effect reservation failed to settle: rows=%d charge=%d err=%v", rows, n.committed, err)
	}
}

func TestRuntimeCPUStartRequiresOriginalConfiguredReceiptAndOneAttempt(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "pending")
	intent := runtimeCPUSQLIntent(t, n, "pending")
	claim := &StartupClaim{node: n, sid: "pending", nativeIntent: true, runtimeCPUOperation: intent.Spec.OperationID}
	cmd := exec.Command("/must/not/execute")
	if err := claim.startNativeCommand(cmd); err == nil || cmd.Process != nil || !claim.startAttempted || n.ledgerErr == nil {
		t.Fatalf("pending receipt allowed native execution: process=%v attempted=%v err=%v", cmd.Process, claim.startAttempted, err)
	}
	if err := claim.startNativeCommand(cmd); err == nil || cmd.Process != nil {
		t.Fatalf("failed Start admitted a retry: process=%v err=%v", cmd.Process, err)
	}
}

func TestRuntimeCPUPlacementRequiresOriginalConfiguredReceiptAndOneAttempt(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "pending")
	intent := runtimeCPUSQLIntent(t, n, "pending")
	claim := &StartupClaim{node: n, sid: "pending", nativeIntent: true, runtimeCPUOperation: intent.Spec.OperationID}
	// A launcher that places the VMM itself must never receive a path for an
	// unconfigured group, and the failed attempt must not be retryable.
	if p, err := claim.nativePlacement(); err == nil || p != (RuntimeCPUPlacement{}) || !claim.startAttempted || n.ledgerErr == nil {
		t.Fatalf("pending receipt yielded a placement: %+v attempted=%v err=%v", p, claim.startAttempted, err)
	}
	if p, err := claim.nativePlacement(); err == nil || p != (RuntimeCPUPlacement{}) {
		t.Fatalf("failed placement admitted a retry: %+v err=%v", p, err)
	}
}

func TestRuntimeCPUInterruptedEnrollmentStillBindsImmutablePolicy(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); err != nil {
		t.Fatal(err)
	}
	var pool int64
	if err := n.db.QueryRow("SELECT pool FROM policy WHERE id=1").Scan(&pool); err != nil || pool != 0 {
		t.Fatalf("initial pool assignment was invented: pool=%d err=%v", pool, err)
	}
	n.cfg.RuntimeCPU.Weight++
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); err == nil {
		t.Fatal("interrupted enrollment silently rewrote explicit CPU policy")
	}
	if err := n.withPolicyTx(n.assignRuntimeCPUPool); err == nil {
		t.Fatal("initial pool assignment reinterpreted immutable CPU policy")
	}
	n.cfg.RuntimeCPU.Weight--
	original := n.runtimeCPU.receipt
	n.runtimeCPU.receipt.ParentLimit.QuotaUS++
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); !errors.Is(err, errRuntimeCPUPolicyMismatch) {
		t.Fatalf("interrupted enrollment reinterpreted original parent capacity: %v", err)
	}
	n.runtimeCPU.receipt.BootID = "87654321-1234-4234-8234-123456789abc"
	n.runtimeCPU.receipt.Root = RuntimeCPUDirectoryIdentity{Device: 21, Inode: 31}
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); !errors.Is(err, errRuntimeCPUPolicyMismatch) {
		t.Fatalf("interrupted enrollment reinterpreted original parent capacity after reboot: %v", err)
	}
	n.runtimeCPU.receipt.ParentLimit = original.ParentLimit
	fcMust(t, n.withPolicyTx(n.prepareRuntimeCPUPolicy))
	if err := n.withPolicyTx(n.assignRuntimeCPUPool); err != nil {
		t.Fatalf("original policy could not complete enrollment: %v", err)
	}
	n.cfg.RuntimeCPU.Weight++
	if err := n.withPolicyTx(n.prepareRuntimeCPUPolicy); err != nil {
		t.Fatalf("completed and drained enrollment rejected new limits: %v", err)
	}
	if err := n.verifyRuntimeCPUPolicy(); err != nil {
		t.Fatalf("completed enrollment did not persist new limits: %v", err)
	}
}

func TestRuntimeCPUCheckpointFailureRetainsVersionedEnrollment(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	observer, err := sql.Open("sqlite3", u.String()+"?mode=ro&_busy_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	tx, err := observer.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("SELECT version FROM policy WHERE id=1").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if _, err = n.db.Exec("PRAGMA busy_timeout=1; INSERT INTO metadata(key,value) VALUES('checkpoint-test','pending')"); err != nil {
		t.Fatal(err)
	}
	if err = n.checkpointRuntimeCPUPolicy(); err == nil {
		t.Fatal("checkpoint ignored the original reader's retained WAL snapshot")
	}
	if err = n.verifyRuntimeCPUPolicy(); err != nil {
		t.Fatalf("checkpoint failure erased enabled enrollment: %v", err)
	}
	var mode string
	if err = n.db.QueryRow("SELECT mode FROM policy WHERE id=1").Scan(&mode); err == nil {
		t.Fatal("checkpoint failure downgraded the versioned schema")
	}
}

func TestRuntimeCPUCopiedDatabaseCannotAdoptOriginalCustody(t *testing.T) {
	first := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "original"))
	runtimeCPUEnrollSQL(t, first)
	runtimeCPUSQLReservation(t, first, "original")
	original := runtimeCPUSQLIntent(t, first, "original")
	if err := first.checkpointRuntimeCPUPolicy(); err != nil {
		t.Fatal(err)
	}
	if err := first.db.Close(); err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(filepath.Join(first.cfg.StateDir, "resources.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	copyDir := filepath.Join(t.TempDir(), "copied")
	if err = privateDir(copyDir); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(copyDir, "resources.sqlite"), bytes, 0600); err != nil {
		t.Fatal(err)
	}
	copied := runtimeCPUSQLAuthority(t, copyDir)
	if copied.identity != first.identity {
		t.Fatal("fixture did not retain the copied pool UUID")
	}
	if err = copied.withPolicyTx(copied.prepareRuntimeCPUPolicy); err == nil {
		t.Fatal("copied database/pool UUID adopted original CPU custody")
	}
	record, err := copied.readRuntimeCPURun("original")
	if err != nil || record.receipt != original {
		t.Fatalf("refused copied database erased original receipt: %+v %v", record, err)
	}
}

func TestRuntimeCPUClosePreservesUnsettledOriginalDatabaseState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	n := runtimeCPUSQLAuthority(t, dir)
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "original")
	original := runtimeCPUSQLIntent(t, n, "original")
	close(n.stopped) // SQL-only fixture has no sampler goroutine.
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := runtimeCPUSQLAuthority(t, dir)
	if err := reopened.withPolicyTx(reopened.prepareRuntimeCPUPolicy); err != nil {
		t.Fatal(err)
	}
	record, err := reopened.readRuntimeCPURun("original")
	if err != nil || record.receipt != original || record.state != "intent" {
		t.Fatalf("Close erased original CPU custody: %+v %v", record, err)
	}
	var charge int64
	if err = reopened.db.QueryRow("SELECT charged FROM resident WHERE sid='original'").Scan(&charge); err != nil || charge != 1<<30 {
		t.Fatalf("Close erased original resident promise: charge=%d err=%v", charge, err)
	}
}

func TestRuntimeCPUPreIntentPolicyRefusalCanSettleOwnNoEffectReservation(t *testing.T) {
	n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
	runtimeCPUEnrollSQL(t, n)
	runtimeCPUSQLReservation(t, n, "reserved")
	claim := &StartupClaim{node: n, sid: "reserved", cpu: 1000, memory: 1 << 30, newReservation: true}
	n.claims[claim.sid], n.cpu, n.activeClaims, n.pending = claim, claim.cpu, 1, claim.memory
	n.cfg.RuntimeCPU.Weight++
	if err := claim.BeginNative(); err == nil || claim.nativeIntent {
		t.Fatalf("changed policy entered native/group intent: intent=%v err=%v", claim.nativeIntent, err)
	}
	if err := claim.Finish(false, false); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := n.db.QueryRow("SELECT COUNT(*) FROM resident").Scan(&rows); err != nil || rows != 0 || n.committed != 0 {
		t.Fatalf("pre-intent refusal leaked own reservation: rows=%d charge=%d err=%v", rows, n.committed, err)
	}
	if n.ledgerErr == nil {
		t.Fatal("settling a no-effect reservation unfenced the changed policy")
	}
}

func TestDiskIOResourceConfig(t *testing.T) {
	cfg := NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 8 << 30}
	absent, err := NormalizeResourceConfigFields(cfg)
	if err != nil || absent.DiskIO != nil {
		t.Fatalf("omitted diskIO opted in: %+v, %v", absent.DiskIO, err)
	}
	data, err := json.Marshal(absent)
	if err != nil || strings.Contains(string(data), `"diskIO"`) {
		t.Fatalf("omitted diskIO serialized: %s, %v", data, err)
	}

	for _, limits := range []DiskIOLimits{
		{},
		{ReadBPS: math.MaxInt64 + 1},
		{WriteBPS: math.MaxInt64 + 1},
		{ReadIOPS: math.MaxUint32 + 1},
		{WriteIOPS: math.MaxUint32 + 1},
	} {
		cfg.DiskIO = &limits
		if _, err := NormalizeResourceConfigFields(cfg); !errors.Is(err, ErrInvalidDiskIOLimits) {
			t.Errorf("normalization accepted %+v: %v", limits, err)
		}
		if n, err := openNodeResources(cfg, numericReader(), time.Hour); !errors.Is(err, ErrInvalidDiskIOLimits) {
			if n != nil {
				n.Close()
			}
			t.Errorf("constructor accepted %+v: %v", limits, err)
		}
	}
	if _, err := os.Stat(cfg.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid diskIO changed authority state: %v", err)
	}

	want := DiskIOLimits{ReadBPS: 1000, WriteBPS: 2000, ReadIOPS: 30, WriteIOPS: 40}
	limits := want
	cfg.DiskIO = &limits
	if _, err := NormalizeResourceConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "runtimeCPU") {
		t.Fatalf("diskIO without cgroup enrollment: %v", err)
	}
	if n, err := openNodeResources(cfg, numericReader(), time.Hour); err == nil {
		n.Close()
		t.Fatal("opened a resource authority with unenforceable diskIO limits")
	}
	cfg.RuntimeCPU = &RuntimeCPUConfig{Root: "/delegated/workloads", QuotaUS: 100000, PeriodUS: 100000, Weight: 100}
	normalized, err := NormalizeResourceConfigFields(cfg)
	if err != nil {
		t.Fatal(err)
	}
	limits = DiskIOLimits{}
	if normalized.DiskIO == nil || *normalized.DiskIO != want {
		t.Fatalf("diskIO was not snapshotted: %+v", normalized.DiskIO)
	}
	data, err = json.Marshal(normalized)
	if err != nil || !strings.Contains(string(data), `"diskIO":{"readBPS":1000,"writeBPS":2000,"readIOPS":30,"writeIOPS":40}`) {
		t.Fatalf("unexpected diskIO JSON: %s, %v", data, err)
	}
	data, err = json.Marshal(DiskIOLimits{WriteIOPS: 40})
	if err != nil || string(data) != `{"writeIOPS":40}` {
		t.Fatalf("unlimited fields were not omitted: %s, %v", data, err)
	}
}

func TestRuntimeCPUCreationDiskIO(t *testing.T) {
	limits := DiskIOLimits{ReadBPS: 4096, WriteIOPS: 70}
	dev := DeviceID{Major: 8, Minor: 16}
	resolveErr := errors.New("backing device unavailable")
	const untouched = "8:16 rbps=17 wbps=max riops=max wiops=max\n"
	for _, tc := range []struct {
		name, controllers, wantLine string
		limits                      *DiskIOLimits
		wantErr                     error
	}{
		{"enabled", "cpu io\n", "8:16 rbps=4096 wbps=max riops=max wiops=70\n", &limits, nil},
		{"disabled", "cpu io\n", untouched, nil, nil},
		{"resolution failure", "cpu io\n", untouched, &limits, resolveErr},
		{"controller unavailable", "cpu\n", untouched, &limits, ErrDiskIOControllerUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := runtimeCPUSQLAuthority(t, filepath.Join(t.TempDir(), "node"))
			run, rootPath, child := runtimeCPUTestObservation(t)
			// An ordinary-file stand-in for CreateRun's newly configured child.
			// Use the real post-create path and its durable startup state.
			n.cfg.RuntimeCPU.Root = rootPath
			n.cfg.DiskIO = tc.limits
			n.runtimeCPU.receipt.RootPath = rootPath
			n.runtimeCPU.receipt.Root = run.receipt.Root
			n.runtimeCPU.receipt.ParentLimit = run.receipt.ParentLimit
			boot, err := runtimeCPUReadBootID()
			fcMust(t, err)
			n.runtimeCPU.receipt.BootID = boot
			n.runtimeCPU.root = runtimeCPUAuthorityRoot(t, n.runtimeCPU.receipt)
			n.cfg.RuntimeCPU.QuotaUS = run.receipt.Spec.Limit.QuotaUS
			n.cfg.StartupMemoryPercent = 100
			n.frame = resourceFrame{at: time.Now(), capacity: 2000, freeCPU: 2000, memoryEnvelope: memoryEnvelope{memory: 16 << 30, memoryTotal: 32 << 30}}
			runtimeCPUEnrollSQL(t, n)
			const sid = "disk-io"
			runtimeCPUSQLReservation(t, n, sid)
			intent := runtimeCPUSQLIntent(t, n, sid)
			encoded, err := runtimeCPUEncodeReceipt(intent)
			if err != nil {
				t.Fatal(err)
			}
			created := filepath.Join(rootPath, intent.Spec.Name)
			if err = os.Rename(child, created); err != nil {
				t.Fatal(err)
			}
			intent.Child, intent.Created, intent.Configured = run.receipt.Child, true, true
			run.receipt = intent
			runtimeCPUTestWrite(t, created, "cgroup.controllers", tc.controllers)
			runtimeCPUTestWrite(t, created, "io.max", untouched)
			runtimeCPUTestWrite(t, rootPath, "io.max", untouched)
			calls := 0
			n.SetBackingDeviceResolver(func(owner string) (DeviceID, error) {
				calls++
				if owner != "/owned/home" {
					t.Fatalf("resolved %q, want the recorded VM home", owner)
				}
				record, err := n.readRuntimeCPURun(sid)
				if err != nil || record.state != "intent" {
					t.Fatalf("resolution ran outside durable intent: %+v, %v", record, err)
				}
				if tc.wantErr == resolveErr {
					return DeviceID{}, resolveErr
				}
				return dev, nil
			})

			claim := &StartupClaim{node: n, sid: sid, nativeIntent: true, runtimeCPUOperation: intent.Spec.OperationID}
			err = claim.completeRuntimeCPUCreation(run, nil, intent.Spec.OperationID, encoded)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("post-create error: %v, want %v", err, tc.wantErr)
			}
			wantCalls, wantState := 0, "configured"
			if tc.limits != nil {
				wantCalls = 1
			}
			if tc.wantErr != nil {
				wantState = "unknown"
				structural := errors.Is(tc.wantErr, ErrDiskIOControllerUnavailable)
				if !claim.runtimeCPUUnknown || !n.NativeCustodyUnknown(sid) ||
					(structural && !errors.Is(n.ledgerErr, tc.wantErr)) || (!structural && n.ledgerErr != nil) ||
					n.Admission(1, 1).Accepting == structural {
					t.Fatalf("disk I/O failure fenced the wrong scope: %v", n.ledgerErr)
				}
			}
			record, err := n.readRuntimeCPURun(sid)
			if err != nil || record.state != wantState || record.receipt != intent || n.runtimeCPU.runs[sid] != run {
				t.Fatalf("wrong durable state or lost original custody: %+v, %v", record, err)
			}
			if calls != wantCalls {
				t.Fatalf("resolved backing device %d times, want %d", calls, wantCalls)
			}
			diskIOTestContents(t, filepath.Join(created, "io.max"), tc.wantLine)
			diskIOTestContents(t, filepath.Join(rootPath, "io.max"), untouched)
			if tc.limits != nil && tc.wantErr == nil {
				if err := VerifyDiskIOLimits(int(run.child.Fd()), dev, limits); err != nil {
					t.Fatalf("verify new VM group: %v", err)
				}
			}
		})
	}
}

func TestRuntimeCPUOrdinaryFilesystemRefusesBeforeAuthorityEffects(t *testing.T) {
	state := filepath.Join(t.TempDir(), "must-not-exist")
	c := NodeResourceConfig{StateDir: state, RuntimeCPU: &RuntimeCPUConfig{Root: t.TempDir(), QuotaUS: 100000, PeriodUS: 100000, Weight: 100}}
	if n, err := openNodeResources(c, numericReader(), time.Hour); !errors.Is(err, ErrRuntimeCPUUnsupported) {
		if n != nil {
			n.Close()
		}
		t.Fatalf("ordinary filesystem became kernel containment: %v", err)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unsupported root changed authority state: %v", err)
	}
}
