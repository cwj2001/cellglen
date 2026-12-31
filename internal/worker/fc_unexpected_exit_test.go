//go:build linux

package worker

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type exitCustodyDriver struct {
	fcAbsentDriver
	statusID                 string
	status                   firecracker.Status
	entries                  []firecracker.ListEntry
	statusErr, listErr       error
	lists, probes, uffdKills int
	afterRestore             func()
}

type custodyRemovalDriver struct {
	exitCustodyDriver
	slotKills, rewindStops int
}

func (d *custodyRemovalDriver) KillSlot(context.Context, string, int) error {
	d.slotKills++
	return nil
}

func (d *custodyRemovalDriver) StopForRewind(context.Context, string, int) error {
	d.rewindStops++
	return nil
}

type custodyRegistrationReader struct{ *numericResources }

func (r custodyRegistrationReader) validateRuntimeCPU(id RunIdentity, executable string, _ *RuntimeCPURun) (executableIdentity, error) {
	return r.validate(id, executable)
}

func (d *exitCustodyDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	d.probes++
	d.statusID = id
	if err := ctx.Err(); err != nil {
		return firecracker.Status{}, err
	}
	return d.status, d.statusErr
}

func (d *exitCustodyDriver) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	d.lists++
	return d.entries, d.listErr
}

func (d *exitCustodyDriver) KillUFFDRun(context.Context, string, int, firecracker.RunIdentity) error {
	d.uffdKills++
	return nil
}

func (d *exitCustodyDriver) KillSlot(context.Context, string, int) error {
	d.kills++
	return nil
}

func (d *exitCustodyDriver) Restore(_ context.Context, _ string, _ fcSnapshot, _ string, n fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
	d.status.Slot = n.Index
	if d.afterRestore != nil {
		d.afterRestore()
	}
	return fcRun(d.status.Run), nil
}

// Bind a real SQLite claim to ordinary files with known, pinned identities.
// This exercises the ledger and process proofs, not kernel cgroup delegation.
func exitClaim(t *testing.T) (*StartupClaim, *RuntimeCPURun, string) {
	t.Helper()
	claim, run, child := runtimeCPURetirementClaim(t, false)
	n := claim.node
	n.reader = &linuxResourceReader{}
	claim.nativeIntent, claim.startAttempted, claim.runtimeCPUOperation = true, true, run.receipt.Spec.OperationID
	runtimeCPUTestWrite(t, run.receipt.RootPath, "cpu.max", "400000 100000\n")
	runtimeCPUTestWrite(t, child, "cpu.max", "100000 100000\n")
	runtimeCPUTestWrite(t, child, "cpu.weight", "100\n")
	writeSandboxCgroupCPU(t, child, 10, 1, 0)
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\nfrozen 0\n")
	return claim, run, child
}

func TestMarkRuntimeCPUUnknownInactiveClaim(t *testing.T) {
	cause := unix.EIO
	t.Run("no-runtime-cpu", func(t *testing.T) {
		n := openNumeric(t, filepath.Join(t.TempDir(), "state"), Guaranteed, 8<<30, numericReader())
		c := acquireResource(t, n, "sandbox", 1000, 1<<30)
		fcMust(t, c.BeginNative())
		err := c.MarkRuntimeCPUUnknown(cause)
		n.mu.Lock()
		ledgerErr := n.ledgerErr
		n.mu.Unlock()
		if err != cause || c.runtimeCPUUnknown || ledgerErr != nil {
			t.Fatalf("disabled runtimeCPU changed custody: err=%v unknown=%v ledger=%v", err, c.runtimeCPUUnknown, ledgerErr)
		}
		fcMust(t, c.Finish(true, false))
	})
	t.Run("finished", func(t *testing.T) {
		c, _, _ := exitClaim(t)
		fcMust(t, c.Finish(true, true))
		if err := c.MarkRuntimeCPUUnknown(cause); err == nil || errors.Is(err, cause) || c.runtimeCPUUnknown || c.node.ledgerErr != nil {
			t.Fatalf("finished claim changed custody: err=%v unknown=%v ledger=%v", err, c.runtimeCPUUnknown, c.node.ledgerErr)
		}
	})
}

func TestResidentRunIdentityUnavailable(t *testing.T) {
	for name, n := range map[string]*NodeResources{"missing-authority": nil, "missing-db": {}} {
		t.Run(name, func(t *testing.T) {
			id, found, err := n.ResidentRunIdentity(t.Context(), "sandbox", "/owned/home")
			if id != (RunIdentity{}) || found || !errors.Is(err, ErrResourceUnavailable) {
				t.Fatalf("unavailable resource receipt: %+v, %v, %v", id, found, err)
			}
		})
	}
}

func TestUnexpectedExitReadOnlyCustody(t *testing.T) {
	ctx := t.Context()
	f := &Firecracker{driver: &fcAbsentDriver{}}
	i := core.Instance{ID: "sandbox"}
	if ids, err := f.ListLiveSandboxIDs(ctx); ids != nil || !errors.Is(err, ErrUnexpectedExitUnsupported) {
		t.Fatalf("unsupported inventory: %v, %v", ids, err)
	}
	if obs, err := f.InspectUnexpectedExit(ctx, i); obs.Exited || !errors.Is(err, ErrUnexpectedExitUnsupported) {
		t.Fatalf("unsupported inspection: %+v, %v", obs, err)
	}
	home := t.TempDir()
	resources := openNumeric(t, filepath.Join(t.TempDir(), "state"), Guaranteed, 8<<30, numericReader())
	f.w = &Worker{config: Config{Home: home}, resources: resources}
	run := firecracker.RunIdentity{PID: 4321, StartTicks: 12345}
	d := &exitCustodyDriver{status: firecracker.Status{Run: run, Slot: 7, UFFD: true, Alive: true}, entries: []firecracker.ListEntry{
		{ID: i.ID, Slot: 7, Run: run, Alive: true, UFFD: true}, {ID: "dead", Slot: 1, Run: run},
	}}
	f.driver = d
	live, err := f.ListLiveSandboxIDs(ctx)
	fcMust(t, err)
	if len(live) != 1 || !live[i.ID] || d.lists != 1 || d.probes != 0 {
		t.Fatalf("unexpected inventory: %v lists=%d probes=%d", live, d.lists, d.probes)
	}
	d.listErr = context.DeadlineExceeded
	if ids, err := f.ListLiveSandboxIDs(ctx); ids != nil || !errors.Is(err, d.listErr) {
		t.Fatal("partial inventory treated as absence")
	}
	indeterminate := func() {
		t.Helper()
		if obs, err := f.InspectUnexpectedExit(ctx, i); err == nil || obs.Exited {
			t.Fatalf("divergent custody authorized removal: %+v, %v", obs, err)
		}
	}
	indeterminate() // missing slot
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	fcMust(t, f.writeNetwork(i.ID, fcNetwork{Index: 7}))
	indeterminate() // missing resident
	claim, err := resources.Acquire(ctx, i.ID, home, 1000, 1<<30)
	fcMust(t, err)
	fcMust(t, claim.BeginNative())
	indeterminate() // intent, no accepted birth
	identity := RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uint32(os.Getuid())}
	fcMust(t, claim.Register(identity, "/pinned/native"))
	fcMust(t, claim.Finish(true, true))
	if _, ok, err := resources.ResidentRunIdentity(ctx, i.ID, home+"-other"); ok || !errors.Is(err, errResidentOwner) {
		t.Fatal("foreign home obtained the accepted receipt")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if obs, err := f.InspectUnexpectedExit(cancelled, i); obs.Exited || !errors.Is(err, context.Canceled) || resources.Status().Reason != "" {
		t.Fatalf("passive cancellation affected admission: %+v, %v", obs, err)
	}
	if obs, err := f.InspectUnexpectedExit(ctx, i); obs.Exited || err != nil || d.probes != 1 {
		t.Fatalf("orphaned but live UFFD: %+v, %v", obs, err)
	}
	d.status.Alive = false
	d.statusErr = context.DeadlineExceeded
	indeterminate()
	d.statusErr = nil
	for _, status := range []firecracker.Status{{}, {Run: run, Slot: 8}, {Slot: 7, Run: firecracker.RunIdentity{PID: run.PID + 1, StartTicks: run.StartTicks}}, {Slot: 7, Run: firecracker.RunIdentity{PID: run.PID, StartTicks: run.StartTicks + 1}}} {
		d.status = status
		indeterminate()
	}
	d.status = firecracker.Status{Slot: 7, Run: run}
	obs, err := f.InspectUnexpectedExit(ctx, i)
	if err != nil || !obs.Exited || obs.Run != identity || obs.ObservedAt.IsZero() || obs.Reason != "process_missing" || obs.Signal != 0 || obs.ExitCode != nil || f.SandboxLogs(ctx, i.ID).Exit != nil {
		t.Fatalf("missing exit metadata: %+v, %v", obs, err)
	}
	if d.uffdKills != 0 || d.kills != 0 || d.aliveChecks != 0 {
		t.Fatalf("passive proof performed orphan fencing or legacy probes: %+v", d)
	}
}

func TestUnexpectedExitUsesNativeAliasAndPublishesLogicalInventory(t *testing.T) {
	ctx := t.Context()
	f, claim, i := fcFencedPlain(t)
	fcFencedRegister(t, claim, fcFencedBirth)
	fcMust(t, claim.Finish(true, true))
	fcFencedLocalResidue(t, f, i.ID, true, true)
	const nativeID = "sb-11111111111111111111111111111111"
	bindTestAlias(t, f, i.ID, nativeID)

	f.jailStateDir = t.TempDir()
	path := filepath.Join(f.jailStateDir, "vms", nativeID, "serial.log")
	fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
	file, err := os.Create(path)
	fcMust(t, err)
	fcMust(t, firecracker.RecordVMExit(file, unix.WaitStatus(unix.SIGTERM), time.Now()))
	fcMust(t, file.Close())

	d := &exitCustodyDriver{
		status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, UFFD: true, Alive: true, AirGapped: true},
		entries: []firecracker.ListEntry{
			{ID: nativeID, Slot: fcFencedSlot, Run: fcFencedBirth, UFFD: true, Alive: true},
			{ID: "ordinary", Alive: true},
			{ID: "dead"},
		},
	}
	f.driver = d
	live, err := f.ListLiveSandboxIDs(ctx)
	fcMust(t, err)
	if len(live) != 2 || !live[i.ID] || !live["ordinary"] || live[nativeID] || d.lists != 1 || d.probes != 0 {
		t.Fatalf("helper inventory must report only live logical IDs, got %v", live)
	}
	if obs, err := f.InspectUnexpectedExit(ctx, i); err != nil || obs.Exited || d.statusID != nativeID {
		t.Fatalf("live alias misidentified: observation=%+v status ID=%q err=%v", obs, d.statusID, err)
	}
	d.status.Alive = false
	d.entries[0].Alive = false
	d.status.Run.StartTicks++
	if obs, err := f.InspectUnexpectedExit(ctx, i); err == nil || obs.Exited {
		t.Fatalf("a different native birth authorized exit: %+v, %v", obs, err)
	}
	d.status.Run = fcFencedBirth
	obs, err := f.InspectUnexpectedExit(ctx, i)
	fcMust(t, err)
	if !obs.Exited || obs.Run.PID != uint32(fcFencedBirth.PID) || obs.Run.StartTicks != fcFencedBirth.StartTicks ||
		obs.Reason != "signaled" || obs.Signal != int(unix.SIGTERM) {
		t.Fatalf("did not join the logical resident to native exit metadata: %+v", obs)
	}
	live, err = f.ListLiveSandboxIDs(ctx)
	fcMust(t, err)
	if len(live) != 1 || !live["ordinary"] || d.kills+d.uffdKills+d.aliveChecks != 0 {
		t.Fatalf("passive sweep returned a dead alias or attempted native teardown: ids=%v driver=%+v", live, d)
	}
}

func TestUnexpectedExitMetadataOnly(t *testing.T) {
	claim, run, child := exitClaim(t)
	n, home := claim.node, t.TempDir()
	// The retirement fixture uses a synthetic home. Bind both durable
	// receipts to this test's real network directory before publication.
	run.receipt.Spec.Home = home
	encoded, err := runtimeCPUEncodeReceipt(run.receipt)
	fcMust(t, err)
	_, err = n.db.Exec("UPDATE runtime_cpu_run SET owner=?,receipt=? WHERE sid=?", home, encoded, claim.sid)
	fcMust(t, err)
	_, err = n.db.Exec("UPDATE resident SET owner=?,pid=321,start_ticks=123 WHERE sid=?", home, claim.sid)
	fcMust(t, err)
	fcMust(t, claim.Finish(true, true))
	i := core.Instance{ID: claim.sid}
	d := &exitCustodyDriver{status: firecracker.Status{Slot: 3, Run: firecracker.RunIdentity{PID: 321, StartTicks: 123}}}
	f := &Firecracker{driver: d, jailStateDir: t.TempDir(), w: &Worker{resources: n, config: Config{Home: home}}}
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	fcMust(t, f.writeNetwork(i.ID, fcNetwork{Index: 3}))
	path := filepath.Join(f.jailStateDir, "vms", i.ID, "serial.log")
	fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
	for _, tc := range []struct {
		name   string
		status unix.WaitStatus
		oom    bool
		want   string
		signal int
	}{
		{"clean", 0, false, "exited", 0}, {"failure", 17 << 8, false, "exited", 0},
		{"signal", unix.WaitStatus(unix.SIGTERM), false, "signaled", 15},
		{"oom-with-status", unix.WaitStatus(unix.SIGKILL), true, "oom_killed", 9},
		{"oom-without-status", 0, true, "oom_killed", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.oom {
				runtimeCPUTestWrite(t, child, "memory.events", "oom_kill 1\n")
			}
			file, err := os.Create(path)
			fcMust(t, err)
			defer os.Remove(path)
			_, err = file.WriteString("kernel panic\n")
			fcMust(t, err)
			if tc.name != "oom-without-status" {
				fcMust(t, firecracker.RecordVMExit(file, tc.status, time.Now()))
			}
			fcMust(t, file.Close())
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			fcMust(t, err)
			defer unix.Close(fd)
			_, err = unix.InotifyAddWatch(fd, path, unix.IN_ACCESS)
			fcMust(t, err)
			obs, err := f.InspectUnexpectedExit(t.Context(), i)
			if err != nil || !obs.Exited || obs.OOMKilled != tc.oom || obs.Reason != tc.want || obs.Signal != tc.signal {
				t.Fatalf("exit evidence: %+v, %v", obs, err)
			}
			if tc.want == "exited" && (obs.ExitCode == nil || *obs.ExitCode != tc.status.ExitStatus()) || tc.want != "exited" && obs.ExitCode != nil {
				t.Fatalf("unexpected exit code: %+v", obs)
			}
			var events [256]byte
			if _, err := unix.Read(fd, events[:]); err != unix.EAGAIN {
				t.Fatalf("sweep accessed console data: %v", err)
			}
		})
	}
}

func TestStartupExitProofAndLedger(t *testing.T) {
	for _, tc := range []string{"absent", "zombie", "alive", "different-birth", "different-slot", "unavailable", "bad-receipt", "bad-group"} {
		t.Run(tc, func(t *testing.T) {
			claim, run, child := exitClaim(t)
			n := claim.node
			birth := fcRun{PID: math.MaxInt32, StartTicks: 123}
			if tc == "zombie" {
				cmd := exec.Command("true")
				fcMust(t, cmd.Start())
				defer cmd.Wait()
				birth.PID = cmd.Process.Pid
				var err error
				for {
					err = unix.Waitid(unix.P_PID, birth.PID, nil, unix.WEXITED|unix.WNOWAIT, nil)
					if err != unix.EINTR {
						break
					}
				}
				fcMust(t, err)
				birth.StartTicks, err = readProcessStartTicks(uint32(birth.PID))
				if err != errNativeProcessExited || birth.StartTicks == 0 {
					t.Fatalf("expected zombie with a birth time, got %+v %v", birth, err)
				}
			}
			d := &exitCustodyDriver{status: firecracker.Status{Run: firecracker.RunIdentity(birth), Slot: 4}}
			f := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: run.receipt.Spec.Home, Firecracker: "/proc/self/exe"}}}
			switch tc {
			case "alive":
				d.status.Alive = true
			case "different-birth":
				d.status.Run.StartTicks++
			case "different-slot":
				d.status.Slot++
			case "unavailable":
				d.statusErr = context.DeadlineExceeded
			case "bad-receipt":
				_, err := n.db.Exec("UPDATE runtime_cpu_run SET receipt='{}' WHERE sid=?", claim.sid)
				fcMust(t, err)
			case "bad-group":
				fcMust(t, os.Rename(child, child+"-moved"))
			}
			if tc == "bad-receipt" || tc == "bad-group" || tc == "absent" {
				err := claim.Register(RunIdentity{PID: uint32(birth.PID), StartTicks: birth.StartTicks, UID: uint32(os.Getuid())}, "/proc/self/exe")
				if tc != "absent" {
					if err == nil || errors.Is(err, errRunExitedBeforeRegister) || n.ledgerErr == nil || !claim.runtimeCPUUnknown {
						t.Fatalf("bad custody mistaken for clean exit: %v ledger=%v", err, n.ledgerErr)
					}
					return
				}
				if err != errRunExitedBeforeRegister || n.ledgerErr != nil || len(n.startingIdentities) != 0 {
					t.Fatalf("absent registration: %v, ledger=%v", err, n.ledgerErr)
				}
			}
			uid, uidErr := processUID(birth.PID)
			dead, indeterminate, err := f.registerVMRun(claim, 4, birth, uid, uidErr)
			wantDead := tc == "absent" || tc == "zombie"
			if err == nil || dead != wantDead || indeterminate == wantDead || d.probes != 1 || claim.runtimeCPUUnknown == wantDead || n.ledgerErr != nil {
				t.Fatalf("dead=%v indeterminate=%v err=%v probes=%d unknown=%v ledger=%v", dead, indeterminate, err, d.probes, claim.runtimeCPUUnknown, n.ledgerErr)
			}
			fcMust(t, claim.Finish(true, false))
			if !dead {
				if n.committed != 1<<30 || !n.Admission(500, 1<<30).Accepting {
					t.Fatal("uncertain launch released its reservation or fenced unrelated admission")
				}
				return
			}
			fcMust(t, os.Remove(filepath.Join(child, "cpu.stat")))
			allowRuntimeCPURemoval(t, run, child)
			fcMust(t, n.ConfirmAbsent(claim.sid, f.Config().Home))
			if !run.Receipt().Retired || n.committed != 0 || n.ledgerErr != nil || !n.Admission(500, 1<<30).Accepting {
				t.Fatalf("proven exit stranded admission: %v %+v", n.ledgerErr, n.Status())
			}
		})
	}
}

func TestStartupMissingUIDCleansSpawnedVMAfterCancellation(t *testing.T) {
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.jailStateDir = f.Config().Home
	d := &exitCustodyDriver{status: firecracker.Status{Run: firecracker.RunIdentity{PID: math.MaxInt32, StartTicks: 42}}, afterRestore: func() {
		fcMust(t, os.WriteFile(filepath.Join(f.vmDir(i.ID), "serial.log"), []byte("kernel panic: private\n"), 0600))
		cancel()
	}}
	f.driver = d
	ctx, logs := WithTerminalLogCapture(ctx, i.ID, nil)
	_, err := f.Provision(ctx, i, core.Storage{})
	if logs.Exit == nil || logs.Exit.Reason != "stopped" || len(logs.SerialTail) != 1 || logs.SerialTail[0] != "kernel panic" {
		t.Fatalf("cancelled startup lost its own cleanup capture: %+v", logs)
	}
	var failure *StartupError
	if !errors.As(err, &failure) || !failure.NativeStarted() || failure.IndeterminateCustody() || !failure.CleanupComplete() || d.probes != 1 || d.kills != 1 {
		t.Fatalf("startup disposition: %v probes=%d kills=%d", err, d.probes, d.kills)
	}
	if _, ok, err := f.w.resources.ResidentRunIdentity(t.Context(), i.ID, f.w.config.Home); err != nil || ok {
		t.Fatalf("early death retained a resident: %v %v", ok, err)
	}
	if s := f.w.resources.Status(); s.CommittedMemoryBytes != 0 || s.Reason == "node resource ledger unavailable" {
		t.Fatalf("proven death stranded admission: %+v", s)
	}
	for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("spawn residue %s: %v", path, err)
		}
	}
}

func TestStartupUIDReadFailureRetainsRuntimeCPUCharge(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"eof", io.EOF},
		{"io", unix.EIO},
		{"access", unix.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, run, _ := exitClaim(t)
			n := c.node
			birth := fcRun{PID: 4321, StartTicks: 42}
			d := &exitCustodyDriver{status: firecracker.Status{Run: firecracker.RunIdentity(birth), Slot: 4, Alive: true}}
			f := &Firecracker{driver: d}
			dead, indeterminate, err := f.registerVMRun(c, 4, birth, 0, tc.cause)
			if dead || !indeterminate || !errors.Is(err, tc.cause) || d.probes != 1 || !c.runtimeCPUUnknown {
				t.Fatalf("non-ENOENT UID error lost custody: dead=%v indeterminate=%v err=%v probes=%d", dead, indeterminate, err, d.probes)
			}
			fcMust(t, c.Finish(true, false))
			var phase, reason string
			var charge int64
			fcMust(t, n.db.QueryRow("SELECT phase,reason,charged FROM resident WHERE sid=?", c.sid).Scan(&phase, &reason, &charge))
			record, err := n.readRuntimeCPURun(c.sid)
			fcMust(t, err)
			if phase != "unknown" || reason != runtimeCPUCustodyUnknownReason || charge != 1<<30 || n.committed != charge ||
				n.ledgerErr != nil || !n.Admission(500, 1<<30).Accepting || record.receipt != run.Receipt() {
				t.Fatalf("unproven run lost its ledger or charge: phase=%q reason=%q charge=%d ledger=%v receipt=%+v", phase, reason, charge, n.ledgerErr, record.receipt)
			}
		})
	}
}

func TestFCIndeterminateCustodyFencesTeardown(t *testing.T) {
	const declared = 1 << 30
	for _, mode := range []string{"plain", "runtime-cpu"} {
		for _, failure := range []string{"duplicate", "duplicate-direct", "uid", "sqlite"} {
			t.Run(mode+"/"+failure, func(t *testing.T) {
				ctx, home := t.Context(), t.TempDir()
				cfg := NodeResourceConfig{StateDir: filepath.Join(home, "state"), MemoryPolicy: MeasuredHeadroom, MemoryPoolBytes: 8 << 30, StartupMemoryPercent: 25}
				openPlain := func() *NodeResources {
					reader := numericReader()
					n, err := openNodeResources(cfg, reader, time.Hour)
					fcMust(t, err)
					t.Cleanup(func() { fcMust(t, n.Close()) })
					n.mu.Lock()
					n.frame = reader.sample(time.Now(), n.starting)
					n.publishCapacityLocked()
					n.mu.Unlock()
					return n
				}

				var n *NodeResources
				var claim *StartupClaim
				owner, wantReason := home, startupCustodyUnknownReason
				if mode == "runtime-cpu" {
					claim, _, _ = exitClaim(t)
					n, owner, wantReason = claim.node, "/owned/home", runtimeCPUCustodyUnknownReason
					n.reader = custodyRegistrationReader{numericReader()}
				} else {
					n = openPlain()
					var err error
					claim, err = n.Acquire(ctx, "uncertain", owner, 1000, declared)
					fcMust(t, err)
					fcMust(t, claim.BeginNative())
				}

				i := core.Instance{ID: claim.sid}
				birth, uid := fcRun{PID: 4321, StartTicks: 42}, uint32(os.Getuid())
				d := &custodyRemovalDriver{exitCustodyDriver: exitCustodyDriver{status: firecracker.Status{
					Run: firecracker.RunIdentity(birth), Slot: 4, Alive: true,
				}}}
				f := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home, Firecracker: "/pinned/native"}}}
				fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
				fcMust(t, os.MkdirAll(f.vmDir(i.ID), 0700))
				slot := fcNetwork{Index: 4, Receipt: firecracker.NetworkReceipt{Birth: "fixture"}}
				fcMust(t, f.writeNetwork(i.ID, slot))
				f.auditDetach = func(int, string) { t.Fatal("unproven native custody detached the audit reader") }
				plan := &fcNetworkPlan{}
				f.plans = map[string]*fcNetworkPlan{i.ID: plan}

				var holder *StartupClaim
				var uidErr error
				duplicate := failure == "duplicate" || failure == "duplicate-direct"
				if duplicate {
					if n.runtimeCPU != nil {
						var run *RuntimeCPURun
						holder, run, _ = runtimeCPURetirementClaimForSID(t, n, "original")
						holder.nativeIntent, holder.startAttempted, holder.runtimeCPUOperation = true, true, run.Receipt().Spec.OperationID
					} else {
						var err error
						holder, err = n.Acquire(ctx, "original", owner, 1000, declared)
						fcMust(t, err)
						fcMust(t, holder.BeginNative())
					}
					fcMust(t, holder.Register(RunIdentity{PID: uint32(birth.PID), StartTicks: birth.StartTicks, UID: uid}, f.w.config.Firecracker))
				} else {
					uidErr = unix.EIO
				}
				if failure == "sqlite" {
					_, err := n.db.Exec(`CREATE TRIGGER fail_custody_update BEFORE UPDATE ON resident
						BEGIN SELECT RAISE(ABORT,'injected custody persistence failure'); END`)
					fcMust(t, err)
				}

				var err error
				if failure == "duplicate-direct" {
					err = claim.Register(RunIdentity{PID: uint32(birth.PID), StartTicks: birth.StartTicks, UID: uid}, f.w.config.Firecracker)
					if err == nil || n.runtimeCPU != nil && (!claim.runtimeCPUUnknown || n.ledgerErr != nil) {
						t.Fatalf("direct rejection did not fence runtime CPU: %v", err)
					}
				} else {
					var exited, indeterminate bool
					exited, indeterminate, err = f.registerVMRun(claim, slot.Index, birth, uid, uidErr)
					if exited || !indeterminate || err == nil || !n.NativeCustodyUnknown(i.ID) {
						t.Fatalf("registration lost native custody: exited=%v indeterminate=%v err=%v", exited, indeterminate, err)
					}
				}
				if duplicate {
					if !strings.Contains(err.Error(), "already bound to another startup") || d.probes != 0 {
						t.Fatalf("the real duplicate guard did not reject the second run: %v; status probes=%d", err, d.probes)
					}
					fcMust(t, holder.Finish(true, true))
				} else if !errors.Is(err, uidErr) || d.probes != 1 {
					t.Fatalf("UID failure was not settled by exact helper proof: err=%v probes=%d", err, d.probes)
				}
				if err := claim.Finish(false, true); !IsIndeterminateCustody(err) || (failure == "sqlite") != strings.Contains(err.Error(), "injected custody persistence failure") {
					t.Fatalf("unexpected custody settlement: %v", err)
				}

				var phase, reason string
				var charge int64
				fcMust(t, n.db.QueryRow("SELECT phase,reason,charged FROM resident WHERE sid=?", i.ID).Scan(&phase, &reason, &charge))
				if failure == "sqlite" {
					if phase != "native-starting" || reason != startupCustodyPendingReason || charge != declared/4 {
						t.Fatalf("fault did not leave original intent without a custody decision: %q %q %d", phase, reason, charge)
					}
				} else if phase != "unknown" || reason != wantReason || charge != declared {
					t.Fatalf("unproven resident: %q %q %d", phase, reason, charge)
				}
				n.mu.Lock()
				ledgerErr, recoverable := n.ledgerErr, n.ledgerErrRecoverable
				n.mu.Unlock()
				if mode == "runtime-cpu" && ((ledgerErr != nil) != (failure == "sqlite") || recoverable || !claim.runtimeCPUUnknown) ||
					mode == "plain" && (!claim.custodyUnknown || claim.runtimeCPUUnknown || failure != "sqlite" && ledgerErr != nil) {
					t.Fatalf("incorrect ledger disposition: err=%v recoverable=%v", ledgerErr, recoverable)
				}

				requireFence := func(authority *NodeResources) {
					t.Helper()
					f.w.resources = authority
					if s := authority.Status(); s.CommittedMemoryBytes != declared || s.PendingMemoryBytes != 0 {
						t.Fatalf("unproven birth lost full RAM promise: %+v", s)
					}
					if _, err := authority.Acquire(ctx, i.ID, owner, 1000, declared); !errors.Is(err, errIndeterminateCustody) {
						t.Fatalf("reacquisition allowed rewriting native custody: %v", err)
					}
					for _, driver := range []fcDriver{d, struct{ fcDriver }{d}} {
						f.driver = driver
						err := f.Remove(ctx, i)
						var refusal interface{ IndeterminateCustody() bool }
						if !errors.As(err, &refusal) || !refusal.IndeterminateCustody() {
							t.Fatalf("Remove did not refuse unproven native custody: %v", err)
						}
					}
					f.driver = d
					_, err := f.startVM(ctx, i, core.Storage{}, nil, nil, &slot, nil)
					var startup *StartupError
					if !errors.As(err, &startup) || !startup.IndeterminateCustody() || startup.CleanupComplete() {
						t.Fatalf("retained network retry lost the startup disposition: %v", err)
					}
					if d.slotKills != 0 || d.kills != 0 || d.rewindStops != 0 || f.plans[i.ID] != plan {
						t.Fatalf("unproven native custody mutated teardown state: KillSlot=%d Kill=%d StopForRewind=%d", d.slotKills, d.kills, d.rewindStops)
					}
					for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID)} {
						_, err = os.Stat(path)
						fcMust(t, err)
					}
				}
				requireFence(n)

				if n.runtimeCPU == nil {
					fcMust(t, n.Close())
					requireFence(openPlain())
				} else {
					// Reopen the actual ledger without requiring kernel cgroup
					// delegation for this registration/teardown regression.
					fcMust(t, n.db.Close())
					reopened := runtimeCPUSQLAuthority(t, n.cfg.StateDir)
					fcMust(t, reopened.withPolicyTx(func(tx *sql.Tx) error {
						if err := tx.QueryRow("SELECT COALESCE(SUM(charged),0) FROM resident").Scan(&reopened.committed); err != nil {
							return err
						}
						return reopened.loadCustodyFences(tx)
					}))
					requireFence(reopened)
				}
			})
		}
	}
}

func TestFCOrdinaryUnknownResidentIsRemovable(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "state"), Guaranteed, 8<<30, numericReader())
	home := t.TempDir()
	i := core.Instance{ID: "cleanable"}
	claim, err := n.Acquire(t.Context(), i.ID, home, 1000, 1<<30)
	fcMust(t, err)
	fcMust(t, claim.BeginNative())
	fcMust(t, claim.Finish(true, false))
	d := &custodyRemovalDriver{}
	f := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home}}}
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	fcMust(t, f.writeNetwork(i.ID, fcNetwork{Index: 4, Vsock: true}))
	fcMust(t, f.Remove(t.Context(), i))
	if d.slotKills != 1 || n.Status().CommittedMemoryBytes != 0 {
		t.Fatalf("ordinary cleanup did not retire its slot and charge: KillSlot=%d", d.slotKills)
	}
}

// Launch a real fixture process but give the worker a stale helper ACK. A
// dead status with the same reported PID and slot, but a different birth,
// must not authorize removal of the current slot occupant.
type startupExitLaunchDriver struct {
	*fcRewindDriver
	launched      fcRun
	slot          int
	probes        int
	mismatchTicks bool
}

func (d *startupExitLaunchDriver) launchResult(run fcRun, err error, n fcNetwork) (fcRun, error) {
	if err != nil {
		return run, err
	}
	if d.mismatchTicks {
		// Keep the live PID so processUID succeeds and Register checks birth.
		run.StartTicks++
	} else {
		run.PID = math.MaxInt32
	}
	d.launched, d.slot = run, n.Index
	return d.launched, nil
}

func (d *startupExitLaunchDriver) Restore(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	run, err := d.fcRewindDriver.Restore(ctx, id, s, disk, n, p)
	return d.launchResult(run, err, n)
}

func (d *startupExitLaunchDriver) Boot(_ context.Context, _ string, _ firecracker.Machine, _ string, n fcNetwork, _ RuntimeCPUPlacement, _ string) (fcRun, error) {
	run, err := d.start()
	return d.launchResult(run, err, n)
}

func (d *startupExitLaunchDriver) Status(_ context.Context, _ string) (firecracker.Status, error) {
	if d.slot == 0 {
		return firecracker.Status{}, nil
	}
	d.probes++
	run := firecracker.RunIdentity(d.launched)
	run.StartTicks++
	return firecracker.Status{Slot: d.slot, Run: run}, nil
}

func (d *startupExitLaunchDriver) KillUFFDRun(context.Context, string, int, firecracker.RunIdentity) error {
	return errors.New("unexpected UFFD kill")
}

func (d *startupExitLaunchDriver) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return nil, nil
}

func TestStartupUnprovenBirthRetainsLaunchedRun(t *testing.T) {
	for _, tc := range []struct {
		mode          string
		mismatchTicks bool
	}{
		{"strict-volume", false}, {"sharedfs", false}, {"rewind", false}, {"unsupported-custody", false},
		{"strict-volume", true}, {"sharedfs", true}, {"rewind", true},
	} {
		name := tc.mode
		if tc.mismatchTicks {
			name += "/changed-start-ticks"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, cycle, i := fcCycleFixture(t)
			d := &startupExitLaunchDriver{fcRewindDriver: &fcRewindDriver{fcCycleDriver: cycle}, mismatchTicks: tc.mismatchTicks}
			var err error
			var retainedSlot int
			wantProbes := 1
			if tc.mismatchTicks {
				f.w.resources.reader = &linuxResourceReader{}
				wantProbes = 0
			}
			switch tc.mode {
			case "strict-volume":
				f.validatedTemplate.VolumeSlots = 2
				snap, _ := fcHibernate(t, f, i, "sleep")
				f.SetGuestVolumeMounts(true)
				i.AccessToken = strings.Repeat("b", 64)
				ctx = WithVolumeMountMode(ctx, MountRequireExisting)
				ctx = WithVolumeDrives(ctx, []FCVolumeDrive{{VolumeID: "cache", HostPath: "/images/cache", Slot: 1, ReadOnly: true}})
				f.driver = d
				_, err = f.Restore(ctx, i, core.Storage{}, snap)
			case "sharedfs":
				fcMust(t, f.Remove(ctx, i))
				f.validatedTemplate.Init = fctemplate.OCIInit
				fcMust(t, f.ReloadSharedFS(sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("data", t.TempDir())}}))
				t.Cleanup(func() { fcMust(t, f.CloseSharedFS()) })
				mount := firecracker.SharedDirMountSpec{Name: "data", GuestPath: "/workspace/shared", ReadOnly: true}
				f.driver = d
				_, err = f.Provision(WithSharedDirMounts(ctx, []firecracker.SharedDirMountSpec{mount}), i, core.Storage{})
				if !f.sharedFSActive(i.ID) {
					t.Fatal("unproven run lost its shared directory listener")
				}
			case "rewind":
				snap := fcCycleSnapshot(i, "step")
				_, _, err = f.CaptureStepInPlace(ctx, i, snap.ID)
				fcMust(t, err)
				retainedSlot, err = f.slotForInstance(i.ID)
				fcMust(t, err)
				fcMust(t, os.Truncate(os.Getenv("N1_CALLS"), 0))
				f.driver = d
				err = f.RestoreStepInPlace(ctx, i, core.Storage{}, snap)
				d.checkNetworkCalls(t, 0)
			case "unsupported-custody":
				fcMust(t, f.Remove(ctx, i))
				wantProbes = 0
				f.driver = struct{ fcDriver }{d}
				_, err = f.Provision(ctx, i, core.Storage{})
			}
			var failure *StartupError
			if !errors.As(err, &failure) || !failure.IndeterminateCustody() || !failure.NativeStarted() || failure.CleanupComplete() {
				t.Fatalf("unproven birth startup disposition: %v", err)
			}
			if tc.mismatchTicks {
				if !strings.Contains(err.Error(), "native accepted run identity changed") {
					t.Fatalf("expected registration to reject changed birth: %v", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected missing UID: %v", err)
			}
			if cycle.process == nil || d.removed != 0 || d.stopped != retainedSlot || retainedSlot != 0 && d.slot != retainedSlot {
				t.Fatalf("startup tore down the launched run: stopped=%d removed=%d slot=%d", d.stopped, d.removed, d.slot)
			}
			if d.probes != wantProbes {
				t.Fatalf("custody probes after launch = %d, want %d", d.probes, wantProbes)
			}
			n, err := f.readNetwork(i.ID)
			if err != nil || n.Index != d.slot {
				t.Fatalf("startup lost its network slot: %+v, %v", n, err)
			}
			r := f.w.resources
			r.mu.Lock()
			ledgerErr := r.ledgerErr
			r.mu.Unlock()
			if s := r.Status(); ledgerErr != nil || s.CommittedMemoryBytes != int64(i.MemoryMB)<<20 {
				t.Fatalf("custody without runtimeCPU lost its reservation or fenced admission: ledger=%v status=%+v", ledgerErr, s)
			}
			var phase string
			var charge int64
			fcMust(t, r.readHandle().QueryRow("SELECT phase,charged FROM resident WHERE sid=?", i.ID).Scan(&phase, &charge))
			if phase != "unknown" || charge != int64(i.MemoryMB)<<20 {
				t.Fatalf("unregistered launch: phase=%q charge=%d", phase, charge)
			}
		})
	}
}
