//go:build linux

package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func restartNativeEngine(t *testing.T, f *Firecracker) *Firecracker {
	t.Helper()
	n := f.w.resources
	fcMust(t, n.Close())
	next, _ := openDiskNumeric(t, n.cfg.StateDir, n.cfg.Disk, testDiskFrame(), n.cfg.MemoryPolicy)
	fcMust(t, next.loadNativeBindings(t.Context()))
	reopened := &Firecracker{w: &Worker{resources: next, config: f.w.config}, driver: f.driver, maxSlots: 16}
	return reopened
}

func TestNativeStartupRecoveryMatrix(t *testing.T) {
	for _, reboot := range []bool{false, true} {
		for _, state := range []string{nativeFilling, nativeStandby, nativeClaiming, nativeClaimed, nativeRewinding, nativeRetiring} {
			t.Run(fmt.Sprintf("%s/reboot=%t", state, reboot), func(t *testing.T) {
				f, d, g := nativeStandbyFixture(t, Guaranteed)
				n, ctx := f.w.resources, t.Context()
				switch state {
				case nativeFilling:
					fcMust(t, n.transitionNative(ctx, n.nativeFor(testStandbyID), nativeFilling, nil))
				case nativeStandby:
				default:
					take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
					fcMust(t, err)
					if state != nativeClaiming {
						fcMust(t, take.Finish(true, true))
					}
					if state == nativeRetiring {
						fcMust(t, n.beginNativeRetirement(ctx, testLogicalSID, f.w.config.Home))
					}
					if state == nativeRewinding {
						net, err := f.readNetwork(testLogicalSID)
						fcMust(t, err)
						_, err = f.removeVM(ctx, core.Instance{ID: testLogicalSID}, &net)
						fcMust(t, err)
						assertNativeState(t, n, testLogicalSID, nativeRewinding)
					}
				}
				if reboot {
					d.status, d.entries = firecracker.Status{}, nil
				} else if state == nativeClaiming || state == nativeClaimed {
					d.entries[0].StandbyState = firecracker.StandbyPrepared
				}
				d.kills = 0
				f = restartNativeEngine(t, f)
				n = f.w.resources
				protected, err := f.RecoverNativeRuns(ctx, func(_ context.Context, sid string) (NativeOperationEvidence, error) {
					if sid != testLogicalSID {
						t.Fatal("agent consulted for anonymous native", sid)
					}
					return NativeOperationEvidence{Pending: state == nativeClaiming || state == nativeClaimed, RewindPending: state == nativeRewinding}, nil
				})
				fcMust(t, err)
				if state == nativeClaiming || state == nativeClaimed {
					assertNativeState(t, n, testLogicalSID, state)
					if !protected[testLogicalSID] || d.kills != 0 {
						t.Fatal("unwitnessed pending operation was not protected")
					}
					if _, found, err := n.ResidentRunIdentity(ctx, testLogicalSID, f.w.config.Home); err != nil || !found {
						t.Fatal("lost resident", err)
					}
					ids, err := f.RunningIDs(ctx)
					fcMust(t, err)
					if ids[testLogicalSID] == reboot || ids[testStandbyID] || !f.usesVsock(testLogicalSID) {
						t.Fatalf("wrong logical inventory: %v", ids)
					}
					return
				}
				if state == nativeRewinding && !protected[testLogicalSID] {
					t.Fatal("rewind-pending target released to generic reboot reclaim")
				}
				assertNativeState(t, n, "", "")
				retained, err := n.HasResponsibility()
				fcMust(t, err)
				if retained || d.kills != 1 || len(f.netByID) != 0 {
					t.Fatalf("reaper left custody: %v %d %+v", retained, d.kills, f.netByID)
				}
				for _, path := range []string{f.vmDir(testStandbyID), f.netPath(testStandbyID)} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("reaper left physical residue", path)
					}
				}
			})
		}
	}
}

func TestRecoverClaimingRequiresDispositionAndJournalEvidence(t *testing.T) {
	for _, scenario := range []string{"witnessed", "completed", "prepared-terminal", "started", "claiming", "ordinary", "wrong-birth"} {
		t.Run(scenario, func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, Guaranteed)
			_, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			entry := &d.entries[0]
			switch scenario {
			case "started", "witnessed", "completed":
				entry.ExecutionStarted = true
			case "claiming":
				entry.StandbyState = firecracker.StandbyClaiming
			case "prepared-terminal", "wrong-birth":
				entry.StandbyState = firecracker.StandbyPrepared
				if scenario == "wrong-birth" {
					entry.Run.StartTicks++
				}
			}
			f = restartNativeEngine(t, f)
			protected, err := f.RecoverNativeRuns(t.Context(), func(context.Context, string) (NativeOperationEvidence, error) {
				return NativeOperationEvidence{Pending: scenario == "witnessed", Witnessed: scenario == "witnessed" || scenario == "completed"}, nil
			})
			fcMust(t, err)
			switch scenario {
			case "prepared-terminal":
				if d.kills != 1 {
					t.Fatal("did not retire certified unconsumed terminal run")
				}
				assertNativeState(t, f.w.resources, "", "")
			case "witnessed", "completed":
				assertNativeState(t, f.w.resources, testLogicalSID, nativeClaimed)
				if d.kills != 0 || protected[testLogicalSID] != (scenario == "witnessed") {
					t.Fatal("witness recovery failed to preserve binding")
				}
			default:
				assertNativeState(t, f.w.resources, testLogicalSID, nativeClaiming)
				if d.kills != 0 || !protected[testLogicalSID] {
					t.Fatal("absence of preparation proof authorized teardown")
				}
			}
		})
	}
}

func TestWitnessedTakeoverSettlesOnlyVerifiedMeasuredForecast(t *testing.T) {
	for _, scenario := range []string{"verified", "unwitnessed", "absent", "unexecuted", firecracker.StandbyPrepared, firecracker.StandbyClaiming, "commit-fails"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			f, d, g := nativeStandbyFixture(t, MeasuredHeadroom)
			_, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			entries := d.entries
			switch scenario {
			case "absent":
				d.entries = nil
			case firecracker.StandbyPrepared, firecracker.StandbyClaiming:
				entries[0].StandbyState = scenario
			default:
				entries[0].ExecutionStarted = scenario != "unexecuted"
			}
			f = restartNativeEngine(t, f)
			n := f.w.resources
			const forecast = 256 << 20
			check := func(want int64) {
				t.Helper()
				requireLedgerResident(t, n, testLogicalSID, "resident", want, "")
				if n.committed != want || n.capacitySnapshot.Load().committed != want {
					t.Fatalf("ledger charge %d, accounting %d, published %d", want, n.committed, n.capacitySnapshot.Load().committed)
				}
			}
			check(forecast)
			if scenario == "commit-fails" {
				_, err := n.db.Exec(`CREATE TEMP TRIGGER refuse_adoption BEFORE UPDATE OF charged ON resident
					WHEN NEW.charged=0 BEGIN SELECT RAISE(ABORT,'adoption failed'); END`)
				fcMust(t, err)
			}
			adopt := func(witnessed bool) error {
				_, err := f.RecoverNativeRuns(ctx, func(context.Context, string) (NativeOperationEvidence, error) {
					return NativeOperationEvidence{Pending: true, Witnessed: witnessed}, nil
				})
				return err
			}
			err = adopt(scenario != "unwitnessed")
			if scenario == "commit-fails" {
				if err == nil {
					t.Fatal("failed forecast release acknowledged adoption")
				}
				assertNativeState(t, n, testLogicalSID, nativeClaiming)
				check(forecast)
				return
			}
			fcMust(t, err)
			if scenario != "verified" {
				check(forecast)
				if scenario != "unwitnessed" {
					assertNativeState(t, n, testLogicalSID, nativeClaimed)
				}
				d.entries = entries
				d.entries[0].ExecutionStarted, d.entries[0].StandbyState = true, ""
				fcMust(t, adopt(true))
			}
			assertNativeState(t, n, testLogicalSID, nativeClaimed)
			check(0)
			fcMust(t, adopt(true))
			check(0)
		})
	}
}

func startAliasedRewind(t *testing.T) (*Firecracker, *nativeInventoryDriver, StandbyGeometry) {
	t.Helper()
	f, d, g := nativeStandbyFixture(t, Guaranteed)
	take, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth)
	fcMust(t, err)
	fcMust(t, take.Finish(true, true))
	net, err := f.readNetwork(testLogicalSID)
	fcMust(t, err)
	_, err = f.removeVM(t.Context(), core.Instance{ID: testLogicalSID}, &net)
	fcMust(t, err)
	assertNativeState(t, f.w.resources, testLogicalSID, nativeRewinding)
	d.kills = 0
	return f, d, g
}

func reserveReplacement(t *testing.T, f *Firecracker, g StandbyGeometry) *StartupClaim {
	t.Helper()
	n := f.w.resources
	c, err := n.acquireRun(t.Context(), n.nativeFor(testLogicalSID), testLogicalSID, f.w.config.Home, g.VCPUs,
		n.StartupCPUDemand(g.VCPUs), g.MemoryBytes, g.DiskBytes, 0, g.DiskInodes, g.GuestInodes)
	fcMust(t, err)
	return c
}

func TestRewindStartupRequiresVerifiedRegisteredReplacement(t *testing.T) {
	for _, stage := range []string{"reserved", "intent", "registered", "unexecuted", firecracker.StandbyPrepared, firecracker.StandbyClaiming, "different-birth", "wrong-executable", "wrong-slot", "failed-registration"} {
		t.Run(stage, func(t *testing.T) {
			f, d, g := startAliasedRewind(t)
			c := reserveReplacement(t, f, g)
			birth := testStandbyBirth
			birth.StartTicks++
			if stage != "reserved" {
				fcMust(t, c.BeginNative())
			}
			if stage == "failed-registration" {
				_, err := c.node.db.Exec(`CREATE TEMP TRIGGER skipped BEFORE UPDATE ON metadata WHEN OLD.key LIKE 'native_owner:%' BEGIN SELECT RAISE(IGNORE); END`)
				fcMust(t, err)
				if err := c.Register(birth, f.w.config.Firecracker); err == nil {
					t.Fatal("acknowledged uncommitted registered birth")
				}
				run, found, err := c.node.ResidentRunIdentity(t.Context(), testLogicalSID, f.w.config.Home)
				if err != nil || !found || run.PID != 0 {
					t.Fatal("birth committed without ownership", run, err)
				}
				assertNativeState(t, c.node, testLogicalSID, nativeRewinding)
				return
			}
			if stage != "reserved" && stage != "intent" {
				fcMust(t, c.Register(birth, f.w.config.Firecracker))
				assertNativeState(t, c.node, testLogicalSID, nativeClaimed)
				// Model recovery of a retained pair with a registered birth. The
				// ordinary Register transaction cannot publish only one of them.
				fcMust(t, c.node.transitionNative(t.Context(), c.node.nativeFor(testLogicalSID), nativeRewinding, nil))
			}
			if stage != "reserved" {
				d.entries = []firecracker.ListEntry{{ID: testStandbyID, Slot: fcFencedSlot, Run: firecracker.RunIdentity{PID: int(birth.PID), StartTicks: birth.StartTicks}, Alive: true, ExecutionStarted: true}}
			}
			switch stage {
			case "unexecuted":
				d.entries[0].ExecutionStarted = false
			case firecracker.StandbyPrepared, firecracker.StandbyClaiming:
				d.entries[0].ExecutionStarted, d.entries[0].StandbyState = false, stage
			case "different-birth":
				d.entries[0].Run.StartTicks++
			case "wrong-slot":
				d.entries[0].Slot++
			case "wrong-executable":
				_, err := c.node.db.Exec("UPDATE resident SET exe_ino=99")
				fcMust(t, err)
			}
			f = restartNativeEngine(t, f)
			protected, err := f.RecoverNativeRuns(t.Context(), func(context.Context, string) (NativeOperationEvidence, error) {
				return NativeOperationEvidence{RewindPending: true}, nil
			})
			fcMust(t, err)
			if !protected[testLogicalSID] {
				t.Fatal("generic boot recovery may destroy the pending rewind")
			}
			switch stage {
			case "reserved":
				assertNativeState(t, f.w.resources, "", "")
				if d.kills != 1 {
					t.Fatal("reserved replacement not cleaned under guard")
				}
			case "registered":
				assertNativeState(t, f.w.resources, testLogicalSID, nativeClaimed)
				if d.kills != 0 {
					t.Fatal("verified replacement destroyed")
				}
			default:
				assertNativeState(t, f.w.resources, testLogicalSID, nativeRewinding)
				if d.kills != 0 || !f.w.resources.NativeCustodyUnknown(testLogicalSID) {
					t.Fatal("unproven live replacement not fenced")
				}
			}
		})
	}
}

func TestRetireOrphanAliasAuthenticatesBothKeysAndPhysicalAbsence(t *testing.T) {
	f, _, g := startAliasedRewind(t)
	n, home := f.w.resources, f.w.config.Home
	c := reserveReplacement(t, f, g)
	retire := func() error { return n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, home) }
	if err := retire(); err == nil {
		t.Fatal("retired a live reservation")
	}
	fcMust(t, c.Finish(false, false))
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
	requireLedgerResident(t, n, testLogicalSID, "", 0, "")
	if err := retire(); err == nil {
		t.Fatal("retired before physical slot cleanup")
	}
	fcMust(t, os.Remove(f.netPath(testLogicalSID)))
	if err := n.RetireOrphanAlias(t.Context(), testLogicalSID, testStandbyID, t.TempDir()); err == nil {
		t.Fatal("foreign home authorized retirement")
	}
	if err := n.RetireOrphanAlias(t.Context(), testLogicalSID, "sb-11111111111111111111111111111111", home); err == nil {
		t.Fatal("different native ID authorized retirement")
	}
	_, err := n.db.Exec(`CREATE TEMP TRIGGER skipped BEFORE DELETE ON metadata WHEN OLD.key LIKE 'native_owner:%' BEGIN SELECT RAISE(IGNORE); END`)
	fcMust(t, err)
	if err := retire(); err == nil {
		t.Fatal("retired only the logical index")
	}
	assertNativeState(t, n, testLogicalSID, nativeRewinding)
	_, err = n.db.Exec("DROP TRIGGER skipped")
	fcMust(t, err)
	fcMust(t, retire())
	assertNativeState(t, n, "", "")
}

func TestFencedStandbyRequiresDurableAuthenticatedCustody(t *testing.T) {
	f, d, _ := nativeStandbyFixture(t, MeasuredHeadroom)
	d.killErr = unix.EIO
	f = restartNativeEngine(t, f)
	n := f.w.resources
	_, err := f.RecoverNativeRuns(t.Context(), nil)
	fcMust(t, err)
	if ok, err := f.FencedStandby(t.Context(), testStandbyID); err != nil || !ok {
		t.Fatal("failed reaper lost anonymous custody", err)
	}
	if retained, err := n.HasResponsibility(); err != nil || !retained || !n.NativeCustodyUnknown(testStandbyID) || n.committed != 1<<30 {
		t.Fatal("anonymous fence did not retain capacity", err)
	}
	_, err = n.db.Exec("UPDATE metadata SET value='foreign' WHERE key=?", nativeOwnerKey+testStandbyID)
	fcMust(t, err)
	if ok, err := f.FencedStandby(t.Context(), testStandbyID); err != nil || ok {
		t.Fatal("cache alone authenticated a fence", err)
	}
	if err := n.loadNativeBindings(t.Context()); err == nil {
		t.Fatal("accepted corrupt owner")
	}
}

func TestAnyNativeKeyBlocksDrainAndPolicyShrink(t *testing.T) {
	for _, key := range []string{nativeOwnerKey + testStandbyID, nativeBindingKey + testLogicalSID} {
		t.Run(key, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "resources")
			n := openNumeric(t, dir, Guaranteed, 8<<30, numericReader())
			_, err := n.db.Exec("INSERT INTO metadata VALUES(?, 'incomplete')", key)
			fcMust(t, err)
			if retained, err := n.HasResponsibility(); err != nil || !retained {
				t.Fatal("orphaned metadata reported a drained pool", err)
			}
			fcMust(t, n.Close())
			if next, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPolicy: MeasuredHeadroom, MemoryPoolBytes: 4 << 30}, numericReader(), n.cadence); err == nil {
				next.Close()
				t.Fatal("policy change ignored durable native custody")
			}
		})
	}
}

func TestNewFirecrackerLoadsBindingsBeforeSlotScan(t *testing.T) {
	c, _ := fcTemplateFixture(t, 1)
	c.Helper = "/opt/vmm-helper"
	load := loadFCJailConfig
	t.Cleanup(func() { loadFCJailConfig = load })
	loadFCJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: c.Home, Firecracker: c.Firecracker, Kernel: c.Kernel, NodeUID: os.Getuid(), StateDir: c.Home, CgroupRoot: c.Home, Slots: 16}, nil
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	n.cfg.RuntimeCPU = &RuntimeCPUConfig{Root: c.Home, ScaleByVCPU: true}
	o := nativeOwner{NativeID: testStandbyID, LogicalSID: testLogicalSID, State: nativeRewinding, PoolUUID: n.identity, Home: c.Home, VCPUs: 1}
	fcMust(t, singleTransaction(t.Context(), n.db, func(tx *sql.Tx) error { return changeNative(tx, nativeOwner{}, o) }, nil))
	f, err := NewFirecracker(c, n)
	fcMust(t, err)
	f.jail = nil // The fixture has no published root policy file to refresh.
	fcMust(t, f.writeNetwork(testLogicalSID, fcNetwork{Index: fcFencedSlot, Vsock: true}))
	fcMust(t, f.ReserveBuildSlots(14, 16))
	if f.netByID[testStandbyID] != fcFencedSlot || f.netByID[testLogicalSID] != 0 || !f.usesVsock(testLogicalSID) {
		t.Fatal("initial allocator scan used logical identity")
	}
	_, err = n.db.Exec("DELETE FROM metadata WHERE key=?", nativeBindingKey+testLogicalSID)
	fcMust(t, err)
	if _, err := NewFirecracker(c, n); !errors.Is(err, errNativeBinding) {
		t.Fatalf("accepted incomplete pair: %v", err)
	}
}
