//go:build linux

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

type nativeUIDReader struct{ resourceReader }

func (r nativeUIDReader) validate(run RunIdentity, executable string) (executableIdentity, error) {
	if run.UID != testStandbyBirth.UID {
		return executableIdentity{}, nativeProofMismatch("unexpected process owner")
	}
	return r.resourceReader.validate(run, executable)
}

func TestLiveNativeAliasContradictionPrecedesWitnessAndPager(t *testing.T) {
	for _, state := range []string{nativeClaiming, nativeClaimed} {
		for _, fault := range []string{"pid", "ticks", "uid", "device", "inode", "slot", "transport", "unwitnessed"} {
			t.Run(state+"/"+fault, func(t *testing.T) {
				ctx := t.Context()
				f, d, g := nativeStandbyFixture(t, MeasuredHeadroom)
				take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
				fcMust(t, err)
				if state == nativeClaimed {
					fcMust(t, take.Finish(true, true))
				}
				d.entries[0].UFFD = true
				switch fault {
				case "pid":
					d.entries[0].Run.PID--
				case "ticks", "unwitnessed":
					d.entries[0].Run.StartTicks++
				case "uid":
					_, err = f.w.resources.db.Exec("UPDATE resident SET uid=uid+1")
				case "device":
					_, err = f.w.resources.db.Exec("UPDATE resident SET exe_dev=exe_dev+1")
				case "inode":
					_, err = f.w.resources.db.Exec("UPDATE resident SET exe_ino=exe_ino+1")
				case "slot":
					d.entries[0].Slot++
				case "transport":
					d.entries[0].Namespace = "cgvm-7"
				}
				fcMust(t, err)
				f = restartNativeEngine(t, f)
				n := f.w.resources
				n.reader = nativeUIDReader{n.reader}
				var notified string
				n.SetCustodyNotifier(func(sid string) { notified = sid })
				protected, err := f.RecoverNativeRuns(ctx, func(context.Context, string) (NativeOperationEvidence, error) {
					return NativeOperationEvidence{Pending: true, Witnessed: fault != "unwitnessed"}, nil
				})
				fcMust(t, err)
				assertNativeState(t, n, testLogicalSID, state)
				ids, err := f.RunningIDs(ctx)
				fcMust(t, err)
				if !ids[testLogicalSID] || !protected[testLogicalSID] || notified != testLogicalSID || !n.NativeCustodyUnknown(testLogicalSID) || d.kills+d.uffdKills != 0 {
					t.Fatalf("unauthenticated run reached adoption or cleanup: ids=%v protected=%v notification=%q driver=%+v", ids, protected, notified, d)
				}
				requireLedgerResident(t, n, testLogicalSID, "unknown", g.MemoryBytes, startupCustodyUnknownReason)
			})
		}
	}
}

func TestNativeContradictionBlocksRuntimeDispatch(t *testing.T) {
	for _, path := range []string{"status", "inventory", "remove", "rewind"} {
		for _, fault := range []string{"birth", "slot", "executable", "transport"} {
			t.Run(path+"/"+fault, func(t *testing.T) {
				f, d, g := nativeStandbyFixture(t, Guaranteed)
				n, ctx := f.w.resources, t.Context()
				take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
				fcMust(t, err)
				fcMust(t, take.Finish(true, true))
				switch fault {
				case "birth":
					d.entries[0].Run.StartTicks++
					d.status.Run.StartTicks++
				case "slot":
					d.entries[0].Slot++
					d.status.Slot++
				case "transport":
					d.status.AirGapped = false
					d.entries[0].Namespace = "cgvm-7"
				case "executable":
					_, err = n.db.Exec("UPDATE resident SET exe_ino=77")
					fcMust(t, err)
				}
				i := core.Instance{ID: testLogicalSID}
				switch path {
				case "status":
					var alive bool
					alive, err = f.IsRunning(ctx, i)
					if alive {
						t.Fatal("accepted unrelated live birth")
					}
				case "inventory":
					d.entries[0].UFFD = true
					ids, inventoryErr := f.RunningIDs(ctx)
					if inventoryErr != nil || !ids[i.ID] {
						t.Fatal("lost fenced occupant from inventory", inventoryErr)
					}
				case "remove":
					err = f.Remove(ctx, i)
				case "rewind":
					network, readErr := f.readNetwork(i.ID)
					fcMust(t, readErr)
					_, err = f.removeVM(ctx, i, &network)
				}
				if path != "inventory" && !IsIndeterminateCustody(err) {
					t.Fatalf("missing custody rejection: %v", err)
				}
				if !n.NativeCustodyUnknown(i.ID) || d.kills+d.uffdKills != 0 {
					t.Fatal("unverified execution not fenced before dispatch")
				}
				assertNativeState(t, n, testLogicalSID, nativeClaimed)
				if _, err := os.Stat(f.netPath(i.ID)); err != nil {
					t.Fatal("lost slot", err)
				}
			})
		}
	}
}

type delayedBirthReader struct {
	resourceReader
	entered, resume chan struct{}
}

func (r *delayedBirthReader) validate(run RunIdentity, executable string) (executableIdentity, error) {
	select {
	case <-r.entered:
		return r.resourceReader.validate(run, executable)
	default:
		close(r.entered)
		<-r.resume
		return executableIdentity{}, errNativeProcessExited
	}
}

func TestPassiveNativeProofDiscardsStaleContradiction(t *testing.T) {
	for _, probe := range []string{"status", "inventory"} {
		for _, change := range []string{"removed", "replaced", "still-live"} {
			t.Run(probe+"/"+change, func(t *testing.T) {
				f, d, g := nativeStandbyFixture(t, Guaranteed)
				n, ctx := f.w.resources, t.Context()
				take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
				fcMust(t, err)
				fcMust(t, take.Finish(true, true))
				i := core.Instance{ID: testLogicalSID}
				// Pause after the helper and ledger reads, then report a lost
				// process. Only the first validation is delayed.
				reader := &delayedBirthReader{n.reader, make(chan struct{}), make(chan struct{})}
				n.reader = reader
				done := make(chan error, 1)
				go func() {
					var err error
					if probe == "status" {
						_, err = f.IsRunning(ctx, i)
					} else {
						_, err = f.RunningIDs(ctx)
					}
					done <- err
				}()
				select {
				case err := <-done:
					t.Fatalf("observation skipped birth validation: %v", err)
				case <-reader.entered:
				}
				func() {
					defer close(reader.resume)
					switch change {
					case "removed":
						fcMust(t, f.Remove(ctx, i))
					case "replaced":
						network, err := f.readNetwork(i.ID)
						fcMust(t, err)
						st := d.status
						_, err = f.removeVM(ctx, i, &network)
						fcMust(t, err)
						lease := reserveReplacement(t, f, g)
						fcMust(t, lease.BeginNative())
						birth := testStandbyBirth
						birth.StartTicks++
						st.Run.StartTicks = birth.StartTicks
						d.status = st
						fcMust(t, lease.Register(birth, f.w.config.Firecracker))
						fcMust(t, lease.Finish(true, true))
					}
				}()
				err = <-done
				if IsIndeterminateCustody(err) || n.NativeCustodyUnknown(i.ID) || n.ledgerErr != nil || !n.AdmissionWithDisk(1, 1, 1, 1).Accepting {
					t.Fatalf("stale observation fenced current custody or the ledger: %v, %v", err, n.ledgerErr)
				}
				if change == "removed" {
					assertNativeState(t, n, "", "")
				} else if running, err := f.IsRunning(ctx, i); err != nil || !running {
					t.Fatalf("current birth not usable: running=%v err=%v", running, err)
				}
			})
		}
	}
}

func TestStoppedAliasRequiresMatchingTransport(t *testing.T) {
	f, d, g := nativeStandbyFixture(t, Guaranteed)
	ctx := t.Context()
	take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
	fcMust(t, err)
	fcMust(t, take.Finish(true, true))
	d.status.Alive, d.status.AirGapped = false, false
	err = f.Remove(ctx, core.Instance{ID: testLogicalSID})
	if !IsIndeterminateCustody(err) || d.kills != 0 || !f.w.resources.NativeCustodyUnknown(testLogicalSID) {
		t.Fatalf("stopped networked slot accepted as no-NIC: kills=%d err=%v", d.kills, err)
	}
	assertNativeState(t, f.w.resources, testLogicalSID, nativeClaimed)
}

type unavailableBirthReader struct {
	resourceReader
	firstMismatch bool
}

func (r *unavailableBirthReader) validate(RunIdentity, string) (executableIdentity, error) {
	if r.firstMismatch {
		r.firstMismatch = false
		return executableIdentity{}, errNativeProcessExited
	}
	return executableIdentity{}, unix.EMFILE
}

type sourceProofDriver struct {
	*fcRewindDriver
	fail func() error
}

func (d *sourceProofDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	if fail := d.fail; fail != nil {
		d.fail = nil
		if err := fail(); err != nil {
			return firecracker.Status{}, err
		}
	}
	return d.fcCycleDriver.Status(ctx, id)
}

func TestAliasedSourceObservationFailurePreservesRun(t *testing.T) {
	for _, op := range []string{"rewind", "remove"} {
		for _, fault := range []string{"cancel", "transient", "birth-read"} {
			t.Run(op+"/"+fault, func(t *testing.T) {
				f, d, i, snap, network := fcRewindFixture(t, true)
				bindTestAlias(t, f, i.ID, testStandbyID)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				n := f.w.resources
				reader := n.reader
				var want error = unix.EIO
				driver := &sourceProofDriver{d, func() error {
					switch fault {
					case "cancel":
						cancel()
						want = ctx.Err()
					case "birth-read":
						// Status succeeds; the subsequent process proof cannot read /proc.
						n.reader = &unavailableBirthReader{resourceReader: reader}
						want = unix.EMFILE
						return nil
					}
					return want
				}}
				f.driver = driver
				birth := d.run
				var err error
				if op == "rewind" {
					err = f.RestoreStepInPlace(ctx, i, core.Storage{}, snap)
				} else {
					err = f.Remove(ctx, i)
				}
				n.reader = reader
				if driver.fail != nil || !errors.Is(err, want) || IsIndeterminateCustody(err) || n.NativeCustodyUnknown(i.ID) {
					t.Fatalf("source observation did not remain retryable: %v", err)
				}
				if d.stopped != 0 || d.removed != 0 || d.process == nil || d.run != birth || f.netUsed[network.Index] != testStandbyID {
					t.Fatal("failed proof dispatched teardown or lost the original slot")
				}
				if live, err := f.IsRunning(t.Context(), i); err != nil || !live {
					t.Fatalf("original birth no longer usable: live=%v err=%v", live, err)
				}
				fcMust(t, f.Remove(t.Context(), i))
			})
		}
	}
}

func TestAliasObservationFailureDoesNotConfirmContradiction(t *testing.T) {
	for _, path := range []string{"status", "inventory", "suspension", "recovery", "rewinding"} {
		t.Run(path, func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, Guaranteed)
			n, ctx := f.w.resources, t.Context()
			take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			fcMust(t, take.Finish(true, true))
			i := core.Instance{ID: testLogicalSID}
			state := nativeClaimed
			if path == "rewinding" {
				state = nativeRewinding
				fcMust(t, n.transitionNative(ctx, n.nativeFor(i.ID), state, nil))
			}
			d.entries[0].ExecutionStarted = true
			reader := n.reader
			// A first mismatch in a passive lookup must be reproduced under
			// the SID guard. An unreadable second observation is not proof.
			n.reader = &unavailableBirthReader{reader, path == "status" || path == "inventory"}
			switch path {
			case "status":
				_, err = f.IsRunning(ctx, i)
			case "inventory":
				_, err = f.RunningIDs(ctx)
			case "suspension":
				_, err = f.fcSuspensionRun(ctx, i)
			default:
				_, err = f.RecoverNativeRuns(ctx, func(context.Context, string) (NativeOperationEvidence, error) {
					return NativeOperationEvidence{Witnessed: true}, nil
				})
			}
			n.reader = reader
			if !errors.Is(err, unix.EMFILE) || IsIndeterminateCustody(err) || n.NativeCustodyUnknown(i.ID) || d.kills+d.uffdKills != 0 {
				t.Fatalf("unreadable birth was not retryable: %v", err)
			}
			assertNativeState(t, n, i.ID, state)
		})
	}
}

func TestAliasReceiptReadContentionIsNotReceiptDrift(t *testing.T) {
	n := custodyTestAuthority(t, Guaranteed)
	n.reader = custodyRegistrationReader{numericReader()}
	home := t.TempDir()
	c, group, _ := runtimeCPURetirementClaimForSID(t, n, testLogicalSID)
	fcBindRuntimeCPUFencedHome(t, c, &group.receipt, home, firecracker.RunIdentity{})
	c.runtimeCPUOperation, c.nativeIntent, c.startAttempted = group.receipt.Spec.OperationID, true, true
	fcMust(t, c.Register(testStandbyBirth, "/pinned/native"))
	fcMust(t, c.Finish(true, true))
	f, d := nativeTestEngine(t, n, home)
	bindTestAlias(t, f, testLogicalSID, testStandbyID)
	i := core.Instance{ID: testLogicalSID}
	u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
	gate := &sqliteLedgerGate{dsn: u.String() + "?mode=ro", prefix: "SELECT c.owner,c.operation",
		beforeQuery: func(context.Context) error { return sqlite3.Error{Code: sqlite3.ErrBusy} }}
	withLedgerConnector(t, &n.readDB, gate, func() {
		err := f.Remove(t.Context(), i)
		if !isSQLiteContentionError(err) || IsIndeterminateCustody(err) || d.probes != 1 || d.kills != 0 || n.NativeCustodyUnknown(i.ID) {
			t.Fatalf("receipt contention fenced or removed the source: %v", err)
		}
	})
	if live, err := f.IsRunning(t.Context(), i); err != nil || !live {
		t.Fatalf("original birth unusable after contention: %v", err)
	}
	_, err := n.db.Exec("UPDATE runtime_cpu_run SET operation=? WHERE sid=?", "different", i.ID)
	fcMust(t, err)
	if err := f.Remove(t.Context(), i); !IsIndeterminateCustody(err) || !n.NativeCustodyUnknown(i.ID) || d.kills != 0 {
		t.Fatalf("confirmed receipt mismatch did not fence the source: %v", err)
	}
}

type cancelledReplacementDriver struct {
	*fcRewindDriver
	cancel context.CancelFunc
}

func (d *cancelledReplacementDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	if d.stopped != 0 && d.cancel != nil {
		d.cancel()
		d.cancel = nil
		return firecracker.Status{}, ctx.Err()
	}
	return d.fcCycleDriver.Status(ctx, id)
}

func TestAliasedRewindCancellationDuringReplacementProof(t *testing.T) {
	f, d, i, snap, network := fcRewindFixture(t, true)
	bindTestAlias(t, f, i.ID, testStandbyID)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := f.w.resources
	f.driver = &cancelledReplacementDriver{d, func() {
		requireLedgerResident(t, n, i.ID, "reserved", int64(i.MemoryMB)<<20, "")
		cancel()
	}}
	err := f.RestoreStepInPlace(ctx, i, core.Storage{}, snap)
	if !errors.Is(err, context.Canceled) || IsIndeterminateCustody(err) || n.NativeCustodyUnknown(i.ID) {
		t.Fatalf("cancelled observation became a custody loss: %v", err)
	}
	d.checkRollback(t, f, i, network, err)
	assertAliasedRewindRemoved(t, f, d, i.ID, testStandbyID, network.Index)
}

func TestAliasedRestoreStepRejectsForeignBirthBeforeStop(t *testing.T) {
	f, d, i, snap, _ := fcRewindFixture(t, true)
	bindTestAlias(t, f, i.ID, testStandbyID)
	d.run.StartTicks++
	err := f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap)
	if !IsIndeterminateCustody(err) || !f.w.resources.NativeCustodyUnknown(i.ID) || d.stopped != 0 || d.removed != 0 || d.process == nil {
		t.Fatalf("foreign birth reached StopForRewind or rollback: stop=%d kill=%d err=%v", d.stopped, d.removed, err)
	}
}

func TestFirecrackerAdapterRecoveryDisposition(t *testing.T) {
	for _, tc := range []struct {
		name, state                    string
		started, pending, reap, legacy bool
	}{
		{name: "prepared", state: firecracker.StandbyPrepared, reap: true},
		{name: "prepared-pending", state: firecracker.StandbyPrepared, pending: true},
		{name: "claiming", state: firecracker.StandbyClaiming},
		{name: "executed", started: true},
		{name: "ordinary"},
		{name: "missing-disposition", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d, g := nativeStandbyFixture(t, Guaranteed)
			ctx := t.Context()
			_, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			d.entries[0].StandbyState, d.entries[0].ExecutionStarted = tc.state, tc.started
			data, err := json.Marshal(d.entries)
			fcMust(t, err)
			if tc.legacy {
				data = []byte(`[{"id":"` + testStandbyID + `","alive":true,"slot":7}]`)
			}
			status, err := json.Marshal(d.status)
			fcMust(t, err)
			home := f.w.config.Home
			t.Setenv("PATH", home)
			t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
			t.Setenv("ALIAS_INVENTORY", string(data))
			t.Setenv("ALIAS_STATUS", string(status))
			calls := filepath.Join(home, "calls")
			t.Setenv("ALIAS_CALLS", calls)
			fcMust(t, os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
shift 2
case "$1" in
list) printf '%s\n' "$1" >> "$ALIAS_CALLS"; printf '%s' "$ALIAS_INVENTORY";;
status) printf '%s' "$ALIAS_STATUS";;
kill|clean)
  [ "$3" = "`+testStandbyID+`" ] && [ "$5" = 7 ] || exit 1
  printf '%s\n' "$1" >> "$ALIAS_CALLS";;
*) exit 1;;
esac
`), 0700))
			f.driver = fcDriverAdapter{&firecracker.Driver{Root: home, Helper: "/helper"}}
			f = restartNativeEngine(t, f)
			protected, err := f.RecoverNativeRuns(ctx, func(context.Context, string) (NativeOperationEvidence, error) {
				return NativeOperationEvidence{Pending: tc.pending}, nil
			})
			if (err != nil) != tc.legacy {
				t.Fatalf("unexpected inventory result: %v", err)
			}
			got := string(fcBytes(t, calls))
			if tc.reap {
				assertNativeState(t, f.w.resources, "", "")
				if protected[testLogicalSID] || got != "list\nkill\nclean\n" {
					t.Fatalf("prepared run did not retire: protected=%v calls=%q", protected, got)
				}
				return
			}
			assertNativeState(t, f.w.resources, testLogicalSID, nativeClaiming)
			if err == nil && !protected[testLogicalSID] || got != "list\n" || f.w.resources.NativeCustodyUnknown(testLogicalSID) {
				t.Fatalf("inventory authorized a disposition: protected=%v calls=%q", protected, got)
			}
		})
	}
}

func TestNativeNetworkPublicationBarriers(t *testing.T) {
	for _, stage := range []string{"file", "directory", "published", "ordinary"} {
		t.Run(stage, func(t *testing.T) {
			f, _, _ := nativeStandbyFixture(t, Guaranteed)
			id := testStandbyID
			if stage == "ordinary" {
				id = "ordinary"
			}
			path := f.netPath(id)
			if stage != "ordinary" {
				fcMust(t, os.Remove(path))
			}
			var calls []string
			f.w.resources.nativeSync = func(file *os.File) error {
				st, err := file.Stat()
				fcMust(t, err)
				kind := "file"
				if st.IsDir() {
					kind = "directory"
					if file.Name() != filepath.Dir(path) {
						t.Fatal("wrong network directory", file.Name())
					}
					if n, err := f.readNetwork(id); err != nil || n.Index != 9 {
						t.Fatal("directory sync before rename", err)
					}
				} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("record published before file sync")
				}
				calls = append(calls, kind)
				if kind == stage {
					return unix.EIO
				}
				return file.Sync()
			}
			err := f.writeNetwork(id, fcNetwork{Vsock: true, Index: 9})
			if stage == "ordinary" {
				if err != nil || len(calls) != 0 {
					t.Fatal("ordinary creation acquired a durable native barrier", err)
				}
				return
			}
			if errors.Is(err, unix.EIO) != (stage != "published") || len(calls) == 0 || calls[0] != "file" || stage != "file" && (len(calls) != 2 || calls[1] != "directory") {
				t.Fatalf("barriers=%v err=%v", calls, err)
			}
			assertNativeState(t, f.w.resources, "", nativeStandby)
		})
	}
}

func TestNativeRetirementRequiresDurablePhysicalAbsence(t *testing.T) {
	for _, mode := range []string{"ordinary", "fenced", "orphan"} {
		for _, dir := range []string{"vms", "networks", "snapshots"} {
			t.Run(mode+"/"+dir, func(t *testing.T) {
				ctx := t.Context()
				var f *Firecracker
				var d *nativeInventoryDriver
				if mode == "orphan" {
					f, d, _ = startAliasedRewind(t)
				} else {
					var g StandbyGeometry
					f, d, g = nativeStandbyFixture(t, Guaranteed)
					take, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
					fcMust(t, err)
					fcMust(t, take.Finish(true, true))
				}
				n := f.w.resources
				remove := f.Remove
				wantState := nativeRetiring
				if mode == "orphan" {
					wantState = nativeRewinding
				}
				if mode == "fenced" {
					d.status, d.entries = firecracker.Status{}, nil
					fcMust(t, n.RestoreCustodyFence(ctx, testLogicalSID))
					remove = f.RemoveFenced
				}
				n.nativeSync = func(file *os.File) error {
					if filepath.Base(file.Name()) == dir {
						if err := f.proveNoVMResidue(testLogicalSID); err != nil {
							t.Fatal("barrier before removal", err)
						}
						assertNativeState(t, n, testLogicalSID, wantState)
						return unix.EIO
					}
					return file.Sync()
				}
				i := core.Instance{ID: testLogicalSID}
				if err := remove(ctx, i); !errors.Is(err, unix.EIO) {
					t.Fatalf("barrier failure lost: %v", err)
				}
				assertNativeState(t, n, testLogicalSID, wantState)
				if n.ledgerErr != nil || f.retiringNet[testStandbyID] != fcFencedSlot || mode != "orphan" && n.committed != 1<<30 {
					t.Fatal("failed barrier released authority or poisoned the ledger")
				}
				n.nativeSync = nil
				fcMust(t, remove(ctx, i))
				assertNativeState(t, n, "", "")
				if len(f.retiringNet) != 0 || n.committed != 0 {
					t.Fatal("retry did not settle once")
				}
			})
		}
	}
}
