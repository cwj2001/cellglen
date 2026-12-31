//go:build linux

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type nativeUIDReader struct{ resourceReader }

func (r nativeUIDReader) validate(run RunIdentity, executable string) (executableIdentity, error) {
	if run.UID != testStandbyBirth.UID {
		return executableIdentity{}, errors.New("unexpected process owner")
	}
	return r.resourceReader.validate(run, executable)
}

func TestLiveNativeAliasContradictionPrecedesWitnessAndPager(t *testing.T) {
	for _, state := range []string{nativeClaiming, nativeClaimed} {
		for _, fault := range []string{"pid", "ticks", "uid", "device", "inode", "slot", "unwitnessed"} {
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
				if !ids[testLogicalSID] || !protected[testLogicalSID] || notified != testLogicalSID || !n.NativeCustodyUnknown(testLogicalSID) || d.lookups+d.kills+d.uffdKills != 0 {
					t.Fatalf("unauthenticated run reached adoption or cleanup: ids=%v protected=%v notification=%q driver=%+v", ids, protected, notified, d)
				}
				requireLedgerResident(t, n, testLogicalSID, "unknown", g.MemoryBytes, startupCustodyUnknownReason)
			})
		}
	}
}

func TestNativeContradictionBlocksRuntimeDispatch(t *testing.T) {
	for _, path := range []string{"status", "inventory", "remove", "rewind"} {
		for _, fault := range []string{"birth", "slot", "executable"} {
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
					err = f.removeVM(ctx, i, &network)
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

func TestAliasedRestoreStepRejectsForeignBirthBeforeStop(t *testing.T) {
	f, d, i, snap, _ := fcRewindFixture(t, true)
	bindTestAlias(t, f, i.ID, testStandbyID)
	d.run.StartTicks++
	err := f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap)
	if !IsIndeterminateCustody(err) || !f.w.resources.NativeCustodyUnknown(i.ID) || d.stopped != 0 || d.removed != 0 || d.process == nil {
		t.Fatalf("foreign birth reached StopForRewind or rollback: stop=%d kill=%d err=%v", d.stopped, d.removed, err)
	}
}

func TestLegacyFirecrackerAdapterCannotCertifyPreparedRun(t *testing.T) {
	f, d, g := nativeStandbyFixture(t, Guaranteed)
	ctx := t.Context()
	_, err := f.ClaimStandby(ctx, testStandbyID, testLogicalSID, g, testStandbyBirth)
	fcMust(t, err)
	// Exercise the real adapter's list decoder against the legacy inventory
	// wire format. A zero-value execution flag must not be a teardown proof.
	home := f.w.config.Home
	data, err := json.Marshal(d.entries)
	fcMust(t, err)
	t.Setenv("PATH", home)
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("ALIAS_INVENTORY", string(data))
	calls := filepath.Join(home, "calls")
	t.Setenv("ALIAS_CALLS", calls)
	fcMust(t, os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
shift 2
printf '%s\n' "$1" >> "$ALIAS_CALLS"
[ "$1" = list ] || exit 1
printf '%s' "$ALIAS_INVENTORY"
`), 0700))
	f.driver = fcDriverAdapter{&firecracker.Driver{Root: home, Helper: "/helper"}}
	f = restartNativeEngine(t, f)
	protected, err := f.RecoverNativeRuns(ctx, func(context.Context, string) (NativeOperationEvidence, error) { return NativeOperationEvidence{}, nil })
	fcMust(t, err)
	assertNativeState(t, f.w.resources, testLogicalSID, nativeClaiming)
	if !protected[testLogicalSID] || string(fcBytes(t, calls)) != "list\n" || f.w.resources.NativeCustodyUnknown(testLogicalSID) {
		t.Fatal("legacy inventory authorized a disposition")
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
