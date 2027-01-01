package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestvolume"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestFCStepRewindPreservesIdentityAndEarlierDirtyPages(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	oldRun, oldPorts, expiry := d.run, slices.Clone(i.Ports), i.ExpiresAt
	var events []string
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/identity/rotate":
			t.Fatal("step restore attempted identity rotation")
		case "/freeze", "/unfreeze":
			if r.Header.Get("X-Access-Token") != i.AccessToken || r.URL.Host != strings.TrimPrefix(i.RawURL(), "http://") || d.state != "Running" {
				t.Fatalf("wrong identity or VM state during %s", r.URL.Path)
			}
			events = append(events, r.URL.Path)
		}
		return next.RoundTrip(r)
	})
	disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
	d.setPage(1, 0x21)
	_, _, err := f.CaptureStepInPlace(ctx, i, "first-step")
	fcMust(t, err)
	if !d.ephemeral || d.lastType != "Full" {
		t.Fatalf("step staging: API=%s ephemeral=%t", d.lastType, d.ephemeral)
	}
	d.setPage(3, 0x42)
	fcPut(t, disk, 3<<20, []byte("second step"))
	wantDisk, wantRAM := fcBytes(t, disk), bytes.Clone(d.ram)
	snap := fcCycleSnapshot(i, "second-step")
	ref, n, err := f.CaptureStepInPlace(ctx, i, snap.ID)
	fcMust(t, err)
	dir := filepath.Join(f.w.config.Home, "snapshots", snap.ID)
	if ref != snap.EngineRef || n <= 0 || n != fcNonSharedSnapshotBytes(dir) || d.run != oldRun || d.state != "Running" {
		t.Fatalf("capture = %q, %d; run = %+v, state = %s", ref, n, d.run, d.state)
	}
	if !bytes.HasPrefix(fcBytes(t, filepath.Join(dir, "mem.diff.zst")), []byte(fcChunkStreamMagic)) {
		t.Fatal("step is not a compact FCSDC1 capture")
	}
	if _, _, err = f.CaptureStepInPlace(ctx, i, snap.ID); err == nil {
		t.Fatal("replaced a published step")
	}
	d.setPage(1, 0xff)
	fcPut(t, disk, 3<<20, []byte("overwritten"))
	fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, snap))
	if d.run == oldRun || d.state != "Running" || !bytes.Equal(d.ram, wantRAM) || !bytes.Equal(fcBytes(t, disk), wantDisk) {
		t.Fatal("step restore failed to replace the live VM with the captured disk and RAM")
	}
	if !slices.Equal(events, []string{"/freeze", "/unfreeze", "/freeze", "/unfreeze", "/unfreeze"}) || !slices.Equal(oldPorts, i.Ports) || !i.ExpiresAt.Equal(expiry) {
		t.Fatalf("unexpected guest transitions, ports or lease: %v, %v, %v", events, i.Ports, i.ExpiresAt)
	}
	witness, err := f.w.readSuspension(i)
	fcMust(t, err)
	if witness == nil || witness.Identity != suspensionIdentity(i) || witness.Phase != "running" || witness.Run.PID != uint32(d.run.PID) {
		t.Fatalf("invalid continuation witness: %+v", witness)
	}
	fcMust(t, f.PauseResident(ctx, i, SuspensionIntent{Origin: "ready", FreezeKey: "pause", OperationKey: "pause"}))
}

func TestFCStepRewindRetriesWithoutLiveSource(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	snap := fcCycleSnapshot(i, "retry")
	d.setPage(1, 0x21)
	_, _, err := f.CaptureStepInPlace(ctx, i, snap.ID)
	fcMust(t, err)
	d.restoreErr = errors.New("replacement unavailable")
	if err := f.RestoreStepInPlace(ctx, i, core.Storage{}, snap); err == nil || d.process != nil {
		t.Fatalf("expected failed replacement with no resident VM: %v", err)
	}
	d.restoreErr = nil
	fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, snap))
	if d.process == nil || d.ram[fcSparsePageSize] != 0x21 {
		t.Fatal("retry failed to restore captured RAM")
	}
}

func TestFCStepRewindRefusesInvalidCaptureBeforeRemoval(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	if _, _, err := f.CaptureStepInPlace(ctx, i, "../step"); err == nil {
		t.Fatal("accepted invalid step ID")
	}
	snap := fcCycleSnapshot(i, "saved")
	_, _, err := f.CaptureStepInPlace(ctx, i, snap.ID)
	fcMust(t, err)
	before := d.run
	broker, err := egress.WithCredentialRoutes(i.Egress, []string{"saved-route"})
	fcMust(t, err)
	for _, change := range []func(*core.Snapshot){
		func(s *core.Snapshot) { s.SourceID = "other" },
		func(s *core.Snapshot) { s.AccessToken = strings.Repeat("x", 64) },
		func(s *core.Snapshot) { s.Bucket = "other" },
		func(s *core.Snapshot) { s.Egress = broker },
		func(s *core.Snapshot) { s.Egress.CredentialRoutes = broker.CredentialRoutes }, // unchanged digest
		func(s *core.Snapshot) { s.Egress.IPv6 = !s.Egress.IPv6 },
		func(s *core.Snapshot) {
			fcMust(t, os.Remove(filepath.Join(f.w.config.Home, "snapshots", s.ID, "snapshot.state.zst")))
		},
	} {
		bad := snap
		change(&bad)
		if err := f.RestoreStepInPlace(ctx, i, core.Storage{}, bad); err == nil || d.process == nil || d.run != before {
			t.Fatalf("invalid restore affected original run: %v", err)
		}
	}
}

func TestFCStepRewindRefusesRetiredHooksBeforeStoppingSource(t *testing.T) {
	f, d, i, snap, _ := fcRewindFixture(t, false)
	fcAddRetiredCheckpointHooks(t, f, snap.ID)
	oldRun := d.run

	fcAssertRetiredCheckpointHooksRefused(t, f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap))
	if d.stopped != 0 || d.removed != 0 || d.process == nil || d.run != oldRun || d.state != "Running" {
		t.Fatal("refused rewind disturbed the original VM")
	}
	d.checkNetworkCalls(t, 0)
}

type fcRewindDriver struct {
	*fcCycleDriver
	stopped, removed int
	stopID, removeID string
	network          fcNetwork
	stopErr          error
	afterStop        func()
}

func (d *fcRewindDriver) StopForRewind(ctx context.Context, id string, slot int) error {
	d.stopped, d.stopID = slot, id
	if d.stopErr != nil {
		return d.stopErr
	}
	if err := d.Kill(ctx, id); err != nil {
		return err
	}
	if d.afterStop != nil {
		d.afterStop()
	}
	return nil
}

func (d *fcRewindDriver) KillSlot(ctx context.Context, id string, slot int) error {
	d.removed, d.removeID = slot, id
	return d.Kill(ctx, id)
}

func (d *fcRewindDriver) Restore(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	d.network = n
	return d.fcCycleDriver.Restore(ctx, id, s, disk, n, p)
}

// Count actual helper mutations rather than inferring reuse from an equal
// final slot: a fresh vsock allocation would often choose the same index.
func (d *fcRewindDriver) checkNetworkCalls(t *testing.T, wantDown int) {
	t.Helper()
	calls, err := os.ReadFile(os.Getenv("N1_CALLS"))
	fcMust(t, err)
	if up, down := bytes.Count(calls, []byte("net-up\n")), bytes.Count(calls, []byte("net-down\n")); up != 0 || down != wantDown {
		t.Fatalf("net-up=%d net-down=%d, want 0/%d: %s", up, down, wantDown, calls)
	}
}

func fcRewindFixture(t *testing.T, vsock bool) (*Firecracker, *fcRewindDriver, core.Instance, core.Snapshot, fcNetwork) {
	t.Helper()
	f, cycle, i := fcCycleFixture(t)
	if vsock {
		fcMust(t, f.Remove(t.Context(), i))
		f.validatedTemplate.Vsock = true
		f.jailStateDir = t.TempDir()
		f.maxSlots = 11
		_, err := f.Provision(t.Context(), i, core.Storage{})
		fcMust(t, err)
	}
	n, err := f.readNetwork(i.ID)
	fcMust(t, err)
	if n.Vsock != vsock {
		t.Fatalf("wrong starting transport: %+v", n)
	}
	snap := fcCycleSnapshot(i, "step")
	cycle.setPage(1, 0x35)
	_, _, err = f.CaptureStepInPlace(t.Context(), i, snap.ID)
	fcMust(t, err)
	d := &fcRewindDriver{fcCycleDriver: cycle}
	f.driver = d
	fcMust(t, os.Truncate(os.Getenv("N1_CALLS"), 0))
	return f, d, i, snap, n
}

func TestFCStepRewindKeepsNetworkCustody(t *testing.T) {
	for _, transport := range []string{"network", "vsock"} {
		t.Run(transport, func(t *testing.T) {
			f, d, i, snap, n := fcRewindFixture(t, transport == "vsock")
			oldRun := d.run
			peer, err := f.DirectPeerAddr(i.ID)
			fcMust(t, err)
			record, err := os.Stat(f.netPath(i.ID))
			fcMust(t, err)
			oldMux, err := f.VsockTransport(i.ID)
			fcMust(t, err)
			f.auditDetach = func(int, string) { t.Fatal("detached retained audit reader") }
			d.afterStop = func() {
				if f.netUsed[n.Index] != i.ID || f.netByID[i.ID] != n.Index {
					t.Fatal("slot released between VMM runs")
				}
			}
			for step := range 2 {
				d.setPage(1, 0xff)
				fcMust(t, f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap))
				if d.run == oldRun || d.process == nil || d.stopped != n.Index || d.removed != 0 || !reflect.DeepEqual(d.network, n) || !d.input.Rewind {
					t.Fatalf("replacement lost slot custody: stop=%d remove=%d network=%+v run=%+v", d.stopped, d.removed, d.network, d.run)
				}
				if got, err := os.Stat(f.netPath(i.ID)); err != nil || !os.SameFile(record, got) {
					t.Fatalf("rewind replaced network record: %v", err)
				}
				if got, err := f.DirectPeerAddr(i.ID); err != nil || got != peer || f.netUsed[n.Index] != i.ID || f.netByID[i.ID] != n.Index {
					t.Fatalf("slot or peer changed: %s -> %s, %v", peer, got, err)
				}
				if f.usesVsock(i.ID) != n.Vsock || (d.input.Vsock != nil) != n.Vsock {
					t.Fatalf("transport changed: %+v", d.input)
				}
				if n.Vsock {
					next, err := f.VsockTransport(i.ID)
					fcMust(t, err)
					if next == nil || next == oldMux || d.input.Vsock.GuestCID != firecracker.VsockMinGuestCID {
						t.Fatal("vsock did not replace the old mux on the original slot")
					}
					oldMux = next
				}
				d.checkNetworkCalls(t, 0)
				run, err := f.fcSuspensionRun(t.Context(), i)
				fcMust(t, err)
				witness, err := f.w.readSuspension(i)
				fcMust(t, err)
				if witness == nil || witness.Phase != "running" || witness.Run != run || run.PID != uint32(d.run.PID) || run.StartTicks != d.run.StartTicks {
					t.Fatalf("replacement ledger/witness mismatch: %+v %+v", run, witness)
				}
				if d.ram[fcSparsePageSize] != 0x35 || step == 1 && d.ram[3*fcSparsePageSize] != 0x49 {
					t.Fatal("rewind lost changes from an earlier dirty epoch")
				}
				if step == 0 {
					oldRun = d.run
					d.setPage(3, 0x49)
					snap = fcCycleSnapshot(i, "next-step")
					_, _, err = f.CaptureStepInPlace(t.Context(), i, snap.ID)
					fcMust(t, err)
				}
			}
			meta, err := readFCHibernation(filepath.Join(f.Config().Home, "snapshots", snap.ID))
			fcMust(t, err)
			wantBytes := SandboxDiskDemand(i.DiskSizeMB) + meta.MemLogicalBytes + meta.StateLogicalBytes + meta.MemPayload.CompressedBytes
			if st := f.w.resources.Status(); st.ClaimedCPU != 0 || st.CommittedMemoryBytes != int64(i.MemoryMB)<<20 || st.CommittedDiskBytes != wantBytes || st.CommittedDiskInodes != f.w.resources.SandboxHostInodeDemand()+4 {
				t.Fatalf("replacement resource accounting: %+v", st)
			}
			f.auditDetach = nil
			fcMust(t, f.Remove(t.Context(), i))
		})
	}
}

func TestFCStepRewindRollsBackRetainedSlot(t *testing.T) {
	for _, failure := range []string{"teardown", "cancel-before-claim", "restore", "restore-vsock"} {
		t.Run(failure, func(t *testing.T) {
			f, d, i, snap, n := fcRewindFixture(t, failure == "restore-vsock")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errors.New("injected rewind failure")
			switch failure {
			case "teardown":
				d.stopErr = want
			case "cancel-before-claim":
				d.afterStop = cancel
				want = context.Canceled
			default:
				d.restoreErr = want
			}
			err := f.RestoreStepInPlace(ctx, i, core.Storage{}, snap)
			if !errors.Is(err, want) {
				t.Fatalf("rewind error=%v, want %v", err, want)
			}
			d.checkRollback(t, f, i, n, err)
		})
	}
}

func TestFCStepRewindAliasedCancellationAfterStop(t *testing.T) {
	for _, transport := range []string{"network", "vsock"} {
		t.Run(transport, func(t *testing.T) {
			f, d, i, snap, n := fcRewindFixture(t, transport == "vsock")
			const nativeID = "sb-9bea73c663de46978daa1aa9381b97cc"
			bindTestAlias(t, f, i.ID, nativeID)

			oldRun := d.run
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d.afterStop = cancel
			err := f.RestoreStepInPlace(ctx, i, core.Storage{}, snap)
			if !errors.Is(err, context.Canceled) || d.stopped != n.Index || d.stopID != nativeID || d.run != oldRun {
				t.Fatalf("source stop or cancellation did not precede replacement: stop=%s/%d run=%+v error=%v", d.stopID, d.stopped, d.run, err)
			}
			d.checkRollback(t, f, i, n, err)
			assertAliasedRewindRemoved(t, f, d, i.ID, nativeID, n.Index)
		})
	}
}

func assertAliasedRewindRemoved(t *testing.T, f *Firecracker, d *fcRewindDriver, logicalSID, nativeID string, slot int) {
	t.Helper()
	if d.removeID != nativeID || d.removed != slot || d.process != nil {
		t.Fatalf("physical cleanup did not kill the retained native slot: id=%s slot=%d process=%v", d.removeID, d.removed, d.process != nil)
	}
	for _, path := range []string{f.vmDirByNativeID(nativeID), f.netPathByNativeID(nativeID)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("physical cleanup left %s: %v", path, err)
		}
	}
	if f.netUsed[slot] != "" || f.netByID[nativeID] != 0 || f.usesVsock(nativeID) {
		t.Fatal("physical cleanup left a native slot reservation")
	}
	var residents, aliases int
	fcMust(t, f.w.resources.db.QueryRow(`SELECT
		(SELECT count(*) FROM resident WHERE sid IN (?, ?)),
		(SELECT count(*) FROM metadata WHERE key IN (?, ?))`,
		logicalSID, nativeID, "native_binding:"+logicalSID, "native_owner:"+nativeID).Scan(&residents, &aliases))
	binding := f.resolveRunBinding(logicalSID)
	if residents != 0 || aliases != 0 || binding.nativeID != logicalSID {
		t.Fatalf("retirement leaked custody: residents=%d aliases=%d logical binding=%+v", residents, aliases, binding)
	}
}

func (d *fcRewindDriver) checkRollback(t *testing.T, f *Firecracker, i core.Instance, n fcNetwork, err error) {
	t.Helper()
	var startup *StartupError
	if !errors.As(err, &startup) || !startup.CleanupComplete() || d.removed != n.Index || d.process != nil {
		t.Fatalf("rewind error=%v removed=%d process=%v", err, d.removed, d.process != nil)
	}
	if n.Vsock {
		d.checkNetworkCalls(t, 0) // No netns exists; root clean releases this slot.
	} else {
		d.checkNetworkCalls(t, 1)
	}
	fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
	if f.netUsed[n.Index] != "" || f.netByID[i.ID] != 0 || f.usesVsock(i.ID) {
		t.Fatal("rollback leaked the slot index or vsock reservation")
	}
	if st := f.w.resources.Status(); st.ClaimedCPU != 0 || st.CommittedMemoryBytes != 0 || st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 {
		t.Fatalf("rollback leaked resident resources: %+v", st)
	}
}

func TestFCStepRewindRetainsReplacementOnExecutableMismatch(t *testing.T) {
	f, d, i, snap, n := fcRewindFixture(t, false)
	oldRun := d.run
	stops := 0
	d.afterStop = func() { stops++ }
	f.w.config.Firecracker = "/not-the-pinned-executable"
	f.w.client.Transport = suspensionTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("contacted an unverified replacement")
		return nil, nil
	})
	err := f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap)
	var startup *StartupError
	if !errors.As(err, &startup) || !startup.IndeterminateCustody() || startup.CleanupComplete() {
		t.Fatalf("registration failure did not retain custody: %v", err)
	}
	if d.run == oldRun || !d.input.Rewind || d.process == nil || d.removed != 0 || d.stopped != n.Index {
		t.Fatalf("unexpected replacement disposition: run=%+v removed=%d stopped=%d", d.run, d.removed, d.stopped)
	}
	replacement := d.run
	err = f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap)
	if !errors.As(err, &startup) || !startup.IndeterminateCustody() || startup.CleanupComplete() {
		t.Fatalf("rewind retry lost the original custody refusal: %v", err)
	}
	if stops != 1 || d.removed != 0 || d.run != replacement || d.process == nil {
		t.Fatalf("rewind retry disturbed unproven replacement: stops=%d removed=%d current=%+v", stops, d.removed, d.run)
	}
	d.checkNetworkCalls(t, 0)
}

func TestFCStepRewindRollsBackLaunchedReplacementBeforeThaw(t *testing.T) {
	for _, tc := range []struct{ failure, lastRequest string }{
		{"health", "/health"},
		{"mount", guestvolume.MountPath},
		{"storage", "/files"},
		{"inline-preparation", "/health"},
		{"legacy-fallback", "/bootstrap/runtime-sync-v1"},
	} {
		t.Run(tc.failure, func(t *testing.T) {
			f, d, i, snap, n := fcRewindFixture(t, false)
			oldRun := d.run
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var storage core.Storage
			switch tc.failure {
			case "mount":
				f.validatedTemplate.VolumeSlots = 1
				f.SetGuestVolumeMounts(true)
				ctx = WithVolumeDrives(ctx, []FCVolumeDrive{{VolumeID: "disk", HostPath: "/images/disk"}})
			case "storage":
				storage = core.Storage{Endpoint: "https://storage.example", Bucket: "dataset", Region: "us-east-1", Addresses: []string{"192.0.2.10"},
					CredentialsFile: filepath.Join(t.TempDir(), "credentials"), ReadinessSHA256: digestBytes([]byte(handshakeMarker))}
				fcMust(t, os.WriteFile(storage.CredentialsFile, []byte(`{"accessKey":"fixture","secretKey":"fixture"}`), 0600))
				i.StorageMode, i.StorageBindingID = "binding", "dataset"
				snap.StorageMode, snap.StorageBindingID, snap.Endpoint, snap.Bucket = i.StorageMode, i.StorageBindingID, storage.Endpoint, storage.Bucket
			case "inline-preparation":
				i.Metadata = map[string]string{"cellglen.io/fixed-clock-unix": "invalid"}
			}
			var lastRequest string
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				lastRequest = r.URL.Path
				res := &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}
				switch r.URL.Path {
				case "/health":
					if tc.failure == "health" {
						cancel() // Stop the retry loop at the first failed probe.
						return nil, errors.New("health probe failed")
					}
					res.Header.Set(restoreBootstrapHeader, "restore-v1")
					res.Header.Set("X-Envd-Guest-Network", "native-v1")
				case "/bootstrap/network-v1":
				case "/bootstrap/restore-v1":
					if tc.failure != "legacy-fallback" {
						t.Fatal("inline thaw dispatched despite failed preparation")
					}
					res.StatusCode = http.StatusNotFound
				case "/unfreeze":
					t.Fatal("legacy thaw dispatched despite failed preparation")
				default:
					res.StatusCode = http.StatusForbidden
				}
				return res, nil
			})
			err := f.RestoreStepInPlace(ctx, i, storage, snap)
			if d.run == oldRun || !d.input.Rewind || lastRequest != tc.lastRequest {
				t.Fatalf("did not reach %s after launch: last request=%q err=%v", tc.failure, lastRequest, err)
			}
			d.checkRollback(t, f, i, n, err)
		})
	}
}

func TestFCStepRewindRetainsReplacementAfterLostThawAck(t *testing.T) {
	for _, thaw := range []string{"/unfreeze", "/bootstrap/restore-v1"} {
		t.Run(strings.TrimPrefix(thaw, "/"), func(t *testing.T) {
			f, d, i, snap, n := fcRewindFixture(t, false)
			next := f.w.client.Transport
			dispatched := false
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == thaw {
					if thaw != "/unfreeze" {
						var payload restoreBootstrapPayload
						fcMust(t, json.NewDecoder(r.Body).Decode(&payload))
						if !payload.Unfreeze {
							t.Fatal("inline request could not thaw")
						}
					}
					dispatched = true
					return nil, errors.New("lost thaw acknowledgement")
				}
				res, err := next.RoundTrip(r)
				if r.URL.Path == "/health" && thaw != "/unfreeze" {
					res.Header.Set(restoreBootstrapHeader, "restore-v1")
				}
				return res, err
			})
			err := f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap)
			var startup *StartupError
			if !dispatched || !errors.As(err, &startup) || startup.CleanupComplete() || d.process == nil || d.removed != 0 {
				t.Fatalf("lost custody after boot: %v", err)
			}
			d.checkNetworkCalls(t, 0)
			got, err := f.readNetwork(i.ID)
			fcMust(t, err)
			if !reflect.DeepEqual(got, n) || f.w.resources.Status().CommittedMemoryBytes == 0 {
				t.Fatal("ack loss discarded live network or memory custody")
			}
			fcMust(t, f.Remove(t.Context(), i))
		})
	}
}

func TestFCStepRewindRefusesMissingOrMismatchedNetwork(t *testing.T) {
	f, d, i, snap, n := fcRewindFixture(t, false)
	before := d.run
	for _, change := range []func(*fcNetwork){
		func(n *fcNetwork) { n.Vsock = true },
		func(n *fcNetwork) { n.Index++ },
		func(n *fcNetwork) { n.Guest.PolicyDigest = strings.Repeat("0", 64) },
		func(n *fcNetwork) { n.Receipt.PolicyDigest = strings.Repeat("0", 64) },
		func(n *fcNetwork) { n.Namespace = "cgvm-99" },
		nil,
	} {
		bad := n
		if change == nil {
			fcMust(t, os.Remove(f.netPath(i.ID)))
		} else {
			change(&bad)
			fcMust(t, f.writeNetwork(i.ID, bad))
		}
		if err := f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap); err == nil || d.stopped != 0 || d.removed != 0 || d.run != before || d.process == nil {
			t.Fatalf("bad network affected original run: %v", err)
		}
	}
	d.checkNetworkCalls(t, 0)
	fcMust(t, f.writeNetwork(i.ID, n))
	fcMust(t, f.Remove(t.Context(), i))
}

type fcStepCaptureFailure struct {
	*fcCycleDriver
	cancel context.CancelFunc
}

func (d fcStepCaptureFailure) CreateEphemeralSnapshot(ctx context.Context, id, dir string) error {
	if err := d.fcCycleDriver.CreateEphemeralSnapshot(ctx, id, dir); err != nil {
		return err
	}
	d.cancel()
	return ctx.Err()
}

func TestFCStepCaptureCancellationResumesAndReleasesQuota(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.driver = fcStepCaptureFailure{d, cancel}
	before := f.w.resources.Status().CommittedCacheBytes
	thawed := false
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/unfreeze" {
			thawed = r.Context().Err() == nil && d.state == "Running"
		}
		return next.RoundTrip(r)
	})
	ref, n, err := f.CaptureStepInPlace(ctx, i, "cancelled")
	if !errors.Is(err, context.Canceled) || ref != "" || n != 0 || !thawed || d.state != "Running" {
		t.Fatalf("capture = %q, %d, %v; thawed = %t, VM = %s", ref, n, err, thawed, d.state)
	}
	fcMust(t, f.ProveSnapshotAbsent(t.Context(), "cancelled"))
	if got := f.w.resources.Status().CommittedCacheBytes; got != before {
		t.Fatalf("leaked failed step cache reservation: %d -> %d", before, got)
	}
}
